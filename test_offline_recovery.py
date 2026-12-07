#!/usr/bin/env python3
"""Test recovery of existing authorizations after missed revocation updates."""
import argparse
from pathlib import Path
import queue
import re
import shlex
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent


class Process:
    def __init__(self, label, args):
        self.label = label
        self.lines = queue.Queue()
        self.proc = subprocess.Popen(
            [str(x) for x in args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            line = line.rstrip('\n')
            print(f'[{self.label}] {line}', flush=True)
            self.lines.put(line)
        self.lines.put(None)

    def expect(self, pattern, timeout=90):
        regex = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f'{self.label}: missing output {pattern!r}')
            try:
                line = self.lines.get(timeout=remaining)
            except queue.Empty as exc:
                raise RuntimeError(f'{self.label}: missing output {pattern!r}') from exc
            if line is None:
                raise RuntimeError(f'{self.label}: process exited ({self.proc.poll()})')
            if line.startswith('FAIL') or line.startswith('CDA response verification failed'):
                raise RuntimeError(f'{self.label}: {line}')
            match = regex.search(line)
            if match:
                return match

    def send(self, command):
        if self.proc.poll() is not None:
            raise RuntimeError(f'{self.label}: process not running')
        self.proc.stdin.write(command + '\n')
        self.proc.stdin.flush()

    def finish(self):
        self.send('quit')
        if self.proc.wait(timeout=10) != 0:
            raise RuntimeError(f'{self.label}: nonzero exit status')

    def close(self):
        if self.proc.poll() is None:
            try:
                self.finish()
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        self.reader.join(timeout=2)
        self.proc.stdin.close()
        self.proc.stdout.close()


def run(args):
    ground = ROOT / 'P3CDA_Ground/build/ground_server'
    client = ROOT / 'P3CDA_Drone/build/test_offline_recovery'
    if not ground.is_file():
        raise RuntimeError('Build P3CDA_Ground first.')
    if not args.pi and not client.is_file():
        raise RuntimeError('Build P3CDA_Drone with make build/test_offline_recovery first.')
    ssh_opts = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5']
    if args.control_path:
        ssh_opts += ['-o', f'ControlPath={args.control_path}']
    remote_boot = None
    processes = []

    def launch(label, command):
        p = Process(label, command)
        processes.append(p)
        return p

    try:
        with tempfile.TemporaryDirectory(prefix='p3cda-recovery-') as temp:
            boot = Path(temp) / 'public.params'
            g = launch('Ground', [ground, args.ground_ip, boot])
            g.expect(r'^Operator commands:')
            if args.pi:
                remote_boot = subprocess.check_output(
                    ['ssh', *ssh_opts, args.pi, 'mktemp /tmp/p3cda-recovery.XXXXXXXX'],
                    text=True, timeout=15,
                ).strip()
                if not re.fullmatch(r'/tmp/p3cda-recovery\.[A-Za-z0-9]+', remote_boot):
                    remote_boot = None
                    raise RuntimeError('Unexpected remote temporary filename')
                subprocess.run(['scp', *ssh_opts, str(boot), f'{args.pi}:{remote_boot}'],
                               check=True, timeout=20)
                # Bracket the Pi timestamp to allow for SSH round-trip time.
                t0 = time.time()
                remote_now = int(subprocess.check_output(
                    ['ssh', *ssh_opts, args.pi, 'date +%s'], text=True, timeout=10,
                ).strip())
                t1 = time.time()
                if not t0-1 <= remote_now <= t1+1:
                    raise RuntimeError('Synchronize the VM and Pi clocks before testing.')

            def start_drone(label, identity):
                if args.pi:
                    cmd = 'exec ' + ' '.join(shlex.quote(str(x)) for x in
                        [args.remote_client, '--client', args.ground_ip, remote_boot, identity])
                    p = launch(label, ['ssh', '-T', *ssh_opts, args.pi, cmd])
                else:
                    p = launch(label, [client, '--client', args.ground_ip, boot, identity])
                p.expect(rf'^READY id={identity} versions=0,0 tokens=4,1$')
                return p

            a = start_drone('Target', 101)
            report = int(g.expect(r'^GCS: authenticated pseudonym, issuing domain=1, session=(\d+), key confirmation=PASS$').group(1))
            g.expect(r'^GCS: authenticated pseudonym, issuing domain=2, session=\d+, key confirmation=PASS$')
            b = start_drone('Survivor', 102)
            g.expect(r'^GCS: authenticated pseudonym, issuing domain=1, session=\d+, key confirmation=PASS$')
            g.expect(r'^GCS: authenticated pseudonym, issuing domain=2, session=\d+, key confirmation=PASS$')
            print('Survivor stops protocol traffic; local state remains in memory.', flush=True)
            g.send(f'revoke {report}')
            g.expect(r'^TA: traced identity=101; revocation approved by operator\.$')
            g.expect(r'^DEA 1: removed=4, accumulator version=4$')
            g.expect(r'^DEA 2: removed=1, accumulator version=1$')
            b.send('status')
            b.expect(r'^STATE id=102 versions=0,0 tokens=4,1$')
            b.send('stale')
            b.expect(r'^STALE: PASS')
            g.expect(r'^Rejected message type=3$')
            g.expect(r'^Rejected message type=3$')
            b.send('recover')
            b.expect(r'^DEA 1: applied 4 signed update\(s\), version=4$')
            b.expect(r'^DEA 2: applied 1 signed update\(s\), version=1$')
            b.expect(r'^RECOVERY: PASS')
            b.send('status')
            b.expect(r'^STATE id=102 versions=4,1 tokens=4,1$')
            b.send('verify')
            b.expect(r'^VERIFY: PASS')
            for domain in [1, 1, 1, 1, 2]:
                g.expect(rf'^GCS: authenticated pseudonym, issuing domain={domain}, session=\d+, key confirmation=PASS$')
            for p in (a,b,g):
                p.finish()
            print('Result: PASS (TCP missed-update recovery; 5/5 original authorizations)', flush=True)
    finally:
        for p in reversed(processes):
            p.close()
        if remote_boot:
            try:
                subprocess.run(['ssh', *ssh_opts, args.pi, 'rm -f -- ' + shlex.quote(remote_boot)],
                               check=False, timeout=15)
            except (OSError, subprocess.SubprocessError) as exc:
                print(f'Warning: remote temporary file cleanup failed: {exc}', flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ground-ip', default='127.0.0.1')
    p.add_argument('--pi', help='SSH destination for the remote Pi (requires an existing reverse enrollment tunnel)')
    p.add_argument('--control-path', help='Existing OpenSSH multiplexing socket, if needed')
    p.add_argument('--remote-client', default='/home/pi/P3CDA_Drone/build/test_offline_recovery')
    args = p.parse_args()
    if args.pi and args.ground_ip == '127.0.0.1':
        p.error('--pi requires the VM bridge address as --ground-ip')
    try:
        run(args)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        p.exit(1, f'FAIL: {exc}\n')


if __name__ == '__main__':
    main()
