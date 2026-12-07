#!/usr/bin/env python3
"""Measure P3CDA throughput and latency under closed-loop TCP load."""
import argparse
import csv
import datetime as dt
import json
import math
import os
from pathlib import Path
import platform
import re
import select
import statistics as stat
import subprocess
import sys
import time
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parent
BIN = ROOT / 'P3CDA_Ground/build/concurrency'
MODES = {'dea1': ('dea', 1), 'dea4': ('dea', 4), 'gcs': ('gcs', 1)}
OUTCOMES = ('success', 'connect_failure', 'transport_failure', 'socket_timeout',
            'server_rejected', 'client_verification_failure', 'confirmation_failure')
META = re.compile(r'^MEASURE attempted=(\d+) successful=(\d+) elapsed_with_drain_s=([\d.]+) load_cpu_s=([\d.]+) server_cpu_s=(-?[\d.]+)$', re.M)


def percentile(values, q):
    """Nearest-rank empirical quantile; absent when no success exists."""
    return sorted(values)[max(0, math.ceil(q * len(values)) - 1)] if values else None


def write_csv(path, rows):
    if not rows:
        return
    with path.open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def summarize_trial(path, mode, b, c, seconds, repetition, log):
    counts = Counter()
    successful = []
    generation = []
    good_inside = 0
    units_inside = 0
    with path.open(newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            if (row['mode'], int(row['batch']), int(row['concurrency'])) != (mode, b, c):
                raise ValueError('Inconsistent mode, batch or concurrency in raw data')
            worker = int(row['worker'])
            start, end, gen, latency = [float(row[k]) for k in (
                'start_offset_ms', 'end_offset_ms', 'generation_ms', 'latency_ms')]
            status = row['outcome']
            inside = int(row['completed_in_window'])
            units = int(row['authorized_pseudonyms'])
            if not (0 <= worker < c and all(map(math.isfinite, (start, end, gen, latency))) and
                    0 <= start <= seconds*1000+1e-4 and end >= start and gen >= 0 and latency >= 0 and
                    abs((end-start)-latency) < 1e-3 and status in OUTCOMES and inside in (0, 1) and
                    (abs(end-seconds*1000)<1e-4 or inside == int(end <= seconds*1000)) and
                    units == (b if mode == 'dea' and status == 'success' else 0)):
                raise ValueError(f'Invalid sample: {row}')
            counts[status] += 1
            generation.append(gen)
            if status == 'success':
                successful.append(latency)
                good_inside += inside
                units_inside += units * inside
    attempts = sum(counts.values())
    match = META.search(log)
    if not attempts or not match or (int(match[1]), int(match[2])) != (attempts, counts['success']):
        raise ValueError('Missing or inconsistent MEASURE counters')
    elapsed, load_cpu, server_cpu = map(float, match.groups()[2:])
    if elapsed <= 0 or elapsed < seconds-0.001 or not all(map(math.isfinite, (elapsed, load_cpu, server_cpu))):
        raise ValueError('Invalid measurement duration or process CPU counters')
    return dict(mode=mode, batch=b, concurrency=c, repetition=repetition, window_s=seconds,
                attempts=attempts, successes=counts['success'], successes_in_window=good_inside,
                successes_after_window=counts['success']-good_inside,
                request_throughput_per_s=good_inside/seconds,
                pseudonym_throughput_per_s=units_inside/seconds if mode=='dea' else None,
                success_rate_pct=100*counts['success']/attempts,
                mean_latency_ms=stat.mean(successful) if successful else None,
                p50_latency_ms=percentile(successful, .5), p95_latency_ms=percentile(successful, .95),
                mean_generation_ms=stat.mean(generation), elapsed_with_drain_s=elapsed,
                load_cpu_cores=load_cpu/elapsed,
                server_cpu_pct=100*server_cpu/elapsed if server_cpu>=0 else None,
                **{name: counts[name] for name in OUTCOMES if name!='success'})


def aggregate(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[(row['mode'], row['batch'], row['concurrency'])].append(row)
    metrics = ['request_throughput_per_s', 'pseudonym_throughput_per_s', 'success_rate_pct',
               'mean_latency_ms', 'p50_latency_ms', 'p95_latency_ms', 'mean_generation_ms',
               'load_cpu_cores', 'server_cpu_pct']
    result = []
    for (mode,b,c), group in sorted(groups.items()):
        row = dict(mode=mode, batch=b, concurrency=c, repetitions=len(group),
                   attempts=sum(x['attempts'] for x in group),
                   successes=sum(x['successes'] for x in group),
                   successes_after_window=sum(x['successes_after_window'] for x in group))
        for name in metrics:
            vals = [g[name] for g in group if g[name] is not None]
            row[name+'_mean'] = stat.mean(vals) if vals else None
            row[name+'_std'] = stat.stdev(vals) if len(vals)>1 else (0.0 if vals else None)
            row[name+'_valid_repetitions'] = len(vals)
        for status in OUTCOMES[1:]:
            row[status] = sum(g[status] for g in group)
        result.append(row)
    return result


def cpu_prefix(cpus):
    return ['taskset', '-c', cpus] if cpus else []


def run_trial(args, dest, mode_key, c, rep):
    mode, b = MODES[mode_key]
    pool = c if mode=='gcs' else args.pool
    dest.mkdir()
    boot = dest/'public.params'
    raw = dest/'requests.csv'
    log_path = dest/'load.log'
    server = None
    socket_env = dict(os.environ, P3CDA_BENCH_NODELAY=str(args.tcp_nodelay))
    with (dest/'server_startup.log').open('w') as err:
        try:
            server = subprocess.Popen(cpu_prefix(args.server_cpus)+[str(BIN/'server'), '127.0.0.1',
                str(boot), str(args.public_port), str(args.enroll_port)], stdout=subprocess.PIPE,
                stderr=err, text=True, env=socket_env)
            if not select.select([server.stdout], [], [], 30)[0]:
                raise RuntimeError('Benchmark server startup timed out')
            ready = server.stdout.readline().strip()
            err.write(ready+'\n'); err.flush()
            if not ready.startswith('READY ') or 'workers=1' not in ready or f'tcp_nodelay={args.tcp_nodelay}' not in ready.split():
                raise RuntimeError(f'Unexpected server startup output: {ready!r}')
            env = dict(socket_env, P3CDA_BENCH_HOST='127.0.0.1', P3CDA_BENCH_SERVER_PID=str(server.pid))
            command = cpu_prefix(args.load_cpus)+[str(BIN/'load'), mode, str(b), str(c), str(args.seconds),
                str(args.warmup), str(pool), str(boot), str(args.public_port), str(args.enroll_port), str(raw)]
            print(f'[{mode_key} C={c} repeat={rep}] {ready}', flush=True)
            # The load process writes samples after the measurement window and drain.
            with log_path.open('w') as log:
                client = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                try:
                    for line in client.stdout:
                        log.write(line); log.flush()
                        print('  '+line.rstrip(), flush=True)
                    rc = client.wait()
                finally:
                    if client.poll() is None:
                        client.terminate()
                        try: client.wait(timeout=5)
                        except subprocess.TimeoutExpired: client.kill(); client.wait()
                    client.stdout.close()
            if rc != 0 or server.poll() is not None:
                raise RuntimeError(f'Invalid/incomplete trial (load exit={rc}, server exit={server.poll()}); inspect {log_path}')
            row = summarize_trial(raw, mode, b, c, args.seconds, rep, log_path.read_text())
            row['credential_pool'] = pool
            write_csv(dest/'trial_summary.csv', [row])
            p95 = row['p95_latency_ms']
            print(f"  throughput={row['request_throughput_per_s']:.2f} requests/s; "
                  f"P95={p95 if p95 is not None else 'NA'} ms; success={row['success_rate_pct']:.2f}%", flush=True)
            return row
        finally:
            if server is not None:
                if server.poll() is None:
                    server.terminate()
                    try: server.wait(timeout=5)
                    except subprocess.TimeoutExpired: server.kill(); server.wait()
                server.stdout.close()
            if boot.exists(): boot.unlink()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--modes', nargs='+', choices=MODES, default=list(MODES))
    p.add_argument('--concurrency', nargs='+', type=int, default=[1,8,16,32,64,128,256])
    p.add_argument('--seconds', type=int, default=30)
    p.add_argument('--tcp-nodelay', type=int, choices=(0, 1), default=1,
                   help='TCP_NODELAY for benchmark server and load sockets (1=on, 0=original TCP behavior)')
    p.add_argument('--warmup', type=int, default=5)
    p.add_argument('--repeats', type=int, default=5)
    p.add_argument('--pool', type=int, default=2048, help='Pre-registered DEA identities per trial (N=16); GCS uses C identities')
    p.add_argument('--public-port', type=int, default=47100)
    p.add_argument('--enroll-port', type=int, default=47101)
    p.add_argument('--server-cpus', help='Optional taskset CPU list for the ground process')
    p.add_argument('--load-cpus', help='Optional taskset CPU list for the load process')
    p.add_argument('--output', type=Path, default=None)
    args = p.parse_args()
    if not (all(1 <= c <= 512 for c in args.concurrency) and len(set(args.concurrency))==len(args.concurrency) and
            len(set(args.modes))==len(args.modes) and 1<=args.seconds<=600 and 0<=args.warmup<=120 and
            1<=args.repeats<=100 and 1<=args.pool<=2048 and 1<=args.public_port<=65535 and
            1<=args.enroll_port<=65535 and args.public_port!=args.enroll_port and
            (not any(m.startswith('dea') for m in args.modes) or args.pool>=max(args.concurrency))):
        p.error('Invalid or duplicate settings; DEA pool must be at least max(C) and at most 2048.')
    if not all((BIN / b).is_file() for b in ('server','load')):
        p.error('Build P3CDA_Ground using benchmarks/concurrency/Makefile first.')
    out = args.output or ROOT/'results/concurrency'/dt.datetime.now().strftime('%Y%m%d_%H%M%S')
    out = out.resolve()
    if out.exists() and any(out.iterdir()): p.error(f'Output directory not empty: {out}')
    out.mkdir(parents=True, exist_ok=True)
    settings = {**vars(args), 'output':str(out), 'pseudonyms_per_identity':16, 'workers':1,
                'max_drones':2048, 'max_auth':32768, 'max_replay':4096, 'backlog_requested':1024,
                'deployment':'same-host TCP loopback, separate server and load processes',
                'platform':platform.platform(), 'python':platform.python_version(),
                'available_cpus': sorted(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else os.cpu_count(),
                'started_at':dt.datetime.now(dt.timezone.utc).isoformat()}
    try: settings['lscpu'] = subprocess.check_output(['lscpu'], text=True, timeout=5)
    except (OSError, subprocess.SubprocessError): pass
    (out/'config.json').write_text(json.dumps(settings, indent=2)+'\n')
    rows=[]
    try:
        for mode_key in args.modes:
            for c in args.concurrency:
                for rep in range(1,args.repeats+1):
                    row = run_trial(args, out/f'{mode_key}_c{c:03d}_r{rep:02d}', mode_key,c,rep)
                    rows.append(row)
                    write_csv(out/'trials.csv', rows)
                    write_csv(out/'summary.csv', aggregate(rows))
    except (OSError, RuntimeError, ValueError, KeyError, KeyboardInterrupt) as exc:
        (out/'INCOMPLETE.txt').write_text(f'{type(exc).__name__}: {exc}\nCompleted trials: {len(rows)}\n')
        print(f'INCOMPLETE: {exc}. Results kept at {out}', file=sys.stderr)
        return 1
    print(f'COMPLETE: {len(rows)} trials; {out}', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
