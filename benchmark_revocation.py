#!/usr/bin/env python3
"""Run isolated multi-domain revocation trials; retain raw logs and statistics."""
import argparse
import csv
import json
import os
from pathlib import Path
import platform
import signal
import statistics
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
BIN = ROOT / 'P3CDA_Ground/build/revocation/benchmark'
METRICS = ('total_ms', 'sync_span_ms', 'max_issuer_sync_ms', 'ta_cpu_ms',
           'dea_cpu_sum_ms', 'gcs_cpu_sum_ms', 'compute_cpu_sum_ms',
           'max_dea_cpu_ms', 'max_block_arrival_ms', 'extra_R',
           'extra_after_trigger', 'removed_R', 'update_deliveries')


def write_csv(path, rows):
    if not rows:
        return
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def summarize(trials):
    groups = {}
    for t in trials:
        groups.setdefault((t['domains'], t['condition']), []).append(t)
    out = []
    for (d, c), group in sorted(groups.items()):
        valid = [t for t in group if t.get('status') == 'PASS']
        row = dict(domains=d, condition=c, attempted=len(group), valid=len(valid),
                   failed=len(group)-len(valid))
        for k in METRICS:
            values = [t[k] for t in valid]
            if values:
                row[k+'_mean'] = statistics.mean(values)
                row[k+'_std'] = statistics.stdev(values) if len(values)>1 else ''
                row[k+'_max'] = max(values)
        out.append(row)
    return out


def execute(cmd, timeout):
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
        return p.returncode, out, err
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        os.killpg(p.pid, signal.SIGKILL)
        out, err = p.communicate()
        if isinstance(exc, KeyboardInterrupt):
            raise
        return 124, out, err+'\nTimeout; process group terminated.\n'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--domains', type=int, nargs='+', choices=[2,4,8,16], default=[2,4,8,16])
    p.add_argument('--conditions', nargs='+', choices=['baseline','sustained'], default=['baseline','sustained'])
    p.add_argument('--repeats', type=int, default=20)
    p.add_argument('--delay-us', type=int, default=1000)
    p.add_argument('--rate', type=int, default=40, help='Total offered requests/s (half IDL, half CDA)')
    p.add_argument('--lead-ms', type=int, default=200)
    p.add_argument('--timeout', type=int, default=120)
    p.add_argument('--output', type=Path, required=True)
    a=p.parse_args()
    if (a.repeats<1 or not 0<=a.delay_us<=100000 or not 2<=a.rate<=200
        or a.rate%2 or not 100<=a.lead_ms<=1000 or a.timeout<1
        or len(set(a.domains))!=len(a.domains) or len(set(a.conditions))!=len(a.conditions)):
        p.error('Invalid configuration')
    if not BIN.is_file():
        p.error(f'Missing {BIN}; build it first')
    if a.output.exists() and any(a.output.iterdir()):
        p.error('Output directory is not empty; use a new directory')
    size=subprocess.check_output([str(BIN),'--message-size'],text=True).strip()
    if size!='rev_update_payload_bytes=210':
        p.error(f'Unexpected update encoding: {size}')
    a.output.mkdir(parents=True,exist_ok=True)
    config=vars(a).copy(); config['output']=str(a.output);config.update(
        initial_R=32, registered_pseudonyms=256, transport='TCP loopback / TCP_NODELAY',
        update_payload_bytes=210, workers_per_domain='1 DEA + 1 GCS',
        delay_model='application message send delay; one delay per fanout dispatch, one per ACK',
        cpu_count=os.cpu_count(), platform=platform.platform(), python=platform.python_version(),
        clock='CLOCK_MONOTONIC (elapsed); CLOCK_THREAD_CPUTIME_ID (computation)',
        load_model='two independently paced flows, one outstanding request per flow; skipped slots logged')
    (a.output/'config.json').write_text(json.dumps(config,indent=2)+'\n')
    trials=[];domain_rows=[];load_rows=[]
    # Alternate the order of the two conditions between repetitions to reduce drift bias.
    for rep in range(1,a.repeats+1):
        for d in a.domains:
            for condition in (a.conditions if rep%2 else list(reversed(a.conditions))):
                name=f'D{d:02d}_{condition}_r{rep:02d}'
                cmd=[str(BIN),str(d),condition,str(a.delay_us),str(a.rate),str(a.lead_ms)]
                rc,out,err=execute(cmd,a.timeout)
                (a.output/(name+'.stdout.jsonl')).write_text(out)
                (a.output/(name+'.stderr.log')).write_text(err)
                meta=dict(domains=d,condition=condition,repeat=rep,run=name)
                trial=dict(meta,status='FAIL',exit_code=rc)
                try:
                    rows=[json.loads(line) for line in out.splitlines() if line.strip()]
                    t=[x for x in rows if x['kind']=='trial'];ds=[x for x in rows if x['kind']=='domain'];ls=[x for x in rows if x['kind']=='load']
                    if len(t)!=1 or len(ds)!=d or len(ls)!=(2 if condition=='sustained' else 0):
                        raise ValueError('Missing or duplicate records')
                    v=t[0];trial.update({k:x for k,x in v.items() if k!='kind'})
                    domain_rows.extend(dict(meta,**{k:x for k,x in z.items() if k!='kind'}) for z in ds)
                    load_rows.extend(dict(meta,**{k:x for k,x in z.items() if k!='kind'}) for z in ls)
                    if (v['domains']!=d or v['condition']!=condition or v['initial_R']!=32
                        or v['removed_R']!=32+v['extra_R'] or v['update_deliveries']!=d*v['removed_R']
                        or v['post_denials']!=d*d or sum(z['removed_R'] for z in ds)!=v['removed_R']
                        or sorted(z['issuer'] for z in ds)!=list(range(1,d+1))
                        or sum(z['extra_after_trigger'] for z in ds)!=v['extra_after_trigger']):
                        raise ValueError('Inconsistent completion records')
                    if condition=='baseline' and v['extra_R']!=0:
                        raise ValueError('Unexpected baseline extra grants')
                    if rc==0 and v['valid']==1:
                        trial['status']='PASS'
                except (KeyError,TypeError,ValueError) as exc:
                    trial['error']=str(exc)
                trials.append(trial)
                write_csv(a.output/'trials.csv',trials);write_csv(a.output/'domains.csv',domain_rows);write_csv(a.output/'load.csv',load_rows)
                write_csv(a.output/'summary.csv',summarize(trials))
                if trial['status']=='PASS':
                    print(f"[{name}] PASS total={trial['total_ms']:.3f} ms; sync={trial['sync_span_ms']:.3f} ms; removed={trial['removed_R']} (extra={trial['extra_R']}, after trigger={trial['extra_after_trigger']})",flush=True)
                else:
                    print(f'[{name}] FAIL rc={rc}; see raw logs',flush=True)
    n=sum(t['status']=='PASS' for t in trials)
    print(f'COMPLETE: {n}/{len(trials)} valid trials; {a.output.resolve()}')
    return 0 if n==len(trials) else 1

if __name__=='__main__':
    sys.exit(main())
