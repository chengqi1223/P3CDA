#!/usr/bin/env python3
"""Validate native computation samples and produce publication-ready CSV tables."""
import argparse
import csv
import math
import statistics
from collections import defaultdict
from pathlib import Path

FIELDS = ('phase', 'variant', 'N', 'B', 'proof_nodes', 'trial', 'role', 'step', 'time_ms', 'chunk')
# phase, variant, role, step names, B (0 = N/A, -1 = N)
SPEC = (
    ('initialization', 'one_domain', 'TA', ('setup',), 0),
    ('initialization', 'one_domain', 'DEA', ('dea_init',), 0),
    ('initialization', 'one_domain', 'TA_GCS', ('gcs_register',), 0),
    ('registration', 'full', 'Drone', ('drone_prepare', 'drone_finish'), 0),
    ('registration', 'full', 'TA', ('ta_register',), 0),
    ('idl', 'single', 'Drone', ('idl_request', 'idl_finish'), 1),
    ('idl', 'single', 'DEA', ('idl_authorize',), 1),
    ('idl', 'full_batch', 'Drone', ('idl_request', 'idl_finish'), -1),
    ('idl', 'full_batch', 'DEA', ('idl_authorize',), -1),
    ('cda', 'single', 'Drone', ('cda_request', 'cda_finish'), 1),
    ('cda', 'single', 'GCS', ('cda_respond',), 1),
    ('tracing', 'single_report', 'TA', ('ta_trace',), 1),
    ('revocation', 'all_tokens', 'TA', ('ta_revoke',), -1),
    ('revocation', 'all_tokens', 'DEA', ('dea_revoke_all',), -1),
    ('revocation', 'all_tokens', 'GCS', ('apply_all_updates',), -1),
    ('witness_update', 'all_tokens', 'Drone', ('update_all_witnesses', 'commit_all_views'), -1),
    ('expiration', 'full', 'Drone', ('drone_expire',), 0),
    ('pseudonym_update', 'full', 'Drone', ('drone_update_prepare', 'drone_update_finish'), 0),
    ('pseudonym_update', 'full', 'TA', ('ta_update',), 0),
)

def expected_proof(n, b):
    # Boundary proof for range starting at zero; same padding as merkle.c.
    base = 1 << (n - 1).bit_length()
    left, right, k = base, base + b - 1, 0
    while True:
        if left & 1:
            left -= 1
            k += 1
        if not right & 1:
            right += 1
            k += 1
        if left == 2 and right == 3:
            return k
        left //= 2
        right //= 2

def expected(sizes, repeats, drone):
    keys = set()
    for n in sizes:
        for phase, variant, role, steps, b_spec in SPEC:
            if (role == 'Drone') != drone:
                continue
            b = n if b_spec == -1 else b_spec
            proof = expected_proof(n, b) if phase == 'idl' else -1
            for trial in range(1, repeats + 1):
                for step in steps:
                    keys.add((phase, variant, n, b, proof, trial, role, step))
    return keys

def read_samples(path, keys, chunk):
    result = {}
    with path.open(newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        if tuple(reader.fieldnames or ()) != FIELDS:
            raise ValueError(f'{path}: unexpected header (keep build/progress logs out of CSV)')
        for line, row in enumerate(reader, 2):
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f'{path}:{line}: malformed row')
            k = (row['phase'], row['variant'], int(row['N']), int(row['B']),
                 int(row['proof_nodes']), int(row['trial']), row['role'], row['step'])
            v = float(row['time_ms'])
            if k not in keys or k in result or not math.isfinite(v) or v < 0 or int(row['chunk']) != chunk:
                raise ValueError(f'{path}:{line}: unexpected/duplicate sample, invalid duration or wrong CHUNK: {k}')
            result[k] = v
    missing = keys - result.keys()
    if missing:
        raise ValueError(f'{path}: {len(missing)} missing samples; example: {min(missing)}')
    return result

def stats(values):
    a = sorted(values)
    return (len(a), statistics.mean(a), statistics.median(a),
            statistics.stdev(a) if len(a) > 1 else 0.0, a[math.ceil(.95 * len(a)) - 1], a[0], a[-1])

def write(path, header, rows):
    with path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(header)
        for row in rows:
            writer.writerow([f'{v:.9f}' if isinstance(v, float) else v for v in row])

def summarize(samples, out, sizes):
    step_groups, trial_totals, role_groups = defaultdict(list), defaultdict(float), defaultdict(list)
    for (phase, variant, n, b, proof, trial, role, step), v in sorted(samples.items()):
        role_key = (phase, variant, n, b, proof, role)
        step_groups[(*role_key, step)].append(v)
        trial_totals[(*role_key, trial)] += v
    for (*key, trial), v in sorted(trial_totals.items()):
        role_groups[tuple(key)].append(v)
    common = ('phase', 'variant', 'N', 'B', 'proof_nodes', 'role')
    metric = ('samples', 'mean_ms', 'median_ms', 'std_ms', 'p95_ms', 'min_ms', 'max_ms')
    write(out/'runtime_steps.csv', (*common, 'step', *metric),
          ((*k, *stats(v)) for k, v in sorted(step_groups.items())))
    write(out/'runtime_summary.csv', (*common, *metric),
          ((*k, *stats(v)) for k, v in sorted(role_groups.items())))
    write(out/'runtime_trial_totals.csv', (*common, 'trial', 'time_ms'),
          ((*k, v) for k, v in sorted(trial_totals.items())))
    means = {k: statistics.mean(v) for k, v in role_groups.items()}
    def get(phase, variant, n, b, role):
        proof = expected_proof(n, b) if phase == 'idl' else -1
        return means[phase, variant, n, b, proof, role]
    for phase, filename in [('registration', 'registration.csv'), ('pseudonym_update', 'pseudonym_update.csv')]:
        rows = []
        for n in sizes:
            d, t = (get(phase, 'full', n, 0, r) for r in ('Drone', 'TA'))
            rows.append((n, d, t, d+t))
        write(out/filename, ('N', 'Drone_ms', 'TA_ms', 'Sum_of_role_means_ms'), rows)
    rows = []
    for n in sizes:
        cd, cg = (get('cda', 'single', n, 1, r) for r in ('Drone', 'GCS'))
        for variant, b in [('single', 1), ('full_batch', n)]:
            d, e = (get('idl', variant, n, b, r) for r in ('Drone', 'DEA'))
            rows.append((n, b, variant, expected_proof(n, b), d, e, d+e, cd, cg, cd+cg))
    write(out/'authentication.csv', ('N', 'B', 'IDL_variant', 'IDL_proof_nodes',
          'IDL_Drone_ms', 'IDL_DEA_ms', 'IDL_sum_of_role_means_ms',
          'CDA_Drone_ms', 'CDA_GCS_ms', 'CDA_sum_of_role_means_ms'), rows)
    rows = []
    for n in sizes:
        trace = get('tracing', 'single_report', n, 1, 'TA')
        mark, removal, apply = (get('revocation', 'all_tokens', n, n, r) for r in ('TA', 'DEA', 'GCS'))
        witness = get('witness_update', 'all_tokens', n, n, 'Drone')
        rows.append((n, n, n, trace, mark, removal, apply, witness, mark+removal+apply))
    write(out/'revocation.csv', ('N', 'removed_tokens', 'survivor_tokens', 'TA_trace_ms',
          'TA_mark_ms', 'DEA_remove_all_ms', 'GCS_apply_all_ms', 'Drone_recover_all_ms',
          'Revocation_ground_sum_of_role_means_ms'), rows)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ground', type=Path, required=True)
    p.add_argument('--drone', type=Path, required=True)
    p.add_argument('--output', type=Path, default=Path('results/runtime'))
    p.add_argument('--repeats', type=int, default=30)
    p.add_argument('--sizes', type=int, nargs='+', default=list(range(2, 17, 2)))
    args = p.parse_args()
    sizes = sorted(set(args.sizes))
    if args.repeats < 1 or any(n < 2 or n > 16 for n in sizes):
        p.error('require positive repeats and N in [2,16]')
    try:
        samples = read_samples(args.ground, expected(sizes, args.repeats, False), 64)
        samples.update(read_samples(args.drone, expected(sizes, args.repeats, True), 32))
        args.output.mkdir(parents=True, exist_ok=True)
        summarize(samples, args.output, sizes)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        p.exit(1, f'FAIL: {exc}\n')
    print(f'PASS: {len(samples)} native timing samples; summary CSVs in {args.output}')

if __name__ == '__main__':
    main()
