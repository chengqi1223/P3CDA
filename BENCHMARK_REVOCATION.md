# Multi-domain revocation benchmark

This benchmark measures elapsed revocation time across multiple issuing
domains. Its standalone executable builds the protocol library with a
private copy of the headers in `build/revocation/` and expands
`MAX_DOMAINS` from 4 to 16.

## Build and smoke test

Linux / Ubuntu, matching BN254 MIRACL Core headers and `core.a`, a C11 compiler,
POSIX threads, and Python 3 are required. Run in `P3CDA_Distributed/`:

```sh
make -C P3CDA_Ground -f benchmarks/revocation/Makefile MIRACL_DIR="$HOME/miracl-core/c"
./P3CDA_Ground/build/revocation/benchmark --message-size
python3 benchmark_revocation.py --domains 2 4 8 16 --repeats 1 \
    --delay-us 1000 --rate 40 --lead-ms 200 --output results/revocation/pilot
```

The message-size command should print `rev_update_payload_bytes=210`.
A trial passes only if all state checks,
explicit rejection probes, and the workload validity checks pass. A failed
trial is preserved and makes the Python runner return a nonzero status.

Full experiment:

```sh
python3 benchmark_revocation.py --domains 2 4 8 16 --repeats 20 \
    --delay-us 1000 --rate 40 --lead-ms 200 --output results/revocation/full
```

Do not run other benchmarks simultaneously. Use a new output directory for
any rerun. No Raspberry Pi, existing ground server, SSH tunnel, or root
privileges are needed. Ephemeral loopback ports are used. The file-descriptor
limit should be at least 1024 (`ulimit -n`). The trial timeout defaults to 120 s.

## Experimental model

Each domain has one serial DEA worker process and one serial GCS worker process.
A TA coordinator prepares the state, then forks the isolated benchmark workers.
All workers are co-located on the same Linux machine; their independent
processes model separate protocol roles, not production trust boundaries or
physically separate servers. Bootstrap and preliminary successful CDA probes
are outside the measured interval. One target identity registers 256 pseudonyms
and initially has 32 active authorizations, distributed evenly among the D
issuing DEAs (32/D each, disjoint initial pseudonym indices). All GCSs start
with the corresponding version-zero issuer states. Pseudonym expiration must
not occur in a trial. The first pseudonym lifetime is approximately 336 s.

The control and update paths use private, pre-connected TCP loopback sockets.
The TA-to-DEA block notice uses the trusted-control-channel assumption of the
original implementation; it is not a new public protocol endpoint. The
benchmark's public listeners handle only the original IDL or CDA messages.
All revoke updates use `put_rev`, `get_rev`, `dea_revoke_next`, and
`apply_update`, including signature and strict version checks. The ordinary
request handlers preserve version, time-window and protocol verification
checks. CDA includes the explicit key-confirmation exchange used by the TCP testbed.

All sockets use TCP_NODELAY. A deterministic application-level send delay of
1 ms is selected by default: one delay per fanout dispatch, one delay per ACK,
and one delay per ordinary message send. This is a controlled local TCP
scenario with a software delay, not a measured physical-link latency or a
packet-level network emulator. No artificial loss or jitter is introduced.
The default delay may be changed, but both conditions and all D values must
use the same setting in a given comparison. D issuer workers run concurrently;
within each issuer, all deletions precede dissemination and each update is sent
to every GCS before waiting for that update's ACKs. This preserves issuer
version order. Control messages are prioritized between ordinary requests, not
in the middle of a request. No global atomic transaction or crash-recovery
mechanism is implied.

- **Baseline:** no target requests after initialization.
- **Sustained:** two independently paced client flows (one IDL, one CDA) start
  200 ms before the TA trigger and continue until global completion. The total
  offered rate is 40 requests/s by default, split equally between the flows.
  Each flow has one outstanding request, with missed scheduling slots logged
  instead of bursting to catch up. The two flow schedules start 1 ms apart.
  Each IDL attempt uses a previously unused pseudonym from the reserved pool;
  CDA requests use the initial authorizations with fresh protocol randomness
  and rotate through valid foreign GCSs. IDL rotates through all DEAs.
  Realized attempts and overlaps are recorded separately. At least one request
  per flow must start before the trigger and overlap the measured interval.
  Transport/local-validation errors or exhausted spare pseudonyms invalidate a
  sustained trial; explicit server rejection is an expected outcome.

The initial state has 32 authorizations **before starting the workload**. New
successful grants before the TA trigger or between trigger and local blocking
are also removed. The exact number and number granted after the trigger are
recorded separately. Consequently the actual deletion workload may exceed 32
in the sustained condition; this is part of the scenario, not a fixed-R
computation-only comparison.

## Timing and correctness

The TA starts `CLOCK_MONOTONIC` immediately before tracing the retained
successful CDA transcript and marking the target identity revoked. It sends a
block instruction to each DEA on the trusted control path. The DEA marks the
local identity blocked before deleting all active matching authorizations.
Each signed update is sent to all D GCSs. An ACK carries the issuer ID, applied
version, resulting accumulator, and local computation time. The issuing DEA
checks the ACK content against its signed update. The TA receives a final ACK
from every DEA only after deletion and every required GCS ACK have completed.
The last TA ACK defines the global completion time. The measured elapsed time
includes tracing, deletion, scheduling, ordinary request interference, TCP,
software send delays, update verification, and ACK return. It excludes setup,
post-completion load draining, and final correctness probes.

After timing, the coordinator independently checks all D x D GCS issuer views
against the final issuer versions and accumulator bytes; then performs a fresh
IDL attempt with an unused pseudonym and the *current* version at every DEA,
and a fresh CDA attempt with an initial authorization at every foreign GCS.
All must receive explicit rejection (D + D(D-1) probes). Transport failure is
not accepted as rejection. The DEA checks the removal count against the initial
plus newly granted authorizations and verifies that no target record remains
active. A successful sustained trial also requires the client-confirmed IDL
success count to match the extra grants. This does not measure termination of
already-established sessions, delivery to offline drones, or physical flight
behavior. Those are outside the experiment's completion definition.

## Output files

- `config.json`: scenario, host/platform, timing and transport parameters.
- `trials.csv`: one row per attempted trial, PASS/FAIL, initial/extra/removed
  counts, global elapsed time and phase metrics.
- `domains.csv`: per-issuer deletion count, blocking arrival, CPU time,
  synchronization start/end, ACK return and applied versions.
- `load.csv`: both paced flows' attempted/successful/rejected requests,
  missed slots, errors, and overlap with the measured interval.
- `summary.csv`: grouped arithmetic means, sample standard deviations, maximum
  observations and valid/failed counts. Standard deviation is left blank for
  a single observation. Failed trials are retained and not silently treated
  as completed timing samples.
- Per-trial JSONL/stdout and stderr: raw records and failure diagnostics.

`total_ms` is the plotted elapsed global revocation time. `sync_span_ms` is
from the earliest issuer's dissemination-phase start to the latest issuer's
last GCS ACK, including overlapped activity and transport. `max_issuer_sync_ms`
is the maximum individual issuer's synchronization elapsed time.
`ta_cpu_ms`, `dea_cpu_sum_ms` and `gcs_cpu_sum_ms` use
`CLOCK_THREAD_CPUTIME_ID` for tracing/marking, local blocking/deletion/signing,
and verification/installing updates respectively. These CPU costs may overlap
across workers; their sum is not an additive decomposition of elapsed global
revocation time. ACK encoding and parsing, queueing and I/O are not included
in the pure computation counters. Report the maximum **observed** elapsed time
for the stated workload; this is not a universal worst-case latency guarantee.

For the two-curve figure use `summary.csv`: x = `domains`, y =
`total_ms_mean`, error bars = `total_ms_std`, grouped by `condition`. The
same table records the maximum observed time in `total_ms_max`.

## Communication analysis (separate theoretical figure)

The actual `put_rev` payload has 8+8+32+65+65+32 = 210 bytes. For R total
revoked authorizations, D recipient GCSs and U online recipient drones per
domain, under an explicitly assumed point-to-point GCS fanout, payload cost
is `R * 210 * D * (1 + U) / 1024` KiB. The application frame header (8 B),
requests, ACKs, TCP/IP headers and retransmissions are excluded. This is a
conditional dissemination model, not measured traffic or a claim that the
original pull-based client implements proactive broadcast. The latency test
measures GCS state convergence and does not include drone witness updates.
