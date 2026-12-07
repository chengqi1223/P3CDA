# Concurrent DEA and GCS service benchmark

This benchmark measures DEA authorization and GCS authentication under closed-loop TCP load. The server and load generator run as separate processes on one Linux host.

## Build and run

From the project root on the Ubuntu VM:

```sh
make -C P3CDA_Ground -f benchmarks/concurrency/Makefile MIRACL_DIR="$HOME/miracl-core/c"
python3 benchmark_concurrency.py --modes dea1 dea4 gcs --concurrency 1 8 --seconds 3 --warmup 1 --repeats 1 --pool 128 --output results/concurrency/smoke
```

The pilot run comprises six short trials with a reduced identity pool. Confirm that all trials finish and inspect their request outcomes before running the full sweep. The driver starts a fresh server for each trial on loopback ports 47100 (public) and 47101 (enrollment). Override those endpoints with `--public-port` and `--enroll-port` if needed. Run the measurements on an otherwise idle host.

```sh
python3 benchmark_concurrency.py \
  --modes dea1 dea4 gcs \
  --concurrency 1 8 16 32 64 128 256 \
  --seconds 30 --warmup 5 --repeats 5 --pool 2048 --tcp-nodelay 1 \
  --output results/concurrency/full
```

The full sweep contains 105 trials. Use a new or empty `--output` directory. `--pool` sets the number of DEA identities prepared for each DEA trial (up to 2048), with 16 distinct pseudonyms per identity. A fast host may require a larger pool for the pilot. If the pool is exhausted, the driver marks the sweep incomplete. When a shorter window is needed, rerun all compared configurations with that duration and a common TCP setting.

Optional CPU affinity on Linux: examine `taskset -pc $$` and `lscpu` first. If at least two CPUs are available, assign the server and load processes disjoint CPU lists using `--server-cpus` and `--load-cpus` (for example, `--server-cpus 0 --load-cpus 1` only if those CPU IDs are available). Keep the assignment fixed for the entire comparison. The default run does not pin processes. The driver records affinity settings and system information in `config.json`.

## Workloads and implementation

- DEA (`dea1`): one pseudonym per authorization request (B=1).
- DEA (`dea4`): four pseudonyms per authorization request (B=4).
- GCS (`gcs`): one CDA session per request, using an existing valid authorization, fresh randomness, and the prototype's explicit test-only key confirmation.

All modes use N=16 registered pseudonyms per identity. The load process creates C worker threads; each has at most one outstanding request. It prepares credentials and warms up before measuring. DEA workers consume disjoint, previously unused pseudonyms; a potentially committed authorization is never reissued after a failed response. DEA workers rotate to another pre-registered identity after consuming its pseudonyms. Thus C is the number of concurrent logical load workers, not the total number of registered identities. GCS workers keep one identity each. Each run starts with a fresh server and independent protocol parameters. Warm-up requests are not counted and are drained before measurement; their state remains in the server.

The benchmark server reuses the original `app/main.c` request handler (`serve`), the original wire format, and the original cryptographic implementation. It has one serial service worker, as in the baseline. The standalone Makefile copies headers into `build/concurrency/include` and changes only MAX_DRONES (32 to 2048) and MAX_AUTH (1024 to 32768) in that private copy; the requested listen backlog is 1024 instead of 16. The normal build is unchanged. All corresponding modules are rebuilt together for the benchmark ABI. The original replay cache size (4096), timestamp window (5 s), socket timeouts, signature checks, duplicate authorization checks, and key confirmation are preserved. The benchmark wrapper suppresses per-request server logging. By default, the benchmark enables TCP_NODELAY on accepted server sockets and measured load connections (not the original application or the load client's untimed credential preparation connections). This avoids potential Nagle/delayed-ACK interactions with the existing split frame writes. Compare `--tcp-nodelay 0` and `--tcp-nodelay 1` under otherwise identical conditions to determine its actual effect. The selected setting is recorded in config.json and the server startup line; a socket-option failure invalidates the trial. No protocol message, security check, or key confirmation is removed. The original linear scans over records, including the enlarged authorization table, remain in the timed path. There are no revocations or malicious requests during the measured workload.

The supplied Python driver runs both server and load on the same Ubuntu VM, using separate processes and real TCP loopback sockets. This is an implementation-specific single-server capacity test, not an air-interface or multi-host deployment experiment. Client computation and CPU scheduling can constrain observed throughput; record the VM CPU allocation, affinity, and utilization. No claim of multi-threaded server scalability is implied. The original CDA implementation includes an extra harness-only confirmation exchange; the result is a full implemented-session latency, not a manuscript-only cryptographic latency.

## Measurement definitions

For a measurement window of T seconds, a worker prepares and encodes a fresh request before its latency timer starts. The timer starts immediately before opening the TCP connection and stops after the response has been decoded and verified (and the explicit confirmation exchange for CDA) and the socket is closed. It includes TCP setup, transmission, queueing, server processing and client response verification, but excludes request generation and credential preparation. Request-generation time is recorded separately. No artificial sleeps or bypasses are inserted in the measured request path. `CLOCK_MONOTONIC` is used for latency.

- Request throughput = number of successful measured requests completed inside the window / T. GCS units are completed sessions per second.
- DEA pseudonym throughput = B times successful authorization requests completed inside the window / T. This is the primary DEA comparison metric; both modes also retain request throughput.
- P95 = nearest-rank 95th percentile of successful request completion latencies in each trial, including successful in-flight requests drained after the window. P50 and mean use the same population. The script reports the mean and sample standard deviation of trial-level P95 values, not a pooled percentile.
- Success rate = successful requests / all measured requests started inside the window, after draining in-flight requests. Failures remain in the denominator. Successes after the window are not added to throughput. Latency is undefined for a trial with no successes; it is left blank, not zero.
- CPU usage is estimated from process CPU-time deltas during the measured window plus drain. Server CPU percentage uses one logical CPU as 100%; load CPU is expressed in CPU equivalents.

`server_rejected` is an explicit W_ERROR from the original server. It does not identify a precise rejection reason (for example, stale timestamp versus replay cache exhaustion). `client_verification_failure`, `confirmation_failure`, `transport_failure`, `connect_failure`, and `socket_timeout` retain their respective observed outcomes. Connection failures include connection setup errors and connect timeouts; some other socket errors may be classified as transport failures. Local preparation, resource allocation, worker startup, credential exhaustion, or server failures invalidate a trial. A successful benchmark process exit means all outcomes were recorded, not necessarily that every request succeeded.

## Output

Each run creates `config.json`, `trials.csv` (per trial), `summary.csv` (mean/std across repetitions), and one directory per trial containing `requests.csv`, `trial_summary.csv`, `load.log`, and `server_startup.log`. An interrupted or invalid run retains completed trial results and writes `INCOMPLETE.txt`. Treat incomplete sweeps as incomplete evidence.

For the DEA figure, use the `mode=dea` rows of `summary.csv` grouped by batch size (B=1 or B=4). Plot `concurrency` against `pseudonym_throughput_per_s_mean` and `p95_latency_ms_mean`. The latency unit is milliseconds per request. For the GCS figure, use the `mode=gcs` rows, `request_throughput_per_s_mean`, and `p95_latency_ms_mean`. The same table reports `success_rate_pct_mean` and outcomes by failure category.
