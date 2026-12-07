# P3CDA computation-only runtime benchmark

This benchmark measures elapsed time spent in native protocol functions.
It links the same protocol library as the distributed applications and
runs all protocol roles within a single process.

## Experimental definition

- BN254 / SHA-256, native MIRACL Core, existing compiler flags (default `-O2`).
- Default pseudonym counts `N = 2, 4, 6, 8, 10, 12, 14, 16`, matching the
  registration plot. Each configuration uses 3 discarded warm-up trials and
  30 measured trials. All trials construct fresh protocol states and use
  fresh CSPRNG randomness; no synthetic operation times are used.
- Each trial uses one TA, one issuing DEA, one GCS in a different domain, and
  two logical drones for revocation. These are local fixtures within the
  benchmark process, not extra network processes. On the Raspberry Pi emit
  only drone measurements; on the VM emit only ground-role measurements.
- Time each native protocol function using Linux `CLOCK_MONOTONIC` immediately
  before and after the call. The reported time is elapsed computation latency
  in milliseconds, including the function's cryptography, validation, memory
  operations and internal point encoding. OS scheduling noise may affect it.
  Network I/O, SSH, wire-format serialization/deserialization, transport HMAC
  key confirmation, logging, setup for the measured phase, fixture copying,
  trusted record distribution, and external correctness assertions are not
  counted. Initialization has its own rows. No TCP server, SSH forwarding,
  wall-clock synchronization, or public parameter file is needed.
- A controlled protocol timestamp is used for correctness. It does not
  control the measurement clock. All protocol calls must succeed, session
  keys must agree, revoked authorization must be rejected, surviving tokens
  must retain the updated versions, and pseudonym replenishment must preserve
  the identity public key and root. Any failure returns nonzero. Never use
  partial CSVs from failed runs. No key material is printed.

## Timed operations

| Phase | Native role | Timed functions | Workload |
| --- | --- | --- | --- |
| Initialization | TA / DEA / TA_GCS | `setup`, `dea_init`, `gcs_register` | One issuing domain and one GCS; combined TA/GCS registration not split into two artificial roles |
| Registration | Drone | `drone_prepare` + `drone_finish` | Generate N pseudonyms, build tree and complete identity registration |
| Registration | TA | `ta_register` | One registration |
| IDL | Drone | `idl_request` + `idl_finish` | First B contiguous pseudonyms |
| IDL | DEA | `idl_authorize` | Verify request and issue B tokens |
| CDA | Drone | `cda_request` + `cda_finish` | One authorized pseudonym |
| CDA | GCS | `cda_respond` | One CDA request |
| Tracing | TA | `ta_trace` | One valid report |
| Revocation | TA | `ta_revoke` | Mark one identity revoked |
| Revocation | DEA | `dea_revoke_next` (all N removals plus terminal scan) | N active target tokens in one domain; includes signed update creation |
| Revocation | GCS | `apply_update` (N times) | Verify and apply N signed updates |
| Witness update | Drone | `drone_update_witnesses` + `apply_update` (N times each) | One survivor holding N valid tokens, receiving N removals; includes local view commit as in the distributed client |
| Expiration | Drone | `drone_expire` | N old pseudonyms, separately from replenishment |
| Pseudonym update | Drone | `drone_update_prepare` + `drone_update_finish` | Replace N old pseudonyms with N new ones |
| Pseudonym update | TA | `ta_update` | Verify and adapt the chameleon opening |

IDL has two independent branches: `single` uses `B=1` at each N, while
`full_batch` uses `B=N` (within `MAX_BATCH=16`). The single branch isolates
changes in tree size; in the full-batch branch N and B co-vary. CDA is always
one exchange and is not multiplied by N. Proof node counts reflect the actual
range starting at index zero and the library's leaf-padding convention.
Revocation is a controlled workload, not a multi-domain or worst-case
revocation-latency experiment. The witness-update workload scales both the
number of missed updates and the number of surviving tokens. It should not
be interpreted as the cost of updating a single witness. The benchmark
includes the authenticated control operations of the current implementation,
which may exceed the paper's analytical cryptographic-operation counts.

## Build and run on the VM and Raspberry Pi

From the distribution root on the VM:

```sh
mkdir -p results/runtime
make -C P3CDA_Ground -f benchmarks/Makefile MIRACL_DIR="$HOME/miracl-core/c"
# Pilot run
./P3CDA_Ground/build/benchmark_runtime ground 1 0 2 16 > /tmp/p3-ground-smoke.csv
# Full measurement:
./P3CDA_Ground/build/benchmark_runtime ground 30 3 > results/runtime/ground_raw.csv
```

Transfer the drone project to the Pi as described in the
[deployment guide](README.md#two-host-deployment). In the Pi shell:

```sh
cd ~/P3CDA_Drone
make -f benchmarks/Makefile MIRACL_DIR="$HOME/miracl-core/c"
./build/benchmark_runtime drone 1 0 2 16 > /tmp/p3-drone-smoke.csv
./build/benchmark_runtime drone 30 3 > drone_runtime_raw.csv
```

The executable syntax is `[all|ground|drone] [repeats] [warmups] [N ...]`.
Default N values are the eight listed above. Custom N values are distinct
integers in [2,16]. `all` is useful for local debugging, not for the native
cross-device figures. Progress and failures are written to stderr; stdout is
CSV only. Use the same N values, repetitions, flags, and warm-up counts on
both devices. Make sure the machines are otherwise idle; run on each native
library, not a copied ELF or `core.a`. If compiler flags or MIRACL configuration
have changed, rebuild the protocol library with `make clean` first.

Back on the VM, after both full runs have finished with `Result: PASS`:

```sh
scp pi@169.254.227.1:~/P3CDA_Drone/drone_runtime_raw.csv results/runtime/drone_raw.csv
python3 summarize_runtime.py --ground results/runtime/ground_raw.csv \
    --drone results/runtime/drone_raw.csv --output results/runtime
```

If selecting custom N or repeat counts, supply matching `--sizes` and
`--repeats` to the Python script. The summarizer rejects missing, duplicated,
invalid, unexpected, or wrong-CHUNK samples (ground=64, drone=32). Keep the
raw CSVs and the benchmark code with the results. Also record `uname -m`,
`gcc --version`, CPU model, native MIRACL version and build flags on each
machine for reproducibility.

## Output tables

Raw CSV columns: phase, variant, N, B, proof_nodes, trial, role, step, time_ms,
chunk. `B=0` and `proof_nodes=-1` indicate not applicable. For the revocation
and witness-update phases, B represents the N-token workload, not an IDL
batch. Each raw row represents one timed operation or a sum of repeated
calls within the same trial (as specified in the table above).

- `runtime_steps.csv`: sample count, mean, median, sample standard deviation,
  nearest-rank p95, minimum and maximum per function/workload.
- `runtime_trial_totals.csv`: sum of a role's relevant operations within each
  trial (not a sum of independent percentiles).
- `runtime_summary.csv`: statistics of these per-trial role totals.
- `registration.csv`: Drone and TA means versus N, for the registration plot.
- `authentication.csv`: single/batch IDL and single CDA per-role means and
  sums, for authentication plots.
- `pseudonym_update.csv`: Drone and TA means versus N.
- `revocation.csv`: tracing, all-token revocation and survivor recovery means.

The sums of native role means represent computation across participating
roles. The two IDL rows in `authentication.csv` use a shared CDA estimate
from the same trial population.
