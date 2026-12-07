# P³CDA: Distributed C Implementation

This repository accompanies *P³CDA: Privacy-Preserving and Provably Secure Cross Domain Authentication Scheme for Internet of Drones*. It contains independently buildable ground and drone applications, functional tests, and benchmark drivers for native protocol runtime, concurrent request handling, and multi-domain revocation. The implementation uses C11, MIRACL Core with BN254, and SHA-256. [Paper (arXiv:2607.12288)](https://arxiv.org/abs/2607.12288)

## Repository layout

| Path | Contents |
| --- | --- |
| [`P3CDA_Ground/`](P3CDA_Ground/) | Trusted authority (TA), two issuing domain enrollment authorities (DEAs), and one ground control station (GCS). Includes the ground runtime, concurrency, and revocation benchmarks. |
| [`P3CDA_Drone/`](P3CDA_Drone/) | Drone client, native runtime benchmark, and TCP recovery test client. |
| [`smoke_test.py`](smoke_test.py) | Loopback enrollment, authorization, authentication, and revocation test. |
| [`test_offline_recovery.py`](test_offline_recovery.py) | Missed-update recovery test over TCP, with local and remote client modes. |
| [`P3CDA.pv`](P3CDA.pv) | ProVerif model for symbolic secrecy and authentication checks. |

Both projects contain the protocol library and wire codec so they can be built on their target hosts. See [`PROTOCOL.md`](P3CDA_Ground/PROTOCOL.md) for the algebraic conventions, including the Type-III accumulator mapping and SHA-256 mask expansion.

## Requirements and local verification

Use Linux with GCC, GNU Make, and Python 3. The Python drivers use the standard library. The two-host procedure also requires OpenSSH. Build the BN254 configuration of MIRACL Core separately on each host. The following example prepares the 64-bit build in `$HOME/miracl-core/c`. [MIRACL Core C build instructions](https://github.com/miracl/core/blob/master/c/readme.md#installation-and-testing)

```sh
git clone https://github.com/miracl/core.git "$HOME/miracl-core"
cd "$HOME/miracl-core/c"
python3 config64.py
```

Select **BN254** from the menu, then enter `0` to finish. On a Raspberry Pi with a 32-bit userspace, run `python3 config32.py` in a fresh copy of the C source. Use the generated headers and `core.a` from the same build. The runtime experiment uses a 64-bit ground build and a 32-bit drone build. Record the MIRACL Core revision and compiler version for each host when collecting measurements.

Return to the repository root to build both applications and run the existing tests on one Linux host:

```sh
make -C P3CDA_Ground check MIRACL_DIR="$HOME/miracl-core/c"
make -C P3CDA_Drone check MIRACL_DIR="$HOME/miracl-core/c"
python3 smoke_test.py
python3 test_offline_recovery.py
```

Set `MIRACL_DIR` to the directory containing your generated headers and `core.a`. Set `MIRACL_LIB` if the archive is stored separately. Run `make clean` in the relevant project before switching library configurations or architectures. The `check` target runs module, wire-format, protocol, and deterministic recovery tests. Run the two TCP tests sequentially with ports 47000 and 47001 free. Each driver starts a ground server and two independent client processes using a temporary parameter file.

## Two-host deployment

| Host | Roles | Example IPv4 address | MIRACL configuration |
| --- | --- | --- | --- |
| Ubuntu VM | TA, DEA 1, DEA 2, GCS 301 (domain 3) | `169.254.227.3` | BN254, `config64.py` |
| Raspberry Pi 3B | Drone clients | `169.254.227.1` | BN254, `config32.py` with a 32-bit OS |

Substitute the addresses and SSH account for your testbed. Synchronize both host clocks before running the protocol. Timestamp validation accepts messages up to five seconds old and rejects timestamps in the future. The public protocol uses TCP 47000 on the VM. Enrollment and identity-bearing pseudonym updates use the VM's loopback listener on TCP 47001.

### Ground server

On the VM, from the repository root:

```sh
make -C P3CDA_Ground MIRACL_DIR="$HOME/miracl-core/c"
cd P3CDA_Ground
./build/ground_server 169.254.227.3 public.params
```

Keep the server running. It creates a fresh `public.params` containing the TA public key, the two issuers' initial public states, and the GCS identifier. The client uses this file as its trust anchor. Distribute it over authenticated SSH with verified host keys. Each server restart generates fresh keys and discards the previous state, so clients must enroll again with the new file.

### Enrollment channel and drone client

In a separate VM terminal, from the repository root:

```sh
scp -r P3CDA_Drone pi@169.254.227.1:~/
scp P3CDA_Ground/public.params pi@169.254.227.1:~/P3CDA_Drone/
ssh -N -o ExitOnForwardFailure=yes \
    -R 127.0.0.1:47001:127.0.0.1:47001 pi@169.254.227.1
```

Use a source checkout for the transfer and compile on the Pi. The reverse forward maps the Pi's loopback port 47001 to the VM's loopback enrollment listener. Keep the SSH connection open and configure the Pi's SSH server to permit remote TCP forwarding. The Pi must also be able to reach TCP 47000 on the VM directly. The testbed operator controls admission through the enrollment channel.

On the Pi:

```sh
cd ~/P3CDA_Drone
make check MIRACL_DIR="$HOME/miracl-core/c"
./build/drone_client 169.254.227.3 public.params 101 16 4 3600
```

After the parameter file, the arguments are the positive numeric identity, pseudonym count `N`, batch size `B`, and validity period in seconds. The defaults are `101 16 4 3600`. The client accepts `2 ≤ N ≤ 256`, `1 ≤ B ≤ 16` with `B < N`, and a validity period greater than `N` and at most 86400 seconds. At startup the client enrolls, requests intra-domain login (IDL) for `B` pseudonyms from DEA 1 and one pseudonym at index `B` from DEA 2, and attempts cross-domain authentication (CDA) with GCS 301 through each issuer. Check that both sessions report successful key confirmation. Allow enough pseudonym lifetime for the initial exchanges to complete.

### Interactive operations and revocation

For the default startup configuration, the drone console accepts the following commands:

```text
login 1 6 2
login 2 8 1
auth 1 6
sync
status
update 17 3600
quit
```

`login <eid> <start> <count>` requests authorization for a contiguous range of unexpired, unused pseudonyms. `auth <eid> <index>` selects an authorized pseudonym. Indices are zero-based. Reusing a pseudonym in a functional test makes those sessions linkable. The `update` command requires expiry of the current validity period. It preserves the chameleon root and long-term identity key. Obtain fresh authorization tokens before authenticating with the replacement pseudonyms.

The ground console accepts `status`, `revoke <session-number>`, and `quit`. To exercise revocation, start a second drone process in another Pi terminal using the same parameter file:

```sh
cd ~/P3CDA_Drone
./build/drone_client 169.254.227.3 public.params 102 16 4 3600
```

Enter `revoke` with the actual session number printed for a successful authentication of the first drone. This command represents operator approval of the report. The TA traces that retained request against the current accumulator. The issuers remove the identity's recorded authorizations and produce signed, versioned updates. Run `sync` on both clients. With unexpired pseudonyms, `auth 1 0` should fail for the revoked client and succeed for the survivor, which should also succeed with `auth 2 4`. The client also synchronizes before login and authentication.

## Missed-update recovery

The deterministic case is included in `make check` and can be run by itself with `make check-offline` in either project. It evaluates two schedules of withheld updates, one per issuer and four from DEA 1 plus one from DEA 2. The test compares the same fresh CDA request against old and current accumulator states and checks the corresponding membership equations. After ordered updates, it verifies key agreement in new sessions and preservation of the surviving pseudonyms, expiry times, and token bindings. Invalid signatures, duplicate updates, and out-of-order versions must leave local state intact. Revoked and expired tokens must remain unusable after recovery.

The TCP driver leaves the survivor idle while retaining its state in memory. A fresh request with a stale witness must receive an explicit server rejection in each issuing domain. The survivor fetches signed updates through `W_SYNC`, advances its versions from `0,0` to `4,1`, and completes key confirmation for all five original authorizations without enrolling or requesting new tokens. The deterministic test isolates the stale witness as the cause of rejection. The TCP service returns the generic `W_ERROR` response for protocol errors, and the driver treats timeouts and transport errors as failures. The test assumes that the server retains the signed update history and the client retains its local state.

For the VM/Pi variant, stop any existing ground application and keep the reverse enrollment tunnel running. Build the dedicated test client on the Pi:

```sh
cd ~/P3CDA_Drone
make build/test_offline_recovery MIRACL_DIR="$HOME/miracl-core/c"
```

On the VM, build the ground server as above and launch the driver from the repository root:

```sh
python3 test_offline_recovery.py --ground-ip 169.254.227.3 \
    --pi pi@169.254.227.1
```

The driver requires SSH key authentication or an authenticated multiplexed connection. To open a multiplexed connection, run `ssh -M -S /tmp/p3-recovery -fN pi@169.254.227.1` and pass `--control-path /tmp/p3-recovery` to the driver. Use `--remote-client` to override the default `/home/pi/P3CDA_Drone/build/test_offline_recovery`. The driver provisions a temporary parameter file on the Pi and starts both test clients there.

For a manual run, start a fresh ground server and provision its parameter file on the Pi. With the enrollment tunnel open, start the test client from `~/P3CDA_Drone` in two Pi terminals, using identity 101 in the first terminal and 102 in the second:

```sh
./build/test_offline_recovery --client 169.254.227.3 public.params 101
```

Wait for both `READY` lines. Revoke the retained session of client 101 at the ground console. In the survivor's console, run `status`, `stale`, `recover`, `status`, and `verify`, one command at a time. The version change and all five surviving authorizations should match the automated test.

## Formal verification

[`P3CDA.pv`](P3CDA.pv) models registration, single-pseudonym intra-domain login, and cross-domain authentication with one TA, one issuing DEA, one GCS, and one drone role. It represents timestamps and expiry values symbolically. Three queries check the secrecy of the drone identity and the session keys derived by the two peers. Five queries check authentication correspondences over ten events.

With ProVerif 2.04 on your `PATH`, run from the repository root:

```sh
proverif P3CDA.pv
```

The verification summary reports `true` for all eight queries.

## Reproducing the experiments

| Experiment | Environment | Primary outputs |
| --- | --- | --- |
| [Computation-only runtime](BENCHMARK_RUNTIME.md) | Native execution on the VM and the Pi | Per-operation samples and per-role timing summaries |
| [Concurrent DEA and GCS service](BENCHMARK_CONCURRENCY.md) | Separate server and load processes over Linux loopback | Throughput, per-trial latency percentiles, and request outcomes |
| [Multi-domain revocation](BENCHMARK_REVOCATION.md) | One DEA and one GCS worker per domain over Linux loopback | Elapsed time through GCS convergence, phase timings, and correctness checks |

The guides give pilot and full-run commands and map the generated columns to the reported metrics. Benchmark runs generate CSV tables and logs under `results/` or a caller-supplied path. Preserve the raw observations and configuration with each result. For runtime, report the roles timed on each native host. For concurrency, report the batch size, offered concurrency, and success rate alongside throughput and latency. For revocation, report the number of issuing domains and the baseline or sustained-load condition.

## Transport and implementation scope

Frames use an eight-byte header with the ASCII marker `P3`, version 1, a one-byte type, and a four-byte big-endian payload length. Payloads are bounded at 8192 bytes. Scalars use 32 bytes, uncompressed G1 points use 65 bytes, and uncompressed G2 public points use 129 bytes. The bootstrap reader checks G2 points for canonical encoding and subgroup membership. Identifiers, timestamps, versions, and counts use unsigned 64-bit big-endian values. IDL requests carry the issuing domain and expected accumulator version. The two CDA messages are followed by two HMAC-SHA-256 confirmation frames so the separate processes can verify key agreement. The paper's CDA communication calculation covers the two protocol messages.

The reference ground server handles one connection at a time and keeps bounded state, replay entries, and revocation history in memory. Tracing requires a retained authenticated request whose witness is valid for the current accumulator. An interrupted state-changing request may require a coordinated restart if the server committed before the client received its reply. The concurrency and multi-domain benchmarks use dedicated executables and are documented with their workload and timing boundaries.
