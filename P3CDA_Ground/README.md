# P3CDA Ground

The ground application hosts the TA, two issuing DEAs (domains 1 and 2) and GCS 301 (domain 3). All ground-side secrets remain in the server process. Drone messages are received through the versioned TCP transport.

```sh
make MIRACL_DIR="$HOME/miracl-core/c"
make check MIRACL_DIR="$HOME/miracl-core/c"
./build/ground_server 169.254.227.3 public.params
```

TCP 47000 binds to the supplied IPv4 address. TCP 47001 binds to loopback for trusted enrollment and pseudonym updates. Distribute `public.params` and establish the SSH enrollment tunnel as described in the [deployment guide](../README.md#two-host-deployment). The console supports `status`, `revoke <session-number>`, and `quit`. Restarting generates new parameters and discards existing state.

[`PROTOCOL.md`](PROTOCOL.md) documents the core protocol and cryptographic conventions. The server processes one connection at a time and retains state in memory. The benchmark executables and drivers are listed in the [experiment guide](../README.md#reproducing-the-experiments).

## Offline witness recovery

Run `make check-offline MIRACL_DIR=/path/to/native/miracl/c` for the deterministic
missed-update recovery test. It is also included in `make check`. The
[TCP recovery procedure](../README.md#missed-update-recovery) uses this
project's ground server with the dedicated test client from the drone project.
