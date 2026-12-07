# P3CDA Drone

The drone application generates and retains its own identity private key, pseudonym keys, Merkle tree, authorization tokens, and pending session state. It exchanges encoded protocol messages with the ground application over TCP.

Use a native MIRACL BN254 static library matching the target architecture:

```sh
make MIRACL_DIR="$HOME/miracl-core/c"
make check MIRACL_DIR="$HOME/miracl-core/c"
./build/drone_client 169.254.227.3 public.params 101 16 4 3600
```

Arguments are ground IPv4 address, trusted public parameter file, identity, pseudonym count, batch size, and lifetime in seconds. The client connects to ground TCP 47000 for the public protocol and to local TCP 47001 for the SSH-forwarded trusted enrollment and update channel. The initial exchange performs registration, batch/single IDL, and CDA. Commands: `login <eid> <start> <count>`, `auth <eid> <index>`, `sync`, `status`, `update <N> <lifetime>`, `quit`. Indices start at zero. Update is allowed only after the existing period expires.

Provision the parameter file through an authenticated channel from the running ground server. The client keeps its state in memory. See the [deployment guide](../README.md#two-host-deployment) for the two-host setup and [`PROTOCOL.md`](PROTOCOL.md) for the cryptographic conventions.

## Offline witness recovery

Run `make check-offline MIRACL_DIR=/path/to/native/miracl/c` for the deterministic
missed-update recovery test. It is also included in `make check`. The
dedicated client supports
`build/test_offline_recovery --client <ground-ip> <bootstrap-file> <id>`.
See the [TCP recovery procedure](../README.md#missed-update-recovery).
