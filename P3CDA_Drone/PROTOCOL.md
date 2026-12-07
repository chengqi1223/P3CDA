# P3CDA

**Privacy-Preserving and Provably Secure Cross-Domain Authentication Scheme for Internet of Drones**

This repository contains the C implementation of P3CDA (Sections V-B–V-G), using [MIRACL Core](https://github.com/miracl/core), the BN254 curve, and SHA-256. It includes the cryptographic modules, protocol interfaces, and functional tests for the Trusted Authority (TA), Domain Enrollment Authorities (DEAs), Ground Control Stations (GCSs), and drones.

## Build and run

### Dependencies

- C11 compiler (GCC) and GNU Make
- MIRACL Core configured for BN254, with generated headers and `core.a`
- Linux userspace (`/dev/urandom` for CSPRNG seeding)

Configure MIRACL Core for the target architecture using `config64.py` or `config32.py` and select BN254. The generated headers and static library must belong to the same build. No OpenSSL dependency is required.

From the repository root, specify the directory containing the MIRACL headers and library:

```sh
make MIRACL_DIR="$HOME/c"
make check MIRACL_DIR="$HOME/c"
```

`make` builds the role-specific application and `build/libp3cda.a`; `make check` also builds the test executables. `make check` runs the module tests and the complete protocol with configurations `(N, B) = (16, 4)` and `(6, 2)`, where `N` is the number of pseudonyms and `B` is the batch login size.

To use a different MIRACL installation, set `MIRACL_DIR` to its path. If the static library is stored separately, set `MIRACL_LIB` as well. Run `make clean` before changing architectures or MIRACL configurations.

### Functional tests

```sh
./build/test_modules
./build/test_p3cda 16 4
./build/test_p3cda 6 2
```

The protocol test accepts `N` in `[2, 256]` and `B` in `[1, min(N, 16)]`. The defaults are 16 and 4. The tests use a controlled logical clock for validity and replay checks; they do not perform performance measurements. A nonzero exit status indicates a failed check or invalid configuration.

The protocol test reports the selected parameters, Merkle proof node counts, session key agreement, traced identity, revocation counts, accumulator versions, and root-preserving pseudonym updates. Identity values are synthetic test identifiers. Private keys, session key values, and secret randomness are not printed.

### Linking the protocol library

Include `p3cda.h` in the application and link both static libraries in the following order:

```sh
gcc -O2 -std=c11 -Iinclude -I"$HOME/c" application.c \
    build/libp3cda.a "$HOME/c/core.a" -o application
```

To build only the protocol library:

```sh
make build/libp3cda.a MIRACL_DIR="$HOME/c"
```

The implementation selects `BIG_256_56` or `BIG_256_28` according to `CHUNK` in the MIRACL configuration. Rebuild both static libraries for each target architecture; an x86-64 archive cannot be reused on ARM. Bare-metal ports require a platform-specific entropy source.

## Repository layout

```text
include/             Public interfaces and data structures
  crypto.h           Cryptographic primitives and encoding
  merkle.h           Pseudonym Merkle tree and range proofs
  chameleon.h        Chameleon hash adaptation and recovery
  accumulator.h      Dynamic accumulator and membership witnesses
  p3cda.h            Protocol messages and entity states
src/                 Library implementation
  crypto.c
  merkle.c
  chameleon.c
  accumulator.c
  p3cda.c
tests/
  test_modules.c     Cryptographic module tests
  test_p3cda.c       End-to-end protocol tests
Makefile
```

The library contains no executable entry point or performance instrumentation.

## Protocol interfaces

| Phase | Section | Functions |
| --- | --- | --- |
| Initialization | V-B | `setup`, `dea_init`, `gcs_sync_initial` |
| Identity registration | V-C | `drone_prepare`, `ta_register`, `drone_finish`, `gcs_register` |
| Intra-domain login | V-D | `idl_request`, `idl_authorize`, `idl_finish` |
| Cross-domain authentication | V-E | `cda_request`, `cda_respond`, `cda_finish` |
| Identity tracing and revocation | V-F | `ta_trace`, `ta_revoke`, `dea_revoke_next`, `apply_update`, `drone_update_witnesses` |
| Pseudonym update | V-G | `drone_expire`, `dea_expire`, `drone_update_prepare`, `ta_update`, `drone_update_finish` |

`dea_sync_record` distributes registration and update records through the trusted TA–DEA channel. `pseudonym_update` combines the three update steps for local execution.

### Cryptographic modules

- **Merkle hash tree:** builds the SHA-256 nodes below the chameleon root and generates single or contiguous-range membership proofs. Verification reconstructs the two nodes immediately below the root.
- **Chameleon hash:** generates and adapts the opening parameters and reconstructs the root point. Adaptation preserves the root and the identity key material bound to it.
- **Accumulator:** initializes the accumulator, issues membership witnesses, verifies them using bilinear pairings, removes elements, and updates surviving witnesses. Insertion does not change the accumulator value.
- **Cross-domain key agreement:** derives two shared points, `K1 = psk * RB = rB * PPK` and `K2 = rA * PK_GCS = sk_GCS * RA`. The response authenticator covers both points. The session key also binds `RA`, `RB`, `T3`, and `T4`.

## Implementation conventions

The following conventions specify the representation and control-plane details needed to implement the protocol. They should be considered when comparing the code with the analytical operation counts and communication sizes in the paper.

| Item | Representation |
| --- | --- |
| Hash output | 32 bytes (SHA-256) |
| Scalar | 32 bytes, reduced modulo the BN254 subgroup order |
| G1 point | 65-byte uncompressed encoding, including the format byte |
| Identity, pseudonym identifier, timestamp | 8-byte big-endian integer or fixed-width byte string |
| Authorization token | 8-byte tracing value and a 65-byte membership witness |

1. **Pairing groups.** The paper describes a Type-I pairing. MIRACL's BN254 interface provides a Type-III pairing. The accumulator value and membership witnesses are represented in G1, and the accumulator public key `Y` is represented in G2. The membership check is `e(G2, Acc) = e(Y + x*G2, w)` using the argument order of `PAIR_BN254_ate`. The algebraic correspondence does not establish that a security reduction for the symmetric setting transfers unchanged to the asymmetric setting.
2. **Scalar arithmetic.** Scalars use `CURVE_Order_BN254`, rather than the coordinate field modulus. SHA-256 digests are reduced modulo the subgroup order when a scalar is required. Random nonzero scalars are sampled using the MIRACL CSPRNG.
3. **Hash input encoding.** Hash inputs are domain-separated and length-framed. The point encoding includes the format byte, unlike the 512-bit coordinate-only point size in the analytical model. Structures are not a specified network wire format.
4. **Mask expansion.** For XOR masks longer than 32 bytes, the implementation expands a SHA-256 seed using a domain-separated counter. The tracing value uses the first eight bytes of its dedicated digest.
5. **Merkle proofs.** Non-power-of-two trees repeat the final leaf up to the next power of two. The original leaf count is bound by the trusted registration record. A contiguous-range proof sends only the necessary boundary siblings. Its starting index is masked and authenticated by `h1`; the batch size and proof length are public.
6. **Login signature.** The single and batch verification paths use `sigma1 * G = Rs + h1 * (H(ID, Pi, hroot) * Pi + PKpub)`, consistent with the identity public key derivation.
7. **Control messages.** Revocation broadcasts are authenticated with a Schnorr-type signature and strictly increasing version numbers. Pseudonym update requests are signed with the existing identity key and bind the old and new periods, leaf count, and two subtree roots. These authentication formats instantiate control-plane steps not fully specified in the paper. By default, the DEA is trusted for accumulator transitions. To enable the optional pairing check for each transition, rebuild with:

   ```sh
   make clean
   make MIRACL_DIR="$HOME/c" \
       CFLAGS='-O2 -std=c11 -Wall -Wextra -DP3_VERIFY_ACC_TRANSITION=1'
   ```

8. **Validity and replay.** The DEA indexes authorization elements by identity and removes expired records. Expired tokens are rejected by timestamp checks. Duplicate authorization elements in an issuing domain are rejected. The GCS uses a bounded replay cache. Revoked TA records are retained as tombstones to prevent re-registration.

ECDSA, Ed25519, and AES are not required by the P3CDA protocol itself. Comparative schemes and cryptographic microbenchmarks are outside this repository's scope.

## Test coverage and scope

The module tests cover the SHA-256 known-answer vector, point encoding, control signatures, chameleon hash recovery and adaptation, accumulator membership, deletion, and witness updates. The end-to-end test exercises two drones, two issuing domains, and one target GCS in a third domain. It checks registration, single and batch login, two-component key agreement, tampered and replayed requests, identity tracing, full authorization revocation in both issuing domains, witness updates, expiration, and root-preserving pseudonym replacement. Merkle tests include non-power-of-two leaf counts up to 256.

The core functional tests use in-process entities and fixed-capacity state. The distributed applications are documented in README.md; the core library itself is transport-independent. Persistent storage, concurrency and recovery after interrupted updates are not implemented. The TA's decision to revoke an identity assumes that an external administrative process has accepted the misbehavior evidence; the tracing interface checks the authentication request against the current accumulator, not historical versions or physical behavior. Callers must clear pending session state on failure, timeout, or cancellation. Expiration erases the stored pseudonym secrets but does not guarantee erasure of all compiler-generated copies. Functional tests are not a security proof or a production security audit.

The protocol core has been exercised with MIRACL Core on an Ubuntu virtual machine. Run `make check` on each target environment to verify the local build and functional behavior.

## Reference

Chengqi Hou, Beibei Li, Ziqing Zhu, Yang You, and Licheng Wang. *P3CDA: Privacy-Preserving and Provably Secure Cross Domain Authentication Scheme for Internet of Drones*.
