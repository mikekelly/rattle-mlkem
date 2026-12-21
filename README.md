# rattle-mlkem

ML-KEM-768 and ML-KEM-1024, the post-quantum key-encapsulation mechanisms of
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), written in
[Rattle](https://github.com/anthropics/rattle): a Rust dialect whose programs carry
machine-checked proofs, checked by its proof assistant AnTT.

The code is ported from Microsoft SymCrypt's Lean-verified Rust (the `feature/verifiedcrypto`
branch), with a specification transliterated from SymCrypt's Lean spec and re-proved in AnTT.
SHA-3 and SHAKE come from [rattle-sha3](https://github.com/mikekelly/rattle-sha3).

**Status.** Research code. It has not been audited, and Rattle makes no claim about timing (so
constant time is not proved). The public functions are proved against the FIPS 203 twin, a
specification of FIPS 203 in AnTT that is reviewed, not proved, against the standard. Read
[the claims](docs/CLAIMS.md) before relying on it.

## At a glance

The status words are those of the [claims table](docs/CLAIMS.md#what-is-proved-and-what-is-only-tested),
which states each claim in full.

- **Proved**: memory safety, no panics, and termination. All of `mlkem` is `#[total]`;
  SampleNTT's loop is bounded as the twin's is, by 2^64 steps, a bound never met in practice.
  Every run of the test driver's executable has no undefined behavior, for any input.
- **Proved**, against the FIPS 203 twin: `generate_*` is ML-KEM.KeyGen_internal;
  `encapsulate_*` returns FIPS 203's encapsulation-key check (§7.2) and, when it passes, is
  ML-KEM.Encaps_internal; `decapsulate_*` returns the import's key checks and, when they pass,
  is ML-KEM.Decaps_internal, implicit rejection included. The decapsulation-key checks are
  FIPS 203's hash check (§7.3) and, as in SymCrypt, the modulus check on the key's ŝ and t̂,
  so they accept fewer keys than FIPS 203's. Below them, K-PKE's three algorithms, the key
  formats, the hashing wrappers (G, H, J, PRF, XOF), SampleNTT, and the kernels of
  `mlkem/src/ntt.rt` (modular arithmetic, compression and encoding, binomial sampling, the NTT
  and its inverse, multiplication, and the vector and matrix functions) are proved against
  the twin's functions, and the d = 12 decoder's error condition is FIPS 203's modulus check.
  [docs/PROOFS.md](docs/PROOFS.md) lists each contract.
- **Proved**, by `refl`: the twin gives the published answers of NIST ACVP, C2SP CCTV and
  Wycheproof in 170 theorems, under AnTT's default step limit.
- **Reviewed** line by line: the twin says what FIPS 203 says, given inputs of the right
  sizes, byte-valued randomness, and SampleNTT finishing within 2^64 steps (FIPS 203's loop
  has no bound; the twin's stops there) ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md)).
- **Tests and interoperability**: NIST ACVP, Wycheproof, C2SP CCTV, Go's `crypto/mlkem`
  accumulated test, and OpenSSL 3.5 in both directions, all on the verified driver, and all
  pass ([counts](docs/CLAIMS.md#the-tests)).
- **Constant time**: not proved. The port keeps SymCrypt's branch-free code on secret data;
  [what was and was not checked](docs/CLAIMS.md#constant-time) is listed.

## Quick start

You need an x86-64 Linux host with AVX2, and Rattle's compiler built from source (Rattle
publishes no binaries; its build takes hours):

1. Clone [anthropics/rattle](https://github.com/anthropics/rattle) next to this repository,
   as `../rattle`, and check out commit `3237c1496`.
2. Build it as its README says (`./bootstrap.sh` in `../rattle/rattle`). The build is
   reproducible, so `../rattle/rattle/build/rattle` should have SHA-256
   `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //fips203 //fips203/kats //mlkem //cli:mlkemcli   # exit 0: the proofs check, and the driver has its verdict
python3 -I tests/vectors.py bazel-bin/cli/mlkemcli             # add --million for Go's 1,000,000-test hash
python3 -I tests/openssl.py bazel-bin/cli/mlkemcli 25 1        # needs OpenSSL 3.5 or later
```

A proof that fails stops the build, so a build that exits 0 is the check. Each test script prints one line per suite (`<suite>: N of N driver checks passed`, or
`... interoperability checks with OpenSSL <version> passed`) and exits 0.
[docs/REPRODUCING.md](docs/REPRODUCING.md) has the full steps.

## Using it

The API is deterministic: the caller supplies the randomness (FIPS 203's `_internal`
functions, with the input checks of §7).

```rust
generate_768(seed: &[u8; 64], ek: &mut [u8; 1184], dk: &mut [u8; 2400])          // seed = d ‖ z
encapsulate_768(ek: &[u8; 1184], m: &[u8; 32], ct: &mut [u8; 1088], secret: &mut [u8; 32]) -> bool
decapsulate_768(dk: &[u8; 2400], ct: &[u8; 1088], secret: &mut [u8; 32]) -> bool
// and generate_1024, encapsulate_1024, decapsulate_1024, with ek 1568, dk 3168 and ct 1568 bytes
```

`encapsulate_*` returns false if `ek` fails FIPS 203's modulus check (§7.2). `decapsulate_*`
returns false if `dk` fails the hash check (§7.3), and also, like SymCrypt, if `s` or `t` in
`dk` holds a coefficient that is not below q, which narrows the keys it accepts beyond FIPS
203's checks; otherwise it returns true, with implicit rejection on a bad ciphertext (so true
does not mean that the ciphertext was genuine).

These are deterministic primitives: FIPS 203's internal interfaces, with the input checks of
§7. FIPS 203 §3.3 puts the generation of randomness inside the cryptographic module, and says
that applications should not use the internal interfaces directly except for testing; it
also requires intermediate values to be destroyed. So this library is a component for
building a module (which must draw fresh randomness from an approved generator and wipe
intermediates), not a module itself. This repository does not establish FIPS module
compliance or validation.

## Layout

| Path | Contents |
|---|---|
| `fips203/specs/Fips203.antt` | The twin: FIPS 203 in AnTT |
| `fips203/kats/` | Known-answer tests as theorems about the twin (generated by `tools/antt_kats_203.py`) |
| `mlkem/` | The port: `src/` (from SymCrypt's `mlkem.rs`, `ntt.rs`, `key.rs`, `hash.rs`, `workflow.rs` and `common.rs`) and `proofs/` |
| `cli/` | The test driver: a proved program, whose verdict covers the executable that the tests run |
| `tests/` | The vector and OpenSSL tests |
| `testdata/` | NIST ACVP, Wycheproof and CCTV vectors, with their sources and hashes in `testdata/SOURCES.md` |
| `tools/` | The KAT generator and its CCTV reader, and the planted-bug script |
| `docs/` | The claims in full (`CLAIMS.md`), the review of the twin against FIPS 203 (`SPEC-REVIEW.md`), the functional contracts and how they are proved (`PROOFS.md`), the changes from SymCrypt's Rust (`PORTING.md`), and how to build and test (`REPRODUCING.md`) |

## Documentation

| Document | What it holds |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | The full [claims table](docs/CLAIMS.md#what-is-proved-and-what-is-only-tested); [the tests](docs/CLAIMS.md#the-tests) with their counts, the note on CCTV's draft vectors, and the planted bugs; [constant time](docs/CLAIMS.md#constant-time); and [what to trust](docs/CLAIMS.md#what-to-trust) |
| [docs/PROOFS.md](docs/PROOFS.md) | Each functional contract of the kernels, in FIPS 203's terms; the [planted bugs that the build refused](docs/PROOFS.md#checks-that-the-contracts-can-fail); and [what is not yet proved](docs/PROOFS.md#not-yet-proved) |
| [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) | The review of the twin against FIPS 203: the [known-answer theorems](docs/SPEC-REVIEW.md#evidence-beyond-the-reading) and the bugs planted in the twin, and [where it departs from the Lean text](docs/SPEC-REVIEW.md#where-it-departs-from-the-lean-text) |
| [docs/PORTING.md](docs/PORTING.md) | The changes from SymCrypt's Rust, the [instruction shape of secret-handling code](docs/PORTING.md#instruction-shape-of-secret-handling-code), and [what was not ported](docs/PORTING.md#not-ported) |
| [docs/REPRODUCING.md](docs/REPRODUCING.md) | Building Rattle's compiler, building and testing this repository, and regenerating the known-answer tests |
| [testdata/SOURCES.md](testdata/SOURCES.md) | Where each test vector came from, with commits and hashes ([testdata/cctv/PROVENANCE.md](testdata/cctv/PROVENANCE.md) for CCTV's) |

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of these repositories,
  with how they fit together.
- [rattle-sha3](https://github.com/mikekelly/rattle-sha3): SHA-3 and SHAKE, and the FIPS 202
  twin that this repository's specification builds on. Bazel fetches it at the commit pinned in
  `MODULE.bazel`.
- [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768) and
  [rattle-secp384r1mlkem1024](https://github.com/mikekelly/rattle-secp384r1mlkem1024): the
  hybrid key exchanges that use ML-KEM-768 and ML-KEM-1024 from here.

## License

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence. [NOTICE](NOTICE) lists the sources.

- Files ported from SymCrypt keep SymCrypt's MIT licence, and say so in their headers: the
  files of `mlkem/src/`, and in substance `fips203/specs/Fips203.antt`, which transliterates
  SymCrypt's Lean specification. The licence text is in
  [third_party/symcrypt/LICENSE.txt](third_party/symcrypt/LICENSE.txt).
- `MODULE.bazel` and `.bazelrc` copy some of Rattle's settings, and those keep Rattle's
  Apache-2.0 licence ([third_party/rattle/LICENSE.txt](third_party/rattle/LICENSE.txt)).
- The test vectors keep their own terms: NIST's ACVP files come with NIST's notice
  ([third_party/acvp/NOTICE.txt](third_party/acvp/NOTICE.txt)), Wycheproof's are Apache-2.0
  ([third_party/wycheproof/LICENSE](third_party/wycheproof/LICENSE)), and CCTV's are CC0 1.0.
  `tests/vectors.py` quotes three hashes from Go's tests (BSD 3-Clause).
