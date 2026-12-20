# rattle-mlkem

ML-KEM-768 and ML-KEM-1024 (FIPS 203) in [Rattle](https://github.com/anthropics/rattle),
ported from Microsoft SymCrypt's Lean-verified Rust (the `feature/verifiedcrypto` branch), with
a specification transliterated from SymCrypt's Lean spec and re-proved in AnTT, Rattle's proof
assistant. SHA-3 and SHAKE come from [rattle-sha3](https://github.com/mikekelly/rattle-sha3).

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

## What is proved, and what is only tested

Each library passes Rattle's proof check and declares no axioms. A library's contracts count
once a proved program uses them (the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/mlkemcli`, is such a program: it calls every public function, and has a
verdict. Its MIR is proved with the libraries' contracts holding at every call it makes, and
its executable refines its MIR (Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md): every fair run of the
executable corresponds to a fair run of its MIR, unless the process is killed). Rattle's
[guarantee](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#what-a-verified-build-guarantees)
is that every run of the executable has no undefined behavior, for any input (it may still
abort if it runs out of a resource such as stack). That executable is the one that the tests
run; what it prints is checked by the tests.

| Claim | Status | Where |
|---|---|---|
| All of `mlkem` is `#[total]` except `SampleNTT` and its callers: no panic, every index in bounds, no overflow, every loop terminates. `SampleNTT`'s loop has no bound that is proved here (SymCrypt proves it ends from properties of Keccak), so it and its callers, the public functions among them, are `#[partial]` and `#[never_panics]`: they never panic, but their termination is not proved | **Proved** | `mlkem/src/`, `mlkem/proofs/` |
| The `debug_assert!`s of SymCrypt's portable arithmetic and workflow code hold, as a `requires`, `ensures`, loop invariant or `prove!`: every coefficient is below q (a ghost invariant of `PolyElement`), and the intermediate bounds of the reductions and accumulations (3494, 4698, 8026, 1368, and the centred binomial range [−2, 2]). Two are weaker here: where SymCrypt asserts that a PRF state is SHAKE256, the port requires SHAKE128 or SHAKE256 (its callers set SHAKE256), and SymCrypt's checks of ciphertext sizes against the parameter sets are replaced by bounds. Those stated as a `requires`, `ensures` or loop invariant are part of the theorems. A `prove!` is a hint that Rattle's generated proof must discharge where it is reached, but by Rattle's threat model ("What isn't claimed") it is no part of any theorem | **Proved** (the `prove!`s: checked, not claimed) | `mlkem/src/`, `mlkem/proofs/` |
| The driver's MIR meets the contract of every call it makes into `mlkem`, `sha3` and `keccak`, and every run of its executable, which refines that MIR, has no undefined behavior, for any input | **Proved**: the driver's verdict | `cli/` |
| The twin (FIPS 203 in AnTT, transliterated from SymCrypt's Lean spec) gives the published answers in 170 theorems: intermediate and whole-function values (KeyGen, Encaps, Decaps) from NIST ACVP (ML-KEM-768 and ML-KEM-1024), C2SP CCTV and Wycheproof, plus a few internal checks. Several theorems can come from one vector; [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) lists them | **Proved**, by `refl` (whole functions by joining proved pieces), under AnTT's default step limit | `fips203/kats/` |
| The twin's BitsToBytes and BytesToBits equal those of rattle-sha3's FIPS 202 twin on every input | **Proved** | `fips203/specs/Conversions.antt` |
| The twin says what FIPS 203 says, given inputs of the right sizes, byte-valued randomness, and SampleNTT finishing within 2^64 steps. FIPS 203's loop has no bound; the twin's stops there and returns the polynomial as it stands, where FIPS 203's Appendix B would have a bounded implementation fail. No input is known to come near it: the known answers need at most 171 of its steps | **Reviewed** line by line | [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) |
| The arithmetic, transform, multiplication, binomial-sampling, codec and linear-algebra kernels of `mlkem/src/ntt.rt` (28 functions, and the 32-bit load helper) compute the twin's functions; SampleNTT, its 16-bit load helper and the constructor of the temporaries have no functional contract: `mod_reduce`, `mod_add`, `mod_sub`, and `mont_mul` (with R⁻¹ = 169, for R = 2^16); compress-and-encode is ByteEncode_d ∘ Compress_d (ByteEncode₁₂ for d = 12); decode-and-decompress is Decompress_d ∘ ByteDecode_d, and for d = 12 it reports an error exactly when some 12-bit value of the input is not below q (that is FIPS 203's modulus check, ByteEncode₁₂(ByteDecode₁₂(B)) = B, by an equivalence that is argued in [docs/PROOFS.md](docs/PROOFS.md) and checked over all 4,096 values, but not proved here); the binomial sampler is SamplePolyCBD; the NTT is exactly the twin's NTT, and the inverse NTT is NTT⁻¹ times R; multiply-and-accumulate adds MultiplyNTTs (mod q, to an unreduced accumulator); and the vector and matrix functions are the twin's vector NTT, inner product, matrix–vector product (times R⁻¹), transpose, and vector encodings | **Proved**: contracts in `mlkem/src/ntt.rt` cite the twin. [docs/PROOFS.md](docs/PROOFS.md) lists each, with what it means in FIPS 203's terms | `mlkem/src/ntt.rt`, `mlkem/proofs/` |
| Key generation, encapsulation and decapsulation give FIPS 203's outputs, and so do SampleNTT and the SHAKE wrappers that they use | **Tested only**: these have no functional contract yet (the kernels that they are built from do) | `tests/` |

## The tests

All run on the verified driver, and all pass. The counts are driver checks (a request and its
answer); one source vector can give more than one.

| Suite | ML-KEM-768 | ML-KEM-1024 | What it covers |
|---|---|---|---|
| NIST ACVP (`tests/vectors.py`) | 80 | 80 | key generation, encapsulation, decapsulation of valid and modified ciphertexts, and the encapsulation- and decapsulation-key checks |
| Wycheproof | 736 (575 vectors) | 742 (580 vectors) | key generation from seeds; decapsulation, including `Strcmp` and `MalleableCiphertext` cases and wrong lengths; encapsulation, including `ModulusOverflow` keys and wrong lengths; semi-expanded decapsulation keys |
| C2SP CCTV | 785 | 1,045 | encapsulation keys that fail the modulus check (780 and 1,040), `strcmp` ciphertexts, "unlucky" keys whose matrix needs many XOF reads, and the intermediate-values run |
| Go's `crypto/mlkem` accumulated test | 100 and 10,000 tests (and 1,000,000 with `--million`) | — | over deterministic tests, a hash of each ek, ciphertext and secret, and of the secret from decapsulating a random ciphertext, with a check that decapsulation recovers each encapsulated secret |
| Key-import policy | 4 | 4 | a decapsulation key with one coefficient of `s`, or of `t` (with H(ek) recomputed), set to 3328 is accepted, and set to 3329 is rejected |
| OpenSSL 3.5 interoperability (`tests/openssl.py`) | 100 per seed | 100 per seed | 25 key pairs from the same seeds: equal keys; OpenSSL encapsulates, the driver decapsulates; the driver encapsulates, OpenSSL decapsulates; a tampered ciphertext gives both the same implicit-rejection secret |

**CCTV's vectors follow FIPS 203's draft.** Its README says so: they target FIPS 203 ipd,
whose key generation hashes G(d) where the final standard hashes G(d ‖ k). So the values that
key generation derives from d (its `ek` and `dk`, and its accumulated hashes) can't match a
final-standard implementation, and the tests use only the parts that the change doesn't touch.
Go's accumulated test is for the final standard, and the driver's `accumulate-without-dk`
reproduces its published hashes for 100, 10,000 and 1,000,000 tests. With G(d) put back,
the code also reproduces CCTV's hashes (see [docs/PORTING.md](docs/PORTING.md)).

**Planted bugs.** By hand during development (the patches are not in this repository):
dropping the mask in `mod_reduce`, an off-by-one loop bound in compress-and-encode, one
Montgomery twiddle constant changed by 1, a wrong source step in the binomial sampler, and the
driver without its even-length check on hex each failed the build. Twenty-six bugs that keep
the code memory-safe but break a functional contract (compress without its rounding, a swapped
NTT butterfly, NTT layers in the wrong order, a wrong γ table entry, the matrix read as (j, i),
and others) each failed the build, and so did four contracts restated wrongly (170 for R⁻¹
twice, 3330 for q, and the transpose without the transpose)
([docs/PROOFS.md](docs/PROOFS.md) has the table). Eighteen bugs planted in
the twin (a wrong ζ, Compress rounding down, swapped matrix indices, a missing domain
separator, swapped Decaps branches, and others) each failed its known answers;
[docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) has the table.

## Constant time

Rattle makes no claim about timing. The port keeps SymCrypt's branch-free code on secret data
(masks and wrapping arithmetic, a constant-time compare and copy for implicit rejection, and no
division), and [docs/PORTING.md](docs/PORTING.md) lists every place where its instructions
differ from SymCrypt's. In the optimized driver (`bazel-bin/cli/mlkemcli`, SHA-256
`db95fb84681d9908cd00d0ff9df2f7d6d98830942c1d770b4b1e19249b860e37` for us), by reading its
machine code:

- No `div` or `idiv` instruction is in ML-KEM's code (the 35 in the executable are in the heap
  allocator and runtime).
- The ciphertext comparison of decapsulation accumulates XOR differences without an early exit
  (vectorized), and the selection of the implicit-rejection secret is a mask and blend, with
  no branch on the comparison's result.

Not done: a mechanical secret-tracking check of the whole executable (for example with
Valgrind's memcheck, marking secrets as undefined). Known, and inherited from SymCrypt: the
import of a malformed decapsulation key returns early at the first coefficient of s that is
not below q. Wipes are plain stores, which an optimizer may remove.

## Layout

| Path | Contents |
|---|---|
| `fips203/specs/Fips203.antt` | The twin: FIPS 203 in AnTT |
| `fips203/kats/` | Known-answer tests as theorems about the twin (generated by `tools/antt_kats_203.py`) |
| `mlkem/` | The port: `src/` (from SymCrypt's `mlkem.rs`, `ntt.rs`, `key.rs`, `hash.rs`, `workflow.rs` and `common.rs`) and `proofs/` |
| `cli/` | The test driver: a proved program, whose verdict covers the executable that the tests run |
| `tests/` | The vector and OpenSSL tests |
| `testdata/` | NIST ACVP, Wycheproof and CCTV vectors, with their sources and hashes in `testdata/SOURCES.md` |
| `tools/` | The KAT generator and its CCTV reader |
| `docs/` | The review of the twin against FIPS 203 (`SPEC-REVIEW.md`), the functional contracts and how they are proved (`PROOFS.md`), and the changes from SymCrypt's Rust (`PORTING.md`) |

## Building and testing

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
(an x86-64 Linux host with AVX2, rustup, GCC and GNU tools). In `../rattle/rattle`:

```sh
(cd ../antt && rustup target add x86_64-unknown-linux-musl)
./bootstrap.sh
```

It takes hours (2 h 12 min on 8 cores for us). Its build is reproducible, so
`../rattle/rattle/build/rattle` should have SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Bazel fetches rattle-sha3
itself, at the commit pinned in `MODULE.bazel`.

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //fips203 //fips203/kats //mlkem //cli:mlkemcli   # exit 0: the proofs check, and the driver has its verdict
python3 -I tests/vectors.py bazel-bin/cli/mlkemcli             # add --million for Go's 1,000,000-test hash
python3 -I tests/openssl.py bazel-bin/cli/mlkemcli 25 1        # needs OpenSSL 3.5 or later
```

The first build also checks the proofs of Rattle's standard library and of rattle-sha3:
about 4 minutes on 8 cores. Settings for one machine, such as `--jobs`, go in an untracked
`user.bazelrc`. To regenerate the known-answer tests, run `python3 -I tools/antt_kats_203.py`.

## What to trust

To believe the proved claims, read:

- the contracts in `mlkem/src/` (in particular the ghost invariant of `PolyElement`, and the
  `requires` and `ensures` of `ntt.rt`, whose functional clauses cite the twin as `fips`), and
  the definitions that they use in `mlkem/specs/Lib.antt` (`reduced`, `valid_params`,
  `acc_le`, `acc_grows`, the sizes, and `R`, `R_INV`, `polys`, `matrix` and `acc_adds`, which
  say how the code's arrays are read as the twin's polynomials, vectors and matrices);
- the twin, `fips203/specs/Fips203.antt`, against FIPS 203
  ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) is our reading of it), and the FIPS 202 twin of
  rattle-sha3 that it builds on;
- for the known answers, the statements of the theorems in `fips203/kats/specs/` against the
  vectors that they cite (AnTT checks the proofs, but not that a statement quotes its vector
  correctly; `tools/antt_kats_203.py` writes them from `testdata/`).

Nothing else in `proofs/` needs reading, since AnTT checks it. Beyond that, the
claims rest on Rattle's
[trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT, and a model of x86 and Linux. AnTT's native arithmetic on
natural numbers (its built-in `nat` extension, which Rattle's own logic enables) is part of
that base, and matters most for the known-answer tests, which compute with the twin.

## Licences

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
