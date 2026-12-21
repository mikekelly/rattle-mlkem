# Claims: what is proved, what is reviewed, and what is only tested

This is the full statement of what [rattle-mlkem](../README.md) claims. The status words used
here (**Proved**, **Reviewed**, **Tested only**) are the ones that the README's summary uses.

- [The claims table](#what-is-proved-and-what-is-only-tested)
- [The tests](#the-tests), with their counts, the note on CCTV's draft vectors, and the planted bugs
- [Constant time](#constant-time)
- [What to trust](#what-to-trust)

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
| All of `mlkem` is `#[total]`: no panic, every index in bounds, no overflow, every loop terminates. SampleNTT's loop is bounded as the twin's is, by a count of 2^64 steps, after which the coefficients not yet accepted are zero ([SPEC-REVIEW.md](SPEC-REVIEW.md), departure 6). FIPS 203's loop has no bound, and SymCrypt's has no counter; the bound is never met in practice (it needs 2^65 candidates from SHAKE128 with fewer than 256 below q) | **Proved** | `mlkem/src/`, `mlkem/proofs/` |
| The `debug_assert!`s of SymCrypt's portable arithmetic and workflow code hold, as a `requires`, `ensures`, loop invariant or `prove!`: every coefficient is below q (a ghost invariant of `PolyElement`), and the intermediate bounds of the reductions and accumulations (3494, 4698, 8026, 1368, and the centred binomial range [−2, 2]). Two are stated differently. Where SymCrypt asserts that a PRF state is SHAKE256, the PRF calls go through `prf`, which sets SHAKE256 and ensures SHAKE256's output; `extract` itself still requires only SHAKE128 or SHAKE256. Where SymCrypt checks ciphertext sizes against the parameter sets, the key's invariant (`valid_params`, with `params_match`) says that its parameters are exactly those of ML-KEM-768 or ML-KEM-1024. Those stated as a `requires`, `ensures` or loop invariant are part of the theorems. A `prove!` is a hint that Rattle's generated proof must discharge where it is reached, but by Rattle's threat model ("What isn't claimed") it is no part of any theorem | **Proved** (the `prove!`s: checked, not claimed) | `mlkem/src/`, `mlkem/proofs/` |
| The driver's MIR meets the contract of every call it makes into `mlkem`, `sha3` and `keccak`, and every run of its executable, which refines that MIR, has no undefined behavior, for any input | **Proved**: the driver's verdict | `cli/` |
| The twin (FIPS 203 in AnTT, transliterated from SymCrypt's Lean spec) gives the published answers in 170 theorems: intermediate and whole-function values (KeyGen, Encaps, Decaps) from NIST ACVP (ML-KEM-768 and ML-KEM-1024), C2SP CCTV and Wycheproof, plus a few internal checks. Several theorems can come from one vector; [docs/SPEC-REVIEW.md](SPEC-REVIEW.md) lists them | **Proved**, by `refl` (whole functions by joining proved pieces), under AnTT's default step limit | `fips203/kats/` |
| The twin's BitsToBytes and BytesToBits equal those of rattle-sha3's FIPS 202 twin on every input | **Proved** | `fips203/specs/Conversions.antt` |
| The twin says what FIPS 203 says, given inputs of the right sizes, byte-valued randomness, and SampleNTT finishing within 2^64 steps. FIPS 203's loop has no bound; the twin's stops there and returns the polynomial as it stands, where FIPS 203's Appendix B would have a bounded implementation fail. No input is known to come near it: the known answers need at most 171 of its steps | **Reviewed** line by line | [docs/SPEC-REVIEW.md](SPEC-REVIEW.md) |
| The arithmetic, transform, multiplication, sampling, codec and linear-algebra kernels of `mlkem/src/ntt.rt` (29 functions, and the 16- and 32-bit load helpers) compute the twin's functions: `mod_reduce`, `mod_add`, `mod_sub`, and `mont_mul` (with R⁻¹ = 169, for R = 2^16); compress-and-encode is ByteEncode_d ∘ Compress_d (ByteEncode₁₂ for d = 12); decode-and-decompress is Decompress_d ∘ ByteDecode_d, and for d = 12 it reports an error exactly when some 12-bit value of the input is not below q; SampleNTT is the twin's SampleNTT of every message that its SHAKE128 state has absorbed; the binomial sampler is SamplePolyCBD; the NTT is exactly the twin's NTT, and the inverse NTT is NTT⁻¹ times R; multiply-and-accumulate adds MultiplyNTTs (mod q, to an unreduced accumulator); and the vector and matrix functions are the twin's vector NTT, inner product, matrix–vector product (times R⁻¹), transpose, and vector encodings. The constructor of the temporaries states that they start at zero | **Proved**: contracts in `mlkem/src/ntt.rt` cite the twin. [docs/PROOFS.md](PROOFS.md) lists each, with what it means in FIPS 203's terms | `mlkem/src/ntt.rt`, `mlkem/proofs/` |
| The d = 12 decoders' error condition (some 12-bit value not below q) is FIPS 203's modulus check, ByteEncode₁₂(ByteDecode₁₂(B)) = B, for every k and every B of 384·k bytes | **Proved** (`modulus-check`) | `mlkem/proofs/ModCheck.antt` |
| The hashing wrappers of `mlkem/src/hash.rt` compute FIPS 203's G, H, J and PRF (§4.1), and leave the XOF (SHAKE128) having absorbed ρ ‖ j ‖ i, in terms of rattle-sha3's sponge and its FIPS 202 twin | **Proved** | `mlkem/src/hash.rt`, `mlkem/proofs/Hash.antt` |
| The functions of `mlkem/src/lib.rt` compute the twin's K-PKE and ML-KEM internal algorithms: key expansion from a seed is K-PKE.KeyGen (with ek, H(ek) and z kept as ML-KEM.KeyGen_internal keeps them), `k_pke_encrypt` is K-PKE.Encrypt, `k_pke_decrypt` is K-PKE.Decrypt, `encapsulate_internal` is ML-KEM.Encaps_internal and `decapsulate` is ML-KEM.Decaps_internal, with the re-encryption comparison and the implicit-rejection select, for a key that holds the ek or dk in question. Key import accepts an encapsulation key exactly when FIPS 203's modulus check (§7.2) passes, and a decapsulation key exactly when `specs.dk_accepted` holds (below); key export writes the twin's ek and dk | **Proved**: contracts in `mlkem/src/lib.rt`; [docs/PROOFS.md](PROOFS.md) states each | `mlkem/src/lib.rt`, `mlkem/proofs/` |
| The public functions, for ML-KEM-768 and ML-KEM-1024, on every input: `generate_*` gives (ek, dk) = ML-KEM.KeyGen_internal(d, z) for seed = d ‖ z; `encapsulate_*` returns FIPS 203's encapsulation-key check (§7.2) and, when it is true, (secret, ct) = ML-KEM.Encaps_internal(ek, m); `decapsulate_*` returns `specs.dk_accepted` and, when it is true, secret = ML-KEM.Decaps_internal(dk, ct). `specs.dk_accepted` is FIPS 203's decapsulation-key check (§7.3: H of the embedded ek equals the stored hash) and the modulus check on dk's ŝ and on its t̂, as SymCrypt's import checks; FIPS 203 does not check ŝ or t̂, so this accepts fewer keys than FIPS 203 does. All of these are stated against the twin; that the twin is FIPS 203 is the reviewed claim above, so they are FIPS 203's outputs whenever SampleNTT finishes within 2^64 steps | **Proved**, against the twin | `mlkem/src/workflow.rt`, `mlkem/proofs/` |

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
the code also reproduces CCTV's hashes (see [docs/PORTING.md](PORTING.md)).

**Planted bugs.** By hand during development (the patches are not in this repository):
dropping the mask in `mod_reduce`, an off-by-one loop bound in compress-and-encode, one
Montgomery twiddle constant changed by 1, a wrong source step in the binomial sampler, and the
driver without its even-length check on hex each failed the build. Twenty-six bugs that keep
the code memory-safe but break a functional contract (compress without its rounding, a swapped
NTT butterfly, NTT layers in the wrong order, a wrong γ table entry, the matrix read as (j, i),
and others) each failed the build, and so did four contracts restated wrongly (170 for R⁻¹
twice, 3330 for q, and the transpose without the transpose)
([docs/PROOFS.md](PROOFS.md) has the table). For the hashing, SampleNTT, K-PKE, ML-KEM,
key-format and public-function contracts, `tools/plant_bugs.py` plants 23 more and checks
that the build refuses each (among them the decapsulation comparison inverted, the
implicit-rejection select swapped, FIPS 203 ipd's G(d) in key generation, and SampleNTT's
step count never decreasing); it can be rerun, and [docs/PROOFS.md](PROOFS.md) has its table
too. Eighteen bugs planted in
the twin (a wrong ζ, Compress rounding down, swapped matrix indices, a missing domain
separator, swapped Decaps branches, and others) each failed its known answers;
[docs/SPEC-REVIEW.md](SPEC-REVIEW.md) has the table.

## Constant time

Rattle makes no claim about timing. The port keeps SymCrypt's branch-free code on secret data
(masks and wrapping arithmetic, a constant-time compare and copy for implicit rejection, and no
division), and [docs/PORTING.md](PORTING.md) lists every place where its instructions
differ from SymCrypt's. In the optimized driver (`bazel-bin/cli/mlkemcli`, SHA-256
`f574b482b131647d23812735801154595531718e356ca6f59e31db6209aa7149` in our build), by reading its
machine code:

- No `div` or `idiv` instruction is in ML-KEM's code (the 35 in the executable are in the heap
  allocator, `alloc` and the runtime).
- The ciphertext comparison of decapsulation (`const_time_slices_equal_impl`) accumulates XOR
  differences without an early exit (vectorized), and the selection of the implicit-rejection
  secret is a mask (`and 1`, `dec`, `and 0x20` on the comparison's result) passed to a masked
  blend (`const_time_slice_copy_impl`), with no branch on the comparison's result.

Not done: a mechanical secret-tracking check of the whole executable (for example with
Valgrind's memcheck, marking secrets as undefined). Known, and inherited from SymCrypt: the
import of a malformed decapsulation key returns early at the first coefficient of s that is
not below q. Wipes are plain stores, which an optimizer may remove.

## What to trust

To believe the proved claims, read:

- the contracts in `mlkem/src/` (in particular those of the public functions in
  `workflow.rt`, the ghost invariant of `PolyElement`, and the `requires` and `ensures` of
  `ntt.rt`, `hash.rt` and `lib.rt`, whose functional clauses cite the twin as `fips`), and the
  definitions that they use in `mlkem/specs/` (in `Lib.antt`: `reduced`, `valid_params`,
  `params_match`, `fips_set`, `acc_le`, `acc_grows`, the sizes, `R`, `R_INV`, `polys`, `matrix`
  and `acc_adds`, which say how the code's arrays are read as the twin's polynomials, vectors and
  matrices, `ek_ready`, `dk_ready` and `generated`, which say what a key holds, and
  `modulus_check` and `dk_accepted`, the key checks; in `Hash.antt` and `Sample.antt`, how a
  hash state is read in rattle-sha3's terms);
- the twin, `fips203/specs/Fips203.antt`, against FIPS 203
  ([docs/SPEC-REVIEW.md](SPEC-REVIEW.md) is our reading of it), and the FIPS 202 twin of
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
