# Porting notes: SymCrypt's Rust to Rattle

The port mirrors SymCrypt's portable ML-KEM (`SymCRust/src/mlkem/` and what it uses of
`SymCRust/src/common.rs`, at `c2e575a`) function by function, with the same names, algorithms and
comments, so that the two can be read side by side.

| SymCrypt | Rattle port |
|---|---|
| `mlkem.rs` | `mlkem/src/lib.rt`, the crate root |
| `ntt.rs` (portable paths) | `mlkem/src/ntt.rt` |
| `key.rs` | `mlkem/src/key.rt` |
| `hash.rs` | `mlkem/src/hash.rt` |
| `workflow.rs` | `mlkem/src/workflow.rt`, the public API |
| `common.rs` (errors, wipes, constant-time compare and copy) | `mlkem/src/common.rt` |

Like SymCrypt, the code keeps fixed arrays sized for `MATRIX_MAX_NROWS = 4` and picks k, η1, η2,
d_u and d_v at run time from `InternalParams`. Only ML-KEM-768 and ML-KEM-1024 are supported.
Here is what changed, and why.

## Changed for Rattle

| SymCrypt | Rattle port | Why |
|---|---|---|
| ML-KEM-512, ML-KEM-768 and ML-KEM-1024 | ML-KEM-768 and ML-KEM-1024: `Params` has two variants, and `INTERNAL_PARAMS_MLKEM512` and `CIPHERTEXT_SIZE_MLKEM512` are gone | Out of scope. |
| `poly_element_sample_cbd_from_bytes` has an `eta == 3` branch | Only the `eta == 2` branch; `requires { eta ≡ 2 }` in place of `debug_assert!((eta == 2) \|\| (eta == 3))` | η = 3 is ML-KEM-512's η1 alone. ML-KEM-768 and ML-KEM-1024 have η1 = η2 = 2, and the key's invariant says so. The η = 3 branch would need its own proof that each coefficient is in [-3, 3]. |
| `type PolyElement = [u16; 256]`, indexed `pe[i]` | `struct PolyElement { c: [u16; 256], ghost reduced: { specs.reduced c } }`, indexed `pe.c[i]` | The invariant says what each `debug_assert!(c < Q)` on a coefficient checks: every coefficient of every polynomial is below Q. Every function that reads a polynomial may assume it, and every one that writes one proves it, so neither vectors nor the key need a precondition about their polynomials. |
| `type Vector = [PolyElement]`, `type Matrix = [PolyElement]` | `&[PolyElement]` and `&mut [PolyElement]` written out | Rattle has no unsized types: `[T]` is not a type, only `&[T]` is. |
| `Key` keeps a_transpose, t and s in one array `data: [PolyElement; 24]`, with `n_rows: usize`, and lends its parts through `a_transpose()`, `t_mut()`, `ats_mut()`, `t_encoded_t_mut()` and the like | Three fields, `a_transpose: [PolyElement; 16]`, `t: [PolyElement; 4]` and `s: [PolyElement; 4]`, still sized for `MATRIX_MAX_NROWS`; callers write `&mut key.t[0..n_rows]` for `key.t_mut()` | A method that returns a `&mut` part of `self` needs a contract that relates `self.new` to the borrow it returns. Borrows of disjoint fields need none, and `ats_mut` and `t_encoded_t_mut` existed only to split borrows. `n_rows: usize` duplicated `params.n_rows` and only served the accessors. |
| `Key` has no invariant | `ghost valid: { specs.valid_params params }`: 2 ≤ k ≤ 4, η1 = η2 = 2, 0 < d_u, d_v < 12, and the ciphertext fits `SIZEOF_MAX_CIPHERTEXT` | The bounds that the code's indexing rests on. SymCrypt gets them from always building `params` from its constants; here every `Key` carries them. |
| `algorithm_info` field, `wipe_private_state` | Not ported | Unused in the code that is ported (the FFI calls `wipe_private_state`). |
| `try_new_box_default` for `Key`, `InternalComputationTemporaries` and `DecapsulateTemps`, and `Error::MemoryAllocationFailure` | Values on the stack: `key_allocate` returns a `Key`, `InternalComputationTemporaries::new()` | Every size is fixed, so no heap allocation is needed and allocation can't fail (a run can still abort if it runs out of stack, as Rattle allows at any call). The largest frame, in decapsulation, is under 40 KB. |
| `debug_assert!(…)` | A `requires`, an `ensures`, a loop invariant in `proofs/Invariants.antt`, or a `prove!` in the body, proved for every build (two are weaker here: see the notes below the table) | A Rattle assertion is a proof goal. Asserts on a function's inputs are `requires`; asserts within a body are `prove!` statements with the same claim; `debug_assert!(c < Q)` on a coefficient is the `PolyElement` invariant (and the `requires` of `mod_add`, `mod_sub` and `mont_mul`, at each use). |
| `assert_eq!(pv_src2.len(), n_rows)` and the like; `const_time_slices_equal`'s `assert_eq!` on lengths | `requires` | Proved at every call instead of checked at run time. `encapsulate_internal`'s `assert!(n_rows >= 2 && n_rows <= 4)` is kept as code, and proved never to fire. |
| `for start in (0usize..256).step_by(2*len)` | `while start < 256 { …; start += 2*len }` | Iterator adapters are hard to prove things about. |
| `for c in pe.iter()`, `iter_mut()`, `iter().enumerate()` | Loops over indices | The same reason; the comments keep SymCrypt's form. |
| `x.into()` from `u16` to `u32` | `x as u32` | The same zero extension, with no trait call to prove. |
| `core::cmp::min(a, b)` | `a.min(b)` (`u32::min`) | Its contract is `result ≡ min self other`; the generic `min` has a contract in terms of `Ord`. Both arguments are public bit counts. |
| `load_u16_le` and `load_u32_le` take `pb_src[offset..offset + n].try_into().unwrap()` | `from_le_bytes([pb_src[offset], …])` | The same bytes, without an `unwrap` to prove away. Offsets are public. |
| `MlKemHashState::init` calls `self.state.init(self.get_block_size(), self.get_padding_value())` | `self.state = KeccakState::shake128()` (or `shake256`, `sha3_256`, `sha3_512`) by algorithm; `get_block_size` and `get_padding_value` are gone | rattle-sha3 keeps `KeccakState::init` and `new` crate-private and gives a constructor per variant. Assigning drops (and wipes) the old state. |
| `get_result_size`, `debug_assert_eq!(result.len(), self.get_result_size())` | A spec function, `specs.result_size`, in `result`'s `requires` | It existed only for the assert. |
| `MlKemHashState::default()` | `MlKemHashState::new()`: no algorithm, and a SHAKE128 state that `init` replaces | rattle-sha3's `KeccakState` has no `Default`. |
| `hash_state1 = hash_state0.clone()`, where `hash_state0` has absorbed a seed (ρ, σ or r) | `hash_state1.set_alg(…); hash_state1.init(); hash_state1.append(seed)` at each use; `hash_state0` is not prepared | rattle-sha3's `KeccakState` has no `Clone` and its fields are private. Absorbing the 32-byte seed again gives the same state: the seed and the 1 or 2 bytes that follow are below the rate, so no permutation runs before the squeeze. It costs 32 more byte XORs per call. |
| `encapsulate_internal` clones a state that has absorbed r = `cbd_sample_buffer[32..64]` | Copies r to a local `r_outer: [u8; 32]` first, and wipes it at the end | Each PRF call overwrites `cbd_sample_buffer[0..128]`, so r must be kept elsewhere to absorb it again. |
| `Sha3_512::hash(…)` | `sha3::sha3_512(…)` | rattle-sha3's one-shot function. |
| `Error` with 22 codes, `#[repr(C)]` | The five that ML-KEM returns, `#[derive(Clone, Copy, PartialEq)]` | No FFI. |
| `unsafe fn const_time_slices_equal_impl` and `const_time_slice_copy_impl`, with `read_volatile` and `write_volatile` through raw pointers | Safe functions with ordinary indexed loads and stores; `#[inline(never)]` kept | Raw pointers need a proof by hand. See the next section. |
| `const_time_array_copy<const N: usize>` | `const_time_array_copy` on `[u8; 32]` | Its only use is the 32-byte shared secret. |
| The copy's mask: `(((i as u32).wrapping_sub(copy_size) as i32) >> 31) as u8` | `((((i as u32).wrapping_sub(copy_size).cast_signed() >> 31).cast_unsigned()) & 0xff) as u8` | Rattle's `as` must not change the value, so a reinterpreting or truncating cast is written as `cast_signed`, `cast_unsigned` and a mask. The operations are the same: a subtraction, an arithmetic shift and a truncation. |
| `wipe_slice<T>`, which calls `SymCryptWipe` | `wipe_slice` (`u8`), `wipe_slice_u16` and `wipe_slice_u32`: loops of ordinary stores, each ensuring that the slice is all zero | No such helper in Rattle's library, and no generic zero. `SymCryptWipe` is meant to survive optimization; these loops are not, and Rattle makes no claim that a wipe survives optimization or hides secrets. |
| `poly_element_ntt_layer` and `poly_element_intt_layer` pick an SSE2, NEON or generic layer | They call the generic layer | Only the portable path is ported. |
| Parameters named `result` (`MlKemHashState::result`, `extract`) | `output` | `result` is the return value in a clause. |
| `pub(super)` | `pub(crate)` | The module root is the crate root. |
| `key_set_value(pb_src, format, flags, key)`, `key_get_value(key, pb_dst, format, flags)` | No `flags` | FIPS-module mechanics are not ported (below). |
| `workflow.rs`: `alice_setup`, `bob_encapsulate`, `alice_decapsulate` return `Result`s of arrays for ML-KEM-768 | The same three functions, generic over `Params`, write into the caller's slices and return `bool`; the public API wraps them: `generate_768`, `encapsulate_768`, `decapsulate_768` and the same for 1024, on fixed arrays | The requested API: randomness from the caller, sizes in the types. `generate_*` returns nothing, and proves (from contracts on `key_set_value` and `key_get_value`) that the import and both exports succeed. |
| SampleNTT's loop, `while i < 256`, has no counter | A `u128` count of the steps left, from 2^64, as a second condition of the loop, and after it a loop that writes zeros after the coefficients accepted (which runs only if the count ran out) | The twin's SampleNTT has this bound and this result ([SPEC-REVIEW.md](SPEC-REVIEW.md), departure 6), so the code's contract is the twin's SampleNTT on every input, and the function terminates: the whole crate is `#![total]`, the public functions included. The bound is never met in practice (2^65 candidates from SHAKE128 with fewer than 256 below q). It costs a 128-bit decrement and test per step. |
| `key_expand_public_matrix_from_public_seed(key, temps)`, and the loops that sample a vector with the PRF and CBD, written out at each use in `key_expand_from_private_seed` and `encapsulate_internal` | `key_expand_public_matrix_from_public_seed(ρ, n_rows, a, state)` on the seed and the matrix's slice; `sample_vector_cbd` and `add_sampled_vector_cbd` (new) hold the vector loops | Each states one of the twin's functions (SampleMatrix, SampleVector, and SampleVector added to a vector), so the callers' proofs cite one contract. Same steps, same order. |
| The hash calls written out (`set_alg`, `init`, `append`, `result` or `extract`) at each use, and `key_compute_encapsulation_key_hash` | `hash_g`, `hash_h`, `hash_j`, `prf` and `xof_absorb` in `hash.rt` (new); `key_compute_encapsulation_key_hash` is a call of `hash_h` | Each wrapper states FIPS 203's G, H, J, PRF or XOF absorb. The same calls on the state, in the same order. |
| `encapsulate_internal` and `decapsulate` do K-PKE.Encrypt and K-PKE.Decrypt inline | `k_pke_encrypt` and `k_pke_decrypt` (new), called where the inline code was; `encapsulate_internal`'s buffer for G's 64 bytes is a `[u8; 64]`, and `k_pke_encrypt` has its own 193-byte CBD buffer, wiped at the end | Each states one of the twin's algorithms. The same kernel calls in the same order. |
| `const_time_slice_copy_impl` asserts nothing about its length | `requires` a length below 2^31 | The copy's mask (`(i − copy_size) >> 31`, arithmetic) is right only for i and copy_size below 2^31. Its one caller copies 32 bytes. |
| The `eta == 2` CBD loop asserts each coefficient is in [-2, 2] | The same `prove!`, preceded by a ghost `prove! { (bit_and coefficient 3 ≤ 2) × (coefficient / 4 ≤ 2) }` | A proof annotation, not code: each 2-bit field of the summed bits is at most 2 (`specs.digits_le2`, a loop invariant). |

### Contracts that go beyond SymCrypt's asserts

Each is what every caller passes, and each is proved at every call.

- `poly_element_ntt_layer` requires `k * (2 * len) ≡ 256`, and `poly_element_intt_layer` requires
  `k < 128`, `(k + 1) * len ≡ 256` and `k + 1` even: the twiddle factors that a layer uses stay in
  the table. SymCrypt's callers pass the constants that satisfy these.
- `poly_element_mul_and_accumulate` requires `specs.acc_le pa_dst 3`: even entries at most
  `3 * (MAX_COEFF_PRODUCT + MAX_A1_B1_ZETA_POW)`, as SymCrypt asserts, and odd entries at most
  `6 * MAX_COEFF_PRODUCT`, which SymCrypt does not assert but needs for its own strict assert
  `c1 < 5*MAX_COEFF_PRODUCT + 3*MAX_A1_B1_ZETA_POW`. It ensures each entry grew by at most one sum.
  `montgomery_reduce_and_add_…` requires `acc_le pa_src 4` (SymCrypt's assert) and ensures the
  accumulator is zero again.
- `poly_element_compress_and_encode` and `poly_element_decode_and_decompress` require room for
  `n_bits_per_coefficient * 32` bytes; `poly_element_sample_cbd_from_bytes` for `64 * eta`.
- `sizeof_encoded_uncompressed_vector` and the two key sizes require `n_rows ≤ 4`, so their
  multiplications cannot overflow.
- `key_set_value`, `key_get_value` and `encapsulate_internal` ensure when they return
  `NoError` (for example `encapsulate_internal`, whenever the buffers have the right sizes), and
  `alice_setup` that it returns true given buffers of the right sizes. `key_set_value` keeps
  the key's parameters and, given a private seed, ensures `has_private_key`; the other
  functions that take `&mut Key` keep its parameters and `has_private_key`. These let `decapsulate` prove SymCrypt's `debug_assert!(sc_error ==
  Error::NoError)` after re-encapsulation, and `generate_*` prove its calls succeed.
- `MlKemHashState`'s methods state which algorithm the state has, so that SymCrypt's asserts on
  `get_alg()` become `requires`: SampleNTT requires SHAKE128, and `extract` requires SHAKE128
  or SHAKE256. Where SymCrypt asserts SHAKE256 at its five PRF calls, the calls go through
  `prf`, which sets SHAKE256 and ensures SHAKE256's output. `valid_params` bounds the
  parameters and, with `params_match`, says that they are those of ML-KEM-768 or ML-KEM-1024
  (k, η1, η2, d_u and d_v of the parameter set that `params` names), where SymCrypt checks
  ciphertext sizes against each set.

### Functional contracts

The functions also have functional contracts that cite the FIPS 203 twin
(`fips203/specs/Fips203.antt`, as `fips`): the kernels of `ntt.rt` (arithmetic, compression and
encoding, SampleNTT, CBD sampling, the NTT, multiplication, and the vector and matrix functions),
the hashing wrappers of `hash.rt`, K-PKE, ML-KEM's internal algorithms and the key formats in
`lib.rt`, and the public functions in `workflow.rt`. `docs/PROOFS.md` lists them, what each means
in FIPS 203's terms, how each is proved, and what is not proved. For these, `mlkem` depends on
`//fips203` and on rattle-sha3's `//fips202` (specifications only, no code) and its sponge
contracts; `load_u16_le` and `load_u32_le` state the bytes that they read, `wipe_slice_u16` that
it keeps the slice's length, the constant-time compare that it is true exactly on equal slices
and the copies what they copy. The code changes made for these proofs are the five rows of the table
above from SampleNTT's counter to the copy's `requires`.

### How some asserts are proved

- `MAX_FIRST_STEP_REDUCTION = 3494`: SymCrypt found it by trying all Q² pairs. Here a product
  below 3270 * 3328 gives at most 3494 by arithmetic, and the 59 * 59 pairs with both factors
  from 3270 to 3328 are checked by computation in AnTT's kernel (`proofs/Lemmas.antt`,
  `first_step-bound`). With 3493 the computation fails, so 3494 is the maximum.
- `(res & RMASK) == 0` in `mont_mul`: 3327 * 3329 = 169 * 2^16 - 1 (`mont_exact`).
- The facts about the zeta tables (each entry below Q, each Montgomery twin equal to the entry
  times 3327 mod 2^16, the third table's entries at most 3254) come from the tables' values: one by
  an explicit computation (`proofs/Tables.antt`), the others by the default tactic. Changing one
  twin by 1 makes the build fail.
- CBD's [-2, 2]: every base-4 digit of `(x & 0x55555555) + ((x >> 1) & 0x55555555)` is at most 2,
  since each digit of either summand is at most 1 and so the sum has no carries (`digits_sum`).

## Instruction shape of secret-handling code

Rattle proves nothing about timing. No secret-dependent branch, index or division is introduced.
These are the places where the port changes the instructions that handle secret data:

- `const_time_slices_equal_impl` and `const_time_slice_copy_impl` use ordinary loads and stores
  where SymCrypt uses `read_volatile` and `write_volatile`. Volatile accesses stop the compiler from
  merging, vectorizing or eliding them, or from ending the comparison loop early; ordinary ones do
  not. `#[inline(never)]` is kept. Inspect the optimized code before relying on these.
- The copy's mask has an extra `& 0xff` before the truncation to `u8`; it folds into the truncation.
- The PRF and XOF calls absorb their 32-byte seed again instead of cloning a state that has (σ and
  r are secret). The absorbing code is rattle-sha3's, whose loops do not depend on the data.
- `encapsulate_internal` copies r into a local array, and wipes it at the end.
- Every wipe is a loop of ordinary stores, which an optimizer may remove as dead.

Unchanged from SymCrypt, and so still to note: the import of a decapsulation key decodes s with
the 12-bit modulus check and returns early at the first coefficient not below Q. SymCrypt's
comment says this "only triggers on public data", but s is secret, so the time taken can reveal
the position of the first bad coefficient of a malformed key.

## Not ported

- The SIMD NTT layers: `ntt_xmm.rs`, `ntt_neon.rs`, `ntt_avx2.rs`, `NttIntrinsicsInterface` and
  `poly_element_ntt_layer_vec128` and `poly_element_intt_layer_vec128`, and `cpu_features_present`.
- ML-KEM-512.
- `ffi.rs`, `test.rs`, the `verify`-feature annotations, the FIPS self-test (`run_selftest_once`),
  the key flags (`FLAG_KEY_NO_FIPS`, `FLAG_KEY_MINIMAL_VALIDATION`) and the pairwise consistency
  test in `key_generate`.
- `key_generate` and `encapsulate`, which draw randomness from SymCrypt's callback: the API takes
  the caller's randomness, and calls `key_set_value(…, Format::PrivateSeed, …)` and
  `encapsulate_ex` as they do.
- `sizeof_key_format_from_params` and `sizeof_ciphertext_from_params`, sizing helpers for C callers;
  the API's array types fix the sizes.

## Unchanged

The arithmetic, constant by constant and step by step: `mod_reduce`, `mod_add`, `mod_sub`,
`mont_mul`, the Montgomery constants, the three zeta tables, the NTT and INTT layer order and
twiddle indexing, the INTT fixup, base multiplication with eager reduction of a1*b1, the
accumulator's reduction, the compress constant and rounding, decoding and decompression,
SampleNTT's 3-byte samples and its 24-byte extracts, CBD's bit sums, the matrix transpose, and
the matrix and vector operations. Also the key formats and the order of their fields, the hash
inputs (G(d ‖ k), H(ek), J(z ‖ c), the PRF and XOF with their index bytes), implicit rejection with
a constant-time comparison and selection, and the order of key import's checks: s's modulus check,
t's modulus check, then the hash.

Key import for decapsulation keeps SymCrypt's modulus checks on s and t, which FIPS 203's input
checks (§7.3) do not include. So `decapsulate_*` returns false for a decapsulation key whose s or
t holds a coefficient that is not below q, as well as for one that fails the hash check.

## Checking the port: CCTV's accumulated test

CCTV's README (see `testdata/cctv/PROVENANCE.md`) gives hashes for its accumulated test, but they were made with FIPS 203's
draft (ipd) key generation, which computes (ρ, σ) = G(d) without the byte k that the final standard
appends. Its intermediate values are for the draft too. SymCrypt, and this port, implement the final
standard (`cbd_sample_buffer[32] = n_rows` before G). Evidence:

- The driver's `accumulate 768 10000` prints `f959d18d…bc1c1` and `accumulate 1024 10000` prints
  `e3bf82b0…bad5`, not CCTV's values. Hashing 32 bytes instead of 33 in `key_expand_from_private_seed`
  (and nothing else) gives exactly CCTV's: `f7db260e…548d3` for ML-KEM-768 and `47ac888f…3543` for
  ML-KEM-1024.
- All 50 NIST ACVP key generation vectors and 110 encapsulation, decapsulation and key-check
  vectors for ML-KEM-768 and ML-KEM-1024 (final standard) pass.
- Go's `crypto/mlkem` runs the same accumulated test for the final standard, without writing `dk`.
  The driver's `accumulate-without-dk 768 N` does the same, and matches Go's published hashes:
  `1114b1b6…4415` for 100 tests, `8a518cc6…22fc` for 10,000 and `424bf8f0…d0f0` for 1,000,000.
