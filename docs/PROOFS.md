# Functional proofs: the port against the FIPS 203 twin

`mlkem/` is proved safe (`docs/PORTING.md`): no panic, every index in bounds, no overflow; and
every function is proved total (`#[total]`), SampleNTT included, whose loop is bounded as the
twin's is. On top of that, the functions have functional contracts that cite the FIPS 203 twin,
`fips203/specs/Fips203.antt` (imported as `fips`), as rattle-sha3's `keccak_permute` cites the
FIPS 202 twin: the kernels of `mlkem/src/ntt.rt` (29 functions, and the 16- and 32-bit load
helpers), the hashing wrappers of `hash.rt`, K-PKE and ML-KEM's internal algorithms and the key
formats in `lib.rt`, and the public functions in `workflow.rt`. Each is proved for every input
that its `requires` admits, and the build checks every proof. The proofs are in `mlkem/proofs/`;
`specs.X` names are in `mlkem/specs/Lib.antt` (and `Hash.antt` and `Sample.antt`, which it
re-exports).

- [The public functions](#the-public-functions)
- [The kernels](#the-kernels): arithmetic, encoding, sampling, the NTT, multiplication,
  vectors
- [Hashing](#hashing-41) and [SampleNTT](#samplentt-algorithm-7-422)
- [K-PKE and ML-KEM's internal algorithms](#k-pke-and-ml-kems-internal-algorithms-algorithms-13-to-18)
  and [the key formats and checks](#the-key-formats-and-checks-72-and-73)
- [The modulus check](#the-modulus-check)
- [Checks that the contracts can fail](#checks-that-the-contracts-can-fail), and
  [what is not proved](#not-yet-proved)

## The public functions

```
pub fn generate_768(seed: &[u8; 64], ek: &mut [u8; 1184], dk: &mut [u8; 2400])
    ensures { (ek.new, dk.new) ≡ fips.KeyGen_internal fips.ML_KEM_768 (take 32 seed.now) (drop 32 seed.now) }
pub fn encapsulate_768(ek: &[u8; 1184], m: &[u8; 32], ct: &mut [u8; 1088], secret: &mut [u8; 32]) -> bool
    ensures checked { result ≡ fips.Encaps_KeyCheck fips.ML_KEM_768 ek.now }
    ensures encapsulated { result ≡ true → (secret.new, ct.new) ≡ fips.Encaps_internal fips.ML_KEM_768 ek.now m.now }
pub fn decapsulate_768(dk: &[u8; 2400], ct: &[u8; 1088], secret: &mut [u8; 32]) -> bool
    ensures checked { result ≡ specs.dk_accepted fips.ML_KEM_768 dk.now }
    ensures decapsulated { result ≡ true → secret.new ≡ fips.Decaps_internal fips.ML_KEM_768 dk.now ct.now }
```

and the same for `generate_1024`, `encapsulate_1024` and `decapsulate_1024`, with
`fips.ML_KEM_1024` and ek 1568, dk 3168 and ct 1568 bytes. In FIPS 203's terms: key generation
is ML-KEM.KeyGen_internal(d, z) (Algorithm 16) for seed = d ‖ z; encapsulation returns the
encapsulation-key check of §7.2 (the modulus check on ek) and, when it passes,
(K, c) = ML-KEM.Encaps_internal(ek, m) (Algorithm 17); decapsulation returns `specs.dk_accepted`
and, when it holds, K = ML-KEM.Decaps_internal(dk, c) (Algorithm 18), so implicit rejection's
K̄ = J(z ‖ c) for a ciphertext that does not re-encrypt. `specs.dk_accepted P dk` is

```
modulus_check P (slice dk 0 (384 * k P))
  && (Encaps_KeyCheck P (slice dk (384 * k P) (384 * k P + 32)) && Decaps_KeyCheck P dk)
```

the modulus check on ŝ (dk's first 384k bytes), the modulus check on the embedded ek's t̂, and
§7.3's hash check (H of the embedded ek equals the stored hash). FIPS 203's decapsulation-key
check is the last alone, so this accepts fewer keys than FIPS 203 does: it refuses, as SymCrypt
does, a dk that passes the hash check but holds a 12-bit value of ŝ or t̂ that is not below q.
The sizes that §7.3 checks are fixed by the array types.

The workflow functions that these call (`alice_setup`, `bob_encapsulate`,
`alice_decapsulate`) state the same for either parameter set (`specs.fips_set params`), given
buffers of the right sizes. Proof: `alice_setup`'s in `proofs/Api.antt` (the key generated from
the seed, exported in the two formats, is the twin's (ek, dk): `exported`); the others by the
default tactic, from the contracts below.

These are theorems about the twin. That the twin is FIPS 203 is the reviewed claim of
[SPEC-REVIEW.md](SPEC-REVIEW.md); in particular the twin's SampleNTT stops after 2^64 steps
(departure 6), and the code does the same, so the theorems hold on every input and are FIPS
203's outputs whenever every SampleNTT finishes within 2^64 steps.

The twin represents an element of ℤ_q as a natural number, read mod q, and a polynomial as a list of
256 of them. A `PolyElement`'s coefficients `c` are that list, and its invariant keeps each below q,
so the contracts compare the code's lists with the twin's directly.

## The kernels

### Modular arithmetic

| Function | Contract (added to the range it already ensured) | In FIPS 203 terms |
|---|---|---|
| `mod_reduce(a)`, a < 2q | `ensures residue { result ≡ a % fips.q }` | a mod q |
| `mod_add(a, b)` | `ensures residue { result ≡ fips.add_q a b }` | a + b in ℤ_q |
| `mod_sub(a, b)` | `ensures residue { result ≡ fips.sub_q a b }` | a − b in ℤ_q |
| `mont_mul(a, b, b_mont)` | `ensures residue { result ≡ fips.mul_q (fips.mul_q a b) specs.R_INV }` | a · b · R⁻¹ in ℤ_q, for R = 2^16; `specs.R_INV` = 169, since 2^16 · 169 = 3327 · 3329 + 1 |

Each result is also below q, so these say exactly which number the code returns. The default tactic
proves them from the bodies: `mod_reduce`'s and `mod_sub`'s conditional addition of q, and
`mont_mul`'s exact division by 2^16 (the existing `mont_exact`) followed by `mod_reduce`.

### Compression and encoding (Algorithms 5 and 6, §4.2.1)

`poly_element_compress_and_encode(pe_src, d, pb_dst)`, for 1 ≤ d ≤ 12:

```
ensures compressed {
    d < 12 → take (32 * d) pb_dst.new ≡ fips.ByteEncode d (fips.poly_Compress d pe_src.now.c)
}
ensures uncompressed { d ≡ 12 → take 384 pb_dst.new ≡ fips.ByteEncode 12 pe_src.now.c }
ensures rest { drop (32 * d) pb_dst.new ≡ drop (32 * d) pb_dst.old }
```

The 32·d bytes written are ByteEncode_d(Compress_d(f)) for d < 12 and ByteEncode_12(f) for d = 12,
and nothing after them changes.

`poly_element_decode_and_decompress(pb_src, d, pe_dst)`, for 1 ≤ d ≤ 12:

```
ensures decompressed {
    d < 12 → pe_dst.new.c ≡ fips.poly_Decompress d (fips.ByteDecode d (take (32 * d) pb_src.now))
}
ensures decoded {
    d ≡ 12 → result ≡ types.common-Error.NoError → pe_dst.new.c ≡ fips.ByteDecode 12 (take 384 pb_src.now)
}
ensures checked {
    d ≡ 12 → ((result ≡ types.common-Error.NoError)
        ↔ ((i : ℕ) → i < 256 → fips.bits_value 12 0 (drop (i * 12) (fips.BytesToBits pb_src.now)) < fips.q))
}
```

The coefficients are Decompress_d(ByteDecode_d(B)) for d < 12, and ByteDecode_12(B) for d = 12 when
the modulus check passes, where B is the first 32·d bytes of the input. For d = 12 the function
returns `NoError` exactly when every 12-bit value of the input, as the twin's bits_value reads it,
is below q: FIPS 203's modulus check (§7.2), ByteEncode₁₂(ByteDecode₁₂(B)) = B. (The existing
contract says that the result is `NoError` for d < 12.)

`load_u32_le(pb_src, offset)` gains `ensures { little_endian 4 result ≡ take 4 (drop offset pb_src.now) }`:
it reads the four bytes at `offset`, little-endian.

How it is proved (`proofs/Encoding.antt`, `Encode.antt`, `Decode.antt`):

- **Compress_d and Decompress_d, per coefficient, by computation.** The code's multiply-and-shift,
  `(((x · 2580335) >> (32 − d)) + 1) >> 1` masked to d bits, equals the twin's Compress_d(x) for every
  d from 1 to 11 and every x below q; and its `(((y · q) >> (d − 1)) + 1) >> 1`, reduced mod q, equals
  Decompress_d(y) for every d from 1 to 11 and every y below 2^d. AnTT's kernel checks all
  11 · 3329 and 4094 cases (`compress_ok-all`, `decompress_ok-all`), so this holds for every d that
  the function admits, not only the 1, 4, 5, 10 and 11 that ML-KEM-768 and -1024 use.
- **The bit streams.** The proofs use the twin's own ByteEncode_j n a, the list of a's n low bits, as
  the common language. Element j of it is bit j of a (`BEj-at`), so splitting it at n bits is
  splitting a into a mod 2^n and a / 2^n (`BEj-split`); BytesToBits of a little-endian word is the
  word's low bits (`BytesToBits-le`); the twin's bits_value reads ByteEncode_j back as a number
  (`bits_value-BEj`); and BitsToBytes undoes BytesToBits on bytes (`BitsToBytes-BytesToBits`).
- **The encoding loop's invariant**: the bits of the bytes written so far, then the accumulator's
  bits, are the twin's bits of the first i coefficients (ByteEncode_d's inner loop after i steps), and
  the bytes from `cb_dst_written` on are as on entry. One step (`encode-step`) puts a coefficient's
  d bits after the accumulator's, k of them now and the rest after a flush of 4 bytes.
- **The decoding loops' invariant**: the accumulator's bits, then those of the bytes after
  `cb_src_read`, are the input's bits from bit i·d on (inside the inner loop, after the bits already
  gathered into the coefficient); and the coefficients before i are the twin's. Each coefficient is
  then bits_value of the d bits at i·d, which is the coefficient the code gathered.

### Sampling (Algorithm 8, §4.2.2)

`poly_element_sample_cbd_from_bytes(pb_src, eta, pe_dst)`, for eta = 2:

```
ensures sampled { pe_dst.new.c ≡ fips.SamplePolyCBD eta (take (64 * eta) pb_src.now) }
```

The coefficients are SamplePolyCBD_η of the first 64·η bytes. Proof (`proofs/Cbd.antt`): base-4
digit m of the summed word `(x & 0x55555555) + ((x >> 1) & 0x55555555)` is bit 2m plus bit 2m + 1
of x, since no digit of either summand is above 1 and the sum carries nowhere (`digits_add`,
`masked-digit-eq`); those are the two bits that the twin counts from bit 8s + 2m of the input, for
the word x at byte s (`cbd-digit`). The inner loop's invariant says this of every digit still in
`sample_bits`, so coefficient i + j's two digits are the twin's x and y, and the code's
`(x − y) mod 2^32`, plus q if it wrapped, is x − y in ℤ_q (`cbd-coef`).

### The number-theoretic transform (Algorithms 9 and 10, §4.3)

```
fn poly_element_ntt_layer_generic(pe_src, k, len)      // and poly_element_ntt_layer
    ensures layer { fips.NTT_start 256 len 0 k pe_src.old.c ≡ (2 * k, pe_src.new.c) }
fn poly_element_intt_layer_generic(pe_src, k, len)     // and poly_element_intt_layer
    ensures layer { fips.NTTInv_start 256 len 0 k pe_src.old.c ≡ ((k - 1) / 2, pe_src.new.c) }
pub(crate) fn poly_element_ntt(pe_src)
    ensures { pe_src.new.c ≡ fips.NTT pe_src.old.c }
pub(crate) fn poly_element_intt_and_mul_r(pe_src)
    ensures { pe_src.new.c ≡ fips.poly_scalar_mul (fips.NTTInv pe_src.old.c) specs.R }
```

A layer of the code with twiddle index k and block length len does what the twin's NTT_start
(NTTInv_start) does for that len from index k: the same coefficients, and the twin's next index,
2k (or (k − 1)/2). `poly_element_ntt` is exactly f̂ = NTT(f): the twiddle tables hold ζ^BitRev₇(k) · R
mod q, and Montgomery multiplication divides by R, so no Montgomery factor is left.
`poly_element_intt_and_mul_r` is NTT⁻¹(f̂) · R, as its name says: its fixup multiplies by
1441 = 3303 · R² mod q with a Montgomery product, which is multiplication by 3303 · R (`fixup-eq`).

How it is proved (`proofs/NttSpec.antt`, `Tables.antt`):

- **The twiddle table.** Each entry of `ZETA_BIT_REV_TIMES_R`, times R⁻¹ = 169, is
  ζ^BitRev₇(k) mod q (`zetas-table`, by computation, with the twin's own bitRev and ζ_pow), so
  `mont_mul(c, table[k], …)` is the twin's ζ^BitRev₇(k) · c (`twiddle-eq`).
- **One butterfly is one step of NTT_j** (`block-step`): the code writes the same two values as the
  twin, f[j] + t and f[j] − t (or, for NTT⁻¹, f[j] + f[j + len] and ζ · (f[j + len] − f[j])), in the
  other order for NTT, which does not matter since j ≠ j + len.
- **The loops' invariants** say what is left: within a block, the twin's NTT_j from the next j, applied
  to the current coefficients, gives the block's result; within a layer, the twin's NTT_start from the
  next block (with one step of its fuel used for each block done) gives the layer's result. At the
  end nothing is left. In invariants the twin's loops appear through shut wrappers
  (`specs.layer_rest`, `block_rest`, `ilayer_rest`, `iblock_rest`, `zeta_at`), equal to them by
  definition, so that the default tactic takes them as unknowns rather than unfolding them.
- **The seven layers** chain into the twin's NTT_len (NTTInv_len) recursion
  (`NTT_len-layer`, `NTTInv_len-layer`), each layer's contract supplying the twin's next index.

### Multiplication in T_q and the accumulator (Algorithms 11 and 12)

```
fn poly_element_mul_and_accumulate(pe_src1, pe_src2, pa_dst)
    ensures product { specs.acc_adds pa_dst.old pa_dst.new (fips.MultiplyNTTs pe_src1.now.c pe_src2.now.c) }
fn montgomery_reduce_and_add_poly_element_accumulator_to_poly_element(pa_src, pe_dst)
    ensures added { pe_dst.new.c ≡ fips.poly_add pe_dst.old.c (fips.poly_scalar_mul pa_src.old specs.R_INV) }
```

`specs.acc_adds old new h` says that each of the 256 entries, read in ℤ_q, is the old entry plus
h's: `get_or new k 0 % 3329 ≡ fips.add_q (get_or old k 0) (get_or h k 0)`. The accumulator's entries
are not reduced (their bounds are the existing `acc_le` and `acc_grows`), so the contract is a
congruence: the accumulator gains MultiplyNTTs(f̂, ĝ). The reduction then adds the accumulator,
times R⁻¹, to the destination: dst + acc · R⁻¹ in T_q.

How it is proved (`proofs/Multiply.antt`, `Tables.antt`): the odd entries gain a0·b1 + a1·b0. The
even ones gain a0·b0 plus one Montgomery step of a1·b1 (a1·b1·R⁻¹ up to a multiple of q) times
`ZETA_TWO_TIMES_BIT_REV_PLUS_1_TIMES_R[i]`, which is γ_i · R mod q for γ_i = ζ^(2·BitRev₇(i) + 1)
(`gammas-table`, by computation), so a1·b1·γ_i in ℤ_q (`acc-even`). The twin's MultiplyNTTs sets
entries 2i and 2i + 1 to BaseCaseMultiply's pair (`MultiplyNTTs-at`). In the reduction, one
Montgomery step is multiplication by R⁻¹ mod q (`mont-step`), and the code's subtraction of 2q and
two conditional additions of q reduce any value below 3q (`reduce3`).

### Coefficient-wise arithmetic

```
fn poly_element_add_in_place(pe_src2, pe_dst)      ensures { pe_dst.new.c ≡ fips.poly_add pe_dst.old.c pe_src2.now.c }
fn poly_element_sub_from_in_place(pe_src1, pe_dst) ensures { pe_dst.new.c ≡ fips.poly_sub pe_src1.now.c pe_dst.old.c }
fn poly_element_mul_r(pe_src, pe_dst)               ensures { pe_dst.new.c ≡ fips.poly_scalar_mul pe_src.now.c specs.R }
```

f + g, f − g in R_q (or T_q), and f · R: `mul_r`'s Montgomery product by RSQR = R² mod q is
multiplication by R (`proofs/Pointwise.antt`).

### Vectors

```
fn vector_ntt(pv_src)
    ensures { specs.polys pv_src.new ≡ fips.vec_NTT (specs.polys pv_src.old) }
fn vector_intt_and_mul_r(pv_src)
    ensures { specs.polys pv_src.new ≡ map (λ f. fips.poly_scalar_mul f specs.R) (fips.vec_NTTInv (specs.polys pv_src.old)) }
fn vector_mul_r(pv_src, pv_dst)
    ensures { specs.polys pv_dst.new ≡ map (λ f. fips.poly_scalar_mul f specs.R) (specs.polys pv_src.now) }
fn vector_mont_dot_product(pv_src1, pv_src2, pe_dst, pa_tmp)
    ensures {
        pe_dst.new.c ≡ fips.poly_scalar_mul
            (fips.innerProductNTT (length pv_src1.now) (specs.polys pv_src1.now) (specs.polys pv_src2.now)) specs.R_INV
    }
```

```
fn vector_set_zero(pv_src)
    ensures { specs.polys pv_src.new ≡ fips.vec_zero (length pv_src.old) }
fn matrix_vector_mont_mul_and_add(pm_src1, pv_src2, pv_dst, pa_tmp, n_rows)
    ensures {
        specs.polys pv_dst.new ≡ fips.vec_add n_rows (specs.polys pv_dst.old)
            (map (λ f. fips.poly_scalar_mul f specs.R_INV)
                (fips.MulVectorNTT n_rows (specs.matrix n_rows pm_src1.now) (specs.polys pv_src2.now)))
    }
fn vector_compress_and_encode(pv_src, d, pb_dst)
    ensures compressed { d < 12 → pb_dst.new ≡ fips.vec_ByteEncode d (fips.vec_Compress d (specs.polys pv_src.now)) }
    ensures uncompressed { d ≡ 12 → pb_dst.new ≡ fips.vec_ByteEncode 12 (specs.polys pv_src.now) }
fn vector_decode_and_decompress(pb_src, d, pv_dst) -> Error
    ensures decompressed {
        d < 12 → specs.polys pv_dst.new ≡ fips.vec_Decompress d (fips.vec_ByteDecode (length pv_dst.old) d pb_src.now)
    }
    ensures decoded {
        d ≡ 12 → result ≡ types.common-Error.NoError
            → specs.polys pv_dst.new ≡ fips.vec_ByteDecode (length pv_dst.old) 12 pb_src.now
    }
    ensures checked {
        d ≡ 12 → ((result ≡ types.common-Error.NoError)
            ↔ ((i : ℕ) → i < length pv_dst.old → (t : ℕ) → t < 256
                → fips.bits_value 12 0 (drop (t * 12) (fips.BytesToBits (drop (i * 384) pb_src.now))) < fips.q))
    }
fn matrix_transpose(pm_src, n_rows)
    ensures { specs.matrix n_rows pm_src.new ≡ fips.transpose n_rows (specs.matrix n_rows pm_src.old) }
```

`specs.polys` lists the coefficients of each PolyElement of a slice: the twin's PolyVector, and
`specs.matrix n pm` reads a slice that holds an n × n matrix row by row (entry (i, j) is polynomial
i·n + j) as the twin's PolyMatrix. The dot product is v̂ᵀ ∘ ŵ times R⁻¹, and the matrix-vector
product adds (Â ∘ v̂) · R⁻¹ to the destination (`proofs/Vectors.antt`, `Matrix.antt`): an
accumulator holds the sum of the first j products in ℤ_q, the twin's innerProductNTT after j steps
(`specs.inner_prefix`, `inner-snoc`), and row i of the twin's MulVectorNTT is the inner product of
Â's row i with v̂ (`MulVectorNTT-row`). The vector encoding and decoding loops apply the polynomial
contracts above to each 32·d-byte block (`proofs/VectorCodec.antt`); for d = 12 the vector is
decoded exactly when every polynomial passes its modulus check. The transpose's loop invariant says
where each entry now comes from (`specs.swap_idx`); entry (r, c) of the row-by-row layout is at
r·n + c and nowhere else (`idx-inj`), so each swap moves exactly the pair it names. For these,
`poly_element_mul_and_accumulate_aux` states which matrix entry it multiplies, and
`wipe_slice_u16` that it keeps the slice's length.


## Hashing (§4.1)

`MlKemHashState` (`hash.rt`) wraps rattle-sha3's `KeccakState`, which is proved at the pinned
commit against the FIPS 202 twin. Its methods state what the state holds in rattle-sha3's
terms (`mlkem/specs/Hash.antt`): `specs.absorbed_by h m` (the sponge has the rate and padding
byte of h's algorithm and has absorbed m), `specs.holds_by h m j` (and has given the first j
bytes of its output) and `specs.stream a m n` (the first n bytes of algorithm a's output on m):

```
fn init(&mut self)       ensures absorbed { specs.absorbed_by self.new [] }
fn append(&mut self, data: &[u8])
    ensures absorbs { (m : List ℕ) → specs.absorbed_by self.old m → specs.absorbed_by self.new (m ++ data.now) }
fn result(&mut self, output: &mut [u8])
    ensures digest { (m : List ℕ) → specs.absorbed_by self.old m → output.new ≡ specs.stream self.old.alg m (length output.old) }
fn extract(&mut self, output: &mut [u8], wipe: bool)
    ensures output { (m : List ℕ) (j : ℕ) → specs.holds_by self.old m j
        → output.new ≡ drop j (specs.stream self.old.alg m (j + length output.old)) }
    ensures squeezed { (m : List ℕ) (j : ℕ) → specs.holds_by self.old m j → wipe ≡ false
        → specs.holds_by self.new m (j + length output.old) }
```

The functions after the impl gather the steps that SymCrypt's `mlkem.rs` writes out at each use,
and state them as FIPS 203's functions (rattle-sha3's `output-sha3_256`, `output-sha3_512` and
`output-shake256` turn the stream into the FIPS 202 twin's SHA3-256, SHA3-512 and SHAKE256):

```
pub(crate) fn hash_g(st, a: &[u8], b: &[u8], out: &mut [u8])   // out of 64 bytes
    ensures { out.new ≡ fips202.sha3_512 (a.now ++ b.now) }           // G(a ‖ b), both halves
pub(crate) fn hash_h(st, a: &[u8], b: &[u8], out: &mut [u8])   // out of 32 bytes
    ensures { out.new ≡ fips.H (a.now ++ b.now) }
pub(crate) fn hash_j(st, a: &[u8], b: &[u8], out: &mut [u8])   // out of 32 bytes
    ensures { out.new ≡ fips.J (a.now ++ b.now) }
pub(crate) fn prf(st, s: &[u8], n: u8, out: &mut [u8])
    ensures { out.new ≡ fips202.shake256 (s.now ++ [ n ]) (length out.old) }   // PRF_η(s, n), 64η = |out|
pub(crate) fn xof_absorb(st, rho: &[u8], j: u8, i: u8)
    ensures { st.new.alg ≡ types.hash-MlKemHashAlg.Shake128 }
    ensures absorbed { specs.absorbed_by st.new (rho.now ++ [ j, i ]) }        // XOF.Absorb(ρ ‖ j ‖ i)
```

Proofs in `proofs/Hash.antt`.

## SampleNTT (Algorithm 7, §4.2.2)

```
pub(crate) fn poly_element_sample_ntt_from_shake128(p_state, pe_dst)
    requires { p_state.old.alg ≡ types.hash-MlKemHashAlg.Shake128 }
    ensures sampled { (B : List ℕ) → specs.absorbed_by p_state.old B → pe_dst.new.c ≡ fips.SampleNTT B }
fn load_u16_le(pb_src, offset) -> u16
    ensures { result ≡ get_or pb_src.now offset 0 + 256 * get_or pb_src.now (offset + 1) 0 }
```

For every message B that the SHAKE128 state has absorbed, the polynomial is the twin's
SampleNTT(B). FIPS 203's loop has no bound; the twin's stops after `SampleNTT_fuel` = 2^64 steps
and returns the coefficients accepted so far followed by zeros
([SPEC-REVIEW.md](SPEC-REVIEW.md), departure 6). The code now does the same: a `u128` count of
the steps left (`steps_left`), and a second loop that writes zeros after the coefficients
accepted, which runs only if the count ran out. So the function terminates, and it, and its
callers, are `#[total]`. The bound is never met in practice: 2^64 steps read 2^65 candidates.

How it is proved: the twin's XOF reads the bytes of SHAKE128(B) in order (`proofs/Xof.antt`,
`SampleNTT-stream`, from rattle-sha3's `output-at` and `absorbed-eq`), so the twin's SampleNTT
is `specs.sample_loop` (`specs/Sample.antt`) on that byte stream. The loop's invariant
(`proofs/Sample.antt`) says that the 24-byte buffer holds the stream's next bytes, that the
coefficients below i are the twin's accepted ones (`specs.accepted`), and that the rest of the
twin's loop, from the current step with `steps_left` of its fuel, gives the result; each step of
the code is one step of `sample_loop` (`step-accepted`). `InternalComputationTemporaries::new`
states that every vector, polynomial and the accumulator are zero, and that no hash algorithm is
chosen yet.

## K-PKE and ML-KEM's internal algorithms (Algorithms 13 to 18)

What a key holds is stated by three predicates (`mlkem/specs/Lib.antt`), with k =
`key.params.n_rows` and the key's parameter set `specs.set_of key`:

- `specs.ek_ready key ek`: the key can encapsulate to ek as K-PKE.Encrypt reads ek. Its t̂ is
  ByteDecode₁₂ of ek's first 384k bytes, its `a_transpose` is Âᵀ for Â = SampleMatrix(ρ), ρ
  the 32 bytes after them, and its `encaps_key_hash` is H(ek).
- `specs.dk_ready key dk`: the key can decapsulate as dk does in ML-KEM.Decaps_internal. It is
  `ek_ready` for dk's ek (bytes 384k to 768k + 32), its ŝ is ByteDecode₁₂ of dkPKE (the first
  384k bytes), and its hash and z are dk's h and z.
- `specs.generated key d z`: the key holds what K-PKE.KeyGen(d) gives. Its encoded t̂ and ρ are
  ekPKE, ByteEncode₁₂ of its ŝ is dkPKE, its hash is H(ekPKE), and its z is z.

```
fn key_expand_public_matrix_from_public_seed(public_seed, n_rows, a, p_shake_state_work)
    ensures { specs.matrix n_rows a.new ≡ fips.SampleMatrix n_rows public_seed.now }
fn sample_vector_cbd(s, n0, eta, cbd_sample_buffer, pv, p_state)
    ensures { specs.polys pv.new ≡ (fips.SampleVector (length pv.old) eta s.now n0).0 }
fn add_sampled_vector_cbd(s, n0, eta, cbd_sample_buffer, pe_tmp, pv, p_state)
    ensures { specs.polys pv.new ≡ fips.vec_add (length pv.old) (specs.polys pv.old) (fips.SampleVector (length pv.old) eta s.now n0).0 }
fn key_expand_from_private_seed(pk_mlkem_key, p_comp_temps)
    ensures generated { specs.generated pk_mlkem_key.new pk_mlkem_key.old.private_seed pk_mlkem_key.old.private_random }
fn k_pke_encrypt(pk_mlkem_key, pb_random, r_outer, pb_ciphertext, p_comp_temps)
    ensures encrypted { (ek : List ℕ) → specs.ek_ready pk_mlkem_key.now ek
        → pb_ciphertext.new ≡ fips.K_PKE_Encrypt (specs.set_of pk_mlkem_key.now) ek pb_random.now r_outer.now }
fn encapsulate_internal(pk_mlkem_key, pb_agreed_secret, pb_ciphertext, pb_random, p_comp_temps) -> Error
    ensures encapsulated { (ek : List ℕ) → specs.ek_ready pk_mlkem_key.now ek
        → (length pb_agreed_secret.old ≡ 32) → (length pb_ciphertext.old ≡ specs.ciphertext_size pk_mlkem_key.now.params)
        → (pb_agreed_secret.new, pb_ciphertext.new) ≡ fips.Encaps_internal (specs.set_of pk_mlkem_key.now) ek pb_random.now }
fn k_pke_decrypt(pk_mlkem_key, pb_read_ciphertext, pb_decrypted_random, p_comp_temps)
    ensures decrypted { (dk_pke : List ℕ)
        → specs.polys (take pk_mlkem_key.now.params.n_rows pk_mlkem_key.now.s) ≡ fips.vec_ByteDecode pk_mlkem_key.now.params.n_rows 12 dk_pke
        → pb_decrypted_random.new ≡ fips.K_PKE_Decrypt (specs.set_of pk_mlkem_key.now) dk_pke pb_read_ciphertext.now }
pub(crate) fn decapsulate(pk_mlkem_key, pb_ciphertext, pb_agreed_secret) -> Error
    ensures decapsulated { (dk : List ℕ) → specs.dk_ready pk_mlkem_key.now dk
        → (length pb_ciphertext.now ≡ specs.ciphertext_size pk_mlkem_key.now.params)
        → (length pb_agreed_secret.old ≡ 32) → (pk_mlkem_key.now.has_private_key ≡ true)
        → pb_agreed_secret.new ≡ fips.Decaps_internal (specs.set_of pk_mlkem_key.now) dk pb_ciphertext.now }
```

`encapsulate_ex` has `encapsulate_internal`'s contract. `encapsulate_internal` and `decapsulate`
also keep their earlier clauses (they return `NoError` given buffers of the right sizes).
`const_time_slices_equal` now ensures `(result ≡ true) ↔ (a.now ≡ b.now)`, and the
constant-time copies `b.new ≡ take copy_size a.now ++ drop copy_size b.old`.

How they are proved (`proofs/Kpke.antt`, `Algebra.antt`, `Kem.antt`):

- **Sampling.** The twin's SampleVector is, in closed form, the k polynomials
  SamplePolyCBD_η(PRF_η(s, N + j)) (`SampleVector-closed`, `specs.cbd_vec`); each step of
  `sample_vector_cbd` is `prf` and the CBD kernel (`prf-cbd`). The matrix loops' invariant
  (`specs.matrix_done`) says which entries are SampleNTT(ρ ‖ j ‖ i) so far.
- **The Montgomery factors cancel.** The kernels compute NTT⁻¹ times R and the matrix and dot
  products times R⁻¹, and the code multiplies by R (`vector_mul_r`) where SymCrypt does; the
  twin has none of these. `NTTInv-unscale` (NTT⁻¹(f · R⁻¹) · R = NTT⁻¹(f), since NTT⁻¹ is
  linear) and `MulVectorNTT-unscale` (Â ∘ (v̂ · R), times R⁻¹, is Â ∘ v̂) remove them, through
  `MultiplyNTTs-scale` and the inverse transform's `NTTInv_len-scale`.
- **Each algorithm, step by step** (`keygen-eq`, `encrypt-eq`, `decrypt-eq`, `decaps-eq`): the
  code's sequence of kernel contracts, with the sizes k·d_u·32 and d_v·32 of the ciphertext's
  parts (`cbu-eq`), is the twin's definition unfolded.
- **Implicit rejection.** The comparison is true exactly when c′ = c, and the copy size
  `(successful as u32).wrapping_sub(1) & 32` is 0 when it is true and 32 when it is false
  (`mask-copy`), so the secret is K′ or K̄ = J(z ‖ c), as the twin's `Decaps_internal` selects.

## The key formats and checks (§7.2 and §7.3)

```
pub(crate) fn key_set_value(pb_src, format, pk_mlkem_key) -> Error
    ensures frame { pk_mlkem_key.new.params ≡ pk_mlkem_key.old.params }
    ensures seed {
        (format ≡ types.key-Format.PrivateSeed) → (length pb_src.now ≡ 64)
        → (result ≡ types.common-Error.NoError) × (pk_mlkem_key.new.has_private_key ≡ true)
        × specs.generated pk_mlkem_key.new (take 32 pb_src.now) (drop 32 pb_src.now)
    }
    ensures encapsulation_key {
        (format ≡ types.key-Format.EncapsulationKey) → (length pb_src.now ≡ 384 * pk_mlkem_key.old.params.n_rows + 32)
        → ((result ≡ types.common-Error.NoError) ↔ (fips.Encaps_KeyCheck (specs.set_of pk_mlkem_key.old) pb_src.now ≡ true))
        × (result ≡ types.common-Error.NoError → specs.ek_ready pk_mlkem_key.new pb_src.now)
    }
    ensures decapsulation_key {
        (format ≡ types.key-Format.DecapsulationKey) → (length pb_src.now ≡ 2 * (384 * pk_mlkem_key.old.params.n_rows) + 3 * 32)
        → ((result ≡ types.common-Error.NoError) ↔ (specs.dk_accepted (specs.set_of pk_mlkem_key.old) pb_src.now ≡ true))
        × (result ≡ types.common-Error.NoError
            → specs.dk_ready pk_mlkem_key.new pb_src.now × (pk_mlkem_key.new.has_private_key ≡ true))
    }
pub(crate) fn key_get_value(pk_mlkem_key, pb_dst, format) -> Error
    ensures encapsulation_key {   // given the format and 384k + 32 bytes
        (result ≡ types.common-Error.NoError)
        × (pb_dst.new ≡ take (384 * k) pk_mlkem_key.now.encoded_t ++ pk_mlkem_key.now.public_seed) }
    ensures decapsulation_key {   // given the format, 768k + 96 bytes and has_private_key
        (result ≡ types.common-Error.NoError)
        × (pb_dst.new ≡ fips.vec_ByteEncode 12 (specs.polys (take k pk_mlkem_key.now.s))
              ++ (take (384 * k) pk_mlkem_key.now.encoded_t
              ++ (pk_mlkem_key.now.public_seed ++ (pk_mlkem_key.now.encaps_key_hash ++ pk_mlkem_key.now.private_random)))) }
```

A 64-byte seed d ‖ z gives the key that K-PKE.KeyGen(d) generates, with z; an encapsulation key
is accepted exactly when it passes §7.2's modulus check, and the key then holds it; a
decapsulation key exactly when `specs.dk_accepted` holds (the modulus check on ŝ, then on t̂,
then the hash check, in SymCrypt's order), and the key then holds it. Export writes the twin's
ek = ByteEncode₁₂(t̂) ‖ ρ and dk = ByteEncode₁₂(ŝ) ‖ ek ‖ H(ek) ‖ z. Proofs in
`proofs/Formats.antt`: the import's early returns are the checks that fail (`mc-iff` for each
modulus check, `dkc-eq` for the hash check), and on success the key's fields are the slices of
the input that `ek_ready` and `dk_ready` name.

## The modulus check

The d = 12 decoders' `checked` clauses say that decoding succeeds exactly when every 12-bit value
read from the input is below q. FIPS 203 §7.2 states the modulus check as
ByteEncode₁₂(ByteDecode₁₂(B)) = B, which is how the twin's `Encaps_KeyCheck` is written.
`proofs/ModCheck.antt` proves that the two agree, for every k and every B of 384·k bytes:

```
pub modulus-check : (n : ℕ) (B : List ℕ) → length B ≡ 384 * n → bytes B
  → (bytes_eq (vec_ByteEncode 12 (vec_ByteDecode n 12 B)) B ≡ true)
    ↔ ((i : ℕ) → i < n → (t : ℕ) → t < 256 → bits_value 12 0 (drop (t * 12) (BytesToBits (drop (i * 384) B))) < 3329)
```

ByteDecode₁₂ reduces each 12-bit value v mod q, and ByteEncode₁₂ writes the 12 bits of v mod q,
which are v's bits exactly when v < q; BitsToBytes and BytesToBits undo each other on whole
bytes. Key import uses it to state its checks as the twin's.

## Checks that the contracts can fail

Each change below was planted in `mlkem/src/ntt.rt` and the build refused it; each was then
reverted. The code changes keep the code's safety claims true (ranges, overflow, the PolyElement
invariant) and make the functional contract false, so no proof of it can exist; where a refusal is
reported in a proof file, that proof's step no longer fits the changed code. The rows that say
"stated with" change a contract instead, to show that its proof is not vacuous.

| Planted bug | Contract it breaks | Refused at |
|---|---|---|
| `mont_mul`'s contract stated with 170 for R⁻¹ = 169 | `mont_mul` residue | the default tactic: goal false |
| `mod_add` returns `mod_reduce(a + b + 1)` | `mod_add` residue | the default tactic: goal false |
| `mod_sub` computes `b − a` | `mod_sub` residue | the default tactic: goal false |
| compression without the rounding `+ 1` | `compressed` (e.g. Compress₁(833) = 1, but the code gives 0) | `Encode.antt` |
| the flush writes `u32::to_be_bytes` | `compressed`, `uncompressed` | `Encode.antt` |
| decompression without the rounding `+ 1` | `decompressed` | `Decode.antt` |
| `load_u32_le` swaps its first two bytes | `load_u32_le` | `Encode.antt` |
| CBD computes `(c >> 2) − (c & 3)` | `sampled` | `Cbd.antt` |
| CBD writes coefficient i + 7 − j | `sampled` | `Cbd.antt` |
| NTT butterfly `mod_sub(t, c0)` | `layer`, hence `poly_element_ntt` | `NttSpec.antt` |
| NTT layers 1 and 2 swapped | `poly_element_ntt` | `NttSpec.antt` |
| INTT butterfly `mod_sub(c0, c1)` | `layer`, hence `poly_element_intt_and_mul_r` | `NttSpec.antt` |
| INTT fixup 1442 (with its Montgomery twin 13406) | `poly_element_intt_and_mul_r` | `NttSpec.antt` |
| d = 12 modulus check `coefficient >= Q - 1` | `checked` | the default tactic: goal false |
| `checked` stated with 3330 for q | `checked` | the default tactic: goal false |
| base multiplication `a1b0 = a1 * b1` | `product` | `Multiply.antt` |
| `ZETA_TWO_TIMES_BIT_REV_PLUS_1_TIMES_R[1]` = 1104 for 1103 | `product` | `Tables.antt` (the table check) |
| the reduction drops the destination (`c = a`) | `added` | `Multiply.antt` |
| `added` stated with 170 for R⁻¹ | `added` | `Multiply.antt` |
| `sub_from_in_place` computes dst − src1 | `poly_element_sub_from_in_place` | `Pointwise.antt` |
| RSQR 1354 (with its Montgomery twin 48310) | `poly_element_mul_r` | `Pointwise.antt` |
| `vector_ntt` starts at polynomial 1 | `vector_ntt` | the loop's initial invariant |
| the dot product multiplies v1[i] by v1[i] | `vector_mont_dot_product` | `Vectors.antt` |
| the matrix entry read as (j, i) for (i, j) | `product` of the aux, hence `matrix_vector_mont_mul_and_add` | `Matrix.antt` |
| `vector_compress_and_encode` encodes the polynomials in reverse order | `compressed`, `uncompressed` | `VectorCodec.antt` |
| `vector_decode_and_decompress` reads the blocks in reverse order | `decompressed`, `decoded` | `VectorCodec.antt` |
| `vector_set_zero` skips the last polynomial | `vector_set_zero` | `VectorCodec.antt` |
| `vector_decode_and_decompress` ignores a failed modulus check | `checked` (and `decoded`) | `VectorCodec.antt` |
| `matrix_transpose` swaps an entry with itself | `matrix_transpose` | `Matrix.antt` |
| `matrix_transpose`'s contract stated with no transpose | `matrix_transpose` | the default tactic: goal false |

### The rerunnable plants (`tools/plant_bugs.py`)

For the contracts of the hashing wrappers, SampleNTT, K-PKE, ML-KEM, the key formats and the public
functions, `python3 -I tools/plant_bugs.py` plants each of these in turn, builds `//mlkem`, and
restores the file ([REPRODUCING.md](REPRODUCING.md#planted-bugs)); it reported all 23 refused.
Declarations in `proofs/` are named as the build names them. Two plants (marked †) are refused
where a proof names a fact of the code by its label, which the change renames; each has a
companion that keeps the code's shape and is refused at a false goal.

| Plant | Change | Contract it breaks | Refused at |
|---|---|---|---|
| `hash-g-order` | `hash_g` absorbs b, then a | `hash_g` | `Hash.antt`, `hash-hash_g-returns` |
| `hash-j-shake128` | `hash_j` runs SHAKE128 | `hash_j` | `Hash.antt`, `hash-hash_j-returns` |
| `prf-index` | `prf` absorbs s ‖ n ‖ 0 | `prf` | `Hash.antt`, `hash-prf-returns` |
| `xof-coordinates` | `xof_absorb` absorbs ρ ‖ i ‖ j (Â transposed) | `xof_absorb` | the default tactic: goal false |
| `samplentt-d2` | d₂ read with `>> 3` | `sampled` | `Sample.antt`, the loop's invariant (`omega` gives a counterexample) |
| `samplentt-no-count` | `steps_left -= 0`: the count never falls | termination (`#[total]`) | the default tactic: the loop's measure does not decrease (`sample-smaller`); and `Sample.antt` |
| `keygen-g-draft` | G(d), FIPS 203 ipd's, for G(d ‖ k) | `generated` | `Kem.antt`, `key_expand_from_private_seed-returns-clause-generated` |
| `keygen-e-offset` | e sampled from PRF(σ, 0), …, as s is | `generated` | the same |
| `encrypt-e2-index` | e₂ from PRF(r, 2k + 1) | `encrypted` | `Kem.antt`, `k_pke_encrypt-returns-clause-encrypted` |
| `decrypt-add` † | w = v + NTT⁻¹(ŝᵀ ∘ NTT(u)) | `decrypted` | `Kem.antt`, `k_pke_decrypt-returns-clause-decrypted` |
| `decrypt-t-for-s` | t̂ in place of ŝ | `decrypted` | the same |
| `encaps-k-half` | K from G's second half (K = r) | `encapsulated` | `Kem.antt`, `encapsulate_internal-returns-clause-encapsulated` |
| `compare-inverted` | the constant-time compare returns `diff != 0` | `const_time_slices_equal_impl` | `Common.antt`, `common-const_time_slices_equal_impl-returns` |
| `decaps-compare-inverted` † | `!` on the re-encryption comparison where decapsulation uses it | `decapsulated` | `Kem.antt`, `decapsulate-returns-clause-decapsulated` |
| `decaps-select-swapped` | the copy size from `(!successful) as u32`: K̄ when c′ = c, K′ otherwise | `decapsulated` | the same (`mask-copy` no longer applies) |
| `decaps-j-order` | K̄ = J(c ‖ z) | `decapsulated` | the same |
| `ek-import-no-modcheck` | an encapsulation key whose t fails the modulus check returns `NoError` | `encapsulation_key` of `key_set_value` | `Formats.antt`, `key_set_value-returns-then-not-eq-3-clause-encapsulation_key` |
| `ek-import-hash-order` | the imported key's hash is H(ρ ‖ t) | `encapsulation_key` (`ek_ready`) | `Formats.antt`, `key_set_value-returns-clause-encapsulation_key` |
| `dk-import-s-modcheck` | a decapsulation key whose ŝ fails the modulus check returns `NoError` | `decapsulation_key` of `key_set_value` | `Formats.antt`, `key_set_value-returns-then-not-eq-clause-decapsulation_key` |
| `dk-import-no-hashcheck` | the hash check skipped (`if false && …`) | `decapsulation_key` | `Formats.antt`, `key_set_value-returns-clause-decapsulation_key` (and the early return's answer) |
| `dk-export-order` | z written where H(ek) goes | `decapsulation_key` of `key_get_value` | `Formats.antt`, `key_get_value-returns-clause-decapsulation_key` |
| `api-keygen-set` | `generate_768` stated with ML-KEM-1024 | `generate_768` | the default tactic: goal false |
| `api-dk-check-fips` | `decapsulate_768`'s `checked` stated with FIPS 203's hash check alone | `decapsulate_768` | the default tactic: goal false |

## Not yet proved

- That the twin is FIPS 203: reviewed line by line ([SPEC-REVIEW.md](SPEC-REVIEW.md)), and
  checked against the known answers, not proved. The public theorems are FIPS 203's outputs
  given that review, and given SampleNTT finishing within 2^64 steps.
- The `prove!`s in the bodies (SymCrypt's `debug_assert!`s, and the success of the inner calls
  of `generate_*` and `decapsulate`) are checked, but by Rattle's threat model they are no part
  of a theorem.
- Out of scope here: ML-KEM-512, the randomised wrappers (FIPS 203's ML-KEM.KeyGen and
  ML-KEM.Encaps, which draw from an RBG; the API takes the caller's randomness), constant time,
  and the erasure of intermediate values.
