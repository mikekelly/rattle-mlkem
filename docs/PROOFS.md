# Functional proofs: the kernels against the FIPS 203 twin

`mlkem/` is proved safe (`docs/PORTING.md`): no panic, every index in bounds, no overflow. Every
function except SampleNTT and its callers is also proved total; those are `#[partial]`, so their
termination is not proved. On top of that, the arithmetic, encoding, binomial-sampling,
transform, multiplication and linear-algebra kernels of `mlkem/src/ntt.rt` (28 functions, and the
32-bit load helper, whose contract cites Rattle's `little_endian`) have functional contracts that
cite the FIPS 203 twin, `fips203/specs/Fips203.antt` (imported in `ntt.rt` as `fips`), as rattle-sha3's
`keccak_permute` cites the FIPS 202 twin. Each is proved for every input that its `requires` admits,
and the build checks every proof. The proofs are in `mlkem/proofs/`; `specs.X` names are in
`mlkem/specs/Lib.antt`.

The twin represents an element of ℤ_q as a natural number, read mod q, and a polynomial as a list of
256 of them. A `PolyElement`'s coefficients `c` are that list, and its invariant keeps each below q,
so the contracts compare the code's lists with the twin's directly.

## What is proved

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


### What the modulus-check contract states

The d = 12 decoders' `checked` clauses say that decoding succeeds exactly when every 12-bit value
read from the input is below q. FIPS 203 §7.2 states the modulus check as
ByteEncode₁₂(ByteDecode₁₂(B)) = B, which is how the twin's `Encaps_KeyCheck` is written. The two
agree on inputs of the right length: ByteDecode₁₂ reduces each 12-bit value mod q, so re-encoding
gives the same 12 bits back exactly when the value was already below q; the scalar fact was
checked for all 4,096 12-bit values. No theorem here connects the two formulations, so what is
proved is the first one.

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

## Not yet proved

- SampleNTT (`poly_element_sample_ntt_from_shake128`), which is `#[partial]`, and the hashing calls
  (`hash.rt`).
- Everything above these kernels (`lib.rt`): key generation, encapsulation and decapsulation against
  the twin's K-PKE and ML-KEM algorithms. The kernels' contracts are stated so that such a proof can
  compose them: the NTT is exact, the Montgomery factors are explicit (NTT⁻¹ and `mul_r` multiply
  by R, the products and the accumulator's reduction by R⁻¹), and the vector and matrix functions
  are stated on the twin's PolyVector and PolyMatrix.
