# CCTV's ML-KEM vectors

The files here come, unchanged, from C2SP's CCTV project,
https://github.com/C2SP/CCTV/tree/b88c4b206254/ML-KEM (commit b88c4b206254), where they are
dedicated to the public domain under CC0 1.0: the ML-KEM-768 and ML-KEM-1024 files of its
`intermediate/`, `modulus/`, `strcmp/` and `unluckysample/` folders, with `/` written as `-`.
CCTV's README there describes them; this note is ours.

- `intermediate-*`: the intermediate values of one key generation, encapsulation and
  decapsulation.
- `modulus-*`: encapsulation keys that must fail FIPS 203's modulus check.
- `strcmp-*`: ciphertexts that catch a decapsulation comparing with `strcmp`.
- `unluckysample-*`: keys whose matrix needs an unusually long run of XOF output.

CCTV's README says that these vectors follow FIPS 203's initial public draft (with the
correction of its matrix indices), whose key generation hashes G(d) where the final standard
hashes G(d ‖ k). So key generation's outputs from d differ under the final standard; see
docs/PORTING.md and tests/vectors.py for how the tests use them.

The README also defines an "accumulated" test (a SHAKE-128 stream of random inputs, and a
SHAKE-128 hash of the outputs of 10,000 or 1,000,000 key generations, encapsulations and
decapsulations) and publishes its hashes, made with the draft's key generation. The driver's
`accumulate` request runs that procedure; its `accumulate-without-dk` request runs the
variant in Go's crypto/mlkem tests, whose hashes are for the final standard.
