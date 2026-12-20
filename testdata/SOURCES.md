# Test data sources

Fetched on 20 December 2026, pinned to these commits. SHA-256 of each file follows.

- `acvp/`: NIST ACVP-Server, https://github.com/usnistgov/ACVP-Server, commit c719d09ba78c, `gen-val/json-files/ML-KEM-keyGen-FIPS203/` and `ML-KEM-encapDecap-FIPS203/`. From the National Institute of Standards and Technology; its
  notice is in `third_party/acvp/NOTICE.txt`.
- `wycheproof/`: C2SP Wycheproof, https://github.com/C2SP/wycheproof, commit cb2308fa39a7, `testvectors_v1/mlkem_768_*.json` and `mlkem_1024_*.json`. Apache License 2.0.
- `cctv/`: C2SP CCTV, https://github.com/C2SP/CCTV, commit b88c4b206254, `ML-KEM/` (README, and the ML-KEM-768 and ML-KEM-1024 files of `intermediate/`, `modulus/`, `strcmp/` and `unluckysample/`, with `/` written as `-`). CC0 1.0.

- Go's accumulated-test hashes (quoted in `tests/vectors.py`, not a file here): golang/go,
  commit 203c30e5a71d, `src/crypto/mlkem/mlkem_test.go`, lines 238 to 247, `TestAccumulated`,
  for ML-KEM-768 under final FIPS 203 (100, 10,000 and 1,000,000 tests). BSD 3-Clause.
  https://github.com/golang/go/blob/203c30e5a71d/src/crypto/mlkem/mlkem_test.go#L238-L247

```
47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122  acvp/ML-KEM-encapDecap-FIPS203-expectedResults.json
42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055  acvp/ML-KEM-encapDecap-FIPS203-internalProjection.json
ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d  acvp/ML-KEM-encapDecap-FIPS203-prompt.json
f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f  acvp/ML-KEM-keyGen-FIPS203-expectedResults.json
1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713  acvp/ML-KEM-keyGen-FIPS203-internalProjection.json
41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec  acvp/ML-KEM-keyGen-FIPS203-prompt.json
da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e  wycheproof/mlkem_1024_encaps_test.json
cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5  wycheproof/mlkem_1024_keygen_seed_test.json
a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c  wycheproof/mlkem_1024_semi_expanded_decaps_test.json
17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a  wycheproof/mlkem_1024_test.json
9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713  wycheproof/mlkem_768_encaps_test.json
fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4  wycheproof/mlkem_768_keygen_seed_test.json
e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a  wycheproof/mlkem_768_semi_expanded_decaps_test.json
c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90  wycheproof/mlkem_768_test.json
97c8e10fe83d4512edf8d37d8344cdc4a6dde321bac22a098b2ef3793cc3dd4d  cctv/README.md
af15ceb9c7129a152e0a9d66caabe0567b566b949bacfe8349c6a3c4b46cb64a  cctv/intermediate-ML-KEM-1024.txt
4cdeed48a917ec2825a49a03815c31692d51b4be0b6850a0abc56cb39bab1f84  cctv/intermediate-ML-KEM-768.txt
5792e788280ecdf5be7bfd2d8b66e18a0f9b9c80f4beb1d801fd27d20e882bf7  cctv/modulus-ML-KEM-1024.txt.gz
22308df988866e2731c9b79bfa0ce754ea962a77b198436d56bde6481a526af7  cctv/modulus-ML-KEM-768.txt.gz
5059fcb4d5912c37bef560e92608799b576cf785bc20708688f65ffcfca4adfb  cctv/strcmp-ML-KEM-1024.txt
2b09aa46d8b1c7b9a549a25f009cbd3937b98df177e868d3eb6395930079e4fa  cctv/strcmp-ML-KEM-768.txt
8da6cdb2fb0d4e2223dfa5229ec97d4ded7b93bd8b2202e9a7533850c817b8cd  cctv/unluckysample-ML-KEM-1024.txt
fede6f787581dc708e5c3337d7e49de33333d23023470668cd0588b65ad0ba90  cctv/unluckysample-ML-KEM-768.txt
```
