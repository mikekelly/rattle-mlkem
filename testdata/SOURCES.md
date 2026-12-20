# Test data sources

Fetched on 20 December 2026, pinned to these commits. SHA-256 of each file follows.

- `acvp/`: NIST ACVP-Server, https://github.com/usnistgov/ACVP-Server, commit c719d09ba78c, `gen-val/json-files/ML-KEM-keyGen-FIPS203/` and `ML-KEM-encapDecap-FIPS203/`. Works of the US government.
- `wycheproof/`: C2SP Wycheproof, https://github.com/C2SP/wycheproof, commit cb2308fa39a7, `testvectors_v1/mlkem_768_*.json`. Apache License 2.0.
- `cctv/`: C2SP CCTV, https://github.com/C2SP/CCTV, commit b88c4b206254, `ML-KEM/` (README, and the ML-KEM-768 files of `intermediate/`, `modulus/`, `strcmp/` and `unluckysample/`, with `/` written as `-`). CC0 1.0.

```
47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122  acvp/ML-KEM-encapDecap-FIPS203-expectedResults.json
42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055  acvp/ML-KEM-encapDecap-FIPS203-internalProjection.json
ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d  acvp/ML-KEM-encapDecap-FIPS203-prompt.json
f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f  acvp/ML-KEM-keyGen-FIPS203-expectedResults.json
1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713  acvp/ML-KEM-keyGen-FIPS203-internalProjection.json
41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec  acvp/ML-KEM-keyGen-FIPS203-prompt.json
9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713  wycheproof/mlkem_768_encaps_test.json
fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4  wycheproof/mlkem_768_keygen_seed_test.json
e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a  wycheproof/mlkem_768_semi_expanded_decaps_test.json
c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90  wycheproof/mlkem_768_test.json
97c8e10fe83d4512edf8d37d8344cdc4a6dde321bac22a098b2ef3793cc3dd4d  cctv/README.md
4cdeed48a917ec2825a49a03815c31692d51b4be0b6850a0abc56cb39bab1f84  cctv/intermediate-ML-KEM-768.txt
22308df988866e2731c9b79bfa0ce754ea962a77b198436d56bde6481a526af7  cctv/modulus-ML-KEM-768.txt.gz
2b09aa46d8b1c7b9a549a25f009cbd3937b98df177e868d3eb6395930079e4fa  cctv/strcmp-ML-KEM-768.txt
fede6f787581dc708e5c3337d7e49de33333d23023470668cd0588b65ad0ba90  cctv/unluckysample-ML-KEM-768.txt
```
