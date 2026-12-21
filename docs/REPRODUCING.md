# Building, testing and regenerating

How to reproduce what [rattle-mlkem](../README.md) claims: build Rattle's compiler at the pinned
commit, let the build check every proof, and run the tests on the verified driver.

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

It takes hours (2 h 12 min in our run, with eight CPUs given to the build). Its build is
reproducible, so
`../rattle/rattle/build/rattle` should have SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Bazel fetches rattle-sha3
itself, at the commit pinned in `MODULE.bazel`.

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //fips203 //fips203/kats //mlkem //cli:mlkemcli   # exit 0: the proofs check, and the driver has its verdict
python3 -I tests/vectors.py bazel-bin/cli/mlkemcli             # add --million for Go's 1,000,000-test hash
python3 -I tests/openssl.py bazel-bin/cli/mlkemcli 25 1        # needs OpenSSL 3.5 or later
```

Each test script prints one line per suite and exits 0 when everything passed:
`<suite>: N of N driver checks passed` from `tests/vectors.py` (the same number twice; a
failure prints `FAIL` lines first and the script exits 1), and
`ML-KEM-768: 100 of 100 interoperability checks with OpenSSL <version> passed (...)`, and the
same for ML-KEM-1024, from `tests/openssl.py`. [CLAIMS.md](CLAIMS.md#the-tests) has the counts
for each suite. `tests/openssl.py` takes the number of key pairs and the seed of its generator
as optional arguments (25 and 1 by default).

The first build also checks the proofs of Rattle's standard library and of rattle-sha3:
about 4 minutes with eight CPUs given to the build. Settings for one machine, such as
`--jobs`, go in an untracked `user.bazelrc`. To regenerate the known-answer tests, run `python3 -I tools/antt_kats_203.py`.

## Recorded results

At rattle-sha3 `74185faa48d67e42f3b32d1404e2fdb7fa183626` (the pin in `MODULE.bazel` from 21
December 2026; before it, `4a6ba8d`, which predates rattle-sha3's proof of its sponge), with the
compiler above: `bazel build //fips203 //fips203/kats //mlkem //cli:mlkemcli` exits 0, the driver
`bazel-bin/cli/mlkemcli` has SHA-256
`db95fb84681d9908cd00d0ff9df2f7d6d98830942c1d770b4b1e19249b860e37` (the same as at `4a6ba8d`:
rattle-sha3's changes between the two are contracts and proofs, with no change to its code), and
the tests give the counts in [CLAIMS.md](CLAIMS.md#the-tests): ACVP 80 and 80, Wycheproof 736 and
742, CCTV 785 and 1,045, key-import policy 4 and 4, Go's accumulated test 2 (100 and 10,000
tests), and OpenSSL 3.5.5 100 and 100 (25 key pairs, seed 1), for ML-KEM-768 and ML-KEM-1024.

## What the build checks

- `//fips203`: the twin (FIPS 203 in AnTT), and that its bit conversions equal rattle-sha3's.
- `//fips203/kats`: the 170 known-answer theorems about the twin
  ([SPEC-REVIEW.md](SPEC-REVIEW.md#evidence-beyond-the-reading)).
- `//mlkem`: the port, with its safety and functional contracts ([PROOFS.md](PROOFS.md)).
- `//cli:mlkemcli`: the test driver and its verdict; the executable is `bazel-bin/cli/mlkemcli`.

[CLAIMS.md](CLAIMS.md) says exactly what each of these establishes.
