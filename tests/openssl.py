"""Interoperability with OpenSSL's ML-KEM-768 and ML-KEM-1024 (3.5 or later), an independent
implementation.

    python3 -I tests/openssl.py bazel-bin/cli/mlkemcli [COUNT] [SEED]

For each parameter set, and each of COUNT random seeds (from a generator seeded with SEED):
- both generate a key pair from the same seed, and the keys must be equal byte for byte;
- OpenSSL encapsulates to the key with its own randomness, and the driver must decapsulate
  the same secret;
- the driver encapsulates with random m, and OpenSSL must decapsulate the same secret;
- a ciphertext with one byte changed must give both the same implicit-rejection secret.
"""

import os
import random
import re
import subprocess
import sys
import tempfile

EK = {768: 1184, 1024: 1568}


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def drive(binary, lines):
    result = subprocess.run([binary], input="\n".join(lines) + "\n", capture_output=True, text=True)
    got = result.stdout.splitlines()
    if result.returncode != 0 or len(got) != len(lines):
        raise SystemExit(f"FAIL driver: exit {result.returncode}, {len(lines)} requests, {len(got)} responses")
    return got


def openssl_key(directory, ps, i, seed):
    pem = os.path.join(directory, f"k{ps}-{i}.pem")
    openssl("genpkey", "-algorithm", f"ML-KEM-{ps}", "-pkeyopt", f"hexseed:{seed.hex()}", "-out", pem)
    ek = openssl("pkey", "-in", pem, "-pubout", "-outform", "DER")[-EK[ps]:]
    text = openssl("pkey", "-in", pem, "-text", "-noout").decode()
    dk_hex = re.search(r"^dk:\n((?:\s+[0-9a-f:]+\n)+)", text, re.M).group(1)
    dk = bytes.fromhex(re.sub(r"[\s:]", "", dk_hex))
    return pem, ek, dk


def check(binary, ps, count, rng, directory):
    failures = []
    seeds = [rng.randbytes(64) for _ in range(count)]
    ours = [line.split() for line in drive(binary, [f"keygen {ps} {s.hex()}" for s in seeds])]
    keys = [openssl_key(directory, ps, i, s) for i, s in enumerate(seeds)]
    for i, ((pem, ek, dk), (our_ek, our_dk)) in enumerate(zip(keys, ours)):
        if ek.hex() != our_ek or dk.hex() != our_dk:
            failures.append(f"key {i}: generated keys differ")

    # OpenSSL encapsulates; the driver decapsulates, also a tampered copy.
    requests, wanted, tampered_cts = [], [], []
    for i, (pem, ek, dk) in enumerate(keys):
        ct_path, ss_path = os.path.join(directory, f"c{ps}-{i}"), os.path.join(directory, f"s{ps}-{i}")
        openssl("pkeyutl", "-encap", "-inkey", pem, "-out", ct_path, "-secret", ss_path)
        ct, ss = open(ct_path, "rb").read(), open(ss_path, "rb").read()
        requests.append(f"decaps {ps} {dk.hex()} {ct.hex()}")
        wanted.append(ss.hex())
        bad = bytearray(ct)
        bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
        tampered_cts.append(bytes(bad))
        requests.append(f"decaps {ps} {dk.hex()} {bad.hex()}")
        bad_path, bad_ss = os.path.join(directory, f"b{ps}-{i}"), os.path.join(directory, f"bs{ps}-{i}")
        open(bad_path, "wb").write(bad)
        openssl("pkeyutl", "-decap", "-inkey", pem, "-in", bad_path, "-secret", bad_ss)
        wanted.append(open(bad_ss, "rb").read().hex())
    for j, (have, want) in enumerate(zip(drive(binary, requests), wanted)):
        if have != want:
            kind = "tampered ciphertext" if j % 2 else "ciphertext"
            failures.append(f"key {j // 2}: driver's decapsulation of OpenSSL's {kind} differs")

    # The driver encapsulates; OpenSSL decapsulates.
    ms = [rng.randbytes(32) for _ in keys]
    answers = drive(binary, [f"encaps {ps} {ek.hex()} {m.hex()}" for (_, ek, _), m in zip(keys, ms)])
    for i, ((pem, _, _), answer) in enumerate(zip(keys, answers)):
        ct_hex, k_hex = answer.split()
        ct_path, ss_path = os.path.join(directory, f"oc{ps}-{i}"), os.path.join(directory, f"os{ps}-{i}")
        open(ct_path, "wb").write(bytes.fromhex(ct_hex))
        openssl("pkeyutl", "-decap", "-inkey", pem, "-in", ct_path, "-secret", ss_path)
        if open(ss_path, "rb").read().hex() != k_hex:
            failures.append(f"key {i}: OpenSSL's decapsulation of the driver's ciphertext differs")

    for f in failures[:10]:
        print("FAIL", f)
    checks = 4 * count
    print(f"ML-KEM-{ps}: {checks - len(failures)} of {checks} interoperability checks with "
          f"{openssl('version').decode().split(' (')[0].strip()} passed "
          f"({count} key pairs: keys, its encapsulation, ours, and a tampered ciphertext)")
    return len(failures)


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 25
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    with tempfile.TemporaryDirectory() as directory:
        failures = sum(check(binary, ps, count, rng, directory) for ps in (768, 1024))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
