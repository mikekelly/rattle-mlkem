"""Runs the published ML-KEM-768 and ML-KEM-1024 test vectors through the mlkemcli driver.

    python3 -I tests/vectors.py bazel-bin/cli/mlkemcli

Sources (testdata/SOURCES.md has commits and hashes):
- NIST ACVP: key generation, encapsulation, decapsulation of valid and modified
  ciphertexts, and the encapsulation- and decapsulation-key checks.
- Wycheproof: key generation from seeds, decapsulation after key generation (with Strcmp
  and MalleableCiphertext cases), encapsulation (with ModulusOverflow keys), and
  semi-expanded decapsulation keys.
- CCTV: strcmp, unlucky SampleNTT draws, keys that fail the modulus check, and the
  intermediate-values run. CCTV's vectors follow FIPS 203's draft (ipd), whose key
  generation hashes G(d) where the final standard hashes G(d ‖ k). So the values that key
  generation produces from d (ek, dk, and CCTV's accumulated hashes) don't apply, and only
  their encapsulation, decapsulation and key-check parts are used.
- Go's crypto/mlkem TestAccumulated (final FIPS 203, ML-KEM-768): a hash over 10,000
  deterministic tests (and 1,000,000 with --million) of each test's ek, ciphertext and secret,
  and of the secret from decapsulating a random ciphertext, with a check that decapsulation
  recovers each encapsulated secret.
- The key-import policy: SymCrypt (and so this port) also rejects a decapsulation key whose s
  or t holds a coefficient that is not below q, beyond FIPS 203's checks. Keys made from an
  ACVP key, with one coefficient set to 3328 (accepted) or 3329 (rejected), and the embedded
  H(ek) recomputed so that only that check can reject them.

In Wycheproof's decapsulation tests, which give a seed, the dk is the driver's own from that
seed (Wycheproof gives no dk there); the test checks the published ek, and then decapsulation.

Results count driver checks: one request and its answer. A source vector can give more than
one check (key generation and decapsulation, for example).

Each request names its parameter set: `keygen 768 SEEDHEX`, `encaps 1024 EKHEX MHEX`, and so
on.

An encapsulation key, decapsulation key or ciphertext of the wrong length fails FIPS 203's
input checks, so the driver answers `invalid`. A seed of the wrong length can't be expressed
in the API at all: each such vector is sent in a process of its own, which must exit with
status 2 (malformed input) and print nothing.
"""

import gzip
import json
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "testdata")
# Go's src/crypto/mlkem/mlkem_test.go, TestAccumulated (testdata/SOURCES.md).
GO_ACCUMULATED = {
    100: "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415",
    10000: "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc",
    1000000: "424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0",
}
SIZES = {768: (1184, 2400, 1088), 1024: (1568, 3168, 1568)}  # ek, dk, ciphertext
SEED, M, K = 64, 32, 32
class WellFormed:
    """Any well-formed success: hex fields of these byte lengths."""

    def __init__(self, *sizes):
        self.sizes = sizes

    def __str__(self):
        return "hex of " + " and ".join(f"{n} bytes" for n in self.sizes)

    def matches(self, answer):
        fields = answer.split()
        return len(fields) == len(self.sizes) and all(
            len(f) == 2 * n and all(c in "0123456789abcdef" for c in f) for f, n in zip(fields, self.sizes))


def load(path):
    with open(os.path.join(ROOT, path)) as f:
        return json.load(f)


def blocks(path):
    """CCTV's `name = hex` blocks, separated by blank lines."""
    out, current = [], {}
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                if current:
                    out.append(current)
                current = {}
                continue
            name, _, value = line.partition(" = ")
            current[name] = value
    if current:
        out.append(current)
    return out


def drive(binary, lines):
    result = subprocess.run([binary], input="\n".join(lines) + "\n", capture_output=True, text=True)
    got = result.stdout.splitlines()
    if result.returncode != 0 or len(got) != len(lines):
        raise SystemExit(f"FAIL driver: exit status {result.returncode}, {len(lines)} requests, "
                         f"{len(got)} responses\n{result.stderr[-500:]}")
    return got


class Suite:
    def __init__(self, label):
        self.label = label
        self.cases = []      # (name, request, wanted)
        self.malformed = []  # (name, request)

    def add(self, name, line, wanted):
        self.cases.append((name, line, wanted))

    def reject(self, name, line):
        self.malformed.append((name, line))

    def run(self, binary):
        failures = []
        got = drive(binary, [line for _, line, _ in self.cases])
        for (name, line, want), have in zip(self.cases, got):
            ok = want.matches(have) if isinstance(want, WellFormed) else have == want.lower()
            if not ok:
                failures.append((name, line, str(want), have))
        for name, line in self.malformed:
            result = subprocess.run([binary], input=line + "\n", capture_output=True, text=True)
            if result.returncode != 2 or result.stdout:
                failures.append((name, line, "exit 2, no output",
                                 f"exit {result.returncode}, {len(result.stdout)} bytes out"))
        for name, line, want, have in failures[:10]:
            print(f"FAIL {name}\n  request {line[:100]}\n  want {str(want)[:64]}\n  got  {have[:64]}")
        total = len(self.cases) + len(self.malformed)
        rejected = f", {len(self.malformed)} of them malformed requests that must exit 2" if self.malformed else ""
        print(f"{self.label}: {total - len(failures)} of {total} driver checks passed{rejected}")
        return len(failures)


def sized(value, size):
    return value is not None and len(value) == 2 * size


def acvp(binary, ps):
    EK, DK, CT = SIZES[ps]
    suite = Suite(f"ML-KEM-{ps} ACVP")
    keygen = load("acvp/ML-KEM-keyGen-FIPS203-internalProjection.json")
    for group in keygen["testGroups"]:
        if group["parameterSet"] != f"ML-KEM-{ps}":
            continue
        for t in group["tests"]:
            suite.add(f"ACVP keyGen {t['tcId']}", f"keygen {ps} {t['d']}{t['z']}", f"{t['ek']} {t['dk']}")
    encdec = load("acvp/ML-KEM-encapDecap-FIPS203-internalProjection.json")
    for group in encdec["testGroups"]:
        if group["parameterSet"] != f"ML-KEM-{ps}":
            continue
        function = group["function"]
        for t in group["tests"]:
            name = f"ACVP {function} {t['tcId']}"
            if function == "encapsulation":
                suite.add(name, f"encaps {ps} {t['ek']} {t['m']}", f"{t['c']} {t['k']}")
            elif function == "decapsulation":
                suite.add(name, f"decaps {ps} {t['dk']} {t['c']}", t["k"])
            elif function == "encapsulationKeyCheck":
                # Any m: the key check decides whether encapsulation succeeds.
                suite.add(name, f"encaps {ps} {t['ek']} {'00' * M}",
                          WellFormed(CT, K) if t["testPassed"] else "invalid")
            elif function == "decapsulationKeyCheck":
                suite.add(name, f"decaps {ps} {t['dk']} {'00' * CT}",
                          WellFormed(K) if t["testPassed"] else "invalid")
            else:
                raise SystemExit(f"unknown ACVP function {function}")
    return suite.run(binary)


def wycheproof(binary, ps):
    EK, DK, CT = SIZES[ps]
    suite = Suite(f"ML-KEM-{ps} Wycheproof")
    j = load(f"wycheproof/mlkem_{ps}_keygen_seed_test.json")
    for group in j["testGroups"]:
        for t in group["tests"]:
            suite.add(f"Wycheproof keygen {t['tcId']}", f"keygen {ps} {t['seed']}", f"{t['ek']} {t['dk']}")

    # Key generation from a seed, then decapsulation: the second request needs the first's dk.
    j = load(f"wycheproof/mlkem_{ps}_test.json")
    tests = [t for group in j["testGroups"] for t in group["tests"]]
    seeds = [t for t in tests if sized(t["seed"], SEED)]
    keys = drive(binary, [f"keygen {ps} {t['seed']}" for t in seeds])
    dk_of = {t["tcId"]: k.split()[1] for t, k in zip(seeds, keys)}
    for t in tests:
        name = f"Wycheproof decaps {t['tcId']} {','.join(t['flags'])}".rstrip()
        if not sized(t["seed"], SEED):
            assert t["result"] == "invalid", name
            suite.reject(name + " (seed)", f"keygen {ps} {t['seed'] or '-'}")
        elif not sized(t["c"], CT):
            assert t["result"] == "invalid", name
            suite.add(name + " (ciphertext length)", f"decaps {ps} {dk_of[t['tcId']]} {t['c'] or '00'}", "invalid")
        else:
            assert t["result"] == "valid", name
            suite.add(name + " (ek)", f"keygen {ps} {t['seed']}", f"{t['ek']} {dk_of[t['tcId']]}")
            suite.add(name, f"decaps {ps} {dk_of[t['tcId']]} {t['c']}", t["K"])

    j = load(f"wycheproof/mlkem_{ps}_encaps_test.json")
    for group in j["testGroups"]:
        for t in group["tests"]:
            name = f"Wycheproof encaps {t['tcId']} {','.join(t['flags'])}".rstrip()
            if t["result"] == "invalid":
                suite.add(name, f"encaps {ps} {t['ek']} {t['m']}", "invalid")
            else:
                suite.add(name, f"encaps {ps} {t['ek']} {t['m']}", f"{t['c']} {t['K']}")

    j = load(f"wycheproof/mlkem_{ps}_semi_expanded_decaps_test.json")
    for group in j["testGroups"]:
        for t in group["tests"]:
            name = f"Wycheproof semi-expanded {t['tcId']} {','.join(t['flags'])}".rstrip()
            if t["result"] == "invalid":
                suite.add(name, f"decaps {ps} {t['dk'] or '00'} {t['c'] or '00'}", "invalid")
            else:
                suite.add(name, f"decaps {ps} {t['dk']} {t['c']}", t["K"])
    return suite.run(binary)


def cctv(binary, ps):
    suite = Suite(f"ML-KEM-{ps} CCTV")
    for i, b in enumerate(blocks(f"cctv/strcmp-ML-KEM-{ps}.txt")):
        suite.add(f"CCTV strcmp {i}", f"decaps {ps} {b['dk']} {b['c']}", b["K"])
    for i, b in enumerate(blocks(f"cctv/unluckysample-ML-KEM-{ps}.txt")):
        # Encapsulation and decapsulation sample Â from ek's ρ, which needs many XOF reads.
        suite.add(f"CCTV unlucky encaps {i}", f"encaps {ps} {b['ek']} {b['m']}", f"{b['c']} {b['K']}")
        suite.add(f"CCTV unlucky decaps {i}", f"decaps {ps} {b['dk']} {b['c']}", b["K"])
    with gzip.open(os.path.join(ROOT, f"cctv/modulus-ML-KEM-{ps}.txt.gz"), "rt") as f:
        for i, ek in enumerate(line.strip() for line in f if line.strip()):
            suite.add(f"CCTV modulus {i}", f"encaps {ps} {ek} {'00' * M}", "invalid")
    last = {}
    for b in blocks(f"cctv/intermediate-ML-KEM-{ps}.txt"):
        last.update(b)
    suite.add("CCTV intermediate encaps", f"encaps {ps} {last['ek']} {last['m']}", f"{last['c']} {last['K']}")
    suite.add("CCTV intermediate decaps", f"decaps {ps} {last['dk']} {last['c']}", last["K"])
    return suite.run(binary)


def go_accumulated(binary, million):
    suite = Suite("ML-KEM-768 Go accumulated")
    for n in (100, 10000) + ((1000000,) if million else ()):
        suite.add(f"Go TestAccumulated {n:,}", f"accumulate-without-dk 768 {n}", GO_ACCUMULATED[n])
    return suite.run(binary)


def set_coefficient(encoded, index, value):
    """ByteEncode12: coefficient i is 12 bits at bit 12 i, little-endian."""
    out = bytearray(encoded)
    bit = 12 * index
    for b in range(12):
        byte, shift = divmod(bit + b, 8)
        out[byte] = (out[byte] & ~(1 << shift)) | (((value >> b) & 1) << shift)
    return bytes(out)


def key_import(binary, ps):
    import hashlib
    EK, DK, CT = SIZES[ps]
    k = {768: 3, 1024: 4}[ps]
    suite = Suite(f"ML-KEM-{ps} key-import policy")
    keygen = load("acvp/ML-KEM-keyGen-FIPS203-internalProjection.json")
    t = next(t for g in keygen["testGroups"] if g["parameterSet"] == f"ML-KEM-{ps}" for t in g["tests"])
    dk = bytes.fromhex(t["dk"])
    dk_pke, ek, h, z = dk[:384 * k], dk[384 * k:768 * k + 32], dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:]
    assert hashlib.sha3_256(ek).digest() == h and len(dk) == DK
    ct = "00" * CT
    for value, want in ((3328, WellFormed(K)), (3329, "invalid")):
        bad_s = set_coefficient(dk_pke, 0, value) + ek + h + z
        suite.add(f"s[0][0] = {value}", f"decaps {ps} {bad_s.hex()} {ct}", want)
        ek_t = set_coefficient(ek[:384 * k], 0, value) + ek[384 * k:]
        bad_t = dk_pke + ek_t + hashlib.sha3_256(ek_t).digest() + z
        suite.add(f"t[0][0] = {value}, H(ek) recomputed", f"decaps {ps} {bad_t.hex()} {ct}", want)
    return suite.run(binary)


def main():
    binary = sys.argv[1]
    failures = sum(suite(binary, ps) for ps in (768, 1024) for suite in (acvp, wycheproof, cctv, key_import))
    failures += go_accumulated(binary, "--million" in sys.argv[2:])
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
