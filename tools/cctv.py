"""Reads C2SP CCTV's intermediate values for ML-KEM (testdata/cctv/intermediate-*.txt).

Each line is `name = value`, `name = {decimal, …} = hex`, or `name = other name = hex`. A name
that comes twice (r, dkPKE) gets a suffix: the second `r` is `r#2`.
"""

import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def intermediate(name):
    """{name: {"hex": bytes or None, "dec": list of int or None}} for a file of testdata/cctv."""
    values = {}
    with open(os.path.join(ROOT, "testdata", "cctv", name)) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split(" = ")
            key, rest = parts[0], parts[1:]
            if key in values:
                n = 2
                while f"{key}#{n}" in values:
                    n += 1
                key = f"{key}#{n}"
            entry = {"hex": None, "dec": None}
            for part in rest:
                if part.startswith("{"):
                    entry["dec"] = [int(x) for x in part.strip("{}").split(",")]
                elif all(c in "0123456789abcdef" for c in part):
                    entry["hex"] = bytes.fromhex(part)
            values[key] = entry
    return values
