"""Plants bugs in the port, one at a time, and checks that the build refuses each.

    python3 -I tools/plant_bugs.py [--list] [--no-baseline] [ID ...]

Each plant changes one place in mlkem/src/ so that the code stays memory-safe and in range but
computes something other than what a functional contract states (or, for the rows marked
"stated with", changes a contract instead, to show that its proof is not vacuous, or removes
the step that makes a loop terminate). For each, the script builds //mlkem, which checks every
proof, and records whether the build refused it and the first places that it names. The file is
restored before the next plant, and on any exit. A plant that the build accepts is a failure of
this check, and the script exits 1.

The files that it changes must have no uncommitted changes. It builds in this checkout, so no
other Bazel output base is made. Build logs go to PLANT_LOGS (default: a new temporary
directory). Set PLANT_BAZEL to the command that runs Bazel here (default
`bazel`), for example a wrapper that takes a CPU lock:

    PLANT_BAZEL="env SLICE_LOCK_WAIT=14400 /path/to/slice-lock 20-25 -- bazel" python3 -I tools/plant_bugs.py

docs/PROOFS.md has the table of what each plant breaks and where the build refused it.
"""

import os
import re
import shlex
import subprocess
import sys
import tempfile
import time

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
TARGET = "//mlkem"

# (id, file, old, new, occurrence of old to change (1-based), what it breaks)
PLANTS = [
    ("hash-g-order", "mlkem/src/hash.rt",
     "st.set_alg(MlKemHashAlg::Sha3_512);\n    st.init();\n    st.append(a);\n    st.append(b);",
     "st.set_alg(MlKemHashAlg::Sha3_512);\n    st.init();\n    st.append(b);\n    st.append(a);",
     1, "hash_g: G(b ‖ a) for G(a ‖ b)"),
    ("hash-j-shake128", "mlkem/src/hash.rt",
     "st.set_alg(MlKemHashAlg::Shake256);\n    st.init();\n    st.append(a);",
     "st.set_alg(MlKemHashAlg::Shake128);\n    st.init();\n    st.append(a);",
     1, "hash_j: SHAKE128 for J's SHAKE256"),
    ("prf-index", "mlkem/src/hash.rt",
     "let index = [n];", "let index = [n, 0];",
     1, "prf: absorbs s ‖ n ‖ 0 for s ‖ n"),
    ("xof-coordinates", "mlkem/src/hash.rt",
     "let coordinates = [j, i];", "let coordinates = [i, j];",
     1, "xof_absorb: ρ ‖ i ‖ j for ρ ‖ j ‖ i (Â read transposed)"),
    ("samplentt-d2", "mlkem/src/ntt.rt",
     "load_u16_le(&shake_output_buf, curr_buf_index + 1) >> 4;",
     "load_u16_le(&shake_output_buf, curr_buf_index + 1) >> 3;",
     1, "SampleNTT: d₂ from the wrong 12 bits"),
    ("samplentt-no-count", "mlkem/src/ntt.rt",
     "steps_left -= 1;", "steps_left -= 0;",
     1, "SampleNTT: the step count never decreases (termination)"),
    ("keygen-g-draft", "mlkem/src/lib.rt",
     "sha3::sha3_512(&cbd_sample_buffer[0..33], &mut private_seed_hash);",
     "sha3::sha3_512(&cbd_sample_buffer[0..32], &mut private_seed_hash);",
     1, "K-PKE.KeyGen: G(d), FIPS 203 ipd's, for G(d ‖ k)"),
    ("keygen-e-offset", "mlkem/src/lib.rt",
     "sample_vector_cbd(sigma, n_rows, n_eta1,", "sample_vector_cbd(sigma, 0, n_eta1,",
     1, "K-PKE.KeyGen: e sampled with s's PRF indices"),
    ("encrypt-e2-index", "mlkem/src/lib.rt",
     "prf(&mut p_comp_temps.hash_state1, r_outer, 2 * n_rows,",
     "prf(&mut p_comp_temps.hash_state1, r_outer, 2 * n_rows + 1,",
     1, "K-PKE.Encrypt: e₂ from PRF index 2k + 1"),
    ("decrypt-add", "mlkem/src/lib.rt",
     "poly_element_sub_from_in_place(pe_tmp1, pe_tmp0);",
     "poly_element_add_in_place(pe_tmp1, pe_tmp0);",
     1, "K-PKE.Decrypt: w = v + NTT⁻¹(ŝᵀ ∘ NTT(u)) for v − …"),
    ("decrypt-t-for-s", "mlkem/src/lib.rt",
     "vector_mont_dot_product(&pk_mlkem_key.s[0..n_rows as usize], pvu,",
     "vector_mont_dot_product(&pk_mlkem_key.t[0..n_rows as usize], pvu,",
     1, "K-PKE.Decrypt: t̂ for ŝ"),
    ("encaps-k-half", "mlkem/src/lib.rt",
     ".copy_from_slice(&cbd_sample_buffer[0..SIZEOF_AGREED_SECRET]);",
     ".copy_from_slice(&cbd_sample_buffer[32..64]);",
     1, "Encaps_internal: K from G's second half (K = r)"),
    ("compare-inverted", "mlkem/src/common.rt",
     "    diff == 0\n}", "    diff != 0\n}",
     1, "the constant-time comparison inverted: true on different slices"),
    ("decaps-compare-inverted", "mlkem/src/lib.rt",
     "let successful_reencrypt = const_time_slices_equal(",
     "let successful_reencrypt = !const_time_slices_equal(",
     1, "Decaps_internal: the re-encryption comparison negated where it is used"),
    ("decaps-select-swapped", "mlkem/src/lib.rt",
     "let cb_copy = (successful_reencrypt as u32).wrapping_sub(1)",
     "let cb_copy = ((!successful_reencrypt) as u32).wrapping_sub(1)",
     1, "Decaps_internal: the implicit-rejection select swapped"),
    ("decaps-j-order", "mlkem/src/lib.rt",
     "hash_j(&mut p_comp_temps.hash_state0, &pk_mlkem_key.private_random, pb_read_ciphertext,",
     "hash_j(&mut p_comp_temps.hash_state0, pb_read_ciphertext, &pk_mlkem_key.private_random,",
     1, "Decaps_internal: J(c ‖ z) for J(z ‖ c)"),
    ("ek-import-no-modcheck", "mlkem/src/lib.rt",
     "                return sc_error;\n", "                return Error::NoError;\n",
     3, "encapsulation-key import: a failed modulus check on t returns NoError"),
    ("ek-import-hash-order", "mlkem/src/lib.rt",
     "&pk_mlkem_key.encoded_t[0..cb_encoded_vector], &pk_mlkem_key.public_seed, &mut pk_mlkem_key.encaps_key_hash);",
     "&pk_mlkem_key.public_seed, &pk_mlkem_key.encoded_t[0..cb_encoded_vector], &mut pk_mlkem_key.encaps_key_hash);",
     3, "encapsulation-key import: H(ρ ‖ t) for H(ek)"),
    ("dk-import-s-modcheck", "mlkem/src/lib.rt",
     "                return sc_error;\n", "                return Error::NoError;\n",
     1, "decapsulation-key import: a failed modulus check on ŝ returns NoError"),
    ("dk-import-no-hashcheck", "mlkem/src/lib.rt",
     "if !const_time_slices_equal(\n                &pk_mlkem_key.encaps_key_hash,",
     "if false && !const_time_slices_equal(\n                &pk_mlkem_key.encaps_key_hash,",
     1, "decapsulation-key import: the hash check skipped"),
    ("dk-export-order", "mlkem/src/lib.rt",
     ".copy_from_slice(&pk_mlkem_key.encaps_key_hash);",
     ".copy_from_slice(&pk_mlkem_key.private_random);",
     1, "decapsulation-key export: z where H(ek) goes"),
    ("api-keygen-set", "mlkem/src/workflow.rt",
     "fips.KeyGen_internal fips.ML_KEM_768", "fips.KeyGen_internal fips.ML_KEM_1024",
     1, "generate_768 stated with ML-KEM-1024's parameters"),
    ("api-dk-check-fips", "mlkem/src/workflow.rt",
     "ensures checked { result ≡ specs.dk_accepted fips.ML_KEM_768 dk.now }",
     "ensures checked { result ≡ fips.Decaps_KeyCheck fips.ML_KEM_768 dk.now }",
     1, "decapsulate_768 stated with FIPS 203's hash check alone"),
]

ERROR_LINE = re.compile(r"^(error|ERROR)|-->|goal")


def bazel():
    return shlex.split(os.environ.get("PLANT_BAZEL", "bazel"))


def build(log):
    start = time.time()
    with open(log, "w") as f:
        rc = subprocess.call(bazel() + ["build", TARGET], cwd=ROOT, stdout=f, stderr=subprocess.STDOUT)
    with open(log) as f:
        lines = [l.rstrip("\n") for l in f if ERROR_LINE.search(l)]
    return rc, time.time() - start, lines


def nth_index(text, old, n):
    at = -1
    for _ in range(n):
        at = text.find(old, at + 1)
        if at < 0:
            return -1
    return at


def main(argv):
    if "--list" in argv:
        for pid, path, _, _, _, what in PLANTS:
            print(f"{pid:26} {path:22} {what}")
        return 0
    baseline = "--no-baseline" not in argv
    ids = [a for a in argv if not a.startswith("--")]
    plants = [p for p in PLANTS if not ids or p[0] in ids]
    unknown = set(ids) - {p[0] for p in PLANTS}
    if unknown:
        print("unknown plants: " + ", ".join(sorted(unknown)))
        return 2
    files = sorted({p[1] for p in plants})
    if subprocess.call(["git", "diff", "--quiet", "HEAD", "--"] + files, cwd=ROOT) != 0:
        print("uncommitted changes in " + " ".join(files) + "; commit or set them aside first")
        return 2
    logs = os.environ.get("PLANT_LOGS") or tempfile.mkdtemp(prefix="mlkem-plants-")
    os.makedirs(logs, exist_ok=True)

    if baseline:
        rc, secs, lines = build(os.path.join(logs, "baseline.log"))
        print(f"baseline: exit {rc} ({secs:.0f} s)")
        if rc != 0:
            print("\n".join(lines[:20]))
            return 2

    accepted = []
    for pid, path, old, new, n, what in plants:
        full = os.path.join(ROOT, path)
        with open(full, encoding="utf-8") as f:
            original = f.read()
        at = nth_index(original, old, n)
        if at < 0:
            print(f"{pid}: the text to change is not in {path} (occurrence {n}); update the plant")
            return 2
        try:
            with open(full, "w", encoding="utf-8") as f:
                f.write(original[:at] + new + original[at + len(old):])
            rc, secs, lines = build(os.path.join(logs, pid + ".log"))
        finally:
            with open(full, "w", encoding="utf-8") as f:
                f.write(original)
        verdict = "refused" if rc != 0 else "ACCEPTED"
        if rc == 0:
            accepted.append(pid)
        print(f"{pid}: {verdict} ({secs:.0f} s): {what}")
        for l in lines[:6]:
            print("    " + l.strip()[:200])
        sys.stdout.flush()

    print(f"{len(plants) - len(accepted)} of {len(plants)} plants refused; logs in {logs}")
    return 1 if accepted else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
