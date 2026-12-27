#!/usr/bin/env python3
"""Run integrated vector checks, unit selftests, smoke tests, and cross-component interoperability tests."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable


def step(label: str, *cmd, env_extra=None):
    print(f"==> {label}")
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    p = subprocess.run([str(x) for x in cmd], cwd=str(ROOT), env=env)
    if p.returncode != 0:
        raise SystemExit(f"FAILED: {label} (exit code {p.returncode})")


def _verify_release_git_checkout() -> str:
    top = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--show-toplevel"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if top.returncode != 0 or Path(top.stdout.decode("utf-8", "replace").strip()).resolve() != ROOT.resolve():
        raise SystemExit(f"FAILED: --release requires a Git checkout rooted at {ROOT}")
    st = subprocess.run(
        ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if st.returncode != 0:
        raise SystemExit("FAILED: unable to inspect Git working tree status")
    dirty = st.stdout.decode("utf-8", "replace").strip()
    if dirty:
        raise SystemExit(
            "FAILED: --release requires a clean tracked working tree and index "
            f"(tested source must match committed HEAD):\n{dirty}"
        )
    head = subprocess.run(
        ["git", "-C", str(ROOT), "--no-replace-objects", "rev-parse", "--verify", "HEAD^{commit}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if head.returncode != 0:
        raise SystemExit("FAILED: --release requires a committed HEAD")
    return head.stdout.decode("ascii").strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--release", action="store_true",
                    help="Release qualification mode (requires live Git checkout, all 5 Attest profiles, and loopback BT retrieval)")
    args = ap.parse_args()

    release_oid = _verify_release_git_checkout() if args.release else None
    arbiv_env = {"ARBIV_REPO": str(ROOT / "arbiv-core")}

    # 1. Frozen Arbiv Core
    step("arbiv-core vectors (--check)", PY, "arbiv-core/test/gen_vectors.py", "--check")
    step("arbiv-core selftest", PY, "arbiv-core/reference/arbiv.py", "selftest")
    step("arbiv-core selftest (-O)", PY, "-O", "arbiv-core/reference/arbiv.py", "selftest")

    # 2. Arbiv Query companion
    step("arbiv-query vectors (--check)", PY, "arbiv-query/test/gen_vectors.py", "--check", env_extra=arbiv_env)
    step("arbiv-query selftest", PY, "arbiv-query/reference/arbiv_query.py", "selftest", env_extra=arbiv_env)
    step("arbiv-query selftest (-O)", PY, "-O", "arbiv-query/reference/arbiv_query.py", "selftest", env_extra=arbiv_env)

    # 3. Arbiv Attest companion
    step("arbiv-attest vectors (--check)", PY, "arbiv-attest/test/gen_vectors.py", "--check")
    prof_cmd = [PY, "arbiv-attest/test/gen_profile_vectors.py", "--check"]
    if args.release:
        prof_cmd.append("--require-all-backends")
    step("arbiv-attest real profile fixtures (--check)", *prof_cmd)
    step("arbiv-attest selftest", PY, "arbiv-attest/reference/arbiv_attest.py", "selftest", env_extra=arbiv_env)
    step("arbiv-attest selftest (-O)", PY, "-O", "arbiv-attest/reference/arbiv_attest.py", "selftest", env_extra=arbiv_env)

    # 4. Arbiv BT companion
    step("arbiv-bt vectors (--check)", PY, "arbiv-bt/test/gen_vectors.py", "--check")
    bt_ext_cmd = [PY, "arbiv-bt/test/qualify_external.py", "--check"]
    if args.release:
        bt_ext_cmd.append("--loopback")
    step("arbiv-bt external producer fixtures (--check)", *bt_ext_cmd, env_extra=arbiv_env)
    step("arbiv-bt selftest", PY, "arbiv-bt/reference/arbiv_bt.py", "selftest", env_extra=arbiv_env)
    step("arbiv-bt selftest (-O)", PY, "-O", "arbiv-bt/reference/arbiv_bt.py", "selftest", env_extra=arbiv_env)

    # 5. Arbiv Tools
    step(
        "arbiv-tools py_compile",
        PY, "-m", "py_compile",
        "arbiv-tools/examples/_arbiv_ref.py",
        "arbiv-tools/examples/attrs.py",
        "arbiv-tools/examples/snapshot.py",
        "arbiv-tools/examples/release.py",
        "arbiv-tools/examples/smoke.py",
    )
    step("arbiv-tools smoke", PY, "arbiv-tools/examples/smoke.py", env_extra=arbiv_env)

    # 6. Arbiv Index application
    step("arbiv-index selftest", PY, "arbiv-index/reference/arbiv_index.py", "selftest", env_extra=arbiv_env)
    step("arbiv-index selftest (-O)", PY, "-O", "arbiv-index/reference/arbiv_index.py", "selftest", env_extra=arbiv_env)

    # 7. Cross-component interoperability suite
    interop_cmd = [PY, "test/interoperability.py"]
    if args.release:
        interop_cmd.extend(["--require-live-git", "--expect-commit", release_oid])
    step("cross-component interoperability", *interop_cmd, env_extra=arbiv_env)

    print("\nALL ECOSYSTEM CHECKS PASSED.")


if __name__ == "__main__":
    main()
