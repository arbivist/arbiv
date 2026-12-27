#!/usr/bin/env python3
"""Cross-component interoperability tests across all standalone Arbiv components."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from urllib import error as urllib_error, request as urllib_request

if not __debug__:
    raise RuntimeError("Run interoperability.py without -O so self-checks execute.")

ROOT = Path(__file__).resolve().parent.parent
ARBIV_DIR = ROOT / "arbiv-core"
ARBIV_CLI = ARBIV_DIR / "reference" / "arbiv.py"
QUERY_CLI = ROOT / "arbiv-query" / "reference" / "arbiv_query.py"
ATTEST_CLI = ROOT / "arbiv-attest" / "reference" / "arbiv_attest.py"
BT_CLI = ROOT / "arbiv-bt" / "reference" / "arbiv_bt.py"
TOOLS_DIR = ROOT / "arbiv-tools" / "examples"
INDEX_CLI = ROOT / "arbiv-index" / "reference" / "arbiv_index.py"


def check(cond: bool, msg: str):
    if not cond:
        raise AssertionError(msg)


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


arbiv = _load_mod("_interop_arbiv", ARBIV_CLI)
aq = _load_mod("_interop_query", QUERY_CLI)
bt = _load_mod("_interop_bt", BT_CLI)


def exchange(req: dict, provider) -> dict:
    """Exercise the real binary Query wire codec between requester and responder."""
    req_bytes = aq.encode_message(req)
    resp = aq.respond(aq.decode_message(req_bytes), provider)
    resp_bytes = aq.encode_message(resp)
    return aq.decode_message(resp_bytes)


def run(*cmd, cwd=None, expect_fail=False):
    env = dict(os.environ)
    env["ARBIV_REPO"] = str(ARBIV_DIR)
    p = subprocess.run(
        [str(x) for x in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if (p.returncode != 0) != expect_fail:
        raise RuntimeError(
            f"Command failed (rc={p.returncode}, expect_fail={expect_fail}): {cmd}\n"
            f"stdout:\n{p.stdout.decode('utf-8', 'replace')}\n"
            f"stderr:\n{p.stderr.decode('utf-8', 'replace')}"
        )
    return p


def make_hybrid_torrent(torrent_path: Path, data_alpha: bytes, data_big: bytes, private: bool = False):
    pl = 65536
    pad_alpha = pl - len(data_alpha)
    stream = data_alpha + (b"\x00" * pad_alpha) + data_big
    alpha_r, alpha_l = bt._bep52_file_root_and_layer(data_alpha, pl)
    big_r, big_l = bt._bep52_file_root_and_layer(data_big, pl)
    check(alpha_l is None and big_l is not None, "Unexpected BEP 52 piece layer state")
    info = {
        b"name": b"interop-hybrid",
        b"meta version": 2,
        b"piece length": pl,
        b"pieces": bt._make_v1_pieces(stream, pl),
        b"files": [
            {b"length": len(data_alpha), b"path": [b"alpha.txt"]},
            {b"length": pad_alpha, b"path": [b".pad", str(pad_alpha).encode()], b"attr": b"p"},
            {b"length": len(data_big), b"path": [b"big.bin"]},
        ],
        b"file tree": {
            b"alpha.txt": {b"": {b"length": len(data_alpha), b"pieces root": alpha_r}},
            b"big.bin": {b"": {b"length": len(data_big), b"pieces root": big_r}},
        },
    }
    if private:
        info[b"private"] = 1
    meta = {
        b"announce": b"udp://tracker.example:6969",
        b"info": info,
        b"piece layers": {big_r: big_l},
    }
    torrent_path.write_bytes(bt.bencode_encode(meta))


def _has_live_git_head(repo_dir: Path) -> bool:
    top = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--show-toplevel"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if top.returncode != 0:
        return False
    if Path(top.stdout.decode("utf-8", "replace").strip()).resolve() != repo_dir.resolve():
        return False
    p = subprocess.run(
        ["git", "-C", str(repo_dir), "--no-replace-objects", "rev-parse", "--verify", "HEAD^{commit}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return p.returncode == 0


def _build_synthetic_distribution_repo(dest_dir: Path, component_dirs) -> Path:
    """Build a synthetic Git repository from an extracted source tarball (no .git/ required)."""
    syn = dest_dir / "arbiv"
    syn.mkdir(parents=True)
    for item in sorted(ROOT.iterdir(), key=lambda p: p.name):
        if item.name in (".git", "__pycache__") or item.name.endswith(".pyc"):
            continue
        dst = syn / item.name
        if item.is_dir():
            shutil.copytree(
                item, dst,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"),
            )
        elif item.is_file():
            shutil.copy2(item, dst)
    for cdir in component_dirs:
        check((syn / cdir).is_dir(), f"Missing component directory {cdir} in extracted tree")
    run("git", "init", "-q", cwd=syn)
    run("git", "config", "user.email", "portable@example.org", cwd=syn)
    run("git", "config", "user.name", "Portable Check", cwd=syn)
    run("git", "config", "commit.gpgsign", "false", cwd=syn)
    run("git", "add", ".", cwd=syn)
    run("git", "commit", "-qm", "portable-distribution-snapshot", cwd=syn)
    return syn


def run_all(require_live_git: bool = False, expect_commit: str = None):
    if expect_commit is not None:
        require_live_git = True
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        data_alpha = b"alpha-interop"
        data_big = bytes([(i * 19 + (i // 16384) * 31 + 5) & 0xFF for i in range(70000)])
        check(len({arbiv.H(data_big[i:i + arbiv.B]) for i in range(0, len(data_big), arbiv.B)}) == 5,
              "Expected 5 position-distinct 16 KiB blocks in data_big")

        col = tdir / "collection"
        col.mkdir()
        (col / "alpha.txt").write_bytes(data_alpha)
        (col / "big.bin").write_bytes(data_big)

        hyb_torrent = tdir / "interop.torrent"
        make_hybrid_torrent(hyb_torrent, data_alpha, data_big)

        # 1 & 2. Core creates archive -> Attest attaches bundle -> manifest_id preserved -> Core verifies
        core_arbiv = tdir / "core.arbiv"
        run(sys.executable, ARBIV_CLI, "create", col, "-o", core_arbiv)
        _, _, core_info, _ = arbiv.load_arbiv_file(core_arbiv)
        core_mid = core_info["manifest_id"].hex()

        mock_key = tdir / "alice.mockkey"
        pub_spec = run(sys.executable, ATTEST_CLI, "mock-keygen", mock_key).stdout.decode().strip()
        sig_json = tdir / "alice.sig.json"
        run(sys.executable, ATTEST_CLI, "mock-sign", core_arbiv, mock_key,
            "--msg-text", "rebuild:matched", "-o", sig_json)

        attested_arbiv = tdir / "attested.arbiv"
        run(sys.executable, ATTEST_CLI, "build", core_arbiv,
            "--sig", sig_json, "--witness", "print:Interop Gazette 2026-12-22",
            "--allow-insecure-mock", "-o", attested_arbiv)
        _, _, att_info, _ = arbiv.load_arbiv_file(attested_arbiv)
        check(att_info["manifest_id"] == core_info["manifest_id"], "Attest altered manifest_id")
        run(sys.executable, ARBIV_CLI, "verify", attested_arbiv, col, "--expect-manifest-id", core_mid)

        # F5: Attest check-append CLI default (--old-index=-1) targets the last snapshot of a multi-bundle file
        sig2_json = tdir / "alice2.sig.json"
        sig3_json = tdir / "alice3.sig.json"
        run(sys.executable, ATTEST_CLI, "mock-sign", core_arbiv, mock_key, "--msg-text", "step:2", "-o", sig2_json)
        run(sys.executable, ATTEST_CLI, "mock-sign", core_arbiv, mock_key, "--msg-text", "step:3", "-o", sig3_json)
        snap_two = tdir / "attested-two.arbiv"
        snap_three = tdir / "attested-three.arbiv"
        run(sys.executable, ATTEST_CLI, "append", attested_arbiv, "--sig", sig2_json,
            "--keep-snapshot", "--allow-insecure-mock", "-o", snap_two)
        run(sys.executable, ATTEST_CLI, "append", snap_two, "--sig", sig3_json,
            "--compact", "--keep-snapshot", "--allow-insecure-mock", "-o", snap_three)
        leaf3 = json.loads(sig3_json.read_text(encoding="utf-8"))["sig_leaf_hex"]
        run(sys.executable, ATTEST_CLI, "check-append", snap_two, snap_three, "--tail-leaf", leaf3)
        run(sys.executable, ATTEST_CLI, "check-append", snap_two, snap_three, "--old-index", "0", "--tail-leaf", leaf3, expect_fail=True)

        # 3. BT Bridge imports torrent -> Core verifies resulting archive & files
        from_bt_arbiv = tdir / "from-bt.arbiv"
        run(sys.executable, BT_CLI, "from-torrent", hyb_torrent, col, "-o", from_bt_arbiv)
        run(sys.executable, ARBIV_CLI, "verify", from_bt_arbiv, col)
        _, _, fbt_info, _ = arbiv.load_arbiv_file(from_bt_arbiv)
        check(fbt_info["manifest"]["content_root"] == core_info["manifest"]["content_root"], "content_root mismatch")
        check(fbt_info["manifest"]["struct_root"] == core_info["manifest"]["struct_root"], "struct_root mismatch")

        # 4. BT Bridge attaches source to attested archive -> attestation preserved & still verifies
        att_then_bt = tdir / "att-then-bt.arbiv"
        run(sys.executable, BT_CLI, "attach", attested_arbiv, hyb_torrent, col, "-o", att_then_bt)
        run(sys.executable, ARBIV_CLI, "verify", att_then_bt, col, "--expect-manifest-id", core_mid)
        ver_out = run(sys.executable, ATTEST_CLI, "verify", att_then_bt,
                      "--trust-key", pub_spec, "--min-quorum", "1",
                      "--require-msg-text", "rebuild:matched", "--allow-insecure-mock").stdout.decode()
        check("TRUST POLICY SATISFIED" in ver_out, "Expected TRUST POLICY SATISFIED")
        ins_out = run(sys.executable, BT_CLI, "inspect", att_then_bt).stdout.decode()
        check("usable_sources: 1/1" in ins_out, "Expected 1/1 usable BT source")

        # 5 & 11. Attest attaches bundle to bridged archive -> both extension families readable by all tools
        bt_sig = tdir / "bt.sig.json"
        run(sys.executable, ATTEST_CLI, "mock-sign", from_bt_arbiv, mock_key,
            "--msg-text", "release:ok", "-o", bt_sig)
        bt_then_att = tdir / "bt-then-att.arbiv"
        run(sys.executable, ATTEST_CLI, "build", from_bt_arbiv, "--sig", bt_sig,
            "--allow-insecure-mock", "-o", bt_then_att)
        run(sys.executable, ARBIV_CLI, "verify", bt_then_att, col)
        check("usable_sources: 1/1" in run(sys.executable, BT_CLI, "inspect", bt_then_att).stdout.decode(),
              "BT source lost after Attest build")
        check("TRUST POLICY SATISFIED" in run(
            sys.executable, ATTEST_CLI, "verify", bt_then_att,
            "--trust-key", pub_spec, "--min-quorum", "1",
            "--require-msg-text", "release:ok", "--allow-insecure-mock",
        ).stdout.decode(), "Attest verify failed on bridged archive")

        # 6 & 7. Examples attrs.py edits attested archive -> new manifest_id, same roots, attest explicitly dropped
        edited_arbiv = tdir / "edited.arbiv"
        attrs_res = run(sys.executable, TOOLS_DIR / "attrs.py", att_then_bt,
                        "--revision", "--set", 'curator="interop-test"', "-o", edited_arbiv)
        check(b"dropped manifest-bound wrapper key 'arbiv.attest.v1'" in attrs_res.stderr,
              "Expected warning when attrs.py drops arbiv.attest.v1")
        w_ed, _, ed_info, _ = arbiv.load_arbiv_file(edited_arbiv)
        check(ed_info["manifest_id"] != core_info["manifest_id"], "attrs edit did not change manifest_id")
        check(ed_info["manifest"]["content_root"] == core_info["manifest"]["content_root"], "content_root changed")
        check(ed_info["manifest"]["struct_root"] == core_info["manifest"]["struct_root"], "struct_root changed")
        check(ed_info["manifest"]["parents"] == [core_info["manifest_id"]], "parents mismatch")
        check("arbiv.attest.v1" not in w_ed, "Historical attestations must not transfer to revised manifest")
        run(sys.executable, ARBIV_CLI, "verify", edited_arbiv, col)

        # 8. Git snapshot containing symbolic links -> Core validates portable portion
        git_repo = tdir / "gitrepo"
        git_repo.mkdir()
        run("git", "init", "-q", cwd=git_repo)
        run("git", "config", "user.email", "interop@example.org", cwd=git_repo)
        run("git", "config", "user.name", "Interop", cwd=git_repo)
        run("git", "config", "commit.gpgsign", "false", cwd=git_repo)
        (git_repo / "real.txt").write_bytes(b"portable-bytes")
        run("git", "add", "real.txt", cwd=git_repo)
        # Stage a symlink blob cleanly via git update-index (works across POSIX and non-POSIX)
        p_hash = subprocess.run(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=str(git_repo),
            input=b"real.txt",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        link_oid = p_hash.stdout.decode().strip()
        run("git", "update-index", "--add", "--cacheinfo", f"120000,{link_oid},link.txt", cwd=git_repo)
        run("git", "commit", "-qm", "with-symlink", cwd=git_repo)

        git_arbiv = tdir / "git-snap.arbiv"
        run(sys.executable, TOOLS_DIR / "snapshot.py", "git", "HEAD", "-o", git_arbiv, cwd=git_repo)
        run(sys.executable, ARBIV_CLI, "verify", git_arbiv, git_repo)
        _, _, g_info, _ = arbiv.load_arbiv_file(git_arbiv)
        check(len(g_info["manifest"]["attrs"]["arbiv.links.v1"]) == 1, "Expected 1 recorded Git symlink")

        # 9 & 10. Mounted parent with bundled child -> attested AND bridged via bundled child inventory
        parent_dir = tdir / "parent_tree"
        (parent_dir / "shard").mkdir(parents=True)
        (parent_dir / "shard" / "alpha.txt").write_bytes(data_alpha)
        (parent_dir / "shard" / "big.bin").write_bytes(data_big)

        parent_arbiv = tdir / "parent.arbiv"
        run(sys.executable, ARBIV_CLI, "create", parent_dir,
            "--mount", f"shard={core_arbiv}", "--bundle-mounts", "-o", parent_arbiv)
        _, _, par_info, _ = arbiv.load_arbiv_file(parent_arbiv)
        check(par_info["live_files"] == [] and len(par_info["mounts"]) == 1, "Unexpected parent manifest layout")

        par_sig = tdir / "parent.sig.json"
        run(sys.executable, ATTEST_CLI, "mock-sign", parent_arbiv, mock_key,
            "--msg-text", "collection:v1", "-o", par_sig)
        par_att = tdir / "parent-att.arbiv"
        run(sys.executable, ATTEST_CLI, "build", parent_arbiv, "--sig", par_sig,
            "--allow-insecure-mock", "-o", par_att)

        # Bridge attaches torrent matching files that exist ONLY in the bundled mounted child
        par_both = tdir / "parent-att-bt.arbiv"
        run(sys.executable, BT_CLI, "attach", par_att, hyb_torrent, col, "-o", par_both)

        # Core resolves declared mounts and verifies disk bytes; Attest and BT Bridge both succeed
        run(sys.executable, ARBIV_CLI, "verify", par_both, parent_dir,
            "--expect-manifest-id", par_info["manifest_id"].hex())
        check("TRUST POLICY SATISFIED" in run(
            sys.executable, ATTEST_CLI, "verify", par_both,
            "--trust-key", pub_spec, "--min-quorum", "1",
            "--require-msg-text", "collection:v1", "--allow-insecure-mock",
        ).stdout.decode(), "Parent attestation verification failed")
        check("usable_sources: 1/1" in run(sys.executable, BT_CLI, "inspect", par_both).stdout.decode(),
              "Parent BT inspect failed")

        fr_big = next(f["file_root"].hex() for f in core_info["live_files"] if f["path"] == [b"big.bin"])
        plan_json = json.loads(
            run(sys.executable, BT_CLI, "plan", par_both, fr_big, "0", "1").stdout.decode()
        )
        check(plan_json["expected_bytes"] == 16384 and len(plan_json["plans"]["v2"]) == 1,
              "Parent BT plan mismatch")
        plan_4 = json.loads(
            run(sys.executable, BT_CLI, "plan", par_both, fr_big, "0", "4").stdout.decode()
        )
        check(plan_4["expected_bytes"] == 65536 and len(plan_4["plans"]["v2"]) == 4, "4-leaf BT plan mismatch")

        # --- T4: Negative & Boundary Cross-Repository Interoperability Tests ---

        # T4.1 & T4.2: Core append & delete on attested+bridged log with hash_cache -> warns on dropped extensions, retains hash_cache
        log_base = tdir / "log-base.arbiv"
        run(sys.executable, ARBIV_CLI, "create", col, "--mode", "log", "--include-content-root",
            "--cache-layer", "0", "-o", log_base)
        log_sig = tdir / "log.sig.json"
        run(sys.executable, ATTEST_CLI, "mock-sign", log_base, mock_key, "--msg-text", "log:v1", "-o", log_sig)
        log_att = tdir / "log-att.arbiv"
        run(sys.executable, ATTEST_CLI, "build", log_base, "--sig", log_sig, "--allow-insecure-mock", "-o", log_att)
        log_both = tdir / "log-both.arbiv"
        run(sys.executable, BT_CLI, "attach", log_att, hyb_torrent, col, "-o", log_both)
        w_lb = arbiv.decode_wrapper(log_both.read_bytes())
        check("hash_cache" in w_lb and "arbiv.attest.v1" in w_lb and "arbiv.bt.v1" in w_lb,
              "Expected hash_cache + attest + bt extensions on log_both")

        extra_f = tdir / "extra.txt"
        extra_f.write_bytes(b"new-entry")
        log_app = tdir / "log-app.arbiv"
        p_app = run(sys.executable, ARBIV_CLI, "append", log_both, extra_f, "--as", "extra.txt", "-o", log_app)
        check(b"arbiv.attest.v1" in p_app.stderr and b"arbiv.bt.v1" in p_app.stderr,
              "Core append did not warn about dropped companion extensions")
        w_la = arbiv.decode_wrapper(log_app.read_bytes())
        check("arbiv.attest.v1" not in w_la and "arbiv.bt.v1" not in w_la, "Core append retained stale extensions")
        check(w_la.get("hash_cache") == w_lb["hash_cache"], "Core append lost valid hash_cache")

        log_del = tdir / "log-del.arbiv"
        run(sys.executable, ARBIV_CLI, "delete", log_app, "0", "-o", log_del)
        w_ld = arbiv.decode_wrapper(log_del.read_bytes())
        check(w_ld.get("hash_cache") == w_lb["hash_cache"], "Core delete lost valid hash_cache")

        # T4.3: Metadata no-op (attrs.py) on attested+bridged archive preserves entire wrapper verbatim
        ed_sig = tdir / "ed.sig.json"
        run(sys.executable, ATTEST_CLI, "mock-sign", edited_arbiv, mock_key, "--msg-text", "ed:v1", "-o", ed_sig)
        ed_att = tdir / "ed-att.arbiv"
        run(sys.executable, ATTEST_CLI, "build", edited_arbiv, "--sig", ed_sig, "--allow-insecure-mock", "-o", ed_att)
        ed_both = tdir / "ed-both.arbiv"
        run(sys.executable, BT_CLI, "attach", ed_att, hyb_torrent, col, "-o", ed_both)
        ed_noop = tdir / "ed-noop.arbiv"
        run(sys.executable, TOOLS_DIR / "attrs.py", ed_both, "--set", 'curator="interop-test"', "-o", ed_noop)
        check(ed_noop.read_bytes() == ed_both.read_bytes(),
              "Identity-neutral attrs edit altered attested+bridged wrapper")

        # T4.4: Trusted signer stating "rebuild:failed" must NOT satisfy endorsement quorum without claim filter
        fail_sig = tdir / "fail.sig.json"
        run(sys.executable, ATTEST_CLI, "mock-sign", core_arbiv, mock_key, "--msg-text", "rebuild:failed", "-o", fail_sig)
        fail_att = tdir / "fail-att.arbiv"
        run(sys.executable, ATTEST_CLI, "build", core_arbiv, "--sig", fail_sig, "--allow-insecure-mock", "-o", fail_att)
        run(sys.executable, ATTEST_CLI, "verify", fail_att,
            "--trust-key", pub_spec, "--min-quorum", "1", "--allow-insecure-mock", expect_fail=True)

        # T4.5: Commitment-only Attest bundle reports unchecked tree (never verified inclusion)
        co_arbiv = tdir / "commit-only.arbiv"
        w_co = arbiv.decode_wrapper(core_arbiv.read_bytes())
        w_co["arbiv.attest.v1"] = [{"version": 1, "hash_suite": 1, "leaf_count": 50, "sigs_root": b"\xbb" * 32}]
        co_arbiv.write_bytes(arbiv.cbor_encode(w_co))
        co_out = run(sys.executable, ATTEST_CLI, "verify", co_arbiv).stdout.decode()
        check("COMMITMENT ONLY" in co_out and "UNCHECKED TREE" in co_out,
              "Commitment-only bundle reported misleading verification status")

        # T4.6: Locally valid mounted child with mismatched parent mount struct_root -> BT bridge rejects graph
        bad_sr = b"\x00" * 32
        bad_par_raw, _ = arbiv.build_manifest(
            mode="set",
            mounts=[{"path": [b"shard"], "manifest_id": core_info["manifest_id"], "struct_root": bad_sr}],
        )
        bad_par_arbiv = tdir / "bad-parent.arbiv"
        bad_par_arbiv.write_bytes(arbiv.cbor_encode({
            "manifest": bad_par_raw,
            "manifests": {core_info["manifest_id"]: arbiv.decode_wrapper(core_arbiv.read_bytes())["manifest"]},
        }))
        p_bad_bt = run(sys.executable, BT_CLI, "inspect", bad_par_arbiv, expect_fail=True)
        check(b"struct_root mismatch" in p_bad_bt.stderr,
              "BT bridge failed to reject mismatched mounted child struct_root")

        # T4.7: Invalid first BT source followed by valid matching source -> default plan finds valid source
        mixed_bt = tdir / "mixed-bt.arbiv"
        w_mb = bt.decode_wrapper(from_bt_arbiv.read_bytes())
        w_mb["arbiv.bt.v1"] = [{"version": 999, "bad": True}] + w_mb["arbiv.bt.v1"]
        mixed_bt.write_bytes(bt.cbor_encode(w_mb))
        mixed_plan = json.loads(run(sys.executable, BT_CLI, "plan", mixed_bt, fr_big, "0", "1").stdout.decode())
        check(mixed_plan["expected_bytes"] == 16384, "Default plan did not skip invalid first source")

        # T4.8: Unknown CBOR tagged + floating-point wrapper value preserved across Attest & BT Bridge edits
        ext_raw = (
            b"\xa3"
            + arbiv.cbor_encode("manifest") + arbiv.cbor_encode(arbiv.decode_wrapper(core_arbiv.read_bytes())["manifest"])
            + arbiv.cbor_encode("x_float") + b"\xf9\x3c\x00"  # float16 1.0
            + arbiv.cbor_encode("x_tag") + b"\xc1\x01"        # tag(1, 1)
        )
        ext_arbiv = tdir / "ext-cbor.arbiv"
        ext_arbiv.write_bytes(ext_raw)
        ext_att = tdir / "ext-att.arbiv"
        run(sys.executable, ATTEST_CLI, "build", ext_arbiv, "--sig", sig_json, "--allow-insecure-mock", "-o", ext_att)
        ext_both = tdir / "ext-both.arbiv"
        run(sys.executable, BT_CLI, "attach", ext_att, hyb_torrent, col, "-o", ext_both)
        w_ext_final = arbiv.decode_wrapper(ext_both.read_bytes())
        check(w_ext_final.get("x_float") == ("float", b"\x3c\x00") and w_ext_final.get("x_tag") == ("tag", 1, 1),
              "Unknown float/tag wrapper extensions were not preserved across companion edits")

        # T4.9: Attested child bundled into parent -> child manifest retained, child wrapper attestation NOT transferred
        par_from_att = tdir / "par-from-att.arbiv"
        run(sys.executable, ARBIV_CLI, "create", parent_dir,
            "--mount", f"shard={attested_arbiv}", "--bundle-mounts", "-o", par_from_att)
        w_pfa = arbiv.decode_wrapper(par_from_att.read_bytes())
        check("arbiv.attest.v1" not in w_pfa, "Child wrapper attestation leaked onto parent wrapper")
        check(core_info["manifest_id"] in w_pfa.get("manifests", {}), "Bundled child manifest missing")
        check(w_pfa["manifests"][core_info["manifest_id"]] == arbiv.decode_wrapper(core_arbiv.read_bytes())["manifest"],
              "Bundled child entry was not canonical manifest_bytes")

        # T4.10: Private BEP 27 torrent import omits arbiv.bt.v1 & trackers by default; attach requires --allow-private-source
        priv_torrent = tdir / "priv-interop.torrent"
        make_hybrid_torrent(priv_torrent, data_alpha, data_big, private=True)
        priv_arbiv = tdir / "priv-interop.arbiv"
        run(sys.executable, BT_CLI, "from-torrent", priv_torrent, col, "-o", priv_arbiv)
        run(sys.executable, ARBIV_CLI, "verify", priv_arbiv, col)
        w_pi = arbiv.decode_wrapper(priv_arbiv.read_bytes())
        check("arbiv.bt.v1" not in w_pi and "trackers" not in w_pi,
              "Private torrent import leaked BtSource or trackers by default")
        run(sys.executable, BT_CLI, "attach", core_arbiv, priv_torrent, col,
            "-o", tdir / "priv-att-no.arbiv", expect_fail=True)

        # --- Live Arbiv Query Integration & 9-Step Full Ecosystem Composition ---

        # Q1. Mounted parent + bundled child: Query retrieves both canonical manifests over binary codec
        par_prov = aq.ArchiveProvider.from_arbiv(par_both, payload_dir=parent_dir, arbiv_repo=str(ARBIV_DIR))
        req_pm = {"version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
                  "manifest_id": par_info["manifest_id"], "byte_offset": 0, "byte_length": 65536}
        res_pm = aq.verify_response(req_pm, exchange(req_pm, par_prov), {"core": arbiv})
        check(res_pm["status"] == aq.STATUS_VERIFIED, f"Parent MANIFEST_DATA failed: {res_pm}")
        req_cm = {"version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
                  "manifest_id": core_info["manifest_id"], "byte_offset": 0, "byte_length": 65536}
        res_cm = aq.verify_response(req_cm, exchange(req_cm, par_prov), {"core": arbiv})
        check(res_cm["status"] == aq.STATUS_VERIFIED, f"Child MANIFEST_DATA failed: {res_cm}")
        # Returned bytes must be canonical manifest_bytes, never outer .arbiv wrappers
        for label, mbytes in (("parent", res_pm["manifest_bytes"]), ("child", res_cm["manifest_bytes"])):
            try:
                arbiv.decode_wrapper(mbytes)
                raise AssertionError(f"Query {label} MANIFEST_DATA decoded as outer wrapper")
            except arbiv.ArbivError:
                pass
        p_vi = arbiv.validate_manifest_local(res_pm["manifest_bytes"])
        c_vi = arbiv.validate_manifest_local(res_cm["manifest_bytes"])
        resolved_q, _ = arbiv.resolve_graph(p_vi, {c_vi["manifest_id"]: c_vi})
        check(resolved_q, "Core mount resolution failed on Query-retrieved manifests")

        # Q2. Collection proofs (scope 2 Add, scope 4 Add & Tombstone) + multi-chunk list + log tail continuity
        _, _, log_base_info, _ = arbiv.load_arbiv_file(log_base)
        _, _, log_del_info, _ = arbiv.load_arbiv_file(log_del)
        prov_lb = aq.ArchiveProvider.from_arbiv(log_base, arbiv_repo=str(ARBIV_DIR))
        prov_ld = aq.ArchiveProvider.from_arbiv(log_del, arbiv_repo=str(ARBIV_DIR))

        # Scope 4 proof & multi-chunk list reconstruction on log_base content_root
        cr_lb = log_base_info["manifest"]["content_root"]
        fr_big_b = bytes.fromhex(fr_big)
        r_p4 = {"version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1, "root_type": aq.SCOPE_CONTENT, "mode": 2,
                "entry_kind": aq.LOG_OP_ADD, "root_id": cr_lb, "entry_root": fr_big_b, "value": len(data_big)}
        check(aq.verify_response(r_p4, exchange(r_p4, prov_lb))["status"] == aq.STATUS_VERIFIED, "Scope 4 content proof failed")
        r_l4_0 = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_CONTENT,
                  "root_id": cr_lb, "start_index": 0, "count": 1, "proof_to": 0}
        r_l4_1 = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_CONTENT,
                  "root_id": cr_lb, "start_index": 1, "count": 1, "proof_to": 0}
        l4_c0 = exchange(r_l4_0, prov_lb)
        l4_c1 = exchange(r_l4_1, prov_lb)
        check(aq.verify_assembled_list(aq.SCOPE_CONTENT, cr_lb, [(r_l4_0, l4_c0), (r_l4_1, l4_c1)])["status"] == aq.STATUS_VERIFIED,
              "Multi-chunk scope 4 LIST_DATA assembly failed")

        # Scope 2 Add + Tombstone proofs + tail continuity from log_base (m=2) -> log_del (m=4)
        lr_lb = log_base_info["manifest"]["log_root"]
        lr_ld = log_del_info["manifest"]["log_root"]
        slot0_fr = log_base_info["log_ops"][0][1]
        r_pk2 = {"version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1, "root_type": aq.SCOPE_LOG, "mode": 0,
                 "entry_kind": 0, "root_id": lr_lb, "entry_root": b"\x00" * 32, "value": 0}
        res_pk2 = aq.verify_response(r_pk2, exchange(r_pk2, prov_lb))
        check(res_pk2["status"] == aq.STATUS_VERIFIED and res_pk2["item_count"] == 2, "Scope 2 peak bootstrap failed")
        r_add2 = {"version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1, "root_type": aq.SCOPE_LOG, "mode": 2,
                  "entry_kind": aq.LOG_OP_ADD, "root_id": lr_ld, "entry_root": fr_big_b, "value": len(data_big)}
        check(aq.verify_response(r_add2, exchange(r_add2, prov_ld))["status"] == aq.STATUS_VERIFIED, "Scope 2 Add proof failed")
        r_del2 = {"version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1, "root_type": aq.SCOPE_LOG, "mode": 2,
                  "entry_kind": aq.LOG_OP_DELETE, "root_id": lr_ld, "entry_root": slot0_fr, "value": 0}
        check(aq.verify_response(r_del2, exchange(r_del2, prov_ld))["status"] == aq.STATUS_VERIFIED, "Scope 2 Delete proof failed")
        r_tail2 = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_LOG,
                   "root_id": lr_ld, "start_index": 2, "count": 2, "proof_to": 0}
        resp_tail2 = exchange(r_tail2, prov_ld)
        check(aq.verify_response(r_tail2, resp_tail2)["status"] == aq.STATUS_PENDING, "Partial log tail without prior peaks must be PENDING")
        res_tail2 = aq.verify_response(
            r_tail2, resp_tail2,
            {"prior_m": 2, "prior_peaks": res_pk2["peaks"], "prior_log_root": lr_lb},
        )
        check(res_tail2["status"] == aq.STATUS_VERIFIED and res_tail2["continuity_verified"] and not res_tail2["tombstones_checked"],
              f"Log tail accumulator verification mismatch: {res_tail2}")

        # Q2b. Subprocess Query CLI pipeline (binary files + distinct VERIFIED=0 / REJECTED=4 exit codes)
        q_req_file = tdir / "q_pk.req"
        q_resp_file = tdir / "q_pk.resp"
        run(sys.executable, QUERY_CLI, "request", "proof", "--root-type", "2", "--mode", "0",
            "--root-id", lr_lb.hex(), "-o", q_req_file)
        run(sys.executable, QUERY_CLI, "respond", log_base, "-i", q_req_file, "-o", q_resp_file)
        q_ver_out = run(sys.executable, QUERY_CLI, "verify", "-q", q_req_file, "-r", q_resp_file).stdout.decode()
        check("status: VERIFIED" in q_ver_out, f"CLI Query verify failed: {q_ver_out}")

        q_unauth_req = tdir / "q_unauth.req"
        q_unauth_resp = tdir / "q_unauth.resp"
        run(sys.executable, QUERY_CLI, "request", "hash", "--file-root", "11" * 32, "-o", q_unauth_req)
        run(sys.executable, QUERY_CLI, "respond", log_base, "-i", q_unauth_req, "-o", q_unauth_resp)
        p_rej = subprocess.run(
            [sys.executable, str(QUERY_CLI), "verify", "-q", str(q_unauth_req), "-r", str(q_unauth_resp)],
            env={**os.environ, "ARBIV_REPO": str(ARBIV_DIR)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        check(p_rej.returncode == aq.EXIT_REJECTED and b"status: REJECTED" in p_rej.stdout,
              f"Expected exit code {aq.EXIT_REJECTED} on REJECTED, got rc={p_rej.returncode}")

        # Q3. 9-Step End-to-End Composition:
        #   Cache-only Query provider (NO payload_dir) serves manifest + leaf proofs;
        #   independent BT source reconstructs payload bytes from simulated BT blocks -> Core leaf verify.
        cached_bt_arbiv = tdir / "from-bt-cached.arbiv"
        run(sys.executable, BT_CLI, "from-torrent", hyb_torrent, col, "--cache-layer", "0", "-o", cached_bt_arbiv)
        cached_sig = tdir / "cached.sig.json"
        run(sys.executable, ATTEST_CLI, "mock-sign", cached_bt_arbiv, mock_key, "--msg-text", "release:ok", "-o", cached_sig)
        cached_bt_att = tdir / "cached-bt-att.arbiv"
        run(sys.executable, ATTEST_CLI, "build", cached_bt_arbiv, "--sig", cached_sig,
            "--allow-insecure-mock", "-o", cached_bt_att)
        # Metadata + hash_cache ONLY provider (payload_dir=None: holds zero payload bytes!)
        cache_only_prov = aq.ArchiveProvider.from_arbiv(cached_bt_att, payload_dir=None, arbiv_repo=str(ARBIV_DIR))
        req_btm = {"version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
                   "manifest_id": fbt_info["manifest_id"], "byte_offset": 0, "byte_length": 65536}
        res_btm = aq.verify_response(req_btm, exchange(req_btm, cache_only_prov), {"core": arbiv})
        check(res_btm["status"] == aq.STATUS_VERIFIED, "Step 4-5 manifest query verification failed")
        req_bpk = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": fr_big_b,
                   "base_layer": 0, "index": 0, "count": 0, "proof_to": 0}
        res_bpk = aq.verify_response(req_bpk, exchange(req_bpk, cache_only_prov))
        check(res_bpk["status"] == aq.STATUS_VERIFIED and res_bpk["file_length"] == len(data_big), "Step 6 peak bootstrap failed")
        req_blf = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": fr_big_b,
                   "base_layer": 0, "index": 0, "count": 4, "proof_to": 2}
        res_blf = aq.verify_response(req_blf, exchange(req_blf, cache_only_prov))
        check(res_blf["status"] == aq.STATUS_VERIFIED and len(res_blf["nodes"]) == 4, "Step 6 leaf batch proof failed")
        req_blf_tail = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": fr_big_b,
                        "base_layer": 0, "index": 4, "count": 1, "proof_to": 2}
        res_blf_tail = aq.verify_response(req_blf_tail, exchange(req_blf_tail, cache_only_prov))
        check(res_blf_tail["status"] == aq.STATUS_VERIFIED and len(res_blf_tail["nodes"]) == 1, "Step 6 tail leaf proof failed")
        all_big_prims = list(res_blf["nodes"]) + list(res_blf_tail["nodes"])
        pl = 65536
        hyb_stream = data_alpha + (b"\x00" * (pl - len(data_alpha))) + data_big
        for leaf_i in range(5):
            plan_i = json.loads(
                run(sys.executable, BT_CLI, "plan", cached_bt_att, fr_big, str(leaf_i), "1").stdout.decode()
            )
            rebuilt_v1 = bytearray()
            for req_blk in plan_i["plans"]["v1"]:
                off = req_blk["piece_index"] * pl + req_blk["begin"]
                blk = hyb_stream[off:off + req_blk["block_len"]]
                rebuilt_v1.extend(blk[req_blk["slice_start"]:req_blk["slice_end"]])
            check(arbiv.H(bytes(rebuilt_v1)) == all_big_prims[leaf_i],
                  f"Step 9 reconstructed BT block {leaf_i} failed authentication against Query primitive digest")

        # Q4. Flagship Cross-Publication Structural Traversal & Named Mounted Top-Down Streaming
        #   Publication A: monolithic manifest (metadata + hash_cache only)
        #   Publication B: independently mounted hierarchy (metadata only)
        lib_dir = tdir / "library"
        for sub in ("Literature/Shakespeare", "Literature/Dickens", "Science/Physics", "Science/Biology"):
            (lib_dir / sub).mkdir(parents=True)
        b_hamlet = b"To be, or not to be"
        b_macbeth = b"Fair is foul, and foul is fair"
        b_oliver = b"Please, sir, I want some more"
        b_principia = data_big  # 70,000 bytes (> 64 KiB, multi-leaf; shared with independent BT stream!)
        b_relativity = b"E = mc^2"
        b_origin = b"Endless forms most beautiful"
        (lib_dir / "Literature/Shakespeare/Hamlet.txt").write_bytes(b_hamlet)
        (lib_dir / "Literature/Shakespeare/Macbeth.txt").write_bytes(b_macbeth)
        (lib_dir / "Literature/Dickens/Oliver.txt").write_bytes(b_oliver)
        (lib_dir / "Science/Physics/Principia.bin").write_bytes(b_principia)
        (lib_dir / "Science/Physics/Relativity.txt").write_bytes(b_relativity)
        (lib_dir / "Science/Biology/Origin.txt").write_bytes(b_origin)

        # Publication A: monolithic manifest with layer-0 hash_cache
        pub_a = tdir / "lib-mono.arbiv"
        run(sys.executable, ARBIV_CLI, "create", lib_dir, "--cache-layer", "0", "-o", pub_a)
        _, _, info_a, _ = arbiv.load_arbiv_file(pub_a)

        # Publication B: independently mounted hierarchy (empty staging dirs for mount parents)
        m_shak = tdir / "m-shakespeare.arbiv"
        m_dick = tdir / "m-dickens.arbiv"
        m_phys = tdir / "m-physics.arbiv"
        m_biol = tdir / "m-biology.arbiv"
        m_lit = tdir / "m-literature.arbiv"
        m_sci = tdir / "m-science.arbiv"
        pub_b = tdir / "lib-mounted.arbiv"
        empty_stage = tdir / "empty_stage"
        empty_stage.mkdir()
        run(sys.executable, ARBIV_CLI, "create", lib_dir / "Literature/Shakespeare", "-o", m_shak)
        run(sys.executable, ARBIV_CLI, "create", lib_dir / "Literature/Dickens", "-o", m_dick)
        run(sys.executable, ARBIV_CLI, "create", lib_dir / "Science/Physics", "-o", m_phys)
        run(sys.executable, ARBIV_CLI, "create", lib_dir / "Science/Biology", "-o", m_biol)
        run(sys.executable, ARBIV_CLI, "create", empty_stage,
            "--mount", f"Shakespeare={m_shak}", "--mount", f"Dickens={m_dick}", "--bundle-mounts", "-o", m_lit)
        run(sys.executable, ARBIV_CLI, "create", empty_stage,
            "--mount", f"Physics={m_phys}", "--mount", f"Biology={m_biol}", "--bundle-mounts", "-o", m_sci)
        run(sys.executable, ARBIV_CLI, "create", empty_stage,
            "--mount", f"Literature={m_lit}", "--mount", f"Science={m_sci}", "--bundle-mounts", "-o", pub_b)
        _, _, info_b, _ = arbiv.load_arbiv_file(pub_b)
        _, _, info_sci, _ = arbiv.load_arbiv_file(m_sci)
        _, _, info_phys, _ = arbiv.load_arbiv_file(m_phys)

        # 1 & 2. Identical structural roots and scope-3 addresses across monolithic vs mounted publications
        root_sr = info_a["manifest"]["struct_root"]
        check(root_sr == info_b["manifest"]["struct_root"], "Monolithic and mounted struct_root diverged")
        check(info_a["manifest_id"] != info_b["manifest_id"], "Monolithic and mounted manifest_id should differ")
        s3_uri_a = f"arbiv:?s=3:1:{root_sr.hex()}"
        s3_uri_b = f"arbiv:?s=3:1:{info_b['manifest']['struct_root'].hex()}"
        check(s3_uri_a == s3_uri_b and arbiv.parse_uri(s3_uri_a)["primary"] == (3, root_sr), "Scope 3 URI mismatch")

        # 3. Both providers are metadata-only (payload_dir=None) and answer identical structural queries
        prov_a = aq.ArchiveProvider.from_arbiv(pub_a, payload_dir=None, arbiv_repo=str(ARBIV_DIR))
        prov_b = aq.ArchiveProvider.from_arbiv(pub_b, payload_dir=None, arbiv_repo=str(ARBIV_DIR))
        providers = {"A": prov_a, "B": prov_b}

        def make_audit_exchange():
            log = []

            def _ex(label: str, req: dict) -> dict:
                target = req.get("root_id") or req.get("manifest_id") or req.get("file_root")
                log.append((label, req["op"], req.get("root_type"), target))
                return exchange(req, providers[label])

            return log, _ex

        # 3b. Separate provider-equivalence check (not part of the simulated browsing session)
        req_top = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_STRUCT,
                   "root_id": root_sr, "start_index": 0, "count": 2, "proof_to": 2}
        eq_a = aq.verify_response(req_top, exchange(req_top, prov_a))
        eq_b = aq.verify_response(req_top, exchange(req_top, prov_b))
        check(eq_a["status"] == aq.STATUS_VERIFIED and eq_b["status"] == aq.STATUS_VERIFIED
              and eq_a["entries"] == eq_b["entries"],
              "Providers A and B diverged on top-level structural inventory")

        # 4-8. Simulated cross-publication structural browsing session with real request audit.
        #   (Branch/index choices below simulate a client selecting authenticated descriptors by
        #   structural identity; named branch discovery is tested separately in step 10.)
        browse_log, browse_ex = make_audit_exchange()

        # 4. Retrieve ONLY top-level structural inventory from Provider A (authenticated page)
        res_top_a = aq.verify_response(req_top, browse_ex("A", req_top))
        sci_sr = info_sci["manifest"]["struct_root"]
        check(res_top_a["status"] == aq.STATUS_VERIFIED and {"kind": aq.STRUCT_KIND_DIR, "child_root": sci_sr} in res_top_a["entries"],
              "Science dir missing from Provider A root inventory")

        # 5. Switch to Provider B to explore the Science subtree
        req_sci = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_STRUCT,
                   "root_id": sci_sr, "start_index": 0, "count": 2, "proof_to": 2}
        res_sci = aq.verify_response(req_sci, browse_ex("B", req_sci))
        phys_sr = info_phys["manifest"]["struct_root"]
        check(res_sci["status"] == aq.STATUS_VERIFIED and {"kind": aq.STRUCT_KIND_DIR, "child_root": phys_sr} in res_sci["entries"],
              "Physics dir missing from Provider B Science inventory")

        # 6. Switch back to Provider A and fetch ONE authenticated singleton page of Physics descriptors (early stop)
        phys_descs = sorted(
            (aq.STRUCT_KIND_FILE, f["file_root"]) for f in info_phys["live_files"]
        )
        principia_idx = phys_descs.index((aq.STRUCT_KIND_FILE, fr_big_b))
        req_phys_pg = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_STRUCT,
                       "root_id": phys_sr, "start_index": principia_idx, "count": 1, "proof_to": 2}
        res_phys_pg = aq.verify_response(req_phys_pg, browse_ex("A", req_phys_pg))
        check(res_phys_pg["status"] == aq.STATUS_VERIFIED and res_phys_pg["page_verified"] and not res_phys_pg["complete_collection"],
              f"Authenticated singleton structural page failed: {res_phys_pg}")
        check(res_phys_pg["entries"] == [{"kind": aq.STRUCT_KIND_FILE, "child_root": fr_big_b}],
              "Principia file descriptor mismatch")

        # 7 & 8. Authenticate file length & leaf hashes from cache-only Provider A, reconstruct from independent BT stream
        res_pk_a = aq.verify_response(req_bpk, browse_ex("A", req_bpk))
        res_lf_a = aq.verify_response(req_blf, browse_ex("A", req_blf))
        check(res_pk_a["status"] == aq.STATUS_VERIFIED and res_lf_a["status"] == aq.STATUS_VERIFIED,
              "Cache-only Provider A HASH_REQ failed")
        for leaf_i in range(4):
            plan_i = json.loads(run(sys.executable, BT_CLI, "plan", cached_bt_att, fr_big, str(leaf_i), "1").stdout.decode())
            rebuilt_v1 = bytearray()
            for req_blk in plan_i["plans"]["v1"]:
                off = req_blk["piece_index"] * pl + req_blk["begin"]
                blk = hyb_stream[off:off + req_blk["block_len"]]
                rebuilt_v1.extend(blk[req_blk["slice_start"]:req_blk["slice_end"]])
            check(arbiv.H(bytes(rebuilt_v1)) == res_lf_a["nodes"][leaf_i],
                  f"Cross-publication reconstructed block {leaf_i} mismatch")

        # 9. Audit actual recorded exchanges: exact 3 structural hops + 2 file hash queries, zero manifests/unrelated subtrees
        check(browse_log == [
            ("A", aq.OP_LIST_REQ, aq.SCOPE_STRUCT, root_sr),
            ("B", aq.OP_LIST_REQ, aq.SCOPE_STRUCT, sci_sr),
            ("A", aq.OP_LIST_REQ, aq.SCOPE_STRUCT, phys_sr),
            ("A", aq.OP_HASH_REQ, None, fr_big_b),
            ("A", aq.OP_HASH_REQ, None, fr_big_b),
        ], f"Unexpected browsing session exchange audit: {browse_log}")

        # 10. Separate named top-down navigation through Provider B fetching ONLY selected branch manifests
        nav_log, nav_ex = make_audit_exchange()

        def fetch_manifest(prov, mid, expected_sr=None):
            req = {"version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
                   "manifest_id": mid, "byte_offset": 0, "byte_length": 65536}
            res = aq.verify_response(req, nav_ex(prov, req), {"core": arbiv, "expected_struct_root": expected_sr})
            check(res["status"] == aq.STATUS_VERIFIED, f"Top-down MANIFEST_REQ failed: {res}")
            return arbiv.validate_manifest_local(res["manifest_bytes"])

        m_root_nav = fetch_manifest("B", info_b["manifest_id"])
        sci_mt = next(mt for mt in m_root_nav["mounts"] if mt["path"] == [b"Science"])
        m_sci_nav = fetch_manifest("B", sci_mt["manifest_id"], expected_sr=sci_mt["struct_root"])
        phys_mt = next(mt for mt in m_sci_nav["mounts"] if mt["path"] == [b"Physics"])
        m_phys_nav = fetch_manifest("B", phys_mt["manifest_id"], expected_sr=phys_mt["struct_root"])
        check(any(f["path"] == [b"Principia.bin"] and f["file_root"] == fr_big_b for f in m_phys_nav["live_files"]),
              "Named top-down navigation did not locate Principia.bin")
        check(nav_log == [
            ("B", aq.OP_MANIFEST_REQ, None, info_b["manifest_id"]),
            ("B", aq.OP_MANIFEST_REQ, None, sci_mt["manifest_id"]),
            ("B", aq.OP_MANIFEST_REQ, None, phys_mt["manifest_id"]),
        ], f"Expected exactly 3 of 7 manifests fetched during named navigation: {nav_log}")

        # Q5. Real-Repository Self-Archiving + Real BIP-340 Attest Endorsements + Query Traversal
        #   Composes the committed HEAD with its 6 standalone component directories sharded as
        #   independent mounted child manifests, verifies Git metadata, payloads, and flattened
        #   scope-3 equivalence, endorses Core child and umbrella with real bip340-secp256k1 keys,
        #   and queries across component boundaries.
        rel_dir = tdir / "ecosystem_release"
        component_dirs = ("arbiv-core", "arbiv-query", "arbiv-attest", "arbiv-bt", "arbiv-tools", "arbiv-index")
        if _has_live_git_head(ROOT):
            eco_repo = ROOT
        else:
            if require_live_git:
                raise RuntimeError(
                    f"--require-live-git set, but {ROOT} is not a Git checkout with a valid HEAD commit"
                )
            print(
                f"note: no live .git checkout at {ROOT}; exercising Q5/Q8a on a synthetic Git snapshot of the extracted tree",
                file=sys.stderr,
            )
            eco_repo = _build_synthetic_distribution_repo(tdir / "portable_git", component_dirs)
        eco_oid = run(
            "git", "-C", eco_repo, "--no-replace-objects", "rev-parse", "--verify", "HEAD^{commit}",
        ).stdout.decode("ascii").strip()
        if expect_commit is not None:
            check(eco_oid == expect_commit, f"HEAD commit {eco_oid} != --expect-commit {expect_commit}")
        mount_args = []
        for cdir in component_dirs:
            mount_args.extend(["--mount-dir", cdir])
        run(sys.executable, TOOLS_DIR / "release.py", "compose", eco_repo, eco_oid,
            "--baseline", *mount_args, "-o", rel_dir)
        umb_arbiv = rel_dir / f"{eco_repo.name}.arbiv"
        core_child_arbiv = rel_dir / "arbiv-core.arbiv"
        check(umb_arbiv.is_file() and core_child_arbiv.is_file(), "Missing composed release artifacts")

        _, _, umb_info, umb_bundled = arbiv.load_arbiv_file(umb_arbiv)
        _, _, core_ch_info, _ = arbiv.load_arbiv_file(core_child_arbiv)
        expected_mounts = {
            (b"arbiv-core",),
            (b"arbiv-query",),
            (b"arbiv-attest",),
            (b"arbiv-bt",),
            (b"arbiv-tools",),
            (b"arbiv-index",),
        }
        actual_mounts = {tuple(mt["path"]) for mt in umb_info["mounts"]}
        check(actual_mounts == expected_mounts, f"Unexpected ecosystem mounts: {actual_mounts!r}")
        run(sys.executable, TOOLS_DIR / "release.py", "verify", umb_arbiv,
            "--repo", eco_repo, "--expect-manifest-id", umb_info["manifest_id"].hex(), "--expect-revision", eco_oid)

        # Real asymmetric BIP-340 endorsements of independent Core child and umbrella (Criterion 11)
        rel_key = tdir / "maintainer.bip340.key"
        rel_pub = run(sys.executable, ATTEST_CLI, "keygen", "--alg", "bip340-secp256k1", rel_key).stdout.decode().strip()
        core_sig = tdir / "core-release.sig.json"
        umb_sig = tdir / "umb-release.sig.json"
        run(sys.executable, ATTEST_CLI, "sign", core_child_arbiv, rel_key,
            "--msg-text", "release:arbiv-core", "-o", core_sig)
        run(sys.executable, ATTEST_CLI, "sign", umb_arbiv, rel_key,
            "--msg-text", "release:arbiv-ecosystem", "-o", umb_sig)
        core_endorsed = tdir / "arbiv-endorsed.arbiv"
        umb_endorsed = tdir / "umbrella-endorsed.arbiv"
        run(sys.executable, ATTEST_CLI, "build", core_child_arbiv, "--sig", core_sig,
            "--witness", "print:Self-Archive Interop Check", "-o", core_endorsed)
        run(sys.executable, ATTEST_CLI, "build", umb_arbiv, "--sig", umb_sig,
            "--witness", "print:Self-Archive Interop Check", "-o", umb_endorsed)
        check(arbiv.load_arbiv_file(core_endorsed)[2]["manifest_id"] == core_ch_info["manifest_id"],
              "Real Attest endorsement altered Core child manifest_id")
        check(arbiv.load_arbiv_file(umb_endorsed)[2]["manifest_id"] == umb_info["manifest_id"],
              "Real Attest endorsement altered umbrella manifest_id")
        check("TRUST POLICY SATISFIED" in run(
            sys.executable, ATTEST_CLI, "verify", core_endorsed,
            "--trust-key", rel_pub, "--min-quorum", "1", "--require-msg-text", "release:arbiv-core",
        ).stdout.decode(), "Real BIP-340 verification failed on Core child")
        check("TRUST POLICY SATISFIED" in run(
            sys.executable, ATTEST_CLI, "verify", umb_endorsed,
            "--trust-key", rel_pub, "--min-quorum", "1", "--require-msg-text", "release:arbiv-ecosystem",
        ).stdout.decode(), "Real BIP-340 verification failed on umbrella")

        # Metadata-only Query traversal over the real self-archived ecosystem release
        eco_prov = aq.ArchiveProvider.from_arbiv(umb_endorsed, payload_dir=None, arbiv_repo=str(ARBIV_DIR))
        req_eco_s3 = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_STRUCT,
                      "root_id": umb_info["manifest"]["struct_root"], "start_index": 0, "count": 512, "proof_to": 0}
        res_eco_s3 = aq.verify_response(req_eco_s3, exchange(req_eco_s3, eco_prov))
        check(res_eco_s3["status"] == aq.STATUS_VERIFIED and res_eco_s3["complete_collection"],
              f"Self-archived ecosystem root scope-3 listing failed: {res_eco_s3}")
        core_sr = core_ch_info["manifest"]["struct_root"]
        check({"kind": aq.STRUCT_KIND_DIR, "child_root": core_sr} in res_eco_s3["entries"],
              "arbiv Core struct_root missing from self-archived ecosystem structural root")
        req_core_s3 = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_STRUCT,
                       "root_id": core_sr, "start_index": 0, "count": 512, "proof_to": 0}
        res_core_s3 = aq.verify_response(req_core_s3, exchange(req_core_s3, eco_prov))
        check(res_core_s3["status"] == aq.STATUS_VERIFIED and res_core_s3["complete_collection"],
              f"Self-archived arbiv Core scope-3 traversal failed: {res_core_s3}")

        # Q6. Progressive Manifest Header + Scope-5 body_root Block Authentication & body_root hash_cache
        #   1. Fetch only the first 147 bytes of the real self-archived umbrella manifest -> authenticates header immediately
        umb_mid = umb_info["manifest_id"]
        req_uhdr = {"version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
                    "manifest_id": umb_mid, "byte_offset": 0, "byte_length": 147}
        res_uhdr = aq.verify_response(req_uhdr, exchange(req_uhdr, eco_prov), {"core": arbiv})
        check(
            res_uhdr["status"] == aq.STATUS_PENDING
            and res_uhdr["header_verified"]
            and res_uhdr["header_length"] == umb_info["header_length"]
            and res_uhdr["body_root"] == umb_info["body_root"]
            and res_uhdr["struct_root"] == umb_info["manifest"]["struct_root"],
            f"Q6 progressive header authentication failed: {res_uhdr}",
        )
        #   2. Authenticate umbrella body length & leaf hash via ordinary Scope 5 HASH_REQ on body_root (payload_dir=None)
        req_bpk_u = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": res_uhdr["body_root"],
                     "base_layer": 0, "index": 0, "count": 0, "proof_to": 0}
        res_bpk_u = aq.verify_response(req_bpk_u, exchange(req_bpk_u, eco_prov))
        auth_total_u = res_uhdr["header_length"] + res_bpk_u["file_length"]
        check(res_bpk_u["status"] == aq.STATUS_VERIFIED
              and res_bpk_u["file_length"] == umb_info["body_length"]
              and res_uhdr["total_length"] == auth_total_u,
              f"Q6 body_root peak bootstrap failed: {res_bpk_u}")
        req_blf_u = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": res_uhdr["body_root"],
                     "base_layer": 0, "index": 0, "count": 1, "proof_to": 2}
        res_blf_u = aq.verify_response(req_blf_u, exchange(req_blf_u, eco_prov))
        check(res_blf_u["status"] == aq.STATUS_VERIFIED, f"Q6 body_root leaf proof failed: {res_blf_u}")
        #   3. Fetch exact first body block (<= 16 KiB) starting at header_length, verify Query envelope, and authenticate leaf 0
        req_ubody = {"version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": umb_mid,
                     "byte_offset": res_uhdr["header_length"], "byte_length": arbiv.B}
        resp_ubody = exchange(req_ubody, eco_prov)
        res_ubody = aq.verify_response(
            req_ubody, resp_ubody, context={"authenticated_total_length": auth_total_u},
        )
        check(res_ubody["status"] == aq.STATUS_PENDING and res_ubody["length_verified"] is True, f"Q6 body MANIFEST_DATA envelope check failed: {res_ubody}")
        check(arbiv.H(res_ubody["data"]) == res_blf_u["nodes"][0],
              "Q6 body chunk failed Scope 5 primitive digest authentication against body_root")
        #   4. Wrapper hash_cache targeting body_root is verified by inspect, preserved on no-op, dropped on body change
        w_br = arbiv.decode_wrapper(core_arbiv.read_bytes())
        br_bytes = w_br["manifest"][core_info["header_length"]:]
        w_br["hash_cache"] = {core_info["body_root"]: {"layer": 0, "hashes": arbiv.H(br_bytes)}}
        br_cached = tdir / "core-body-cached.arbiv"
        br_cached.write_bytes(arbiv.cbor_encode(w_br))
        ins_br = run(sys.executable, ARBIV_CLI, "inspect", br_cached).stdout.decode()
        check("hash_cache:   1/1 valid" in ins_br, f"body_root hash_cache not accepted by inspect: {ins_br}")
        br_edited = tdir / "core-body-edited.arbiv"
        run(sys.executable, TOOLS_DIR / "attrs.py", br_cached, "--set", 'note="changes-body"', "-o", br_edited)
        w_br_ed = arbiv.decode_wrapper(br_edited.read_bytes())
        check("hash_cache" not in w_br_ed, "Stale body_root hash_cache was not dropped when body changed")

        # Q7 (BR4 + BR2). Multi-block (5-leaf, >64 KiB) manifest body progressive authentication via real binary Query codec
        mb_raw, mb_info = arbiv.build_manifest(mode="set", attrs={"pad": b"\x5a" * (4 * arbiv.B)})
        check(
            mb_info["header_length"] == 112
            and mb_info["body_length"] == 65549
            and len(mb_raw) == 65661,
            f"Unexpected 5-leaf manifest dimensions: hdr={mb_info['header_length']}, body={mb_info['body_length']}",
        )
        mb_arbiv = tdir / "multiblock.arbiv"
        mb_arbiv.write_bytes(arbiv.cbor_encode({"manifest": mb_raw}))
        mb_prov = aq.ArchiveProvider.from_arbiv(mb_arbiv, payload_dir=None, arbiv_repo=str(ARBIV_DIR))
        mb_log = []

        def mb_ex(req: dict) -> dict:
            mb_log.append((req["op"], req.get("byte_offset"), req.get("index"), req.get("count")))
            return exchange(req, mb_prov)

        # 1. Request only the first 147 bytes with a tight max_total_length=1000 cap -> authenticates 112B header anyway (BR2)
        req_mb_hdr = {"version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
                      "manifest_id": mb_info["manifest_id"], "byte_offset": 0, "byte_length": 147}
        res_mb_hdr = aq.verify_response(req_mb_hdr, mb_ex(req_mb_hdr), {"core": arbiv, "max_total_length": 1000})
        check(
            res_mb_hdr["status"] == aq.STATUS_PENDING
            and res_mb_hdr["header_verified"]
            and res_mb_hdr.get("limit_exceeded") is True
            and res_mb_hdr["header_length"] == 112
            and res_mb_hdr["body_root"] == mb_info["body_root"],
            f"Q7 header auth under tight cap failed: {res_mb_hdr}",
        )
        # 2. Authenticate body length (65,549 B -> 5 16-KiB leaves, 2 peaks) via Scope 5 peak bootstrap on body_root
        req_mb_pk = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": res_mb_hdr["body_root"],
                     "base_layer": 0, "index": 0, "count": 0, "proof_to": 0}
        res_mb_pk = aq.verify_response(req_mb_pk, mb_ex(req_mb_pk))
        authenticated_total = res_mb_hdr["header_length"] + res_mb_pk["file_length"]
        check(
            res_mb_pk["status"] == aq.STATUS_VERIFIED
            and res_mb_pk["file_length"] == 65549
            and res_mb_pk["leaf_count"] == 5
            and len(res_mb_pk["peaks"]) == 2
            and res_mb_hdr["total_length"] == authenticated_total
            and authenticated_total == len(mb_raw),
            f"Q7 body_root peak bootstrap failed: {res_mb_pk}",
        )
        # 3 & 4. Authenticate nonzero body leaf 1 (offset 112 + 16384 = 16496, 16384 B) and irregular tail leaf 4 (offset 65648, 13 B)
        for leaf_idx, exp_off, exp_len in ((1, 16496, 16384), (4, 65648, 13)):
            req_lf = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": res_mb_hdr["body_root"],
                      "base_layer": 0, "index": leaf_idx, "count": 1, "proof_to": 2}
            res_lf = aq.verify_response(req_lf, mb_ex(req_lf))
            check(res_lf["status"] == aq.STATUS_VERIFIED, f"Q7 leaf {leaf_idx} proof failed: {res_lf}")
            req_blk = {"version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
                       "manifest_id": mb_info["manifest_id"], "byte_offset": exp_off, "byte_length": 16384}
            resp_blk = mb_ex(req_blk)
            res_blk = aq.verify_response(
                req_blk, resp_blk, context={"authenticated_total_length": authenticated_total},
            )
            check(
                res_blk["status"] == aq.STATUS_PENDING and res_blk["length_verified"] is True and not res_blk.get("limit_exceeded"),
                f"Q7 leaf {leaf_idx} MANIFEST_DATA envelope check failed: {res_blk}",
            )
            blk_data = res_blk["data"]
            check(len(blk_data) == exp_len, f"Q7 leaf {leaf_idx} chunk length {len(blk_data)} != {exp_len}")
            check(arbiv.H(blk_data) == res_lf["nodes"][0],
                  f"Q7 leaf {leaf_idx} failed Scope 5 authentication")
            corrupted = blk_data[:-1] + bytes([blk_data[-1] ^ 0x01])
            check(arbiv.H(corrupted) != res_lf["nodes"][0],
                  f"Q7 corrupted leaf {leaf_idx} unexpectedly matched")
        # 5. Audit: no complete body blocks other than leaves 1 and 4 were requested;
        #    the initial 147-byte header request also carried 35 surplus body bytes.
        fetched_offsets = [off for op, off, _, _ in mb_log if op == aq.OP_MANIFEST_REQ]
        check(fetched_offsets == [0, 16496, 65648], f"Q7 unexpected manifest fetch offsets: {fetched_offsets}")

        # Q8a. Flagship Demonstration: Independent Local Reconstruction of the Self-Archived Arbiv Ecosystem
        #   Extracts committed regular-file blobs from the repository HEAD, scatters unique
        #   payloads across unrelated holding directories and filenames, indexes them with
        #   arbiv-index, imports the BIP-340-endorsed umbrella .arbiv, reconstructs the complete
        #   6-mount hierarchy purely from scattered copies, and verifies with Core + Attest.
        eco_holdings = [tdir / f"eco_hold_{i}" for i in range(3)]
        for hd in eco_holdings:
            hd.mkdir()

        def _collect_git_regular_blobs(repo_path: Path, commit_oid: str, seen_sha: dict):
            ls_out = run("git", "-C", repo_path, "--no-replace-objects",
                         "ls-tree", "-rz", "--full-tree", commit_oid).stdout
            for rec in ls_out.split(b"\0"):
                if not rec:
                    continue
                meta, _ = rec.split(b"\t", 1)
                mode, kind, obj_id = meta.split()
                if kind != b"blob" or mode not in (b"100644", b"100755"):
                    continue
                blob_bytes = run("git", "-C", repo_path, "--no-replace-objects",
                                 "cat-file", "blob", obj_id.decode("ascii")).stdout
                if not blob_bytes:
                    continue
                digest = arbiv.H(blob_bytes)
                if digest not in seen_sha:
                    seen_sha[digest] = blob_bytes

        eco_blobs = {}
        umb_commit = umb_info["manifest"]["attrs"]["arbiv.git.v1"]["commit"]
        _collect_git_regular_blobs(eco_repo, umb_commit, eco_blobs)

        for idx_i, (_, payload_bytes) in enumerate(sorted(eco_blobs.items())):
            dest_hold = eco_holdings[idx_i % len(eco_holdings)] / f"drawer_{idx_i % 5}"
            dest_hold.mkdir(parents=True, exist_ok=True)
            (dest_hold / f"scattered_{idx_i:04d}.bin").write_bytes(payload_bytes)

        eco_db = tdir / "ecosystem-recovery.db"
        for hd in eco_holdings:
            sc_h = json.loads(
                run(sys.executable, INDEX_CLI, "--db", eco_db, "--json",
                    "scan", hd, "--progress", "0").stdout.decode()
            )
            check(sc_h["scan_state"] == "complete" and sc_h["files"] > 0, f"Q8a holding scan failed: {sc_h}")

        imp_eco = json.loads(
            run(sys.executable, INDEX_CLI, "--db", eco_db, "--json",
                "import", umb_endorsed).stdout.decode()
        )
        check(
            len(imp_eco) == 1
            and imp_eco[0]["bundled_graph_resolved"] is True
            and imp_eco[0]["bundled_children"] == 6
            and imp_eco[0]["newly_imported"] == 7,
            f"Q8a umbrella import mismatch: {imp_eco}",
        )

        cov_eco = json.loads(
            run(sys.executable, INDEX_CLI, "--db", eco_db, "--json",
                "coverage", umb_info["manifest_id"].hex()).stdout.decode()
        )
        check(
            cov_eco["resolved"] is True
            and cov_eco["provisional"] is False
            and cov_eco["unique_files_total"] == len(eco_blobs)
            and cov_eco["unique_files_have"] == cov_eco["unique_files_total"]
            and cov_eco["bytes_have"] == cov_eco["bytes_total"]
            and not cov_eco["missing_files"],
            f"Q8a ecosystem coverage mismatch: {cov_eco}",
        )

        eco_reconstructed = tdir / "eco_reconstructed"
        rec_eco = json.loads(
            run(sys.executable, INDEX_CLI, "--db", eco_db, "--json",
                "reconstruct", umb_info["manifest_id"].hex(), eco_reconstructed).stdout.decode()
        )
        eco_store = {umb_info["manifest_id"]: umb_info, **umb_bundled}

        def _count_nonempty_occ(minfo: dict) -> int:
            total_occ = sum(1 for fe in minfo["live_files"] if fe["length"] > 0)
            for mt in minfo["mounts"]:
                total_occ += _count_nonempty_occ(eco_store[mt["manifest_id"]])
            return total_occ

        expected_eco_nonempty = _count_nonempty_occ(umb_info)
        check(
            rec_eco["skipped_missing"] == 0
            and rec_eco["unresolved_mounts"] == 0
            and rec_eco["files_written"] == expected_eco_nonempty,
            f"Q8a ecosystem reconstruct mismatch: {rec_eco}",
        )
        run(sys.executable, ARBIV_CLI, "verify", umb_endorsed, eco_reconstructed,
            "--expect-manifest-id", umb_info["manifest_id"].hex())
        check("TRUST POLICY SATISFIED" in run(
            sys.executable, ATTEST_CLI, "verify", umb_endorsed,
            "--trust-key", rel_pub, "--min-quorum", "1", "--require-msg-text", "release:arbiv-ecosystem",
        ).stdout.decode(), "Q8a original BIP-340 endorsement verification failed")

        # Q8b. Complementary Scope 3 (Renamed Subcollection) + Scope 5 (Scattered Files) Recovery & Cached Export
        lib_db = tdir / "library-recovery.db"
        run(sys.executable, INDEX_CLI, "--db", lib_db, "import", pub_b)

        # Rename Literature/Shakespeare intact -> Scope 3 match; scatter Physics + Dickens -> Scope 5 match; omit Origin.txt
        hold_bard = tdir / "hold_bard"
        (hold_bard / "RenamedBard").mkdir(parents=True)
        (hold_bard / "RenamedBard" / "play_a.bak").write_bytes(b_hamlet)
        (hold_bard / "RenamedBard" / "play_b.bak").write_bytes(b_macbeth)
        hold_loose = tdir / "hold_loose"
        (hold_loose / "pile_1").mkdir(parents=True)
        (hold_loose / "pile_2").mkdir(parents=True)
        (hold_loose / "pile_1" / "newton_dump.dat").write_bytes(b_principia)
        (hold_loose / "pile_2" / "einstein_note.txt").write_bytes(b_relativity)
        (hold_loose / "pile_2" / "twist.bin").write_bytes(b_oliver)

        run(sys.executable, INDEX_CLI, "--db", lib_db, "scan", hold_bard, "--progress", "0")
        run(sys.executable, INDEX_CLI, "--db", lib_db, "scan", hold_loose, "--progress", "0")

        # Partial coverage (5/6 unique files, Origin.txt missing, RenamedBard matched structurally via Scope 3)
        p_cov_partial = subprocess.run(
            [sys.executable, str(INDEX_CLI), "--db", str(lib_db), "--json",
             "coverage", info_b["manifest_id"].hex()],
            env={**os.environ, "ARBIV_REPO": str(ARBIV_DIR)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        check(p_cov_partial.returncode == 3, f"Q8b expected EXIT_INCOMPLETE (3), got {p_cov_partial.returncode}")
        cov_lib1 = json.loads(p_cov_partial.stdout.decode())
        _, _, info_shak, _ = arbiv.load_arbiv_file(m_shak)
        shak_sr = info_shak["manifest"]["struct_root"].hex()
        fr_origin = arbiv.compute_bytes_file_root(b_origin).hex()
        check(
            cov_lib1["unique_files_have"] == 5
            and cov_lib1["unique_files_total"] == 6
            and len(cov_lib1["missing_files"]) == 1
            and cov_lib1["missing_files"][0]["file_root"] == fr_origin
            and any(md["dir_root"] == shak_sr and md["local_path"] == "RenamedBard"
                    for md in cov_lib1["matched_struct_dirs"]),
            f"Q8b partial library coverage mismatch: {cov_lib1}",
        )

        # Introduce missing Origin.txt in an alternate holding -> 6/6 coverage -> reconstruct & Core verify
        hold_rescue = tdir / "hold_rescue"
        hold_rescue.mkdir()
        (hold_rescue / "darwin_copy.txt").write_bytes(b_origin)
        run(sys.executable, INDEX_CLI, "--db", lib_db, "scan", hold_rescue, "--progress", "0")
        cov_lib2 = json.loads(
            run(sys.executable, INDEX_CLI, "--db", lib_db, "--json",
                "coverage", info_b["manifest_id"].hex()).stdout.decode()
        )
        check(cov_lib2["unique_files_have"] == 6 and not cov_lib2["missing_files"],
              f"Q8b full library coverage mismatch: {cov_lib2}")
        lib_reconstructed = tdir / "lib_reconstructed"
        run(sys.executable, INDEX_CLI, "--db", lib_db, "reconstruct",
            info_b["manifest_id"].hex(), lib_reconstructed)
        run(sys.executable, ARBIV_CLI, "verify", pub_b, lib_reconstructed,
            "--expect-manifest-id", info_b["manifest_id"].hex())

        # Cached export of RenamedBard -> exact Scope 3 struct_root match, Core verify, and Query Scope 3 + Scope 5
        idx_exp = tdir / "bard-exported.arbiv"
        exp_res = json.loads(
            run(sys.executable, INDEX_CLI, "--db", lib_db, "--json",
                "export", hold_bard / "RenamedBard", "--name", "cached-bard", "-o", idx_exp).stdout.decode()
        )
        check(exp_res["struct_root"] == shak_sr, f"Q8b cached export struct_root mismatch: {exp_res}")
        run(sys.executable, ARBIV_CLI, "verify", idx_exp, hold_bard / "RenamedBard",
            "--expect-manifest-id", exp_res["manifest_id"])
        _, _, idx_exp_info, _ = arbiv.load_arbiv_file(idx_exp)
        idx_prov = aq.ArchiveProvider.from_arbiv(idx_exp, payload_dir=None, arbiv_repo=str(ARBIV_DIR))
        req_idx_s3 = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_STRUCT,
                      "root_id": idx_exp_info["manifest"]["struct_root"], "start_index": 0, "count": 512, "proof_to": 0}
        res_idx_s3 = aq.verify_response(req_idx_s3, exchange(req_idx_s3, idx_prov))
        check(res_idx_s3["status"] == aq.STATUS_VERIFIED and res_idx_s3["complete_collection"],
              f"Q8b Query Scope 3 over exported archive failed: {res_idx_s3}")
        req_idx_br = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": idx_exp_info["body_root"],
                      "base_layer": 0, "index": 0, "count": 1, "proof_to": 2}
        res_idx_br = aq.verify_response(req_idx_br, exchange(req_idx_br, idx_prov))
        check(res_idx_br["status"] == aq.STATUS_VERIFIED
              and res_idx_br["file_length"] == idx_exp_info["body_length"],
              f"Q8b Query Scope 5 body_root over exported archive failed: {res_idx_br}")

        # Q9. Live HTTP transport binding (QUERY.md §4: POST /arbiv-query, application/octet-stream, HTTP 400 on malformed)
        http_providers = {"/arbiv-query": eco_prov, "/arbiv-query-log": prov_ld}

        class _QueryHTTPHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                prov = http_providers.get(self.path)
                if prov is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                try:
                    clen = int(self.headers.get("Content-Length", "-1"))
                except ValueError:
                    clen = -1
                if clen < 0 or clen > aq.MAX_MESSAGE_BYTES:
                    self.send_response(400)
                    self.end_headers()
                    return
                raw_req = self.rfile.read(clen)
                try:
                    req_msg = aq.decode_message(raw_req)
                    if req_msg["op"] not in aq.REQ_OPS:
                        raise aq.QueryError("Expected request opcode")
                    resp_bytes = aq.encode_message(aq.respond(req_msg, prov))
                except aq.QueryError:
                    self.send_response(400)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

            def log_message(self, format, *args):
                pass

        httpd = HTTPServer(("127.0.0.1", 0), _QueryHTTPHandler)
        port = httpd.server_address[1]
        srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        srv_thread.start()
        opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))

        def _http_post_raw(endpoint: str, payload: bytes):
            req = urllib_request.Request(
                f"http://127.0.0.1:{port}{endpoint}",
                data=payload,
                headers={"Content-Type": "application/octet-stream"},
                method="POST",
            )
            try:
                with opener.open(req, timeout=5) as resp:
                    return resp.status, resp.headers.get("Content-Type"), resp.read()
            except urllib_error.HTTPError as exc:
                return exc.code, None, exc.read()

        def _http_query(endpoint: str, msg: dict) -> dict:
            code, ctype, body = _http_post_raw(endpoint, aq.encode_message(msg))
            check(code == 200 and ctype == "application/octet-stream",
                  f"Q9 expected HTTP 200 octet-stream, got {code} ({ctype!r})")
            return aq.decode_message(body)

        try:
            # 1. Progressive manifest header + Scope 5 body_root proof over real TCP/HTTP
            h_uhdr = aq.verify_response(req_uhdr, _http_query("/arbiv-query", req_uhdr), {"core": arbiv})
            check(h_uhdr["status"] == aq.STATUS_PENDING and h_uhdr["header_verified"], f"Q9 HTTP header auth failed: {h_uhdr}")
            h_blf = aq.verify_response(req_blf_u, _http_query("/arbiv-query", req_blf_u))
            h_ubody = aq.verify_response(req_ubody, _http_query("/arbiv-query", req_ubody), {"authenticated_total_length": auth_total_u})
            check(h_blf["status"] == aq.STATUS_VERIFIED and h_ubody["length_verified"] is True and arbiv.H(h_ubody["data"]) == h_blf["nodes"][0],
                  "Q9 HTTP body block Scope 5 authentication failed")
            # 2. Scope 3 structural traversal over HTTP
            h_s3 = aq.verify_response(req_eco_s3, _http_query("/arbiv-query", req_eco_s3))
            check(h_s3["status"] == aq.STATUS_VERIFIED and h_s3["complete_collection"], f"Q9 HTTP Scope 3 failed: {h_s3}")
            # 3. Scope 2 serial-index lookup (count=1, proof_to=2) and zero-sibling tail continuity over HTTP
            req_slot2 = {"version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1, "root_type": aq.SCOPE_LOG,
                         "root_id": lr_ld, "start_index": 2, "count": 1, "proof_to": 2}
            h_slot2 = aq.verify_response(req_slot2, _http_query("/arbiv-query-log", req_slot2))
            check(h_slot2["status"] == aq.STATUS_VERIFIED and h_slot2["page_verified"], f"Q9 HTTP Scope 2 slot lookup failed: {h_slot2}")
            h_tail2 = aq.verify_response(
                r_tail2, _http_query("/arbiv-query-log", r_tail2),
                {"prior_m": 2, "prior_peaks": res_pk2["peaks"], "prior_log_root": lr_lb},
            )
            check(h_tail2["status"] == aq.STATUS_VERIFIED and h_tail2["continuity_verified"], f"Q9 HTTP Scope 2 tail sync failed: {h_tail2}")
            # 4. Unauthorized file_root returns HTTP 200 with Query HASH_REJECT(reason=1)
            req_unauth_h = {"version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1, "file_root": b"\x77" * 32,
                            "base_layer": 0, "index": 0, "count": 1, "proof_to": 2}
            h_rej = aq.verify_response(req_unauth_h, _http_query("/arbiv-query", req_unauth_h))
            check(h_rej["status"] == aq.STATUS_REJECTED and h_rej["reason"] == aq.REASON_UNAVAILABLE, f"Q9 HTTP reject mismatch: {h_rej}")
            # 5. Malformed wire messages return HTTP 400 without disrupting subsequent valid queries
            for bad_wire in (aq.encode_message(req_uhdr) + b"\x00", b"\x02\x10\x01" + b"\x00" * 46, b"\x01\x99\x01"):
                code_bad, _, _ = _http_post_raw("/arbiv-query", bad_wire)
                check(code_bad == 400, f"Q9 expected HTTP 400 for malformed wire bytes, got {code_bad}")
            check(aq.verify_response(req_core_s3, _http_query("/arbiv-query", req_core_s3))["status"] == aq.STATUS_VERIFIED,
                  "Q9 HTTP server failed to recover after malformed requests")
        finally:
            httpd.shutdown()
            httpd.server_close()
            srv_thread.join(timeout=5)

    print("All cross-component interoperability tests passed (Core, Query, Attest, BT, Tools, Index).")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--require-live-git", action="store_true",
                    help="Fail unless the repository root is a live Git checkout with a committed HEAD")
    ap.add_argument("--expect-commit",
                    help="Require live Git HEAD to equal this exact full commit OID")
    cli_args = ap.parse_args()
    run_all(require_live_git=cli_args.require_live_git, expect_commit=cli_args.expect_commit)
