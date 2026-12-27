#!/usr/bin/env python3
"""Generate and verify canonical test/query_vectors.json from frozen arbiv-core/test/core_vectors.json."""

import argparse
import json
import os
import sys
from pathlib import Path

if not __debug__:
    raise RuntimeError("Run gen_vectors.py without -O so self-checks execute.")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "reference"))

import arbiv_query as aq  # noqa: E402


def locate_core_vectors(explicit: str = None) -> Path:
    if explicit:
        p = Path(explicit).resolve()
        if not p.is_file():
            raise SystemExit(f"error: core_vectors.json not found at {p}")
        return p
    candidates = [
        Path(os.environ["ARBIV_REPO"]) / "test" / "core_vectors.json"
        if os.environ.get("ARBIV_REPO")
        else None,
        REPO_ROOT / "contrib" / "arbiv" / "test" / "core_vectors.json",
        REPO_ROOT.parent / "arbiv-core" / "test" / "core_vectors.json",
        REPO_ROOT.parent / "arbiv" / "test" / "core_vectors.json",
    ]
    for c in candidates:
        if c is not None and c.is_file():
            return c.resolve()
    raise SystemExit(
        "error: could not locate arbiv-core/test/core_vectors.json "
        "(pass --core-vectors, set ARBIV_REPO, or place Core in ../arbiv-core or ../arbiv)"
    )


def generate(core_vectors: dict, core_mod) -> dict:
    assert core_vectors["spec_version"] == "1.0.0"
    assert core_vectors["hash_suite"] == 1

    fr_alpha = bytes.fromhex(core_vectors["manifests"]["inputs"]["alpha_file_root"])

    # Rebuild canonical n=11 file layers and cross-check against frozen core_vectors.json
    fv11 = next(x for x in core_vectors["file_vectors"] if x["name"] == "n11_partial")
    fr_n11 = bytes.fromhex(fv11["file_root"])
    n11_len = fv11["length"]
    n11_peaks = [bytes.fromhex(p["hash"]) for p in fv11["peaks"]]
    n11_prims = [
        aq.H(bytes([i & 0xFF]) * (17 if i == 10 else aq.B))
        for i in range(11)
    ]
    n11_leaves = [aq.H(aq.u8(aq.T_FILE_LEAF) + d) for d in n11_prims]
    n11_layers = aq.build_layers(n11_leaves, aq.T_FILE_NODE, base_h=0)
    assert [p[1] for p in aq.peaks_from_layers(11, n11_layers)] == n11_peaks
    assert aq.bag_and_root(n11_len, n11_peaks, aq.T_FILE_BAG, aq.T_FILE_ROOT) == fr_n11

    set_m = core_vectors["manifests"]["set_manifest"]
    set_mid = bytes.fromhex(set_m["manifest_id"])
    set_bytes = bytes.fromhex(set_m["manifest_bytes_hex"])
    set_cr = bytes.fromhex(set_m["content_root"])
    set_sr = bytes.fromhex(set_m["struct_root"])

    sharded_m = core_vectors["manifests"]["sharded_manifest"]
    child_mid = bytes.fromhex(sharded_m["child_manifest_id"])
    child_bytes = bytes.fromhex(sharded_m["child_manifest_bytes_hex"])

    log_m = core_vectors["manifests"]["log_manifest"]
    log_lr = bytes.fromhex(log_m["log_root"])
    log_bytes = bytes.fromhex(log_m["manifest_bytes_hex"])
    log_m1_peaks = [p["hash"] for p in log_m["append_m1_peaks"]]

    # Build an authorized in-memory provider using frozen Core manifests + n11 layers
    set_info = core_mod.validate_manifest_local(set_bytes)
    child_info = core_mod.validate_manifest_local(child_bytes)
    log_info = core_mod.validate_manifest_local(log_bytes)

    prov = aq.ArchiveProvider(core=core_mod)
    prov.manifests[set_mid] = set_bytes
    prov.manifests[child_mid] = child_bytes
    prov.file_lengths[fr_n11] = n11_len
    prov.file_prim_digests[fr_n11] = n11_prims
    prov.file_layers[fr_n11] = n11_layers

    set_dir_map = prov.index_manifest_struct_dirs(set_info)
    assert set_dir_map[()] == set_sr
    dir_a_root = set_dir_map[(b"a",)]
    set_uniq = sorted({(f["file_root"], f["length"]) for f in set_info["live_files"]}, key=lambda x: x[0])
    set_cleaves = [aq.H(aq.u8(aq.T_CONT_LEAF) + fr + aq.u64_be(ln)) for fr, ln in set_uniq]
    prov.content_sets[set_cr] = (set_uniq, aq.build_layers(set_cleaves, aq.T_CONT_NODE, base_h=0))

    log_ops = list(log_info["log_ops"])
    log_lleaves = [aq.H(aq.u8(aq.T_LOG_LEAF) + aq.u8(o) + fr + aq.u64_be(val)) for o, fr, val in log_ops]
    prov.log_seqs[log_lr] = (log_ops, aq.build_layers(log_lleaves, aq.T_LOG_NODE, base_h=0))

    # 1. File Merkle hash vectors (0x10..0x12)
    hash_req_n11_peaks = {
        "version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1,
        "file_root": fr_n11, "base_layer": 0, "index": 0, "count": 0, "proof_to": 0,
    }
    hash_data_n11_peaks = aq.respond(hash_req_n11_peaks, prov)
    hash_reject_n11 = {**hash_req_n11_peaks, "op": aq.OP_HASH_REJECT, "reason": aq.REASON_RATE_LIMITED}

    hash_req_n11_sub = {
        "version": 1, "op": aq.OP_HASH_REQ, "hash_suite": 1,
        "file_root": fr_n11, "base_layer": 0, "index": 4, "count": 4, "proof_to": 2,
    }
    hash_data_n11_sub = aq.respond(hash_req_n11_sub, prov)

    hash_req_bad_suite = {**hash_req_n11_peaks, "hash_suite": 99}
    hash_reject_bad_suite = aq.respond(hash_req_bad_suite, prov)
    assert hash_reject_bad_suite["op"] == aq.OP_HASH_REJECT and hash_reject_bad_suite["reason"] == aq.REASON_UNSUPPORTED_SUITE

    # 2. Canonical manifest vectors (0x20..0x22)
    manifest_req_set = {
        "version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
        "manifest_id": set_mid, "byte_offset": 0, "byte_length": 65536,
    }
    manifest_data_set = aq.respond(manifest_req_set, prov)

    manifest_req_child = {
        "version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
        "manifest_id": child_mid, "byte_offset": 0, "byte_length": 65536,
    }
    manifest_data_child = aq.respond(manifest_req_child, prov)
    manifest_reject_child = {**manifest_req_child, "op": aq.OP_MANIFEST_REJECT, "reason": aq.REASON_UNAVAILABLE}

    manifest_req_gt4g = {
        "version": 1, "op": aq.OP_MANIFEST_REQ, "hash_suite": 1,
        "manifest_id": child_mid, "byte_offset": (1 << 32) + 65536, "byte_length": 65536,
    }

    # 3. Collection proof vectors (0x30..0x32)
    proof_req_s4_add = {
        "version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_CONTENT, "mode": 2, "entry_kind": aq.LOG_OP_ADD,
        "root_id": set_cr, "entry_root": fr_alpha, "value": 5,
    }
    proof_data_s4_add = aq.respond(proof_req_s4_add, prov)

    proof_req_s2_del = {
        "version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_LOG, "mode": 2, "entry_kind": aq.LOG_OP_DELETE,
        "root_id": log_lr, "entry_root": fr_alpha, "value": 0,
    }
    proof_data_s2_del = aq.respond(proof_req_s2_del, prov)
    proof_reject_s2_del = {**proof_req_s2_del, "op": aq.OP_PROOF_REJECT, "reason": aq.REASON_UNAVAILABLE}

    proof_req_s3_peaks = {
        "version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "mode": 0, "entry_kind": 0,
        "root_id": set_sr, "entry_root": b"\x00" * 32, "value": 0,
    }
    proof_data_s3_peaks = aq.respond(proof_req_s3_peaks, prov)

    proof_req_s3_dir = {
        "version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "mode": 2, "entry_kind": aq.STRUCT_KIND_DIR,
        "root_id": set_sr, "entry_root": dir_a_root, "value": 0,
    }
    proof_data_s3_dir = aq.respond(proof_req_s3_dir, prov)

    proof_req_s3_empty_file = {
        "version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "mode": 2, "entry_kind": aq.STRUCT_KIND_FILE,
        "root_id": dir_a_root, "entry_root": aq.EMPTY_FILE_ROOT, "value": 0,
    }
    proof_data_s3_empty_file = aq.respond(proof_req_s3_empty_file, prov)

    proof_req_s3_bad_value = {
        "version": 1, "op": aq.OP_PROOF_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "mode": 2, "entry_kind": aq.STRUCT_KIND_FILE,
        "root_id": dir_a_root, "entry_root": fr_alpha, "value": 1,
    }
    proof_reject_s3_bad_value = aq.respond(proof_req_s3_bad_value, prov)
    assert proof_reject_s3_bad_value["op"] == aq.OP_PROOF_REJECT and proof_reject_s3_bad_value["reason"] == aq.REASON_INVALID

    # 4. Collection list & authenticated page vectors (0x40..0x42)
    list_req_s4_full = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_CONTENT, "root_id": set_cr, "start_index": 0, "count": 512, "proof_to": 0,
    }
    list_data_s4_full = aq.respond(list_req_s4_full, prov)

    list_req_s4_page = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_CONTENT, "root_id": set_cr, "start_index": 0, "count": 2, "proof_to": 2,
    }
    list_data_s4_page = aq.respond(list_req_s4_page, prov)

    list_req_s3_full = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "root_id": set_sr, "start_index": 0, "count": 512, "proof_to": 0,
    }
    list_data_s3_full = aq.respond(list_req_s3_full, prov)

    list_req_s3_page = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "root_id": set_sr, "start_index": 0, "count": 2, "proof_to": 2,
    }
    list_data_s3_page = aq.respond(list_req_s3_page, prov)

    list_req_s3_singleton = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "root_id": set_sr, "start_index": 2, "count": 1, "proof_to": 2,
    }
    list_data_s3_singleton = aq.respond(list_req_s3_singleton, prov)

    list_req_s3_unaligned = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "root_id": set_sr, "start_index": 1, "count": 2, "proof_to": 2,
    }
    list_reject_s3_unaligned = aq.respond(list_req_s3_unaligned, prov)
    assert list_reject_s3_unaligned["op"] == aq.OP_LIST_REJECT and list_reject_s3_unaligned["reason"] == aq.REASON_INVALID

    list_req_s3_empty = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_STRUCT, "root_id": aq.EMPTY_DIR_ROOT, "start_index": 0, "count": 1, "proof_to": 0,
    }
    list_reject_s3_empty = aq.respond(list_req_s3_empty, prov)
    assert list_reject_s3_empty["op"] == aq.OP_LIST_REJECT and list_reject_s3_empty["reason"] == aq.REASON_INVALID

    list_req_s2_tail = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_LOG, "root_id": log_lr, "start_index": 3, "count": 3, "proof_to": 0,
    }
    list_data_s2_tail = aq.respond(list_req_s2_tail, prov)
    list_reject_s2_tail = {**list_req_s2_tail, "op": aq.OP_LIST_REJECT, "reason": aq.REASON_UNAVAILABLE}

    list_req_s2_page = {
        "version": 1, "op": aq.OP_LIST_REQ, "hash_suite": 1,
        "root_type": aq.SCOPE_LOG, "root_id": log_lr, "start_index": 4, "count": 2, "proof_to": 2,
    }
    list_data_s2_page = aq.respond(list_req_s2_page, prov)

    # Self-verify all generated pairs
    assert aq.verify_response(hash_req_n11_peaks, hash_data_n11_peaks)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(hash_req_n11_sub, hash_data_n11_sub)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(manifest_req_set, manifest_data_set, {"core": core_mod})["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(manifest_req_child, manifest_data_child, {"core": core_mod})["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(proof_req_s4_add, proof_data_s4_add)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(proof_req_s2_del, proof_data_s2_del)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(proof_req_s3_peaks, proof_data_s3_peaks)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(proof_req_s3_dir, proof_data_s3_dir)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(proof_req_s3_empty_file, proof_data_s3_empty_file)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(list_req_s4_full, list_data_s4_full)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(list_req_s4_page, list_data_s4_page)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(list_req_s3_full, list_data_s3_full)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(list_req_s3_page, list_data_s3_page)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(list_req_s3_singleton, list_data_s3_singleton)["status"] == aq.STATUS_VERIFIED
    assert aq.verify_response(list_req_s2_tail, list_data_s2_tail)["status"] == aq.STATUS_PENDING
    assert aq.verify_response(list_req_s2_page, list_data_s2_page)["status"] == aq.STATUS_VERIFIED

    named = {
        "hash_req_n11_peaks_hex": hash_req_n11_peaks,
        "hash_data_n11_peaks_hex": hash_data_n11_peaks,
        "hash_reject_n11_hex": hash_reject_n11,
        "hash_req_n11_subtree_hex": hash_req_n11_sub,
        "hash_data_n11_subtree_hex": hash_data_n11_sub,
        "hash_req_bad_suite_hex": hash_req_bad_suite,
        "hash_reject_bad_suite_hex": hash_reject_bad_suite,
        "manifest_req_set_hex": manifest_req_set,
        "manifest_data_set_hex": manifest_data_set,
        "manifest_req_child_hex": manifest_req_child,
        "manifest_data_child_hex": manifest_data_child,
        "manifest_reject_child_hex": manifest_reject_child,
        "manifest_req_gt4g_hex": manifest_req_gt4g,
        "proof_req_scope4_add_hex": proof_req_s4_add,
        "proof_data_scope4_add_hex": proof_data_s4_add,
        "proof_req_scope2_del_hex": proof_req_s2_del,
        "proof_data_scope2_del_hex": proof_data_s2_del,
        "proof_reject_scope2_del_hex": proof_reject_s2_del,
        "proof_req_scope3_peaks_hex": proof_req_s3_peaks,
        "proof_data_scope3_peaks_hex": proof_data_s3_peaks,
        "proof_req_scope3_dir_hex": proof_req_s3_dir,
        "proof_data_scope3_dir_hex": proof_data_s3_dir,
        "proof_req_scope3_empty_file_hex": proof_req_s3_empty_file,
        "proof_data_scope3_empty_file_hex": proof_data_s3_empty_file,
        "proof_req_scope3_bad_value_hex": proof_req_s3_bad_value,
        "proof_reject_scope3_bad_value_hex": proof_reject_s3_bad_value,
        "list_req_scope4_full_hex": list_req_s4_full,
        "list_data_scope4_full_hex": list_data_s4_full,
        "list_req_scope4_page_hex": list_req_s4_page,
        "list_data_scope4_page_hex": list_data_s4_page,
        "list_req_scope3_full_hex": list_req_s3_full,
        "list_data_scope3_full_hex": list_data_s3_full,
        "list_req_scope3_page_hex": list_req_s3_page,
        "list_data_scope3_page_hex": list_data_s3_page,
        "list_req_scope3_singleton_hex": list_req_s3_singleton,
        "list_data_scope3_singleton_hex": list_data_s3_singleton,
        "list_req_scope3_unaligned_hex": list_req_s3_unaligned,
        "list_reject_scope3_unaligned_hex": list_reject_s3_unaligned,
        "list_req_scope3_empty_hex": list_req_s3_empty,
        "list_reject_scope3_empty_hex": list_reject_s3_empty,
        "list_req_scope2_tail_hex": list_req_s2_tail,
        "list_data_scope2_tail_hex": list_data_s2_tail,
        "list_reject_scope2_tail_hex": list_reject_s2_tail,
        "list_req_scope2_page_hex": list_req_s2_page,
        "list_data_scope2_page_hex": list_data_s2_page,
    }
    encoded = {}
    seen_ops = set()
    for k, m in named.items():
        b = aq.encode_message(m)
        assert aq.decode_message(b) == m
        encoded[k] = b.hex()
        seen_ops.add(m["op"])
    assert seen_ops == aq.ALL_OPS

    return {
        "spec_version": "1.0.0",
        "query_version": aq.QUERY_VERSION,
        "hash_suite": aq.HASH_SUITE,
        "inputs": {
            "alpha_file_root": fr_alpha.hex(),
            "n11_file_root": fr_n11.hex(),
            "set_manifest_id": set_mid.hex(),
            "set_content_root": set_cr.hex(),
            "set_struct_root": set_sr.hex(),
            "set_dir_a_root": dir_a_root.hex(),
            "child_manifest_id": child_mid.hex(),
            "log_root": log_lr.hex(),
            "log_m1_peaks": log_m1_peaks,
        },
        "messages": encoded,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="Verify committed query_vectors.json matches")
    ap.add_argument("--core-vectors", help="Explicit path to arbiv-core/test/core_vectors.json")
    args = ap.parse_args()

    core_path = locate_core_vectors(args.core_vectors)
    core_vectors = json.loads(core_path.read_text(encoding="utf-8"))
    core_mod = aq.locate_core_module(str(core_path.parent.parent))
    assert core_mod is not None, f"Could not load Core reference from {core_path.parent.parent}"

    vectors = generate(core_vectors, core_mod)
    out_path = Path(__file__).resolve().parent / "query_vectors.json"
    rendered = json.dumps(vectors, indent=2) + "\n"

    if args.check:
        if not out_path.exists():
            print(f"Missing {out_path}", file=sys.stderr)
            sys.exit(1)
        if out_path.read_text(encoding="utf-8") != rendered:
            print(f"Mismatch in {out_path}; run without --check to regenerate.", file=sys.stderr)
            sys.exit(1)
        print(f"Verified query_vectors.json against {core_path} (all checks passed).")
        return

    out_path.write_text(rendered, encoding="utf-8")
    print(f"Wrote {out_path} from {core_path} (all checks passed).")


if __name__ == "__main__":
    main()
