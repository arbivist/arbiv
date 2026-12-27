#!/usr/bin/env python3
"""Generate and verify canonical test/bt_vectors.json for Arbiv BT Bridge v1.0.0."""

import json
import sys
import tempfile
from pathlib import Path

if not __debug__:
    raise RuntimeError("Run gen_vectors.py without -O so self-checks execute.")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "reference"))

import arbiv_bt as bt  # noqa: E402


def _reconstruct_v1(stream_bytes: bytes, piece_length: int, reqs: list) -> bytes:
    out = bytearray()
    for r in reqs:
        assert r["begin"] % bt.BT_BLOCK == 0
        assert 1 <= r["block_len"] <= bt.BT_BLOCK
        abs_off = r["piece_index"] * piece_length + r["begin"]
        blk = stream_bytes[abs_off:abs_off + r["block_len"]]
        out.extend(blk[r["slice_start"]:r["slice_end"]])
    return bytes(out)


def generate():
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        payload = tdir / "payload"
        payload.mkdir()

        # Deterministic test files: alpha (5 bytes) and multi-leaf big.bin (70000 bytes)
        data_alpha = b"alpha"
        data_big = bytes([(i * 17 + 3) & 0xFF for i in range(70000)])
        (payload / "alpha.txt").write_bytes(data_alpha)
        (payload / "big.bin").write_bytes(data_big)

        pl = 65536
        pad_alpha = pl - len(data_alpha)
        hyb_stream = data_alpha + (b"\x00" * pad_alpha) + data_big

        alpha_v2_root, alpha_v2_layer = bt._bep52_file_root_and_layer(data_alpha, pl)
        big_v2_root, big_v2_layer = bt._bep52_file_root_and_layer(data_big, pl)
        assert alpha_v2_layer is None and big_v2_layer is not None
        assert bt.bep52_root_from_piece_layer(big_v2_layer, pl) == big_v2_root

        hyb_meta = {
            b"announce": b"udp://tracker.example:6969",
            b"info": {
                b"name": b"bt-bridge-vector",
                b"meta version": 2,
                b"piece length": pl,
                b"pieces": bt._make_v1_pieces(hyb_stream, pl),
                b"files": [
                    {b"length": len(data_alpha), b"path": [b"alpha.txt"]},
                    {b"length": pad_alpha, b"path": [b".pad", str(pad_alpha).encode()], b"attr": b"p"},
                    {b"length": len(data_big), b"path": [b"big.bin"]},
                ],
                b"file tree": {
                    b"alpha.txt": {b"": {b"length": len(data_alpha), b"pieces root": alpha_v2_root}},
                    b"big.bin": {b"": {b"length": len(data_big), b"pieces root": big_v2_root}},
                },
            },
            b"piece layers": {big_v2_root: big_v2_layer},
        }
        hyb_torrent_bytes = bt.bencode_encode(hyb_meta)
        hyb_info_bytes = bt._bencode_decode(hyb_torrent_bytes, 0, depth=0, capture_info=True)[2]
        tmeta = bt.decode_torrent(hyb_torrent_bytes)
        manifest_files, bt_source, _ = bt.build_bt_source_from_torrent(
            tmeta, payload, verify_bt=True, include_bt_trackers=False
        )
        assert "trackers" not in bt_source

        manifest, manifest_bytes = bt.encode_set_manifest(manifest_files, name="bt-bridge-vector")
        cr = manifest[bt.MK_CONTENT_ROOT]
        sr = manifest[bt.MK_STRUCT_ROOT]
        mid = bt.manifest_id_of(manifest_bytes)
        wrapper_bytes = bt.cbor_encode({
            "manifest": manifest_bytes,
            bt.WRAPPER_KEY: [bt_source],
        })

        fr_alpha = next(f["file_root"] for f in manifest_files if f["path"] == [b"alpha.txt"])
        fr_big = next(f["file_root"] for f in manifest_files if f["path"] == [b"big.bin"])
        plan_big_leaf0 = bt.plan_bt_requests(bt_source, fr_big, 0, 1)
        plan_big_leaf0_4 = bt.plan_bt_requests(bt_source, fr_big, 0, 4)
        plan_big_leaf4 = bt.plan_bt_requests(bt_source, fr_big, 4, 1)
        assert plan_big_leaf0["plans"]["v1"] == plan_big_leaf0["plans"]["v2"]
        assert plan_big_leaf0_4["plans"]["v1"] == plan_big_leaf0_4["plans"]["v2"]
        assert plan_big_leaf4["plans"]["v1"] == plan_big_leaf4["plans"]["v2"]
        assert _reconstruct_v1(hyb_stream, pl, plan_big_leaf0["plans"]["v1"]) == data_big[:16384]
        assert _reconstruct_v1(hyb_stream, pl, plan_big_leaf0_4["plans"]["v1"]) == data_big[:65536]
        assert _reconstruct_v1(hyb_stream, pl, plan_big_leaf4["plans"]["v1"]) == data_big[65536:]

        # 2. Pure v1 unaligned multi-file torrent (piece_length = 32768, cross-piece slicing, exec attr, empty file)
        v1_dir = tdir / "v1_unaligned"
        v1_dir.mkdir()
        data_small = b"S" * 5000
        (v1_dir / "small.bin").write_bytes(data_small)
        (v1_dir / "big.bin").write_bytes(data_big)
        (v1_dir / "empty.bin").write_bytes(b"")
        pl_v1 = 32768
        v1_stream = data_small + data_big
        v1_meta = {
            b"info": {
                b"name": b"v1-unaligned-vector",
                b"piece length": pl_v1,
                b"pieces": bt._make_v1_pieces(v1_stream, pl_v1),
                b"files": [
                    {b"length": len(data_small), b"path": [b"small.bin"]},
                    {b"length": len(data_big), b"path": [b"big.bin"], b"attr": b"x"},
                    {b"length": 0, b"path": [b"empty.bin"]},
                ],
            },
        }
        v1_torrent_bytes = bt.bencode_encode(v1_meta)
        v1_info_bytes = bt._bencode_decode(v1_torrent_bytes, 0, depth=0, capture_info=True)[2]
        v1_tmeta = bt.decode_torrent(v1_torrent_bytes)
        v1_mfiles, v1_src, _ = bt.build_bt_source_from_torrent(v1_tmeta, v1_dir, verify_bt=True)
        v1_man, v1_mbytes = bt.encode_set_manifest(v1_mfiles, name="v1-unaligned-vector")
        v1_mid = bt.manifest_id_of(v1_mbytes)
        v1_wbytes = bt.cbor_encode({"manifest": v1_mbytes, bt.WRAPPER_KEY: [v1_src]})
        v1_plans = [
            bt.plan_bt_requests(v1_src, fr_big, 0, 1),
            bt.plan_bt_requests(v1_src, fr_big, 1, 1),
            bt.plan_bt_requests(v1_src, fr_big, 4, 1),
            bt.plan_bt_requests(v1_src, fr_big, 0, 5),
        ]
        assert _reconstruct_v1(v1_stream, pl_v1, v1_plans[0]["plans"]["v1"]) == data_big[0:16384]
        assert _reconstruct_v1(v1_stream, pl_v1, v1_plans[1]["plans"]["v1"]) == data_big[16384:32768]
        assert _reconstruct_v1(v1_stream, pl_v1, v1_plans[2]["plans"]["v1"]) == data_big[65536:]
        assert _reconstruct_v1(v1_stream, pl_v1, v1_plans[3]["plans"]["v1"]) == data_big

        # 3. Pure v2 (piece_length = 16384) covering all 16 KiB boundaries + metainfo-only + duplicate file
        v2_dir = tdir / "v2_16k"
        v2_dir.mkdir()
        v2_specs = [
            ("a_empty.bin", b""),
            ("b_one.bin", b"\x01"),
            ("c_16383.bin", bytes([(i * 11 + 1) & 0xFF for i in range(16383)])),
            ("d_16384.bin", bytes([(i * 13 + 2) & 0xFF for i in range(16384)])),
            ("e_16385.bin", bytes([(i * 19 + 5) & 0xFF for i in range(16385)])),
            ("f_32768.bin", bytes([(i * 23 + 7) & 0xFF for i in range(32768)])),
            ("g_32769.bin", bytes([(i * 29 + 11) & 0xFF for i in range(32769)])),
            ("h_dup_one.bin", b"\x01"),
        ]
        file_tree = {}
        piece_layers = {}
        v2_roots_by_name = {}
        for fname, fdata in v2_specs:
            (v2_dir / fname).write_bytes(fdata)
            if len(fdata) == 0:
                file_tree[fname.encode("ascii")] = {b"": {b"length": 0}}
                v2_roots_by_name[fname] = None
            else:
                r2, l2 = bt._bep52_file_root_and_layer(fdata, bt.BT_BLOCK)
                file_tree[fname.encode("ascii")] = {b"": {b"length": len(fdata), b"pieces root": r2}}
                v2_roots_by_name[fname] = r2
                if l2 is not None:
                    piece_layers[r2] = l2
        v2_16k_meta = {
            b"info": {
                b"name": b"v2-16k-boundaries",
                b"meta version": 2,
                b"piece length": bt.BT_BLOCK,
                b"file tree": file_tree,
            },
            b"piece layers": piece_layers,
        }
        v2_16k_torrent_bytes = bt.bencode_encode(v2_16k_meta)
        v2_16k_info_bytes = bt._bencode_decode(v2_16k_torrent_bytes, 0, depth=0, capture_info=True)[2]
        v2_16k_tmeta = bt.decode_torrent(v2_16k_torrent_bytes)
        v2_mf_disk, v2_src_disk, v2_hc_disk = bt.build_bt_source_from_torrent(
            v2_16k_tmeta, v2_dir, verify_bt=True, cache_layer=0,
        )
        v2_mf_meta, v2_src_meta, v2_hc_meta = bt.build_bt_source_from_metainfo(
            v2_16k_tmeta, cache_layer=0,
        )
        assert v2_mf_disk == v2_mf_meta and v2_src_disk == v2_src_meta and v2_hc_disk == v2_hc_meta
        v2_man, v2_mbytes = bt.encode_set_manifest(v2_mf_disk, name="v2-16k-boundaries")
        v2_mid = bt.manifest_id_of(v2_mbytes)
        v2_wbytes = bt.cbor_encode({"manifest": v2_mbytes, bt.WRAPPER_KEY: [v2_src_disk], "hash_cache": v2_hc_disk})
        fr_by_name = {f["path"][0].decode("ascii"): f["file_root"] for f in v2_mf_disk}
        pidx_by_name = {f["path"][0].decode("ascii"): f["v2_piece_index"] for f in v2_16k_tmeta["files"]}
        assert len(v2_src_disk["files"]) == 6
        assert fr_by_name["b_one.bin"] == fr_by_name["h_dup_one.bin"]
        assert v2_src_disk["files"][fr_by_name["b_one.bin"]]["v2_piece_index"] == 0
        for multi_name in ("e_16385.bin", "f_32768.bin", "g_32769.bin"):
            assert piece_layers[v2_roots_by_name[multi_name]] == v2_hc_disk[fr_by_name[multi_name]]["hashes"]
        g_plan = bt.plan_bt_requests(v2_src_disk, fr_by_name["g_32769.bin"], 0, 3)
        assert g_plan["expected_bytes"] == 32769 and len(g_plan["plans"]["v2"]) == 3
        v2_file_summary = [
            {
                "name": fname,
                "length": len(fdata),
                "file_root": fr_by_name[fname].hex(),
                "v2_pieces_root": v2_roots_by_name[fname].hex() if v2_roots_by_name[fname] else None,
                "v2_piece_index": pidx_by_name[fname],
            }
            for fname, fdata in v2_specs
        ]

        # 4. Private BEP 27 hybrid BtSource example
        priv_info = dict(hyb_meta[b"info"])
        priv_info[b"private"] = 1
        priv_meta = {
            b"announce": b"https://private.example/announce?passkey=SECRET",
            b"info": priv_info,
            b"piece layers": {big_v2_root: big_v2_layer},
        }
        priv_torrent_bytes = bt.bencode_encode(priv_meta)
        priv_info_bytes = bt._bencode_decode(priv_torrent_bytes, 0, depth=0, capture_info=True)[2]
        priv_tmeta = bt.decode_torrent(priv_torrent_bytes)
        _, priv_src, _ = bt.build_bt_source_from_torrent(priv_tmeta, payload, verify_bt=True, include_bt_trackers=False)
        assert priv_src.get("private") is True and "trackers" not in priv_src
        priv_wbytes = bt.cbor_encode({"manifest": manifest_bytes, bt.WRAPPER_KEY: [priv_src]})
        priv_plan = bt.plan_bt_requests(priv_src, fr_alpha, 0, 1)
        assert priv_plan.get("private") is True

        # 5. Position-distinct 16 KiB blocks + nested directory projection + cross-directory duplicate first-occurrence
        pos_dir = tdir / "pos_distinct"
        (pos_dir / "dup").mkdir(parents=True)
        (pos_dir / "sub").mkdir(parents=True)
        pos_data = bytes([(i * 17 + (i // bt.BT_BLOCK) * 31 + 3) & 0xFF for i in range(70000)])
        pos_block_digests = [bt.H(pos_data[i:i + bt.BT_BLOCK]) for i in range(0, len(pos_data), bt.BT_BLOCK)]
        assert len(pos_block_digests) == 5 and len(set(pos_block_digests)) == 5
        (pos_dir / "dup" / "pos_70k_copy.bin").write_bytes(pos_data)
        (pos_dir / "sub" / "pos_70k.bin").write_bytes(pos_data)
        pos_v2_root, pos_v2_layer = bt._bep52_file_root_and_layer(pos_data, pl)
        pos_pad = pl - (len(pos_data) % pl)
        pos_stream = pos_data + (b"\x00" * pos_pad) + pos_data
        pos_meta = {
            b"info": {
                b"name": b"position-distinct-vector",
                b"meta version": 2,
                b"piece length": pl,
                b"pieces": bt._make_v1_pieces(pos_stream, pl),
                b"files": [
                    {b"length": len(pos_data), b"path": [b"dup", b"pos_70k_copy.bin"]},
                    {b"length": pos_pad, b"path": [b".pad", str(pos_pad).encode()], b"attr": b"p"},
                    {b"length": len(pos_data), b"path": [b"sub", b"pos_70k.bin"]},
                ],
                b"file tree": {
                    b"dup": {b"pos_70k_copy.bin": {b"": {b"length": len(pos_data), b"pieces root": pos_v2_root}}},
                    b"sub": {b"pos_70k.bin": {b"": {b"length": len(pos_data), b"pieces root": pos_v2_root}}},
                },
            },
            b"piece layers": {pos_v2_root: pos_v2_layer},
        }
        pos_torrent_bytes = bt.bencode_encode(pos_meta)
        pos_info_bytes = bt._bencode_decode(pos_torrent_bytes, 0, depth=0, capture_info=True)[2]
        pos_tmeta = bt.decode_torrent(pos_torrent_bytes)
        pos_mfiles, pos_src, _ = bt.build_bt_source_from_torrent(pos_tmeta, pos_dir, verify_bt=True)
        pos_man, pos_mbytes = bt.encode_set_manifest(pos_mfiles, name="position-distinct-vector")
        pos_mid = bt.manifest_id_of(pos_mbytes)
        pos_wbytes = bt.cbor_encode({"manifest": pos_mbytes, bt.WRAPPER_KEY: [pos_src]})
        fr_pos = pos_mfiles[0]["file_root"]
        assert len(pos_src["files"]) == 1
        assert pos_src["files"][fr_pos]["v1_offset"] == 0 and pos_src["files"][fr_pos]["v2_piece_index"] == 0
        pos_plans = []
        for li in range(5):
            p_li = bt.plan_bt_requests(pos_src, fr_pos, li, 1)
            if li < 4:
                assert p_li["plans"]["v1"] == p_li["plans"]["v2"]
            else:
                # Piece 1 continues into the BEP 47 pad file in v1 (16384B block sliced to 4464B) vs exact 4464B tail in v2
                assert p_li["plans"]["v1"] == [{"piece_index": 1, "begin": 0, "block_len": 16384, "slice_start": 0, "slice_end": 4464}]
                assert p_li["plans"]["v2"] == [{"piece_index": 1, "begin": 0, "block_len": 4464, "slice_start": 0, "slice_end": 4464}]
            rec_blk = _reconstruct_v1(pos_stream, pl, p_li["plans"]["v1"])
            assert bt.H(rec_blk) == pos_block_digests[li]
            pos_plans.append(p_li)

        # 6. Separate synthetic large-offset v1 (> 8 GiB) & uint32 wire-boundary v2 coordinate-planning fixtures
        lo_pl = 1048576
        lo_ih1 = bt.H(b"arbiv-bt-large-offset-v1")[:20]
        lo_ih2 = bt.H(b"arbiv-bt-large-offset-v2")
        lo_fr = bt.H(b"arbiv-bt-large-offset-file")
        lo_v2r = bt.H(b"arbiv-bt-large-offset-v2-root")
        lo_v1_off = (1 << 33) + 5000
        lo_len = 1050000
        lo_tv1 = lo_v1_off + lo_len + 1000
        lo_v2_pidx = bt.BT_UINT32_MAX - 1
        lo_src_v1 = {
            "version": bt.BRIDGE_VERSION,
            "info_hash_v1": lo_ih1,
            "piece_length": lo_pl,
            "total_v1_length": lo_tv1,
            "files": {lo_fr: {"length": lo_len, "v1_offset": lo_v1_off}},
        }
        lo_src_v2 = {
            "version": bt.BRIDGE_VERSION,
            "info_hash_v2": lo_ih2,
            "piece_length": lo_pl,
            "files": {lo_fr: {"length": lo_len, "v2_piece_index": lo_v2_pidx, "v2_pieces_root": lo_v2r}},
        }
        lo_plan_v1 = bt.plan_bt_requests(lo_src_v1, lo_fr, 63, 2)
        lo_plan_v2 = bt.plan_bt_requests(lo_src_v2, lo_fr, 63, 2)
        assert lo_plan_v1["expected_bytes"] == 17808 and lo_plan_v2["expected_bytes"] == 17808
        assert lo_plan_v1["plans"]["v1"][0]["piece_index"] == 8192 and lo_plan_v1["plans"]["v1"][-1]["piece_index"] == 8193
        assert lo_plan_v2["plans"]["v2"][0]["piece_index"] == bt.BT_UINT32_MAX - 1
        assert lo_plan_v2["plans"]["v2"][1]["piece_index"] == bt.BT_UINT32_MAX
        bad_lo_v2 = {**lo_src_v2, "files": {lo_fr: {**lo_src_v2["files"][lo_fr], "v2_piece_index": bt.BT_UINT32_MAX}}}
        try:
            bt.plan_bt_requests(bad_lo_v2, lo_fr, 64, 1)
            raise AssertionError("Expected v2 uint32 wire overflow rejection")
        except bt.BridgeError:
            pass
        bad_lo_v1_off = (1 << 32) * lo_pl
        bad_lo_v1 = {
            **lo_src_v1,
            "total_v1_length": bad_lo_v1_off + lo_len,
            "files": {lo_fr: {"length": lo_len, "v1_offset": bad_lo_v1_off}},
        }
        try:
            bt.plan_bt_requests(bad_lo_v1, lo_fr, 0, 1)
            raise AssertionError("Expected v1 uint32 wire overflow rejection")
        except bt.BridgeError:
            pass

        return {
            "spec_version": "1.0.0",
            "hash_suite": 1,
            "wrapper_key": bt.WRAPPER_KEY,
            "hybrid_wrapper_example": {
                "torrent_bytes_hex": hyb_torrent_bytes.hex(),
                "info_bytes_hex": hyb_info_bytes.hex(),
                "info_hash_v1": bt_source["info_hash_v1"].hex(),
                "info_hash_v2": bt_source["info_hash_v2"].hex(),
                "manifest_id": mid.hex(),
                "content_root": cr.hex(),
                "struct_root": sr.hex(),
                "alpha_file_root": fr_alpha.hex(),
                "alpha_v2_pieces_root": alpha_v2_root.hex(),
                "big_file_root": fr_big.hex(),
                "big_v2_pieces_root": big_v2_root.hex(),
                "big_v2_piece_layer_hex": big_v2_layer.hex(),
                "wrapper_bytes_len": len(wrapper_bytes),
                "wrapper_bytes_hex": wrapper_bytes.hex(),
            },
            "block_plans": [plan_big_leaf0, plan_big_leaf0_4, plan_big_leaf4],
            "v1_unaligned_example": {
                "torrent_bytes_hex": v1_torrent_bytes.hex(),
                "info_bytes_hex": v1_info_bytes.hex(),
                "info_hash_v1": v1_src["info_hash_v1"].hex(),
                "piece_length": pl_v1,
                "total_v1_length": len(v1_stream),
                "manifest_id": v1_mid.hex(),
                "content_root": v1_man[bt.MK_CONTENT_ROOT].hex(),
                "struct_root": v1_man[bt.MK_STRUCT_ROOT].hex(),
                "wrapper_bytes_len": len(v1_wbytes),
                "wrapper_bytes_hex": v1_wbytes.hex(),
                "block_plans": v1_plans,
            },
            "v2_16k_metainfo_example": {
                "torrent_bytes_hex": v2_16k_torrent_bytes.hex(),
                "info_bytes_hex": v2_16k_info_bytes.hex(),
                "info_hash_v2": v2_src_disk["info_hash_v2"].hex(),
                "piece_length": bt.BT_BLOCK,
                "manifest_id": v2_mid.hex(),
                "content_root": v2_man[bt.MK_CONTENT_ROOT].hex(),
                "struct_root": v2_man[bt.MK_STRUCT_ROOT].hex(),
                "files": v2_file_summary,
                "wrapper_bytes_len": len(v2_wbytes),
                "wrapper_bytes_hex": v2_wbytes.hex(),
                "g_32769_plan": g_plan,
            },
            "private_source_example": {
                "torrent_bytes_hex": priv_torrent_bytes.hex(),
                "info_bytes_hex": priv_info_bytes.hex(),
                "info_hash_v1": priv_src["info_hash_v1"].hex(),
                "info_hash_v2": priv_src["info_hash_v2"].hex(),
                "wrapper_bytes_len": len(priv_wbytes),
                "wrapper_bytes_hex": priv_wbytes.hex(),
                "plan": priv_plan,
            },
            "position_distinct_example": {
                "torrent_bytes_hex": pos_torrent_bytes.hex(),
                "info_bytes_hex": pos_info_bytes.hex(),
                "info_hash_v1": pos_src["info_hash_v1"].hex(),
                "info_hash_v2": pos_src["info_hash_v2"].hex(),
                "manifest_id": pos_mid.hex(),
                "content_root": pos_man[bt.MK_CONTENT_ROOT].hex(),
                "struct_root": pos_man[bt.MK_STRUCT_ROOT].hex(),
                "file_root": fr_pos.hex(),
                "v2_pieces_root": pos_v2_root.hex(),
                "block_sha256_hex": [d.hex() for d in pos_block_digests],
                "wrapper_bytes_len": len(pos_wbytes),
                "wrapper_bytes_hex": pos_wbytes.hex(),
                "block_plans": pos_plans,
            },
            "large_offset_plans": {
                "v1_synthetic": {
                    "info_hash_v1": lo_ih1.hex(),
                    "piece_length": lo_pl,
                    "total_v1_length": lo_tv1,
                    "file_root": lo_fr.hex(),
                    "file_length": lo_len,
                    "v1_offset": lo_v1_off,
                    "plan": lo_plan_v1,
                },
                "v2_synthetic": {
                    "info_hash_v2": lo_ih2.hex(),
                    "piece_length": lo_pl,
                    "file_root": lo_fr.hex(),
                    "file_length": lo_len,
                    "v2_piece_index": lo_v2_pidx,
                    "v2_pieces_root": lo_v2r.hex(),
                    "plan": lo_plan_v2,
                },
            },
        }


def main():
    check_only = "--check" in sys.argv[1:]
    vectors = generate()
    out_path = Path(__file__).resolve().parent / "bt_vectors.json"
    rendered = json.dumps(vectors, indent=2) + "\n"

    if check_only:
        if not out_path.exists():
            print(f"Missing {out_path}", file=sys.stderr)
            sys.exit(1)
        if out_path.read_text(encoding="utf-8") != rendered:
            print(f"Mismatch in {out_path}; run without --check to regenerate.", file=sys.stderr)
            sys.exit(1)
        print("Verified bt_vectors.json (all checks passed).")
        return

    out_path.write_text(rendered, encoding="utf-8")
    print(f"Wrote {out_path} (all checks passed).")


if __name__ == "__main__":
    main()
