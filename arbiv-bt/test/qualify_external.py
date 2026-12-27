#!/usr/bin/env python3
"""Generate and verify external BitTorrent producer fixtures and loopback peer retrieval for arbiv-bt.

In --check mode (stdlib only), verifies every permanently retained external .torrent fixture in
test/external_vectors.json produced by libtorrent-rasterbar and transmission-create against
arbiv-bt and arbiv-core. In --loopback mode (requires libtorrent), additionally seeds v1, v2,
and hybrid external fixtures on 127.0.0.1 (DHT/LSD/PEX disabled), fetches 16 KiB blocks via raw
BitTorrent peer wire REQUEST messages driven directly by arbiv_bt.plan_bt_requests(), and
authenticates every reconstructed leaf against Core file_root.
"""

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "reference"))

import arbiv_bt as bt  # noqa: E402

FIXTURE_NAME = "arbiv-bt-ext"
BIG_FILE_REL = [b"big.bin"]
POS_FIXTURE_NAME = "arbiv-bt-ext-pos"
POS_FILE_REL = [b"dup", b"pos_70k_copy.bin"]
EXPECTED_FIXTURE_IDS = (
    "lt_v1_unaligned",
    "lt_v2_64k",
    "lt_v2_16k",
    "lt_hybrid_64k",
    "lt_hybrid_private",
    "lt_hybrid_pos_distinct",
    "tr_v1_multi",
    "tr_v1_single",
    "tr_v1_private",
)


def _deterministic_payload_files():
    """Return ordered (rel_path_segs, bytes, executable) for the external producer corpus."""
    return [
        ([b"a_prefix.bin"], b"P" * 5000, False),
        ([b"big.bin"], bytes([(i * 17 + 3) & 0xFF for i in range(70000)]), False),
        ([b"empty.bin"], b"", False),
        ([b"sub", b"note.txt"], b"nested-bt-fixture", True),
    ]


def _deterministic_pos_distinct_files():
    """Return ordered (rel_path_segs, bytes, executable) for the position-distinct 5-block corpus."""
    pos_big = bytes([(i * 17 + (i // bt.B) * 31 + 3) & 0xFF for i in range(70000)])
    bt.check(
        len({bt.H(pos_big[i:i + bt.B]) for i in range(0, len(pos_big), bt.B)}) == 5,
        "Position-distinct external payload blocks are not distinct",
    )
    return [
        ([b"dup", b"pos_70k_copy.bin"], pos_big, False),
        ([b"sub", b"pos_70k.bin"], pos_big, False),
    ]


def _materialize_files(base_dir: Path, root_name: str, spec_files) -> Path:
    root = base_dir / root_name
    root.mkdir(parents=True, exist_ok=True)
    for segs, data, is_exec in spec_files:
        p = root
        for seg in segs:
            p = p / os.fsdecode(seg)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        if is_exec and os.name == "posix":
            os.chmod(p, 0o755)
    return root


def _materialize_payload(base_dir: Path) -> Path:
    return _materialize_files(base_dir, FIXTURE_NAME, _deterministic_payload_files())


def _materialize_pos_payload(base_dir: Path) -> Path:
    return _materialize_files(base_dir, POS_FIXTURE_NAME, _deterministic_pos_distinct_files())


def _summarize_fixture(
    fixture_id: str,
    producer: str,
    kind: str,
    torrent_bytes: bytes,
    payload_path: Path,
    private: bool = False,
    metainfo_only_capable: bool = False,
    core_mod=None,
    target_rel=BIG_FILE_REL,
) -> dict:
    tmeta = bt.decode_torrent(torrent_bytes)
    bt.check(tmeta["private"] == private, f"{fixture_id}: private flag mismatch")
    mfiles, bt_src, _ = bt.build_bt_source_from_torrent(
        tmeta, payload_path, verify_bt=True, include_bt_trackers=False,
    )
    bt.check("trackers" not in bt_src, f"{fixture_id}: trackers leaked by default")
    if private:
        bt.check(bt_src.get("private") is True, f"{fixture_id}: private BtSource missing advisory flag")
    else:
        bt.check("private" not in bt_src, f"{fixture_id}: unexpected private flag on public torrent")

    manifest, manifest_bytes = bt.encode_set_manifest(mfiles, name=tmeta["name"])
    mid = bt.manifest_id_of(manifest_bytes)
    if core_mod is not None:
        cinfo = core_mod.validate_manifest_local(manifest_bytes)
        bt.check(cinfo["manifest_id"] == mid, f"{fixture_id}: Core manifest_id mismatch")

    if metainfo_only_capable:
        mo_files, mo_src, mo_hc = bt.build_bt_source_from_metainfo(tmeta, cache_layer=0)
        _, disk_src, disk_hc = bt.build_bt_source_from_torrent(tmeta, payload_path, verify_bt=True, cache_layer=0)
        bt.check(
            mo_files == mfiles and mo_src == disk_src and mo_hc == disk_hc,
            f"{fixture_id}: --metainfo-only output diverged from payload import",
        )

    fr_big = next(
        f["file_root"] for f in mfiles
        if f["path"] == target_rel or (tmeta["single_file"] and len(mfiles) == 1)
    )
    plan_leaf0 = bt.plan_bt_requests(bt_src, fr_big, 0, 1)
    plan_leaf4 = bt.plan_bt_requests(bt_src, fr_big, 4, 1)
    plan_all = bt.plan_bt_requests(bt_src, fr_big, 0, 5)

    rec = {
        "id": fixture_id,
        "producer": producer,
        "kind": kind,
        "single_file": tmeta["single_file"],
        "private": private,
        "metainfo_only_capable": metainfo_only_capable,
        "piece_length": tmeta["piece_length"],
        "torrent_bytes_hex": torrent_bytes.hex(),
        "manifest_id": mid.hex(),
        "content_root": manifest[bt.MK_CONTENT_ROOT].hex(),
        "struct_root": manifest[bt.MK_STRUCT_ROOT].hex(),
        "big_file_root": fr_big.hex(),
        "plans": {
            "leaf0": plan_leaf0,
            "leaf4": plan_leaf4,
            "all5": plan_all,
        },
    }
    if tmeta["info_hash_v1"] is not None:
        rec["info_hash_v1"] = tmeta["info_hash_v1"].hex()
    if tmeta["info_hash_v2"] is not None:
        rec["info_hash_v2"] = tmeta["info_hash_v2"].hex()
    return rec


def _create_libtorrent_fixture(lt, payload_dir: Path, piece_length: int, flags: int, tracker: str, private: bool = False) -> bytes:
    if hasattr(lt, "list_files"):
        ct = lt.create_torrent(lt.list_files(str(payload_dir)), piece_size=piece_length, flags=flags)
    else:
        fs = lt.file_storage()
        lt.add_files(fs, str(payload_dir))
        ct = lt.create_torrent(fs, piece_size=piece_length, flags=flags)
    if tracker:
        ct.add_tracker(tracker)
    if private:
        ct.set_priv(True)
    lt.set_piece_hashes(ct, str(payload_dir.parent))
    return lt.bencode(ct.generate())


def _create_transmission_fixture(target_path: Path, out_file: Path, piece_kib: int, tracker: str, private: bool = False) -> bytes:
    cmd = [
        "transmission-create",
        "-s", str(piece_kib),
        "-t", tracker,
        "--anonymize",
        "-o", str(out_file),
    ]
    if private:
        cmd.append("-p")
    cmd.append(str(target_path))
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    bt.check(
        p.returncode == 0 and out_file.is_file(),
        f"transmission-create failed (rc={p.returncode}): {p.stderr.decode('utf-8', 'replace')}",
    )
    return out_file.read_bytes()


def generate(arbiv_repo: str = None) -> dict:
    try:
        import libtorrent as lt
    except ImportError as exc:
        raise bt.BridgeError("Generating external fixtures requires Python 'libtorrent'") from exc

    tr_ver_p = subprocess.run(["transmission-create", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    bt.check(tr_ver_p.returncode == 0, "Generating external fixtures requires 'transmission-create'")
    tr_ver = (tr_ver_p.stdout or tr_ver_p.stderr).decode("utf-8", "replace").strip().splitlines()[0]
    lt_ver = f"libtorrent-rasterbar {getattr(lt, '__version__', 'unknown')}"
    core_mod = bt.locate_core_module(arbiv_repo)

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        payload_dir = _materialize_payload(tdir)
        pos_dir = _materialize_pos_payload(tdir)
        big_path = payload_dir / "big.bin"

        fixtures = [
            _summarize_fixture(
                "lt_v1_unaligned", lt_ver, "v1",
                _create_libtorrent_fixture(lt, payload_dir, 32768, lt.create_torrent.v1_only, "udp://tracker.example:6969"),
                payload_dir, private=False, metainfo_only_capable=False, core_mod=core_mod,
            ),
            _summarize_fixture(
                "lt_v2_64k", lt_ver, "v2",
                _create_libtorrent_fixture(lt, payload_dir, 65536, lt.create_torrent.v2_only, "udp://tracker.example:6969"),
                payload_dir, private=False, metainfo_only_capable=False, core_mod=core_mod,
            ),
            _summarize_fixture(
                "lt_v2_16k", lt_ver, "v2",
                _create_libtorrent_fixture(lt, payload_dir, 16384, lt.create_torrent.v2_only, "udp://tracker.example:6969"),
                payload_dir, private=False, metainfo_only_capable=True, core_mod=core_mod,
            ),
            _summarize_fixture(
                "lt_hybrid_64k", lt_ver, "hybrid",
                _create_libtorrent_fixture(lt, payload_dir, 65536, 0, "udp://tracker.example:6969"),
                payload_dir, private=False, metainfo_only_capable=False, core_mod=core_mod,
            ),
            _summarize_fixture(
                "lt_hybrid_private", lt_ver, "hybrid",
                _create_libtorrent_fixture(
                    lt, payload_dir, 65536, 0, "https://private.example/announce?passkey=SECRET", private=True,
                ),
                payload_dir, private=True, metainfo_only_capable=False, core_mod=core_mod,
            ),
            _summarize_fixture(
                "lt_hybrid_pos_distinct", lt_ver, "hybrid",
                _create_libtorrent_fixture(lt, pos_dir, 65536, 0, "udp://tracker.example:6969"),
                pos_dir, private=False, metainfo_only_capable=False, core_mod=core_mod,
                target_rel=POS_FILE_REL,
            ),
            _summarize_fixture(
                "tr_v1_multi", tr_ver, "v1",
                _create_transmission_fixture(payload_dir, tdir / "tr_multi.torrent", 32, "udp://tracker.example:6969"),
                payload_dir, private=False, metainfo_only_capable=False, core_mod=core_mod,
            ),
            _summarize_fixture(
                "tr_v1_single", tr_ver, "v1",
                _create_transmission_fixture(big_path, tdir / "tr_single.torrent", 32, "udp://tracker.example:6969"),
                big_path, private=False, metainfo_only_capable=False, core_mod=core_mod,
            ),
            _summarize_fixture(
                "tr_v1_private", tr_ver, "v1",
                _create_transmission_fixture(
                    payload_dir, tdir / "tr_priv.torrent", 32,
                    "https://private.example/announce?passkey=SECRET", private=True,
                ),
                payload_dir, private=True, metainfo_only_capable=False, core_mod=core_mod,
            ),
        ]

    return {
        "spec_version": "1.0.0",
        "hash_suite": bt.HASH_SUITE,
        "note": "Permanently retained external BitTorrent producer fixtures (libtorrent-rasterbar + transmission-create).",
        "payload_root_name": FIXTURE_NAME,
        "fixtures": fixtures,
    }


def verify_external_corpus(data: dict, arbiv_repo: str = None):
    bt.check(isinstance(data, dict) and isinstance(data.get("fixtures"), list),
             "Invalid external_vectors.json structure")
    got_ids = [fx.get("id") for fx in data["fixtures"] if isinstance(fx, dict)]
    bt.check(
        len(got_ids) == len(data["fixtures"]) == len(EXPECTED_FIXTURE_IDS)
        and len(set(got_ids)) == len(EXPECTED_FIXTURE_IDS)
        and set(got_ids) == set(EXPECTED_FIXTURE_IDS),
        f"external_vectors.json fixture inventory mismatch: got {got_ids!r}, expected {list(EXPECTED_FIXTURE_IDS)!r}",
    )
    core_mod = bt.locate_core_module(arbiv_repo)
    producers = set()
    multi_roots = set()

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        payload_dir = _materialize_payload(tdir)
        pos_dir = _materialize_pos_payload(tdir)
        big_path = payload_dir / "big.bin"

        for fx in data["fixtures"]:
            fid = fx["id"]
            producers.add(fx["producer"])
            raw_t = bytes.fromhex(fx["torrent_bytes_hex"])
            if fid == "lt_hybrid_pos_distinct":
                target, t_rel = pos_dir, POS_FILE_REL
            else:
                target, t_rel = (big_path if fx["single_file"] else payload_dir), BIG_FILE_REL
            rebuilt = _summarize_fixture(
                fid, fx["producer"], fx["kind"], raw_t, target,
                private=fx["private"],
                metainfo_only_capable=fx["metainfo_only_capable"],
                core_mod=core_mod,
                target_rel=t_rel,
            )
            for key in ("info_hash_v1", "info_hash_v2", "piece_length", "manifest_id", "content_root", "struct_root", "big_file_root", "plans"):
                bt.check(rebuilt.get(key) == fx.get(key), f"{fid}: field {key!r} mismatch")
            if not fx["single_file"] and fid != "lt_hybrid_pos_distinct":
                multi_roots.add((fx["content_root"], fx["struct_root"]))

    # All multi-file fixtures derived from the standard payload inventory MUST yield the exact same Core content_root & struct_root
    bt.check(len(multi_roots) == 1, f"Multi-file external fixtures diverged in Core roots: {multi_roots}")
    bt.check(len(producers) >= 2, f"Expected >= 2 independent external producers, found {producers}")
    return len(data["fixtures"]), sorted(producers)


# --- Controlled Loopback (127.0.0.1) Unmodified BitTorrent Peer Retrieval ---

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        bt.check(bool(chunk), "Peer closed connection unexpectedly")
        buf.extend(chunk)
    return bytes(buf)


def _fetch_plan_over_bt_wire(host: str, port: int, info_hash_20: bytes, reqs: list, v2_handshake: bool) -> bytes:
    """Connect to an unmodified BitTorrent peer over TCP and fetch exact planned REQUEST(piece, begin, len) blocks."""
    reserved = b"\x00\x00\x00\x00\x00\x00\x00\x10" if v2_handshake else b"\x00" * 8
    peer_id = b"-AB0100-loopbacktest"
    sock = socket.create_connection((host, port), timeout=10.0)
    sock.settimeout(10.0)
    try:
        sock.sendall(b"\x13BitTorrent protocol" + reserved + info_hash_20 + peer_id)
        hs = _recv_exact(sock, 68)
        bt.check(hs[:20] == b"\x13BitTorrent protocol" and hs[28:48] == info_hash_20,
                 "BitTorrent handshake mismatch")
        # Send INTERESTED (msg_id = 2)
        sock.sendall(struct.pack(">IB", 1, 2))

        unchoked = False
        deadline = time.monotonic() + 10.0
        while not unchoked:
            bt.check(time.monotonic() < deadline, "Timed out waiting for UNCHOKE from loopback peer")
            (mlen,) = struct.unpack(">I", _recv_exact(sock, 4))
            if mlen == 0:
                continue
            msg = _recv_exact(sock, mlen)
            if msg[0] == 1:
                unchoked = True

        out = bytearray()
        for r in reqs:
            sock.sendall(struct.pack(">IBIII", 13, 6, r["piece_index"], r["begin"], r["block_len"]))
            got_block = None
            while got_block is None:
                bt.check(time.monotonic() < deadline, f"Timed out waiting for PIECE {r}")
                (mlen,) = struct.unpack(">I", _recv_exact(sock, 4))
                if mlen == 0:
                    continue
                msg = _recv_exact(sock, mlen)
                if msg[0] == 7:
                    p_idx, p_beg = struct.unpack(">II", msg[1:9])
                    if p_idx == r["piece_index"] and p_beg == r["begin"]:
                        got_block = msg[9:]
            bt.check(len(got_block) == r["block_len"],
                     f"Received block length {len(got_block)} != planned {r['block_len']}")
            out.extend(got_block[r["slice_start"]:r["slice_end"]])
        return bytes(out)
    finally:
        sock.close()


def run_loopback_qualification(data: dict):
    """Seed external v1, v2, and hybrid fixtures on 127.0.0.1 and verify planned 16 KiB block retrieval."""
    try:
        import libtorrent as lt
    except ImportError as exc:
        raise bt.BridgeError("Loopback peer qualification requires Python 'libtorrent'") from exc

    by_id = {fx["id"]: fx for fx in data["fixtures"]}
    targets = [
        ("lt_v1_unaligned", "v1", False),
        ("tr_v1_multi", "v1", False),
        ("lt_v2_64k", "v2", True),
        ("lt_hybrid_64k", "v1", False),
        ("lt_hybrid_64k", "v2", True),
        ("lt_hybrid_pos_distinct", "v1", False),
        ("lt_hybrid_pos_distinct", "v2", True),
    ]
    expected_big = next(d for segs, d, _ in _deterministic_payload_files() if segs == BIG_FILE_REL)
    expected_fr = bt.compute_bytes_file_root(expected_big)
    expected_pos = next(d for segs, d, _ in _deterministic_pos_distinct_files() if segs == POS_FILE_REL)
    expected_pos_fr = bt.compute_bytes_file_root(expected_pos)

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        payload_dir = _materialize_payload(tdir)
        _materialize_pos_payload(tdir)

        ses = lt.session({
            "listen_interfaces": "127.0.0.1:0",
            "enable_dht": False,
            "enable_lsd": False,
            "enable_natpmp": False,
            "enable_upnp": False,
            "enable_incoming_utp": False,
            "enable_outgoing_utp": False,
            "allow_multiple_connections_per_ip": True,
            "active_seeds": 16,
            "active_limit": 16,
            "out_enc_policy": lt.enc_policy.pe_disabled,
            "in_enc_policy": lt.enc_policy.pe_disabled,
        })
        deadline = time.monotonic() + 10.0
        while ses.listen_port() == 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        port = ses.listen_port()
        bt.check(port > 0, "libtorrent loopback session failed to bind 127.0.0.1")

        handles = {}
        for fid in ("lt_v1_unaligned", "tr_v1_multi", "lt_v2_64k", "lt_hybrid_64k", "lt_hybrid_pos_distinct"):
            tf = tdir / f"{fid}.torrent"
            tf.write_bytes(bytes.fromhex(by_id[fid]["torrent_bytes_hex"]))
            atp = lt.add_torrent_params()
            atp.ti = lt.torrent_info(str(tf))
            atp.save_path = str(payload_dir.parent)
            atp.flags &= ~(lt.torrent_flags.auto_managed | lt.torrent_flags.paused)
            handles[fid] = ses.add_torrent(atp)

        while time.monotonic() < deadline:
            if all(h.status().is_seeding for h in handles.values()):
                break
            time.sleep(0.05)
        bt.check(all(h.status().is_seeding for h in handles.values()), "Loopback seeder did not finish checking")

        verified_runs = []
        for fid, mode, is_v2 in targets:
            fx = by_id[fid]
            ih20 = bytes.fromhex(fx["info_hash_v2"])[:20] if is_v2 else bytes.fromhex(fx["info_hash_v1"])
            exp_data = expected_pos if fid == "lt_hybrid_pos_distinct" else expected_big
            exp_root = expected_pos_fr if fid == "lt_hybrid_pos_distinct" else expected_fr
            # Verify leaf 4 specifically (exercises hybrid BEP 47 pad boundary: 16384B sliced [0:4464] in v1 vs 4464B in v2)
            p_l4 = fx["plans"]["leaf4"]["plans"][mode]
            got_l4 = _fetch_plan_over_bt_wire("127.0.0.1", port, ih20, p_l4, v2_handshake=is_v2)
            bt.check(got_l4 == exp_data[4 * bt.B:], f"Loopback leaf 4 mismatch for {fid} ({mode})")
            # Verify full 5-leaf file reconstruction & Core file_root authentication
            p_all = fx["plans"]["all5"]["plans"][mode]
            got_all = _fetch_plan_over_bt_wire("127.0.0.1", port, ih20, p_all, v2_handshake=is_v2)
            bt.check(
                len(got_all) == len(exp_data)
                and got_all == exp_data
                and bt.compute_bytes_file_root(got_all) == exp_root,
                f"Loopback full file reconstruction failed for {fid} ({mode})",
            )
            verified_runs.append(f"{fid}:{mode}")

    return verified_runs


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Verify committed test/external_vectors.json (stdlib only)")
    mode.add_argument("--generate", action="store_true",
                      help="Generate test/external_vectors.json using libtorrent + transmission-create")
    ap.add_argument("--loopback", action="store_true",
                    help="Also run live 127.0.0.1 BitTorrent peer block-retrieval checks (requires libtorrent)")
    ap.add_argument("--force", action="store_true", help="Overwrite existing test/external_vectors.json with --generate")
    ap.add_argument("--arbiv-repo", help="Explicit path to arbiv-core repository")
    args = ap.parse_args()
    out_path = Path(__file__).resolve().parent / "external_vectors.json"

    try:
        if args.generate:
            if out_path.exists() and not args.force:
                raise bt.BridgeError(f"Refusing to overwrite {out_path} without --force")
            data = generate(arbiv_repo=args.arbiv_repo)
            n_fx, prods = verify_external_corpus(data, arbiv_repo=args.arbiv_repo)
            out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote {out_path} ({n_fx} external fixtures from: {', '.join(prods)}).")
        else:
            bt.check(out_path.is_file(), f"Missing {out_path}; run with --generate first")
            data = json.loads(out_path.read_text(encoding="utf-8"))
            n_fx, prods = verify_external_corpus(data, arbiv_repo=args.arbiv_repo)
            print(f"Verified external_vectors.json ({n_fx} external fixtures from: {', '.join(prods)}).")

        if args.loopback:
            runs = run_loopback_qualification(data)
            print(f"Verified loopback 127.0.0.1 BitTorrent peer retrieval ({len(runs)} runs: {', '.join(runs)}).")
    except (bt.BridgeError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
