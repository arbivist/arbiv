#!/usr/bin/env python3
"""Arbiv Query v1.0.0 reference codec, offline responder, verifier, and CLI (Python 3.8+, stdlib only)."""

import argparse
import bisect
import hashlib
import importlib.util
import json
import os
import struct
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

QUERY_VERSION = 1
HASH_SUITE = 1
B = 16384
MAX_MESSAGE_BYTES = 131072
MAX_HASH_BATCH = 512
MAX_MANIFEST_CHUNK = 65536
MAX_LIST_COUNT = 512
DEFAULT_MAX_LIST_ITEMS = 10000000
DEFAULT_MAX_ASSEMBLY_CHUNKS = 4096
MAX_FILE_CANDIDATES = 64

OP_HASH_REQ, OP_HASH_DATA, OP_HASH_REJECT = 0x10, 0x11, 0x12
OP_MANIFEST_REQ, OP_MANIFEST_DATA, OP_MANIFEST_REJECT = 0x20, 0x21, 0x22
OP_PROOF_REQ, OP_PROOF_DATA, OP_PROOF_REJECT = 0x30, 0x31, 0x32
OP_LIST_REQ, OP_LIST_DATA, OP_LIST_REJECT = 0x40, 0x41, 0x42

REQ_OPS = {OP_HASH_REQ, OP_MANIFEST_REQ, OP_PROOF_REQ, OP_LIST_REQ}
DATA_OPS = {OP_HASH_DATA, OP_MANIFEST_DATA, OP_PROOF_DATA, OP_LIST_DATA}
REJECT_OPS = {OP_HASH_REJECT, OP_MANIFEST_REJECT, OP_PROOF_REJECT, OP_LIST_REJECT}
ALL_OPS = REQ_OPS | DATA_OPS | REJECT_OPS

OP_NAMES = {
    OP_HASH_REQ: "HASH_REQ",
    OP_HASH_DATA: "HASH_DATA",
    OP_HASH_REJECT: "HASH_REJECT",
    OP_MANIFEST_REQ: "MANIFEST_REQ",
    OP_MANIFEST_DATA: "MANIFEST_DATA",
    OP_MANIFEST_REJECT: "MANIFEST_REJECT",
    OP_PROOF_REQ: "PROOF_REQ",
    OP_PROOF_DATA: "PROOF_DATA",
    OP_PROOF_REJECT: "PROOF_REJECT",
    OP_LIST_REQ: "LIST_REQ",
    OP_LIST_DATA: "LIST_DATA",
    OP_LIST_REJECT: "LIST_REJECT",
}

REASON_UNSPECIFIED = 0
REASON_UNAVAILABLE = 1
REASON_INVALID = 2
REASON_RATE_LIMITED = 3
REASON_UNSUPPORTED_SUITE = 4

REASON_NAMES = {
    0: "UNSPECIFIED",
    1: "UNAVAILABLE_OR_UNAUTHORIZED",
    2: "INVALID_PARAMETERS",
    3: "RATE_LIMITED",
    4: "UNSUPPORTED_HASH_SUITE",
}

T_FILE_LEAF, T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT = 0x00, 0x01, 0x02, 0x03
T_CONT_LEAF, T_CONT_NODE, T_CONT_BAG, T_CONT_ROOT = 0x04, 0x05, 0x06, 0x07
T_LOG_LEAF, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT = 0x08, 0x09, 0x0A, 0x0B
T_DIR_LEAF, T_DIR_NODE, T_DIR_BAG, T_DIR_ROOT = 0x0C, 0x0D, 0x0E, 0x0F
T_MANIFEST = 0x10

LOG_OP_DELETE, LOG_OP_ADD = 0x00, 0x01
STRUCT_KIND_DIR, STRUCT_KIND_FILE = 0x00, 0x01
SCOPE_LOG = 2
SCOPE_STRUCT = 3
SCOPE_CONTENT = 4
COLLECTION_SCOPES = (SCOPE_LOG, SCOPE_STRUCT, SCOPE_CONTENT)

STATUS_VERIFIED = "VERIFIED"
STATUS_PENDING = "PENDING"
STATUS_REJECTED = "REJECTED"
STATUS_INVALID = "INVALID"

EXIT_OK = 0
EXIT_ERR = 1
EXIT_PENDING = 3
EXIT_REJECTED = 4

_CORE_CACHE = {}


class QueryError(Exception):
    pass


class QueryLimitError(QueryError):
    pass


def check(cond: bool, msg: str):
    if not cond:
        raise QueryError(msg)


def popcount(x: int) -> int:
    return bin(x).count("1")


def is_pow2(x: int) -> bool:
    return x > 0 and (x & (x - 1)) == 0


def is_uint(x, limit: int = (1 << 64) - 1) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= limit


def H(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def u8(x: int) -> bytes:
    return bytes([x])


def u32_be(x: int) -> bytes:
    return struct.pack(">I", x)


def u64_be(x: int) -> bytes:
    return struct.pack(">Q", x)


def bag_only(peak_hashes, tag_bag: int) -> bytes:
    acc = peak_hashes[-1]
    for i in range(len(peak_hashes) - 2, -1, -1):
        acc = H(u8(tag_bag) + peak_hashes[i] + acc)
    return acc


def bag_and_root(root_count: int, peak_hashes, tag_bag: int, tag_root: int) -> bytes:
    if not peak_hashes:
        return H(u8(tag_root) + u64_be(0))
    return H(u8(tag_root) + u64_be(root_count) + bag_only(peak_hashes, tag_bag))


EMPTY_FILE_ROOT = bag_and_root(0, [], T_FILE_BAG, T_FILE_ROOT)
EMPTY_CONTENT_ROOT = bag_and_root(0, [], T_CONT_BAG, T_CONT_ROOT)
EMPTY_LOG_ROOT = bag_and_root(0, [], T_LOG_BAG, T_LOG_ROOT)
EMPTY_DIR_ROOT = bag_and_root(0, [], T_DIR_BAG, T_DIR_ROOT)


def compute_bytes_file_root(data: bytes) -> bytes:
    """Compute Core §2.2 file_root over an in-memory byte string using O(log n) peak stack."""
    L = len(data)
    if L == 0:
        return EMPTY_FILE_ROOT
    stack = []
    mv = memoryview(data)
    for off in range(0, L, B):
        prim = hashlib.sha256(mv[off:off + B]).digest()
        cur_h, cur_hash = 0, H(u8(T_FILE_LEAF) + prim)
        while stack and stack[-1][0] == cur_h:
            _, left_hash = stack.pop()
            cur_h += 1
            cur_hash = H(u8(T_FILE_NODE) + u8(cur_h) + left_hash + cur_hash)
        stack.append((cur_h, cur_hash))
    return bag_and_root(L, [p[1] for p in stack], T_FILE_BAG, T_FILE_ROOT)


def parse_manifest_header_prefix(data: bytes, complete: bool = True, expected_mid: bytes = None):
    """Parse and strictly validate the deterministic CBOR header prefix (keys 0..6)."""
    n = len(data)
    if n == 0:
        if complete:
            raise QueryError("Empty manifest")
        return None
    head = data[0]
    if not (0xA6 <= head <= 0xAD):
        raise QueryError(f"Invalid manifest top-level map header: 0x{head:02x}")
    map_len = head & 0x1F
    fixed_prefix = b"\x00\x01\x01\x01\x02"
    if n < 7:
        if complete:
            raise QueryError("Truncated manifest header")
        if not fixed_prefix.startswith(data[1:min(n, 6)]):
            raise QueryError("Invalid manifest introductory header fields")
        return None
    if data[1:6] != fixed_prefix:
        raise QueryError("Invalid manifest version/hash_suite header")
    mode = data[6]
    if mode not in (0, 1):
        raise QueryError(f"Invalid manifest mode: {mode}")
    if (mode == 0 and not (6 <= map_len <= 11)) or (mode == 1 and not (7 <= map_len <= 13)):
        raise QueryError(f"Invalid manifest top-level map size {map_len} for mode {mode}")
    max_body_keys = 5 if mode == 0 else 6
    if n < 42:
        if complete:
            raise QueryError("Truncated manifest body_root header")
        if n > 7 and not b"\x03\x58\x20".startswith(data[7:min(n, 10)]):
            raise QueryError("Invalid manifest body_root CBOR header")
        return None
    if data[7:10] != b"\x03\x58\x20":
        raise QueryError("Invalid manifest body_root CBOR header")
    body_root = data[10:42]
    if body_root == EMPTY_FILE_ROOT:
        raise QueryError("Manifest body_root must not be EMPTY_FILE_ROOT")

    hdr = {"map_len": map_len, "version": 1, "hash_suite": 1, "mode": mode, "body_root": body_root}
    pos = 42
    hdr_keys = 4

    def _read_hash_field(expected_key: int, name: str):
        nonlocal pos, hdr_keys
        exp_pfx = bytes([expected_key, 0x58, 0x20])
        if n < pos + 35:
            if complete:
                raise QueryError(f"Truncated manifest {name} header")
            if n > pos and not exp_pfx.startswith(data[pos:min(n, pos + 3)]):
                raise QueryError(f"Invalid manifest {name} CBOR header")
            return None
        if data[pos:pos + 3] != exp_pfx:
            raise QueryError(f"Invalid manifest {name} CBOR header")
        val = data[pos + 3:pos + 35]
        pos += 35
        hdr_keys += 1
        return val

    if mode == 1:
        lr = _read_hash_field(4, "log_root")
        if lr is None:
            return None
        hdr["log_root"] = lr

    sr = _read_hash_field(5, "struct_root")
    if sr is None:
        return None
    hdr["struct_root"] = sr
    can_omit_content = hdr_keys + 1 <= map_len <= hdr_keys + max_body_keys
    can_have_content = hdr_keys + 2 <= map_len <= hdr_keys + 1 + max_body_keys

    if n == pos:
        if complete:
            raise QueryError("Manifest missing body (key 7 dirs)")
        if can_omit_content and not can_have_content:
            return pos, hdr
        if (
            expected_mid is not None
            and can_omit_content
            and H(u8(T_MANIFEST) + data[:pos]) == expected_mid
        ):
            return pos, hdr
        return None

    nxt = data[pos]
    if nxt == 6:
        if not can_have_content:
            raise QueryError(f"Manifest map_len {map_len} cannot accommodate key 6 (content_root)")
        cr = _read_hash_field(6, "content_root")
        if cr is None:
            return None
        hdr["content_root"] = cr
        if n > pos and data[pos] != 7:
            raise QueryError(f"Expected manifest body key 7 (dirs) at offset {pos}, got 0x{data[pos]:02x}")
    elif nxt == 7:
        if not can_omit_content:
            raise QueryError(f"Manifest map_len {map_len} requires key 6 (content_root)")
    else:
        raise QueryError(f"Expected key 6 (content_root) or 7 (dirs) at offset {pos}, got 0x{nxt:02x}")

    if complete and (n <= pos or data[pos] != 7):
        raise QueryError("Manifest missing body starting at key 7 (dirs)")
    return pos, hdr


def _min_manifest_length(header_len: int) -> int:
    return 152 if header_len == 77 else header_len + 2


def verify_manifest_digest(raw: bytes, expected_mid: bytes):
    """Verify complete manifest_bytes against manifest_id = H(0x10 || header_bytes) and body_root."""
    header_len, hdr = parse_manifest_header_prefix(raw, complete=True)
    check(len(raw) >= _min_manifest_length(header_len), "Manifest shorter than minimum valid length for header variant")
    check(H(u8(T_MANIFEST) + raw[:header_len]) == expected_mid, "Manifest header hash does not match manifest_id")
    check(compute_bytes_file_root(raw[header_len:]) == hdr["body_root"], "Manifest body_root verification failed")
    return header_len, hdr


def mmr_peaks(items, tag_node: int, start_h: int = 0):
    stack = []
    for item in items:
        cur_h, cur_hash = start_h, item
        while stack and stack[-1][0] == cur_h:
            _, left_hash = stack.pop()
            cur_h += 1
            cur_hash = H(u8(tag_node) + u8(cur_h) + left_hash + cur_hash)
        stack.append((cur_h, cur_hash))
    return stack


def build_layers(items, tag_node: int, base_h: int = 0):
    """Build MMR layers starting at height base_h; layers[d] is height base_h + d."""
    layers = [list(items)]
    while len(layers[-1]) >= 2:
        prev = layers[-1]
        h = base_h + len(layers)
        nxt = [
            H(u8(tag_node) + u8(h) + prev[i] + prev[i + 1])
            for i in range(0, len(prev) - 1, 2)
        ]
        layers.append(nxt)
    return layers


def peaks_from_layers(n: int, layers, base_h: int = 0, tail_peaks=()):
    peaks = []
    for d in range(len(layers) - 1, -1, -1):
        h = base_h + d
        if (n >> h) & 1:
            peaks.append((h, layers[d][(n >> h) - 1]))
    tail_heights = [h for h in range(base_h - 1, -1, -1) if (n >> h) & 1]
    check(len(tail_peaks) == len(tail_heights), "tail_peaks count mismatch")
    for h, ph in zip(tail_heights, tail_peaks):
        peaks.append((h, ph))
    return peaks


def gen_proof(
    n: int, layers, start_pos: int, start_h: int, to_root: bool, tag_bag: int,
    base_h: int = 0, tail_peaks=(),
):
    check(start_h >= base_h and n > 0 and start_h < 64 and start_pos < (n >> start_h), "Proof target out of range")
    leaf_start = start_pos << start_h
    diff_width = (leaf_start ^ n).bit_length()
    base_steps = (diff_width - 1) - start_h
    peaks = peaks_from_layers(n, layers, base_h=base_h, tail_peaks=tail_peaks)
    peak_hashes = [p[1] for p in peaks]
    peak_idx = 0 if diff_width == 64 else popcount(n >> diff_width)

    siblings = []
    idx = start_pos
    for t in range(base_steps):
        siblings.append(layers[(start_h - base_h) + t][idx ^ 1])
        idx >>= 1

    if to_root and len(peaks) > 1:
        if peak_idx < len(peaks) - 1:
            siblings.append(bag_only(peak_hashes[peak_idx + 1:], tag_bag))
        for t in range(peak_idx - 1, -1, -1):
            siblings.append(peak_hashes[t])

    return siblings, peak_hashes[peak_idx]


def verify_mmr_proof(
    leaf_count: int, root_count: int, start_pos: int, start_h: int,
    node: bytes, siblings, to_root: bool, expected: bytes,
    tag_node: int, tag_bag: int, tag_root: int,
) -> bool:
    if leaf_count == 0 or start_h >= 64 or start_pos >= (leaf_count >> start_h):
        return False
    if not isinstance(node, bytes) or len(node) != 32:
        return False
    leaf_start = start_pos << start_h
    diff_width = (leaf_start ^ leaf_count).bit_length()
    base_steps = (diff_width - 1) - start_h
    peak_count = popcount(leaf_count)
    peak_idx = 0 if diff_width == 64 else popcount(leaf_count >> diff_width)
    bag_steps = 0
    if to_root and peak_count > 1:
        bag_steps = (1 + peak_idx) if peak_idx < peak_count - 1 else (peak_count - 1)
    if len(siblings) != base_steps + bag_steps:
        return False

    cur = node
    idx = start_pos
    s_idx = 0
    for t in range(base_steps):
        sib = siblings[s_idx]
        if not isinstance(sib, bytes) or len(sib) != 32:
            return False
        s_idx += 1
        left, right = (sib, cur) if (idx & 1) else (cur, sib)
        cur = H(u8(tag_node) + u8(start_h + t + 1) + left + right)
        idx >>= 1

    if not to_root:
        return cur == expected

    if peak_count > 1 and peak_idx < peak_count - 1:
        sib = siblings[s_idx]
        if not isinstance(sib, bytes) or len(sib) != 32:
            return False
        cur = H(u8(tag_bag) + cur + sib)
        s_idx += 1
    for _ in range(peak_idx):
        sib = siblings[s_idx]
        if not isinstance(sib, bytes) or len(sib) != 32:
            return False
        cur = H(u8(tag_bag) + sib + cur)
        s_idx += 1

    return H(u8(tag_root) + u64_be(root_count) + cur) == expected


def locate_core_module(arbiv_repo: str = None):
    repo_root = Path(__file__).resolve().parent.parent
    candidates = [
        arbiv_repo,
        os.environ.get("ARBIV_REPO"),
        repo_root / "contrib" / "arbiv",
        repo_root.parent / "arbiv-core",
        repo_root.parent / "arbiv",
    ]
    cli_path = None
    for cand in candidates:
        if not cand:
            continue
        p = (Path(cand) / "reference" / "arbiv.py").resolve()
        if p.is_file():
            cli_path = p
            break
    if cli_path is None:
        return None
    if cli_path in _CORE_CACHE:
        return _CORE_CACHE[cli_path]
    spec = importlib.util.spec_from_file_location("_arbiv_core_ref_query", cli_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    check(
        getattr(mod, "MANIFEST_VERSION", None) == 1 and getattr(mod, "HASH_SUITE", None) == 1,
        f"Incompatible Arbiv Core reference at {cli_path}",
    )
    _CORE_CACHE[cli_path] = mod
    return mod


# --- Binary Codec: encode_message / decode_message ---

def _check_b32(val, name: str) -> bytes:
    check(isinstance(val, bytes) and len(val) == 32, f"{name} must be 32 bytes")
    return val


def _encode_hash_fields(msg: dict) -> bytes:
    fr = _check_b32(msg.get("file_root"), "file_root")
    bl = msg.get("base_layer")
    idx = msg.get("index")
    cnt = msg.get("count")
    pt = msg.get("proof_to")
    check(is_uint(bl, 255) and is_uint(idx) and is_uint(cnt, 0xFFFFFFFF) and is_uint(pt, 255),
          "Invalid HashRequestFields integers")
    return fr + u8(bl) + u64_be(idx) + u32_be(cnt) + u8(pt)


def _decode_hash_fields(buf: bytes, off: int):
    check(len(buf) >= off + 46, "Truncated HashRequestFields")
    fr = buf[off:off + 32]
    bl = buf[off + 32]
    idx, cnt, pt = struct.unpack(">QIB", buf[off + 33:off + 46])
    return {"file_root": fr, "base_layer": bl, "index": idx, "count": cnt, "proof_to": pt}, off + 46


def _encode_manifest_fields(msg: dict) -> bytes:
    mid = _check_b32(msg.get("manifest_id"), "manifest_id")
    bo = msg.get("byte_offset")
    bl = msg.get("byte_length")
    check(is_uint(bo) and is_uint(bl, 0xFFFFFFFF), "Invalid ManifestRequestFields integers")
    return mid + u64_be(bo) + u32_be(bl)


def _decode_manifest_fields(buf: bytes, off: int):
    check(len(buf) >= off + 44, "Truncated ManifestRequestFields")
    mid = buf[off:off + 32]
    bo, bl = struct.unpack(">QI", buf[off + 32:off + 44])
    return {"manifest_id": mid, "byte_offset": bo, "byte_length": bl}, off + 44


def _encode_proof_fields(msg: dict) -> bytes:
    rt = msg.get("root_type")
    md = msg.get("mode")
    entry_kind = msg.get("entry_kind")
    rid = _check_b32(msg.get("root_id"), "root_id")
    er = _check_b32(msg.get("entry_root"), "entry_root")
    val = msg.get("value")
    check(is_uint(rt, 255) and is_uint(md, 255) and is_uint(entry_kind, 255) and is_uint(val),
          "Invalid ProofRequestFields integers")
    return u8(rt) + u8(md) + u8(entry_kind) + rid + er + u64_be(val)


def _decode_proof_fields(buf: bytes, off: int):
    check(len(buf) >= off + 75, "Truncated ProofRequestFields")
    rt, md, entry_kind = buf[off], buf[off + 1], buf[off + 2]
    rid = buf[off + 3:off + 35]
    er = buf[off + 35:off + 67]
    (val,) = struct.unpack(">Q", buf[off + 67:off + 75])
    return {
        "root_type": rt, "mode": md, "entry_kind": entry_kind,
        "root_id": rid, "entry_root": er, "value": val,
    }, off + 75


def _encode_list_fields(msg: dict) -> bytes:
    rt = msg.get("root_type")
    rid = _check_b32(msg.get("root_id"), "root_id")
    si = msg.get("start_index")
    cnt = msg.get("count")
    pt = msg.get("proof_to", 0)
    check(is_uint(rt, 255) and is_uint(si) and is_uint(cnt, 0xFFFFFFFF) and is_uint(pt, 255),
          "Invalid ListRequestFields integers")
    return u8(rt) + rid + u64_be(si) + u32_be(cnt) + u8(pt)


def _decode_list_fields(buf: bytes, off: int):
    check(len(buf) >= off + 46, "Truncated ListRequestFields")
    rt = buf[off]
    rid = buf[off + 1:off + 33]
    si, cnt, pt = struct.unpack(">QIB", buf[off + 33:off + 46])
    return {"root_type": rt, "root_id": rid, "start_index": si, "count": cnt, "proof_to": pt}, off + 46


def _normalize_request(msg: dict) -> dict:
    if not isinstance(msg, dict):
        return msg
    out = dict(msg)
    if "version" not in out:
        out["version"] = QUERY_VERSION
    if "hash_suite" not in out:
        out["hash_suite"] = HASH_SUITE
    if out.get("op") in (OP_LIST_REQ, OP_LIST_DATA, OP_LIST_REJECT) and "proof_to" not in out:
        out["proof_to"] = 0
    return out


def encode_message(msg: dict) -> bytes:
    check(isinstance(msg, dict), "Message must be a dict")
    msg = _normalize_request(msg)
    ver, op, suite = msg.get("version"), msg.get("op"), msg.get("hash_suite")
    check(ver == QUERY_VERSION and not isinstance(ver, bool), f"Unsupported query version: {ver!r}")
    check(op in ALL_OPS, f"Unknown query op: {op!r}")
    check(is_uint(suite, 255), f"Invalid hash_suite: {suite!r}")

    env = u8(ver) + u8(op) + u8(suite)
    if op == OP_HASH_REQ:
        raw = env + _encode_hash_fields(msg)
    elif op == OP_HASH_DATA:
        fl = msg.get("file_length")
        nodes = msg.get("nodes")
        check(is_uint(fl) and isinstance(nodes, list), "Invalid HASH_DATA fields")
        for nd in nodes:
            _check_b32(nd, "node")
        raw = env + _encode_hash_fields(msg) + u64_be(fl) + b"".join(nodes)
    elif op == OP_HASH_REJECT:
        reason = msg.get("reason")
        check(is_uint(reason, 255), "Invalid reject reason")
        raw = env + _encode_hash_fields(msg) + u8(reason)
    elif op == OP_MANIFEST_REQ:
        raw = env + _encode_manifest_fields(msg)
    elif op == OP_MANIFEST_DATA:
        tl = msg.get("total_length")
        data = msg.get("data")
        check(is_uint(tl) and isinstance(data, bytes), "Invalid MANIFEST_DATA fields")
        raw = env + _encode_manifest_fields(msg) + u64_be(tl) + data
    elif op == OP_MANIFEST_REJECT:
        reason = msg.get("reason")
        check(is_uint(reason, 255), "Invalid reject reason")
        raw = env + _encode_manifest_fields(msg) + u8(reason)
    elif op == OP_PROOF_REQ:
        raw = env + _encode_proof_fields(msg)
    elif op == OP_PROOF_DATA:
        ic = msg.get("item_count")
        ii = msg.get("item_index")
        hashes = msg.get("hashes")
        check(is_uint(ic) and is_uint(ii) and isinstance(hashes, list), "Invalid PROOF_DATA fields")
        for h in hashes:
            _check_b32(h, "proof hash")
        raw = env + _encode_proof_fields(msg) + u64_be(ic) + u64_be(ii) + b"".join(hashes)
    elif op == OP_PROOF_REJECT:
        reason = msg.get("reason")
        check(is_uint(reason, 255), "Invalid reject reason")
        raw = env + _encode_proof_fields(msg) + u8(reason)
    elif op == OP_LIST_REQ:
        raw = env + _encode_list_fields(msg)
    elif op == OP_LIST_DATA:
        rt = msg.get("root_type")
        check(rt in COLLECTION_SCOPES, f"Unsupported LIST_DATA root_type: {rt!r}")
        ic = msg.get("item_count")
        entries = msg.get("entries")
        sibs = msg.get("siblings", [])
        check(is_uint(ic) and isinstance(entries, list) and isinstance(sibs, list), "Invalid LIST_DATA fields")
        check(len(entries) <= 0xFFFFFFFF, "Too many LIST_DATA entries")
        parts = []
        if rt == SCOPE_STRUCT:
            for e in entries:
                check(isinstance(e, dict), "StructEntry must be dict")
                ek = e.get("kind")
                er = _check_b32(e.get("child_root"), "entry.child_root")
                check(is_uint(ek, 255), "Invalid StructEntry kind")
                parts.append(u8(ek) + er)
        else:
            for e in entries:
                check(isinstance(e, dict), "FileListEntry must be dict")
                eop = e.get("op")
                efr = _check_b32(e.get("file_root"), "entry.file_root")
                eval_ = e.get("value")
                check(is_uint(eop, 255) and is_uint(eval_), "Invalid FileListEntry fields")
                parts.append(u8(eop) + efr + u64_be(eval_))
        for s in sibs:
            _check_b32(s, "list proof sibling")
        raw = env + _encode_list_fields(msg) + u64_be(ic) + u32_be(len(entries)) + b"".join(parts) + b"".join(sibs)
    elif op == OP_LIST_REJECT:
        reason = msg.get("reason")
        check(is_uint(reason, 255), "Invalid reject reason")
        raw = env + _encode_list_fields(msg) + u8(reason)
    else:
        raise QueryError(f"Unsupported op: {op!r}")

    check(len(raw) <= MAX_MESSAGE_BYTES, f"Encoded query message exceeds {MAX_MESSAGE_BYTES} bytes ({len(raw)})")
    return raw


def decode_message(raw: bytes) -> dict:
    check(isinstance(raw, bytes), "Raw message must be bytes")
    check(3 <= len(raw) <= MAX_MESSAGE_BYTES, f"Message length out of bounds: {len(raw)}")
    ver, op, suite = raw[0], raw[1], raw[2]
    check(ver == QUERY_VERSION, f"Unsupported query version: {ver}")
    check(op in ALL_OPS, f"Unknown query op: 0x{op:02x}")
    base = {"version": ver, "op": op, "hash_suite": suite}

    if op == OP_HASH_REQ:
        fields, pos = _decode_hash_fields(raw, 3)
        check(pos == len(raw), "Trailing bytes in HASH_REQ")
        return {**base, **fields}
    if op == OP_HASH_DATA:
        fields, pos = _decode_hash_fields(raw, 3)
        check(len(raw) >= pos + 8, "Truncated HASH_DATA file_length")
        (fl,) = struct.unpack(">Q", raw[pos:pos + 8])
        rem = raw[pos + 8:]
        check(len(rem) % 32 == 0, "Unaligned hash array in HASH_DATA")
        nodes = [rem[i:i + 32] for i in range(0, len(rem), 32)]
        return {**base, **fields, "file_length": fl, "nodes": nodes}
    if op == OP_HASH_REJECT:
        fields, pos = _decode_hash_fields(raw, 3)
        check(len(raw) == pos + 1, "Invalid HASH_REJECT length")
        return {**base, **fields, "reason": raw[pos]}

    if op == OP_MANIFEST_REQ:
        fields, pos = _decode_manifest_fields(raw, 3)
        check(pos == len(raw), "Trailing bytes in MANIFEST_REQ")
        return {**base, **fields}
    if op == OP_MANIFEST_DATA:
        fields, pos = _decode_manifest_fields(raw, 3)
        check(len(raw) >= pos + 8, "Truncated MANIFEST_DATA total_length")
        (tl,) = struct.unpack(">Q", raw[pos:pos + 8])
        return {**base, **fields, "total_length": tl, "data": raw[pos + 8:]}
    if op == OP_MANIFEST_REJECT:
        fields, pos = _decode_manifest_fields(raw, 3)
        check(len(raw) == pos + 1, "Invalid MANIFEST_REJECT length")
        return {**base, **fields, "reason": raw[pos]}

    if op == OP_PROOF_REQ:
        fields, pos = _decode_proof_fields(raw, 3)
        check(pos == len(raw), "Trailing bytes in PROOF_REQ")
        return {**base, **fields}
    if op == OP_PROOF_DATA:
        fields, pos = _decode_proof_fields(raw, 3)
        check(len(raw) >= pos + 16, "Truncated PROOF_DATA header")
        ic, ii = struct.unpack(">QQ", raw[pos:pos + 16])
        rem = raw[pos + 16:]
        check(len(rem) % 32 == 0, "Unaligned hash array in PROOF_DATA")
        hashes = [rem[i:i + 32] for i in range(0, len(rem), 32)]
        return {**base, **fields, "item_count": ic, "item_index": ii, "hashes": hashes}
    if op == OP_PROOF_REJECT:
        fields, pos = _decode_proof_fields(raw, 3)
        check(len(raw) == pos + 1, "Invalid PROOF_REJECT length")
        return {**base, **fields, "reason": raw[pos]}

    if op == OP_LIST_REQ:
        fields, pos = _decode_list_fields(raw, 3)
        check(pos == len(raw), "Trailing bytes in LIST_REQ")
        return {**base, **fields}
    if op == OP_LIST_DATA:
        fields, pos = _decode_list_fields(raw, 3)
        rt = fields["root_type"]
        check(rt in COLLECTION_SCOPES, f"Unsupported LIST_DATA root_type: {rt}")
        check(len(raw) >= pos + 12, "Truncated LIST_DATA header")
        ic, ec = struct.unpack(">QI", raw[pos:pos + 12])
        pos += 12
        entry_size = 33 if rt == SCOPE_STRUCT else 41
        entries_end = pos + ec * entry_size
        check(entries_end <= len(raw), "Truncated LIST_DATA entries")
        entries = []
        if rt == SCOPE_STRUCT:
            for off in range(pos, entries_end, 33):
                entries.append({"kind": raw[off], "child_root": raw[off + 1:off + 33]})
        else:
            for off in range(pos, entries_end, 41):
                eop = raw[off]
                efr = raw[off + 1:off + 33]
                (eval_,) = struct.unpack(">Q", raw[off + 33:off + 41])
                entries.append({"op": eop, "file_root": efr, "value": eval_})
        rem = raw[entries_end:]
        check(len(rem) % 32 == 0, "Unaligned sibling array in LIST_DATA")
        siblings = [rem[i:i + 32] for i in range(0, len(rem), 32)]
        return {**base, **fields, "item_count": ic, "entries": entries, "siblings": siblings}
    if op == OP_LIST_REJECT:
        fields, pos = _decode_list_fields(raw, 3)
        check(len(raw) == pos + 1, "Invalid LIST_REJECT length")
        return {**base, **fields, "reason": raw[pos]}

    raise QueryError(f"Unhandled op: 0x{op:02x}")


# --- Offline Archive Provider (Supports Partial Configurations) ---

class ArchiveProvider:
    """Illustrative in-memory offline provider backed by one .arbiv wrapper and optional payload dir.

    Authorization scope when constructed via ``from_arbiv``:
      - Canonical ``manifest_bytes`` for the root manifest and its validated reachable bundled children.
      - Non-empty ``file_root``s present in live entries of those manifests (or all ``seen_lengths``
        including tombstoned log adds when ``include_historical_files=True``).
      - Non-empty structural directories (``dir_root``/``struct_root``) declared directly by those manifests.
      - Declared ``log_root`` and ``content_root`` collections on those manifests.
    Computed full file layers are cached in memory for the lifetime of the provider instance.
    """

    def __init__(self, core=None):
        self.core = core
        self.manifests = {}        # mid -> raw canonical manifest_bytes
        self.file_lengths = {}     # fr -> L (non-empty only)
        self.file_paths = {}       # fr -> list[Path] (verified against payload_dir on demand)
        self.memory_files = {}     # fr -> bytes (e.g. authorized manifest body_bytes)
        self.hash_caches = {}      # fr -> (cache_layer, layers_from_k, tail_peaks)
        self.file_layers = {}      # fr -> full layers from layer 0 (cached on demand)
        self.file_prim_digests = {}  # fr -> list of 32-byte raw SHA-256 block digests (layer 0)
        self.struct_dirs = {}      # dir_root -> (sorted_descs[(kind, root)], layers)
        self.content_sets = {}     # content_root -> (uniq_entries[(fr, L)], layers)
        self.log_seqs = {}         # log_root -> (ops[(op, fr, val)], layers)

    def index_manifest_struct_dirs(self, minfo: dict) -> dict:
        """Index all non-empty structural directories declared directly by one authorized manifest.

        Mounted child paths contribute (STRUCT_KIND_DIR, mount.struct_root) descriptors to their
        parent directory, but mounted child inventories are NEVER inferred unless the child
        manifest itself is separately indexed as an authorized manifest.
        Returns {dir_path_tuple: dir_root_bytes} for all directories in minfo.
        """
        if "directory_inventories" in minfo and "dir_roots" in minfo:
            for dr, ordered in minfo["directory_inventories"].items():
                if dr != EMPTY_DIR_ROOT and dr not in self.struct_dirs:
                    leaves = [H(u8(T_DIR_LEAF) + u8(k) + h) for k, h in ordered]
                    self.struct_dirs[dr] = (list(ordered), build_layers(leaves, T_DIR_NODE, base_h=0))
            return dict(minfo["dir_roots"])

        dirs = {()}

        def ensure_dir(p):
            for k in range(len(p) + 1):
                dirs.add(p[:k])

        for d in minfo["empty_dirs"]:
            ensure_dir(tuple(d))
        child_files = defaultdict(list)
        child_dirs = defaultdict(set)
        child_mounts = defaultdict(list)
        for fe in minfo["live_files"]:
            parent = tuple(fe["path"])[:-1]
            ensure_dir(parent)
            child_files[parent].append(fe["file_root"])
        for mt in minfo["mounts"]:
            parent = tuple(mt["path"])[:-1]
            ensure_dir(parent)
            child_mounts[parent].append(mt["struct_root"])
        for d in dirs:
            if d != ():
                child_dirs[d[:-1]].add(d)

        memo = {}
        for d in sorted(dirs, key=len, reverse=True):
            descs = {(STRUCT_KIND_FILE, fr) for fr in child_files[d]}
            descs.update((STRUCT_KIND_DIR, memo[sd]) for sd in child_dirs[d])
            descs.update((STRUCT_KIND_DIR, msr) for msr in child_mounts[d])
            ordered = sorted(descs)
            if not ordered:
                memo[d] = EMPTY_DIR_ROOT
            else:
                leaves = [H(u8(T_DIR_LEAF) + u8(k) + h) for k, h in ordered]
                layers = build_layers(leaves, T_DIR_NODE, base_h=0)
                peaks = [p[1] for p in peaks_from_layers(len(ordered), layers)]
                dr = bag_and_root(len(ordered), peaks, T_DIR_BAG, T_DIR_ROOT)
                memo[d] = dr
                if dr not in self.struct_dirs:
                    self.struct_dirs[dr] = (ordered, layers)
        return memo

    @classmethod
    def from_arbiv(
        cls,
        arbiv_path: Path,
        payload_dir: Path = None,
        arbiv_repo: str = None,
        include_historical_files: bool = False,
    ):
        core = locate_core_module(arbiv_repo)
        check(
            core is not None,
            "Could not locate Arbiv Core reference/arbiv.py (set ARBIV_REPO, pass --arbiv-repo, or place Core in ../arbiv-core or ../arbiv)",
        )
        try:
            wrapper, raw, info, bundled = core.load_arbiv_file(arbiv_path)
            store = dict(bundled)
            store[info["manifest_id"]] = info
            resolved, _ = core.resolve_graph(info, store)
        except core.ArbivLimitError as exc:
            raise QueryLimitError(f"Core Layer 1 resource limit reached for {arbiv_path}: {exc}") from exc
        except core.ArbivError as exc:
            raise QueryError(f"Core Layer 1 manifest validation failed for {arbiv_path}: {exc}") from exc

        prov = cls(core=core)
        prov._register_manifest(
            info, raw, store, wrapper, payload_dir, resolved,
            include_historical_files=include_historical_files,
        )
        return prov

    def _register_manifest(
        self, root_info: dict, root_raw: bytes, store: dict, wrapper: dict,
        payload_dir, resolved: bool, include_historical_files: bool = False,
    ):
        max_depth = getattr(self.core, "MAX_MOUNT_DEPTH", 64)
        max_mounts = getattr(self.core, "MAX_EXPANDED_MOUNTS", 100000)
        max_entries = getattr(self.core, "MAX_MATERIALIZED_ENTRIES", 10000000)
        raw_map = {root_info["manifest_id"]: root_raw}
        if isinstance(wrapper.get("manifests"), dict):
            for cmid in store:
                if cmid != root_info["manifest_id"] and cmid in wrapper["manifests"]:
                    raw_map[cmid] = wrapper["manifests"][cmid]

        # Register authorized canonical manifests and their authorized non-empty files
        for mid, minfo in store.items():
            if mid in raw_map:
                self.manifests[mid] = raw_map[mid]
                raw_m = raw_map[mid]
                hdr_len = minfo.get("header_length")
                br = minfo.get("body_root")
                if hdr_len is not None and br is not None:
                    body_b = raw_m[hdr_len:]
                    self.file_lengths[br] = len(body_b)
                    self.memory_files[br] = body_b
            if include_historical_files:
                for fr, ln in minfo["seen_lengths"].items():
                    if fr != EMPTY_FILE_ROOT and ln > 0:
                        self.file_lengths[fr] = ln
            else:
                for fe in minfo["live_files"]:
                    fr, ln = fe["file_root"], fe["length"]
                    if fr != EMPTY_FILE_ROOT and ln > 0:
                        self.file_lengths[fr] = ln

        # Register verified hash_cache entries for authorized files
        hc = wrapper.get("hash_cache")
        if isinstance(hc, dict):
            for fr, entry in hc.items():
                if isinstance(fr, bytes) and fr in self.file_lengths:
                    ln = self.file_lengths[fr]
                    if self.core.verify_hash_cache_entry(fr, ln, entry):
                        k = entry["layer"]
                        hb = entry["hashes"]
                        nodes = [hb[i:i + 32] for i in range(0, len(hb), 32)]
                        tpb = entry.get("tail_peaks", b"")
                        tail = [tpb[i:i + 32] for i in range(0, len(tpb), 32)]
                        if k == 0:
                            self.file_prim_digests[fr] = nodes
                            leaves = [H(u8(T_FILE_LEAF) + d) for d in nodes]
                            self.hash_caches[fr] = (0, build_layers(leaves, T_FILE_NODE, base_h=0), [])
                        else:
                            self.hash_caches[fr] = (k, build_layers(nodes, T_FILE_NODE, base_h=k), tail)

        # Register authorized collections (memoized across DAG mounts)
        live_memo = {}

        def _collect_recursive_live(minfo: dict, depth: int = 0):
            mid = minfo["manifest_id"]
            if mid in live_memo:
                return live_memo[mid]
            if depth > max_depth:
                return None
            live = {(f["file_root"], f["length"]) for f in minfo["live_files"]}
            for mt in minfo["mounts"]:
                cmid = mt["manifest_id"]
                if cmid not in store:
                    live_memo[mid] = None
                    return None
                sub = _collect_recursive_live(store[cmid], depth + 1)
                if sub is None:
                    live_memo[mid] = None
                    return None
                live |= sub
            live_memo[mid] = live
            return live

        for mid, minfo in store.items():
            m = minfo["manifest"]
            self.index_manifest_struct_dirs(minfo)
            if "content_root" in m and m["content_root"] != EMPTY_CONTENT_ROOT:
                live = _collect_recursive_live(minfo)
                if live is not None:
                    uniq = sorted(live, key=lambda x: x[0])
                    leaves = [H(u8(T_CONT_LEAF) + fr + u64_be(ln)) for fr, ln in uniq]
                    layers = build_layers(leaves, T_CONT_NODE, base_h=0)
                    peaks = [p[1] for p in peaks_from_layers(len(uniq), layers)]
                    if bag_and_root(len(uniq), peaks, T_CONT_BAG, T_CONT_ROOT) == m["content_root"]:
                        self.content_sets[m["content_root"]] = (uniq, layers)
            if m["mode"] == "log" and m["log_root"] != EMPTY_LOG_ROOT:
                ops = list(minfo["log_ops"])
                leaves = [H(u8(T_LOG_LEAF) + u8(op) + fr + u64_be(val)) for op, fr, val in ops]
                layers = build_layers(leaves, T_LOG_NODE, base_h=0)
                self.log_seqs[m["log_root"]] = (ops, layers)

        # Map live files to disk paths under payload_dir (respecting Core confinement & limits)
        if payload_dir is not None:
            base = Path(payload_dir)
            check(base.is_dir() and not self.core.is_link_or_junction(base), f"Invalid payload directory: {base}")
            seen_entries = 0
            seen_mounts = 0

            def _map_tree(minfo: dict, prefix: tuple, depth: int):
                nonlocal seen_entries, seen_mounts
                if depth > max_depth:
                    return
                for fe in minfo["live_files"]:
                    seen_entries += 1
                    if seen_entries > max_entries:
                        return
                    fr = fe["file_root"]
                    if fr == EMPTY_FILE_ROOT:
                        continue
                    cands = self.file_paths.setdefault(fr, [])
                    if len(cands) >= MAX_FILE_CANDIDATES:
                        continue
                    rel = prefix + tuple(fe["path"])
                    try:
                        p = self.core.safe_resolve_under(base, rel)
                        if p.is_file() and p not in cands:
                            cands.append(p)
                    except (self.core.ArbivError, OSError):
                        continue
                for mt in minfo["mounts"]:
                    seen_mounts += 1
                    if seen_mounts > max_mounts:
                        return
                    cmid = mt["manifest_id"]
                    if cmid in store:
                        _map_tree(store[cmid], prefix + tuple(mt["path"]), depth + 1)

            _map_tree(root_info, (), 0)

    def get_file_layer_source(self, file_root: bytes, min_layer: int):
        """Return (length, base_h, layers, tail_peaks) for an authorized file_root, or None if unavailable."""
        if file_root not in self.file_lengths:
            return None
        ln = self.file_lengths[file_root]
        if file_root in self.file_layers:
            if min_layer == 0 and file_root not in self.file_prim_digests:
                return None
            return ln, 0, self.file_layers[file_root], ()
        if file_root in self.hash_caches:
            k, u_layers, tail = self.hash_caches[file_root]
            if min_layer >= k:
                return ln, k, u_layers, tail
        if file_root in self.memory_files:
            data = self.memory_files[file_root]
            if len(data) != ln or ln == 0:
                return None
            mv = memoryview(data)
            prims = [hashlib.sha256(mv[off:off + B]).digest() for off in range(0, ln, B)]
            leaves = [H(u8(T_FILE_LEAF) + d) for d in prims]
            layers = build_layers(leaves, T_FILE_NODE, base_h=0)
            peaks = [p[1] for p in peaks_from_layers(len(leaves), layers)]
            if bag_and_root(ln, peaks, T_FILE_BAG, T_FILE_ROOT) != file_root:
                return None
            self.file_prim_digests[file_root] = prims
            self.file_layers[file_root] = layers
            return ln, 0, layers, ()
        if file_root in self.file_paths:
            for fpath in self.file_paths[file_root]:
                prims = []
                leaves = []
                total = 0
                try:
                    if self.core is not None and self.core.is_link_or_junction(fpath):
                        continue
                    with fpath.open("rb") as f:
                        while True:
                            chunk = f.read(B)
                            if not chunk:
                                break
                            total += len(chunk)
                            d = H(chunk)
                            prims.append(d)
                            leaves.append(H(u8(T_FILE_LEAF) + d))
                except OSError:
                    continue
                if total != ln or not leaves:
                    continue
                layers = build_layers(leaves, T_FILE_NODE, base_h=0)
                peaks = [p[1] for p in peaks_from_layers(len(leaves), layers)]
                if bag_and_root(total, peaks, T_FILE_BAG, T_FILE_ROOT) != file_root:
                    continue
                self.file_prim_digests[file_root] = prims
                self.file_layers[file_root] = layers
                return ln, 0, layers, ()
        return None


# --- Stateless Responder ---

def _reject(req: dict, reject_op: int, reason: int) -> dict:
    out = dict(req)
    out["op"] = reject_op
    out["reason"] = reason
    return out


def respond(request: dict, provider: ArchiveProvider) -> dict:
    check(isinstance(request, dict), "Request must be a dict")
    request = _normalize_request(request)
    ver = request.get("version")
    op = request.get("op")
    suite = request.get("hash_suite")
    check(ver == QUERY_VERSION, f"Unsupported query version: {ver!r}")
    check(op in REQ_OPS, f"Expected a request opcode, got 0x{op:02x}" if isinstance(op, int) else f"Invalid op: {op!r}")

    reject_op = op + 2
    data_op = op + 1

    if suite != HASH_SUITE:
        return _reject(request, reject_op, REASON_UNSUPPORTED_SUITE)

    if op == OP_HASH_REQ:
        fr = request["file_root"]
        bl = request["base_layer"]
        idx = request["index"]
        cnt = request["count"]
        pt = request["proof_to"]
        if fr == EMPTY_FILE_ROOT or bl >= 64 or pt > 2:
            return _reject(request, reject_op, REASON_INVALID)
        if cnt == 0:
            if bl != 0 or idx != 0 or pt != 0:
                return _reject(request, reject_op, REASON_INVALID)
        else:
            if not is_pow2(cnt) or cnt > MAX_HASH_BATCH or bl + (cnt.bit_length() - 1) >= 64 or (idx & (cnt - 1)) != 0:
                return _reject(request, reject_op, REASON_INVALID)

        # 1. Authorization check BEFORE object-dependent bounds checks (no existence oracle)
        if fr not in provider.file_lengths:
            return _reject(request, reject_op, REASON_UNAVAILABLE)

        # 2. Validate object-dependent subtree bounds BEFORE reading payload / building layers
        ln = provider.file_lengths[fr]
        n = (ln - 1) // B + 1
        if cnt > 0:
            limit = n >> bl
            if idx > limit or cnt > limit - idx:
                return _reject(request, reject_op, REASON_INVALID)

        # 3. Retrieve or construct required hash layers
        if cnt == 0:
            # Peak bootstrap can use either full layers or any verified hash_cache
            if fr in provider.file_layers:
                src = (provider.file_lengths[fr], 0, provider.file_layers[fr], ())
            elif fr in provider.hash_caches:
                k, u_layers, tail = provider.hash_caches[fr]
                src = (provider.file_lengths[fr], k, u_layers, tail)
            else:
                src = provider.get_file_layer_source(fr, 0)
        else:
            src = provider.get_file_layer_source(fr, bl)

        if src is None:
            return _reject(request, reject_op, REASON_UNAVAILABLE)

        _, base_h, layers, tail_peaks = src
        if cnt == 0:
            peaks = [p[1] for p in peaks_from_layers(n, layers, base_h=base_h, tail_peaks=tail_peaks)]
            return {**request, "op": data_op, "file_length": ln, "nodes": peaks}

        if bl == 0:
            prims = provider.file_prim_digests.get(fr)
            if prims is None:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            base_nodes = prims[idx:idx + cnt]
        else:
            base_nodes = layers[bl - base_h][idx:idx + cnt]
        if pt == 0:
            nodes = list(base_nodes)
        else:
            start_h = bl + (cnt.bit_length() - 1)
            start_pos = idx // cnt
            sibs, _ = gen_proof(
                n, layers, start_pos, start_h, pt == 2, T_FILE_BAG,
                base_h=base_h, tail_peaks=tail_peaks,
            )
            nodes = list(base_nodes) + sibs
        return {**request, "op": data_op, "file_length": ln, "nodes": nodes}

    if op == OP_MANIFEST_REQ:
        mid = request["manifest_id"]
        bo = request["byte_offset"]
        bl = request["byte_length"]
        if bl == 0 or bl > MAX_MANIFEST_CHUNK:
            return _reject(request, reject_op, REASON_INVALID)
        raw = provider.manifests.get(mid)
        if raw is None:
            return _reject(request, reject_op, REASON_UNAVAILABLE)
        total_len = len(raw)
        if bo >= total_len:
            return _reject(request, reject_op, REASON_INVALID)
        chunk = raw[bo:bo + min(bl, total_len - bo)]
        return {**request, "op": data_op, "total_length": total_len, "data": chunk}

    if op == OP_PROOF_REQ:
        rt = request["root_type"]
        md = request["mode"]
        ek = request["entry_kind"]
        rid = request["root_id"]
        er = request["entry_root"]
        val = request["value"]
        if rt not in COLLECTION_SCOPES or md > 2:
            return _reject(request, reject_op, REASON_INVALID)
        if (
            (rt == SCOPE_LOG and rid == EMPTY_LOG_ROOT)
            or (rt == SCOPE_STRUCT and rid == EMPTY_DIR_ROOT)
            or (rt == SCOPE_CONTENT and rid == EMPTY_CONTENT_ROOT)
        ):
            return _reject(request, reject_op, REASON_INVALID)
        if md == 0:
            if ek != 0 or er != b"\x00" * 32 or val != 0:
                return _reject(request, reject_op, REASON_INVALID)
        else:
            if rt == SCOPE_LOG and ek > 1:
                return _reject(request, reject_op, REASON_INVALID)
            if rt == SCOPE_STRUCT and (ek not in (STRUCT_KIND_FILE, STRUCT_KIND_DIR) or val != 0):
                return _reject(request, reject_op, REASON_INVALID)
            if rt == SCOPE_CONTENT and ek != 1:
                return _reject(request, reject_op, REASON_INVALID)
            if rt in (SCOPE_LOG, SCOPE_CONTENT) and ek == 1 and ((er == EMPTY_FILE_ROOT) != (val == 0)):
                return _reject(request, reject_op, REASON_INVALID)

        if rt == SCOPE_STRUCT:
            sdir = provider.struct_dirs.get(rid)
            if sdir is None:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            descs, layers = sdir
            m = len(descs)
            if md == 0:
                peaks = [p[1] for p in peaks_from_layers(m, layers)]
                return {**request, "op": data_op, "item_count": m, "item_index": 0, "hashes": peaks}
            target = (ek, er)
            j = bisect.bisect_left(descs, target)
            if j >= m or descs[j] != target:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            sibs, _ = gen_proof(m, layers, j, 0, md == 2, T_DIR_BAG)
            return {**request, "op": data_op, "item_count": m, "item_index": j, "hashes": sibs}
        if rt == SCOPE_CONTENT:
            col = provider.content_sets.get(rid)
            if col is None:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            uniq, layers = col
            m = len(uniq)
            if md == 0:
                peaks = [p[1] for p in peaks_from_layers(m, layers)]
                return {**request, "op": data_op, "item_count": m, "item_index": 0, "hashes": peaks}
            target = (er, val)
            j = bisect.bisect_left(uniq, target)
            if j >= m or uniq[j] != target:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            sibs, _ = gen_proof(m, layers, j, 0, md == 2, T_CONT_BAG)
            return {**request, "op": data_op, "item_count": m, "item_index": j, "hashes": sibs}
        else:
            seq = provider.log_seqs.get(rid)
            if seq is None:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            ops, layers = seq
            m = len(ops)
            if md == 0:
                peaks = [p[1] for p in peaks_from_layers(m, layers)]
                return {**request, "op": data_op, "item_count": m, "item_index": 0, "hashes": peaks}
            # Prefer latest live Add when multiple slots match (op=1), else latest matching index
            tombstoned = {v for o, _, v in ops if o == LOG_OP_DELETE}
            j = None
            for idx in range(m - 1, -1, -1):
                if ops[idx] == (ek, er, val):
                    if ek == LOG_OP_ADD and idx not in tombstoned:
                        j = idx
                        break
                    if j is None:
                        j = idx
            if j is None:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            sibs, _ = gen_proof(m, layers, j, 0, md == 2, T_LOG_BAG)
            return {**request, "op": data_op, "item_count": m, "item_index": j, "hashes": sibs}

    if op == OP_LIST_REQ:
        rt = request["root_type"]
        rid = request["root_id"]
        si = request["start_index"]
        cnt = request["count"]
        pt = request.get("proof_to", 0)
        if rt not in COLLECTION_SCOPES or pt > 2 or cnt == 0 or cnt > MAX_LIST_COUNT:
            return _reject(request, reject_op, REASON_INVALID)
        if (
            (rt == SCOPE_LOG and rid == EMPTY_LOG_ROOT)
            or (rt == SCOPE_STRUCT and rid == EMPTY_DIR_ROOT)
            or (rt == SCOPE_CONTENT and rid == EMPTY_CONTENT_ROOT)
        ):
            return _reject(request, reject_op, REASON_INVALID)
        if pt > 0 and (not is_pow2(cnt) or (si & (cnt - 1)) != 0):
            return _reject(request, reject_op, REASON_INVALID)

        if rt == SCOPE_STRUCT:
            sdir = provider.struct_dirs.get(rid)
            if sdir is None:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            items, layers = sdir
            tag_bag = T_DIR_BAG
        elif rt == SCOPE_CONTENT:
            col = provider.content_sets.get(rid)
            if col is None:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            items, layers = col
            tag_bag = T_CONT_BAG
        else:
            seq = provider.log_seqs.get(rid)
            if seq is None:
                return _reject(request, reject_op, REASON_UNAVAILABLE)
            items, layers = seq
            tag_bag = T_LOG_BAG

        m = len(items)
        if pt == 0:
            if si >= m:
                return _reject(request, reject_op, REASON_INVALID)
            sl = items[si:si + min(cnt, m - si)]
            sibs = []
        else:
            if si > m or cnt > m - si:
                return _reject(request, reject_op, REASON_INVALID)
            sl = items[si:si + cnt]
            start_h = cnt.bit_length() - 1
            start_pos = si >> start_h
            sibs, _ = gen_proof(m, layers, start_pos, start_h, pt == 2, tag_bag)

        if rt == SCOPE_STRUCT:
            entries = [{"kind": k, "child_root": r} for k, r in sl]
        elif rt == SCOPE_CONTENT:
            entries = [{"op": LOG_OP_ADD, "file_root": fr, "value": ln} for fr, ln in sl]
        else:
            entries = [{"op": o, "file_root": fr, "value": val} for o, fr, val in sl]
        return {**request, "op": data_op, "item_count": m, "entries": entries, "siblings": sibs}

    raise QueryError(f"Unhandled request op: 0x{op:02x}")


# --- Cryptographic Response Verifier ---

_REQ_FIELD_KEYS = {
    OP_HASH_REQ: ("file_root", "base_layer", "index", "count", "proof_to"),
    OP_MANIFEST_REQ: ("manifest_id", "byte_offset", "byte_length"),
    OP_PROOF_REQ: ("root_type", "mode", "entry_kind", "root_id", "entry_root", "value"),
    OP_LIST_REQ: ("root_type", "root_id", "start_index", "count", "proof_to"),
}


def _inv(detail: str) -> dict:
    return {"status": STATUS_INVALID, "detail": detail}


def _pend(detail: str, **extra) -> dict:
    return {"status": STATUS_PENDING, "detail": detail, **extra}


def _ver(detail: str, **extra) -> dict:
    return {"status": STATUS_VERIFIED, "detail": detail, **extra}


def _header_evidence(header_len: int, hdr: dict) -> dict:
    ev = {
        "header_verified": True,
        "header_length": header_len,
        "body_root": hdr["body_root"],
        "struct_root": hdr["struct_root"],
        "mode": hdr["mode"],
    }
    if "log_root" in hdr:
        ev["log_root"] = hdr["log_root"]
    if "content_root" in hdr:
        ev["content_root"] = hdr["content_root"]
    return ev


def _manifest_evidence(
    *,
    header_verified: bool = False,
    body_verified: bool = False,
    local_validated: bool = False,
    length_verified: bool = False,
    header_len: int = None,
    hdr: dict = None,
) -> dict:
    out = {
        "header_verified": header_verified,
        "body_verified": body_verified,
        "local_validated": local_validated,
        "length_verified": length_verified,
    }
    if header_len is not None and hdr is not None:
        out.update(_header_evidence(header_len, hdr))
    out["digest_verified"] = bool(out["header_verified"] and out["body_verified"])
    return out


def _validate_full_log_semantics(entries: list) -> bool:
    tombstoned = set()
    seen_lengths = {}
    for j, e in enumerate(entries):
        op, fr, val = e["op"], e["file_root"], e["value"]
        if op == LOG_OP_ADD:
            if (fr == EMPTY_FILE_ROOT) != (val == 0):
                return False
            if fr in seen_lengths and seen_lengths[fr] != val:
                return False
            seen_lengths[fr] = val
        elif op == LOG_OP_DELETE:
            if val >= j or val in tombstoned:
                return False
            target = entries[val]
            if target["op"] != LOG_OP_ADD or target["file_root"] != fr:
                return False
            tombstoned.add(val)
        else:
            return False
    return True


def _validate_log_tail_semantics(entries: list, prior_m: int):
    """Validate semantics observable within an ordered Scope 2 tail starting at index prior_m."""
    if prior_m == 0:
        if not _validate_full_log_semantics(entries):
            return False, "Complete scope 2 log failed tombstone/length semantics"
        return True, None
    seen_lengths = {}
    tail_tombstoned = set()
    for off, e in enumerate(entries):
        j = prior_m + off
        op, fr, val = e["op"], e["file_root"], e["value"]
        if op == LOG_OP_ADD:
            if (fr == EMPTY_FILE_ROOT) != (val == 0):
                return False, f"Invalid scope 2 log add entry at index {j}"
            if fr in seen_lengths and seen_lengths[fr] != val:
                return False, f"Conflicting length for repeated file_root at index {j}"
            seen_lengths[fr] = val
        elif op == LOG_OP_DELETE:
            if val >= j:
                return False, f"Tombstone target_index {val} >= index {j}"
            if val in tail_tombstoned:
                return False, f"Duplicate tombstone target {val} within tail"
            if val >= prior_m:
                tgt = entries[val - prior_m]
                if tgt["op"] != LOG_OP_ADD or tgt["file_root"] != fr:
                    return False, f"Invalid within-tail tombstone target {val} at index {j}"
            tail_tombstoned.add(val)
        else:
            return False, f"Invalid scope 2 log op {op} at index {j}"
    return True, None


def _extend_log_peaks(prior_m: int, prior_peaks: list, entries: list) -> list:
    heights = [h for h in range(prior_m.bit_length() - 1, -1, -1) if (prior_m >> h) & 1]
    stack = list(zip(heights, prior_peaks))
    for e in entries:
        cur_h = 0
        cur_hash = H(u8(T_LOG_LEAF) + u8(e["op"]) + e["file_root"] + u64_be(e["value"]))
        while stack and stack[-1][0] == cur_h:
            _, left = stack.pop()
            cur_h += 1
            cur_hash = H(u8(T_LOG_NODE) + u8(cur_h) + left + cur_hash)
        stack.append((cur_h, cur_hash))
    return [p[1] for p in stack]


def _validate_peaks_list(peaks, expected_count: int) -> bool:
    return (
        isinstance(peaks, (list, tuple))
        and len(peaks) == expected_count
        and all(isinstance(p, bytes) and len(p) == 32 for p in peaks)
    )


def _check_complete_log_continuity(entries: list, ctx: dict):
    """Return (ok, continuity_verified, same_snapshot, err_msg) for optional prior-state check on a complete log."""
    prior_m = ctx.get("prior_m")
    prior_peaks = ctx.get("prior_peaks")
    prior_log_root = ctx.get("prior_log_root")
    if prior_m is None and prior_peaks is None and prior_log_root is None:
        return True, None, False, None
    if prior_peaks is None and prior_log_root is None:
        return False, False, False, "Complete log continuity requires authenticated prior_peaks or prior_log_root"
    if not is_uint(prior_m) or prior_m > len(entries):
        return False, False, False, "Invalid prior_m for complete log continuity check"
    prefix_leaves = [
        H(u8(T_LOG_LEAF) + u8(e["op"]) + e["file_root"] + u64_be(e["value"]))
        for e in entries[:prior_m]
    ]
    prefix_peaks = [p[1] for p in mmr_peaks(prefix_leaves, T_LOG_NODE, 0)]
    if prior_peaks is not None:
        if not _validate_peaks_list(prior_peaks, popcount(prior_m)):
            return False, False, False, "Invalid prior_peaks context"
        if list(prior_peaks) != prefix_peaks:
            return False, False, False, "Complete log prefix does not match provided prior_peaks"
    if prior_log_root is not None:
        if not (isinstance(prior_log_root, bytes) and len(prior_log_root) == 32):
            return False, False, False, "Invalid prior_log_root context"
        if bag_and_root(prior_m, prefix_peaks, T_LOG_BAG, T_LOG_ROOT) != prior_log_root:
            return False, False, False, "Complete log prefix does not match provided prior_log_root"
    if prior_m == len(entries):
        return True, False, True, None
    return True, True, False, None


def _check_single_log_tail(rid: bytes, ic: int, entries: list, ctx: dict):
    """Validate and extend a single-response Scope 2 tail [prior_m, ic)."""
    prior_m = ctx.get("prior_m")
    prior_peaks = ctx.get("prior_peaks")
    if not is_uint(prior_m) or not _validate_peaks_list(prior_peaks, popcount(prior_m)):
        return False, None, "Invalid prior_m or prior_peaks context"
    prior_lr = ctx.get("prior_log_root")
    if prior_lr is not None:
        if not (isinstance(prior_lr, bytes) and len(prior_lr) == 32):
            return False, None, "Invalid prior_log_root context"
        if bag_and_root(prior_m, prior_peaks, T_LOG_BAG, T_LOG_ROOT) != prior_lr:
            return False, None, "prior_peaks do not authenticate against prior_log_root"
    ok_ts, err_ts = _validate_log_tail_semantics(entries, prior_m)
    if not ok_ts:
        return False, None, err_ts
    new_peaks = _extend_log_peaks(prior_m, prior_peaks, entries)
    if bag_and_root(ic, new_peaks, T_LOG_BAG, T_LOG_ROOT) != rid:
        return False, None, "Log tail extension failed log_root verification"
    if "peaks" in ctx:
        if not _validate_peaks_list(ctx["peaks"], popcount(ic)) or list(ctx["peaks"]) != new_peaks:
            return False, None, "Context peaks do not match extended log peaks"
    return True, new_peaks, None


def _scope_tags(rt: int):
    if rt == SCOPE_LOG:
        return (T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT)
    if rt == SCOPE_STRUCT:
        return (T_DIR_NODE, T_DIR_BAG, T_DIR_ROOT)
    return (T_CONT_NODE, T_CONT_BAG, T_CONT_ROOT)


def _list_entry_leaf(rt: int, e: dict) -> bytes:
    if rt == SCOPE_LOG:
        return H(u8(T_LOG_LEAF) + u8(e["op"]) + e["file_root"] + u64_be(e["value"]))
    if rt == SCOPE_STRUCT:
        return H(u8(T_DIR_LEAF) + u8(e["kind"]) + e["child_root"])
    return H(u8(T_CONT_LEAF) + e["file_root"] + u64_be(e["value"]))


def verify_response(expected_request: dict, response: dict, context: dict = None) -> dict:
    """Verify a decoded Query response strictly against the caller's expected_request and optional context."""
    ctx = context or {}
    if not isinstance(expected_request, dict) or not isinstance(response, dict):
        return _inv("Request and response must be dicts")
    expected_request = _normalize_request(expected_request)
    req_op = expected_request.get("op")
    if req_op not in REQ_OPS:
        return _inv(f"Expected request opcode, got {req_op!r}")

    data_op = req_op + 1
    reject_op = req_op + 2
    if response.get("version") != expected_request.get("version") or response.get("version") != QUERY_VERSION:
        return _inv("Version mismatch")
    if response.get("hash_suite") != expected_request.get("hash_suite"):
        return _inv("hash_suite mismatch")
    if response.get("op") not in (data_op, reject_op):
        return _inv(f"Unexpected response op 0x{response.get('op', -1):02x} for request 0x{req_op:02x}")

    for k in _REQ_FIELD_KEYS[req_op]:
        if response.get(k) != expected_request.get(k):
            return _inv(f"Echoed field mismatch: {k}")

    if response["op"] == reject_op:
        reason = response.get("reason", 0)
        return {
            "status": STATUS_REJECTED,
            "reason": reason,
            "reason_name": REASON_NAMES.get(reason, "UNSPECIFIED"),
            "detail": f"Responder rejected with reason={reason} ({REASON_NAMES.get(reason, 'UNSPECIFIED')})",
        }

    if response["hash_suite"] != HASH_SUITE:
        return _inv(f"Unsupported hash_suite in DATA response: {response['hash_suite']}")

    if req_op == OP_HASH_REQ:
        fr = expected_request["file_root"]
        bl = expected_request["base_layer"]
        idx = expected_request["index"]
        cnt = expected_request["count"]
        pt = expected_request["proof_to"]
        fl = response["file_length"]
        nodes = response["nodes"]
        if fr == EMPTY_FILE_ROOT or bl >= 64 or pt > 2 or fl == 0:
            return _inv("Invalid HASH_DATA parameters or zero file_length")
        known_L = ctx.get("known_L")
        if known_L is not None and fl != known_L:
            return _inv(f"file_length {fl} != authenticated known_L {known_L}")
        n = (fl - 1) // B + 1

        if cnt == 0:
            if bl != 0 or idx != 0 or pt != 0:
                return _inv("Invalid peak bootstrap request parameters")
            if len(nodes) != popcount(n):
                return _inv(f"Peak count {len(nodes)} != popcount(n)={popcount(n)}")
            if bag_and_root(fl, nodes, T_FILE_BAG, T_FILE_ROOT) != fr:
                return _inv("Peak bootstrap failed file_root verification")
            return _ver(
                "File peak bootstrap verified against file_root",
                file_length=fl, declared_file_length=fl, length_verified=True, leaf_count=n, peaks=list(nodes),
            )

        if not is_pow2(cnt) or cnt > MAX_HASH_BATCH or bl + (cnt.bit_length() - 1) >= 64 or (idx & (cnt - 1)) != 0:
            return _inv("Invalid subtree batch alignment or count")
        limit = n >> bl
        if idx > limit or cnt > limit - idx:
            return _inv("Subtree batch out of file bounds")
        if len(nodes) < cnt:
            return _inv("HASH_DATA missing requested base nodes")

        base_nodes = nodes[:cnt]
        sibs = nodes[cnt:]
        start_h = bl + (cnt.bit_length() - 1)
        start_pos = idx // cnt
        fold_inputs = [H(u8(T_FILE_LEAF) + d) for d in base_nodes] if bl == 0 else base_nodes
        folded = mmr_peaks(fold_inputs, T_FILE_NODE, start_h=bl)
        if len(folded) != 1 or folded[0][0] != start_h:
            return _inv("Internal subtree folding error")
        folded_hash = folded[0][1]

        if pt == 0:
            if sibs:
                return _inv("Unexpected proof siblings when proof_to == 0")
            exp_node = ctx.get("expected_node")
            if exp_node is None:
                res = _pend(
                    "Subtree batch structurally valid (proof_to=0; requires authenticated expected_node)",
                    declared_file_length=fl, length_verified=(known_L is not None),
                    nodes=base_nodes, folded_hash=folded_hash, start_h=start_h, start_pos=start_pos,
                )
                if known_L is not None:
                    res["file_length"] = fl
                return res
            if not isinstance(exp_node, bytes) or len(exp_node) != 32:
                return _inv("Context expected_node must be 32 bytes")
            exp_coords = ctx.get("expected_coords")
            if exp_coords is not None and tuple(exp_coords) != (start_h, start_pos):
                return _inv(f"Context expected_coords {exp_coords!r} != ({start_h}, {start_pos})")
            if folded_hash != exp_node:
                return _inv("Folded subtree hash does not match expected_node")
            detail = (
                "Subtree batch verified against expected_node"
                if known_L is not None
                else "Subtree batch verified against expected_node (file_length unauthenticated)"
            )
            res = _ver(detail, declared_file_length=fl, length_verified=(known_L is not None),
                       nodes=base_nodes, folded_hash=folded_hash, start_h=start_h, start_pos=start_pos)
            if known_L is not None:
                res["file_length"] = fl
            return res

        if pt == 1:
            leaf_start = start_pos << start_h
            diff_width = (leaf_start ^ n).bit_length()
            base_steps = (diff_width - 1) - start_h
            if len(sibs) != base_steps:
                return _inv(f"Expected {base_steps} siblings to peak, got {len(sibs)}")
            peaks = ctx.get("peaks")
            if known_L is None or peaks is None:
                res = _pend(
                    "Subtree proof-to-peak structurally valid (requires authenticated known_L and peaks)",
                    declared_file_length=fl, length_verified=(known_L is not None),
                    nodes=base_nodes, folded_hash=folded_hash, start_h=start_h, start_pos=start_pos,
                )
                if known_L is not None:
                    res["file_length"] = fl
                return res
            if not _validate_peaks_list(peaks, popcount(n)):
                return _inv("Context peaks invalid or length mismatch")
            if bag_and_root(known_L, peaks, T_FILE_BAG, T_FILE_ROOT) != fr:
                return _inv("Context peaks do not authenticate against file_root")
            peak_idx = 0 if diff_width == 64 else popcount(n >> diff_width)
            if not verify_mmr_proof(n, fl, start_pos, start_h, folded_hash, sibs, False, peaks[peak_idx], T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT):
                return _inv("Subtree proof to authenticated peak failed")
            return _ver(
                "Subtree batch verified against authenticated peak",
                file_length=fl, declared_file_length=fl, length_verified=True,
                nodes=base_nodes, folded_hash=folded_hash, start_h=start_h, start_pos=start_pos,
            )

        if not verify_mmr_proof(n, fl, start_pos, start_h, folded_hash, sibs, True, fr, T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT):
            return _inv("Subtree proof to file_root failed")
        return _ver(
            "Subtree batch verified against file_root",
            file_length=fl, declared_file_length=fl, length_verified=True,
            nodes=base_nodes, folded_hash=folded_hash, start_h=start_h, start_pos=start_pos,
        )

    if req_op == OP_MANIFEST_REQ:
        mid = expected_request["manifest_id"]
        bo = expected_request["byte_offset"]
        bl = expected_request["byte_length"]
        tl = response["total_length"]
        data = response["data"]
        if bl == 0 or bl > MAX_MANIFEST_CHUNK or tl < 114 or bo >= tl:
            return _inv("Invalid MANIFEST_DATA bounds")
        known_tl = ctx.get("known_total_length")
        if known_tl is not None and tl != known_tl:
            return _inv(f"total_length {tl} != prior {known_tl}")
        auth_tl = ctx.get("authenticated_total_length")
        if auth_tl is not None:
            if not is_uint(auth_tl) or tl != auth_tl:
                return _inv(f"total_length {tl} != authenticated_total_length {auth_tl}")
        expected_len = min(bl, tl - bo)
        if len(data) != expected_len:
            return _inv(f"MANIFEST_DATA chunk length {len(data)} != expected {expected_len}")

        max_tl = ctx.get("max_total_length", 256 * 1024 * 1024)
        over_limit = tl > max_tl

        if bo == 0 and len(data) == tl and not over_limit:
            try:
                header_len, hdr = verify_manifest_digest(data, mid)
            except QueryError as exc:
                return _inv(str(exc))
            exp_sr = ctx.get("expected_struct_root")
            if exp_sr is not None and hdr["struct_root"] != exp_sr:
                return _inv("Mounted child struct_root mismatch")
            core = ctx.get("core") or locate_core_module(ctx.get("arbiv_repo"))
            if core is None:
                return _pend(
                    "manifest_id digest matched; Core Layer 1 validation not performed (Core validator unavailable)",
                    manifest_bytes=data, total_length=tl,
                    **_manifest_evidence(
                        header_verified=True, body_verified=True, local_validated=False,
                        length_verified=True, header_len=header_len, hdr=hdr,
                    ),
                )
            try:
                info = core.validate_manifest_local(data)
            except core.ArbivLimitError as exc:
                return _pend(
                    f"manifest_id digest matched; Core Layer 1 local resource limit reached: {exc}",
                    manifest_bytes=data, limit_exceeded=True, total_length=tl,
                    **_manifest_evidence(
                        header_verified=True, body_verified=True, local_validated=False,
                        length_verified=True, header_len=header_len, hdr=hdr,
                    ),
                )
            except core.ArbivError as exc:
                return _inv(f"Core Layer 1 manifest validation failed: {exc}")
            return _ver(
                "Complete canonical manifest verified against manifest_id and Core Layer 1",
                manifest_bytes=data, total_length=tl,
                **_manifest_evidence(
                    header_verified=True, body_verified=True, local_validated=True,
                    length_verified=True, header_len=header_len, hdr=hdr,
                ),
            )

        extra = {
            "byte_offset": bo, "data": data, "total_length": tl,
            **_manifest_evidence(length_verified=(auth_tl is not None)),
        }
        if bo == 0:
            try:
                parsed = parse_manifest_header_prefix(data, complete=False, expected_mid=mid)
            except QueryError as exc:
                return _inv(f"Invalid manifest header prefix: {exc}")
            if parsed is not None:
                header_len, hdr = parsed
                if tl < _min_manifest_length(header_len):
                    return _inv(f"total_length {tl} below minimum {_min_manifest_length(header_len)} for {header_len}-byte header")
                if H(u8(T_MANIFEST) + data[:header_len]) != mid:
                    return _inv("Manifest header hash does not match manifest_id")
                exp_sr = ctx.get("expected_struct_root")
                if exp_sr is not None and hdr["struct_root"] != exp_sr:
                    return _inv("Mounted child struct_root mismatch")
                extra.update(_header_evidence(header_len, hdr))
        if over_limit:
            extra["limit_exceeded"] = True
            return _pend(
                f"total_length {tl} exceeds local cap {max_tl}"
                + (" (header authenticated)" if extra["header_verified"] else ""),
                **extra,
            )

        return _pend(
            f"Manifest chunk [{bo}:{bo + len(data)}/{tl}] structurally valid (awaiting complete assembly)",
            **extra,
        )

    if req_op == OP_PROOF_REQ:
        rt = expected_request["root_type"]
        md = expected_request["mode"]
        ek = expected_request["entry_kind"]
        rid = expected_request["root_id"]
        er = expected_request["entry_root"]
        val = expected_request["value"]
        ic = response["item_count"]
        ii = response["item_index"]
        hashes = response["hashes"]

        if rt not in COLLECTION_SCOPES or md > 2 or ic == 0:
            return _inv("Invalid PROOF_DATA parameters or zero item_count")
        if (
            (rt == SCOPE_LOG and rid == EMPTY_LOG_ROOT)
            or (rt == SCOPE_STRUCT and rid == EMPTY_DIR_ROOT)
            or (rt == SCOPE_CONTENT and rid == EMPTY_CONTENT_ROOT)
        ):
            return _inv("Empty-state collection root forbidden")
        known_m = ctx.get("known_m")
        if known_m is not None and ic != known_m:
            return _inv(f"item_count {ic} != authenticated known_m {known_m}")

        tags = _scope_tags(rt)
        if md == 0:
            if ek != 0 or er != b"\x00" * 32 or val != 0 or ii != 0:
                return _inv("Invalid collection peak bootstrap fields")
            if len(hashes) != popcount(ic):
                return _inv(f"Peak count {len(hashes)} != popcount(m)={popcount(ic)}")
            if bag_and_root(ic, hashes, tags[1], tags[2]) != rid:
                return _inv("Collection peak bootstrap failed root verification")
            return _ver("Collection peak bootstrap verified", item_count=ic, peaks=list(hashes))

        if ii >= ic:
            return _inv("item_index out of range")
        if rt == SCOPE_STRUCT:
            if ek not in (STRUCT_KIND_FILE, STRUCT_KIND_DIR) or val != 0:
                return _inv("Invalid scope 3 structural proof entry")
            leaf = H(u8(T_DIR_LEAF) + u8(ek) + er)
        elif rt == SCOPE_CONTENT:
            if ek != 1 or ((er == EMPTY_FILE_ROOT) != (val == 0)):
                return _inv("Invalid scope 4 content proof entry")
            leaf = H(u8(T_CONT_LEAF) + er + u64_be(val))
        else:
            if ek > 1:
                return _inv("Invalid scope 2 log op")
            if ek == 1 and ((er == EMPTY_FILE_ROOT) != (val == 0)):
                return _inv("Invalid scope 2 log add entry")
            if ek == 0 and val >= ii:
                return _inv("Tombstone target_index must be < item_index")
            leaf = H(u8(T_LOG_LEAF) + u8(ek) + er + u64_be(val))

        if md == 1:
            diff_width = (ii ^ ic).bit_length()
            base_steps = diff_width - 1
            if len(hashes) != base_steps:
                return _inv(f"Expected {base_steps} siblings to peak, got {len(hashes)}")
            peaks = ctx.get("peaks")
            if known_m is None or peaks is None:
                return _pend("Collection proof-to-peak structurally valid (requires authenticated known_m and peaks)", item_count=ic, item_index=ii)
            if not _validate_peaks_list(peaks, popcount(ic)):
                return _inv("Context peaks invalid or length mismatch")
            if bag_and_root(known_m, peaks, tags[1], tags[2]) != rid:
                return _inv("Context peaks do not authenticate against root_id")
            peak_idx = 0 if diff_width == 64 else popcount(ic >> diff_width)
            if not verify_mmr_proof(ic, ic, ii, 0, leaf, hashes, False, peaks[peak_idx], *tags):
                return _inv("Collection proof to authenticated peak failed")
            return _ver("Collection proof verified against authenticated peak", item_count=ic, item_index=ii)

        if not verify_mmr_proof(ic, ic, ii, 0, leaf, hashes, True, rid, *tags):
            return _inv("Collection proof to root failed")
        return _ver("Collection inclusion proof verified against root", item_count=ic, item_index=ii)

    if req_op == OP_LIST_REQ:
        rt = expected_request["root_type"]
        rid = expected_request["root_id"]
        si = expected_request["start_index"]
        cnt = expected_request["count"]
        pt = expected_request.get("proof_to", 0)
        ic = response["item_count"]
        entries = response["entries"]
        sibs = response.get("siblings", [])

        if rt not in COLLECTION_SCOPES or pt > 2 or cnt == 0 or cnt > MAX_LIST_COUNT or ic == 0 or si >= ic:
            return _inv("Invalid LIST_DATA parameters or bounds")
        if (
            (rt == SCOPE_LOG and rid == EMPTY_LOG_ROOT)
            or (rt == SCOPE_STRUCT and rid == EMPTY_DIR_ROOT)
            or (rt == SCOPE_CONTENT and rid == EMPTY_CONTENT_ROOT)
        ):
            return _inv("Empty-state collection root forbidden")
        known_m = ctx.get("known_m")
        if known_m is not None and ic != known_m:
            return _inv(f"item_count {ic} != prior {known_m}")
        if pt == 0:
            if sibs:
                return _inv("Unexpected proof siblings when proof_to == 0")
            expected_len = min(cnt, ic - si)
            if len(entries) != expected_len:
                return _inv(f"LIST_DATA entry count {len(entries)} != expected {expected_len}")
        else:
            if not is_pow2(cnt) or (si & (cnt - 1)) != 0:
                return _inv("Proof-bearing LIST_DATA requires aligned power-of-two count")
            if cnt > ic - si:
                return _inv("Proof-bearing LIST_DATA batch exceeds item_count")
            if len(entries) != cnt:
                return _inv(f"Proof-bearing LIST_DATA entry count {len(entries)} != count {cnt}")

        seen_lengths = {}
        prev_fr = None
        prev_desc = None
        for i, e in enumerate(entries):
            j = si + i
            if rt == SCOPE_STRUCT:
                ek = e.get("kind")
                er = e.get("child_root")
                if ek not in (STRUCT_KIND_FILE, STRUCT_KIND_DIR) or not isinstance(er, bytes) or len(er) != 32:
                    return _inv(f"Invalid scope 3 structural list entry at index {j}")
                desc = (ek, er)
                if prev_desc is not None and not (prev_desc < desc):
                    return _inv(f"Scope 3 structural entries not strictly ascending at index {j}")
                prev_desc = desc
            elif rt == SCOPE_CONTENT:
                eop, fr, val = e["op"], e["file_root"], e["value"]
                if eop != 1 or ((fr == EMPTY_FILE_ROOT) != (val == 0)):
                    return _inv(f"Invalid scope 4 content list entry at index {j}")
                if prev_fr is not None and not (prev_fr < fr):
                    return _inv(f"Scope 4 content list entries not strictly ascending at index {j}")
                prev_fr = fr
            else:
                eop, fr, val = e["op"], e["file_root"], e["value"]
                if eop == 1:
                    if (fr == EMPTY_FILE_ROOT) != (val == 0):
                        return _inv(f"Invalid scope 2 log add entry at index {j}")
                    if fr in seen_lengths and seen_lengths[fr] != val:
                        return _inv(f"Conflicting length for repeated file_root at index {j}")
                    seen_lengths[fr] = val
                elif eop == 0:
                    if val >= j:
                        return _inv(f"Tombstone target_index {val} >= index {j}")
                else:
                    return _inv(f"Invalid scope 2 log op {eop} at index {j}")

        tags = _scope_tags(rt)
        is_complete = (si == 0 and len(entries) == ic)
        if is_complete and rt == SCOPE_LOG and not _validate_full_log_semantics(entries):
            return _inv("Complete scope 2 log list failed tombstone/length semantics")
        prior_m = ctx.get("prior_m")
        prior_peaks = ctx.get("prior_peaks")
        is_single_tail = (
            rt == SCOPE_LOG
            and prior_m is not None
            and prior_peaks is not None
            and si == prior_m
            and si + len(entries) == ic
        )

        # Authenticated collection page (proof_to == 1 or 2)
        if pt > 0:
            leaves = [_list_entry_leaf(rt, e) for e in entries]
            start_h = cnt.bit_length() - 1
            start_pos = si >> start_h
            folded = mmr_peaks(leaves, tags[0], start_h=0)
            if len(folded) != 1 or folded[0][0] != start_h:
                return _inv("Internal LIST_DATA page folding error")
            folded_hash = folded[0][1]

            tail_peaks = None
            if pt == 1:
                leaf_start = start_pos << start_h
                diff_width = (leaf_start ^ ic).bit_length()
                base_steps = (diff_width - 1) - start_h
                if len(sibs) != base_steps:
                    return _inv(f"Expected {base_steps} siblings to peak, got {len(sibs)}")
                if is_single_tail:
                    ok_t, tail_peaks, err_t = _check_single_log_tail(rid, ic, entries, ctx)
                    if not ok_t:
                        return _inv(err_t)
                    auth_peaks = tail_peaks
                else:
                    peaks = ctx.get("peaks")
                    if known_m is None or peaks is None:
                        return _pend(
                            f"Collection page [{si}:{si + cnt}/{ic}] proof-to-peak structurally valid "
                            "(requires authenticated known_m and peaks)",
                            item_count=ic, start_index=si, entries=entries, folded_hash=folded_hash,
                            page_verified=False, complete_collection=False,
                        )
                    if not _validate_peaks_list(peaks, popcount(ic)):
                        return _inv("Context peaks invalid or length mismatch")
                    if bag_and_root(known_m, peaks, tags[1], tags[2]) != rid:
                        return _inv("Context peaks do not authenticate against root_id")
                    auth_peaks = peaks
                peak_idx = 0 if diff_width == 64 else popcount(ic >> diff_width)
                if not verify_mmr_proof(ic, ic, start_pos, start_h, folded_hash, sibs, False, auth_peaks[peak_idx], *tags):
                    return _inv("Collection page proof to authenticated peak failed")
            else:
                if not verify_mmr_proof(ic, ic, start_pos, start_h, folded_hash, sibs, True, rid, *tags):
                    return _inv("Collection page proof to root failed")
                if is_single_tail:
                    ok_t, tail_peaks, err_t = _check_single_log_tail(rid, ic, entries, ctx)
                    if not ok_t:
                        return _inv(err_t)

            extra = {
                "item_count": ic, "start_index": si, "entries": entries,
                "folded_hash": folded_hash, "start_h": start_h, "start_pos": start_pos,
                "page_verified": True, "complete_collection": is_complete,
            }
            if rt == SCOPE_LOG:
                if is_complete:
                    ok_c, cont_v, same_snap, err_c = _check_complete_log_continuity(entries, ctx)
                    if not ok_c:
                        return _inv(err_c)
                    extra["continuity_verified"] = cont_v
                    extra["tombstones_checked"] = True
                    if is_single_tail:
                        extra["prior_m"] = prior_m
                        extra["peaks"] = tail_peaks
                        extra["tail_semantics_checked"] = True
                    if same_snap:
                        extra["same_snapshot"] = True
                elif is_single_tail:
                    extra["prior_m"] = prior_m
                    extra["peaks"] = tail_peaks
                    extra["continuity_verified"] = True
                    extra["tail_semantics_checked"] = True
                    extra["tombstones_checked"] = False
                else:
                    extra["continuity_verified"] = False
                    extra["tombstones_checked"] = False
            detail = (
                f"Complete scope {rt} collection page verified"
                if is_complete else
                "Log tail page and continuity verified against log_root (historical tombstones require prior entries)"
                if is_single_tail else
                f"Collection page [{si}:{si + cnt}/{ic}] verified (partial page: establishes index inclusion only, not global validity or completeness)"
            )
            return _ver(detail, **extra)

        # Enumeration-only (proof_to == 0): complete collection returned in one slice
        if si == 0 and len(entries) == ic:
            leaves = [_list_entry_leaf(rt, e) for e in entries]
            peaks = [p[1] for p in mmr_peaks(leaves, tags[0], 0)]
            if bag_and_root(ic, peaks, tags[1], tags[2]) != rid:
                if rt == SCOPE_STRUCT:
                    return _inv("Complete scope 3 structural list failed dir_root verification")
                if rt == SCOPE_CONTENT:
                    return _inv("Complete scope 4 content list failed content_root verification")
                return _inv("Complete scope 2 log list failed log_root verification")
            if rt == SCOPE_STRUCT:
                return _ver("Complete scope 3 structural inventory verified against dir_root",
                            item_count=ic, entries=entries, complete_collection=True)
            if rt == SCOPE_CONTENT:
                return _ver("Complete scope 4 collection verified against content_root",
                            item_count=ic, entries=entries, complete_collection=True)
            if is_single_tail and "peaks" in ctx:
                if not _validate_peaks_list(ctx["peaks"], popcount(ic)) or list(ctx["peaks"]) != peaks:
                    return _inv("Context peaks do not match extended log peaks")
            ok_c, cont_v, same_snap, err_c = _check_complete_log_continuity(entries, ctx)
            if not ok_c:
                return _inv(err_c)
            if cont_v:
                detail = "Complete scope 2 log verified against log_root (tombstones and strict append continuity checked)"
            elif same_snap:
                detail = "Complete scope 2 log verified against log_root (matches prior snapshot; not a strict append extension)"
            else:
                detail = "Complete scope 2 log verified against log_root (tombstones checked; continuity not evaluated)"
            extra = {"continuity_verified": cont_v, "tombstones_checked": True, "complete_collection": True}
            if is_single_tail:
                extra["prior_m"] = prior_m
                extra["peaks"] = peaks
                extra["tail_semantics_checked"] = True
            if same_snap:
                extra["same_snapshot"] = True
            return _ver(detail, item_count=ic, entries=entries, **extra)

        # Scope 2 append-only tail extension from previously authenticated (prior_m, prior_peaks)
        if is_single_tail:
            ok_t, new_peaks, err_t = _check_single_log_tail(rid, ic, entries, ctx)
            if not ok_t:
                return _inv(err_t)
            return _ver(
                "Log tail continuity verified against log_root (historical tombstones require prior entries)",
                item_count=ic, prior_m=prior_m, entries=entries, peaks=new_peaks,
                continuity_verified=True, tail_semantics_checked=True,
                tombstones_checked=False, complete_collection=False,
            )

        return _pend(
            f"Collection slice [{si}:{si + len(entries)}/{ic}] structurally valid (unauthenticated partial slice)",
            item_count=ic, start_index=si, entries=entries,
            continuity_verified=False, tombstones_checked=False, complete_collection=False,
        )

    return _inv("Unhandled request type")


def assemble_and_verify_manifest(manifest_id: bytes, exchanges: list, context: dict = None) -> dict:
    """Assemble multiple (expected_request, MANIFEST_DATA) pairs and verify manifest_id + Core Layer 1."""
    ctx = context or {}
    if not exchanges:
        return _inv("No MANIFEST_DATA exchanges provided")
    max_tl = ctx.get("max_total_length", 256 * 1024 * 1024)
    max_chunks = ctx.get("max_chunks", DEFAULT_MAX_ASSEMBLY_CHUNKS)
    if len(exchanges) > max_chunks:
        return _pend(
            f"Exchange count {len(exchanges)} exceeds local cap {max_chunks}",
            limit_exceeded=True,
            **_manifest_evidence(),
        )
    auth_tl = ctx.get("authenticated_total_length")

    validated = []
    total_len = None
    over_limit = False
    hdr_cap = 0
    hdr_buf = None
    hdr_cov = None
    for item in exchanges:
        if not (isinstance(item, (tuple, list)) and len(item) == 2):
            return _inv("Each exchange must be an (expected_request, response) pair")
        req, resp = item
        if not isinstance(req, dict) or req.get("op") != OP_MANIFEST_REQ or req.get("manifest_id") != manifest_id:
            return _inv("Expected MANIFEST_REQ matching target manifest_id")
        vctx = {**ctx, "max_total_length": max_tl}
        if total_len is not None:
            vctx["known_total_length"] = total_len
        res = verify_response(req, resp, context=vctx)
        if res["status"] == STATUS_INVALID:
            return res
        if res["status"] == STATUS_REJECTED:
            return _inv(f"Cannot assemble rejected chunk: {res['detail']}")
        tl = resp["total_length"]
        if total_len is None:
            total_len = tl
            over_limit = total_len > max_tl
            hdr_cap = min(148, total_len)
            hdr_buf = bytearray(hdr_cap)
            hdr_cov = bytearray(hdr_cap)
        bo = req["byte_offset"]
        data = resp["data"]
        if bo < hdr_cap:
            take = min(len(data), hdr_cap - bo)
            for i in range(take):
                pos = bo + i
                if hdr_cov[pos] and hdr_buf[pos] != data[i]:
                    return _inv(f"Conflicting overlapping byte at offset {pos}")
                hdr_buf[pos] = data[i]
                hdr_cov[pos] = 1
        validated.append((bo, data))

    hdr_ev = _manifest_evidence(length_verified=(auth_tl is not None))
    pfx_len = 0
    while pfx_len < hdr_cap and hdr_cov[pfx_len]:
        pfx_len += 1
    if pfx_len > 0:
        pfx = bytes(hdr_buf[:pfx_len])
        try:
            parsed = parse_manifest_header_prefix(pfx, complete=False, expected_mid=manifest_id)
        except QueryError as exc:
            return _inv(f"Invalid manifest header prefix: {exc}")
        if parsed is not None:
            header_len, hdr = parsed
            if total_len < _min_manifest_length(header_len):
                return _inv(f"total_length {total_len} below minimum {_min_manifest_length(header_len)} for {header_len}-byte header")
            if H(u8(T_MANIFEST) + pfx[:header_len]) != manifest_id:
                return _inv("Manifest header hash does not match manifest_id")
            exp_sr = ctx.get("expected_struct_root")
            if exp_sr is not None and hdr["struct_root"] != exp_sr:
                return _inv("Mounted child struct_root mismatch")
            hdr_ev.update(_header_evidence(header_len, hdr))

    if over_limit:
        return _pend(
            f"total_length {total_len} exceeds local cap {max_tl}"
            + (" (header authenticated)" if hdr_ev["header_verified"] else ""),
            total_length=total_len, limit_exceeded=True, **hdr_ev,
        )

    buf = bytearray(total_len)
    covered = bytearray(total_len)
    for bo, data in validated:
        for i, b in enumerate(data):
            pos = bo + i
            if covered[pos] and buf[pos] != b:
                return _inv(f"Conflicting overlapping byte at offset {pos}")
            buf[pos] = b
            covered[pos] = 1

    if not all(covered):
        return _pend(
            "Incomplete manifest assembly",
            received=sum(covered), total_length=total_len, **hdr_ev,
        )

    raw = bytes(buf)
    try:
        header_len, hdr = verify_manifest_digest(raw, manifest_id)
    except QueryError as exc:
        return _inv(str(exc))
    exp_sr = ctx.get("expected_struct_root")
    if exp_sr is not None and hdr["struct_root"] != exp_sr:
        return _inv("Mounted child struct_root mismatch")
    core = ctx.get("core") or locate_core_module(ctx.get("arbiv_repo"))
    if core is None:
        return _pend(
            "manifest_id digest matched; Core Layer 1 validation not performed (Core validator unavailable)",
            manifest_bytes=raw, total_length=total_len,
            **_manifest_evidence(
                header_verified=True, body_verified=True, local_validated=False,
                length_verified=True, header_len=header_len, hdr=hdr,
            ),
        )
    try:
        info = core.validate_manifest_local(raw)
    except core.ArbivLimitError as exc:
        return _pend(
            f"manifest_id digest matched; Core Layer 1 local resource limit reached: {exc}",
            manifest_bytes=raw, limit_exceeded=True, total_length=total_len,
            **_manifest_evidence(
                header_verified=True, body_verified=True, local_validated=False,
                length_verified=True, header_len=header_len, hdr=hdr,
            ),
        )
    except core.ArbivError as exc:
        return _inv(f"Core Layer 1 manifest validation failed: {exc}")
    return _ver(
        "Assembled canonical manifest verified against manifest_id and Core Layer 1",
        manifest_bytes=raw, total_length=total_len,
        **_manifest_evidence(
            header_verified=True, body_verified=True, local_validated=True,
            length_verified=True, header_len=header_len, hdr=hdr,
        ),
    )


def verify_assembled_list(root_type: int, root_id: bytes, exchanges: list, context: dict = None) -> dict:
    """Assemble multiple (expected_request, LIST_DATA) pairs covering [0, item_count) and verify against root_id."""
    ctx = context or {}
    if not exchanges or root_type not in COLLECTION_SCOPES:
        return _inv("Invalid LIST_DATA assembly input")
    max_items = ctx.get("max_item_count", DEFAULT_MAX_LIST_ITEMS)
    max_chunks = ctx.get("max_chunks", DEFAULT_MAX_ASSEMBLY_CHUNKS)
    if len(exchanges) > max_chunks:
        return _pend(f"Exchange count {len(exchanges)} exceeds local cap {max_chunks}", limit_exceeded=True)
    caller_known_m = ctx.get("known_m")
    if caller_known_m is not None and not is_uint(caller_known_m):
        return _inv("Context known_m must be an unsigned integer")

    ic = None
    slots = {}  # sparse dict: index -> entry (never allocates O(claimed_item_count))
    deferred_p1 = []
    for item in exchanges:
        if not (isinstance(item, (tuple, list)) and len(item) == 2):
            return _inv("Each exchange must be an (expected_request, response) pair")
        req, resp = item
        if (
            not isinstance(req, dict)
            or req.get("op") != OP_LIST_REQ
            or req.get("root_type") != root_type
            or req.get("root_id") != root_id
        ):
            return _inv("Expected LIST_REQ matching target root_type and root_id")
        vctx = {}
        if caller_known_m is not None:
            vctx["known_m"] = caller_known_m
            if "peaks" in ctx:
                vctx["peaks"] = ctx["peaks"]
        res = verify_response(req, resp, context=vctx)
        if res["status"] == STATUS_INVALID:
            return res
        if res["status"] == STATUS_REJECTED:
            return _inv(f"Cannot assemble rejected chunk: {res['detail']}")
        chunk_ic = resp["item_count"]
        if chunk_ic > max_items:
            return _pend(f"item_count {chunk_ic} exceeds local cap {max_items}", limit_exceeded=True, item_count=chunk_ic)
        if ic is None:
            ic = chunk_ic
        elif chunk_ic != ic:
            return _inv(f"item_count {chunk_ic} != prior {ic}")
        if req.get("proof_to", 0) == 1 and res["status"] == STATUS_PENDING:
            deferred_p1.append((req, resp))
        si = req["start_index"]
        for i, e in enumerate(resp["entries"]):
            j = si + i
            if j in slots and slots[j] != e:
                return _inv(f"Conflicting overlapping ListEntry at index {j}")
            slots[j] = e

    if len(slots) < ic:
        return _pend("Incomplete collection list assembly", received=len(slots), item_count=ic)

    ordered = [slots[j] for j in range(ic)]

    def _verify_deferred_p1(auth_peaks: list):
        if "peaks" in ctx:
            if not _validate_peaks_list(ctx["peaks"], popcount(ic)) or list(ctx["peaks"]) != auth_peaks:
                return _inv("Context peaks do not match reconstructed collection peaks")
        for d_req, d_resp in deferred_p1:
            d_res = verify_response(d_req, d_resp, context={"known_m": ic, "peaks": auth_peaks})
            if d_res["status"] != STATUS_VERIFIED:
                return _inv(f"Deferred proof_to=1 page failed verification against reconstructed peaks: {d_res['detail']}")
        return None

    if root_type == SCOPE_STRUCT:
        prev_desc = None
        for j, e in enumerate(ordered):
            if e["kind"] not in (STRUCT_KIND_FILE, STRUCT_KIND_DIR):
                return _inv(f"Invalid scope 3 structural entry at index {j}")
            desc = (e["kind"], e["child_root"])
            if prev_desc is not None and not (prev_desc < desc):
                return _inv(f"Cross-chunk scope 3 ordering violation at index {j}")
            prev_desc = desc
        leaves = [_list_entry_leaf(SCOPE_STRUCT, e) for e in ordered]
        peaks = [p[1] for p in mmr_peaks(leaves, T_DIR_NODE, 0)]
        if bag_and_root(ic, peaks, T_DIR_BAG, T_DIR_ROOT) != root_id:
            return _inv("Assembled scope 3 structural inventory failed dir_root verification")
        err_p1 = _verify_deferred_p1(peaks)
        if err_p1 is not None:
            return err_p1
        return _ver("Assembled scope 3 structural inventory verified against dir_root",
                    item_count=ic, entries=ordered, complete_collection=True)
    elif root_type == SCOPE_CONTENT:
        prev_fr = None
        for j, e in enumerate(ordered):
            if e["op"] != 1 or ((e["file_root"] == EMPTY_FILE_ROOT) != (e["value"] == 0)):
                return _inv(f"Invalid scope 4 content entry at index {j}")
            if prev_fr is not None and not (prev_fr < e["file_root"]):
                return _inv(f"Cross-chunk scope 4 content ordering violation at index {j}")
            prev_fr = e["file_root"]
        leaves = [H(u8(T_CONT_LEAF) + e["file_root"] + u64_be(e["value"])) for e in ordered]
        peaks = [p[1] for p in mmr_peaks(leaves, T_CONT_NODE, 0)]
        if bag_and_root(ic, peaks, T_CONT_BAG, T_CONT_ROOT) != root_id:
            return _inv("Assembled scope 4 collection failed content_root verification")
        err_p1 = _verify_deferred_p1(peaks)
        if err_p1 is not None:
            return err_p1
        return _ver("Assembled scope 4 collection verified against content_root",
                    item_count=ic, entries=ordered, complete_collection=True)
    else:
        if not _validate_full_log_semantics(ordered):
            return _inv("Assembled scope 2 log failed tombstone/length semantics")
        leaves = [H(u8(T_LOG_LEAF) + u8(e["op"]) + e["file_root"] + u64_be(e["value"])) for e in ordered]
        peaks = [p[1] for p in mmr_peaks(leaves, T_LOG_NODE, 0)]
        if bag_and_root(ic, peaks, T_LOG_BAG, T_LOG_ROOT) != root_id:
            return _inv("Assembled scope 2 log failed log_root verification")
        err_p1 = _verify_deferred_p1(peaks)
        if err_p1 is not None:
            return err_p1
        ok_c, cont_v, same_snap, err_c = _check_complete_log_continuity(ordered, ctx)
        if not ok_c:
            return _inv(err_c)
        if cont_v:
            detail = "Assembled scope 2 log verified against log_root (tombstones and strict append continuity checked)"
        elif same_snap:
            detail = "Assembled scope 2 log verified against log_root (matches prior snapshot; not a strict append extension)"
        else:
            detail = "Assembled scope 2 log verified against log_root (tombstones checked; continuity not evaluated)"
        extra = {"continuity_verified": cont_v, "tombstones_checked": True, "complete_collection": True}
        if same_snap:
            extra["same_snapshot"] = True
        return _ver(detail, item_count=ic, entries=ordered, **extra)


def verify_assembled_log_tail(
    new_log_root: bytes,
    prior_m: int,
    prior_peaks: list,
    exchanges: list,
    context: dict = None,
) -> dict:
    """Assemble one or more (LIST_REQ, LIST_DATA) exchanges covering [prior_m, new_m) and verify log continuity."""
    ctx = context or {}
    if not (isinstance(new_log_root, bytes) and len(new_log_root) == 32) or new_log_root == EMPTY_LOG_ROOT:
        return _inv("Invalid new_log_root")
    if not is_uint(prior_m) or not _validate_peaks_list(prior_peaks, popcount(prior_m)):
        return _inv("Invalid prior_m or prior_peaks context")
    prior_lr = ctx.get("prior_log_root")
    if prior_lr is not None:
        if not (isinstance(prior_lr, bytes) and len(prior_lr) == 32):
            return _inv("Invalid prior_log_root context")
        if bag_and_root(prior_m, prior_peaks, T_LOG_BAG, T_LOG_ROOT) != prior_lr:
            return _inv("prior_peaks do not authenticate against prior_log_root")
    if not exchanges:
        return _inv("No LIST_DATA exchanges provided")
    max_tail = ctx.get("max_tail_items", DEFAULT_MAX_LIST_ITEMS)
    max_chunks = ctx.get("max_chunks", DEFAULT_MAX_ASSEMBLY_CHUNKS)
    if len(exchanges) > max_chunks:
        return _pend(f"Exchange count {len(exchanges)} exceeds local cap {max_chunks}", limit_exceeded=True)
    caller_known_m = ctx.get("known_m")
    if caller_known_m is not None and not is_uint(caller_known_m):
        return _inv("Context known_m must be an unsigned integer")

    ic = None
    slots = {}
    deferred_p1 = []
    for item in exchanges:
        if not (isinstance(item, (tuple, list)) and len(item) == 2):
            return _inv("Each exchange must be an (expected_request, response) pair")
        req, resp = item
        if (
            not isinstance(req, dict)
            or req.get("op") != OP_LIST_REQ
            or req.get("root_type") != SCOPE_LOG
            or req.get("root_id") != new_log_root
        ):
            return _inv("Expected scope 2 LIST_REQ matching new_log_root")
        if req.get("start_index", -1) < prior_m:
            return _inv(f"Tail chunk start_index {req.get('start_index')} precedes prior_m {prior_m}")
        vctx = {}
        if caller_known_m is not None:
            vctx["known_m"] = caller_known_m
            if "peaks" in ctx:
                vctx["peaks"] = ctx["peaks"]
        res = verify_response(req, resp, context=vctx)
        if res["status"] == STATUS_INVALID:
            return res
        if res["status"] == STATUS_REJECTED:
            return _inv(f"Cannot assemble rejected chunk: {res['detail']}")
        chunk_ic = resp["item_count"]
        if chunk_ic <= prior_m:
            return _inv(f"Log item_count {chunk_ic} must exceed prior_m {prior_m} for append tail")
        if chunk_ic - prior_m > max_tail:
            return _pend(
                f"Tail length {chunk_ic - prior_m} exceeds local cap {max_tail}",
                limit_exceeded=True, item_count=chunk_ic, prior_m=prior_m,
            )
        if ic is None:
            ic = chunk_ic
        elif chunk_ic != ic:
            return _inv(f"item_count {chunk_ic} != prior {ic}")
        if req.get("proof_to", 0) == 1 and res["status"] == STATUS_PENDING:
            deferred_p1.append((req, resp))
        si = req["start_index"]
        for i, e in enumerate(resp["entries"]):
            j = si + i
            if j in slots and slots[j] != e:
                return _inv(f"Conflicting overlapping ListEntry at index {j}")
            slots[j] = e

    expected_tail = ic - prior_m
    if len(slots) < expected_tail:
        return _pend(
            "Incomplete log tail assembly",
            received=len(slots), expected=expected_tail, item_count=ic, prior_m=prior_m,
        )

    ordered = [slots[j] for j in range(prior_m, ic)]
    ok_ts, err_ts = _validate_log_tail_semantics(ordered, prior_m)
    if not ok_ts:
        return _inv(err_ts)
    new_peaks = _extend_log_peaks(prior_m, prior_peaks, ordered)
    if bag_and_root(ic, new_peaks, T_LOG_BAG, T_LOG_ROOT) != new_log_root:
        return _inv("Assembled log tail failed log_root verification")

    if "peaks" in ctx:
        if not _validate_peaks_list(ctx["peaks"], popcount(ic)) or list(ctx["peaks"]) != new_peaks:
            return _inv("Context peaks do not match extended log peaks")
    for d_req, d_resp in deferred_p1:
        d_res = verify_response(d_req, d_resp, context={"known_m": ic, "peaks": new_peaks})
        if d_res["status"] != STATUS_VERIFIED:
            return _inv(f"Deferred proof_to=1 page failed verification against extended peaks: {d_res['detail']}")

    complete = (prior_m == 0)
    detail = (
        "Assembled complete scope 2 log verified against log_root (tombstones checked)"
        if complete else
        "Assembled log tail continuity verified against log_root (historical tombstones require prior entries)"
    )
    return _ver(
        detail,
        item_count=ic, prior_m=prior_m, entries=ordered, peaks=new_peaks,
        continuity_verified=True, tail_semantics_checked=True,
        tombstones_checked=complete, complete_collection=complete,
    )


# --- CLI Helpers ---

def _read_bin(path_str: str) -> bytes:
    if path_str == "-":
        data = sys.stdin.buffer.read(MAX_MESSAGE_BYTES + 1)
    else:
        with Path(path_str).open("rb") as f:
            data = f.read(MAX_MESSAGE_BYTES + 1)
    check(len(data) <= MAX_MESSAGE_BYTES, f"Query message exceeds maximum size ({MAX_MESSAGE_BYTES} bytes)")
    return data


def _write_bin(path_str: str, data: bytes, overwrite: bool = False):
    if path_str == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    p = Path(path_str)
    if not overwrite and (p.exists() or p.is_symlink()):
        raise QueryError(f"Output file already exists: {p} (pass --force to overwrite)")
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".arbiv-query.tmp.", dir=str(p.parent))
    tmp_p = Path(tmp)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if not overwrite and (p.exists() or p.is_symlink()):
            raise QueryError(f"Output file already exists: {p} (pass --force to overwrite)")
        os.replace(tmp_p, p)
    except Exception:
        try:
            tmp_p.unlink()
        except OSError:
            pass
        raise


def _hex32(s: str, label: str) -> bytes:
    raw = bytes.fromhex(s)
    check(len(raw) == 32, f"{label} must be 32 bytes (64 hex chars)")
    return raw


def cmd_request(args):
    kind = args.kind
    if kind == "hash":
        msg = {
            "version": QUERY_VERSION, "op": OP_HASH_REQ, "hash_suite": HASH_SUITE,
            "file_root": _hex32(args.file_root, "--file-root"),
            "base_layer": args.base_layer, "index": args.index, "count": args.count, "proof_to": args.proof_to,
        }
    elif kind == "manifest":
        msg = {
            "version": QUERY_VERSION, "op": OP_MANIFEST_REQ, "hash_suite": HASH_SUITE,
            "manifest_id": _hex32(args.manifest_id, "--manifest-id"),
            "byte_offset": args.offset, "byte_length": args.length,
        }
    elif kind == "proof":
        er = _hex32(args.entry_root, "--entry-root") if args.entry_root else b"\x00" * 32
        entry_kind = (0 if args.mode == 0 else 1) if args.entry_kind is None else args.entry_kind
        msg = {
            "version": QUERY_VERSION, "op": OP_PROOF_REQ, "hash_suite": HASH_SUITE,
            "root_type": args.root_type, "mode": args.mode, "entry_kind": entry_kind,
            "root_id": _hex32(args.root_id, "--root-id"), "entry_root": er, "value": args.value,
        }
    elif kind == "list":
        msg = {
            "version": QUERY_VERSION, "op": OP_LIST_REQ, "hash_suite": HASH_SUITE,
            "root_type": args.root_type, "root_id": _hex32(args.root_id, "--root-id"),
            "start_index": args.start_index, "count": args.count, "proof_to": args.proof_to,
        }
    else:
        raise QueryError(f"Unknown request kind: {kind}")
    raw = encode_message(msg)
    _write_bin(args.output, raw, overwrite=args.force)
    if args.output != "-":
        print(f"Wrote {OP_NAMES[msg['op']]} ({len(raw)} bytes) -> {args.output}", file=sys.stderr)
    return EXIT_OK


def cmd_respond(args):
    prov = ArchiveProvider.from_arbiv(
        Path(args.arbiv),
        payload_dir=Path(args.payload_dir) if args.payload_dir else None,
        arbiv_repo=args.arbiv_repo,
        include_historical_files=bool(getattr(args, "include_historical_files", False)),
    )
    req = decode_message(_read_bin(args.input))
    resp = respond(req, prov)
    raw = encode_message(resp)
    _write_bin(args.output, raw, overwrite=args.force)
    if args.output != "-":
        print(f"Wrote {OP_NAMES[resp['op']]} ({len(raw)} bytes) -> {args.output}", file=sys.stderr)
    return EXIT_OK


def cmd_verify(args):
    req = decode_message(_read_bin(args.request))
    resp = decode_message(_read_bin(args.response))
    ctx = {"arbiv_repo": args.arbiv_repo}
    if args.known_length is not None:
        ctx["known_L"] = args.known_length
    if args.known_count is not None:
        ctx["known_m"] = args.known_count
    if args.peak:
        ctx["peaks"] = [_hex32(p, "--peak") for p in args.peak]
    if args.expected_node:
        ctx["expected_node"] = _hex32(args.expected_node, "--expected-node")
    res = verify_response(req, resp, context=ctx)
    print(f"status: {res['status']}")
    print(f"detail: {res['detail']}")
    if res["status"] == STATUS_VERIFIED:
        return EXIT_OK
    if res["status"] == STATUS_PENDING:
        return EXIT_PENDING
    if res["status"] == STATUS_REJECTED:
        return EXIT_REJECTED
    return EXIT_ERR


def cmd_inspect(args):
    raw = _read_bin(args.input)
    msg = decode_message(raw)
    out = {
        "bytes": len(raw),
        "version": msg["version"],
        "op": f"0x{msg['op']:02x} ({OP_NAMES[msg['op']]})",
        "hash_suite": msg["hash_suite"],
    }
    for k, v in msg.items():
        if k in ("version", "op", "hash_suite"):
            continue
        if isinstance(v, bytes):
            out[k] = v.hex() if len(v) <= 64 else f"<{len(v)} bytes>"
        elif isinstance(v, list) and v and isinstance(v[0], bytes):
            out[k] = [x.hex() for x in v]
        elif isinstance(v, list) and v and isinstance(v[0], dict):
            if "kind" in v[0]:
                out[k] = [{"kind": e["kind"], "child_root": e["child_root"].hex()} for e in v]
            else:
                out[k] = [{"op": e["op"], "file_root": e["file_root"].hex(), "value": e["value"]} for e in v]
        else:
            out[k] = v
    print(json.dumps(out, indent=2))
    return EXIT_OK


def cmd_selftest(args):
    vec_path = (
        Path(args.vectors)
        if args.vectors
        else Path(__file__).resolve().parent.parent / "test" / "query_vectors.json"
    )
    check(vec_path.is_file(), f"Missing canonical vector file: {vec_path}")
    v = json.loads(vec_path.read_text(encoding="utf-8"))
    check(v["spec_version"] == "1.0.0" and v["query_version"] == QUERY_VERSION, "Vector version mismatch")

    core = locate_core_module(args.arbiv_repo)
    check(core is not None, "Core reference arbiv.py required for selftest")

    # 1. Round-trip decode/encode all committed vector messages
    seen_ops = set()
    for name, hex_msg in v["messages"].items():
        raw = bytes.fromhex(hex_msg)
        dec = decode_message(raw)
        check(encode_message(dec) == raw, f"Codec round-trip mismatch for {name}")
        seen_ops.add(dec["op"])
    check(seen_ops == ALL_OPS, f"Vectors did not cover all 12 opcodes: {seen_ops!r}")

    # Verify committed request/response vector pairs cryptographically
    pairs = [
        ("hash_req_n11_peaks_hex", "hash_data_n11_peaks_hex", STATUS_VERIFIED),
        ("hash_req_n11_subtree_hex", "hash_data_n11_subtree_hex", STATUS_VERIFIED),
        ("hash_req_n11_peaks_hex", "hash_reject_n11_hex", STATUS_REJECTED),
        ("manifest_req_set_hex", "manifest_data_set_hex", STATUS_VERIFIED),
        ("manifest_req_child_hex", "manifest_data_child_hex", STATUS_VERIFIED),
        ("manifest_req_child_hex", "manifest_reject_child_hex", STATUS_REJECTED),
        ("proof_req_scope4_add_hex", "proof_data_scope4_add_hex", STATUS_VERIFIED),
        ("proof_req_scope2_del_hex", "proof_data_scope2_del_hex", STATUS_VERIFIED),
        ("proof_req_scope2_del_hex", "proof_reject_scope2_del_hex", STATUS_REJECTED),
        ("proof_req_scope3_peaks_hex", "proof_data_scope3_peaks_hex", STATUS_VERIFIED),
        ("proof_req_scope3_dir_hex", "proof_data_scope3_dir_hex", STATUS_VERIFIED),
        ("proof_req_scope3_empty_file_hex", "proof_data_scope3_empty_file_hex", STATUS_VERIFIED),
        ("proof_req_scope3_bad_value_hex", "proof_reject_scope3_bad_value_hex", STATUS_REJECTED),
        ("list_req_scope4_full_hex", "list_data_scope4_full_hex", STATUS_VERIFIED),
        ("list_req_scope4_page_hex", "list_data_scope4_page_hex", STATUS_VERIFIED),
        ("list_req_scope3_full_hex", "list_data_scope3_full_hex", STATUS_VERIFIED),
        ("list_req_scope3_page_hex", "list_data_scope3_page_hex", STATUS_VERIFIED),
        ("list_req_scope3_singleton_hex", "list_data_scope3_singleton_hex", STATUS_VERIFIED),
        ("list_req_scope3_unaligned_hex", "list_reject_scope3_unaligned_hex", STATUS_REJECTED),
        ("list_req_scope3_empty_hex", "list_reject_scope3_empty_hex", STATUS_REJECTED),
        ("list_req_scope2_tail_hex", "list_data_scope2_tail_hex", STATUS_PENDING),
        ("list_req_scope2_tail_hex", "list_reject_scope2_tail_hex", STATUS_REJECTED),
        ("list_req_scope2_page_hex", "list_data_scope2_page_hex", STATUS_VERIFIED),
        ("hash_req_bad_suite_hex", "hash_reject_bad_suite_hex", STATUS_REJECTED),
    ]
    for rk, dk, exp_status in pairs:
        req = decode_message(bytes.fromhex(v["messages"][rk]))
        resp = decode_message(bytes.fromhex(v["messages"][dk]))
        res = verify_response(req, resp, context={"core": core})
        check(res["status"] == exp_status, f"Pair ({rk}, {dk}) got {res['status']}, expected {exp_status}: {res}")

    # Scope 2 tail extension vector with verified prior m1=3 peaks -> VERIFIED (continuity only)
    req_tail = decode_message(bytes.fromhex(v["messages"]["list_req_scope2_tail_hex"]))
    resp_tail = decode_message(bytes.fromhex(v["messages"]["list_data_scope2_tail_hex"]))
    prior_peaks = [bytes.fromhex(p) for p in v["inputs"]["log_m1_peaks"]]
    res_ext = verify_response(req_tail, resp_tail, context={"prior_m": 3, "prior_peaks": prior_peaks})
    check(res_ext["status"] == STATUS_VERIFIED and res_ext["continuity_verified"] and not res_ext["tombstones_checked"],
          f"Log tail accumulator verification failed: {res_ext}")

    # 2. Live offline responder + verifier tests across partial and full provider modes
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        src = tdir / "src"
        (src / "sub").mkdir(parents=True)
        # 11-leaf file (n=11) + small file
        data_n11 = b"".join(bytes([i & 0xFF]) * (17 if i == 10 else B) for i in range(11))
        (src / "big.bin").write_bytes(data_n11)
        (src / "sub" / "hello.txt").write_bytes(b"hello-query")
        # Held-but-unauthorized file sitting in payload_dir (not part of any authorized manifest)
        unauth_data = b"secret-not-in-archive"
        (src / "unauth.bin").write_bytes(unauth_data)
        _, _, fr_unauth, _, _ = core.hash_file_stream(src / "unauth.bin")

        child_arbiv = tdir / "child.arbiv"
        parent_arbiv = tdir / "parent.arbiv"
        core.cmd_create(argparse.Namespace(
            dir=str(src / "sub"), output=str(child_arbiv), mode="set", name="child",
            parent=None, mount=None, bundle_mounts=False, cache_layer=None,
            include_content_root=False, peer=None, tracker=None,
        ))
        # Create parent from a clean staging view containing only big.bin + mounted sub/
        stage = tdir / "stage"
        (stage / "sub").mkdir(parents=True)
        (stage / "big.bin").write_bytes(data_n11)
        core.cmd_create(argparse.Namespace(
            dir=str(stage), output=str(parent_arbiv), mode="set", name="parent",
            parent=None, mount=[f"sub={child_arbiv}"], bundle_mounts=True, cache_layer=2,
            include_content_root=False, peer=None, tracker=None,
        ))
        _, _, par_info, par_bundled = core.load_arbiv_file(parent_arbiv)
        _, _, ch_info, _ = core.load_arbiv_file(child_arbiv)
        fr_big = par_info["live_files"][0]["file_root"]

        # Metadata + hash_cache only provider (NO payload_dir): answers peak bootstrap + layer >= 2, rejects layer 0
        prov_meta = ArchiveProvider.from_arbiv(parent_arbiv, payload_dir=None, arbiv_repo=args.arbiv_repo)
        req_pk = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": fr_big, "base_layer": 0, "index": 0, "count": 0, "proof_to": 0}
        res_pk = verify_response(req_pk, respond(req_pk, prov_meta))
        check(
            res_pk["status"] == STATUS_VERIFIED and res_pk["file_length"] == len(data_n11)
            and res_pk["declared_file_length"] == len(data_n11) and res_pk["length_verified"] is True,
            "hash_cache peak bootstrap failed",
        )

        req_l2 = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": fr_big, "base_layer": 2, "index": 0, "count": 2, "proof_to": 2}
        res_l2 = verify_response(req_l2, respond(req_l2, prov_meta))
        check(res_l2["status"] == STATUS_VERIFIED, f"hash_cache layer-2 subtree proof failed: {res_l2}")

        req_l0 = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": fr_big, "base_layer": 0, "index": 4, "count": 4, "proof_to": 2}
        resp_l0_meta = respond(req_l0, prov_meta)
        check(resp_l0_meta["op"] == OP_HASH_REJECT and resp_l0_meta["reason"] == REASON_UNAVAILABLE,
              "Expected UNAVAILABLE below cache layer without payload_dir")

        # Q6: Out-of-bounds subtree request must reject INVALID without loading/caching full file layers
        prov_oob = ArchiveProvider.from_arbiv(parent_arbiv, payload_dir=src, arbiv_repo=args.arbiv_repo)
        req_oob = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": fr_big,
                   "base_layer": 0, "index": 16, "count": 1, "proof_to": 2}
        resp_oob = respond(req_oob, prov_oob)
        check(resp_oob["op"] == OP_HASH_REJECT and resp_oob["reason"] == REASON_INVALID,
              "Expected INVALID on out-of-bounds subtree request")
        check(fr_big not in prov_oob.file_layers, "Out-of-bounds HASH_REQ triggered unnecessary payload hashing")

        # Full provider with payload_dir answers layer 0, proof_to=1 (with peaks -> VERIFIED, without -> PENDING), proof_to=0
        prov_full = ArchiveProvider.from_arbiv(parent_arbiv, payload_dir=src, arbiv_repo=args.arbiv_repo)
        resp_l0 = respond(req_l0, prov_full)
        res_l0 = verify_response(req_l0, resp_l0)
        check(res_l0["status"] == STATUS_VERIFIED and res_l0["length_verified"], "Full provider layer-0 subtree proof failed")
        check(res_l0["nodes"][0] == H(data_n11[4 * B:5 * B]), "Layer-0 HASH_DATA did not return raw primitive SHA-256 block digest")

        # Singleton height-0 mountain peak (index 10 of n=11): returns primitive digest in nodes[0], verifies against height-0 Arbiv peak
        req_pk10 = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": fr_big,
                    "base_layer": 0, "index": 10, "count": 1, "proof_to": 1}
        resp_pk10 = respond(req_pk10, prov_full)
        res_pk10 = verify_response(req_pk10, resp_pk10, context={"known_L": len(data_n11), "peaks": res_pk["peaks"]})
        check(res_pk10["status"] == STATUS_VERIFIED and res_pk10["nodes"] == [H(data_n11[10 * B:])],
              f"Singleton height-0 peak primitive digest verification failed: {res_pk10}")
        bad_tagged_pk10 = {**resp_pk10, "nodes": [H(u8(T_FILE_LEAF) + resp_pk10["nodes"][0])]}
        check(verify_response(req_pk10, bad_tagged_pk10, context={"known_L": len(data_n11), "peaks": res_pk["peaks"]})["status"] == STATUS_INVALID,
              "Layer-0 HASH_DATA accepted tagged leaf instead of primitive digest")

        req_p1 = {**req_l0, "proof_to": 1}
        resp_p1 = respond(req_p1, prov_full)
        r_p1_pend = verify_response(req_p1, resp_p1)
        check(
            r_p1_pend["status"] == STATUS_PENDING and r_p1_pend["length_verified"] is False
            and r_p1_pend["declared_file_length"] == len(data_n11) and "file_length" not in r_p1_pend,
            f"proof_to=1 without context should be PENDING with unauthenticated declared_file_length: {r_p1_pend}",
        )
        # R4: proof_to=1 with authenticated known_L (without peaks) is PENDING with length_verified=True
        r_p1_knownL = verify_response(req_p1, resp_p1, context={"known_L": len(data_n11)})
        check(
            r_p1_knownL["status"] == STATUS_PENDING and r_p1_knownL["length_verified"] is True
            and r_p1_knownL["file_length"] == len(data_n11),
            f"R4 proof_to=1 with known_L misreported length_verified: {r_p1_knownL}",
        )
        check(verify_response(req_p1, resp_p1, context={"known_L": len(data_n11), "peaks": res_pk["peaks"]})["status"] == STATUS_VERIFIED,
              "proof_to=1 with peak context should be VERIFIED")
        # Q5: Wrong peaks for a different file_root must fail commitment binding check
        check(
            verify_response(req_p1, resp_p1, context={"known_L": len(data_n11), "peaks": [b"\x00" * 32] * len(res_pk["peaks"])})["status"] == STATUS_INVALID,
            "Unbound context peaks were accepted in proof_to=1",
        )

        # Q5: proof_to=0 verified against the independently authenticated folded_hash from proof_to=2
        req_p0 = {**req_l0, "proof_to": 0}
        resp_p0 = respond(req_p0, prov_full)
        r_p0_pend = verify_response(req_p0, resp_p0)
        check(r_p0_pend["status"] == STATUS_PENDING, "proof_to=0 without expected_node should be PENDING")
        r_p0_ver = verify_response(
            req_p0, resp_p0,
            context={"expected_node": res_l0["folded_hash"], "expected_coords": (res_l0["start_h"], res_l0["start_pos"])},
        )
        check(
            r_p0_ver["status"] == STATUS_VERIFIED and not r_p0_ver["length_verified"] and "file_length" not in r_p0_ver,
            f"proof_to=0 verification or unauthenticated length handling failed: {r_p0_ver}",
        )

        # Unauthorized file_root returns UNAVAILABLE (reason=1), never INVALID
        req_unauth = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": b"\x99" * 32, "base_layer": 0, "index": 0, "count": 1, "proof_to": 2}
        resp_unauth = respond(req_unauth, prov_full)
        check(resp_unauth["op"] == OP_HASH_REJECT and resp_unauth["reason"] == REASON_UNAVAILABLE,
              "Unauthorized file_root must return UNAVAILABLE")
        # Object-independent start_h >= 64 check must reject INVALID before authorization
        req_h64 = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": b"\x99" * 32,
                   "base_layer": 63, "index": 0, "count": 2, "proof_to": 2}
        resp_h64 = respond(req_h64, prov_full)
        check(resp_h64["op"] == OP_HASH_REJECT and resp_h64["reason"] == REASON_INVALID,
              "Expected object-independent INVALID for base_layer + log2(count) >= 64")
        req_tiny_m = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": ch_info["manifest_id"], "byte_offset": 10, "byte_length": 10}
        check(verify_response(req_tiny_m, {**req_tiny_m, "op": OP_MANIFEST_DATA, "total_length": 113, "data": b"x" * 10})["status"] == STATUS_INVALID,
              "Partial MANIFEST_DATA with total_length < 114 was not rejected immediately")
        # F1: 77-byte mounted-set header requires total_length >= 152
        par_req77_bad = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": par_info["manifest_id"], "byte_offset": 0, "byte_length": 77}
        par_rsp77_bad = {**respond(par_req77_bad, prov_meta), "total_length": 151}
        check(verify_response(par_req77_bad, par_rsp77_bad)["status"] == STATUS_INVALID,
              "F1: 77-byte mounted-set header with total_length < 152 was not rejected immediately")

        # Q7: Held-but-unauthorized file in payload_dir must return UNAVAILABLE (reason=1), never INVALID
        req_held_unauth = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": fr_unauth, "base_layer": 0, "index": 0, "count": 1, "proof_to": 2}
        resp_held_unauth = respond(req_held_unauth, prov_full)
        check(resp_held_unauth["op"] == OP_HASH_REJECT and resp_held_unauth["reason"] == REASON_UNAVAILABLE,
              "Held-but-unauthorized file_root must return UNAVAILABLE")

        # Q2: Multi-chunk MANIFEST_REQ assembly enforces (expected_request, response) pairs
        cmid = ch_info["manifest_id"]
        c_req1 = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": cmid, "byte_offset": 0, "byte_length": 64}
        c_resp1 = respond(c_req1, prov_full)
        check(verify_response(c_req1, c_resp1, context={"core": core})["status"] == STATUS_PENDING, "Partial manifest chunk must be PENDING")
        c_req2 = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": cmid, "byte_offset": 64, "byte_length": 65536}
        c_resp2 = respond(c_req2, prov_full)
        asm = assemble_and_verify_manifest(
            cmid, [(c_req1, c_resp1), (c_req2, c_resp2)],
            context={"core": core, "expected_struct_root": ch_info["manifest"]["struct_root"]},
        )
        check(asm["status"] == STATUS_VERIFIED, f"Assembled child manifest verification failed: {asm}")
        check(
            asm["header_verified"] and asm["body_verified"] and asm["digest_verified"]
            and asm["local_validated"] and asm["length_verified"]
            and asm["struct_root"] == ch_info["manifest"]["struct_root"]
            and asm["mode"] == 0 and asm["content_root"] == ch_info["manifest"]["content_root"],
            f"R5 unified assembled manifest evidence missing: {asm}",
        )
        # R5: Complete 114-byte empty set manifest returned in a 147-byte header probe exposes full header fields
        empty_raw, empty_info = core.build_manifest(mode="set")
        prov_empty = ArchiveProvider(core=core)
        prov_empty.manifests[empty_info["manifest_id"]] = empty_raw
        req_e147 = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1,
                    "manifest_id": empty_info["manifest_id"], "byte_offset": 0, "byte_length": 147}
        res_e147 = verify_response(req_e147, respond(req_e147, prov_empty), context={"core": core})
        check(
            res_e147["status"] == STATUS_VERIFIED
            and res_e147["header_verified"] and res_e147["body_verified"] and res_e147["digest_verified"]
            and res_e147["local_validated"] and res_e147["length_verified"]
            and res_e147["struct_root"] == EMPTY_DIR_ROOT
            and res_e147["content_root"] == EMPTY_CONTENT_ROOT
            and res_e147["mode"] == 0,
            f"R5 complete small manifest missing progressive header fields: {res_e147}",
        )
        # R5: Incomplete multi-chunk assembly covering a full header exposes authenticated header evidence
        c_req_mid = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": cmid, "byte_offset": 64, "byte_length": 60}
        asm_inc = assemble_and_verify_manifest(cmid, [(c_req1, c_resp1), (c_req_mid, respond(c_req_mid, prov_full))], context={"core": core})
        check(
            asm_inc["status"] == STATUS_PENDING and asm_inc["header_verified"] and not asm_inc["digest_verified"]
            and not asm_inc["body_verified"] and not asm_inc["local_validated"] and not asm_inc["length_verified"]
            and asm_inc["body_root"] == ch_info["body_root"]
            and asm_inc["struct_root"] == ch_info["manifest"]["struct_root"],
            f"R5 incomplete multi-chunk header auth missing: {asm_inc}",
        )
        # B1: Split header across two 64-byte chunks STILL authenticates when total_length exceeds max_total_length
        c_resp1_over = {**c_resp1, "total_length": 10 * (1024 ** 3)}
        c_resp_mid_over = {**respond(c_req_mid, prov_full), "total_length": 10 * (1024 ** 3)}
        asm_split_over = assemble_and_verify_manifest(
            cmid, [(c_req1, c_resp1_over), (c_req_mid, c_resp_mid_over)],
            context={"core": core, "max_total_length": 100},
        )
        check(
            asm_split_over["status"] == STATUS_PENDING and asm_split_over.get("limit_exceeded") is True
            and asm_split_over["header_verified"] and not asm_split_over["body_verified"]
            and not asm_split_over["digest_verified"] and not asm_split_over["length_verified"]
            and asm_split_over["body_root"] == ch_info["body_root"]
            and asm_split_over["struct_root"] == ch_info["manifest"]["struct_root"],
            f"B1 split-header authentication above assembly cap failed: {asm_split_over}",
        )
        # B3: authenticated_total_length sets length_verified=True on partial header; mismatch fails INVALID
        res_atl_ok = verify_response(c_req1, c_resp1, context={"authenticated_total_length": c_resp1["total_length"]})
        check(res_atl_ok["status"] == STATUS_PENDING and res_atl_ok["length_verified"] is True, f"B3 authenticated_total_length failed: {res_atl_ok}")
        check(verify_response(c_req1, c_resp1, context={"authenticated_total_length": 1})["status"] == STATUS_INVALID, "B3 mismatched authenticated_total_length accepted")
        # B9: Core semantic resource limit on a complete within-budget manifest must NOT be misreported as byte-length cap
        orig_pd = core.MAX_PATH_DEPTH
        try:
            core.MAX_PATH_DEPTH = 0
            b9_req = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": cmid, "byte_offset": 0, "byte_length": 65536}
            b9_rsp = respond(b9_req, prov_full)
            b9_dir = verify_response(b9_req, b9_rsp, context={"core": core})
            b9_asm = assemble_and_verify_manifest(cmid, [(b9_req, b9_rsp)], context={"core": core})
            for b9_res in (b9_dir, b9_asm):
                check(
                    b9_res["status"] == STATUS_PENDING and b9_res.get("limit_exceeded") is True
                    and b9_res["header_verified"] and b9_res["body_verified"] and b9_res["digest_verified"]
                    and b9_res["length_verified"] and not b9_res["local_validated"]
                    and "Core Layer 1 local resource limit" in b9_res["detail"],
                    f"B9 semantic limit evidence mismatch: {b9_res}",
                )
        finally:
            core.MAX_PATH_DEPTH = orig_pd

        # Progressive manifest header + body_root authentication on metadata-only provider (payload_dir=None)
        c_hdr_req = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": cmid, "byte_offset": 0, "byte_length": 147}
        c_hdr_resp = respond(c_hdr_req, prov_meta)
        res_hdr = verify_response(
            c_hdr_req, c_hdr_resp,
            context={"core": core, "expected_struct_root": ch_info["manifest"]["struct_root"]},
        )
        check(
            res_hdr["status"] == STATUS_PENDING
            and res_hdr["header_verified"]
            and res_hdr["header_length"] == ch_info["header_length"]
            and res_hdr["body_root"] == ch_info["body_root"],
            f"Progressive header authentication failed: {res_hdr}",
        )
        # BR2: bounded header authentication still succeeds even when total_length exceeds max_total_length
        big_tl_resp = {**c_hdr_resp, "total_length": 5 * (1024 ** 3)}
        res_hdr_big = verify_response(
            c_hdr_req, big_tl_resp,
            context={"core": core, "max_total_length": 1024, "expected_struct_root": ch_info["manifest"]["struct_root"]},
        )
        check(
            res_hdr_big["status"] == STATUS_PENDING
            and res_hdr_big["header_verified"]
            and res_hdr_big.get("limit_exceeded") is True
            and res_hdr_big["body_root"] == ch_info["body_root"],
            f"BR2 oversized-manifest header authentication failed: {res_hdr_big}",
        )
        # Bogus header on partial chunk must fail immediately as INVALID
        bad_hdr_resp = {**c_hdr_resp, "data": c_hdr_resp["data"][:10] + (b"\xff" * 32) + c_hdr_resp["data"][42:]}
        check(verify_response(c_hdr_req, bad_hdr_resp)["status"] == STATUS_INVALID,
              "Tampered partial manifest header was not rejected immediately")
        # F2: exact-length minimum-size set (map_len=6, 77B) and log (map_len=7, 112B) header prefix checks
        mnt6_raw, mnt6_info = core.build_manifest(
            mode="set",
            mounts=[{"path": [b"m"], "manifest_id": cmid, "struct_root": ch_info["manifest"]["struct_root"]}],
        )
        log7_raw, log7_info = core.build_manifest(mode="log")
        for short_raw, short_info, hlen in ((mnt6_raw, mnt6_info, 77), (log7_raw, log7_info, 112)):
            smid = short_info["manifest_id"]
            sreq = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1,
                    "manifest_id": smid, "byte_offset": 0, "byte_length": hlen}
            sresp = {**sreq, "op": OP_MANIFEST_DATA, "total_length": len(short_raw), "data": short_raw[:hlen]}
            sres = verify_response(sreq, sresp, context={"core": core})
            check(sres["status"] == STATUS_PENDING and sres["header_verified"] and sres["header_length"] == hlen,
                  f"F2 exact {hlen}B minimum header failed authentication: {sres}")
            # Mismatched manifest_id on unambiguous short header must fail INVALID immediately
            bad_short = {**sresp, "data": short_raw[:10] + bytes([short_raw[10] ^ 0x01]) + short_raw[11:hlen]}
            check(verify_response(sreq, bad_short)["status"] == STATUS_INVALID,
                  f"F2 mismatched {hlen}B minimum header was not rejected immediately")
            # Impossible key-6 announcement byte after minimum header must fail INVALID immediately
            sreq_k6 = {**sreq, "byte_length": hlen + 1}
            sresp_k6 = {**sreq_k6, "op": OP_MANIFEST_DATA, "total_length": len(short_raw),
                        "data": short_raw[:hlen] + b"\x06"}
            check(verify_response(sreq_k6, sresp_k6)["status"] == STATUS_INVALID,
                  f"F2 impossible key-6 byte after {hlen}B minimum header was not rejected immediately")
        # F2: ambiguous 77B prefix (map_len in 7..10): matching 77B header authenticates; truncated 112B header stays PENDING
        par_req77 = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1,
                     "manifest_id": par_info["manifest_id"], "byte_offset": 0, "byte_length": 77}
        par_res77 = verify_response(par_req77, respond(par_req77, prov_meta), context={"core": core})
        check(par_res77["status"] == STATUS_PENDING and par_res77["header_verified"] and par_res77["header_length"] == 77,
              f"F2 ambiguous 77B matching header failed: {par_res77}")
        ch_req77 = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1,
                    "manifest_id": cmid, "byte_offset": 0, "byte_length": 77}
        ch_res77 = verify_response(ch_req77, respond(ch_req77, prov_meta), context={"core": core})
        check(ch_res77["status"] == STATUS_PENDING and not ch_res77["header_verified"],
              f"F2 truncated 112B set+CR header at 77B misclassified: {ch_res77}")
        # Corrupted body bytes with intact header must fail even without Core validator
        full_ch_req = {"version": 1, "op": OP_MANIFEST_REQ, "hash_suite": 1, "manifest_id": cmid, "byte_offset": 0, "byte_length": 65536}
        full_ch_resp = respond(full_ch_req, prov_meta)
        corrupt_body_resp = {**full_ch_resp, "data": full_ch_resp["data"][:-1] + bytes([full_ch_resp["data"][-1] ^ 0x01])}
        check(verify_response(full_ch_req, corrupt_body_resp)["status"] == STATUS_INVALID,
              "Corrupted manifest body with intact header was accepted")
        # Serve Scope 5 HASH_REQ for manifest body_root from metadata-only provider (payload_dir=None)
        br_req = {"version": 1, "op": OP_HASH_REQ, "hash_suite": 1, "file_root": ch_info["body_root"],
                  "base_layer": 0, "index": 0, "count": 1, "proof_to": 2}
        res_br = verify_response(br_req, respond(br_req, prov_meta))
        check(res_br["status"] == STATUS_VERIFIED and res_br["file_length"] == ch_info["body_length"],
              f"Scope 5 HASH_REQ on manifest body_root failed: {res_br}")
        check(H(full_ch_resp["data"][ch_info["header_length"]:]) == res_br["nodes"][0],
              "Manifest body primitive digest mismatch")

        # Q1: Bounded collection assembly rejects huge unauthenticated item_count as PENDING (limit_exceeded) without allocating
        huge_req = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_CONTENT,
                    "root_id": b"\x42" * 32, "start_index": 0, "count": 1, "proof_to": 0}
        huge_resp = {**huge_req, "op": OP_LIST_DATA, "item_count": 10**12,
                     "entries": [{"op": LOG_OP_ADD, "file_root": fr_big, "value": len(data_n11)}], "siblings": []}
        huge_res = verify_assembled_list(SCOPE_CONTENT, b"\x42" * 32, [(huge_req, huge_resp)], context={"max_item_count": 1000})
        check(huge_res["status"] == STATUS_PENDING and huge_res.get("limit_exceeded"),
              f"Expected PENDING(limit_exceeded) on oversized item_count: {huge_res}")

        # Q4: Complete log without prior state must NOT claim continuity_verified=True; divergent prior_peaks must fail
        log_v_req = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                     "root_id": bytes.fromhex(v["inputs"]["log_root"]), "start_index": 0, "count": 6, "proof_to": 0}
        log_m_raw = bytes.fromhex(json.loads((Path(core.__file__).resolve().parent.parent / "test" / "core_vectors.json").read_text())["manifests"]["log_manifest"]["manifest_bytes_hex"])
        log_m_info = core.validate_manifest_local(log_m_raw)
        prov_log = ArchiveProvider(core=core)
        log_ops = list(log_m_info["log_ops"])
        prov_log.log_seqs[log_m_info["manifest"]["log_root"]] = (
            log_ops, build_layers([H(u8(T_LOG_LEAF) + u8(o) + fr + u64_be(val)) for o, fr, val in log_ops], T_LOG_NODE, 0)
        )
        log_full_resp = respond(log_v_req, prov_log)
        res_log_noprior = verify_response(log_v_req, log_full_resp)
        check(res_log_noprior["status"] == STATUS_VERIFIED and res_log_noprior["continuity_verified"] is None and res_log_noprior["tombstones_checked"],
              f"Complete log without prior state misreported continuity: {res_log_noprior}")
        res_log_withprior = verify_response(log_v_req, log_full_resp, context={"prior_m": 3, "prior_peaks": prior_peaks})
        check(res_log_withprior["status"] == STATUS_VERIFIED and res_log_withprior["continuity_verified"] is True and not res_log_withprior.get("same_snapshot"),
              f"Complete log with matching prior_peaks failed: {res_log_withprior}")
        res_log_badprior = verify_response(log_v_req, log_full_resp, context={"prior_m": 3, "prior_peaks": [b"\x00" * 32] * len(prior_peaks)})
        check(res_log_badprior["status"] == STATUS_INVALID, "Divergent prior_peaks accepted on complete log")
        # Q4a: prior_m alone (without authenticated peaks/root) must fail; equal-count root reports same_snapshot, not strict extension
        res_log_countonly = verify_response(log_v_req, log_full_resp, context={"prior_m": 3})
        check(res_log_countonly["status"] == STATUS_INVALID, "prior_m without authenticated commitment was accepted")
        prior_m3_root = bag_and_root(3, prior_peaks, T_LOG_BAG, T_LOG_ROOT)
        res_log_byroot = verify_response(log_v_req, log_full_resp, context={"prior_m": 3, "prior_log_root": prior_m3_root})
        check(res_log_byroot["status"] == STATUS_VERIFIED and res_log_byroot["continuity_verified"] is True,
              f"Complete log with matching prior_log_root failed: {res_log_byroot}")
        res_log_same = verify_response(
            log_v_req, log_full_resp,
            context={"prior_m": 6, "prior_log_root": log_m_info["manifest"]["log_root"]},
        )
        check(
            res_log_same["status"] == STATUS_VERIFIED and res_log_same["continuity_verified"] is False and res_log_same.get("same_snapshot") is True,
            f"Equal-count snapshot misclassified as strict extension: {res_log_same}",
        )

        # Q2a: verify_assembled_list honors caller-supplied known_m
        asm_list_ok = verify_assembled_list(SCOPE_LOG, log_m_info["manifest"]["log_root"], [(log_v_req, log_full_resp)], context={"known_m": 6})
        check(asm_list_ok["status"] == STATUS_VERIFIED, f"Assembled list with matching known_m failed: {asm_list_ok}")
        asm_list_bad = verify_assembled_list(SCOPE_LOG, log_m_info["manifest"]["log_root"], [(log_v_req, log_full_resp)], context={"known_m": 5})
        check(asm_list_bad["status"] == STATUS_INVALID, "Assembled list ignored mismatched caller known_m")

        # R3: Multi-chunk incremental log-tail verification (>512 appended entries: m1=7 -> m2=520, delta=513)
        syn_ops = [(LOG_OP_ADD, H(b"log-tail-" + u64_be(i)), 100 + i) for i in range(520)]
        syn_l_leaves = [H(u8(T_LOG_LEAF) + u8(o) + fr + u64_be(val)) for o, fr, val in syn_ops]
        m1_peaks_7 = [p[1] for p in mmr_peaks(syn_l_leaves[:7], T_LOG_NODE, 0)]
        m1_root_7 = bag_and_root(7, m1_peaks_7, T_LOG_BAG, T_LOG_ROOT)
        m2_layers = build_layers(syn_l_leaves, T_LOG_NODE, base_h=0)
        m2_peaks = [p[1] for p in peaks_from_layers(520, m2_layers)]
        m2_root = bag_and_root(520, m2_peaks, T_LOG_BAG, T_LOG_ROOT)
        prov_tail = ArchiveProvider(core=core)
        prov_tail.log_seqs[m2_root] = (syn_ops, m2_layers)

        t_req1 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                  "root_id": m2_root, "start_index": 7, "count": 512, "proof_to": 0}
        t_req2 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                  "root_id": m2_root, "start_index": 519, "count": 1, "proof_to": 0}
        t_rsp1, t_rsp2 = respond(t_req1, prov_tail), respond(t_req2, prov_tail)
        # Forward & out-of-order assembly of 513-entry tail
        r_tail_ok = verify_assembled_log_tail(
            m2_root, 7, m1_peaks_7, [(t_req1, t_rsp1), (t_req2, t_rsp2)],
            context={"prior_log_root": m1_root_7},
        )
        check(
            r_tail_ok["status"] == STATUS_VERIFIED and r_tail_ok["continuity_verified"]
            and r_tail_ok["tail_semantics_checked"] and not r_tail_ok["tombstones_checked"] and not r_tail_ok["complete_collection"]
            and len(r_tail_ok["entries"]) == 513 and r_tail_ok["peaks"] == m2_peaks,
            f"R3 513-entry log tail verification failed: {r_tail_ok}",
        )
        check(
            verify_assembled_log_tail(m2_root, 7, m1_peaks_7, [(t_req2, t_rsp2), (t_req1, t_rsp1)])["status"] == STATUS_VERIFIED,
            "R3 out-of-order log tail assembly failed",
        )
        # Overlapping chunk with identical overlap succeeds; missing gap is PENDING; conflicting overlap & bad prior_log_root are INVALID
        t_ov_req = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                    "root_id": m2_root, "start_index": 500, "count": 20, "proof_to": 0}
        t_ov_rsp = respond(t_ov_req, prov_tail)
        check(
            verify_assembled_log_tail(m2_root, 7, m1_peaks_7, [(t_req1, t_rsp1), (t_ov_req, t_ov_rsp)])["status"] == STATUS_VERIFIED,
            "R3 overlapping log tail assembly failed",
        )
        check(verify_assembled_log_tail(m2_root, 7, m1_peaks_7, [(t_req1, t_rsp1)])["status"] == STATUS_PENDING,
              "R3 incomplete log tail must be PENDING")
        bad_ov_rsp = {**t_ov_rsp, "entries": [{**t_ov_rsp["entries"][0], "value": 999999}] + t_ov_rsp["entries"][1:]}
        check(verify_assembled_log_tail(m2_root, 7, m1_peaks_7, [(t_req1, t_rsp1), (t_ov_req, bad_ov_rsp)])["status"] == STATUS_INVALID,
              "R3 conflicting overlap was accepted")
        check(verify_assembled_log_tail(m2_root, 7, m1_peaks_7, [(t_req1, t_rsp1), (t_req2, t_rsp2)],
                                        context={"prior_log_root": b"\x00" * 32})["status"] == STATUS_INVALID,
              "R3 mismatched prior_log_root was accepted")
        r_tail_lim = verify_assembled_log_tail(
            m2_root, 7, m1_peaks_7, [(t_req1, t_rsp1), (t_req2, t_rsp2)],
            context={"max_tail_items": 100},
        )
        check(r_tail_lim["status"] == STATUS_PENDING and r_tail_lim.get("limit_exceeded") is True,
              f"R3 oversized tail did not report limit_exceeded: {r_tail_lim}")

        # B2 & B6: Tombstone-bearing multi-chunk tail, prior_m=0 complete log, mixed proof_to (0/1/2), and single-vs-assembled equivalence
        mix_ops = [
            (LOG_OP_ADD, H(b"hist-0"), 10),         # slot 0 (historical)
            (LOG_OP_ADD, H(b"hist-1"), 20),         # slot 1 (historical)
            (LOG_OP_ADD, H(b"tail-2"), 30),         # slot 2 (tail chunk 0)
            (LOG_OP_DELETE, H(b"hist-0"), 0),       # slot 3 (historical delete)
            (LOG_OP_ADD, H(b"tail-4"), 40),         # slot 4 (tail chunk 1)
            (LOG_OP_DELETE, H(b"tail-2"), 2),       # slot 5 (within-tail delete targeting earlier chunk!)
        ]
        mix_leaves = [H(u8(T_LOG_LEAF) + u8(o) + fr + u64_be(val)) for o, fr, val in mix_ops]
        mix_m1_peaks = [p[1] for p in mmr_peaks(mix_leaves[:2], T_LOG_NODE, 0)]
        mix_layers = build_layers(mix_leaves, T_LOG_NODE, base_h=0)
        mix_peaks = [p[1] for p in peaks_from_layers(6, mix_layers)]
        mix_root = bag_and_root(6, mix_peaks, T_LOG_BAG, T_LOG_ROOT)
        prov_mix = ArchiveProvider(core=core)
        prov_mix.log_seqs[mix_root] = (mix_ops, mix_layers)

        # prior_m=0 complete log via verify_assembled_log_tail -> tombstones_checked=True, complete_collection=True
        m_req_all = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                     "root_id": mix_root, "start_index": 0, "count": 6, "proof_to": 0}
        r_mix_full = verify_assembled_log_tail(mix_root, 0, [], [(m_req_all, respond(m_req_all, prov_mix))])
        check(
            r_mix_full["status"] == STATUS_VERIFIED and r_mix_full["tombstones_checked"] and r_mix_full["complete_collection"],
            f"B6 prior_m=0 complete log failed: {r_mix_full}",
        )
        # Multi-chunk tail [2..5] with mixed proof_to=2 (slot 2..3) and deferred proof_to=1 (slot 4..5)
        m_req_p2 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                    "root_id": mix_root, "start_index": 2, "count": 2, "proof_to": 2}
        m_req_p1 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                    "root_id": mix_root, "start_index": 4, "count": 2, "proof_to": 1}
        m_rsp_p2, m_rsp_p1 = respond(m_req_p2, prov_mix), respond(m_req_p1, prov_mix)
        r_mix_tail = verify_assembled_log_tail(mix_root, 2, mix_m1_peaks, [(m_req_p2, m_rsp_p2), (m_req_p1, m_rsp_p1)])
        check(
            r_mix_tail["status"] == STATUS_VERIFIED and r_mix_tail["continuity_verified"]
            and r_mix_tail["tail_semantics_checked"] and not r_mix_tail["tombstones_checked"]
            and r_mix_tail["peaks"] == mix_peaks,
            f"B6 mixed proof_to=2 + deferred proof_to=1 tail failed: {r_mix_tail}",
        )
        # Slot 4..5 is peak height 1 (base_steps=0); test deferred proof_to=1 on slot 2..3 (inside height-2 peak -> base_steps=1)
        check(len(m_rsp_p1["siblings"]) == 0, "Expected 0 base_step siblings for complete peak [4..5] in m=6")
        m_req_p1_2 = {**m_req_p2, "proof_to": 1}
        m_rsp_p1_2 = respond(m_req_p1_2, prov_mix)
        check(len(m_rsp_p1_2["siblings"]) == 1, "Expected 1 base_step sibling for [2..3] in m=6")
        check(verify_assembled_log_tail(mix_root, 2, mix_m1_peaks, [(m_req_p1_2, m_rsp_p1_2), (m_req_p1, m_rsp_p1)])["status"] == STATUS_VERIFIED,
              "B6 deferred proof_to=1 [2..3] failed")
        bad_p1_2 = {**m_rsp_p1_2, "siblings": [b"\xee" * 32]}
        check(verify_assembled_log_tail(mix_root, 2, mix_m1_peaks, [(m_req_p1_2, bad_p1_2), (m_req_p1, m_rsp_p1)])["status"] == STATUS_INVALID,
              "B6 tampered deferred proof_to=1 tail sibling accepted")
        # Duplicate tombstone target & conflicting Add length across tail chunks & mismatched known_m / non-strict prior_m
        bad_dup_ops = list(mix_ops[:5]) + [(LOG_OP_DELETE, H(b"hist-0"), 0)]
        bad_dup_root = bag_and_root(6, [p[1] for p in mmr_peaks([H(u8(T_LOG_LEAF) + u8(o) + fr + u64_be(val)) for o, fr, val in bad_dup_ops], T_LOG_NODE, 0)], T_LOG_BAG, T_LOG_ROOT)
        prov_bdup = ArchiveProvider(core=core)
        prov_bdup.log_seqs[bad_dup_root] = (bad_dup_ops, build_layers([H(u8(T_LOG_LEAF) + u8(o) + fr + u64_be(val)) for o, fr, val in bad_dup_ops], T_LOG_NODE, 0))
        bd_r1 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG, "root_id": bad_dup_root, "start_index": 2, "count": 4, "proof_to": 0}
        bd_rsp1 = respond(bd_r1, prov_bdup)
        # B2: BOTH single-response verify_response AND verify_assembled_log_tail reject duplicate tombstone target in tail!
        check(verify_response(bd_r1, bd_rsp1, context={"prior_m": 2, "prior_peaks": mix_m1_peaks})["status"] == STATUS_INVALID,
              "B2 single-response verify_response accepted duplicate tombstone target in tail")
        check(verify_assembled_log_tail(bad_dup_root, 2, mix_m1_peaks, [(bd_r1, bd_rsp1)])["status"] == STATUS_INVALID,
              "B6 assembled tail accepted duplicate tombstone target")
        # Single-response vs assembled equivalence on valid 1-chunk tail [2..5]
        m_req_one = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG, "root_id": mix_root, "start_index": 2, "count": 4, "proof_to": 0}
        m_rsp_one = respond(m_req_one, prov_mix)
        ev_single = verify_response(m_req_one, m_rsp_one, context={"prior_m": 2, "prior_peaks": mix_m1_peaks})
        ev_asm = verify_assembled_log_tail(mix_root, 2, mix_m1_peaks, [(m_req_one, m_rsp_one)])
        for eq_k in ("status", "item_count", "prior_m", "peaks", "continuity_verified", "tail_semantics_checked", "tombstones_checked", "complete_collection"):
            check(ev_single[eq_k] == ev_asm[eq_k], f"B2 single vs assembled mismatch on {eq_k}: {ev_single[eq_k]!r} != {ev_asm[eq_k]!r}")
        # Conflicting repeated file_root length across tail chunks -> INVALID
        bad_len_ops = list(mix_ops[:4]) + [(LOG_OP_ADD, H(b"tail-2"), 999), mix_ops[5]]
        bad_len_leaves = [H(u8(T_LOG_LEAF) + u8(o) + fr + u64_be(val)) for o, fr, val in bad_len_ops]
        bad_len_root = bag_and_root(6, [p[1] for p in mmr_peaks(bad_len_leaves, T_LOG_NODE, 0)], T_LOG_BAG, T_LOG_ROOT)
        prov_blen = ArchiveProvider(core=core)
        prov_blen.log_seqs[bad_len_root] = (bad_len_ops, build_layers(bad_len_leaves, T_LOG_NODE, 0))
        bl_r1 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG, "root_id": bad_len_root, "start_index": 2, "count": 2, "proof_to": 0}
        bl_r2 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG, "root_id": bad_len_root, "start_index": 4, "count": 2, "proof_to": 0}
        check(verify_assembled_log_tail(bad_len_root, 2, mix_m1_peaks, [(bl_r1, respond(bl_r1, prov_blen)), (bl_r2, respond(bl_r2, prov_blen))])["status"] == STATUS_INVALID,
              "B6 conflicting file_root length across tail chunks accepted")
        # Mismatched known_m & non-strict prior_m == item_count -> INVALID
        check(verify_assembled_log_tail(mix_root, 2, mix_m1_peaks, [(m_req_one, m_rsp_one)], context={"known_m": 5})["status"] == STATUS_INVALID,
              "B6 mismatched caller known_m accepted")
        m_req_eq = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                    "root_id": mix_root, "start_index": 6, "count": 1, "proof_to": 0}
        m_rsp_eq = {**m_req_eq, "op": OP_LIST_DATA, "item_count": 6, "entries": [], "siblings": []}
        r_nonstrict = verify_assembled_log_tail(mix_root, 6, mix_peaks, [(m_req_eq, m_rsp_eq)])
        check(r_nonstrict["status"] == STATUS_INVALID,
              f"B6 non-strict prior_m == item_count accepted: {r_nonstrict}")

        # R1 / F3: Single-response Scope 2 tail matches verify_assembled_log_tail across proof_to=0, 1, 2
        # covering 0->4 (initial sync), 4->8 (aligned power-of-2), and 4->6 (irregular final collection)
        r1_ops = [(LOG_OP_ADD, H(b"r1-tail-" + u64_be(i)), 50 + i) for i in range(8)]
        r1_leaves = [H(u8(T_LOG_LEAF) + u8(o) + fr + u64_be(val)) for o, fr, val in r1_ops]
        for m1_t, m2_t in ((0, 4), (4, 8), (4, 6)):
            p_old = [p[1] for p in mmr_peaks(r1_leaves[:m1_t], T_LOG_NODE, 0)]
            lr_old = bag_and_root(m1_t, p_old, T_LOG_BAG, T_LOG_ROOT)
            t_layers = build_layers(r1_leaves[:m2_t], T_LOG_NODE, base_h=0)
            p_new = [p[1] for p in peaks_from_layers(m2_t, t_layers)]
            lr_new = bag_and_root(m2_t, p_new, T_LOG_BAG, T_LOG_ROOT)
            prov_t = ArchiveProvider(core=core)
            prov_t.log_seqs[lr_new] = (r1_ops[:m2_t], t_layers)
            t_ctx = {"prior_m": m1_t, "prior_peaks": p_old, "prior_log_root": lr_old}
            for pt_mode in (0, 1, 2):
                t_req = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_LOG,
                         "root_id": lr_new, "start_index": m1_t, "count": m2_t - m1_t, "proof_to": pt_mode}
                t_rsp = respond(t_req, prov_t)
                t_single = verify_response(t_req, t_rsp, context=t_ctx)
                t_asm = verify_assembled_log_tail(lr_new, m1_t, p_old, [(t_req, t_rsp)], context={"prior_log_root": lr_old})
                for eq_k in ("status", "item_count", "prior_m", "peaks", "continuity_verified",
                             "tail_semantics_checked", "tombstones_checked", "complete_collection"):
                    check(t_single[eq_k] == t_asm[eq_k],
                          f"F3 mismatch ({m1_t}->{m2_t}, proof_to={pt_mode}) on {eq_k}: {t_single[eq_k]!r} != {t_asm[eq_k]!r}")
                exp_complete = (m1_t == 0)
                check(
                    t_single["status"] == STATUS_VERIFIED and t_single["peaks"] == p_new
                    and t_single["continuity_verified"] is True and t_single["tail_semantics_checked"] is True
                    and t_single["tombstones_checked"] is exp_complete and t_single["complete_collection"] is exp_complete,
                      f"F3 transition {m1_t}->{m2_t} failed for proof_to={pt_mode}: {t_single}")
                # Mismatched caller current peaks must fail uniformly across proof_to=0, 1, 2
                bad_cur_ctx = {**t_ctx, "peaks": [b"\xff" * 32] * len(p_new)}
                check(verify_response(t_req, t_rsp, context=bad_cur_ctx)["status"] == STATUS_INVALID,
                      f"F3 mismatched current peaks accepted ({m1_t}->{m2_t}, proof_to={pt_mode})")
                # Wrong prior_log_root must fail uniformly across proof_to=0, 1, 2
                bad_plr_ctx = {"prior_m": m1_t, "prior_peaks": p_old, "prior_log_root": b"\x00" * 32}
                check(verify_response(t_req, t_rsp, context=bad_plr_ctx)["status"] == STATUS_INVALID,
                      f"F3 wrong prior_log_root accepted ({m1_t}->{m2_t}, proof_to={pt_mode})")
                if pt_mode == 1 and t_rsp["siblings"]:
                    bad_sib = {**t_rsp, "siblings": [b"\xee" * 32] * len(t_rsp["siblings"])}
                    check(verify_response(t_req, bad_sib, context=t_ctx)["status"] == STATUS_INVALID,
                          f"F3 tampered proof_to=1 sibling accepted ({m1_t}->{m2_t})")

        # Scope 3 structural traversal without payload_dir + unbundled mount authorization boundary
        par_sr = par_info["manifest"]["struct_root"]
        ch_sr = ch_info["manifest"]["struct_root"]
        req_s3_root = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                       "root_id": par_sr, "start_index": 0, "count": 512, "proof_to": 0}
        res_s3_root = verify_response(req_s3_root, respond(req_s3_root, prov_meta))
        check(res_s3_root["status"] == STATUS_VERIFIED and res_s3_root["complete_collection"],
              f"Scope 3 root list failed: {res_s3_root}")
        check({"kind": STRUCT_KIND_DIR, "child_root": ch_sr} in res_s3_root["entries"],
              "Mounted child struct_root missing from parent structural inventory")
        # Traverse into bundled child struct_root without touching payload_dir
        req_s3_ch = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                     "root_id": ch_sr, "start_index": 0, "count": 512, "proof_to": 0}
        res_s3_ch = verify_response(req_s3_ch, respond(req_s3_ch, prov_meta))
        check(res_s3_ch["status"] == STATUS_VERIFIED and len(res_s3_ch["entries"]) == 1,
              f"Scope 3 bundled child traversal failed: {res_s3_ch}")
        check(res_s3_ch["entries"][0]["kind"] == STRUCT_KIND_FILE, "Expected file descriptor in child")

        # Unbundled mount: parent knows mount.struct_root, but MUST NOT infer authorization to disclose child inventory
        unbundled_arbiv = tdir / "parent-unbundled.arbiv"
        core.cmd_create(argparse.Namespace(
            dir=str(stage), output=str(unbundled_arbiv), mode="set", name="parent",
            parent=None, mount=[f"sub={child_arbiv}"], bundle_mounts=False, cache_layer=None,
            include_content_root=False, peer=None, tracker=None,
        ))
        prov_unbundled = ArchiveProvider.from_arbiv(unbundled_arbiv, payload_dir=None, arbiv_repo=args.arbiv_repo)
        check(verify_response(req_s3_root, respond(req_s3_root, prov_unbundled))["status"] == STATUS_VERIFIED,
              "Unbundled parent should still serve its own structural inventory")
        resp_unb_ch = respond(req_s3_ch, prov_unbundled)
        check(resp_unb_ch["op"] == OP_LIST_REJECT and resp_unb_ch["reason"] == REASON_UNAVAILABLE,
              "Unbundled mount leaked or misclassified child structural inventory")

        # Scope 3 multi-chunk assembly + cross-chunk ordering violation rejection
        req_s3_c0 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                     "root_id": par_sr, "start_index": 0, "count": 1, "proof_to": 0}
        req_s3_c1 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                     "root_id": par_sr, "start_index": 1, "count": 1, "proof_to": 0}
        r_c0, r_c1 = respond(req_s3_c0, prov_meta), respond(req_s3_c1, prov_meta)
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_s3_c0, r_c0), (req_s3_c1, r_c1)])["status"] == STATUS_VERIFIED,
              "Multi-chunk scope 3 assembly failed")
        # Swap entries across chunks -> ordering violation must fail INVALID
        bad_c0 = {**r_c0, "entries": r_c1["entries"]}
        bad_c1 = {**r_c1, "entries": r_c0["entries"]}
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_s3_c0, bad_c0), (req_s3_c1, bad_c1)])["status"] == STATUS_INVALID,
              "Out-of-order scope 3 chunks were accepted")

        # Step B: Authenticated collection pagination (513-entry synthetic scope-3 directory: max batch 512 + irregular tail 1)
        syn_descs = sorted((STRUCT_KIND_FILE, H(b"syn-item-" + u64_be(i))) for i in range(513))
        syn_leaves = [H(u8(T_DIR_LEAF) + u8(k) + r) for k, r in syn_descs]
        syn_layers = build_layers(syn_leaves, T_DIR_NODE, base_h=0)
        syn_peaks = [p[1] for p in peaks_from_layers(513, syn_layers)]
        syn_root = bag_and_root(513, syn_peaks, T_DIR_BAG, T_DIR_ROOT)
        prov_syn = ArchiveProvider(core=core)
        prov_syn.struct_dirs[syn_root] = (syn_descs, syn_layers)

        # Peak bootstrap -> 2 peaks (512 + 1)
        req_syn_pk = {"version": 1, "op": OP_PROOF_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                      "mode": 0, "entry_kind": 0, "root_id": syn_root, "entry_root": b"\x00" * 32, "value": 0}
        res_syn_pk = verify_response(req_syn_pk, respond(req_syn_pk, prov_syn))
        check(res_syn_pk["status"] == STATUS_VERIFIED and res_syn_pk["item_count"] == 513 and len(res_syn_pk["peaks"]) == 2,
              f"Synthetic 513 peak bootstrap failed: {res_syn_pk}")

        # Max batch (512) with proof_to=2 -> authenticated early termination (never fetches index 512)
        req_512 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                   "root_id": syn_root, "start_index": 0, "count": 512, "proof_to": 2}
        resp_512 = respond(req_512, prov_syn)
        res_512 = verify_response(req_512, resp_512)
        check(res_512["status"] == STATUS_VERIFIED and res_512["page_verified"] and not res_512["complete_collection"],
              f"Max 512-entry authenticated page failed: {res_512}")

        # Irregular tail singleton (index 512, count 1) with proof_to=2 AND proof_to=1
        req_tail1 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                     "root_id": syn_root, "start_index": 512, "count": 1, "proof_to": 2}
        resp_tail1 = respond(req_tail1, prov_syn)
        res_tail1 = verify_response(req_tail1, resp_tail1)
        check(res_tail1["status"] == STATUS_VERIFIED and res_tail1["page_verified"] and not res_tail1["complete_collection"],
              f"Irregular tail singleton page failed: {res_tail1}")

        # Assembling the 2 authenticated pages (512 + 1) yields complete_collection=True
        asm_syn = verify_assembled_list(SCOPE_STRUCT, syn_root, [(req_512, resp_512), (req_tail1, resp_tail1)])
        check(asm_syn["status"] == STATUS_VERIFIED and asm_syn["complete_collection"],
              f"Assembled authenticated pages failed: {asm_syn}")

        # proof_to=1: PENDING without peak context, VERIFIED with peaks, INVALID with wrong peaks
        req_p1_sub = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                      "root_id": syn_root, "start_index": 128, "count": 64, "proof_to": 1}
        resp_p1_sub = respond(req_p1_sub, prov_syn)
        check(verify_response(req_p1_sub, resp_p1_sub)["status"] == STATUS_PENDING,
              "proof_to=1 page without peaks must be PENDING")
        check(verify_response(req_p1_sub, resp_p1_sub, {"known_m": 513, "peaks": res_syn_pk["peaks"]})["status"] == STATUS_VERIFIED,
              "proof_to=1 page with peaks failed")
        check(verify_response(req_p1_sub, resp_p1_sub, {"known_m": 513, "peaks": [b"\x00" * 32, b"\x00" * 32]})["status"] == STATUS_INVALID,
              "proof_to=1 page accepted bogus peaks")

        # Negative pagination checks: non-pow2 count, unaligned start, out-of-bounds batch, tampered sibling, extra sibling
        for bad_si, bad_cnt in ((0, 3), (2, 4), (512, 2)):
            r_bad = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                     "root_id": syn_root, "start_index": bad_si, "count": bad_cnt, "proof_to": 2}
            rsp_bad = respond(r_bad, prov_syn)
            check(rsp_bad["op"] == OP_LIST_REJECT and rsp_bad["reason"] == REASON_INVALID,
                  f"Expected INVALID reject for ({bad_si}, {bad_cnt}), got {rsp_bad}")
        tampered_sib = {**resp_512, "siblings": [b"\xff" * 32]}
        check(verify_response(req_512, tampered_sib)["status"] == STATUS_INVALID,
              "Tampered page proof sibling was accepted")
        extra_sib = {**resp_512, "siblings": resp_512["siblings"] + [b"\x00" * 32]}
        check(verify_response(req_512, extra_sib)["status"] == STATUS_INVALID,
              "Extra page proof sibling was accepted")

        # Q8: Deferred proof_to=1 reverification during complete assembly (forward, reversed, tampered, mixed, known_m)
        req_p1_0 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                    "root_id": par_sr, "start_index": 0, "count": 1, "proof_to": 1}
        req_p1_1 = {"version": 1, "op": OP_LIST_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                    "root_id": par_sr, "start_index": 1, "count": 1, "proof_to": 1}
        rsp_p1_0 = respond(req_p1_0, prov_meta)
        rsp_p1_1 = respond(req_p1_1, prov_meta)
        check(len(rsp_p1_0["siblings"]) == 1 and len(rsp_p1_1["siblings"]) == 1, "Expected 1 sibling each for 2-entry dir")
        # Valid complete assembly without prior peak context (forward & reversed)
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_p1_0, rsp_p1_0), (req_p1_1, rsp_p1_1)])["status"] == STATUS_VERIFIED,
              "Q8 valid proof_to=1 assembly failed")
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_p1_1, rsp_p1_1), (req_p1_0, rsp_p1_0)])["status"] == STATUS_VERIFIED,
              "Q8 reversed valid proof_to=1 assembly failed")
        # Tampered sibling (correct length) must be caught as INVALID in BOTH forward & reversed order
        bad_p1_1 = {**rsp_p1_1, "siblings": [b"\xee" * 32]}
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_p1_0, rsp_p1_0), (req_p1_1, bad_p1_1)])["status"] == STATUS_INVALID,
              "Q8 tampered proof_to=1 sibling was accepted in forward order")
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_p1_1, bad_p1_1), (req_p1_0, rsp_p1_0)])["status"] == STATUS_INVALID,
              "Q8 tampered proof_to=1 sibling was accepted in reversed order")
        # Mixed ordinary enumeration (proof_to=0) + peak-relative page (proof_to=1)
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_s3_c0, r_c0), (req_p1_1, rsp_p1_1)])["status"] == STATUS_VERIFIED,
              "Q8 mixed proof_to=0 + proof_to=1 assembly failed")
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_s3_c0, r_c0), (req_p1_1, bad_p1_1)])["status"] == STATUS_INVALID,
              "Q8 mixed assembly accepted tampered proof_to=1 sibling")
        # Mismatched caller known_m and invalid peaks without known_m both fail INVALID
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_p1_0, rsp_p1_0), (req_p1_1, rsp_p1_1)],
                                    context={"known_m": 3})["status"] == STATUS_INVALID,
              "Q8 ignored mismatched caller known_m")
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_p1_0, rsp_p1_0), (req_p1_1, rsp_p1_1)],
                                    context={"peaks": [b"\x00" * 32]})["status"] == STATUS_INVALID,
              "Q8 ignored invalid context peaks supplied without known_m")
        check(verify_assembled_list(SCOPE_STRUCT, par_sr, [(req_p1_1, rsp_p1_1), (req_p1_0, rsp_p1_0)],
                                    context={"peaks": [b"\x00" * 32]})["status"] == STATUS_INVALID,
              "Q8 reversed order ignored invalid context peaks supplied without known_m")
        # Rejected legacy/invalid scope-3 entry_kind == 2
        req_s3_bad_k = {"version": 1, "op": OP_PROOF_REQ, "hash_suite": 1, "root_type": SCOPE_STRUCT,
                        "mode": 2, "entry_kind": 2, "root_id": par_sr, "entry_root": ch_sr, "value": 0}
        rsp_s3_bad_k = respond(req_s3_bad_k, prov_meta)
        check(rsp_s3_bad_k["op"] == OP_PROOF_REJECT and rsp_s3_bad_k["reason"] == REASON_INVALID,
              "Legacy scope-3 entry_kind=2 was not rejected as INVALID")

        # Negative: verifier rejects echoed field tampering & unsupported version / trailing bytes
        tampered = dict(resp_l0)
        tampered["index"] = 0
        check(verify_response(req_l0, tampered)["status"] == STATUS_INVALID, "Echoed field tampering was accepted")
        try:
            decode_message(encode_message(req_pk) + b"\x00")
        except QueryError as exc:
            check("Trailing bytes" in str(exc), f"Unexpected error: {exc}")
        else:
            raise QueryError("Trailing byte accepted")
        try:
            bad_ver = bytearray(encode_message(req_pk))
            bad_ver[0] = 2
            decode_message(bytes(bad_ver))
        except QueryError as exc:
            check("Unsupported query version" in str(exc), f"Unexpected error: {exc}")
        else:
            raise QueryError("Unsupported version accepted")

        # F6: Omitted optional request dict defaults (version, hash_suite, proof_to) match after codec round-trip
        min_req = {"op": OP_LIST_REQ, "root_type": SCOPE_STRUCT, "root_id": par_sr, "start_index": 0, "count": 512}
        wire_resp = decode_message(encode_message(respond(decode_message(encode_message(min_req)), prov_meta)))
        check(verify_response(min_req, wire_resp)["status"] == STATUS_VERIFIED,
              "F6 omitted defaults failed verification after binary round-trip")
        direct_resp = respond(min_req, prov_meta)
        check(verify_response(min_req, direct_resp)["status"] == STATUS_VERIFIED,
              "F6 omitted defaults failed direct Python API round-trip")

        # F7: Duplicate payload paths fall back to intact second copy when first copy is damaged
        dup_src = tdir / "dup_payload"
        dup_src.mkdir()
        dup_bytes = b"duplicate-content-for-query-fallback"
        (dup_src / "a_copy.bin").write_bytes(dup_bytes)
        (dup_src / "b_copy.bin").write_bytes(dup_bytes)
        dup_arbiv = tdir / "dup-query.arbiv"
        core.cmd_create(argparse.Namespace(
            dir=str(dup_src), output=str(dup_arbiv), mode="set", name="dup-q",
            parent=None, mount=None, bundle_mounts=False, cache_layer=None,
            include_content_root=False, peer=None, tracker=None,
        ))
        _, _, dup_info, _ = core.load_arbiv_file(dup_arbiv)
        fr_dup = dup_info["live_files"][0]["file_root"]
        (dup_src / "a_copy.bin").write_bytes(b"CORRUPTED" * 4)
        prov_dup = ArchiveProvider.from_arbiv(dup_arbiv, payload_dir=dup_src, arbiv_repo=args.arbiv_repo)
        req_dup = {"op": OP_HASH_REQ, "file_root": fr_dup, "base_layer": 0, "index": 0, "count": 1, "proof_to": 2}
        res_dup = verify_response(req_dup, respond(req_dup, prov_dup))
        check(res_dup["status"] == STATUS_VERIFIED and res_dup["nodes"] == [H(dup_bytes)],
              f"F7 duplicate payload candidate fallback failed: {res_dup}")

        # F9: Invalid .arbiv translates core.ArbivError into QueryError cleanly
        bad_arbiv = tdir / "bad.arbiv"
        bad_arbiv.write_bytes(b"not-cbor")
        try:
            ArchiveProvider.from_arbiv(bad_arbiv, arbiv_repo=args.arbiv_repo)
        except QueryError as exc:
            check("Core Layer 1 manifest validation failed" in str(exc), f"Unexpected F9 error: {exc}")
        else:
            raise QueryError("F9: invalid .arbiv did not raise QueryError")

    print(f"All arbiv-query selftest checks passed (vectors={vec_path}).")
    return EXIT_OK


def main():
    ap = argparse.ArgumentParser(prog="arbiv-query", description="Arbiv Query v1.0.0 reference CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_req = sub.add_parser("request", help="Encode a binary Query request")
    rsub = p_req.add_subparsers(dest="kind", required=True)

    r_h = rsub.add_parser("hash", help="Encode HASH_REQ")
    r_h.add_argument("--file-root", required=True)
    r_h.add_argument("--base-layer", type=int, default=0)
    r_h.add_argument("--index", type=int, default=0)
    r_h.add_argument("--count", type=int, default=0)
    r_h.add_argument("--proof-to", type=int, default=0, choices=(0, 1, 2))

    r_m = rsub.add_parser("manifest", help="Encode MANIFEST_REQ")
    r_m.add_argument("--manifest-id", required=True)
    r_m.add_argument("--offset", type=int, default=0)
    r_m.add_argument("--length", type=int, default=MAX_MANIFEST_CHUNK)

    r_p = rsub.add_parser("proof", help="Encode PROOF_REQ")
    r_p.add_argument("--root-type", type=int, required=True, choices=(2, 3, 4))
    r_p.add_argument("--root-id", required=True)
    r_p.add_argument("--mode", type=int, default=2, choices=(0, 1, 2))
    r_p.add_argument("--entry-kind", "--entry-op", dest="entry_kind", type=int, default=None, choices=(0, 1))
    r_p.add_argument("--entry-root", "--file-root", dest="entry_root")
    r_p.add_argument("--value", type=int, default=0)

    r_l = rsub.add_parser("list", help="Encode LIST_REQ")
    r_l.add_argument("--root-type", type=int, required=True, choices=(2, 3, 4))
    r_l.add_argument("--root-id", required=True)
    r_l.add_argument("--start-index", type=int, default=0)
    r_l.add_argument("--count", type=int, default=MAX_LIST_COUNT)
    r_l.add_argument("--proof-to", type=int, default=0, choices=(0, 1, 2))

    for rp in (r_h, r_m, r_p, r_l):
        rp.add_argument("-o", "--output", default="-", help="Output file or '-' for stdout")
        rp.add_argument("--force", action="store_true", help="Overwrite existing output file")
        rp.set_defaults(fn=cmd_request)

    p_rsp = sub.add_parser("respond", help="Answer a binary Query request from an .arbiv archive")
    p_rsp.add_argument("arbiv")
    p_rsp.add_argument("--payload-dir", help="Optional local payload directory for uncached file layers")
    p_rsp.add_argument("--include-historical-files", action="store_true",
                       help="Also authorize tombstoned log file_roots (default: live files only)")
    p_rsp.add_argument("-i", "--input", default="-", help="Request file or '-' for stdin")
    p_rsp.add_argument("-o", "--output", default="-", help="Response file or '-' for stdout")
    p_rsp.add_argument("--force", action="store_true", help="Overwrite existing output file")
    p_rsp.add_argument("--arbiv-repo", help="Explicit path to arbiv repository")
    p_rsp.set_defaults(fn=cmd_respond)

    p_ver = sub.add_parser("verify", help="Verify a Query response against an expected request")
    p_ver.add_argument("-q", "--request", required=True, help="Request file or '-'")
    p_ver.add_argument("-r", "--response", required=True, help="Response file or '-'")
    p_ver.add_argument("--known-length", type=int, help="Authenticated file length (for proof_to=1)")
    p_ver.add_argument("--known-count", type=int, help="Authenticated collection item_count (for mode=1)")
    p_ver.add_argument("--peak", action="append", help="Authenticated peak hash hex (repeatable, decreasing height)")
    p_ver.add_argument("--expected-node",
                       help="Caller-bound expected folded node hash hex for this file_root & coordinates (proof_to=0)")
    p_ver.add_argument("--arbiv-repo", help="Explicit path to arbiv repository")
    p_ver.set_defaults(fn=cmd_verify)

    p_ins = sub.add_parser("inspect", help="Decode and pretty-print a binary Query message")
    p_ins.add_argument("input", nargs="?", default="-", help="Message file or '-' for stdin")
    p_ins.set_defaults(fn=cmd_inspect)

    p_st = sub.add_parser("selftest", help="Verify canonical vectors and run offline responder/verifier tests")
    p_st.add_argument("vectors", nargs="?")
    p_st.add_argument("--arbiv-repo", help="Explicit path to arbiv repository")
    p_st.set_defaults(fn=cmd_selftest)

    args = ap.parse_args()
    try:
        rc = args.fn(args)
        sys.exit(rc if isinstance(rc, int) else EXIT_OK)
    except QueryLimitError as exc:
        print(f"pending: {exc}", file=sys.stderr)
        sys.exit(EXIT_PENDING)
    except (QueryError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERR)


if __name__ == "__main__":
    main()
