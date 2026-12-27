#!/usr/bin/env python3
"""Arbiv v1.0.0 offline reference CLI (Python 3.8+, standard library only)."""

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import stat
import struct
import sys
import tempfile
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import quote, unquote

B = 16384
HASH_SUITE = 1
MANIFEST_VERSION = 1

T_FILE_LEAF, T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT = 0x00, 0x01, 0x02, 0x03
T_CONT_LEAF, T_CONT_NODE, T_CONT_BAG, T_CONT_ROOT = 0x04, 0x05, 0x06, 0x07
T_LOG_LEAF, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT = 0x08, 0x09, 0x0A, 0x0B
T_DIR_LEAF, T_DIR_NODE, T_DIR_BAG, T_DIR_ROOT = 0x0C, 0x0D, 0x0E, 0x0F
T_MANIFEST = 0x10

LOG_OP_DELETE, LOG_OP_ADD = 0x00, 0x01
DIR_KIND_DIR, DIR_KIND_FILE = 0x00, 0x01
MODE_SET, MODE_LOG = 0, 1

# Top-level canonical manifest integer keys (CORE.md §3.1)
MK_VERSION = 0
MK_HASH_SUITE = 1
MK_MODE = 2
MK_BODY_ROOT = 3
MK_LOG_ROOT = 4
MK_STRUCT_ROOT = 5
MK_CONTENT_ROOT = 6
MK_DIRS = 7
MK_TOMBSTONES = 8
MK_NAME = 9
MK_PARENTS = 10
MK_ATTRS = 11
MK_ENTRY_ATTRS = 12
ALLOWED_MANIFEST_KEYS = set(range(13))

UINT64_MAX = (1 << 64) - 1
MAX_CBOR_DEPTH = 128
MAX_PATH_DEPTH = 128
MAX_MOUNT_DEPTH = 64
MAX_EXPANDED_MOUNTS = 100000
MAX_MATERIALIZED_ENTRIES = 10000000
MAX_LOG_OPS = 20000000

EXIT_OK = 0
EXIT_ERR = 1
EXIT_INCOMPLETE = 3

WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

KNOWN_WRAPPER_KEYS = {"manifest", "trackers", "webseeds", "peers", "manifests", "hash_cache"}


class ArbivError(Exception):
    pass


class ArbivLimitError(ArbivError):
    pass


def check(cond: bool, msg: str):
    if not cond:
        raise ArbivError(msg)


def popcount(x: int) -> int:
    return bin(x).count("1")


def H(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def u64_be(x: int) -> bytes:
    return struct.pack(">Q", x)


def u8(x: int) -> bytes:
    return bytes([x])


def is_uint(x, limit: int = UINT64_MAX) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= limit


def sanitize_terminal(text: str) -> str:
    return "".join(ch if (ch.isprintable() and ord(ch) >= 0x20) else f"\\x{ord(ch):02x}" for ch in text)


def is_same_path(a: Path, b: Path) -> bool:
    try:
        return a.exists() and b.exists() and os.path.samefile(a, b)
    except OSError:
        return False


def atomic_write(path: Path, data: bytes, overwrite: bool = False):
    if not overwrite and (path.exists() or is_link_or_junction(path)):
        raise ArbivError(f"Output file already exists: {path} (pass --force to overwrite)")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".arbiv.tmp.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if not overwrite and (path.exists() or is_link_or_junction(path)):
            raise ArbivError(f"Output file already exists: {path} (pass --force to overwrite)")
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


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


def verify_mmr_proof(
    leaf_count: int, root_count: int, start_pos: int, start_h: int,
    node: bytes, siblings, to_root: bool, expected: bytes,
    tag_node: int, tag_bag: int, tag_root: int,
) -> bool:
    if (
        not is_uint(leaf_count) or leaf_count == 0
        or not is_uint(root_count)
        or not is_uint(start_pos)
        or not is_uint(start_h, 63)
        or start_pos >= (leaf_count >> start_h)
    ):
        return False
    if not isinstance(node, bytes) or len(node) != 32:
        return False
    if not isinstance(expected, bytes) or len(expected) != 32:
        return False
    if not isinstance(siblings, (list, tuple)):
        return False
    if not (is_uint(tag_node, 255) and is_uint(tag_bag, 255) and is_uint(tag_root, 255)):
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
    if any(not isinstance(s, bytes) or len(s) != 32 for s in siblings):
        return False

    cur = node
    idx = start_pos
    s_idx = 0
    for t in range(base_steps):
        sib = siblings[s_idx]
        s_idx += 1
        left, right = (sib, cur) if (idx & 1) else (cur, sib)
        cur = H(u8(tag_node) + u8(start_h + t + 1) + left + right)
        idx >>= 1

    if not to_root:
        return cur == expected

    if peak_count > 1 and peak_idx < peak_count - 1:
        cur = H(u8(tag_bag) + cur + siblings[s_idx])
        s_idx += 1
    for _ in range(peak_idx):
        cur = H(u8(tag_bag) + siblings[s_idx] + cur)
        s_idx += 1

    return H(u8(tag_root) + u64_be(root_count) + cur) == expected


class FileBlockDigestAccumulator:
    """O(log n)-RAM streaming accumulator consuming 32-byte primitive SHA-256 block digests."""

    def __init__(self, cache_layer=None):
        if cache_layer is not None:
            check(is_uint(cache_layer, 63), f"Invalid cache_layer: {cache_layer!r}")
        self.cache_layer = cache_layer
        self.stack = []
        self.cached = []
        self.leaf_count = 0

    def push(self, block_digest: bytes):
        check(isinstance(block_digest, bytes) and len(block_digest) == 32,
              "Primitive block digest must be 32 bytes")
        self.leaf_count += 1
        if self.cache_layer == 0:
            self.cached.append(block_digest)
        cur_h, cur_hash = 0, H(u8(T_FILE_LEAF) + block_digest)
        while self.stack and self.stack[-1][0] == cur_h:
            _, left_hash = self.stack.pop()
            cur_h += 1
            cur_hash = H(u8(T_FILE_NODE) + u8(cur_h) + left_hash + cur_hash)
            if self.cache_layer is not None and self.cache_layer > 0 and cur_h == self.cache_layer:
                self.cached.append(cur_hash)
        self.stack.append((cur_h, cur_hash))

    def finish(self, length: int):
        check(is_uint(length), f"Invalid file byte length: {length!r}")
        if length == 0:
            check(self.leaf_count == 0, "Zero-length file must have 0 block digests")
            return 0, 0, EMPTY_FILE_ROOT, [], None
        expected_n = (length - 1) // B + 1
        check(self.leaf_count == expected_n,
              f"Block digest count mismatch: got {self.leaf_count}, expected {expected_n} for length {length}")
        root = bag_and_root(length, [p[1] for p in self.stack], T_FILE_BAG, T_FILE_ROOT)
        cache_entry = None
        k = self.cache_layer
        if k is not None and (self.leaf_count >> k) > 0:
            tail = [p[1] for p in self.stack if p[0] < k]
            cache_entry = {"layer": k, "hashes": b"".join(self.cached)}
            if tail:
                cache_entry["tail_peaks"] = b"".join(tail)
        return length, expected_n, root, list(self.stack), cache_entry


def compute_file_root_from_block_digests(length: int, block_digests, cache_layer=None):
    """Compute Core §2.2 file_root, peaks, and optional hash_cache from ordered 16 KiB SHA-256 block digests."""
    check(is_uint(length), f"Invalid file byte length: {length!r}")
    expected_n = 0 if length == 0 else (length - 1) // B + 1
    acc = FileBlockDigestAccumulator(cache_layer=cache_layer)
    for digest in block_digests:
        check(acc.leaf_count < expected_n,
              f"Too many block digests: exceeded expected count {expected_n} for length {length}")
        acc.push(digest)
    return acc.finish(length)


def compute_bytes_file_root(data: bytes) -> bytes:
    """Compute Core §2.2 file_root over an in-memory byte string using O(log n) peak stack."""
    L = len(data)
    if L == 0:
        return EMPTY_FILE_ROOT
    mv = memoryview(data)
    acc = FileBlockDigestAccumulator(cache_layer=None)
    for off in range(0, L, B):
        acc.push(hashlib.sha256(mv[off:off + B]).digest())
    return acc.finish(L)[2]


def hash_file_stream(path: Path, cache_layer=None):
    """Stream a file in 16 KiB blocks using O(log n) RAM (plus optional layer-K cache)."""
    acc = FileBlockDigestAccumulator(cache_layer=cache_layer)
    total_len = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(B)
            if not chunk:
                break
            total_len += len(chunk)
            acc.push(H(chunk))
    return acc.finish(total_len)


def compute_content_root(entries) -> bytes:
    inv = {}
    for fr, ln in entries:
        if fr in inv:
            check(inv[fr] == ln, "Conflicting length for duplicate file_root")
        else:
            inv[fr] = ln
    uniq = sorted(inv.items(), key=lambda x: x[0])
    leaves = [H(u8(T_CONT_LEAF) + fr + u64_be(ln)) for fr, ln in uniq]
    peaks = mmr_peaks(leaves, T_CONT_NODE, 0)
    return bag_and_root(len(uniq), [p[1] for p in peaks], T_CONT_BAG, T_CONT_ROOT)


def log_leaf_hash(op: int, fr: bytes, value: int) -> bytes:
    return H(u8(T_LOG_LEAF) + u8(op) + fr + u64_be(value))


def compute_log_root(ops):
    leaves = [log_leaf_hash(op, fr, val) for op, fr, val in ops]
    peaks = mmr_peaks(leaves, T_LOG_NODE, 0)
    return bag_and_root(len(ops), [p[1] for p in peaks], T_LOG_BAG, T_LOG_ROOT), peaks


def compute_dir_root_from_descs(unique_descs) -> bytes:
    if not unique_descs:
        return EMPTY_DIR_ROOT
    leaves = [H(u8(T_DIR_LEAF) + u8(k) + r) for k, r in unique_descs]
    peaks = mmr_peaks(leaves, T_DIR_NODE, 0)
    return bag_and_root(len(unique_descs), [p[1] for p in peaks], T_DIR_BAG, T_DIR_ROOT)


def compute_struct_root(live_files, empty_dirs, mounts=()) -> bytes:
    dirs = {()}

    def ensure_dir(p):
        for k in range(len(p) + 1):
            dirs.add(p[:k])

    for d in empty_dirs:
        ensure_dir(tuple(d))
    child_files = defaultdict(list)
    child_dirs = defaultdict(set)
    child_mounts = defaultdict(list)
    for fe in live_files:
        parent = tuple(fe["path"])[:-1]
        ensure_dir(parent)
        child_files[parent].append(fe["file_root"])
    for m in mounts:
        parent = tuple(m["path"])[:-1]
        ensure_dir(parent)
        child_mounts[parent].append(m["struct_root"])
    for d in dirs:
        if d != ():
            child_dirs[d[:-1]].add(d)

    memo = {}
    for d in sorted(dirs, key=len, reverse=True):
        descs = {(DIR_KIND_DIR, memo[sd]) for sd in child_dirs[d]}
        descs.update((DIR_KIND_DIR, msr) for msr in child_mounts[d])
        descs.update((DIR_KIND_FILE, fr) for fr in child_files[d])
        memo[d] = compute_dir_root_from_descs(sorted(descs))
    return memo[()]


# --- Core Deterministic CBOR (RFC 8949 §4.2.1) & Definite-Length Wrapper CBOR ---

def cbor_head(major: int, n: int) -> bytes:
    p = major << 5
    if n < 24:
        return bytes([p | n])
    if n < 256:
        return bytes([p | 24, n])
    if n < 65536:
        return bytes([p | 25]) + struct.pack(">H", n)
    if n < 2**32:
        return bytes([p | 26]) + struct.pack(">I", n)
    if n < 2**64:
        return bytes([p | 27]) + struct.pack(">Q", n)
    raise ArbivError(f"CBOR integer out of uint64 range: {n}")


def cbor_encode(obj) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        if obj < 0:
            return cbor_head(1, -1 - obj)
        return cbor_head(0, obj)
    if isinstance(obj, bytes):
        return cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        try:
            b = obj.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ArbivError(f"Invalid UTF-8 string: {exc}") from exc
        return cbor_head(3, len(b)) + b
    if isinstance(obj, list):
        return cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        items = [(cbor_encode(k), cbor_encode(v)) for k, v in obj.items()]
        items.sort(key=lambda kv: kv[0])
        return cbor_head(5, len(items)) + b"".join(k + v for k, v in items)
    raise ArbivError(f"Unsupported CBOR type: {type(obj).__name__}")


def _cbor_decode(data: bytes, pos: int, canonical: bool, allow_any: bool, depth: int = 0):
    if depth > MAX_CBOR_DEPTH:
        raise ArbivLimitError(f"CBOR nesting depth exceeded limit ({MAX_CBOR_DEPTH})")
    if pos >= len(data):
        raise ArbivError("Truncated CBOR")
    head = data[pos]
    pos += 1
    major, ai = head >> 5, head & 0x1F
    if major == 7:
        if head == 0xF4:
            return False, pos
        if head == 0xF5:
            return True, pos
        if allow_any:
            if ai < 24:
                return ("simple", ai), pos
            if ai == 24:
                if pos >= len(data):
                    raise ArbivError("Truncated simple value")
                if data[pos] < 32:
                    raise ArbivError("Invalid two-byte CBOR simple value (< 32)")
                return ("simple", data[pos]), pos + 1
            if ai in (25, 26, 27):
                sz = 1 << (ai - 24)
                if pos + sz > len(data):
                    raise ArbivError("Truncated float")
                return ("float", data[pos:pos + sz]), pos + sz
        raise ArbivError(f"Disallowed CBOR simple/float byte 0x{head:02x}")
    if major == 6 and not allow_any:
        raise ArbivError("CBOR tags are disallowed in manifests")
    if ai < 24:
        val = ai
    elif ai == 24:
        if pos + 1 > len(data):
            raise ArbivError("Truncated CBOR uint8")
        val = data[pos]; pos += 1
        if canonical and val < 24:
            raise ArbivError("Non-minimal CBOR uint8")
    elif ai == 25:
        if pos + 2 > len(data):
            raise ArbivError("Truncated CBOR uint16")
        val = struct.unpack(">H", data[pos:pos + 2])[0]; pos += 2
        if canonical and val < 256:
            raise ArbivError("Non-minimal CBOR uint16")
    elif ai == 26:
        if pos + 4 > len(data):
            raise ArbivError("Truncated CBOR uint32")
        val = struct.unpack(">I", data[pos:pos + 4])[0]; pos += 4
        if canonical and val < 65536:
            raise ArbivError("Non-minimal CBOR uint32")
    elif ai == 27:
        if pos + 8 > len(data):
            raise ArbivError("Truncated CBOR uint64")
        val = struct.unpack(">Q", data[pos:pos + 8])[0]; pos += 8
        if canonical and val < 2**32:
            raise ArbivError("Non-minimal CBOR uint64")
    else:
        raise ArbivError(f"Indefinite or invalid CBOR ai={ai}")

    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major == 2:
        end = pos + val
        if end > len(data):
            raise ArbivError("Truncated CBOR bstr")
        return data[pos:end], end
    if major == 3:
        end = pos + val
        if end > len(data):
            raise ArbivError("Truncated CBOR tstr")
        try:
            return data[pos:end].decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise ArbivError(f"Invalid UTF-8 in CBOR tstr: {exc}") from exc
    if major == 4:
        arr = []
        for _ in range(val):
            item, pos = _cbor_decode(data, pos, canonical, allow_any, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        out, prev_kb = {}, None
        for _ in range(val):
            if pos >= len(data):
                raise ArbivError("Truncated CBOR map key")
            key_major = data[pos] >> 5
            if canonical:
                if key_major not in (0, 3):
                    raise ArbivError("Manifest CBOR map keys must be unsigned integers or UTF-8 text strings")
            elif key_major not in (0, 1, 2, 3):
                raise ArbivError("Wrapper CBOR map keys must be tstr, bstr, or int")
            k_start = pos
            k, pos = _cbor_decode(data, pos, canonical, allow_any, depth + 1)
            if canonical:
                kb = data[k_start:pos]
                if prev_kb is not None and not (prev_kb < kb):
                    raise ArbivError("Non-canonical key order or duplicate key in CBOR map")
                prev_kb = kb
            elif k in out:
                raise ArbivError("Duplicate key in CBOR map")
            v, pos = _cbor_decode(data, pos, canonical, allow_any, depth + 1)
            out[k] = v
        return out, pos
    if major == 6:
        inner, pos = _cbor_decode(data, pos, canonical, allow_any, depth + 1)
        return ("tag", val, inner), pos
    raise ArbivError(f"Invalid CBOR major={major}")


def decode_canonical_manifest(raw: bytes) -> dict:
    obj, pos = _cbor_decode(raw, 0, canonical=True, allow_any=False)
    if pos != len(raw) or not isinstance(obj, dict):
        raise ArbivError("Manifest must be exactly one canonical CBOR map with no trailing bytes")
    return obj


def decode_wrapper(raw: bytes) -> dict:
    obj, pos = _cbor_decode(raw, 0, canonical=False, allow_any=True)
    if pos != len(raw) or not isinstance(obj, dict):
        raise ArbivError(".arbiv wrapper must be one definite-length CBOR map with no trailing bytes")
    if "manifest" not in obj or not isinstance(obj["manifest"], bytes):
        raise ArbivError(".arbiv wrapper missing bstr 'manifest' key")
    return obj


def parse_manifest_header_prefix(data: bytes, complete: bool = True, expected_mid: bytes = None):
    """Parse and strictly validate the deterministic CBOR header prefix (keys 0..6).

    Returns (header_len, header_dict) on success, or None if `complete=False` and `data`
    is a valid-so-far truncated prefix. Raises ArbivError on invalid header syntax/values.
    """
    n = len(data)
    if n == 0:
        if complete:
            raise ArbivError("Empty manifest")
        return None
    head = data[0]
    if not (0xA6 <= head <= 0xAD):
        raise ArbivError(f"Invalid manifest top-level map header: 0x{head:02x}")
    map_len = head & 0x1F
    fixed_prefix = b"\x00\x01\x01\x01\x02"
    if n < 7:
        if complete:
            raise ArbivError("Truncated manifest header")
        if not fixed_prefix.startswith(data[1:min(n, 6)]):
            raise ArbivError("Invalid manifest introductory header fields")
        return None
    if data[1:6] != fixed_prefix:
        raise ArbivError("Invalid manifest version/hash_suite header")
    mode = data[6]
    if mode not in (MODE_SET, MODE_LOG):
        raise ArbivError(f"Invalid manifest mode: {mode}")
    if (mode == MODE_SET and not (6 <= map_len <= 11)) or (mode == MODE_LOG and not (7 <= map_len <= 13)):
        raise ArbivError(f"Invalid manifest top-level map size {map_len} for mode {mode}")
    max_body_keys = 5 if mode == MODE_SET else 6
    if n < 42:
        if complete:
            raise ArbivError("Truncated manifest body_root header")
        if n > 7 and not b"\x03\x58\x20".startswith(data[7:min(n, 10)]):
            raise ArbivError("Invalid manifest body_root CBOR header")
        return None
    if data[7:10] != b"\x03\x58\x20":
        raise ArbivError("Invalid manifest body_root CBOR header")
    body_root = data[10:42]
    if body_root == EMPTY_FILE_ROOT:
        raise ArbivError("Manifest body_root must not be EMPTY_FILE_ROOT")

    hdr = {"map_len": map_len, "version": 1, "hash_suite": 1, "mode": mode, "body_root": body_root}
    pos = 42
    hdr_keys = 4

    def _read_hash_field(expected_key: int, name: str):
        nonlocal pos, hdr_keys
        exp_pfx = bytes([expected_key, 0x58, 0x20])
        if n < pos + 35:
            if complete:
                raise ArbivError(f"Truncated manifest {name} header")
            if n > pos and not exp_pfx.startswith(data[pos:min(n, pos + 3)]):
                raise ArbivError(f"Invalid manifest {name} CBOR header")
            return None
        if data[pos:pos + 3] != exp_pfx:
            raise ArbivError(f"Invalid manifest {name} CBOR header")
        val = data[pos + 3:pos + 35]
        pos += 35
        hdr_keys += 1
        return val

    if mode == MODE_LOG:
        lr = _read_hash_field(MK_LOG_ROOT, "log_root")
        if lr is None:
            return None
        hdr["log_root"] = lr

    sr = _read_hash_field(MK_STRUCT_ROOT, "struct_root")
    if sr is None:
        return None
    hdr["struct_root"] = sr
    can_omit_content = hdr_keys + 1 <= map_len <= hdr_keys + max_body_keys
    can_have_content = hdr_keys + 2 <= map_len <= hdr_keys + 1 + max_body_keys

    if n == pos:
        if complete:
            raise ArbivError("Manifest missing body (key 7 dirs)")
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
    if nxt == MK_CONTENT_ROOT:
        if not can_have_content:
            raise ArbivError(f"Manifest map_len {map_len} cannot accommodate key 6 (content_root)")
        cr = _read_hash_field(MK_CONTENT_ROOT, "content_root")
        if cr is None:
            return None
        hdr["content_root"] = cr
        if n > pos and data[pos] != MK_DIRS:
            raise ArbivError(f"Expected manifest body key 7 (dirs) at offset {pos}, got 0x{data[pos]:02x}")
    elif nxt == MK_DIRS:
        if not can_omit_content:
            raise ArbivError(f"Manifest map_len {map_len} requires key 6 (content_root)")
    else:
        raise ArbivError(f"Expected key 6 (content_root) or 7 (dirs) at offset {pos}, got 0x{nxt:02x}")

    if complete and (n <= pos or data[pos] != MK_DIRS):
        raise ArbivError("Manifest missing body starting at key 7 (dirs)")
    return pos, hdr


def manifest_id_of(raw: bytes, verify_body: bool = True) -> bytes:
    """Compute manifest_id = H(0x10 || header_bytes) and optionally verify body_root == file_root(body_bytes)."""
    header_len, hdr = parse_manifest_header_prefix(raw, complete=True)
    if verify_body:
        if compute_bytes_file_root(raw[header_len:]) != hdr["body_root"]:
            raise ArbivError("Manifest body_root verification failed")
    return H(u8(T_MANIFEST) + raw[:header_len])


# --- Manifest Construction, Normalization & Validation ---

def validate_segment(seg):
    if not isinstance(seg, bytes) or seg in (b"", b".", b"..") or b"/" in seg or b"\x00" in seg:
        raise ArbivError(f"Invalid path segment: {seg!r}")
    return seg


def validate_path(p) -> tuple:
    if not isinstance(p, list) or not p:
        raise ArbivError("Path must be a non-empty array of bstr segments")
    if len(p) > MAX_PATH_DEPTH:
        raise ArbivLimitError(f"Path depth exceeded limit ({MAX_PATH_DEPTH})")
    for seg in p:
        validate_segment(seg)
    return tuple(p)


def parse_cli_relpath(rel_str: str) -> list:
    segs = [os.fsencode(s) for s in rel_str.split("/")]
    validate_path(segs)
    return segs


def validate_attrs(obj, top: bool = True, depth: int = 0):
    if depth > MAX_CBOR_DEPTH:
        raise ArbivLimitError("attrs nesting depth exceeded limit")
    if not isinstance(obj, dict):
        raise ArbivError("attrs must be a CBOR map")
    if top and not obj:
        raise ArbivError("attrs must be omitted when empty")
    for k, v in obj.items():
        if not isinstance(k, str):
            raise ArbivError("attrs map keys must be UTF-8 text strings")
        _validate_attr_value(v, depth + 1)


def _validate_attr_value(v, depth: int):
    if depth > MAX_CBOR_DEPTH:
        raise ArbivLimitError("attrs nesting depth exceeded limit")
    if isinstance(v, dict):
        validate_attrs(v, top=False, depth=depth)
    elif isinstance(v, list):
        for item in v:
            _validate_attr_value(item, depth + 1)
    elif isinstance(v, bool):
        return
    elif isinstance(v, int):
        if not (-(1 << 64) <= v <= UINT64_MAX):
            raise ArbivError("attrs integer out of RFC 8949 range")
    elif not isinstance(v, (bytes, str)):
        raise ArbivError("Disallowed type in attrs")


def check_disjoint_paths(paths):
    ordered = sorted(paths)
    for prev_p, cur_p in zip(ordered, ordered[1:]):
        if cur_p[:len(prev_p)] == prev_p:
            raise ArbivError(f"Duplicate or prefix-colliding path: {prev_p!r} vs {cur_p!r}")


def build_manifest(
    mode: str = "set",
    live_files=(),
    empty_dirs=(),
    mounts=(),
    dir_attrs=None,
    tombstones=(),
    name=None,
    parents=(),
    attrs=None,
    include_content_root: bool = False,
    content_root_override=None,
):
    """Build and locally validate a canonical v1 manifest from normalized logical structures.

    Occurrence attributes live on each logical file/mount dict (`"attrs"`) and in
    `dir_attrs` (`{path_tuple: attrs_dict}`, with `()` for the root directory), and are
    assigned fresh serialization-local BFS ordinals (0..N) during canonical encoding.
    """
    check(mode in ("set", "log"), f"Invalid mode: {mode!r}")
    mode_int = MODE_SET if mode == "set" else MODE_LOG
    live_files = list(live_files)
    empty_dirs = [validate_path(list(d)) for d in empty_dirs]
    mounts = list(mounts)
    tombstones = list(tombstones)
    dir_attrs_norm = {}
    if dir_attrs:
        for dp, dv in dir_attrs.items():
            dt = () if not dp else validate_path(list(dp))
            if dv:
                validate_attrs(dv, top=True)
                dir_attrs_norm[dt] = dv

    if mode_int == MODE_LOG:
        check(not mounts, "mounts are only permitted in 'set' mode")
    else:
        check(not tombstones, "tombstones are only permitted in 'log' mode")

    file_paths = [validate_path(list(fe["path"])) for fe in live_files]
    mount_paths = [validate_path(list(mt["path"])) for mt in mounts]
    check_disjoint_paths(file_paths + empty_dirs + mount_paths)

    dirs_set = {()}

    def ensure_dir(p: tuple):
        for k in range(len(p) + 1):
            dirs_set.add(p[:k])

    for ed in empty_dirs:
        ensure_dir(ed)
    child_files = defaultdict(list)
    child_mounts = defaultdict(list)
    child_dirs = defaultdict(set)
    for fe, fp in zip(live_files, file_paths):
        parent = fp[:-1]
        ensure_dir(parent)
        child_files[parent].append((fp[-1], fe))
    for mt, mp in zip(mounts, mount_paths):
        parent = mp[:-1]
        ensure_dir(parent)
        child_mounts[parent].append((mp[-1], mt))
    for d in dirs_set:
        if d != ():
            child_dirs[d[:-1]].add(d)

    for dp in dir_attrs_norm:
        check(dp in dirs_set, f"dir_attrs path {dp!r} does not refer to an ordinary or empty directory")

    dir_root_memo = {}
    dir_records = {}
    for d in sorted(dirs_set, key=len, reverse=True):
        recs = []
        for sd in child_dirs[d]:
            dr = dir_root_memo[sd]
            recs.append(("dir", sd, [DIR_KIND_DIR, dr, sd[-1]], dir_attrs_norm.get(sd)))
        for mname, mt in child_mounts[d]:
            occ_a = mt.get("attrs")
            if occ_a:
                validate_attrs(occ_a, top=True)
            recs.append((
                "mount", None,
                [DIR_KIND_DIR, mt["struct_root"], mname, mt["manifest_id"]],
                occ_a if occ_a else None,
            ))
        for fname, fe in child_files[d]:
            occ_a = fe.get("attrs")
            if occ_a:
                validate_attrs(occ_a, top=True)
            if mode_int == MODE_SET:
                entry = [DIR_KIND_FILE, fe["file_root"], fname, fe["length"]]
            else:
                check(is_uint(fe.get("slot")), f"Missing or invalid log slot on {fe['path']!r}")
                entry = [DIR_KIND_FILE, fe["file_root"], fname, fe["length"], fe["slot"]]
            recs.append(("file", None, entry, occ_a if occ_a else None))

        recs.sort(key=lambda r: (r[2][0], r[2][1], r[2][2]))
        unique_descs = []
        prev_desc = None
        for _, _, entry, _ in recs:
            desc = (entry[0], entry[1])
            if desc != prev_desc:
                unique_descs.append(desc)
                prev_desc = desc
        dir_root_memo[d] = compute_dir_root_from_descs(unique_descs)
        dir_records[d] = recs

    entry_attrs_map = {}
    if () in dir_attrs_norm:
        entry_attrs_map[0] = dir_attrs_norm[()]

    dirs_list = []
    if dir_records[()]:
        q = deque([()])
        ordinal = 0
        while q:
            cur = q.popleft()
            inv = []
            for rtype, sub_path, entry, occ_a in dir_records[cur]:
                ordinal += 1
                inv.append(entry)
                if occ_a:
                    entry_attrs_map[ordinal] = occ_a
                if rtype == "dir" and entry[1] != EMPTY_DIR_ROOT:
                    q.append(sub_path)
            dirs_list.append(inv)

    header_m = {
        MK_VERSION: MANIFEST_VERSION,
        MK_HASH_SUITE: HASH_SUITE,
        MK_MODE: mode_int,
        MK_STRUCT_ROOT: dir_root_memo[()],
    }
    body_m = {MK_DIRS: dirs_list}

    if mode_int == MODE_LOG:
        ts_sorted = sorted(tombstones, key=lambda t: t[0])
        L_cnt, T_cnt = len(live_files), len(ts_sorted)
        check(T_cnt <= UINT64_MAX // 2 and L_cnt <= UINT64_MAX - 2 * T_cnt, "Log operation count overflow")
        M = L_cnt + 2 * T_cnt
        if M > MAX_LOG_OPS:
            raise ArbivLimitError(f"Log operation count exceeded limit ({MAX_LOG_OPS})")
        ops = [None] * M
        for fe in live_files:
            sl = fe["slot"]
            check(sl < M and ops[sl] is None, f"Invalid or duplicate live log slot {sl}")
            ops[sl] = (LOG_OP_ADD, fe["file_root"], fe["length"])
        for ds, ts, fr, ln in ts_sorted:
            check(ts < ds < M and ops[ts] is None and ops[ds] is None, f"Invalid tombstone slots ({ts}, {ds})")
            ops[ts] = (LOG_OP_ADD, fr, ln)
            ops[ds] = (LOG_OP_DELETE, fr, ts)
        lr, _ = compute_log_root(ops)
        header_m[MK_LOG_ROOT] = lr
        if ts_sorted:
            body_m[MK_TOMBSTONES] = [[ds, ts, fr, ln] for ds, ts, fr, ln in ts_sorted]

    if content_root_override is not None:
        header_m[MK_CONTENT_ROOT] = content_root_override
    elif mounts and include_content_root:
        raise ArbivError("Computing content_root with mounts requires the recursive live file inventory")
    elif (mode_int == MODE_SET and not mounts) or include_content_root:
        header_m[MK_CONTENT_ROOT] = compute_content_root([(f["file_root"], f["length"]) for f in live_files])

    if name:
        body_m[MK_NAME] = name
    if parents:
        body_m[MK_PARENTS] = sorted(set(parents))
    if attrs:
        validate_attrs(attrs, top=True)
        body_m[MK_ATTRS] = attrs
    if entry_attrs_map:
        body_m[MK_ENTRY_ATTRS] = entry_attrs_map

    body_bytes = b"".join(cbor_encode(k) + cbor_encode(body_m[k]) for k in sorted(body_m))
    header_m[MK_BODY_ROOT] = compute_bytes_file_root(body_bytes)
    total_keys = len(header_m) + len(body_m)
    header_bytes = cbor_head(5, total_keys) + b"".join(
        cbor_encode(k) + cbor_encode(header_m[k]) for k in sorted(header_m)
    )
    raw = header_bytes + body_bytes
    return raw, validate_manifest_local(raw)


def validate_manifest_local(raw: bytes):
    """Locally validate canonical manifest_bytes per CORE.md §3 and return normalized metadata."""
    raw_m = decode_canonical_manifest(raw)
    if not all(is_uint(k) for k in raw_m.keys()):
        raise ArbivError("Top-level manifest keys must be CBOR Major Type 0 unsigned integers")
    unknown = set(raw_m.keys()) - ALLOWED_MANIFEST_KEYS
    if unknown:
        raise ArbivError(f"Unknown top-level manifest keys: {sorted(unknown)}")

    ver = raw_m.get(MK_VERSION)
    if not is_uint(ver) or ver != MANIFEST_VERSION:
        raise ArbivError(f"Unsupported manifest version: {ver!r}")
    suite = raw_m.get(MK_HASH_SUITE)
    if not is_uint(suite) or suite != HASH_SUITE:
        raise ArbivError(f"Unsupported hash_suite: {suite!r}")
    mode_int = raw_m.get(MK_MODE)
    if not is_uint(mode_int, 1):
        raise ArbivError(f"Invalid mode: {mode_int!r}")
    mode_str = "set" if mode_int == MODE_SET else "log"

    body_root = raw_m.get(MK_BODY_ROOT)
    if not isinstance(body_root, bytes) or len(body_root) != 32 or body_root == EMPTY_FILE_ROOT:
        raise ArbivError("Missing or invalid body_root")

    struct_root = raw_m.get(MK_STRUCT_ROOT)
    if not isinstance(struct_root, bytes) or len(struct_root) != 32:
        raise ArbivError("Missing or invalid struct_root")
    dirs_raw = raw_m.get(MK_DIRS)
    if not isinstance(dirs_raw, list):
        raise ArbivError("Missing or invalid dirs array")

    if mode_int == MODE_SET:
        if MK_LOG_ROOT in raw_m:
            raise ArbivError("log_root must be absent in 'set' mode")
        if MK_TOMBSTONES in raw_m:
            raise ArbivError("tombstones must be absent in 'set' mode")
    else:
        lr = raw_m.get(MK_LOG_ROOT)
        if not isinstance(lr, bytes) or len(lr) != 32:
            raise ArbivError("log_root is required in 'log' mode")

    header_len, hdr = parse_manifest_header_prefix(raw, complete=True)
    body_bytes = raw[header_len:]
    if hdr["body_root"] != body_root or compute_bytes_file_root(body_bytes) != body_root:
        raise ArbivError("Manifest body_root verification failed")
    manifest_id = H(u8(T_MANIFEST) + raw[:header_len])

    if MK_NAME in raw_m:
        if not isinstance(raw_m[MK_NAME], str) or raw_m[MK_NAME] == "":
            raise ArbivError("name must be a non-empty UTF-8 text string")

    if MK_PARENTS in raw_m:
        ps = raw_m[MK_PARENTS]
        if not isinstance(ps, list) or not ps:
            raise ArbivError("parents must be a non-empty array when present")
        for p in ps:
            if not isinstance(p, bytes) or len(p) != 32:
                raise ArbivError("Each parent must be a 32-byte bstr")
        if ps != sorted(ps) or len(set(ps)) != len(ps):
            raise ArbivError("parents must be sorted strictly ascending with no duplicates")

    if MK_ATTRS in raw_m:
        validate_attrs(raw_m[MK_ATTRS], top=True)

    # BFS directory inventory validation (CORE.md §3.1)
    live_files = []
    empty_dirs = []
    mounts = []
    seen_mount_roots = {}
    seen_lengths = {}
    directory_inventories = {}
    dir_roots = {(): struct_root}
    ordinal_targets = {0: ("dir", ())}
    total_entries = 0

    if not dirs_raw:
        if struct_root != EMPTY_DIR_ROOT:
            raise ArbivError("Empty dirs requires struct_root == EMPTY_DIR_ROOT")
    else:
        q = deque([((), struct_root, 0)])
        for inv in dirs_raw:
            if not q:
                raise ArbivError("Surplus directory inventory in dirs (BFS queue exhausted)")
            cur_path, expected_dr, depth = q.popleft()
            if not isinstance(inv, list) or len(inv) == 0:
                raise ArbivError("Every directory inventory inside non-empty dirs must be non-empty")
            if depth + 1 > MAX_PATH_DEPTH:
                raise ArbivLimitError(f"Path depth exceeded limit ({MAX_PATH_DEPTH})")
            if len(inv) > UINT64_MAX - total_entries:
                raise ArbivError("Aggregate named entry count N exceeds uint64 maximum")
            if total_entries + len(inv) > MAX_MATERIALIZED_ENTRIES:
                raise ArbivLimitError(f"Materialized entry limit exceeded ({MAX_MATERIALIZED_ENTRIES})")

            prev_sort_key = None
            prev_desc = None
            unique_descs = []
            seen_names = set()
            for entry in inv:
                total_entries += 1
                if not isinstance(entry, list) or len(entry) < 3:
                    raise ArbivError("Directory entry must be a CBOR array of length >= 3")
                kind = entry[0]
                if not is_uint(kind, 1):
                    raise ArbivError(f"Invalid entry kind: {kind!r}")
                root = entry[1]
                name = entry[2]
                if not isinstance(root, bytes) or len(root) != 32:
                    raise ArbivError("Entry root must be a 32-byte bstr")
                validate_segment(name)

                sort_key = (kind, root, name)
                if prev_sort_key is not None and not (prev_sort_key < sort_key):
                    raise ArbivError("Directory entries must be sorted strictly ascending by (kind, root, name)")
                prev_sort_key = sort_key
                if name in seen_names:
                    raise ArbivError(f"Duplicate sibling name {name!r} in directory {cur_path!r}")
                seen_names.add(name)

                child_path = cur_path + (name,)
                if kind == DIR_KIND_DIR:
                    if len(entry) == 3:
                        dir_roots[child_path] = root
                        if root == EMPTY_DIR_ROOT:
                            empty_dirs.append(child_path)
                        else:
                            q.append((child_path, root, depth + 1))
                        ordinal_targets[total_entries] = ("dir", child_path)
                    elif len(entry) == 4:
                        if mode_int != MODE_SET:
                            raise ArbivError("Mounted directories are only permitted in 'set' mode")
                        cmid = entry[3]
                        if not isinstance(cmid, bytes) or len(cmid) != 32:
                            raise ArbivError("Mount manifest_id must be a 32-byte bstr")
                        if cmid in seen_mount_roots and seen_mount_roots[cmid] != root:
                            raise ArbivError("Conflicting struct_root declared for repeated mount manifest_id")
                        seen_mount_roots[cmid] = root
                        mt_rec = {"path": list(child_path), "manifest_id": cmid, "struct_root": root}
                        mounts.append(mt_rec)
                        ordinal_targets[total_entries] = ("mount", mt_rec)
                    else:
                        raise ArbivError(f"Invalid directory entry arity: {len(entry)}")
                else:
                    if mode_int == MODE_SET:
                        if len(entry) != 4:
                            raise ArbivError(f"Invalid set file entry arity: {len(entry)}")
                        ln, slot = entry[3], None
                        if not is_uint(ln):
                            raise ArbivError(f"Invalid file length: {ln!r}")
                    else:
                        if len(entry) != 5:
                            raise ArbivError(f"Invalid log file entry arity: {len(entry)}")
                        ln, slot = entry[3], entry[4]
                        if not is_uint(ln) or not is_uint(slot):
                            raise ArbivError("Invalid log file length or slot")
                    if (ln == 0) != (root == EMPTY_FILE_ROOT):
                        raise ArbivError("length == 0 iff file_root == EMPTY_FILE_ROOT violated")
                    if root in seen_lengths and seen_lengths[root] != ln:
                        raise ArbivError("Conflicting length for duplicate file_root")
                    seen_lengths[root] = ln
                    fe_rec = {"path": list(child_path), "length": ln, "file_root": root}
                    if slot is not None:
                        fe_rec["slot"] = slot
                    live_files.append(fe_rec)
                    ordinal_targets[total_entries] = ("file", fe_rec)

                desc = (kind, root)
                if desc != prev_desc:
                    unique_descs.append(desc)
                    prev_desc = desc

            calc_dr = compute_dir_root_from_descs(unique_descs)
            if calc_dr != expected_dr:
                raise ArbivError(f"Directory struct_root mismatch for {cur_path!r}")
            if calc_dr not in directory_inventories:
                directory_inventories[calc_dr] = unique_descs

        if q:
            raise ArbivError(f"Missing {len(q)} directory inventory(ies) in dirs (incomplete BFS queue)")

    # Log mode paired tombstones & exact slot bijection
    tombstones = []
    log_ops = []
    if mode_int == MODE_LOG:
        if MK_TOMBSTONES in raw_m:
            raw_ts = raw_m[MK_TOMBSTONES]
            if not isinstance(raw_ts, list) or not raw_ts:
                raise ArbivError("tombstones must be a non-empty array when present")
            prev_ds = None
            for item in raw_ts:
                if not isinstance(item, list) or len(item) != 4:
                    raise ArbivError("Each tombstone must be a 4-element array")
                ds, ts, fr, ln = item
                if not (is_uint(ds) and is_uint(ts) and isinstance(fr, bytes) and len(fr) == 32 and is_uint(ln)):
                    raise ArbivError("Invalid tombstone field types")
                if not (ts < ds):
                    raise ArbivError(f"Tombstone target_slot {ts} must be < delete_slot {ds}")
                if prev_ds is not None and not (prev_ds < ds):
                    raise ArbivError("tombstones must be sorted strictly ascending by delete_slot")
                prev_ds = ds
                if (ln == 0) != (fr == EMPTY_FILE_ROOT):
                    raise ArbivError("Tombstone length == 0 iff file_root == EMPTY_FILE_ROOT violated")
                if fr in seen_lengths and seen_lengths[fr] != ln:
                    raise ArbivError("Conflicting length for duplicate file_root in tombstones")
                seen_lengths[fr] = ln
                tombstones.append((ds, ts, fr, ln))

        L_cnt, T_cnt = len(live_files), len(tombstones)
        if T_cnt > UINT64_MAX // 2 or L_cnt > UINT64_MAX - 2 * T_cnt:
            raise ArbivError("Log operation count M exceeds uint64 maximum")
        M = L_cnt + 2 * T_cnt
        if M > MAX_LOG_OPS:
            raise ArbivLimitError(f"Log operation count exceeded limit ({MAX_LOG_OPS})")

        ops = [None] * M
        for fe in live_files:
            sl = fe["slot"]
            if sl >= M or ops[sl] is not None:
                raise ArbivError(f"Invalid or conflicting live log slot {sl} (M={M})")
            ops[sl] = (LOG_OP_ADD, fe["file_root"], fe["length"])
        for ds, ts, fr, ln in tombstones:
            if ts >= M or ds >= M or ops[ts] is not None or ops[ds] is not None:
                raise ArbivError(f"Invalid or conflicting tombstone slots ({ts}, {ds}) (M={M})")
            ops[ts] = (LOG_OP_ADD, fr, ln)
            ops[ds] = (LOG_OP_DELETE, fr, ts)
        if any(x is None for x in ops):
            raise ArbivError("Incomplete log slot bijection")
        log_ops = ops
        calc_lr, _ = compute_log_root(log_ops)
        if calc_lr != raw_m[MK_LOG_ROOT]:
            raise ArbivError("log_root verification failed")

    if body_root in seen_lengths and seen_lengths[body_root] != len(body_bytes):
        raise ArbivError("Conflicting length between body_root and archived file_root")

    # Content root validation
    if mode_int == MODE_SET and not mounts and MK_CONTENT_ROOT not in raw_m:
        raise ArbivError("content_root is required in 'set' mode without mounts")
    if MK_CONTENT_ROOT in raw_m:
        cr = raw_m[MK_CONTENT_ROOT]
        if not isinstance(cr, bytes) or len(cr) != 32:
            raise ArbivError("Invalid content_root")
        if not mounts:
            if compute_content_root([(f["file_root"], f["length"]) for f in live_files]) != cr:
                raise ArbivError("content_root verification failed")

    # Sparse ordinal entry_attrs validation & logical attachment
    dir_attrs = {}
    if MK_ENTRY_ATTRS in raw_m:
        ea = raw_m[MK_ENTRY_ATTRS]
        if not isinstance(ea, dict) or not ea:
            raise ArbivError("entry_attrs must be a non-empty CBOR map when present")
        for k, v in ea.items():
            if not is_uint(k, total_entries):
                raise ArbivError(f"entry_attrs key {k!r} must be uint in [0, {total_entries}]")
            validate_attrs(v, top=True)
            tkind, target = ordinal_targets[k]
            if tkind == "dir":
                dir_attrs[target] = v
            else:
                target["attrs"] = v

    empty_dirs.sort()
    mounts.sort(key=lambda mt: mt["path"])

    # Normalized human-readable manifest view
    norm = {
        "version": MANIFEST_VERSION,
        "hash_suite": HASH_SUITE,
        "mode": mode_str,
        "body_root": body_root,
        "struct_root": struct_root,
    }
    if MK_LOG_ROOT in raw_m:
        norm["log_root"] = raw_m[MK_LOG_ROOT]
    if MK_CONTENT_ROOT in raw_m:
        norm["content_root"] = raw_m[MK_CONTENT_ROOT]
    if MK_NAME in raw_m:
        norm["name"] = raw_m[MK_NAME]
    if MK_PARENTS in raw_m:
        norm["parents"] = list(raw_m[MK_PARENTS])
    if MK_ATTRS in raw_m:
        norm["attrs"] = raw_m[MK_ATTRS]
    if MK_ENTRY_ATTRS in raw_m:
        norm["entry_attrs"] = raw_m[MK_ENTRY_ATTRS]

    return {
        "manifest": norm,
        "raw_manifest": raw_m,
        "manifest_id": manifest_id,
        "body_root": body_root,
        "header_length": header_len,
        "body_length": len(body_bytes),
        "live_files": live_files,
        "empty_dirs": empty_dirs,
        "mounts": mounts,
        "dir_attrs": dir_attrs,
        "tombstones": tombstones,
        "seen_lengths": seen_lengths,
        "log_ops": log_ops,
        "directory_inventories": directory_inventories,
        "dir_roots": dir_roots,
        "entry_count": total_entries,
    }


def cacheable_lengths(info: dict, bundled: dict = None) -> dict:
    """Return {file_root: byte_length} eligible for wrapper hash_cache (files, tombstones, and manifest bodies)."""
    out = {}

    def _add(fr: bytes, ln: int):
        if fr in out:
            check(out[fr] == ln, "Conflicting Scope 5 byte-string length across bundled manifests")
        else:
            out[fr] = ln

    for fr, ln in info["seen_lengths"].items():
        _add(fr, ln)
    _add(info["body_root"], info["body_length"])
    if bundled:
        for bi in bundled.values():
            for fr, ln in bi["seen_lengths"].items():
                _add(fr, ln)
            _add(bi["body_root"], bi["body_length"])
    return out


def verify_hash_cache_entry(fr: bytes, length: int, entry) -> bool:
    if fr == EMPTY_FILE_ROOT or length == 0 or not isinstance(entry, dict):
        return False
    if not set(entry.keys()).issubset({"layer", "hashes", "tail_peaks"}):
        return False
    layer = entry.get("layer")
    hashes = entry.get("hashes")
    if not is_uint(layer, 63) or not isinstance(hashes, bytes):
        return False
    n = (length - 1) // B + 1
    expected_nodes = n >> layer
    if expected_nodes == 0 or len(hashes) != expected_nodes * 32:
        return False
    tail_count = popcount(n & ((1 << layer) - 1))
    if tail_count == 0:
        if "tail_peaks" in entry:
            return False
        tail_peaks = []
    else:
        tp = entry.get("tail_peaks")
        if not isinstance(tp, bytes) or len(tp) != tail_count * 32:
            return False
        tail_peaks = [tp[i:i + 32] for i in range(0, len(tp), 32)]
    if layer == 0:
        node_iter = (H(u8(T_FILE_LEAF) + hashes[i:i + 32]) for i in range(0, len(hashes), 32))
    else:
        node_iter = (hashes[i:i + 32] for i in range(0, len(hashes), 32))
    peaks = [p[1] for p in mmr_peaks(node_iter, T_FILE_NODE, start_h=layer)] + tail_peaks
    return bag_and_root(length, peaks, T_FILE_BAG, T_FILE_ROOT) == fr


def resolve_graph(root_info: dict, manifest_store: dict):
    """Resolve mounted DAG: validates intermediate recursive content_roots and cross-manifest Scope 5 lengths."""
    expanded_mounts = 0
    global_lengths = {}         # archived file lengths (live + historical Adds)
    global_scope5_lengths = {}  # all Scope 5 byte-string identities (archived files + manifest bodies)
    live_memo = {}
    depth_memo = {}
    mounts_memo = {}
    unresolved_memo = {}
    unresolved = False

    def get_live_set(info: dict):
        mid = info["manifest_id"]
        if mid in live_memo:
            return live_memo[mid]
        unique_children = []
        seen_c = set()
        for mt in info["mounts"]:
            cmid = mt["manifest_id"]
            if cmid not in seen_c:
                seen_c.add(cmid)
                unique_children.append(cmid)
        if not info["live_files"] and len(unique_children) == 1:
            res = get_live_set(manifest_store[unique_children[0]])
            live_memo[mid] = res
            return res
        local_live = {(f["file_root"], f["length"]) for f in info["live_files"]}
        for cmid in unique_children:
            local_live |= get_live_set(manifest_store[cmid])
        live_memo[mid] = local_live
        return local_live

    def walk(info: dict, depth: int) -> bool:
        nonlocal expanded_mounts, unresolved
        if depth > MAX_MOUNT_DEPTH:
            raise ArbivLimitError(f"Mount depth exceeded limit ({MAX_MOUNT_DEPTH})")
        mid = info["manifest_id"]
        if mid in depth_memo:
            if depth + depth_memo[mid] > MAX_MOUNT_DEPTH:
                raise ArbivLimitError(f"Mount depth exceeded limit ({MAX_MOUNT_DEPTH})")
            expanded_mounts += mounts_memo[mid]
            if expanded_mounts > MAX_EXPANDED_MOUNTS:
                raise ArbivLimitError(f"Expanded mount count exceeded limit ({MAX_EXPANDED_MOUNTS})")
            return unresolved_memo[mid]

        for fr, ln in info["seen_lengths"].items():
            if fr in global_lengths and global_lengths[fr] != ln:
                raise ArbivError("Cross-manifest file_root length conflict")
            if fr in global_scope5_lengths and global_scope5_lengths[fr] != ln:
                raise ArbivError("Cross-manifest Scope 5 byte-string length conflict")
            global_lengths[fr] = ln
            global_scope5_lengths[fr] = ln
        br, bl = info["body_root"], info["body_length"]
        if br in global_scope5_lengths and global_scope5_lengths[br] != bl:
            raise ArbivError("Cross-manifest Scope 5 byte-string length conflict")
        global_scope5_lengths[br] = bl

        branch_unresolved = False
        max_sub_depth = 0
        sub_mounts = 0
        for mt in info["mounts"]:
            expanded_mounts += 1
            sub_mounts += 1
            if expanded_mounts > MAX_EXPANDED_MOUNTS:
                raise ArbivLimitError(f"Expanded mount count exceeded limit ({MAX_EXPANDED_MOUNTS})")
            cmid = mt["manifest_id"]
            if cmid not in manifest_store:
                if depth + 1 > MAX_MOUNT_DEPTH:
                    raise ArbivLimitError(f"Mount depth exceeded limit ({MAX_MOUNT_DEPTH})")
                max_sub_depth = max(max_sub_depth, 1)
                unresolved = True
                branch_unresolved = True
                continue
            child_info = manifest_store[cmid]
            if child_info["manifest_id"] != cmid:
                raise ArbivError("Mounted child manifest_id mismatch")
            if child_info["manifest"]["hash_suite"] != info["manifest"]["hash_suite"]:
                raise ArbivError("Mounted child hash_suite mismatch")
            if child_info["manifest"]["struct_root"] != mt["struct_root"]:
                raise ArbivError("Mounted child struct_root mismatch")
            child_unresolved = walk(child_info, depth + 1)
            sub_mounts += mounts_memo[cmid]
            max_sub_depth = max(max_sub_depth, 1 + depth_memo[cmid])
            if child_unresolved:
                branch_unresolved = True

        depth_memo[mid] = max_sub_depth
        mounts_memo[mid] = sub_mounts
        unresolved_memo[mid] = branch_unresolved

        m = info["manifest"]
        if not branch_unresolved and info["mounts"] and "content_root" in m:
            if compute_content_root(get_live_set(info)) != m["content_root"]:
                raise ArbivError(f"Recursive content_root verification failed for {mid.hex()}")
        return branch_unresolved

    walk(root_info, 0)
    return (not unresolved), global_lengths


def collect_reachable_manifests(root_info: dict, pool: dict) -> dict:
    """Return {mid: raw_bytes} for all transitive mounts reachable from root_info."""
    out = {}

    def visit(info: dict, depth: int):
        if depth > MAX_MOUNT_DEPTH:
            raise ArbivLimitError(f"Mount depth exceeded limit ({MAX_MOUNT_DEPTH})")
        for mt in info["mounts"]:
            cmid = mt["manifest_id"]
            if cmid in pool and cmid not in out:
                raw, cinfo = pool[cmid]
                out[cmid] = raw
                visit(cinfo, depth + 1)

    visit(root_info, 0)
    return out


def extract_bundled_manifests(root_info: dict, wrapper: dict) -> dict:
    """Validate transitively reachable bundled child manifests, propagating local resource limits."""
    raw_map = wrapper.get("manifests")
    if not isinstance(raw_map, dict):
        return {}
    bundled = {}
    checked = {root_info["manifest_id"]}

    def visit(info: dict, depth: int):
        if depth > MAX_MOUNT_DEPTH:
            raise ArbivLimitError(f"Mount depth exceeded limit ({MAX_MOUNT_DEPTH})")
        for mt in info["mounts"]:
            cmid = mt["manifest_id"]
            if cmid in checked:
                continue
            checked.add(cmid)
            raw_child = raw_map.get(cmid)
            if not isinstance(raw_child, bytes):
                continue
            try:
                if manifest_id_of(raw_child, verify_body=False) != cmid:
                    continue
                if manifest_id_of(raw_child, verify_body=True) != cmid:
                    continue
                cinfo = validate_manifest_local(raw_child)
            except ArbivLimitError:
                raise
            except ArbivError:
                continue
            bundled[cmid] = cinfo
            visit(cinfo, depth + 1)

    visit(root_info, 0)
    return bundled


def load_arbiv_file(path: Path, expect_mid=None):
    wrapper = decode_wrapper(path.read_bytes())
    raw = wrapper["manifest"]
    if expect_mid is not None:
        actual_mid = manifest_id_of(raw, verify_body=True)
        if actual_mid != expect_mid:
            raise ArbivError(f"manifest_id mismatch: got {actual_mid.hex()}, expected {expect_mid.hex()}")
    info = validate_manifest_local(raw)
    bundled = extract_bundled_manifests(info, wrapper)
    return wrapper, raw, info, bundled


def format_uri(info: dict, peers=(), trackers=()) -> str:
    m = info["manifest"]
    parts = [f"s=1:{HASH_SUITE}:{info['manifest_id'].hex()}"]
    if "log_root" in m and m["log_root"] != EMPTY_LOG_ROOT:
        parts.append(f"s=2:{HASH_SUITE}:{m['log_root'].hex()}")
    if m["struct_root"] != EMPTY_DIR_ROOT:
        parts.append(f"s=3:{HASH_SUITE}:{m['struct_root'].hex()}")
    if "content_root" in m and m["content_root"] != EMPTY_CONTENT_ROOT:
        parts.append(f"s=4:{HASH_SUITE}:{m['content_root'].hex()}")
    if "name" in m:
        parts.append(f"dn={quote(m['name'], safe='')}")
    for tr in trackers:
        if isinstance(tr, str) and tr:
            parts.append(f"tr={quote(tr, safe='')}")
    for pe in peers:
        if isinstance(pe, str) and pe:
            parts.append(f"pe={quote(pe, safe=':')}")
    return "arbiv:?" + "&".join(parts)


_URI_QUERY_LITERAL_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "-._~!$&'()*+,;=:@/?"
)
_URI_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _validate_rfc3986_query(query: str):
    i, n = 0, len(query)
    while i < n:
        ch = query[i]
        if ch == "%":
            if i + 2 >= n or query[i + 1] not in _URI_HEX_CHARS or query[i + 2] not in _URI_HEX_CHARS:
                raise ArbivError(f"Malformed percent-encoding in URI value: {query!r}")
            i += 3
        elif ch in _URI_QUERY_LITERAL_CHARS:
            i += 1
        else:
            raise ArbivError(f"Disallowed character in URI query: {ch!r}")


def _percent_decode_rfc3986(v: str) -> str:
    _validate_rfc3986_query(v)
    try:
        return unquote(v, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ArbivError(f"Invalid UTF-8 in percent-encoded URI value: {exc}") from exc


def parse_uri(uri: str) -> dict:
    """Parse and validate an arbiv:? URI per CORE.md §4."""
    if not isinstance(uri, str) or any(ord(c) <= 0x20 or ord(c) >= 0x7F or c == "#" for c in uri):
        raise ArbivError("Invalid URI: must contain printable non-whitespace ASCII without fragments")
    if ":" not in uri:
        raise ArbivError("Invalid URI: missing scheme")
    scheme, rest = uri.split(":", 1)
    if scheme.lower() != "arbiv" or not rest.startswith("?"):
        raise ArbivError("Invalid arbiv URI scheme or missing '?'")
    query = rest[1:]
    if not query:
        raise ArbivError("Empty arbiv URI query")
    _validate_rfc3986_query(query)

    scopes = {}
    seen_pairs = set()
    dn = None
    trackers = []
    peers = []

    def is_canonical_dec(s: str) -> bool:
        return s.isascii() and s.isdigit() and (s == "0" or not s.startswith("0"))

    for part in query.split("&"):
        if "=" not in part:
            raise ArbivError(f"Malformed query item: {part!r}")
        k, v = part.split("=", 1)
        if not k:
            raise ArbivError(f"Empty query parameter name: {part!r}")
        if k == "s":
            pieces = v.split(":")
            if len(pieces) != 3 or not is_canonical_dec(pieces[0]) or not is_canonical_dec(pieces[1]) or not pieces[2]:
                raise ArbivError(f"Malformed s= parameter: {v!r}")
            if len(pieces[0]) > 3 or len(pieces[1]) > 3:
                raise ArbivError(f"Scope or suite out of uint8 range: {v!r}")
            sc, su, id_str = int(pieces[0]), int(pieces[1]), pieces[2]
            if sc > 255 or su > 255:
                raise ArbivError(f"Scope or suite out of uint8 range: {v!r}")
            if (sc, su) in seen_pairs:
                raise ArbivError(f"Duplicate s= for (scope={sc}, suite={su})")
            seen_pairs.add((sc, su))
            if sc not in (1, 2, 3, 4, 5) or su != HASH_SUITE:
                continue
            if len(id_str) == 64 and id_str == id_str.lower() and all(c in "0123456789abcdef" for c in id_str):
                digest = bytes.fromhex(id_str)
            elif len(id_str) == 52 and id_str == id_str.lower():
                try:
                    digest = base64.b32decode((id_str + "====").upper(), casefold=False)
                except Exception as exc:
                    raise ArbivError(f"Invalid base32 digest: {id_str!r}") from exc
                if len(digest) != 32 or base64.b32encode(digest).decode("ascii").rstrip("=").lower() != id_str:
                    raise ArbivError(f"Non-canonical base32 digest (nonzero pad bits): {id_str!r}")
            else:
                raise ArbivError(f"Invalid suite-1 digest: {id_str!r}")
            if (
                (sc == 2 and digest == EMPTY_LOG_ROOT)
                or (sc == 3 and digest == EMPTY_DIR_ROOT)
                or (sc == 4 and digest == EMPTY_CONTENT_ROOT)
                or (sc == 5 and digest == EMPTY_FILE_ROOT)
            ):
                raise ArbivError(f"Empty-state root forbidden in scope {sc}")
            scopes[sc] = digest
        elif k == "dn":
            if dn is not None:
                raise ArbivError("Duplicate dn= parameter in URI")
            dec = _percent_decode_rfc3986(v)
            if not dec:
                raise ArbivError("Empty dn= parameter in URI")
            dn = dec
        elif k == "tr":
            dec = _percent_decode_rfc3986(v)
            if not dec:
                raise ArbivError("Empty tr= parameter in URI")
            trackers.append(dec)
        elif k == "pe":
            dec = _percent_decode_rfc3986(v)
            if not dec:
                raise ArbivError("Empty pe= parameter in URI")
            peers.append(dec)

    if not scopes:
        raise ArbivError("URI contains no supported s= target")
    for pref in (1, 2, 3, 4, 5):
        if pref in scopes:
            primary = (pref, scopes[pref])
            break
    return {"primary": primary, "scopes": scopes, "dn": dn, "trackers": trackers, "peers": peers}


def _is_linklike_stat(st) -> bool:
    return (
        stat.S_ISLNK(st.st_mode)
        or bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    )


def is_link_or_junction(path) -> bool:
    try:
        st = os.lstat(os.fspath(path))
    except (FileNotFoundError, NotADirectoryError):
        return False
    return _is_linklike_stat(st)


def safe_resolve_under(base: Path, segs) -> Path:
    if is_link_or_junction(base):
        raise ArbivError(f"Base directory must not be a symlink or junction: {base}")
    cur = base
    for seg in segs:
        name = os.fsdecode(seg)
        if not name or name in (".", "..") or os.sep in name or (os.altsep and os.altsep in name) or "\x00" in name:
            raise ArbivError(f"Unsafe filesystem segment: {seg!r}")
        if os.name == "nt":
            if ":" in name or name.endswith((" ", ".")) or name.split(".", 1)[0].upper() in WIN_RESERVED_NAMES:
                raise ArbivError(f"Unsafe Windows filesystem segment: {seg!r}")
        cur = cur / name
        if is_link_or_junction(cur):
            raise ArbivError(f"Symlink or junction encountered during verification: {cur}")
    return cur


def preserve_known_wrapper_fields(
    wrapper: dict,
    raw_manifest: bytes,
    seen_lengths=None,
    warn_dropped: bool = False,
) -> dict:
    out = {"manifest": raw_manifest}
    for key in ("trackers", "webseeds", "peers"):
        val = wrapper.get(key)
        if isinstance(val, list):
            clean = [x for x in val if isinstance(x, str) and x != ""]
            if clean:
                out[key] = clean
    if seen_lengths is not None and isinstance(wrapper.get("hash_cache"), dict):
        valid_hc = {}
        for k, v in wrapper["hash_cache"].items():
            if isinstance(k, bytes) and k in seen_lengths and verify_hash_cache_entry(k, seen_lengths[k], v):
                entry = {"layer": v["layer"], "hashes": v["hashes"]}
                if "tail_peaks" in v:
                    entry["tail_peaks"] = v["tail_peaks"]
                valid_hc[k] = entry
        if valid_hc:
            out["hash_cache"] = valid_hc
    if warn_dropped:
        dropped = sorted(repr(k) for k in wrapper.keys() if k not in KNOWN_WRAPPER_KEYS)
        if dropped:
            print(
                "warning: manifest identity changed; dropped wrapper extension(s): "
                + ", ".join(dropped),
                file=sys.stderr,
            )
    return out


# --- CLI Subcommands ---

def cmd_hash(args):
    p = Path(args.file)
    length, n, root, peaks, _ = hash_file_stream(p)
    b32 = base64.b32encode(root).decode("ascii").rstrip("=").lower()
    print(f"file_root:  {root.hex()}")
    print(f"base32:     {b32}")
    print(f"length:     {length}")
    print(f"leaf_count: {n}")
    print(f"peaks:      {len(peaks)}")
    if root != EMPTY_FILE_ROOT:
        print(f"uri:        arbiv:?s=5:{HASH_SUITE}:{root.hex()}")
    return EXIT_OK


def cmd_create(args):
    source = Path(args.dir)
    if _is_linklike_stat(os.lstat(source)):
        raise ArbivError(f"Source directory must not be a symlink or reparse point: {source}")
    root_dir = Path(args.dir).resolve()
    out_path = Path(args.output)
    out_logical = out_path.parent.resolve() / out_path.name
    if not root_dir.is_dir():
        raise ArbivError(f"Not a directory: {root_dir}")
    if out_logical == root_dir or root_dir in out_logical.parents:
        raise ArbivError(f"Output path {out_path} must not be inside source directory {root_dir}")
    if args.cache_layer is not None and not (0 <= args.cache_layer <= 63):
        raise ArbivError("--cache-layer must be between 0 and 63")
    for tr in args.tracker or []:
        check(isinstance(tr, str) and tr != "", "--tracker must be non-empty")
    for pe in args.peer or []:
        check(isinstance(pe, str) and pe != "", "--peer must be non-empty")

    mounts = []
    mount_paths = set()
    child_pool = {}
    child_store = {}
    for spec in args.mount or []:
        if "=" not in spec:
            raise ArbivError(f"Invalid --mount '{spec}', expected RELPATH=CHILD.arbiv")
        rel_str, child_file = spec.split("=", 1)
        rel_segs = tuple(parse_cli_relpath(rel_str))
        c_wrapper, child_raw, child_info, child_bundled = load_arbiv_file(Path(child_file))
        mounts.append({
            "path": list(rel_segs),
            "manifest_id": child_info["manifest_id"],
            "struct_root": child_info["manifest"]["struct_root"],
        })
        mount_paths.add(rel_segs)
        child_pool[child_info["manifest_id"]] = (child_raw, child_info)
        child_store[child_info["manifest_id"]] = child_info
        if isinstance(c_wrapper.get("manifests"), dict):
            for k, ci in child_bundled.items():
                if k in c_wrapper["manifests"]:
                    child_pool[k] = (c_wrapper["manifests"][k], ci)
                    child_store[k] = ci
    mount_ancestors = set()
    for mp in mount_paths:
        for i in range(len(mp)):
            mount_ancestors.add(mp[:i])
    mounts.sort(key=lambda m: m["path"])

    files = []
    empty_dirs = []
    hash_cache = {}
    cache_layer = args.cache_layer
    skip_symlinks = bool(getattr(args, "skip_symlinks", False))
    skipped_links = 0

    def walk_dir(cur: Path, rel_segs: tuple):
        nonlocal skipped_links
        if rel_segs in mount_paths:
            return True
        has_child = rel_segs in mount_ancestors
        entries = sorted(os.scandir(cur), key=lambda e: os.fsencode(e.name))
        for de in entries:
            seg = os.fsencode(de.name)
            sub_segs = rel_segs + (seg,)
            if _is_linklike_stat(de.stat(follow_symlinks=False)):
                if sub_segs in mount_paths or sub_segs in mount_ancestors:
                    raise ArbivError(f"Mount conflicts with symlink/reparse point: {de.path}")
                if skip_symlinks:
                    skipped_links += 1
                    rel_label = sanitize_terminal("/".join(os.fsdecode(s) for s in sub_segs))
                    print(f"skipped symlink/junction: {rel_label}", file=sys.stderr)
                    continue
                raise ArbivError(f"Symlinks/junctions are not supported in v1 manifests: {de.path}")
            if sub_segs in mount_paths:
                if not de.is_dir(follow_symlinks=False):
                    raise ArbivError(f"Mount path exists on disk but is not a directory: {de.path}")
                has_child = True
                continue
            if de.is_dir(follow_symlinks=False):
                has_child = True
                if not walk_dir(Path(de.path), sub_segs):
                    empty_dirs.append(list(sub_segs))
            elif de.is_file(follow_symlinks=False):
                has_child = True
                ln, _, fr, _, ce = hash_file_stream(Path(de.path), cache_layer=cache_layer)
                files.append({"path": list(sub_segs), "length": ln, "file_root": fr})
                if ce is not None and fr not in hash_cache:
                    hash_cache[fr] = ce
            else:
                raise ArbivError(f"Unsupported special filesystem entry: {de.path}")
        return has_child

    walk_dir(root_dir, ())
    files.sort(key=lambda f: f["path"])
    empty_dirs.sort()

    if args.mode == "log":
        for idx, fe in enumerate(files):
            fe["slot"] = idx

    parents = []
    if args.parent:
        for p in args.parent:
            try:
                raw_p = bytes.fromhex(p)
            except ValueError as exc:
                raise ArbivError(f"Invalid hex --parent '{p}': {exc}") from exc
            if len(raw_p) != 32:
                raise ArbivError(f"--parent must be 32 bytes (64 hex chars): {p!r}")
            parents.append(raw_p)

    if mounts and args.mode != "set":
        raise ArbivError("--mount is only valid with --mode set")

    raw, info = build_manifest(
        mode=args.mode,
        live_files=files,
        empty_dirs=empty_dirs,
        mounts=mounts,
        name=args.name,
        parents=parents,
        include_content_root=bool(args.include_content_root),
    )
    manifest = info["manifest"]
    mounts_resolved = True
    if mounts:
        mounts_resolved, _ = resolve_graph(info, child_store)

    wrapper = {"manifest": raw}
    if args.tracker:
        wrapper["trackers"] = list(args.tracker)
    if args.peer:
        wrapper["peers"] = list(args.peer)
    if args.bundle_mounts and mounts:
        bundled = collect_reachable_manifests(info, child_pool)
        if bundled:
            wrapper["manifests"] = bundled
    if hash_cache:
        wrapper["hash_cache"] = hash_cache

    atomic_write(out_path, cbor_encode(wrapper), overwrite=getattr(args, "force", False))
    if skipped_links > 0:
        print(f"warning: skipped {skipped_links} symlink(s)/junction(s)", file=sys.stderr)
    if mounts and not mounts_resolved:
        msg = ("some transitively mounted child manifests were unresolved; bundle is partial"
               if args.bundle_mounts else
               "some transitively mounted child manifests were unresolved; recursive validation is incomplete")
        print(f"warning: {msg}", file=sys.stderr)
    print(f"Wrote {out_path} ({len(raw)} manifest bytes)")
    print(f"manifest_id:  {info['manifest_id'].hex()}")
    if "content_root" in manifest:
        print(f"content_root: {manifest['content_root'].hex()}")
    if "log_root" in manifest:
        print(f"log_root:     {manifest['log_root'].hex()}")
    print(f"struct_root:  {manifest['struct_root'].hex()}")
    print(f"uri:          {format_uri(info, args.peer or (), args.tracker or ())}")
    return EXIT_OK


def cmd_inspect(args):
    wrapper, raw, info, bundled = load_arbiv_file(Path(args.arbiv))
    m = info["manifest"]
    store = dict(bundled)
    store[info["manifest_id"]] = info
    resolved, _ = resolve_graph(info, store)
    print(f"mode:         {m['mode']}")
    if "name" in m:
        print(f"name:         {sanitize_terminal(m['name'])}")
    print(f"manifest_id:  {info['manifest_id'].hex()} ({len(raw)} bytes)")
    print(f"body_root:    {info['body_root'].hex()} ({info['header_length']}B header + {info['body_length']}B body)")
    if "content_root" in m:
        cr_note = "" if (not info["mounts"] or resolved) else " (declared; unresolved mounts pending)"
        print(f"content_root: {m['content_root'].hex()}{cr_note}")
    if "log_root" in m:
        print(f"log_root:     {m['log_root'].hex()}")
    print(f"struct_root:  {m['struct_root'].hex()}")
    total_ops = len(info["log_ops"]) if m["mode"] == "log" else len(info["live_files"])
    print(f"live_files:   {len(info['live_files'])} (tombstones: {len(info['tombstones'])}, total ops: {total_ops})")
    print(f"empty_dirs:   {len(info['empty_dirs'])}")
    print(f"mounts:       {len(info['mounts'])} (bundled reachable: {len(bundled)}, resolved: {resolved})")
    if "parents" in m:
        print(f"parents:      {len(m['parents'])}")
    if "entry_attrs" in m:
        print(f"entry_attrs:  {len(m['entry_attrs'])}")
    if isinstance(wrapper.get("hash_cache"), dict):
        all_lengths = cacheable_lengths(info, bundled)
        valid_hc = sum(
            1 for k, v in wrapper["hash_cache"].items()
            if isinstance(k, bytes) and k in all_lengths and verify_hash_cache_entry(k, all_lengths[k], v)
        )
        print(f"hash_cache:   {valid_hc}/{len(wrapper['hash_cache'])} valid")
    peers = [p for p in wrapper.get("peers", []) if isinstance(p, str) and p] if isinstance(wrapper.get("peers"), list) else []
    trackers = [t for t in wrapper.get("trackers", []) if isinstance(t, str) and t] if isinstance(wrapper.get("trackers"), list) else []
    print(f"uri:          {format_uri(info, peers, trackers)}")
    return EXIT_OK


def cmd_verify(args):
    exp = None
    if args.expect_manifest_id is not None:
        s = args.expect_manifest_id
        if len(s) != 64 or any(c not in "0123456789abcdef" for c in s):
            raise ArbivError("--expect-manifest-id requires 64 lowercase hex chars")
        exp = bytes.fromhex(s)
    _, _, info, bundled = load_arbiv_file(Path(args.arbiv), expect_mid=exp)

    store = dict(bundled)
    store[info["manifest_id"]] = info
    for cf in args.child or []:
        _, _, ci, cb = load_arbiv_file(Path(cf))
        store[ci["manifest_id"]] = ci
        store.update(cb)

    resolved, _ = resolve_graph(info, store)
    status = "resolved" if resolved else "local-only (unresolved mounts pending)"
    print(f"Manifest OK ({status}): {info['manifest_id'].hex()}")

    if args.dir is not None:
        if args.dir == "":
            raise ArbivError("Directory argument must not be empty")
        base = Path(args.dir)
        if is_link_or_junction(base):
            raise ArbivError(f"Base directory must not be a symlink or junction: {base}")
        if not base.is_dir():
            raise ArbivError(f"Not a directory: {base}")
        seen_entries = 0
        seen_mounts = 0
        skipped_mounts = 0
        failures = 0
        verbosity = getattr(args, "verbosity", "failed")

        class _FailFast(Exception):
            pass

        def rel_label(segs) -> str:
            return sanitize_terminal("/".join(os.fsdecode(s) for s in segs))

        def ok(kind: str, segs):
            if verbosity == "all":
                print(f"{kind}: {rel_label(segs)}")

        def fail(kind: str, segs, detail: str = ""):
            nonlocal failures
            failures += 1
            suffix = f" ({detail})" if detail else ""
            print(f"{kind}: {rel_label(segs)}{suffix}", file=sys.stderr)
            if verbosity == "fail-fast":
                raise _FailFast()

        def verify_tree(cur_info: dict, prefix: tuple, depth: int):
            nonlocal seen_entries, seen_mounts, skipped_mounts
            if depth > MAX_MOUNT_DEPTH:
                raise ArbivLimitError(f"Mount depth exceeded limit ({MAX_MOUNT_DEPTH})")
            for fe in cur_info["live_files"]:
                seen_entries += 1
                if seen_entries > MAX_MATERIALIZED_ENTRIES:
                    raise ArbivLimitError(f"Materialized entry limit exceeded ({MAX_MATERIALIZED_ENTRIES})")
                rel = prefix + tuple(fe["path"])
                try:
                    fpath = safe_resolve_under(base, rel)
                except ArbivError as exc:
                    fail("UNSAFE", rel, str(exc))
                    continue
                if not fpath.is_file():
                    fail("MISSING", rel)
                    continue
                try:
                    ln, _, fr, _, _ = hash_file_stream(fpath)
                except OSError as exc:
                    fail("READ_ERROR", rel, str(exc))
                    continue
                if ln != fe["length"]:
                    fail("MISMATCH", rel, f"length {ln} != expected {fe['length']}")
                elif fr != fe["file_root"]:
                    fail("MISMATCH", rel, f"file_root {fr.hex()} != expected {fe['file_root'].hex()}")
                else:
                    ok("OK", rel)
            for ed in cur_info["empty_dirs"]:
                seen_entries += 1
                if seen_entries > MAX_MATERIALIZED_ENTRIES:
                    raise ArbivLimitError(f"Materialized entry limit exceeded ({MAX_MATERIALIZED_ENTRIES})")
                rel = prefix + ed
                try:
                    dpath = safe_resolve_under(base, rel)
                except ArbivError as exc:
                    fail("UNSAFE", rel, str(exc))
                    continue
                if not dpath.is_dir():
                    fail("MISSING_DIR", rel)
                else:
                    ok("OK_DIR", rel)
            for mt in cur_info["mounts"]:
                seen_mounts += 1
                if seen_mounts > MAX_EXPANDED_MOUNTS:
                    raise ArbivLimitError(f"Expanded mount limit exceeded ({MAX_EXPANDED_MOUNTS})")
                mrel = prefix + tuple(mt["path"])
                try:
                    mpath = safe_resolve_under(base, mrel)
                except ArbivError as exc:
                    fail("UNSAFE", mrel, str(exc))
                    continue
                if not mpath.is_dir():
                    fail("MISSING_MOUNT_DIR", mrel)
                    continue
                if mt["manifest_id"] in store:
                    ok("OK_MOUNT_DIR", mrel)
                    verify_tree(store[mt["manifest_id"]], mrel, depth + 1)
                else:
                    skipped_mounts += 1
                    if verbosity == "all":
                        print(f"SKIPPED_MOUNT: {rel_label(mrel)}")

        try:
            verify_tree(info, (), 0)
        except _FailFast:
            pass
        if failures > 0:
            suffix = " (stopped on first error)" if verbosity == "fail-fast" else ""
            print(f"Verification failed against {base}: {failures} error(s){suffix}", file=sys.stderr)
            return EXIT_ERR
        if skipped_mounts > 0:
            print(f"Partial disk verification against {base} ({skipped_mounts} unresolved mount(s) skipped)")
            return EXIT_INCOMPLETE
        print(f"Disk bytes verified against {base}")

    return EXIT_OK if resolved else EXIT_INCOMPLETE


def cmd_append(args):
    wrapper, _, info, _ = load_arbiv_file(Path(args.arbiv))
    m = info["manifest"]
    if m["mode"] != "log":
        raise ArbivError("append requires a 'log' mode manifest")
    _, old_peaks = compute_log_root(info["log_ops"])
    next_slot = len(info["log_ops"])

    fpath = Path(args.file)
    out_path = Path(args.output)
    check(not is_same_path(out_path, fpath), "Output path must not overwrite input payload file")
    ln, _, fr, _, _ = hash_file_stream(fpath)
    rel_segs = parse_cli_relpath(args.target_path)
    rel_tup = tuple(rel_segs)
    new_entry = {"path": rel_segs, "length": ln, "file_root": fr, "slot": next_slot}

    new_empty_dirs = [
        ed for ed in info["empty_dirs"]
        if not (len(ed) < len(rel_tup) and rel_tup[:len(ed)] == ed)
    ]
    new_live = [dict(f) for f in info["live_files"]] + [new_entry]
    raw, new_info = build_manifest(
        mode="log",
        live_files=new_live,
        empty_dirs=new_empty_dirs,
        dir_attrs=info["dir_attrs"],
        tombstones=info["tombstones"],
        name=m.get("name"),
        parents=[info["manifest_id"]],
        attrs=m.get("attrs"),
        include_content_root=("content_root" in m),
    )

    ext = list(old_peaks)
    ch, cx = 0, log_leaf_hash(LOG_OP_ADD, fr, ln)
    while ext and ext[-1][0] == ch:
        _, lh = ext.pop()
        ch += 1
        cx = H(u8(T_LOG_NODE) + u8(ch) + lh + cx)
    ext.append((ch, cx))
    new_lr = new_info["manifest"]["log_root"]
    check(bag_and_root(next_slot + 1, [p[1] for p in ext], T_LOG_BAG, T_LOG_ROOT) == new_lr, "MMR append mismatch")

    out_w = preserve_known_wrapper_fields(
        wrapper, raw, seen_lengths=cacheable_lengths(new_info), warn_dropped=True,
    )
    atomic_write(out_path, cbor_encode(out_w), overwrite=getattr(args, "force", False))
    print(f"Appended slot {next_slot} -> {args.output}")
    print(f"manifest_id: {new_info['manifest_id'].hex()}")
    print(f"log_root:    {new_lr.hex()}")
    return EXIT_OK


def cmd_delete(args):
    wrapper, _, info, _ = load_arbiv_file(Path(args.arbiv))
    m = info["manifest"]
    if m["mode"] != "log":
        raise ArbivError("delete requires a 'log' mode manifest")
    slot = args.slot
    target = next((f for f in info["live_files"] if f["slot"] == slot), None)
    if target is None:
        raise ArbivError(f"Slot {slot} is not a live Add entry")

    _, old_peaks = compute_log_root(info["log_ops"])
    del_slot = len(info["log_ops"])
    new_live = [dict(f) for f in info["live_files"] if f["slot"] != slot]
    new_tombstones = list(info["tombstones"]) + [(del_slot, slot, target["file_root"], target["length"])]

    # M1: preserve containing ordinary directory (and its attributes) if deleting its last file
    new_empty_dirs = list(info["empty_dirs"])
    parent = tuple(target["path"])[:-1]
    if parent != ():
        still_populated = any(tuple(f["path"])[:len(parent)] == parent for f in new_live) or any(
            ed[:len(parent)] == parent for ed in new_empty_dirs
        )
        if not still_populated:
            new_empty_dirs.append(parent)

    raw, new_info = build_manifest(
        mode="log",
        live_files=new_live,
        empty_dirs=new_empty_dirs,
        dir_attrs=info["dir_attrs"],
        tombstones=new_tombstones,
        name=m.get("name"),
        parents=[info["manifest_id"]],
        attrs=m.get("attrs"),
        include_content_root=("content_root" in m),
    )

    ext = list(old_peaks)
    ch, cx = 0, log_leaf_hash(LOG_OP_DELETE, target["file_root"], slot)
    while ext and ext[-1][0] == ch:
        _, lh = ext.pop()
        ch += 1
        cx = H(u8(T_LOG_NODE) + u8(ch) + lh + cx)
    ext.append((ch, cx))
    new_lr = new_info["manifest"]["log_root"]
    check(bag_and_root(del_slot + 1, [p[1] for p in ext], T_LOG_BAG, T_LOG_ROOT) == new_lr, "MMR tombstone mismatch")

    out_w = preserve_known_wrapper_fields(
        wrapper, raw, seen_lengths=cacheable_lengths(new_info), warn_dropped=True,
    )
    atomic_write(Path(args.output), cbor_encode(out_w), overwrite=getattr(args, "force", False))
    print(f"Tombstoned slot {slot} at index {del_slot} -> {args.output}")
    print(f"manifest_id: {new_info['manifest_id'].hex()}")
    print(f"log_root:    {new_lr.hex()}")
    return EXIT_OK


def cmd_selftest(args):
    vec_path = Path(args.vectors) if args.vectors else Path(__file__).resolve().parent.parent / "test" / "core_vectors.json"
    v = json.loads(vec_path.read_text(encoding="utf-8"))

    check(v["empty_roots"]["EMPTY_FILE_ROOT"] == EMPTY_FILE_ROOT.hex(), "EMPTY_FILE_ROOT mismatch")
    check(v["empty_roots"]["EMPTY_CONTENT_ROOT"] == EMPTY_CONTENT_ROOT.hex(), "EMPTY_CONTENT_ROOT mismatch")
    check(v["empty_roots"]["EMPTY_LOG_ROOT"] == EMPTY_LOG_ROOT.hex(), "EMPTY_LOG_ROOT mismatch")
    check(v["empty_roots"]["EMPTY_DIR_ROOT"] == EMPTY_DIR_ROOT.hex(), "EMPTY_DIR_ROOT mismatch")

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)

        # 1. Streaming file hashing + MMR proofs + hash_cache against all file_vectors
        for fv in v["file_vectors"]:
            L, n = fv["length"], fv["leaf_count"]
            root = bytes.fromhex(fv["file_root"])
            tail_len = L - (n - 1) * B
            pat = b"".join(bytes([i & 0xFF]) * (tail_len if i == n - 1 else B) for i in range(n))
            pf = tdir / f"{fv['name']}.bin"
            pf.write_bytes(pat)
            s_len, s_n, s_root, s_peaks, s_cache = hash_file_stream(pf, cache_layer=2 if n == 11 else None)
            check(s_len == L and s_n == n and s_root == root, f"Streaming file_root mismatch for {fv['name']}")
            check([(h, ph.hex()) for h, ph in s_peaks] == [(p["height"], p["hash"]) for p in fv["peaks"]], "Peaks mismatch")
            for pr in fv["proofs"]:
                node = bytes.fromhex(pr["node_hash"])
                pk = bytes.fromhex(pr["peak_hash"])
                sib_p = [bytes.fromhex(s) for s in pr["siblings_to_peak"]]
                sib_r = [bytes.fromhex(s) for s in pr["siblings_to_root"]]
                check(verify_mmr_proof(n, L, pr["start_pos"], pr["start_h"], node, sib_p, False, pk, T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT), "file peak proof failed")
                check(verify_mmr_proof(n, L, pr["start_pos"], pr["start_h"], node, sib_r, True, root, T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT), "file root proof failed")
            if "hash_cache_example" in fv:
                hc = fv["hash_cache_example"]
                check(s_cache is not None and s_cache["hashes"].hex() == hc["hashes_hex"], "Streaming hash_cache hashes mismatch")
                check(s_cache.get("tail_peaks", b"").hex() == hc.get("tail_peaks_hex", ""), "Streaming hash_cache tail_peaks mismatch")
                check(verify_hash_cache_entry(root, L, s_cache), "hash_cache verification failed")
            if "hash_cache_layer0_example" in fv:
                hc0 = fv["hash_cache_layer0_example"]
                _, _, _, _, s_cache0 = hash_file_stream(pf, cache_layer=0)
                check(s_cache0 is not None and s_cache0["hashes"].hex() == hc0["hashes_hex"] and "tail_peaks" not in s_cache0,
                      "Streaming layer-0 primitive hash_cache mismatch")
                check(verify_hash_cache_entry(root, L, s_cache0), "Layer-0 primitive hash_cache verification failed")

        # 1b. Cross-check payload hashing vs compute_file_root_from_block_digests across 16 KiB & 64 KiB boundaries
        for edge_len in (0, 1, 5, 16384, 16385, 32768, 65536, 65537, 70000):
            edge_data = bytes([(i * 29 + 3) & 0xFF for i in range(edge_len)])
            ep = tdir / f"edge_{edge_len}.bin"
            ep.write_bytes(edge_data)
            prims = [H(edge_data[off:off + B]) for off in range(0, edge_len, B)]
            for cl in (None, 0, 2):
                r_stream = hash_file_stream(ep, cache_layer=cl)
                r_dig = compute_file_root_from_block_digests(edge_len, iter(prims), cache_layer=cl)
                check(r_stream == r_dig, f"Payload vs digest mismatch for length={edge_len}, cache_layer={cl}")
                if r_stream[4] is not None:
                    check(verify_hash_cache_entry(r_stream[2], edge_len, r_stream[4]),
                          f"hash_cache verify failed for length={edge_len}, cache_layer={cl}")
                    if cl == 0:
                        check(r_stream[4]["hashes"] == b"".join(prims), "Layer-0 cache did not store raw primitive digests")
                        tagged_bad = {"layer": 0, "hashes": b"".join(H(u8(T_FILE_LEAF) + d) for d in prims)}
                        check(not verify_hash_cache_entry(r_stream[2], edge_len, tagged_bad),
                              "Layer-0 cache accepted tagged leaves instead of primitive digests")
            check(compute_bytes_file_root(edge_data) == hash_file_stream(ep)[2], f"compute_bytes_file_root mismatch ({edge_len})")
        # Negative checks for compute_file_root_from_block_digests
        for bad_l, bad_digs in (
            (0, [b"\x00" * 32]),
            (16385, [b"\x00" * 32]),
            (16384, [b"\x00" * 32, b"\x00" * 32]),
            (5, [b"\x00" * 31]),
            (5, [b"\x00" * 33]),
            (5, ["00" * 32]),
            (-1, []),
            (UINT64_MAX + 1, [b"\x00" * 32]),
            (True, [b"\x00" * 32]),
            (False, []),
        ):
            try:
                compute_file_root_from_block_digests(bad_l, bad_digs)
            except ArbivError:
                pass
            else:
                raise ArbivError(f"Expected digest inventory rejection for L={bad_l!r}")

        # 2. Manifests, sharded mount resolution, wrapper, and mount_equivalence
        ms = v["manifests"]
        for key in ("set_manifest", "log_manifest", "attrs_manifest"):
            raw = bytes.fromhex(ms[key]["manifest_bytes_hex"])
            info = validate_manifest_local(raw)
            check(info["manifest_id"].hex() == ms[key]["manifest_id"], f"{key} manifest_id mismatch")

        sm = ms["sharded_manifest"]
        child_info = validate_manifest_local(bytes.fromhex(sm["child_manifest_bytes_hex"]))
        parent_info = validate_manifest_local(bytes.fromhex(sm["manifest_bytes_hex"]))
        check(child_info["manifest_id"].hex() == sm["child_manifest_id"], "child_manifest_id mismatch")
        check(parent_info["manifest_id"].hex() == sm["manifest_id"], "sharded manifest_id mismatch")
        resolved, _ = resolve_graph(parent_info, {child_info["manifest_id"]: child_info})
        check(resolved, "sharded graph failed to resolve")

        me = v["mount_equivalence"]
        ec_info = validate_manifest_local(bytes.fromhex(me["empty_child_manifest_bytes_hex"]))
        ep_info = validate_manifest_local(bytes.fromhex(me["empty_mount_parent_bytes_hex"]))
        check(ec_info["manifest_id"].hex() == me["empty_child_manifest_id"], "empty child id mismatch")
        check(ep_info["manifest_id"].hex() == me["empty_mount_parent_id"], "empty mount parent id mismatch")
        ep_res, _ = resolve_graph(ep_info, {ec_info["manifest_id"]: ec_info})
        check(ep_res, "empty mount parent failed to resolve")
        check(me["single_child_struct_root"] == me["repeated_child_struct_root"],
              "Repeated identical mounts should collapse to the same struct_root")

        sd = v["struct_deduplication"]
        fr_a = bytes.fromhex(ms["inputs"]["alpha_file_root"])
        fr_b = bytes.fromhex(ms["inputs"]["beta_file_root"])
        check(compute_struct_root([{"path": [b"d1", b"f1"], "length": 5, "file_root": fr_a}], []).hex() == sd["single_subdir_struct_root"], "single subdir struct_root mismatch")
        check(compute_struct_root([
            {"path": [b"d1", b"f1"], "length": 5, "file_root": fr_a},
            {"path": [b"d1", b"f2"], "length": 5, "file_root": fr_a},
        ], []).hex() == sd["single_subdir_struct_root"], "Duplicate sibling files should collapse")
        check(compute_struct_root([
            {"path": [b"d1", b"f1"], "length": 5, "file_root": fr_a},
            {"path": [b"d2", b"f2"], "length": 5, "file_root": fr_a},
        ], []).hex() == sd["single_subdir_struct_root"], "Duplicate identical sibling dirs should collapse")
        check(compute_struct_root([{"path": [b"f1"], "length": 5, "file_root": fr_a}], []).hex() == sd["flat_alpha_struct_root"], "flat alpha struct_root mismatch")
        check(compute_struct_root([{"path": [b"d1", b"d2", b"f1"], "length": 5, "file_root": fr_a}], []).hex() == sd["deeper_alpha_struct_root"], "deeper alpha struct_root mismatch")
        sr_pair_flat = compute_struct_root([{"path": [b"x"], "length": 5, "file_root": fr_a}, {"path": [b"y"], "length": 4, "file_root": fr_b}], []).hex()
        sr_pair_one = compute_struct_root([{"path": [b"f", b"x"], "length": 5, "file_root": fr_a}, {"path": [b"f", b"y"], "length": 4, "file_root": fr_b}], []).hex()
        sr_pair_two = compute_struct_root([{"path": [b"a", b"x"], "length": 5, "file_root": fr_a}, {"path": [b"b", b"y"], "length": 4, "file_root": fr_b}], []).hex()
        check(sr_pair_flat == sd["flat_pair_struct_root"], "flat pair struct_root mismatch")
        check(sr_pair_one == sd["grouped_one_dir_struct_root"], "grouped one-dir struct_root mismatch")
        check(sr_pair_two == sd["grouped_two_dirs_struct_root"], "grouped two-dir struct_root mismatch")
        check(len({sr_pair_flat, sr_pair_one, sr_pair_two}) == 3, "Distinct structural groupings must not collapse")
        sr_abs_before = compute_struct_root([
            {"path": [b"A", b"x"], "length": 5, "file_root": fr_a},
            {"path": [b"A", b"y"], "length": 4, "file_root": fr_b},
            {"path": [b"B", b"x"], "length": 5, "file_root": fr_a},
            {"path": [b"B", b"y"], "length": 4, "file_root": fr_b},
            {"path": [b"C", b"y"], "length": 4, "file_root": fr_b},
        ], [])
        sr_abs_after = compute_struct_root([
            {"path": [b"A", b"y"], "length": 4, "file_root": fr_b},
            {"path": [b"B", b"x"], "length": 5, "file_root": fr_a},
            {"path": [b"B", b"y"], "length": 4, "file_root": fr_b},
            {"path": [b"C", b"y"], "length": 4, "file_root": fr_b},
        ], [])
        check(sr_abs_before == sr_abs_after, "Ancestor-level absorption mismatch")

        wf = tdir / "sharded.arbiv"
        wf.write_bytes(bytes.fromhex(v["wrapper_example"]["sharded_wrapper_bytes_hex"]))
        w_obj, _, w_info, w_bundled = load_arbiv_file(wf)
        check(w_info["manifest_id"] == parent_info["manifest_id"], "wrapper manifest_id mismatch")
        check(child_info["manifest_id"] in w_bundled, "wrapper missing bundled child")
        all_lens = dict(w_info["seen_lengths"])
        all_lens.update(child_info["seen_lengths"])
        for hc_k, hc_v in w_obj["hash_cache"].items():
            check(verify_hash_cache_entry(hc_k, all_lens[hc_k], hc_v), "wrapper hash_cache invalid")

        # R1: Reachable bundled child hitting ArbivLimitError propagates instead of being discarded as malformed
        deep_c_raw, deep_c_info = build_manifest(mode="set", live_files=[{"path": [b"a", b"b.txt"], "length": 4, "file_root": fr_b}])
        deep_p_raw, deep_p_info = build_manifest(
            mode="set",
            mounts=[{"path": [b"sub"], "manifest_id": deep_c_info["manifest_id"], "struct_root": deep_c_info["manifest"]["struct_root"]}],
        )
        r1_reach = tdir / "r1_reach.arbiv"
        r1_reach.write_bytes(cbor_encode({"manifest": deep_p_raw, "manifests": {deep_c_info["manifest_id"]: deep_c_raw}}))
        r1_unref = tdir / "r1_unref.arbiv"
        r1_unref.write_bytes(cbor_encode({"manifest": build_manifest(mode="set")[0], "manifests": {deep_c_info["manifest_id"]: deep_c_raw}}))
        r1_bad = tdir / "r1_bad.arbiv"
        r1_bad.write_bytes(cbor_encode({"manifest": deep_p_raw, "manifests": {deep_c_info["manifest_id"]: b"\xff\xff"}}))
        wrong_mid = b"\x55" * 32
        wrong_p_raw, _ = build_manifest(
            mode="set",
            mounts=[{"path": [b"sub"], "manifest_id": wrong_mid, "struct_root": deep_c_info["manifest"]["struct_root"]}],
        )
        r1_wrong_key = tdir / "r1_wrong_key.arbiv"
        r1_wrong_key.write_bytes(cbor_encode({"manifest": wrong_p_raw, "manifests": {wrong_mid: deep_c_raw}}))
        orig_pd_r1 = globals()["MAX_PATH_DEPTH"]
        try:
            globals()["MAX_PATH_DEPTH"] = 1
            try:
                load_arbiv_file(r1_reach)
                raise ArbivError("R1: reachable child hitting ArbivLimitError was silently discarded")
            except ArbivLimitError:
                pass
            _, _, _, unref_b = load_arbiv_file(r1_unref)
            check(unref_b == {}, "R1: unreferenced child should be ignored")
            _, _, _, bad_b = load_arbiv_file(r1_bad)
            check(bad_b == {}, "R1: malformed reachable child should be discarded")
            _, _, _, wrong_b = load_arbiv_file(r1_wrong_key)
            check(wrong_b == {}, "R1: mismatched-key child exceeding local limit should be discarded, not raise")
        finally:
            globals()["MAX_PATH_DEPTH"] = orig_pd_r1

        # 3. Scope 4 & Scope 2 collection proofs + u64 boundary proof
        cp4 = v["collection_proofs"]["scope4_set_content_root"]
        cr4 = bytes.fromhex(cp4["root_id"])
        m4 = cp4["item_count"]
        for pr in cp4["proofs"]:
            leaf = H(u8(T_CONT_LEAF) + bytes.fromhex(pr["file_root"]) + u64_be(pr["value"]))
            check(verify_mmr_proof(m4, m4, pr["item_index"], 0, leaf, [bytes.fromhex(s) for s in pr["siblings_to_root"]], True, cr4, T_CONT_NODE, T_CONT_BAG, T_CONT_ROOT), "scope4 content proof failed")

        cp2 = v["collection_proofs"]["scope2_log_root"]
        lr2 = bytes.fromhex(cp2["root_id"])
        m2 = cp2["item_count"]
        for pr in cp2["proofs"]:
            leaf = log_leaf_hash(pr["op"], bytes.fromhex(pr["file_root"]), pr["value"])
            check(verify_mmr_proof(m2, m2, pr["item_index"], 0, leaf, [bytes.fromhex(s) for s in pr["siblings_to_root"]], True, lr2, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT), "scope2 log proof failed")

        b64 = v["u64_boundary_proof"]
        m64 = int(b64["leaf_count"])
        check(verify_mmr_proof(
            m64, int(b64["root_count"]), b64["start_pos"], b64["start_h"],
            bytes.fromhex(b64["node_hash"]), [bytes.fromhex(s) for s in b64["siblings_to_root"]],
            True, bytes.fromhex(b64["root_hash"]), T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT,
        ), "u64 boundary proof failed")

        # Defensive verify_mmr_proof checks
        b32 = b"\x00" * 32
        check(not verify_mmr_proof(True, 1, 0, 0, b32, [], True, b32, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT), "bool leaf_count accepted")
        check(not verify_mmr_proof(1, 1, -1, 0, b32, [], True, b32, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT), "negative start_pos accepted")
        check(not verify_mmr_proof(1, 1, 0, -1, b32, [], True, b32, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT), "negative start_h accepted")
        check(not verify_mmr_proof(1, 1, 0, 0, b"short", [], True, b32, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT), "short node accepted")
        check(not verify_mmr_proof(2, 2, 0, 0, b32, [b"short"], True, b32, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT), "short sibling accepted")

        # 4. URI parsing
        for _, u_str in v["uri_examples"].items():
            parsed = parse_uri(u_str)
            check(parsed["primary"][0] in (1, 2, 3, 4, 5), "URI parse failed")
        check(parse_uri(v["uri_examples"]["scope5_hex_with_peer"])["primary"] == parse_uri(v["uri_examples"]["scope5_base32_with_ipv6_peer"])["primary"], "hex vs base32 URI mismatch")
        check(parse_uri(v["uri_examples"]["scope3_hex"])["primary"] == parse_uri(v["uri_examples"]["scope3_base32"])["primary"], "scope3 hex vs base32 URI mismatch")
        check(parse_uri(v["uri_examples"]["scope3_hex"])["primary"] == (3, bytes.fromhex(ms["set_manifest"]["struct_root"])), "scope3 primary mismatch")
        check(parse_uri(v["uri_examples"]["multi_scope_struct_content"])["primary"][0] == 3, "scope3 > scope4 precedence mismatch")
        check(parse_uri(v["uri_examples"]["multi_scope_log"])["primary"][0] == 1, "multi-scope precedence mismatch")
        check(parse_uri(f"arbiv:?s=3:1:{ms['log_manifest']['struct_root']}&s=2:1:{ms['log_manifest']['log_root']}")["primary"][0] == 2, "scope2 > scope3 precedence mismatch")
        check(parse_uri(f"arbiv:?s=5:1:{ms['inputs']['alpha_file_root']}&s=3:1:{ms['set_manifest']['struct_root']}")["primary"][0] == 3, "scope3 > scope5 precedence mismatch")
        for bad_s3 in (
            f"arbiv:?s=3:1:{EMPTY_DIR_ROOT.hex()}",
            f"arbiv:?s=1:1:{ms['set_manifest']['manifest_id']}&s=3:1:{EMPTY_DIR_ROOT.hex()}",
        ):
            try:
                parse_uri(bad_s3)
            except ArbivError as exc:
                check("Empty-state root forbidden in scope 3" in str(exc), f"Unexpected error: {exc}")
            else:
                raise ArbivError(f"Expected EMPTY_DIR_ROOT rejection for {bad_s3}")
        check("s=3:1:" not in format_uri(ec_info), "format_uri should omit EMPTY_DIR_ROOT in scope 3")
        check(f"s=3:1:{parent_info['manifest']['struct_root'].hex()}" in format_uri(parent_info), "format_uri missing scope 3 for non-empty manifest")
        valid_s5 = f"s=5:1:{ms['inputs']['alpha_file_root']}"
        for bad_uri, needle in (
            (f"arbiv:?{valid_s5}&dn=one&dn=two", "Duplicate dn="),
            (f"arbiv:?&{valid_s5}", "Malformed query item"),
            (f"arbiv:?{valid_s5}&", "Malformed query item"),
            (f"arbiv:?{valid_s5}&bare", "Malformed query item"),
            (f"arbiv:?{valid_s5}&=val", "Empty query parameter name"),
            (f"arbiv:?{valid_s5}&dn=", "Empty dn="),
            (f"arbiv:?{valid_s5}&tr=", "Empty tr="),
            (f"arbiv:?{valid_s5}&pe=", "Empty pe="),
            (f"arbiv:?{valid_s5}#frag", "without fragments"),
            (f"arbiv:?{valid_s5}&dn=caf\u00e9", "printable non-whitespace ASCII"),
            (f"arbiv:?{valid_s5}&s=256:1:abc", "out of uint8 range"),
            (f"arbiv:?{valid_s5}&s=5:256:abc", "out of uint8 range"),
            (f"arbiv:?{valid_s5}&s=999999999999:1:abc", "out of uint8 range"),
            (f"arbiv:?{valid_s5}&s=05:1:opaque", "Malformed s="),
            (f"arbiv:?{valid_s5}&s=5:01:opaque", "Malformed s="),
            (f"arbiv:?{valid_s5}&s=5:1:", "Malformed s="),
            (f"arbiv:?{valid_s5}&s=99:2:a:b", "Malformed s="),
            (f"arbiv:?{valid_s5}&s=99:2:a&s=99:2:b", "Duplicate s="),
            ("arbiv:?s=99:2:opaque", "no supported s= target"),
            (f"arbiv:?{valid_s5}&pe=[2001:db8::1]:4433", "Disallowed character in URI query"),
            (f"arbiv:?{valid_s5}&x=bad%ZZ", "Malformed percent-encoding"),
            (f"arbiv:?{valid_s5}&dn=bad%2", "Malformed percent-encoding"),
            (f"arbiv:?{valid_s5}&dn=bad%ZZ", "Malformed percent-encoding"),
            (f"arbiv:?{valid_s5}&dn=%ff", "Invalid UTF-8"),
        ):
            try:
                parse_uri(bad_uri)
            except ArbivError as exc:
                check(needle in str(exc), f"Unexpected error for {bad_uri!r}: {exc}")
            else:
                raise ArbivError(f"Expected URI rejection for {bad_uri!r}")
        # Positive & boundary URI conformance matrix (RFC 3986 percent-encoding, case-insensitive scheme, uint8 boundaries, formatter round-trip)
        alpha_fr_b = bytes.fromhex(ms["inputs"]["alpha_file_root"])
        check(parse_uri(f"ARBIV:?{valid_s5}&dn=caf%C3%A9")["dn"] == "caf\u00e9", "UTF-8 dn decode failed")
        check(parse_uri(f"arbiv:?{valid_s5}&dn=a+b")["dn"] == "a+b", "Literal '+' in dn failed")
        check(parse_uri(f"arbiv:?{valid_s5}&dn=a%2Bb")["dn"] == "a+b", "Encoded '+' in dn failed")
        check(parse_uri(f"arbiv:?{valid_s5}&dn=a%26b")["dn"] == "a&b", "Encoded '&' in dn failed")
        check(parse_uri(f"arbiv:?{valid_s5}&dn=a%23b")["dn"] == "a#b", "Encoded '#' in dn failed")
        check(parse_uri(f"arbiv:?{valid_s5}&dn=a%3Db")["dn"] == "a=b", "Encoded '=' in dn failed")
        p_multi = parse_uri(
            f"arbiv:?{valid_s5}&tr=https%3A%2F%2Ft1.example&tr=https%3A%2F%2Ft2.example"
            f"&pe=198.51.100.1:1&pe=198.51.100.2:2&s=0:0:opaque&s=255:255:opaque&s=99:1:opaque&s=5:99:opaque"
        )
        check(
            p_multi["primary"] == (5, alpha_fr_b) and len(p_multi["trackers"]) == 2 and len(p_multi["peers"]) == 2,
            "Positive multi-hint / boundary unsupported-target URI check failed",
        )
        _, uni_info = build_manifest(mode="set", name="caf\u00e9 + archive")
        fmt_u = format_uri(uni_info, peers=("", "198.51.100.1:4433"), trackers=("", "https://t.example/a"))
        parsed_u = parse_uri(fmt_u)
        check(
            parsed_u["dn"] == "caf\u00e9 + archive" and parsed_u["peers"] == ["198.51.100.1:4433"] and parsed_u["trackers"] == ["https://t.example/a"],
            f"format_uri / parse_uri round-trip failed: {fmt_u!r} -> {parsed_u!r}",
        )

        # 5. Redesign Regression Matrix (Canonical CBOR, BFS Dirs, L2 Logs, Sparse entry_attrs)
        def expect_manifest_err(raw_bytes: bytes, label: str, needle: str = None):
            try:
                validate_manifest_local(raw_bytes)
            except ArbivError as exc:
                if needle is not None:
                    check(needle in str(exc), f"{label}: expected {needle!r} in error, got {exc!r}")
                return
            raise ArbivError(f"Expected manifest rejection: {label}")

        def make_raw_manifest(hdr_map: dict, body_map: dict) -> bytes:
            body_b = b"".join(cbor_encode(k) + cbor_encode(body_map[k]) for k in sorted(body_map))
            hm = dict(hdr_map)
            if MK_BODY_ROOT not in hm:
                hm[MK_BODY_ROOT] = compute_bytes_file_root(body_b)
            return cbor_head(5, len(hm) + len(body_map)) + b"".join(
                cbor_encode(k) + cbor_encode(hm[k]) for k in sorted(hm)
            ) + body_b

        # 5a. Empty set manifest is 114 bytes (112B header + 2B body '07 80'); verify 42B fixed prefix & all 3 header lengths
        empty_raw, empty_info = build_manifest(mode="set")
        check(len(empty_raw) == 114, f"Expected 114-byte empty set manifest, got {len(empty_raw)}")
        check(empty_info["header_length"] == 112 and empty_info["body_length"] == 2, "Empty set header/body lengths mismatch")
        check(empty_raw[10:42] == empty_info["body_root"] and empty_raw[112:] == b"\x07\x80", "Fixed 42B prefix or empty body mismatch")
        check(cbor_encode(empty_info["raw_manifest"]) == empty_raw, "Split header+body encoding diverged from cbor_encode")
        # Check 77B header (mounted set without content_root) and 147B header (log with content_root)
        mnt77_raw, mnt77_info = build_manifest(
            mode="set",
            mounts=[{"path": [b"m"], "manifest_id": child_info["manifest_id"], "struct_root": child_info["manifest"]["struct_root"]}],
        )
        check(mnt77_info["header_length"] == 77 and mnt77_raw[10:42] == mnt77_info["body_root"], "Expected 77B header for mounted set")
        log112_raw, log112_info = build_manifest(mode="log")
        check(log112_info["header_length"] == 112 and log112_raw[10:42] == log112_info["body_root"], "Expected 112B header for log without content_root")
        log147_raw, log147_info = build_manifest(mode="log", include_content_root=True)
        check(log147_info["header_length"] == 147 and log147_raw[10:42] == log147_info["body_root"], "Expected 147B header for log with content_root")
        # Corrupting body_bytes while keeping header_bytes intact must fail body_root verification
        corrupt_body = empty_raw[:112] + b"\x07\x81\x80"
        expect_manifest_err(corrupt_body, "corrupted body with intact header", "body_root verification failed")
        try:
            manifest_id_of(corrupt_body, verify_body=True)
            raise ArbivError("manifest_id_of accepted corrupted body")
        except ArbivError as exc:
            check("body_root verification failed" in str(exc), f"Unexpected error: {exc}")
        # EMPTY_FILE_ROOT as body_root must be rejected
        expect_manifest_err(
            make_raw_manifest({0: 1, 1: 1, 2: 0, 3: EMPTY_FILE_ROOT, 5: EMPTY_DIR_ROOT, 6: EMPTY_CONTENT_ROOT}, {7: []}),
            "EMPTY_FILE_ROOT body_root", "Missing or invalid body_root",
        )
        # Hash cache targeting manifest body_root stores raw primitive block digest at layer 0
        br_prim = H(empty_raw[112:])
        check(verify_hash_cache_entry(empty_info["body_root"], empty_info["body_length"], {"layer": 0, "hashes": br_prim}),
              "body_root hash_cache verification failed")
        check(not verify_hash_cache_entry(empty_info["body_root"], empty_info["body_length"], {"layer": 0, "hashes": H(u8(T_FILE_LEAF) + br_prim)}),
              "body_root layer-0 hash_cache accepted tagged leaf")
        check(not verify_hash_cache_entry(empty_info["body_root"], empty_info["body_length"], {"layer": 0, "hashes": br_prim, "extra": 1}),
              "hash_cache accepted unknown key")
        # BR1: cross-manifest Scope 5 consistency between archived files and manifest body_roots
        child_body_bytes = bytes.fromhex(sm["child_manifest_bytes_hex"])[child_info["header_length"]:]
        _, par_with_cb_info = build_manifest(
            mode="set",
            live_files=[{"path": [b"saved_child_body.bin"], "length": len(child_body_bytes), "file_root": child_info["body_root"]}],
            mounts=[{"path": [b"c"], "manifest_id": child_info["manifest_id"], "struct_root": child_info["manifest"]["struct_root"]}],
        )
        res_cb, lens_cb = resolve_graph(par_with_cb_info, {child_info["manifest_id"]: child_info})
        check(res_cb and child_info["body_root"] in lens_cb and par_with_cb_info["body_root"] not in lens_cb,
              "BR1 resolved graph file lengths mismatch")
        # Conflicting body_length vs archived file_root across mounts must fail resolve_graph & cacheable_lengths
        bad_child_info = {**child_info, "body_length": child_info["body_length"] + 1}
        try:
            resolve_graph(par_with_cb_info, {child_info["manifest_id"]: bad_child_info})
            raise ArbivError("Expected Scope 5 body_root length conflict in resolve_graph")
        except ArbivError as exc:
            check("Cross-manifest Scope 5 byte-string length conflict" in str(exc), f"Unexpected error: {exc}")
        try:
            cacheable_lengths(par_with_cb_info, {child_info["manifest_id"]: bad_child_info})
            raise ArbivError("Expected Scope 5 conflict in cacheable_lengths")
        except ArbivError as exc:
            check("Conflicting Scope 5 byte-string length" in str(exc), f"Unexpected error: {exc}")
        # BR3 / F2: exact-prefix disambiguation and impossible map_len / key-6 rejections
        for bad_hdr, needle in (
            (bytes([0xAB]) + mnt77_raw[1:77] + b"\x07\x80", "requires key 6"),
            (bytes([0xAD]) + log112_raw[1:112] + b"\x07\x80", "requires key 6"),
            (mnt77_raw[:77] + b"\x06", "cannot accommodate key 6"),
            (log112_raw[:112] + b"\x06", "cannot accommodate key 6"),
        ):
            try:
                parse_manifest_header_prefix(bad_hdr, complete=False)
            except ArbivError as exc:
                check(needle in str(exc), f"Unexpected error for F2 negative case: {exc}")
            else:
                raise ArbivError(f"Expected header prefix parser rejection ({needle})")
        # Minimum-size set (map_len=6, 77B) and log (map_len=7, 112B) headers are unambiguous at n == pos
        p_mnt6 = parse_manifest_header_prefix(mnt77_raw[:77], complete=False)
        check(p_mnt6 is not None and p_mnt6[0] == 77, "Minimum-size set header should parse unambiguously at 77B")
        p_log7 = parse_manifest_header_prefix(log112_raw[:112], complete=False)
        check(p_log7 is not None and p_log7[0] == 112, "Minimum-size log header should parse unambiguously at 112B")
        # Ambiguous set (map_len=7): preserves None when truncated without matching expected_mid
        mnt77_named_raw, mnt77_named_info = build_manifest(
            mode="set",
            mounts=[{"path": [b"m"], "manifest_id": child_info["manifest_id"], "struct_root": child_info["manifest"]["struct_root"]}],
            name="named-77",
        )
        check(parse_manifest_header_prefix(mnt77_named_raw[:77], complete=False) is None,
              "Ambiguous 77B prefix without expected_mid must remain incomplete")
        p_amb = parse_manifest_header_prefix(
            mnt77_named_raw[:77], complete=False, expected_mid=mnt77_named_info["manifest_id"],
        )
        check(p_amb is not None and p_amb[0] == 77, "Ambiguous 77B prefix with matching expected_mid failed")
        check(parse_manifest_header_prefix(empty_raw[:77], complete=False, expected_mid=empty_info["manifest_id"]) is None,
              "Truncated 112B set+CR header at 77B must remain incomplete")
        empty_ra_raw, empty_ra_info = build_manifest(mode="set", dir_attrs={(): {"root_note": "ok"}})
        check(empty_ra_info["dir_attrs"] == {(): {"root_note": "ok"}}, "Root attrs on empty archive failed")
        check(empty_ra_info["manifest"]["struct_root"] == EMPTY_DIR_ROOT and empty_ra_info["manifest_id"] != empty_info["manifest_id"],
              "Root attrs should change manifest_id only")

        # 5b. Canonical CBOR negative checks: legacy text keys, unknown int key, bool keys/values, non-minimal int, bad arities
        expect_manifest_err(cbor_encode({"version": 1, "hash_suite": 1, "mode": "set", "struct_root": EMPTY_DIR_ROOT, "content_root": EMPTY_CONTENT_ROOT, "files": []}), "legacy text manifest", "Top-level manifest keys")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: EMPTY_DIR_ROOT, 6: EMPTY_CONTENT_ROOT}, {7: [], 13: 1}), "unknown top-level int key", "Unknown top-level manifest keys")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: False, 5: EMPTY_DIR_ROOT, 6: EMPTY_CONTENT_ROOT}, {7: []}), "bool mode", "Invalid mode")
        expect_manifest_err(make_raw_manifest({0: True, 1: 1, 2: 0, 5: EMPTY_DIR_ROOT, 6: EMPTY_CONTENT_ROOT}, {7: []}), "bool version", "Unsupported manifest version")
        # Raw boolean CBOR key (0xf4 = false) at top level and inside entry_attrs
        expect_manifest_err(b"\xa1\xf4\x01", "bool top-level key", "Manifest CBOR map keys")
        # Replace map header 0xa7 -> 0xa8 and append key 12 -> {false: {"a": 1}}
        expect_manifest_err(b"\xa8" + empty_raw[1:] + b"\x0c\xa1\xf4\xa1\x61a\x01", "bool entry_attrs key", "Manifest CBOR map keys")
        # Non-minimal uint8 key 0 (0x18 0x00)
        expect_manifest_err(b"\xa1\x18\x00\x01", "non-minimal uint", "Non-minimal CBOR")
        # Boolean entry kind & bad file entry arity (5 elements in set mode)
        sr_a_flat = compute_struct_root([{"path": [b"a"], "length": 5, "file_root": fr_a}], [])
        cr_a = compute_content_root([(fr_a, 5)])
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: sr_a_flat, 6: cr_a}, {7: [[[True, fr_a, b"a", 5]]]}), "bool file kind", "Invalid entry kind")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: sr_a_flat, 6: cr_a}, {7: [[[1, fr_a, b"a", 5, True]]]}), "extra executable element in set mode", "Invalid set file entry arity")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: sr_a_flat, 6: cr_a}, {7: [[[0, EMPTY_DIR_ROOT, b"e", b"\x00" * 32, b"x"]]]}), "bad dir arity", "Invalid directory entry arity")

        # 5c. Directory inventory checks: empty-dir-only archive, duplicate sibling names, bad ordering, BFS mismatch, repeated struct siblings
        ed_only_raw, ed_only_info = build_manifest(mode="set", empty_dirs=[[b"e1"], [b"e2"]], dir_attrs={(b"e1",): {"tag": "empty"}})
        check(ed_only_info["manifest"]["content_root"] == EMPTY_CONTENT_ROOT and ed_only_info["manifest"]["struct_root"] != EMPTY_DIR_ROOT,
              "Empty-dir-only archive roots mismatch")
        check(ed_only_info["dir_attrs"][(b"e1",)] == {"tag": "empty"}, "Empty dir occurrence attrs lost")

        # File & dir sharing same sibling name -> rejected
        sr_clash = compute_dir_root_from_descs([(0, EMPTY_DIR_ROOT), (1, fr_a)])
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: sr_clash, 6: cr_a}, {7: [[[0, EMPTY_DIR_ROOT, b"same"], [1, fr_a, b"same", 5]]]}), "dir+file same name", "Duplicate sibling name")
        # Duplicate sibling names with different file roots -> rejected
        lo_fr, hi_fr = (fr_a, fr_b) if fr_a < fr_b else (fr_b, fr_a)
        lo_ln, hi_ln = (5, 4) if fr_a < fr_b else (4, 5)
        sr_ab = compute_dir_root_from_descs([(1, lo_fr), (1, hi_fr)])
        cr_ab = compute_content_root([(fr_a, 5), (fr_b, 4)])
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: sr_ab, 6: cr_ab}, {7: [[[1, lo_fr, b"dup", lo_ln], [1, hi_fr, b"dup", hi_ln]]]}), "dup sibling name diff roots", "Duplicate sibling name")
        # Noncanonical descriptor order (file before dir) & noncanonical name order within duplicate descriptor
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: sr_clash, 6: cr_a}, {7: [[[1, fr_a, b"f", 5], [0, EMPTY_DIR_ROOT, b"d"]]]}), "file before dir order", "sorted strictly ascending")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: sr_a_flat, 6: cr_a}, {7: [[[1, fr_a, b"z", 5], [1, fr_a, b"a", 5]]]}), "unsorted dup descriptor names", "sorted strictly ascending")

        # Repeated structurally identical sibling directories with distinct internal names & distinct occurrence attrs
        dup_sub_raw, dup_sub_info = build_manifest(
            mode="set",
            live_files=[
                {"path": [b"Orig", b"alpha.txt"], "length": 5, "file_root": fr_a, "attrs": {"role": "orig"}},
                {"path": [b"Backup", b"copy1.txt"], "length": 5, "file_root": fr_a, "attrs": {"role": "bak1"}},
                {"path": [b"Backup", b"copy2.txt"], "length": 5, "file_root": fr_a, "attrs": {"role": "bak2"}},
            ],
            dir_attrs={(b"Orig",): {"kind": "primary"}, (b"Backup",): {"kind": "backup"}},
        )
        check(len(dup_sub_info["raw_manifest"][MK_DIRS]) == 3, "Expected 3 BFS inventories for root + 2 structurally identical siblings")
        check(dup_sub_info["dir_attrs"][(b"Orig",)] == {"kind": "primary"} and dup_sub_info["dir_attrs"][(b"Backup",)] == {"kind": "backup"},
              "Distinct attrs on structurally identical siblings confused")

        # Mixed ordinary + mounted identical sibling structures (with mount occurrence attrs)
        mix_raw, mix_info = build_manifest(
            mode="set",
            live_files=[{"path": [b"local", b"leaf.bin"], "length": 4, "file_root": fr_b}],
            mounts=[{"path": [b"mnt"], "manifest_id": child_info["manifest_id"], "struct_root": child_info["manifest"]["struct_root"], "attrs": {"mounted_note": "yes"}}],
        )
        check(len(mix_info["raw_manifest"][MK_DIRS]) == 2, "Mounted sibling must NOT enqueue a BFS inventory")
        check(mix_info["mounts"][0]["attrs"] == {"mounted_note": "yes"}, "Mount occurrence attrs lost")

        # Repeated mount of same manifest_id with conflicting struct_roots must fail local validation
        sub_dr = child_info["manifest"]["struct_root"]
        lo_m, hi_m = sorted([(0, sub_dr, b"m1", child_info["manifest_id"]), (0, EMPTY_DIR_ROOT, b"m2", child_info["manifest_id"])], key=lambda e: (e[0], e[1], e[2]))
        sr_conf_m = compute_dir_root_from_descs([(0, lo_m[1]), (0, hi_m[1])])
        expect_manifest_err(
            make_raw_manifest({0: 1, 1: 1, 2: 0, 5: sr_conf_m}, {7: [[list(lo_m), list(hi_m)]]}),
            "conflicting repeated mount struct_root",
            "Conflicting struct_root declared for repeated mount manifest_id",
        )
        build_manifest(mode="set", mounts=[
            {"path": [b"m1"], "manifest_id": child_info["manifest_id"], "struct_root": sub_dr},
            {"path": [b"m2"], "manifest_id": child_info["manifest_id"], "struct_root": sub_dr},
        ])

        # Missing BFS inventory, surplus BFS inventory, empty inventory inside dirs, wrong intermediate dir_root
        sub_dr = child_info["manifest"]["struct_root"]
        par_one_dr = compute_dir_root_from_descs([(0, sub_dr)])
        cr_b = compute_content_root([(fr_b, 4)])
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: par_one_dr, 6: cr_b}, {7: [[[0, sub_dr, b"sub"]]]}), "missing BFS inventory", "incomplete BFS queue")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: par_one_dr, 6: cr_b}, {7: [[[0, sub_dr, b"sub"]], [[1, fr_b, b"x", 4]], [[1, fr_b, b"y", 4]]]}), "surplus BFS inventory", "Surplus directory inventory")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: EMPTY_DIR_ROOT, 6: EMPTY_CONTENT_ROOT}, {7: [[]]}), "empty inventory in dirs", "must be non-empty")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: compute_dir_root_from_descs([(0, b"\xaa" * 32)]), 6: cr_b}, {7: [[[0, b"\xaa" * 32, b"sub"]], [[1, fr_b, b"x", 4]]]}), "wrong intermediate dir_root", "Directory struct_root mismatch")

        # 5d. Historical L2 log checks: empty log, all-tombstoned (empty & with empty dir M1), duplicate/conflicting/OOB slots, inconsistent length
        el_raw, el_info = build_manifest(mode="log", include_content_root=True)
        check(el_info["manifest"]["log_root"] == EMPTY_LOG_ROOT and el_info["manifest"]["struct_root"] == EMPTY_DIR_ROOT, "Empty log roots mismatch")
        at_raw, at_info = build_manifest(mode="log", tombstones=[(1, 0, fr_a, 5)], include_content_root=True)
        check(at_info["manifest"]["struct_root"] == EMPTY_DIR_ROOT and at_info["manifest"]["content_root"] == EMPTY_CONTENT_ROOT and at_info["manifest"]["log_root"] != EMPTY_LOG_ROOT,
              "All-tombstoned empty log mismatch")
        at_ed_raw, at_ed_info = build_manifest(mode="log", empty_dirs=[[b"kept"]], dir_attrs={(b"kept",): {"keep": True}}, tombstones=[(1, 0, fr_a, 5)], include_content_root=True)
        check(at_ed_info["manifest"]["struct_root"] != EMPTY_DIR_ROOT and at_ed_info["manifest"]["content_root"] == EMPTY_CONTENT_ROOT,
              "M1 all-tombstoned log with remaining empty dir mismatch")
        # Duplicate slot, live slot colliding with tombstone target, OOB slot rejected before allocation, inconsistent length
        dummy_lr = b"\x11" * 32
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 1, 4: dummy_lr, 5: sr_ab}, {7: [[[1, lo_fr, b"a", lo_ln, 0], [1, hi_fr, b"b", hi_ln, 0]]]}), "duplicate live slot", "conflicting live log slot")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 1, 4: dummy_lr, 5: sr_a_flat}, {7: [[[1, fr_a, b"a", 5, 0]]], 8: [[2, 0, fr_b, 4]]}), "live slot collides with tombstone target", "conflicting tombstone slots")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 1, 4: dummy_lr, 5: EMPTY_DIR_ROOT}, {7: [], 8: [[10**15, 0, fr_a, 5]]}), "OOB tombstone slot before alloc", "conflicting tombstone slots")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 1, 4: dummy_lr, 5: sr_a_flat}, {7: [[[1, fr_a, b"a", 5, 0]]], 8: [[2, 1, fr_a, 999]]}), "inconsistent tombstone length", "Conflicting length")

        # 5e. entry_attrs negative checks (OOB ordinal, empty outer/inner maps) & ordinal remapping across append/delete!
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: EMPTY_DIR_ROOT, 6: EMPTY_CONTENT_ROOT}, {7: [], 12: {1: {"bad": 1}}}), "OOB entry_attrs ordinal", "entry_attrs key")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: EMPTY_DIR_ROOT, 6: EMPTY_CONTENT_ROOT}, {7: [], 12: {}}), "empty entry_attrs map", "entry_attrs must be a non-empty")
        expect_manifest_err(make_raw_manifest({0: 1, 1: 1, 2: 0, 5: EMPTY_DIR_ROOT, 6: EMPTY_CONTENT_ROOT}, {7: [], 12: {0: {}}}), "empty inner entry_attrs map", "omitted when empty")

        # Sealed 'set' epoch + active tombstoned 'log' child mounted under one 'set' parent
        fr_gamma = compute_bytes_file_root(b"gamma!")
        _, tip_log_info = build_manifest(
            mode="log",
            live_files=[{"path": [b"block_0001.bin"], "length": 5, "file_root": fr_a, "slot": 1}],
            tombstones=[(2, 0, fr_gamma, 6)],
            include_content_root=True,
        )
        _, epoch_par_info = build_manifest(
            mode="set",
            mounts=[
                {"path": [b"epoch_0"], "manifest_id": child_info["manifest_id"], "struct_root": child_info["manifest"]["struct_root"]},
                {"path": [b"tip"], "manifest_id": tip_log_info["manifest_id"], "struct_root": tip_log_info["manifest"]["struct_root"]},
            ],
            content_root_override=compute_content_root([(fr_b, 4), (fr_a, 5)]),
        )
        ep_ok, ep_lens = resolve_graph(
            epoch_par_info,
            {child_info["manifest_id"]: child_info, tip_log_info["manifest_id"]: tip_log_info},
        )
        check(ep_ok and ep_lens.get(fr_gamma) == 6, "Mounted set+log epoch graph failed resolution")
        flat_epoch_sr = compute_struct_root([
            {"path": [b"epoch_0", b"leaf.bin"], "length": 4, "file_root": fr_b},
            {"path": [b"tip", b"block_0001.bin"], "length": 5, "file_root": fr_a},
        ], [])
        check(epoch_par_info["manifest"]["struct_root"] == flat_epoch_sr, "Mounted set+log struct_root mismatch")
        _, bad_ts_len_par = build_manifest(
            mode="set",
            live_files=[{"path": [b"clash.bin"], "length": 7, "file_root": fr_gamma}],
            mounts=[{"path": [b"tip"], "manifest_id": tip_log_info["manifest_id"], "struct_root": tip_log_info["manifest"]["struct_root"]}],
        )
        try:
            resolve_graph(bad_ts_len_par, {tip_log_info["manifest_id"]: tip_log_info})
            raise ArbivError("Expected length conflict against mounted log child tombstone")
        except ArbivError as exc:
            check("Cross-manifest file_root length conflict" in str(exc), f"Unexpected error: {exc}")

        # M7: reject include_content_root=True with mounts when no recursive content_root_override is supplied
        try:
            build_manifest(
                mode="set",
                mounts=[{"path": [b"m"], "manifest_id": child_info["manifest_id"], "struct_root": child_info["manifest"]["struct_root"]}],
                include_content_root=True,
            )
            raise ArbivError("Expected failure on build_manifest with mounts and include_content_root=True")
        except ArbivError as exc:
            check("Computing content_root with mounts requires" in str(exc), f"Unexpected error: {exc}")

        # Negative: invalid intermediate recursive content_root
        bad_mid_raw, bad_mid_info = build_manifest(
            mode="set",
            mounts=[{"path": [b"g"], "manifest_id": child_info["manifest_id"], "struct_root": child_info["manifest"]["struct_root"]}],
            content_root_override=b"\x00" * 32,
        )
        _, top_info = build_manifest(
            mode="set",
            mounts=[{"path": [b"m"], "manifest_id": bad_mid_info["manifest_id"], "struct_root": bad_mid_info["manifest"]["struct_root"]}],
        )
        try:
            resolve_graph(top_info, {bad_mid_info["manifest_id"]: bad_mid_info, child_info["manifest_id"]: child_info})
            raise ArbivError("Expected failure on invalid intermediate recursive content_root")
        except ArbivError as exc:
            check("Recursive content_root" in str(exc), f"Unexpected error: {exc}")

        # Defensive API check: mis-indexed manifest_store entry must fail resolve_graph
        try:
            resolve_graph(parent_info, {child_info["manifest_id"]: parent_info})
            raise ArbivError("Expected failure on mis-indexed manifest_store entry")
        except ArbivError as exc:
            check("Mounted child manifest_id mismatch" in str(exc), f"Unexpected error: {exc}")

        # Wrapper CBOR validation checks
        dup_wrapper = b"\xa2\x61a\x01\x78\x01a\x02"
        try:
            decode_wrapper(dup_wrapper)
            raise ArbivError("Expected failure on semantic duplicate wrapper key")
        except ArbivError as exc:
            check("Duplicate key" in str(exc), f"Unexpected error: {exc}")

        decode_wrapper(b"\xa3\x68manifest\x40\x61f\xf9\x3c\x00\x61t\xc1\x01")
        w_keys = decode_wrapper(b"\xa4\x68manifest\x40\x01\x01\x411\x02\x611\x03")
        check(w_keys[1] == 1 and w_keys[b"1"] == 2 and w_keys["1"] == 3, "Distinct int/bstr/tstr wrapper keys mismatch")
        w_unicode = decode_wrapper(b"\xa3\x68manifest\x40\x62\xc3\xa9\x01\x63e\xcc\x81\x02")
        check(w_unicode["\u00e9"] == 1 and w_unicode["e\u0301"] == 2, "Wrapper text keys must not be Unicode-normalized")
        w_nonmin = decode_wrapper(b"\xa2\x68manifest\x40\x18\x01\x02")
        check(w_nonmin[1] == 2, "Unique non-minimal wrapper integer key rejected")

        def expect_wrapper_err(raw_w: bytes, needle: str):
            try:
                decode_wrapper(raw_w)
            except ArbivError as exc:
                check(needle in str(exc), f"Unexpected error: {exc}")
                return
            raise ArbivError(f"Expected wrapper rejection containing {needle!r}")

        expect_wrapper_err(b"\xa3\x68manifest\x40\x01\x01\x18\x01\x02", "Duplicate key")
        expect_wrapper_err(b"\xa3\x68manifest\x40\x20\x01\x38\x00\x02", "Duplicate key")
        for bad_w in (
            b"\xa2\x68manifest\x40\xf9\x3c\x00\x01",
            b"\xa2\x68manifest\x40\xf5\x01",
            b"\xa2\x68manifest\x40\xf6\x01",
            b"\xa2\x68manifest\x40\xc1\x01\x02",
            b"\xa2\x68manifest\x40\x81\x01\x02",
            b"\xa2\x68manifest\x40\xa0\x01",
            b"\xa2\x68manifest\x40\x61x\xa1\xf5\x01",
        ):
            expect_wrapper_err(bad_w, "Wrapper CBOR map keys")

        # Memoized diamond DAG limit test
        dag_roots = {}
        dag_store = {child_info["manifest_id"]: child_info}
        cur_id, cur_sr = child_info["manifest_id"], child_info["manifest"]["struct_root"]
        for _ in range(17):
            _, d_info = build_manifest(
                mode="set",
                mounts=[
                    {"path": [b"a"], "manifest_id": cur_id, "struct_root": cur_sr},
                    {"path": [b"b"], "manifest_id": cur_id, "struct_root": cur_sr},
                ],
            )
            dag_store[d_info["manifest_id"]] = d_info
            cur_id, cur_sr = d_info["manifest_id"], d_info["manifest"]["struct_root"]
            dag_roots[len(dag_roots) + 1] = cur_id
        check(resolve_graph(dag_store[dag_roots[15]], dag_store)[0], "Expected depth-15 diamond DAG to resolve")
        try:
            resolve_graph(dag_store[dag_roots[17]], dag_store)
            raise ArbivError("Expected ArbivLimitError on exponential diamond DAG")
        except ArbivLimitError:
            pass
        dag_unresolved_store = {k: v for k, v in dag_store.items() if k != child_info["manifest_id"]}
        check(not resolve_graph(dag_store[dag_roots[15]], dag_unresolved_store)[0], "Expected depth-15 unresolved DAG to remain pending")
        try:
            resolve_graph(dag_store[dag_roots[17]], dag_unresolved_store)
            raise ArbivError("Expected ArbivLimitError on unresolved exponential diamond DAG")
        except ArbivLimitError:
            pass

        try:
            cmd_verify(argparse.Namespace(arbiv=str(wf), dir=None, child=None, expect_manifest_id=""))
            raise ArbivError("Expected failure on empty --expect-manifest-id")
        except ArbivError as exc:
            check("64 lowercase hex" in str(exc), f"Unexpected error: {exc}")

        # 6. End-to-end CLI round trip + attribute ordinal remapping across append & delete (M1)
        src = tdir / "src"
        (src / "sub" / "shard").mkdir(parents=True)
        (src / "sub" / "shard" / "leaf.bin").write_bytes(b"beta")
        (src / "top.txt").write_bytes(b"alpha")
        child_out = tdir / "child.arbiv"
        parent_out = tdir / "parent.arbiv"
        cmd_create(argparse.Namespace(dir=str(src / "sub" / "shard"), output=str(child_out), mode="set", name=None, parent=None, mount=None, bundle_mounts=False, cache_layer=0, include_content_root=False, peer=None, tracker=None))

        bad_mount_src = tdir / "bad_mount_src"
        bad_mount_src.mkdir()
        (bad_mount_src / "clash").write_bytes(b"real-data")
        try:
            cmd_create(argparse.Namespace(dir=str(bad_mount_src), output=str(tdir / "bad.arbiv"), mode="set", name=None, parent=None, mount=[f"clash={child_out}"], bundle_mounts=False, cache_layer=None, include_content_root=False, peer=None, tracker=None))
            raise ArbivError("Expected failure when --mount collides with a regular file")
        except ArbivError as exc:
            check("not a directory" in str(exc), f"Unexpected error: {exc}")

        sym_src = tdir / "sym_src"
        sym_src.mkdir()
        (sym_src / "keep.txt").write_bytes(b"alpha")
        sym_created = False
        try:
            os.symlink(sym_src / "keep.txt", sym_src / "link.txt")
            sym_created = True
        except (OSError, NotImplementedError):
            pass
        if sym_created:
            try:
                cmd_create(argparse.Namespace(dir=str(sym_src), output=str(tdir / "sym_fail.arbiv"), mode="set", name=None, parent=None, mount=None, bundle_mounts=False, cache_layer=None, include_content_root=False, peer=None, tracker=None))
                raise ArbivError("Expected failure on symlink without --skip-symlinks")
            except ArbivError as exc:
                check("Symlinks/junctions" in str(exc), f"Unexpected error: {exc}")
            sym_err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(sym_err):
                cmd_create(argparse.Namespace(dir=str(sym_src), output=str(tdir / "sym_ok.arbiv"), mode="set", name=None, parent=None, mount=None, bundle_mounts=False, cache_layer=None, include_content_root=False, peer=None, tracker=None, skip_symlinks=True))
            check("skipped symlink/junction: link.txt" in sym_err.getvalue(), "Expected skipped symlink report")
            _, _, sym_info, _ = load_arbiv_file(tdir / "sym_ok.arbiv")
            check([f["path"] for f in sym_info["live_files"]] == [[b"keep.txt"]], "Expected only real file after skipping symlink")
            try:
                cmd_create(argparse.Namespace(dir=str(sym_src), output=str(tdir / "sym_mnt.arbiv"), mode="set", name=None, parent=None, mount=[f"link.txt/sub={child_out}"], bundle_mounts=False, cache_layer=None, include_content_root=False, peer=None, tracker=None, skip_symlinks=True))
                raise ArbivError("Expected failure when --mount collides with a symlink")
            except ArbivError as exc:
                check("Mount conflicts with symlink" in str(exc), f"Unexpected error: {exc}")
            try:
                cmd_create(argparse.Namespace(dir=str(sym_src / "link.txt"), output=str(tdir / "sym_root.arbiv"), mode="set", name=None, parent=None, mount=None, bundle_mounts=False, cache_layer=None, include_content_root=False, peer=None, tracker=None, skip_symlinks=True))
                raise ArbivError("Expected failure when create source root is a symlink")
            except ArbivError as exc:
                check("Source directory must not be a symlink" in str(exc), f"Unexpected error: {exc}")

        mount_src = tdir / "mount_src"
        (mount_src / "sub").mkdir(parents=True)
        (mount_src / "top.txt").write_bytes(b"alpha")
        try:
            cmd_create(argparse.Namespace(dir=str(mount_src), output=str(tdir / "m7_fail.arbiv"), mode="set", name=None, parent=None, mount=[f"sub/shard={child_out}"], bundle_mounts=False, cache_layer=None, include_content_root=True, peer=None, tracker=None))
            raise ArbivError("Expected failure on create with --mount and --include-content-root")
        except ArbivError as exc:
            check("Computing content_root with mounts requires" in str(exc), f"Unexpected error: {exc}")

        cmd_create(argparse.Namespace(dir=str(mount_src), output=str(parent_out), mode="set", name=None, parent=None, mount=[f"sub/shard={child_out}"], bundle_mounts=False, cache_layer=None, include_content_root=False, peer=None, tracker=None))
        (mount_src / "sub" / "shard").mkdir()
        (mount_src / "sub" / "shard" / "leaf.bin").write_bytes(b"beta")
        check(cmd_verify(argparse.Namespace(arbiv=str(parent_out), dir=str(mount_src), child=None, expect_manifest_id=None)) == EXIT_INCOMPLETE, "Expected EXIT_INCOMPLETE")
        buf_out = io.StringIO()
        with contextlib.redirect_stdout(buf_out):
            rc_ok = cmd_verify(argparse.Namespace(arbiv=str(parent_out), dir=str(mount_src), child=[str(child_out)], expect_manifest_id=None, verbosity="all"))
        check(rc_ok == EXIT_OK and "OK: top.txt" in buf_out.getvalue() and "OK: sub/shard/leaf.bin" in buf_out.getvalue(), "verbosity=all check failed")

        (mount_src / "top.txt").write_bytes(b"corrupt")
        (mount_src / "sub" / "shard" / "leaf.bin").unlink()
        err_ff = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_ff):
            rc_ff = cmd_verify(argparse.Namespace(arbiv=str(parent_out), dir=str(mount_src), child=[str(child_out)], expect_manifest_id=None, verbosity="fail-fast"))
        check(rc_ff == EXIT_ERR and "MISMATCH: top.txt" in err_ff.getvalue() and "MISSING:" not in err_ff.getvalue(), "fail-fast failed")
        err_failed = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_failed):
            rc_err = cmd_verify(argparse.Namespace(arbiv=str(parent_out), dir=str(mount_src), child=[str(child_out)], expect_manifest_id=None, verbosity="failed"))
        check(rc_err == EXIT_ERR and "MISMATCH: top.txt" in err_failed.getvalue() and "MISSING: sub/shard/leaf.bin" in err_failed.getvalue(), "failed mode check failed")

        # Log create with empty_dir + occurrence attrs -> append (reorders BFS!) -> delete (preserves dir & drops deleted file attrs!)
        new_f = tdir / "new.bin"
        new_f.write_bytes(b"alpha")
        beta_f = tdir / "beta.bin"
        beta_f.write_bytes(b"beta")
        rm_raw, _ = build_manifest(
            mode="log",
            live_files=[
                {"path": [b"d_one", b"a.bin"], "length": 5, "file_root": fr_a, "slot": 0, "attrs": {"who": "d_one_a"}},
                {"path": [b"d_two", b"b.bin"], "length": 4, "file_root": fr_b, "slot": 1, "attrs": {"who": "d_two_b"}},
            ],
            dir_attrs={(): {"who": "root"}, (b"d_one",): {"who": "dir_one"}, (b"d_two",): {"who": "dir_two"}},
            include_content_root=True,
        )
        rm1, rm2, rm3 = tdir / "rm1.arbiv", tdir / "rm2.arbiv", tdir / "rm3.arbiv"
        atomic_write(rm1, cbor_encode({"manifest": rm_raw}))
        # Append beta into d_one -> changes d_one dir_root and shifts BFS ordinals!
        cmd_append(argparse.Namespace(arbiv=str(rm1), file=str(beta_f), target_path="d_one/extra.bin", output=str(rm2)))
        _, _, rm2_info, _ = load_arbiv_file(rm2)
        fmap2 = {tuple(f["path"]): f.get("attrs") for f in rm2_info["live_files"]}
        check(fmap2[(b"d_one", b"a.bin")] == {"who": "d_one_a"}, "d_one/a.bin attrs mis-mapped after append")
        check(fmap2[(b"d_two", b"b.bin")] == {"who": "d_two_b"}, "d_two/b.bin attrs mis-mapped after append")
        check(fmap2[(b"d_one", b"extra.bin")] is None, "New appended file unexpectedly inherited attrs")
        check(rm2_info["dir_attrs"] == {(): {"who": "root"}, (b"d_one",): {"who": "dir_one"}, (b"d_two",): {"who": "dir_two"}},
              "Directory attrs mis-mapped after append reordering")
        # Delete slot 1 (d_two/b.bin): removes d_two/b.bin's attrs AND preserves d_two as empty dir with its attrs!
        cmd_delete(argparse.Namespace(arbiv=str(rm2), slot=1, output=str(rm3)))
        _, _, rm3_info, _ = load_arbiv_file(rm3)
        fmap3 = {tuple(f["path"]): f.get("attrs") for f in rm3_info["live_files"]}
        check((b"d_two", b"b.bin") not in fmap3 and fmap3[(b"d_one", b"a.bin")] == {"who": "d_one_a"},
              "Delete transferred or lost surviving file attrs")
        check((b"d_two",) in rm3_info["empty_dirs"] and rm3_info["dir_attrs"][(b"d_two",)] == {"who": "dir_two"},
              "M1 delete failed to preserve now-empty directory and its attrs")

        # C1: append and delete preserve verified hash_cache and warn on dropped unknown wrapper extensions
        log_hc_src = tdir / "log_hc_src"
        log_hc_src.mkdir()
        (log_hc_src / "a.bin").write_bytes(b"alpha")
        log_hc1 = tdir / "log_hc1.arbiv"
        cmd_create(argparse.Namespace(dir=str(log_hc_src), output=str(log_hc1), mode="log", name=None, parent=None, mount=None, bundle_mounts=False, cache_layer=0, include_content_root=True, peer=None, tracker=None))
        w_hc = decode_wrapper(log_hc1.read_bytes())
        check("hash_cache" in w_hc and len(w_hc["hash_cache"]) == 1, "Expected initial hash_cache")
        w_hc["org.example.ext"] = {"note": "drop-me"}
        log_hc1_ext = tdir / "log_hc1_ext.arbiv"
        atomic_write(log_hc1_ext, cbor_encode(w_hc))
        log_hc2, log_hc3 = tdir / "log_hc2.arbiv", tdir / "log_hc3.arbiv"
        err_app = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_app):
            cmd_append(argparse.Namespace(arbiv=str(log_hc1_ext), file=str(new_f), target_path="b.bin", output=str(log_hc2)))
        check("dropped wrapper extension(s): 'org.example.ext'" in err_app.getvalue(), "Expected dropped extension warning on append")
        w_hc2 = decode_wrapper(log_hc2.read_bytes())
        check("hash_cache" in w_hc2 and w_hc2["hash_cache"] == w_hc["hash_cache"], "hash_cache not preserved across append")
        w_hc2["org.example.ext2"] = 42
        log_hc2_ext = tdir / "log_hc2_ext.arbiv"
        atomic_write(log_hc2_ext, cbor_encode(w_hc2))
        err_del = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_del):
            cmd_delete(argparse.Namespace(arbiv=str(log_hc2_ext), slot=0, output=str(log_hc3)))
        check("dropped wrapper extension(s): 'org.example.ext2'" in err_del.getvalue(), "Expected dropped extension warning on delete")
        w_hc3 = decode_wrapper(log_hc3.read_bytes())
        check("hash_cache" in w_hc3 and w_hc3["hash_cache"] == w_hc["hash_cache"], "hash_cache not preserved across delete")

        # C2: output overwrite refused without --force, allowed with --force
        try:
            cmd_delete(argparse.Namespace(arbiv=str(log_hc2), slot=0, output=str(log_hc3)))
            raise ArbivError("Expected overwrite refusal without --force")
        except ArbivError as exc:
            check("already exists" in str(exc), f"Unexpected error: {exc}")
        cmd_delete(argparse.Namespace(arbiv=str(log_hc2), slot=0, output=str(log_hc3), force=True))

    print(f"All selftest checks passed against {vec_path}.")
    return EXIT_OK


def main():
    ap = argparse.ArgumentParser(prog="arbiv", description="Arbiv v1.0.0 offline reference CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_hash = sub.add_parser("hash", help="Compute file_root for a file")
    p_hash.add_argument("file")
    p_hash.set_defaults(fn=cmd_hash)

    p_create = sub.add_parser("create", help="Create a .arbiv manifest from a directory")
    p_create.add_argument("dir")
    p_create.add_argument("-o", "--output", required=True)
    p_create.add_argument("--mode", choices=("set", "log"), default="set")
    p_create.add_argument("--name")
    p_create.add_argument("--parent", action="append", help="Parent manifest_id (hex)")
    p_create.add_argument("--mount", action="append", help="Mount child as RELPATH=CHILD.arbiv")
    p_create.add_argument("--bundle-mounts", action="store_true", help="Bundle reachable mounted child manifests in wrapper")
    p_create.add_argument("--cache-layer", type=int, help="Include hash_cache at layer K (0..63)")
    p_create.add_argument("--include-content-root", action="store_true", help="Include content_root in log mode")
    p_create.add_argument("--peer", action="append", help="Direct peer endpoint hint (host:port)")
    p_create.add_argument("--tracker", action="append", help="Tracker URL hint")
    p_create.add_argument("--skip-symlinks", action="store_true", help="Skip symlinks/junctions instead of failing")
    p_create.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    p_create.set_defaults(fn=cmd_create)

    p_ins = sub.add_parser("inspect", help="Validate and inspect a .arbiv file")
    p_ins.add_argument("arbiv")
    p_ins.set_defaults(fn=cmd_inspect)

    p_ver = sub.add_parser("verify", help="Validate a .arbiv file (and optionally verify files on disk)")
    p_ver.add_argument("arbiv")
    p_ver.add_argument("dir", nargs="?")
    p_ver.add_argument("--child", action="append", help="Additional child .arbiv for resolving mounts")
    p_ver.add_argument("--expect-manifest-id", help="Expected manifest_id (64 lowercase hex chars)")
    p_ver.add_argument(
        "--verbosity",
        choices=("fail-fast", "failed", "all"),
        default="failed",
        help="Reporting mode: fail-fast, failed (default), or all",
    )
    p_ver.set_defaults(fn=cmd_verify)

    p_app = sub.add_parser("append", help="Append a file to a 'log' .arbiv manifest")
    p_app.add_argument("arbiv")
    p_app.add_argument("file")
    p_app.add_argument("--as", dest="target_path", required=True, help="Relative path inside archive (slash-separated)")
    p_app.add_argument("-o", "--output", required=True)
    p_app.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    p_app.set_defaults(fn=cmd_append)

    p_del = sub.add_parser("delete", help="Tombstone a live Add slot in a 'log' .arbiv manifest")
    p_del.add_argument("arbiv")
    p_del.add_argument("slot", type=int)
    p_del.add_argument("-o", "--output", required=True)
    p_del.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    p_del.set_defaults(fn=cmd_delete)

    p_self = sub.add_parser("selftest", help="Check reference CLI against test/core_vectors.json and round-trip tests")
    p_self.add_argument("vectors", nargs="?")
    p_self.set_defaults(fn=cmd_selftest)

    args = ap.parse_args()
    try:
        rc = args.fn(args)
        sys.exit(rc if isinstance(rc, int) else EXIT_OK)
    except ArbivLimitError as exc:
        print(f"incomplete: {exc}", file=sys.stderr)
        sys.exit(EXIT_INCOMPLETE)
    except (ArbivError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERR)


if __name__ == "__main__":
    main()
