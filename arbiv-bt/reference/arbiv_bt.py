#!/usr/bin/env python3
"""Arbiv BitTorrent Bridge v1.0.0 helper CLI (Python 3.8+, standard library only)."""

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import stat
import struct
import sys
import tempfile
from collections import defaultdict, deque
from pathlib import Path

B = 16384
BT_BLOCK = 16384
HASH_SUITE = 1
MANIFEST_VERSION = 1
BRIDGE_VERSION = 1
WRAPPER_KEY = "arbiv.bt.v1"

T_FILE_LEAF, T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT = 0x00, 0x01, 0x02, 0x03
T_CONT_LEAF, T_CONT_NODE, T_CONT_BAG, T_CONT_ROOT = 0x04, 0x05, 0x06, 0x07
T_DIR_LEAF, T_DIR_NODE, T_DIR_BAG, T_DIR_ROOT = 0x0C, 0x0D, 0x0E, 0x0F
T_MANIFEST = 0x10

DIR_KIND_DIR, DIR_KIND_FILE = 0x00, 0x01
MODE_SET = 0
MK_VERSION, MK_HASH_SUITE, MK_MODE, MK_BODY_ROOT, MK_LOG_ROOT, MK_STRUCT_ROOT, MK_CONTENT_ROOT = 0, 1, 2, 3, 4, 5, 6
MK_DIRS, MK_TOMBSTONES, MK_NAME, MK_PARENTS, MK_ATTRS, MK_ENTRY_ATTRS = 7, 8, 9, 10, 11, 12
BT_ATTR_NS = "arbiv.bt.v1"

MAX_CBOR_DEPTH = 128
MAX_BENCODE_DEPTH = 128
MAX_PATH_DEPTH = 128
MAX_MOUNT_DEPTH = 64
MAX_PLAN_REQUESTS = 65536
BT_UINT32_MAX = (1 << 32) - 1
MAX_V1_PAD_BYTES = 1 << 32  # 4 GiB cap on synthetic BEP 47 zero-padding during v1 verification

WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

EXIT_OK = 0
EXIT_ERR = 1
EXIT_INCOMPLETE = 3

_CORE_CACHE = {}


class BridgeError(Exception):
    pass


class BridgeLimitError(BridgeError):
    pass


def check(cond: bool, msg: str):
    if not cond:
        raise BridgeError(msg)


def popcount(x: int) -> int:
    return bin(x).count("1")


def H(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def u64_be(x: int) -> bytes:
    return struct.pack(">Q", x)


def u8(x: int) -> bytes:
    return bytes([x])


def is_uint(x, limit: int = (1 << 64) - 1) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= limit


def is_pow2(x: int) -> bool:
    return x > 0 and (x & (x - 1)) == 0


def sanitize_terminal(text: str) -> str:
    return "".join(
        ch if (ch.isprintable() and ord(ch) >= 0x20) else f"\\x{ord(ch):02x}"
        for ch in text
    )


def is_same_path(a: Path, b: Path) -> bool:
    try:
        return a.exists() and b.exists() and os.path.samefile(a, b)
    except OSError:
        return False


def is_inside_dir(path: Path, directory: Path) -> bool:
    if not directory.is_dir():
        return False
    dir_res = directory.resolve()
    out_logical = path.parent.resolve() / path.name
    return out_logical == dir_res or dir_res in out_logical.parents


def atomic_write(path: Path, data: bytes, overwrite: bool = False):
    if not overwrite and (path.exists() or is_link_or_junction(path)):
        raise BridgeError(f"Output file already exists: {path} (pass --force to overwrite)")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".arbiv-bt.tmp.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if not overwrite and (path.exists() or is_link_or_junction(path)):
            raise BridgeError(f"Output file already exists: {path} (pass --force to overwrite)")
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


# --- Optional Arbiv Core Layer 1 Validator ---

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
    spec = importlib.util.spec_from_file_location("_arbiv_core_ref_bt", cli_path)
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


# --- Core Filesystem Confinement Helpers (matching arbiv/reference/arbiv.py) ---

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
    check(not is_link_or_junction(base), f"Payload base must not be a symlink or junction: {base}")
    cur = base
    for seg in segs:
        name = os.fsdecode(seg)
        if not name or name in (".", "..") or os.sep in name or (os.altsep and os.altsep in name) or "\x00" in name:
            raise BridgeError(f"Unsafe filesystem segment: {seg!r}")
        if os.name == "nt":
            if ":" in name or name.endswith((" ", ".")) or name.split(".", 1)[0].upper() in WIN_RESERVED_NAMES:
                raise BridgeError(f"Unsafe Windows filesystem segment: {seg!r}")
        cur = cur / name
        check(not is_link_or_junction(cur), f"Symlink or junction encountered in payload: {cur}")
    return cur


# --- Arbiv Core Primitives (CORE.md v1.0.0) ---

def bag_and_root(root_count: int, peak_hashes, tag_bag: int, tag_root: int) -> bytes:
    if not peak_hashes:
        return H(u8(tag_root) + u64_be(0))
    acc = peak_hashes[-1]
    for i in range(len(peak_hashes) - 2, -1, -1):
        acc = H(u8(tag_bag) + peak_hashes[i] + acc)
    return H(u8(tag_root) + u64_be(root_count) + acc)


EMPTY_FILE_ROOT = bag_and_root(0, [], T_FILE_BAG, T_FILE_ROOT)
EMPTY_DIR_ROOT = bag_and_root(0, [], T_DIR_BAG, T_DIR_ROOT)


def compute_bytes_file_root(data: bytes) -> bytes:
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


def compute_struct_root(live_files, empty_dirs=()) -> bytes:
    dirs = {()}

    def ensure_dir(p):
        for k in range(len(p) + 1):
            dirs.add(p[:k])

    for d in empty_dirs:
        ensure_dir(tuple(d))
    child_files = defaultdict(list)
    child_dirs = defaultdict(set)
    for fe in live_files:
        parent = tuple(fe["path"])[:-1]
        ensure_dir(parent)
        child_files[parent].append(fe["file_root"])
    for d in dirs:
        if d != ():
            child_dirs[d[:-1]].add(d)

    memo = {}
    for d in sorted(dirs, key=len, reverse=True):
        descs = {(b"\x00", memo[sd]) for sd in child_dirs[d]}
        descs.update((b"\x01", fr) for fr in child_files[d])
        ordered = sorted(descs)
        leaves = [H(u8(T_DIR_LEAF) + k + h) for k, h in ordered]
        peaks = mmr_peaks(leaves, T_DIR_NODE, 0)
        memo[d] = bag_and_root(len(ordered), [p[1] for p in peaks], T_DIR_BAG, T_DIR_ROOT)
    return memo[()]


def encode_set_manifest(live_files, empty_dirs=(), mounts=(), name=None):
    """Independently encode a canonical Core v1.0.0 'set' manifest (BFS dirs + sparse entry_attrs)."""
    dirs = {()}

    def ensure_dir(p):
        for k in range(len(p) + 1):
            dirs.add(p[:k])

    for d in empty_dirs:
        ensure_dir(tuple(d))
    c_files = defaultdict(list)
    c_mounts = defaultdict(list)
    c_dirs = defaultdict(set)
    for fe in live_files:
        p = tuple(fe["path"])
        ensure_dir(p[:-1])
        c_files[p[:-1]].append((p[-1], fe))
    for mt in mounts:
        p = tuple(mt["path"])
        ensure_dir(p[:-1])
        c_mounts[p[:-1]].append((p[-1], mt))
    for d in dirs:
        if d != ():
            c_dirs[d[:-1]].add(d)

    memo = {}
    recs_by_dir = {}
    for d in sorted(dirs, key=len, reverse=True):
        recs = []
        for sd in c_dirs[d]:
            recs.append(("dir", sd, [DIR_KIND_DIR, memo[sd], sd[-1]], None))
        for mname, mt in c_mounts[d]:
            recs.append(("mount", None, [DIR_KIND_DIR, mt["struct_root"], mname, mt["manifest_id"]], None))
        for fname, fe in c_files[d]:
            oa = {BT_ATTR_NS: {"executable": True}} if fe.get("executable") else None
            recs.append(("file", None, [DIR_KIND_FILE, fe["file_root"], fname, fe["length"]], oa))
        recs.sort(key=lambda r: (r[2][0], r[2][1], r[2][2]))
        uniq, prev = [], None
        for _, _, e, _ in recs:
            if (e[0], e[1]) != prev:
                uniq.append((e[0], e[1]))
                prev = (e[0], e[1])
        leaves = [H(u8(T_DIR_LEAF) + u8(k) + r) for k, r in uniq]
        peaks = mmr_peaks(leaves, T_DIR_NODE, 0)
        memo[d] = bag_and_root(len(uniq), [p[1] for p in peaks], T_DIR_BAG, T_DIR_ROOT)
        recs_by_dir[d] = recs

    entry_attrs = {}
    dirs_list = []
    if recs_by_dir[()]:
        q = deque([()])
        ord_i = 0
        while q:
            cur = q.popleft()
            inv = []
            for rtype, sd, e, oa in recs_by_dir[cur]:
                ord_i += 1
                inv.append(e)
                if oa:
                    entry_attrs[ord_i] = oa
                if rtype == "dir" and e[1] != EMPTY_DIR_ROOT:
                    q.append(sd)
            dirs_list.append(inv)

    header_m = {
        MK_VERSION: MANIFEST_VERSION,
        MK_HASH_SUITE: HASH_SUITE,
        MK_MODE: MODE_SET,
        MK_STRUCT_ROOT: memo[()],
    }
    if not mounts:
        header_m[MK_CONTENT_ROOT] = compute_content_root([(f["file_root"], f["length"]) for f in live_files])
    body_m = {MK_DIRS: dirs_list}
    if name:
        body_m[MK_NAME] = name
    if entry_attrs:
        body_m[MK_ENTRY_ATTRS] = entry_attrs

    body_bytes = b"".join(cbor_encode(k) + cbor_encode(body_m[k]) for k in sorted(body_m))
    header_m[MK_BODY_ROOT] = compute_bytes_file_root(body_bytes)
    header_bytes = cbor_head(5, len(header_m) + len(body_m)) + b"".join(
        cbor_encode(k) + cbor_encode(header_m[k]) for k in sorted(header_m)
    )
    raw = header_bytes + body_bytes
    m = {**header_m, **body_m}
    return m, raw


def validate_path(p) -> tuple:
    check(isinstance(p, list) and len(p) > 0, "Path must be a non-empty array of bstr segments")
    check(len(p) <= MAX_PATH_DEPTH, f"Path depth exceeded limit ({MAX_PATH_DEPTH})")
    for seg in p:
        check(
            isinstance(seg, bytes) and seg not in (b"", b".", b"..") and b"/" not in seg and b"\x00" not in seg,
            f"Invalid path segment: {seg!r}",
        )
    return tuple(p)


def check_disjoint_paths(paths):
    ordered = sorted(paths)
    for prev_p, cur_p in zip(ordered, ordered[1:]):
        check(cur_p[:len(prev_p)] != prev_p, f"Duplicate or prefix-colliding path: {prev_p!r} vs {cur_p!r}")


# --- Definite-Length Wrapper CBOR Codec (CORE.md §3.3 compatible) ---

class _CborSimple:
    def __init__(self, ai: int):
        self.ai = ai


class _CborFloat:
    def __init__(self, raw: bytes):
        self.raw = raw


class _CborTag:
    def __init__(self, tag: int, inner):
        self.tag = tag
        self.inner = inner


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
    raise BridgeError(f"CBOR integer out of uint64 range: {n}")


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
        b = obj.encode("utf-8")
        return cbor_head(3, len(b)) + b
    if isinstance(obj, list):
        return cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        items = [(cbor_encode(k), cbor_encode(v)) for k, v in obj.items()]
        items.sort(key=lambda kv: kv[0])
        return cbor_head(5, len(items)) + b"".join(k + v for k, v in items)
    if isinstance(obj, _CborSimple):
        return bytes([0xE0 | obj.ai]) if obj.ai < 24 else bytes([0xF8, obj.ai])
    if isinstance(obj, _CborFloat):
        ai = {2: 25, 4: 26, 8: 27}[len(obj.raw)]
        return bytes([0xE0 | ai]) + obj.raw
    if isinstance(obj, _CborTag):
        return cbor_head(6, obj.tag) + cbor_encode(obj.inner)
    raise BridgeError(f"Unsupported CBOR type: {type(obj).__name__}")


def _cbor_decode(data: bytes, pos: int, depth: int = 0):
    if depth > MAX_CBOR_DEPTH:
        raise BridgeError("CBOR nesting depth exceeded")
    if pos >= len(data):
        raise BridgeError("Truncated CBOR")
    head = data[pos]
    pos += 1
    major, ai = head >> 5, head & 0x1F
    if major == 7:
        if head == 0xF4:
            return False, pos
        if head == 0xF5:
            return True, pos
        if ai < 24:
            return _CborSimple(ai), pos
        if ai == 24:
            check(pos < len(data) and data[pos] >= 32, "Invalid CBOR simple value")
            return _CborSimple(data[pos]), pos + 1
        if ai in (25, 26, 27):
            sz = 1 << (ai - 24)
            check(pos + sz <= len(data), "Truncated CBOR float")
            return _CborFloat(data[pos:pos + sz]), pos + sz
        raise BridgeError(f"Invalid CBOR simple/float byte 0x{head:02x}")

    if ai < 24:
        val = ai
    elif ai == 24:
        check(pos + 1 <= len(data), "Truncated CBOR uint8")
        val = data[pos]
        pos += 1
    elif ai == 25:
        check(pos + 2 <= len(data), "Truncated CBOR uint16")
        val = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
    elif ai == 26:
        check(pos + 4 <= len(data), "Truncated CBOR uint32")
        val = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
    elif ai == 27:
        check(pos + 8 <= len(data), "Truncated CBOR uint64")
        val = struct.unpack(">Q", data[pos:pos + 8])[0]
        pos += 8
    else:
        raise BridgeError(f"Indefinite or invalid CBOR ai={ai}")

    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major == 2:
        check(pos + val <= len(data), "Truncated CBOR bstr")
        return data[pos:pos + val], pos + val
    if major == 3:
        check(pos + val <= len(data), "Truncated CBOR tstr")
        try:
            return data[pos:pos + val].decode("utf-8"), pos + val
        except UnicodeDecodeError as exc:
            raise BridgeError(f"Invalid UTF-8 in CBOR tstr: {exc}") from exc
    if major == 4:
        arr = []
        for _ in range(val):
            item, pos = _cbor_decode(data, pos, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        out = {}
        for _ in range(val):
            check(pos < len(data), "Truncated CBOR map key")
            check((data[pos] >> 5) in (0, 1, 2, 3), "Wrapper CBOR map keys must be tstr, bstr, or int")
            k, pos = _cbor_decode(data, pos, depth + 1)
            check(k not in out, "Duplicate key in CBOR map")
            v, pos = _cbor_decode(data, pos, depth + 1)
            out[k] = v
        return out, pos
    if major == 6:
        inner, pos = _cbor_decode(data, pos, depth + 1)
        return _CborTag(val, inner), pos
    raise BridgeError(f"Invalid CBOR major={major}")


def decode_wrapper(raw: bytes) -> dict:
    obj, pos = _cbor_decode(raw, 0)
    check(pos == len(raw) and isinstance(obj, dict), ".arbiv wrapper must be one definite-length CBOR map")
    check("manifest" in obj and isinstance(obj["manifest"], bytes), ".arbiv wrapper missing bstr 'manifest'")
    return obj


def decode_manifest_map(raw: bytes) -> dict:
    obj, pos = _cbor_decode(raw, 0)
    check(pos == len(raw) and isinstance(obj, dict), "Invalid manifest CBOR")
    return obj


def parse_manifest_header(data: bytes):
    n = len(data)
    check(n >= 114 and 0xA6 <= data[0] <= 0xAD, "Invalid Core v1 manifest header")
    map_len = data[0] & 0x1F
    check(data[1:6] == b"\x00\x01\x01\x01\x02", "Invalid Core v1 manifest version/hash_suite header")
    mode = data[6]
    check(mode in (0, 1), f"Invalid Core v1 manifest mode: {mode}")
    check((mode == 0 and 6 <= map_len <= 11) or (mode == 1 and 7 <= map_len <= 13), "Invalid manifest top-level map size")
    max_body_keys = 5 if mode == 0 else 6
    check(data[7:10] == b"\x03\x58\x20", "Invalid Core v1 manifest body_root header")
    body_root = data[10:42]
    check(body_root != EMPTY_FILE_ROOT, "Manifest body_root must not be EMPTY_FILE_ROOT")
    pos = 42
    hdr_keys = 4
    if mode == 1:
        check(n >= pos + 35 and data[pos:pos + 3] == b"\x04\x58\x20", "Invalid Core v1 log_root header")
        pos += 35
        hdr_keys += 1
    check(n >= pos + 35 and data[pos:pos + 3] == b"\x05\x58\x20", "Invalid Core v1 struct_root header")
    pos += 35
    hdr_keys += 1
    check(n > pos, "Truncated Core v1 manifest body")
    if data[pos] == MK_CONTENT_ROOT:
        check(n >= pos + 35 and data[pos:pos + 3] == b"\x06\x58\x20", "Invalid Core v1 content_root header")
        pos += 35
        hdr_keys += 1
    check(hdr_keys + 1 <= map_len <= hdr_keys + max_body_keys and n > pos and data[pos] == MK_DIRS, "Core v1 manifest header/body boundary invalid")
    min_len = 152 if pos == 77 else pos + 2
    check(n >= min_len, f"Core v1 manifest shorter than minimum valid length ({min_len} bytes)")
    return pos, body_root


def manifest_id_of(raw: bytes) -> bytes:
    header_len, body_root = parse_manifest_header(raw)
    check(compute_bytes_file_root(raw[header_len:]) == body_root, "Manifest body_root verification failed")
    return H(u8(T_MANIFEST) + raw[:header_len])


def load_arbiv_inventory(path: Path, detached: bool = False, arbiv_repo: str = None):
    """Load wrapper, validate Core Layer 1 (unless detached), and gather file_root->length across reachable bundled children."""
    raw_file = path.read_bytes()
    wrapper = decode_wrapper(raw_file)
    raw = wrapper["manifest"]

    if not detached:
        core = locate_core_module(arbiv_repo)
        check(
            core is not None,
            "Could not locate Arbiv Core reference/arbiv.py for Layer 1 validation "
            "(set ARBIV_REPO, pass --arbiv-repo, place Core in ../arbiv-core or ../arbiv, or pass --detached)",
        )
        try:
            info = core.validate_manifest_local(raw)
            mid = info["manifest_id"]
            bundled = core.extract_bundled_manifests(info, wrapper)
            store = dict(bundled)
            store[info["manifest_id"]] = info
            resolved, archived_lengths = core.resolve_graph(info, store)
            scope5_lengths = core.cacheable_lengths(info, bundled)
        except core.ArbivLimitError as exc:
            raise BridgeLimitError(f"Core Layer 1 resource limit reached: {exc}") from exc
        except core.ArbivError as exc:
            raise BridgeError(f"Core Layer 1 manifest validation failed: {exc}") from exc
        return wrapper, raw, mid, info["manifest"], archived_lengths, scope5_lengths, True, resolved

    # Detached fallback: decode top-level manifest and reachable bundled child manifests without full Core validation.
    hdr_len, body_root = parse_manifest_header(raw)
    mid = manifest_id_of(raw)
    m = decode_manifest_map(raw)
    lengths = {}
    scope5_lengths = {body_root: len(raw) - hdr_len}

    def _collect_lengths(mm: dict):
        for inv in mm.get(MK_DIRS, []):
            if not isinstance(inv, list):
                continue
            for entry in inv:
                if isinstance(entry, list) and len(entry) >= 4 and entry[0] == DIR_KIND_FILE and not isinstance(entry[0], bool):
                    fr, ln = entry[1], entry[3]
                    if isinstance(fr, bytes) and len(fr) == 32 and is_uint(ln):
                        if fr in lengths:
                            check(lengths[fr] == ln, f"Conflicting length for {fr.hex()} across bundled manifests")
                        lengths[fr] = ln
                        if fr in scope5_lengths:
                            check(scope5_lengths[fr] == ln, f"Conflicting Scope 5 length for {fr.hex()} across bundled manifests")
                        scope5_lengths[fr] = ln
        for ts in mm.get(MK_TOMBSTONES, []):
            if isinstance(ts, list) and len(ts) == 4 and isinstance(ts[2], bytes) and len(ts[2]) == 32 and is_uint(ts[3]):
                fr, ln = ts[2], ts[3]
                if fr in lengths:
                    check(lengths[fr] == ln, f"Conflicting length for {fr.hex()} across bundled manifests")
                lengths[fr] = ln
                if fr in scope5_lengths:
                    check(scope5_lengths[fr] == ln, f"Conflicting Scope 5 length for {fr.hex()} across bundled manifests")
                scope5_lengths[fr] = ln

    _collect_lengths(m)
    bundled_raw = wrapper.get("manifests")
    if isinstance(bundled_raw, dict):
        visited = {mid}

        def _walk_mounts(mm: dict, depth: int):
            if depth > MAX_MOUNT_DEPTH:
                return
            for inv in mm.get(MK_DIRS, []):
                if not isinstance(inv, list):
                    continue
                for entry in inv:
                    if not (isinstance(entry, list) and len(entry) == 4 and entry[0] == DIR_KIND_DIR and not isinstance(entry[0], bool)):
                        continue
                    cmid = entry[3]
                    if not isinstance(cmid, bytes) or len(cmid) != 32 or cmid in visited:
                        continue
                    cbytes = bundled_raw.get(cmid)
                    if not isinstance(cbytes, bytes):
                        continue
                    try:
                        chdr_len, cbody_root = parse_manifest_header(cbytes)
                        if manifest_id_of(cbytes) != cmid:
                            continue
                        cm = decode_manifest_map(cbytes)
                    except BridgeError:
                        continue
                    visited.add(cmid)
                    if cbody_root in scope5_lengths:
                        check(scope5_lengths[cbody_root] == len(cbytes) - chdr_len, f"Conflicting Scope 5 length for {cbody_root.hex()}")
                    scope5_lengths[cbody_root] = len(cbytes) - chdr_len
                    _collect_lengths(cm)
                    _walk_mounts(cm, depth + 1)

        _walk_mounts(m, 0)

    return wrapper, raw, mid, m, lengths, scope5_lengths, False, False


# --- O(log n) Streaming BEP 52 Merkle Accumulator ---

_BEP52_PAD_CACHE = [b"\x00" * 32]


def _bep52_pad(height: int) -> bytes:
    while len(_BEP52_PAD_CACHE) <= height:
        prev = _BEP52_PAD_CACHE[-1]
        _BEP52_PAD_CACHE.append(H(prev + prev))
    return _BEP52_PAD_CACHE[height]


def _bep52_push(stack: list, height: int, digest: bytes):
    cur_h, cur_hash = height, digest
    while stack and stack[-1][0] == cur_h:
        _, left = stack.pop()
        cur_h += 1
        cur_hash = H(left + cur_hash)
    stack.append((cur_h, cur_hash))


def _bep52_finalize(stack: list, target_h: int) -> bytes:
    check(len(stack) > 0, "Cannot finalize empty BEP 52 Merkle stack")
    work = list(stack)
    cur_h, cur_hash = work.pop()
    while cur_h < target_h:
        if work and work[-1][0] == cur_h:
            _, left = work.pop()
            cur_hash = H(left + cur_hash)
            cur_h += 1
        else:
            cur_hash = H(cur_hash + _bep52_pad(cur_h))
            cur_h += 1
    check(not work and cur_h == target_h, "Internal BEP 52 Merkle finalize error")
    return cur_hash


def bep52_root_from_piece_layer(layer_bytes: bytes, piece_length: int) -> bytes:
    check(is_pow2(piece_length) and piece_length >= BT_BLOCK, "Invalid BEP 52 piece_length")
    check(len(layer_bytes) >= 64 and len(layer_bytes) % 32 == 0, "BEP 52 piece layer must have >= 2 hashes")
    piece_h = (piece_length // BT_BLOCK).bit_length() - 1
    num_pieces = len(layer_bytes) // 32
    stack = []
    for i in range(num_pieces):
        _bep52_push(stack, piece_h, layer_bytes[i * 32:(i + 1) * 32])
    target_h = piece_h + (num_pieces - 1).bit_length()
    return _bep52_finalize(stack, target_h)


class Bep52FileHasher:
    """Streaming O(log n)-memory BEP 52 pieces-root + piece-layer calculator/verifier."""

    def __init__(self, piece_length: int, expected_layer: bytes = None, collect_layer: bool = False):
        check(is_pow2(piece_length) and piece_length >= BT_BLOCK, "Invalid BEP 52 piece_length")
        self.blocks_per_piece = piece_length // BT_BLOCK
        self.piece_h = self.blocks_per_piece.bit_length() - 1
        self.expected_layer = expected_layer
        self.collect_layer = collect_layer
        self.collected = [] if collect_layer else None
        self.piece_stack = []
        self.piece_blocks = 0
        self.outer_stack = []
        self.piece_count = 0
        self._saw_partial = False

    def _emit_piece(self, ph: bytes):
        if self.expected_layer is not None:
            off = self.piece_count * 32
            check(
                off + 32 <= len(self.expected_layer) and self.expected_layer[off:off + 32] == ph,
                f"BEP 52 piece layer hash mismatch at file piece {self.piece_count}",
            )
        if self.collect_layer:
            self.collected.append(ph)
        _bep52_push(self.outer_stack, self.piece_h, ph)
        self.piece_count += 1

    def feed_block_digest(self, block_digest: bytes, is_partial: bool = False):
        """Feed one precomputed 16 KiB (or shorter final) plain SHA-256 block digest."""
        check(not self._saw_partial, "Cannot feed additional data after a partial final BEP 52 block")
        check(isinstance(block_digest, bytes) and len(block_digest) == 32, "BEP 52 block digest must be 32 bytes")
        if is_partial:
            self._saw_partial = True
        _bep52_push(self.piece_stack, 0, block_digest)
        self.piece_blocks += 1
        if self.piece_blocks == self.blocks_per_piece:
            check(len(self.piece_stack) == 1 and self.piece_stack[0][0] == self.piece_h,
                  "Internal BEP 52 piece stack error")
            ph = self.piece_stack[0][1]
            self.piece_stack.clear()
            self.piece_blocks = 0
            self._emit_piece(ph)

    def feed_chunk(self, chunk: bytes):
        """Feed a chunk whose non-final size is a multiple of BT_BLOCK (16 KiB)."""
        mv = memoryview(chunk)
        for off in range(0, len(mv), BT_BLOCK):
            blk = mv[off:off + BT_BLOCK]
            self.feed_block_digest(H(blk), is_partial=(len(blk) < BT_BLOCK))

    def finish(self):
        if self.piece_count == 0:
            if self.piece_blocks == 0:
                return None, None
            check(self.expected_layer is None, "File <= piece_length must not carry piece layers")
            root = _bep52_finalize(self.piece_stack, (self.piece_blocks - 1).bit_length())
            return root, None
        if self.piece_count == 1 and self.piece_blocks == 0:
            check(self.expected_layer is None, "File == piece_length must not carry piece layers")
            return self.outer_stack[0][1], None
        if self.piece_blocks > 0:
            ph = _bep52_finalize(self.piece_stack, self.piece_h)
            self.piece_stack.clear()
            self.piece_blocks = 0
            self._emit_piece(ph)
        if self.expected_layer is not None:
            check(len(self.expected_layer) == self.piece_count * 32,
                  "BEP 52 piece layer length mismatch")
        target_h = self.piece_h + (self.piece_count - 1).bit_length()
        root = _bep52_finalize(self.outer_stack, target_h)
        layer_bytes = b"".join(self.collected) if self.collect_layer else None
        return root, layer_bytes


class V1PieceVerifier:
    """Streaming single-pass SHA-1 piece verifier across file boundaries and BEP 47 pad files."""

    def __init__(self, piece_length: int, expected_pieces: bytes):
        self.piece_length = piece_length
        self.expected_pieces = expected_pieces
        self.piece_idx = 0
        self.sha1 = hashlib.sha1()
        self.in_piece = 0
        self._zeros = b"\x00" * 65536

    def feed(self, buf: bytes):
        mv = memoryview(buf)
        off = 0
        total = len(mv)
        while off < total:
            take = min(self.piece_length - self.in_piece, total - off)
            self.sha1.update(mv[off:off + take])
            self.in_piece += take
            off += take
            if self.in_piece == self.piece_length:
                exp = self.expected_pieces[self.piece_idx * 20:(self.piece_idx + 1) * 20]
                check(self.sha1.digest() == exp, f"BitTorrent v1 SHA-1 mismatch at piece {self.piece_idx}")
                self.piece_idx += 1
                self.sha1 = hashlib.sha1()
                self.in_piece = 0

    def feed_zeros(self, count: int):
        rem = count
        while rem > 0:
            step = min(rem, len(self._zeros))
            self.feed(self._zeros[:step])
            rem -= step

    def finish(self):
        if self.in_piece > 0:
            exp = self.expected_pieces[self.piece_idx * 20:(self.piece_idx + 1) * 20]
            check(self.sha1.digest() == exp, f"BitTorrent v1 SHA-1 mismatch at final piece {self.piece_idx}")
            self.piece_idx += 1
        check(self.piece_idx * 20 == len(self.expected_pieces), "v1 piece verification count mismatch")


# --- Minimal Bencode Codec (with exact raw `info` slice tracking) ---

def bencode_encode(obj) -> bytes:
    if isinstance(obj, int) and not isinstance(obj, bool):
        return f"i{obj}e".encode("ascii")
    if isinstance(obj, bytes):
        return f"{len(obj)}:".encode("ascii") + obj
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return f"{len(b)}:".encode("ascii") + b
    if isinstance(obj, list):
        return b"l" + b"".join(bencode_encode(x) for x in obj) + b"e"
    if isinstance(obj, dict):
        items = []
        for k, v in obj.items():
            kb = k.encode("utf-8") if isinstance(k, str) else k
            check(isinstance(kb, bytes), "Bencode dict keys must be bytes or str")
            items.append((kb, bencode_encode(v)))
        items.sort(key=lambda kv: kv[0])
        return b"d" + b"".join(bencode_encode(k) + v for k, v in items) + b"e"
    raise BridgeError(f"Unsupported bencode type: {type(obj).__name__}")


def _bencode_decode(data: bytes, pos: int, depth: int = 0, capture_info: bool = False):
    if depth > MAX_BENCODE_DEPTH:
        raise BridgeError("Bencode nesting depth exceeded")
    check(pos < len(data), "Truncated bencode")
    ch = data[pos:pos + 1]
    if ch == b"i":
        end = data.find(b"e", pos + 1)
        check(end != -1, "Unterminated bencode integer")
        raw = data[pos + 1:end]
        check(len(raw) > 0, "Empty bencode integer")
        check(raw != b"-0", "Invalid bencode integer -0")
        digits = raw[1:] if raw.startswith(b"-") else raw
        check(len(digits) > 0 and all(0x30 <= b <= 0x39 for b in digits), f"Invalid bencode integer: {raw!r}")
        check(not (len(digits) > 1 and digits[0] == 0x30), "Leading zero in bencode integer")
        return int(raw.decode("ascii")), end + 1, None
    if ch == b"l":
        pos += 1
        out = []
        while pos < len(data) and data[pos:pos + 1] != b"e":
            item, pos, _ = _bencode_decode(data, pos, depth + 1)
            out.append(item)
        check(pos < len(data) and data[pos:pos + 1] == b"e", "Unterminated bencode list")
        return out, pos + 1, None
    if ch == b"d":
        pos += 1
        out = {}
        prev_k = None
        info_slice = None
        while pos < len(data) and data[pos:pos + 1] != b"e":
            check(data[pos:pos + 1].isdigit(), "Bencode dict key must be byte string")
            k, pos, _ = _bencode_decode(data, pos, depth + 1)
            check(prev_k is None or prev_k < k, f"Unsorted or duplicate bencode dict key: {k!r}")
            prev_k = k
            v_start = pos
            v, pos, _ = _bencode_decode(data, pos, depth + 1)
            if capture_info and k == b"info":
                info_slice = data[v_start:pos]
            out[k] = v
        check(pos < len(data) and data[pos:pos + 1] == b"e", "Unterminated bencode dict")
        return out, pos + 1, info_slice
    if ch.isdigit():
        colon = data.find(b":", pos)
        check(colon != -1, "Missing ':' in bencode byte string")
        len_raw = data[pos:colon]
        check(len(len_raw) > 0 and all(0x30 <= b <= 0x39 for b in len_raw),
              f"Invalid bencode string length: {len_raw!r}")
        check(not (len(len_raw) > 1 and len_raw[0] == 0x30), "Leading zero in bencode string length")
        slen = int(len_raw.decode("ascii"))
        start = colon + 1
        end = start + slen
        check(end <= len(data), "Truncated bencode byte string")
        return data[start:end], end, None
    raise BridgeError(f"Unexpected bencode byte {ch!r} at offset {pos}")


def decode_torrent(raw: bytes) -> dict:
    meta, pos, info_bytes = _bencode_decode(raw, 0, depth=0, capture_info=True)
    check(pos == len(raw) and isinstance(meta, dict), "Torrent must be a single bencoded dict")
    check(info_bytes is not None and isinstance(meta.get(b"info"), dict), "Torrent missing 'info' dict")
    return parse_torrent_meta(meta, info_bytes)


def _walk_v2_tree(node: dict, prefix: tuple, out: list):
    check(isinstance(node, dict), "v2 file tree node must be a dict")
    if prefix:
        check(len(node) > 0, f"Empty v2 file tree directory node is not supported: {prefix!r}")
    if b"" in node:
        check(len(node) == 1, f"v2 file node must not have sibling keys: {prefix!r}")
    for seg in sorted(node.keys()):
        val = node[seg]
        if seg == b"":
            check(len(prefix) > 0, "v2 file tree cannot place file at root")
            check(isinstance(val, dict) and is_uint(val.get(b"length")), "Invalid v2 file entry")
            ln = val[b"length"]
            pr = val.get(b"pieces root")
            if ln == 0:
                check(pr is None, "Empty v2 file must not have pieces root")
            else:
                check(isinstance(pr, bytes) and len(pr) == 32, "Non-empty v2 file missing 32-byte pieces root")
            attr = val.get(b"attr", b"")
            check(isinstance(attr, bytes), f"BEP 47 'attr' must be a byte string: {prefix!r}")
            check(b"l" not in attr, f"BEP 47 symlink not supported in v2 file tree: {prefix!r}")
            check(b"p" not in attr, f"BEP 47 pad file forbidden in v2 file tree: {prefix!r}")
            out.append({
                "path": list(prefix),
                "length": ln,
                "v2_pieces_root": pr,
                "executable": (b"x" in attr),
            })
        else:
            validate_path(list(prefix + (seg,)))
            _walk_v2_tree(val, prefix + (seg,), out)


def parse_torrent_meta(meta: dict, info_bytes: bytes) -> dict:
    info = meta[b"info"]
    piece_length = info.get(b"piece length")
    check(is_uint(piece_length) and piece_length > 0, "Invalid piece length")

    has_v1 = b"pieces" in info
    has_meta_ver = b"meta version" in info
    has_file_tree = b"file tree" in info
    if has_meta_ver:
        mv = info[b"meta version"]
        check(mv == 2 and not isinstance(mv, bool), f"Unsupported BEP 52 meta version: {mv!r}")
        check(has_file_tree, "BEP 52 torrent with meta version 2 missing 'file tree'")
    elif has_file_tree:
        raise BridgeError("Malformed BEP 52 torrent: 'file tree' present without 'meta version' == 2")
    has_v2 = has_meta_ver and has_file_tree
    check(has_v1 or has_v2, "Torrent is neither valid v1 nor v2 (BEP 52)")

    raw_priv = info.get(b"private")
    if raw_priv is None:
        is_private = False
    else:
        check(isinstance(raw_priv, int) and not isinstance(raw_priv, bool),
              "BEP 27 'private' field must be a bencoded integer")
        is_private = (raw_priv != 0)
    info_hash_v1 = hashlib.sha1(info_bytes).digest() if has_v1 else None
    info_hash_v2 = hashlib.sha256(info_bytes).digest() if has_v2 else None

    if has_v2:
        check(is_pow2(piece_length) and piece_length >= BT_BLOCK,
              "v2 piece length must be a power of 2 >= 16384")

    # Collect tracker URLs (best-effort UTF-8; never exported unless explicitly requested)
    trackers = []
    if isinstance(meta.get(b"announce"), bytes):
        try:
            u = meta[b"announce"].decode("utf-8")
            if u:
                trackers.append(u)
        except UnicodeDecodeError:
            pass
    if isinstance(meta.get(b"announce-list"), list):
        for tier in meta[b"announce-list"]:
            if isinstance(tier, list):
                for item in tier:
                    if isinstance(item, bytes):
                        try:
                            u = item.decode("utf-8")
                            if u and u not in trackers:
                                trackers.append(u)
                        except UnicodeDecodeError:
                            pass

    name_bytes = info.get(b"name", b"")
    name_str = None
    if isinstance(name_bytes, bytes) and name_bytes:
        try:
            name_str = name_bytes.decode("utf-8")
        except UnicodeDecodeError:
            name_str = None

    v1_stream = []
    v1_nonpad = []
    seen_v1_paths = set()
    total_v1_length = None
    v1_pieces = None
    v1_single_file = False
    total_pad_bytes = 0
    if has_v1:
        v1_pieces = info[b"pieces"]
        check(isinstance(v1_pieces, bytes) and len(v1_pieces) % 20 == 0, "Invalid v1 pieces field")
        check(not (b"length" in info and b"files" in info), "Ambiguous v1 info dict contains both 'length' and 'files'")
        offset = 0
        if b"files" in info:
            check(isinstance(info[b"files"], list), "Invalid v1 files list")
            for fe in info[b"files"]:
                check(isinstance(fe, dict) and is_uint(fe.get(b"length")), "Invalid v1 file entry")
                ln = fe[b"length"]
                check(ln <= ((1 << 64) - 1) - offset, "Total v1 torrent length exceeds uint64 maximum")
                attr = fe.get(b"attr", b"")
                check(isinstance(attr, bytes), "BEP 47 'attr' must be a byte string")
                check(b"l" not in attr, "BEP 47 symlink entries are not supported")
                is_pad = (b"p" in attr)
                if is_pad:
                    total_pad_bytes += ln
                    v1_stream.append({"path": None, "length": ln, "v1_offset": offset, "executable": False, "pad": True})
                else:
                    p = fe.get(b"path")
                    pt = validate_path(p)
                    check(pt not in seen_v1_paths, f"Duplicate v1 file path: {pt!r}")
                    seen_v1_paths.add(pt)
                    rec = {
                        "path": list(p),
                        "length": ln,
                        "v1_offset": offset,
                        "executable": (b"x" in attr),
                        "pad": False,
                    }
                    v1_stream.append(rec)
                    v1_nonpad.append(rec)
                offset += ln
        else:
            ln = info.get(b"length")
            check(is_uint(ln), "Invalid single-file v1 length")
            validate_path([name_bytes])
            attr = info.get(b"attr", b"")
            check(isinstance(attr, bytes), "BEP 47 'attr' must be a byte string")
            check(b"l" not in attr, "BEP 47 symlink entries are not supported")
            check(b"p" not in attr,
                  "BEP 47 pad attribute is not supported on single-file v1 torrents")
            v1_single_file = True
            rec = {
                "path": [name_bytes],
                "length": ln,
                "v1_offset": 0,
                "executable": (b"x" in attr),
                "pad": False,
            }
            v1_stream.append(rec)
            v1_nonpad.append(rec)
            offset = ln
        total_v1_length = offset
        expected_pieces = 0 if total_v1_length == 0 else (total_v1_length - 1) // piece_length + 1
        check(len(v1_pieces) == expected_pieces * 20, "v1 pieces digest count does not match total length")

    v2_files = []
    piece_layers = {}
    v2_total_pieces = 0
    if has_v2:
        _walk_v2_tree(info[b"file tree"], (), v2_files)
        raw_pl = meta.get(b"piece layers")
        check(isinstance(raw_pl, dict), "BEP 52 torrent missing top-level 'piece layers' dictionary")
        for k, v in raw_pl.items():
            check(isinstance(k, bytes) and len(k) == 32, "BEP 52 piece layers key must be 32-byte pieces root")
            check(isinstance(v, bytes) and len(v) >= 64 and len(v) % 32 == 0,
                  "BEP 52 piece layers value must be >= 2 concatenated 32-byte piece hashes")
            piece_layers[k] = v

        required_layer_roots = {}
        piece_cursor = 0
        for fe in v2_files:
            if fe["length"] > 0:
                fe["v2_piece_index"] = piece_cursor
                n_pieces = (fe["length"] - 1) // piece_length + 1
                piece_cursor += n_pieces
                if fe["length"] > piece_length:
                    pr = fe["v2_pieces_root"]
                    if pr in required_layer_roots:
                        check(required_layer_roots[pr] == n_pieces, "Conflicting piece count for duplicate pieces root")
                    else:
                        required_layer_roots[pr] = n_pieces
            else:
                fe["v2_piece_index"] = None
        v2_total_pieces = piece_cursor

        check(
            set(piece_layers.keys()) == set(required_layer_roots.keys()),
            "BEP 52 piece layers keys do not match files with length > piece_length",
        )
        for pr, n_pieces in required_layer_roots.items():
            layer_b = piece_layers[pr]
            check(len(layer_b) == n_pieces * 32, "BEP 52 piece layer hash count mismatch")
            check(
                bep52_root_from_piece_layer(layer_b, piece_length) == pr,
                "BEP 52 piece layer does not fold to file pieces root",
            )

    # Merge v1 and v2 inventories and validate BEP 52 hybrid ordering + piece-boundary padding
    files = []
    if has_v1 and has_v2:
        check(len(v1_nonpad) == len(v2_files), "Hybrid torrent v1 and v2 non-pad file counts differ")
        for f1, f2 in zip(v1_nonpad, v2_files):
            check(f1["path"] == f2["path"],
                  f"Hybrid torrent v1/v2 file order or path mismatch: {f1['path']!r} vs {f2['path']!r}")
            check(f1["length"] == f2["length"], f"Hybrid length mismatch for {f2['path']!r}")
            if f2["length"] > 0:
                expected_off = f2["v2_piece_index"] * piece_length
                check(
                    f1["v1_offset"] == expected_off,
                    f"Hybrid piece alignment/padding mismatch for {f2['path']!r}: "
                    f"v1_offset={f1['v1_offset']} != expected {expected_off}",
                )
            merged = {
                "path": list(f2["path"]),
                "length": f2["length"],
                "v1_offset": f1["v1_offset"],
                "v2_piece_index": f2["v2_piece_index"],
                "v2_pieces_root": f2["v2_pieces_root"],
                "executable": f1["executable"] or f2["executable"],
            }
            files.append(merged)
            # Attach v2 fields onto the corresponding v1_stream entry for single-pass hashing
            f1["v2_piece_index"] = f2["v2_piece_index"]
            f1["v2_pieces_root"] = f2["v2_pieces_root"]
            f1["executable"] = merged["executable"]
        check(
            total_v1_length <= v2_total_pieces * piece_length,
            "Hybrid total_v1_length exceeds v2 piece span",
        )
    elif has_v1:
        for f1 in v1_nonpad:
            f1["v2_piece_index"] = None
            f1["v2_pieces_root"] = None
            files.append({
                "path": f1["path"],
                "length": f1["length"],
                "v1_offset": f1["v1_offset"],
                "v2_piece_index": None,
                "v2_pieces_root": None,
                "executable": f1["executable"],
            })
    else:
        for f2 in v2_files:
            files.append({
                "path": f2["path"],
                "length": f2["length"],
                "v1_offset": None,
                "v2_piece_index": f2["v2_piece_index"],
                "v2_pieces_root": f2["v2_pieces_root"],
                "executable": f2["executable"],
            })

    check_disjoint_paths([tuple(f["path"]) for f in files])
    single_file = v1_single_file or (len(files) == 1 and len(files[0]["path"]) == 1 and files[0]["path"][0] == name_bytes)

    return {
        "name": name_str,
        "private": is_private,
        "piece_length": piece_length,
        "info_hash_v1": info_hash_v1,
        "info_hash_v2": info_hash_v2,
        "total_v1_length": total_v1_length,
        "v1_pieces": v1_pieces,
        "v1_stream": v1_stream,
        "total_pad_bytes": total_pad_bytes,
        "piece_layers": piece_layers,
        "files": files,
        "trackers": trackers,
        "single_file": single_file,
    }


# --- Single-Pass Streaming Hasher: Arbiv 16 KiB + v1 SHA-1 + O(log n) BEP 52 ---

def hash_file_single_pass(
    path: Path,
    v1_verifier: V1PieceVerifier = None,
    piece_length: int = None,
    expected_v2_layer: bytes = None,
    compute_v2: bool = False,
    cache_layer=None,
):
    """Stream file strictly once in 16 KiB blocks, computing SHA-256 once for both BEP 52 and Arbiv file_root."""
    stack = []
    cached = []
    bep52 = Bep52FileHasher(piece_length, expected_layer=expected_v2_layer) if compute_v2 else None
    total_len = 0
    leaf_count = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(B)
            if not chunk:
                break
            total_len += len(chunk)
            leaf_count += 1
            if v1_verifier is not None:
                v1_verifier.feed(chunk)
            block_digest = H(chunk)
            if bep52 is not None:
                bep52.feed_block_digest(block_digest, is_partial=(len(chunk) < B))
            if cache_layer == 0:
                cached.append(block_digest)
            cur_h, cur_hash = 0, H(u8(T_FILE_LEAF) + block_digest)
            while stack and stack[-1][0] == cur_h:
                _, left_hash = stack.pop()
                cur_h += 1
                cur_hash = H(u8(T_FILE_NODE) + u8(cur_h) + left_hash + cur_hash)
                if cache_layer is not None and cache_layer > 0 and cur_h == cache_layer:
                    cached.append(cur_hash)
            stack.append((cur_h, cur_hash))

    if total_len == 0:
        return 0, EMPTY_FILE_ROOT, None, None

    file_root = bag_and_root(total_len, [p[1] for p in stack], T_FILE_BAG, T_FILE_ROOT)
    v2_root = bep52.finish()[0] if bep52 is not None else None
    cache_entry = None
    if cache_layer is not None and cache_layer < 64 and (leaf_count >> cache_layer) > 0:
        tail = [p[1] for p in stack if p[0] < cache_layer]
        cache_entry = {"layer": cache_layer, "hashes": b"".join(cached)}
        if tail:
            cache_entry["tail_peaks"] = b"".join(tail)
    return total_len, file_root, v2_root, cache_entry


def file_root_from_block_digests(length: int, block_digests, cache_layer=None):
    """Compute Arbiv file_root and optional hash_cache from ordered 16 KiB plain SHA-256 block digests."""
    if length == 0:
        check(len(block_digests) == 0, "Empty file must have 0 block digests")
        return 0, EMPTY_FILE_ROOT, None
    expected_n = (length - 1) // B + 1
    check(
        len(block_digests) == expected_n,
        f"Block digest count mismatch: got {len(block_digests)}, expected {expected_n} for length {length}",
    )
    stack = []
    cached = []
    for block_digest in block_digests:
        check(isinstance(block_digest, bytes) and len(block_digest) == 32,
              "Primitive block digest must be 32 bytes")
        if cache_layer == 0:
            cached.append(block_digest)
        cur_h, cur_hash = 0, H(u8(T_FILE_LEAF) + block_digest)
        while stack and stack[-1][0] == cur_h:
            _, left_hash = stack.pop()
            cur_h += 1
            cur_hash = H(u8(T_FILE_NODE) + u8(cur_h) + left_hash + cur_hash)
            if cache_layer is not None and cache_layer > 0 and cur_h == cache_layer:
                cached.append(cur_hash)
        stack.append((cur_h, cur_hash))
    file_root = bag_and_root(length, [p[1] for p in stack], T_FILE_BAG, T_FILE_ROOT)
    cache_entry = None
    if cache_layer is not None and cache_layer < 64 and (expected_n >> cache_layer) > 0:
        tail = [p[1] for p in stack if p[0] < cache_layer]
        cache_entry = {"layer": cache_layer, "hashes": b"".join(cached)}
        if tail:
            cache_entry["tail_peaks"] = b"".join(tail)
    return length, file_root, cache_entry


def make_payload_resolver(tmeta: dict, payload_path: Path):
    check(not is_link_or_junction(payload_path), f"Payload path must not be a symlink or junction: {payload_path}")
    if payload_path.is_file():
        check(tmeta["single_file"], f"Payload {payload_path} is a file but torrent is multi-file")
        only_path = tuple(tmeta["files"][0]["path"])

        def resolve_single(segs):
            check(tuple(segs) == only_path, f"Unexpected path {segs!r} for single-file torrent")
            return payload_path

        return resolve_single

    check(payload_path.is_dir(), f"Payload path does not exist: {payload_path}")

    def resolve_dir(segs):
        return safe_resolve_under(payload_path, segs)

    return resolve_dir


def build_bt_source_from_torrent(
    tmeta: dict,
    payload_path: Path,
    verify_bt: bool = True,
    cache_layer=None,
    include_bt_trackers: bool = False,
    allow_private_trackers: bool = False,
):
    if include_bt_trackers and tmeta["private"] and tmeta["trackers"]:
        check(
            allow_private_trackers,
            "Refusing to export tracker URLs from a BEP 27 private torrent without --allow-private-trackers",
        )

    if not verify_bt:
        print(
            "warning: BitTorrent payload verification was skipped; Arbiv file identities were computed "
            "from local bytes, but torrent source mappings have NOT been verified against torrent hashes",
            file=sys.stderr,
        )

    resolver = make_payload_resolver(tmeta, payload_path)
    has_v1 = tmeta["info_hash_v1"] is not None
    has_v2 = tmeta["info_hash_v2"] is not None
    v1_verifier = V1PieceVerifier(tmeta["piece_length"], tmeta["v1_pieces"]) if (has_v1 and verify_bt) else None
    if v1_verifier is not None:
        check(tmeta["total_pad_bytes"] <= MAX_V1_PAD_BYTES,
              f"Synthetic BEP 47 padding ({tmeta['total_pad_bytes']} bytes) exceeds cap ({MAX_V1_PAD_BYTES})")

    manifest_files = []
    bt_files = {}
    hash_cache = {}
    stream_items = tmeta["v1_stream"] if has_v1 else tmeta["files"]

    for item in stream_items:
        if item.get("pad"):
            if v1_verifier is not None:
                v1_verifier.feed_zeros(item["length"])
            continue

        fpath = resolver(item["path"])
        check(fpath.is_file() and not is_link_or_junction(fpath), f"Missing or non-regular payload file: {fpath}")
        expected_v2_layer = None
        if has_v2 and verify_bt and item["length"] > tmeta["piece_length"]:
            expected_v2_layer = tmeta["piece_layers"].get(item["v2_pieces_root"])

        ln, fr, v2_root, ce = hash_file_single_pass(
            fpath,
            v1_verifier=v1_verifier,
            piece_length=tmeta["piece_length"] if has_v2 else None,
            expected_v2_layer=expected_v2_layer,
            compute_v2=(has_v2 and verify_bt),
            cache_layer=cache_layer,
        )
        check(ln == item["length"], f"Length mismatch for {fpath}: disk={ln}, torrent={item['length']}")
        if has_v2 and verify_bt and ln > 0:
            check(v2_root == item["v2_pieces_root"], f"BEP 52 pieces root mismatch for {fpath}")

        m_entry = {"path": item["path"], "length": ln, "file_root": fr}
        if item["executable"]:
            m_entry["executable"] = True
        manifest_files.append(m_entry)

        if ce is not None and fr not in hash_cache:
            hash_cache[fr] = ce

        if ln > 0 and fr not in bt_files:
            bt_e = {"length": ln}
            if has_v1:
                bt_e["v1_offset"] = item["v1_offset"]
            if has_v2:
                bt_e["v2_piece_index"] = item["v2_piece_index"]
                bt_e["v2_pieces_root"] = item["v2_pieces_root"]
            bt_files[fr] = bt_e

    if v1_verifier is not None:
        v1_verifier.finish()

    bt_source = {
        "version": BRIDGE_VERSION,
        "piece_length": tmeta["piece_length"],
        "files": bt_files,
    }
    if has_v1:
        bt_source["info_hash_v1"] = tmeta["info_hash_v1"]
        bt_source["total_v1_length"] = tmeta["total_v1_length"]
    if has_v2:
        bt_source["info_hash_v2"] = tmeta["info_hash_v2"]
    if tmeta["private"]:
        bt_source["private"] = True
    if include_bt_trackers and tmeta["trackers"]:
        bt_source["trackers"] = list(tmeta["trackers"])

    validate_bt_source(bt_source)
    manifest_files.sort(key=lambda f: f["path"])
    return manifest_files, bt_source, hash_cache


def build_bt_source_from_metainfo(
    tmeta: dict,
    cache_layer=None,
    include_bt_trackers: bool = False,
    allow_private_trackers: bool = False,
):
    """Derive exact Arbiv file_roots and BtSource from BEP 52 metainfo without local payload files."""
    if include_bt_trackers and tmeta["private"] and tmeta["trackers"]:
        check(
            allow_private_trackers,
            "Refusing to export tracker URLs from a BEP 27 private torrent without --allow-private-trackers",
        )
    has_v1 = tmeta["info_hash_v1"] is not None
    has_v2 = tmeta["info_hash_v2"] is not None
    check(
        has_v2,
        "Metainfo-only conversion requires a BitTorrent v2 (BEP 52) or hybrid torrent; "
        "pure v1 torrents use SHA-1 and require local payload files",
    )
    if has_v1:
        print(
            "note: metainfo-only import derived file_roots from verified BEP 52 16 KiB SHA-256 digests; "
            "hybrid v1 SHA-1 pieces were not verified against payload bytes",
            file=sys.stderr,
        )

    pl = tmeta["piece_length"]
    manifest_files = []
    bt_files = {}
    hash_cache = {}

    for item in tmeta["files"]:
        ln = item["length"]
        if ln == 0:
            digests = []
        elif ln <= B:
            digests = [item["v2_pieces_root"]]
        else:
            rel = "/".join(seg.decode("utf-8", "replace") for seg in item["path"])
            check(
                pl == B,
                f"Cannot convert '{rel}' ({ln} bytes) from metainfo alone: torrent piece_length is {pl} bytes "
                "(metainfo-only conversion requires every file <= 16384 bytes or piece_length == 16384; "
                "supply local payload files instead)",
            )
            layer_bytes = tmeta["piece_layers"][item["v2_pieces_root"]]
            digests = [layer_bytes[i:i + 32] for i in range(0, len(layer_bytes), 32)]

        _, fr, ce = file_root_from_block_digests(ln, digests, cache_layer=cache_layer)
        m_entry = {"path": item["path"], "length": ln, "file_root": fr}
        if item["executable"]:
            m_entry["executable"] = True
        manifest_files.append(m_entry)
        if ce is not None and fr not in hash_cache:
            hash_cache[fr] = ce
        if ln > 0 and fr not in bt_files:
            bt_e = {
                "length": ln,
                "v2_piece_index": item["v2_piece_index"],
                "v2_pieces_root": item["v2_pieces_root"],
            }
            if has_v1:
                bt_e["v1_offset"] = item["v1_offset"]
            bt_files[fr] = bt_e

    bt_source = {
        "version": BRIDGE_VERSION,
        "piece_length": pl,
        "info_hash_v2": tmeta["info_hash_v2"],
        "files": bt_files,
    }
    if has_v1:
        bt_source["info_hash_v1"] = tmeta["info_hash_v1"]
        bt_source["total_v1_length"] = tmeta["total_v1_length"]
    if tmeta["private"]:
        bt_source["private"] = True
    if include_bt_trackers and tmeta["trackers"]:
        bt_source["trackers"] = list(tmeta["trackers"])

    validate_bt_source(bt_source)
    manifest_files.sort(key=lambda f: f["path"])
    return manifest_files, bt_source, hash_cache


# --- Bridge Source Validation & 16 KiB Block Request Planning ---

BT_SOURCE_KEYS = {"version", "info_hash_v1", "info_hash_v2", "piece_length", "total_v1_length", "private", "trackers", "files"}
BT_FILE_KEYS = {"length", "v1_offset", "v2_piece_index", "v2_pieces_root"}


def validate_bt_source(src, manifest_lengths=None) -> dict:
    check(isinstance(src, dict), "BtSource must be a CBOR map")
    unknown = set(src.keys()) - BT_SOURCE_KEYS
    check(not unknown, f"Unknown BtSource keys: {sorted(repr(k) for k in unknown)}")
    check(src.get("version") == BRIDGE_VERSION and not isinstance(src.get("version"), bool),
          "Unsupported BtSource version")

    ih1 = src.get("info_hash_v1")
    ih2 = src.get("info_hash_v2")
    check(ih1 is not None or ih2 is not None, "BtSource requires info_hash_v1 and/or info_hash_v2")
    if ih1 is not None:
        check(isinstance(ih1, bytes) and len(ih1) == 20, "info_hash_v1 must be 20-byte bstr")
    if ih2 is not None:
        check(isinstance(ih2, bytes) and len(ih2) == 32, "info_hash_v2 must be 32-byte bstr")

    pl = src.get("piece_length")
    check(is_uint(pl) and pl > 0, "Invalid piece_length")
    if ih2 is not None:
        check(is_pow2(pl) and pl >= BT_BLOCK, "v2 piece_length must be power of 2 >= 16384")

    tv1 = src.get("total_v1_length")
    if ih1 is not None:
        check(is_uint(tv1), "total_v1_length is required when info_hash_v1 is present")
    elif tv1 is not None:
        raise BridgeError("total_v1_length present without info_hash_v1")

    if "private" in src:
        check(src["private"] is True, "BtSource 'private' must be boolean true when present (omit otherwise)")

    if "trackers" in src:
        check(isinstance(src["trackers"], list) and all(isinstance(t, str) and t for t in src["trackers"]),
              "Invalid trackers list in BtSource")

    fmap = src.get("files")
    check(isinstance(fmap, dict), "BtSource missing files map")
    allowed_file_keys = {"length"}
    if ih1 is not None:
        allowed_file_keys.add("v1_offset")
    if ih2 is not None:
        allowed_file_keys |= {"v2_piece_index", "v2_pieces_root"}

    for fr, entry in fmap.items():
        check(isinstance(fr, bytes) and len(fr) == 32 and fr != EMPTY_FILE_ROOT,
              "BtSource files key must be non-empty 32-byte file_root")
        check(isinstance(entry, dict), "BtSource file entry must be a map")
        u_f = set(entry.keys()) - allowed_file_keys
        check(not u_f, f"Unknown/inapplicable keys in BtSource file entry: {sorted(repr(k) for k in u_f)}")
        ln = entry.get("length")
        check(is_uint(ln) and ln > 0, "BtSource file length must be > 0")
        if manifest_lengths is not None and fr in manifest_lengths:
            check(manifest_lengths[fr] == ln, f"Length mismatch for {fr.hex()} vs manifest")
        if ih1 is not None:
            off = entry.get("v1_offset")
            check(is_uint(off) and off <= tv1 and ln <= tv1 - off, "Invalid v1_offset bounds")
        if ih2 is not None:
            pi = entry.get("v2_piece_index")
            pr = entry.get("v2_pieces_root")
            check(is_uint(pi) and isinstance(pr, bytes) and len(pr) == 32,
                  "v2 entry requires v2_piece_index and 32-byte v2_pieces_root")
        if ih1 is not None and ih2 is not None:
            check(
                entry["v1_offset"] % pl == 0 and entry["v1_offset"] // pl == entry["v2_piece_index"],
                "Hybrid BtSource v1_offset must equal v2_piece_index * piece_length",
            )
    return src


def plan_bt_requests(
    src: dict,
    file_root: bytes,
    leaf_index: int,
    leaf_count: int = 1,
    max_requests: int = MAX_PLAN_REQUESTS,
    source_index: int = None,
) -> dict:
    validate_bt_source(src)
    check(file_root in src["files"], f"file_root {file_root.hex()} not found in BtSource")
    fe = src["files"][file_root]
    L = fe["length"]
    n = (L - 1) // B + 1
    check(is_uint(leaf_index) and is_uint(leaf_count) and leaf_count >= 1, "Invalid leaf range")
    check(leaf_index < n and leaf_count <= n - leaf_index,
          f"Leaf range [{leaf_index}, {leaf_index + leaf_count}) out of bounds (leaf_count={n})")
    check(is_uint(max_requests) and max_requests >= 1, "max_requests must be >= 1")

    end_leaf = leaf_index + leaf_count
    file_start = leaf_index * B
    file_end = L if end_leaf == n else end_leaf * B
    pl = src["piece_length"]
    plans = {}

    if "info_hash_v1" in src:
        tv1 = src["total_v1_length"]
        stream_start = fe["v1_offset"] + file_start
        stream_end = fe["v1_offset"] + file_end
        p_first = stream_start // pl
        p_last = (stream_end - 1) // pl
        check(p_last <= BT_UINT32_MAX, f"v1 piece_index exceeds uint32 wire limit: {p_last}")
        reqs = []
        for p in range(p_first, p_last + 1):
            p_start = p * pl
            p_len = min(pl, tv1 - p_start)
            need_lo = (stream_start - p_start) if stream_start > p_start else 0
            need_hi = min(p_len, stream_end - p_start)
            b_first = need_lo // BT_BLOCK
            b_last = (need_hi - 1) // BT_BLOCK
            for blk in range(b_first, b_last + 1):
                begin = blk * BT_BLOCK
                blk_len = min(BT_BLOCK, p_len - begin)
                check(begin <= BT_UINT32_MAX and 1 <= blk_len <= BT_BLOCK,
                      "v1 REQUEST offset/length exceeds BitTorrent wire bounds")
                s_lo = (need_lo - begin) if need_lo > begin else 0
                s_hi = min(blk_len, need_hi - begin)
                check(len(reqs) < max_requests, f"Planned v1 requests exceeded cap ({max_requests})")
                reqs.append({
                    "piece_index": p,
                    "begin": begin,
                    "block_len": blk_len,
                    "slice_start": s_lo,
                    "slice_end": s_hi,
                })
        plans["v1"] = reqs

    if "info_hash_v2" in src:
        base_p = fe["v2_piece_index"]
        reqs = []
        pos = file_start
        while pos < file_end:
            rel_p = pos // pl
            check(base_p <= BT_UINT32_MAX and rel_p <= BT_UINT32_MAX - base_p,
                  "v2 REQUEST piece_index exceeds BitTorrent wire uint32 bounds")
            p = base_p + rel_p
            begin = pos % pl
            blk_len = min(BT_BLOCK, L - pos, pl - begin)
            check(begin <= BT_UINT32_MAX and 1 <= blk_len <= BT_BLOCK,
                  "v2 REQUEST exceeds BitTorrent wire uint32 bounds")
            check(len(reqs) < max_requests, f"Planned v2 requests exceeded cap ({max_requests})")
            reqs.append({
                "piece_index": p,
                "begin": begin,
                "block_len": blk_len,
                "slice_start": 0,
                "slice_end": blk_len,
            })
            pos += blk_len
        plans["v2"] = reqs

    out = {
        "file_root": file_root.hex(),
        "file_length": L,
        "leaf_index": leaf_index,
        "leaf_count": leaf_count,
        "expected_bytes": file_end - file_start,
        "plans": plans,
    }
    if source_index is not None:
        out["source_index"] = source_index
    if "info_hash_v1" in src:
        out["info_hash_v1"] = src["info_hash_v1"].hex()
    if "info_hash_v2" in src:
        out["info_hash_v2"] = src["info_hash_v2"].hex()
    if src.get("private") is True:
        out["private"] = True
    return out


# --- CLI Subcommands ---

def cmd_from_torrent(args):
    torrent_path = Path(args.torrent)
    out_path = Path(args.output)
    metainfo_only = bool(getattr(args, "metainfo_only", False))
    check(not is_same_path(out_path, torrent_path), "Output path must not overwrite input .torrent file")
    if metainfo_only:
        check(args.payload is None, "Do not pass both payload and --metainfo-only")
        check(not args.skip_bt_verify, "--skip-bt-verify does not apply to --metainfo-only")
        payload_path = None
    else:
        check(
            args.payload is not None,
            "Missing payload path (pass <payload> or --metainfo-only for BEP 52 16 KiB metainfo)",
        )
        payload_path = Path(args.payload)
        check(not is_same_path(out_path, payload_path), "Output path must not overwrite payload file")
        check(not is_inside_dir(out_path, payload_path), "Output path must not reside inside payload directory")

    tmeta = decode_torrent(torrent_path.read_bytes())
    if args.cache_layer is not None:
        check(0 <= args.cache_layer <= 63, "--cache-layer must be 0..63")
    allow_private_source = bool(getattr(args, "allow_private_source", False))
    if args.include_bt_trackers and tmeta["private"]:
        check(allow_private_source, "Refusing --include-bt-trackers on a BEP 27 private torrent without --allow-private-source")
        check(args.allow_private_trackers, "Refusing --include-bt-trackers on a BEP 27 private torrent without --allow-private-trackers")
    if args.copy_trackers and tmeta["private"] and tmeta["trackers"]:
        check(
            args.allow_private_trackers,
            "Refusing --copy-trackers on a BEP 27 private torrent without --allow-private-trackers",
        )

    if metainfo_only:
        manifest_files, bt_source, hash_cache = build_bt_source_from_metainfo(
            tmeta,
            cache_layer=args.cache_layer,
            include_bt_trackers=args.include_bt_trackers,
            allow_private_trackers=args.allow_private_trackers,
        )
    else:
        manifest_files, bt_source, hash_cache = build_bt_source_from_torrent(
            tmeta,
            payload_path,
            verify_bt=not args.skip_bt_verify,
            cache_layer=args.cache_layer,
            include_bt_trackers=args.include_bt_trackers,
            allow_private_trackers=args.allow_private_trackers,
        )

    name = args.name if args.name is not None else tmeta["name"]
    manifest, raw = encode_set_manifest(manifest_files, name=name)
    mid = manifest_id_of(raw)
    wrapper = {"manifest": raw}
    embed_source = (not tmeta["private"]) or allow_private_source
    if embed_source:
        wrapper[WRAPPER_KEY] = [bt_source]
    if args.copy_trackers and tmeta["trackers"]:
        wrapper["trackers"] = list(tmeta["trackers"])
    if hash_cache:
        wrapper["hash_cache"] = hash_cache

    atomic_write(out_path, cbor_encode(wrapper), overwrite=getattr(args, "force", False))
    if tmeta["private"]:
        if embed_source:
            print("note: BEP 27 private torrent source embedded (--allow-private-source); do not announce on public DHT", file=sys.stderr)
        else:
            print("note: BEP 27 private torrent detected; omitted 'arbiv.bt.v1' source mapping (pass --allow-private-source to embed)", file=sys.stderr)
    print(f"Wrote {args.output} ({len(raw)} manifest bytes)")
    print(f"manifest_id:  {mid.hex()}")
    print(f"content_root: {manifest[MK_CONTENT_ROOT].hex()}")
    print(f"struct_root:  {manifest[MK_STRUCT_ROOT].hex()}")
    if embed_source:
        if "info_hash_v1" in bt_source:
            print(f"info_hash_v1: {bt_source['info_hash_v1'].hex()}")
        if "info_hash_v2" in bt_source:
            print(f"info_hash_v2: {bt_source['info_hash_v2'].hex()}")
    return EXIT_OK


def cmd_attach(args):
    torrent_path = Path(args.torrent)
    out_path = Path(args.output)
    metainfo_only = bool(getattr(args, "metainfo_only", False))
    check(not is_same_path(out_path, torrent_path), "Output path must not overwrite input .torrent file")
    if metainfo_only:
        check(args.payload is None, "Do not pass both payload and --metainfo-only")
        check(not args.skip_bt_verify, "--skip-bt-verify does not apply to --metainfo-only")
        payload_path = None
    else:
        check(
            args.payload is not None,
            "Missing payload path (pass <payload> or --metainfo-only for BEP 52 16 KiB metainfo)",
        )
        payload_path = Path(args.payload)
        check(not is_same_path(out_path, payload_path), "Output path must not overwrite payload file")
        check(not is_inside_dir(out_path, payload_path), "Output path must not reside inside payload directory")

    wrapper, _, mid, _, archived_lengths, scope5_lengths, core_ok, resolved = load_arbiv_inventory(
        Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo
    )
    tmeta = decode_torrent(torrent_path.read_bytes())
    allow_private_source = bool(getattr(args, "allow_private_source", False))
    if tmeta["private"]:
        check(
            allow_private_source,
            "Refusing to attach a BEP 27 private torrent source without --allow-private-source",
        )
    if core_ok and not resolved:
        print("note: some mounted child manifests are unresolved; matching against resolved inventory only", file=sys.stderr)
    if metainfo_only:
        _, bt_source, _ = build_bt_source_from_metainfo(
            tmeta,
            include_bt_trackers=args.include_bt_trackers,
            allow_private_trackers=args.allow_private_trackers,
        )
    else:
        _, bt_source, _ = build_bt_source_from_torrent(
            tmeta,
            payload_path,
            verify_bt=not args.skip_bt_verify,
            include_bt_trackers=args.include_bt_trackers,
            allow_private_trackers=args.allow_private_trackers,
        )

    matched = {fr: entry for fr, entry in bt_source["files"].items() if fr in archived_lengths}
    check(len(matched) > 0, "No file_roots from torrent matched the target .arbiv manifest (or bundled children)")
    bt_source["files"] = matched
    validate_bt_source(bt_source, scope5_lengths)

    out_w = dict(wrapper)
    existing = out_w.get(WRAPPER_KEY)
    sources = list(existing) if isinstance(existing, list) else []
    sources.append(bt_source)
    out_w[WRAPPER_KEY] = sources
    atomic_write(out_path, cbor_encode(out_w), overwrite=getattr(args, "force", False))
    if tmeta["private"]:
        print("note: BEP 27 private torrent detected; do not announce on public DHT", file=sys.stderr)
    print(f"Attached BtSource ({len(matched)} matched file_root(s)) -> {args.output}")
    print(f"manifest_id: {mid.hex()} (unchanged)")
    return EXIT_OK


def cmd_inspect(args):
    wrapper, _, mid, _, _, scope5_lengths, core_ok, resolved = load_arbiv_inventory(
        Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo
    )
    core_status = ("VALID (resolved)" if resolved else "VALID (local; unresolved mounts pending)") if core_ok else "NOT VALIDATED (--detached)"
    print(f"core_manifest: {core_status}")
    print(f"manifest_id:   {mid.hex()}")
    sources = wrapper.get(WRAPPER_KEY)
    if not isinstance(sources, list):
        print(f"bt_sources:    0 (no valid '{WRAPPER_KEY}' array)")
        return EXIT_OK

    print(f"bt_sources:    {len(sources)}")
    usable = 0
    for i, src in enumerate(sources):
        try:
            validate_bt_source(src, scope5_lengths)
        except BridgeError as exc:
            print(f"source[{i}]: INVALID (discarded: {exc})")
            continue
        usable += 1
        print(f"source[{i}]: SCHEMA_VALID (inventory-consistent; payload not re-verified)")
        if "info_hash_v1" in src:
            print(f"  info_hash_v1:    {src['info_hash_v1'].hex()}")
            print(f"  total_v1_length: {src['total_v1_length']}")
        if "info_hash_v2" in src:
            ih2 = src["info_hash_v2"]
            print(f"  info_hash_v2:    {ih2.hex()} (dht_key={ih2[:20].hex()})")
        print(f"  piece_length:    {src['piece_length']}")
        if src.get("private") is True:
            print("  private:         true (advisory BEP 27 hint; verify against original metainfo)")
        print(f"  mapped_files:    {len(src['files'])}")
        for t in src.get("trackers", []):
            print(f"  tracker:         {sanitize_terminal(t)}")
    print(f"usable_sources: {usable}/{len(sources)}")
    return EXIT_OK


def cmd_plan(args):
    wrapper, _, _, _, _, scope5_lengths, _, _ = load_arbiv_inventory(
        Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo
    )
    sources = wrapper.get(WRAPPER_KEY)
    check(isinstance(sources, list) and len(sources) > 0, f"No '{WRAPPER_KEY}' hints found")
    fr = bytes.fromhex(args.file_root)
    check(len(fr) == 32, "file_root must be 32 bytes (64 hex chars)")
    if args.source_index is not None:
        idx = args.source_index
        if idx < 0:
            idx += len(sources)
        check(0 <= idx < len(sources), f"source-index {idx} out of range")
        validate_bt_source(sources[idx], scope5_lengths)
        chosen = sources[idx]
        chosen_idx = idx
    else:
        chosen = None
        chosen_idx = None
        for i, src in enumerate(sources):
            try:
                validate_bt_source(src, scope5_lengths)
            except BridgeError:
                continue
            if fr in src["files"]:
                chosen = src
                chosen_idx = i
                break
        check(
            chosen is not None,
            f"No valid BtSource in '{WRAPPER_KEY}' contains file_root {fr.hex()}",
        )
    res = plan_bt_requests(
        chosen, fr, args.leaf_index, args.leaf_count,
        max_requests=args.max_requests, source_index=chosen_idx,
    )
    print(json.dumps(res, indent=2))
    return EXIT_OK


# --- Synthetic v1 / v2 / Hybrid .torrent Helpers (for vectors & selftest) ---

def _make_v1_pieces(stream_bytes: bytes, piece_length: int) -> bytes:
    return b"".join(
        hashlib.sha1(stream_bytes[i:i + piece_length]).digest()
        for i in range(0, len(stream_bytes), piece_length)
    )


def _bep52_file_root_and_layer(data: bytes, piece_length: int):
    h = Bep52FileHasher(piece_length, collect_layer=True)
    for off in range(0, len(data), B):
        h.feed_chunk(data[off:off + B])
    return h.finish()


def _naive_bep52_root(data: bytes) -> bytes:
    blocks = [H(data[i:i + BT_BLOCK]) for i in range(0, len(data), BT_BLOCK)]
    n = len(blocks)
    size = 1 << (n - 1).bit_length()
    level = blocks + [b"\x00" * 32] * (size - n)
    while len(level) > 1:
        level = [H(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def cmd_selftest(args):
    vec_path = (
        Path(args.vectors)
        if args.vectors
        else Path(__file__).resolve().parent.parent / "test" / "bt_vectors.json"
    )
    check(vec_path.is_file(), f"Missing canonical vector file: {vec_path}")
    v = json.loads(vec_path.read_text(encoding="utf-8"))
    w = decode_wrapper(bytes.fromhex(v["hybrid_wrapper_example"]["wrapper_bytes_hex"]))
    mid = manifest_id_of(w["manifest"])
    check(mid.hex() == v["hybrid_wrapper_example"]["manifest_id"], "Hybrid wrapper manifest_id mismatch")
    validate_bt_source(w[WRAPPER_KEY][0])
    for pv in v["block_plans"]:
        plan = plan_bt_requests(
            w[WRAPPER_KEY][0],
            bytes.fromhex(pv["file_root"]),
            pv["leaf_index"],
            pv["leaf_count"],
        )
        check(plan["plans"] == pv["plans"], "Block plan vector mismatch")

    def _check_vector_torrent(ex: dict, label: str):
        raw_t = bytes.fromhex(ex["torrent_bytes_hex"])
        _, _, info_b = _bencode_decode(raw_t, 0, depth=0, capture_info=True)
        check(info_b == bytes.fromhex(ex["info_bytes_hex"]), f"{label} info_bytes mismatch")
        tmeta = decode_torrent(raw_t)
        if "info_hash_v1" in ex:
            check(tmeta["info_hash_v1"].hex() == ex["info_hash_v1"], f"{label} info_hash_v1 mismatch")
        if "info_hash_v2" in ex:
            check(tmeta["info_hash_v2"].hex() == ex["info_hash_v2"], f"{label} info_hash_v2 mismatch")

    _check_vector_torrent(v["hybrid_wrapper_example"], "hybrid")
    for req_sec in (
        "v1_unaligned_example", "v2_16k_metainfo_example", "private_source_example",
        "position_distinct_example", "large_offset_plans",
    ):
        check(req_sec in v, f"Missing required bt_vectors.json section: {req_sec}")
    if "v1_unaligned_example" in v:
        v1e = v["v1_unaligned_example"]
        _check_vector_torrent(v1e, "v1_unaligned")
        w_v1 = decode_wrapper(bytes.fromhex(v1e["wrapper_bytes_hex"]))
        check(manifest_id_of(w_v1["manifest"]).hex() == v1e["manifest_id"], "v1 vector manifest_id mismatch")
        src_v1 = validate_bt_source(w_v1[WRAPPER_KEY][0])
        for pv in v1e["block_plans"]:
            got = plan_bt_requests(src_v1, bytes.fromhex(pv["file_root"]), pv["leaf_index"], pv["leaf_count"])
            check(got["plans"] == pv["plans"] and got["expected_bytes"] == pv["expected_bytes"], "v1 block plan mismatch")
    if "v2_16k_metainfo_example" in v:
        v2e = v["v2_16k_metainfo_example"]
        _check_vector_torrent(v2e, "v2_16k")
        w_v2 = decode_wrapper(bytes.fromhex(v2e["wrapper_bytes_hex"]))
        check(manifest_id_of(w_v2["manifest"]).hex() == v2e["manifest_id"], "v2 16 KiB vector manifest_id mismatch")
        src_v2 = validate_bt_source(w_v2[WRAPPER_KEY][0])
        pv2 = v2e["g_32769_plan"]
        got2 = plan_bt_requests(src_v2, bytes.fromhex(pv2["file_root"]), pv2["leaf_index"], pv2["leaf_count"])
        check(got2["plans"] == pv2["plans"] and got2["expected_bytes"] == pv2["expected_bytes"], "v2 16 KiB plan mismatch")
    if "private_source_example" in v:
        pe = v["private_source_example"]
        _check_vector_torrent(pe, "private")
        w_p = decode_wrapper(bytes.fromhex(pe["wrapper_bytes_hex"]))
        src_p = validate_bt_source(w_p[WRAPPER_KEY][0])
        check(src_p.get("private") is True and "trackers" not in src_p, "Private vector BtSource invalid")
        pp = pe["plan"]
        got_p = plan_bt_requests(src_p, bytes.fromhex(pp["file_root"]), pp["leaf_index"], pp["leaf_count"])
        check(got_p["plans"] == pp["plans"] and got_p.get("private") is True, "Private vector plan mismatch")
    if "position_distinct_example" in v:
        pde = v["position_distinct_example"]
        _check_vector_torrent(pde, "position_distinct")
        w_pd = decode_wrapper(bytes.fromhex(pde["wrapper_bytes_hex"]))
        check(manifest_id_of(w_pd["manifest"]).hex() == pde["manifest_id"], "position_distinct manifest_id mismatch")
        src_pd = validate_bt_source(w_pd[WRAPPER_KEY][0])
        for pv in pde["block_plans"]:
            got_pd = plan_bt_requests(src_pd, bytes.fromhex(pv["file_root"]), pv["leaf_index"], pv["leaf_count"])
            check(got_pd["plans"] == pv["plans"] and got_pd["expected_bytes"] == pv["expected_bytes"],
                  "position_distinct block plan mismatch")
    if "large_offset_plans" in v:
        le = v["large_offset_plans"]
        v1s = le["v1_synthetic"]
        fr_lo1 = bytes.fromhex(v1s["file_root"])
        src_lo1 = {
            "version": BRIDGE_VERSION,
            "info_hash_v1": bytes.fromhex(v1s["info_hash_v1"]),
            "piece_length": v1s["piece_length"],
            "total_v1_length": v1s["total_v1_length"],
            "files": {
                fr_lo1: {"length": v1s["file_length"], "v1_offset": v1s["v1_offset"]}
            },
        }
        lp1 = v1s["plan"]
        got_lo1 = plan_bt_requests(src_lo1, fr_lo1, lp1["leaf_index"], lp1["leaf_count"])
        check(got_lo1["plans"] == lp1["plans"] and got_lo1["expected_bytes"] == lp1["expected_bytes"], "v1 large-offset plan mismatch")
        v2s = le["v2_synthetic"]
        fr_lo2 = bytes.fromhex(v2s["file_root"])
        src_lo2 = {
            "version": BRIDGE_VERSION,
            "info_hash_v2": bytes.fromhex(v2s["info_hash_v2"]),
            "piece_length": v2s["piece_length"],
            "files": {
                fr_lo2: {
                    "length": v2s["file_length"],
                    "v2_piece_index": v2s["v2_piece_index"],
                    "v2_pieces_root": bytes.fromhex(v2s["v2_pieces_root"]),
                }
            },
        }
        lp2 = v2s["plan"]
        got_lo2 = plan_bt_requests(src_lo2, fr_lo2, lp2["leaf_index"], lp2["leaf_count"])
        check(got_lo2["plans"] == lp2["plans"] and got_lo2["expected_bytes"] == lp2["expected_bytes"], "v2 large-offset plan mismatch")

    # Cross-check O(log n) BEP 52 streaming hasher against naive reference across edge lengths
    for pl_test in (16384, 32768, 65536):
        for size_test in (1, 5, 16384, 16385, 32768, 50000, 65536, 70000, 196608, 200000):
            sample = bytes([(i * 31 + 7) & 0xFF for i in range(size_test)])
            r_stream, layer_stream = _bep52_file_root_and_layer(sample, pl_test)
            r_naive = _naive_bep52_root(sample)
            check(r_stream == r_naive, f"BEP 52 mismatch for pl={pl_test}, size={size_test}")
            if size_test > pl_test:
                check(layer_stream is not None and bep52_root_from_piece_layer(layer_stream, pl_test) == r_stream,
                      f"BEP 52 piece layer fold mismatch for pl={pl_test}, size={size_test}")
            else:
                check(layer_stream is None, f"Unexpected piece layer for size={size_test} <= pl={pl_test}")

    core_mod = locate_core_module(args.arbiv_repo)
    use_detached = core_mod is None

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        payload = tdir / "data"
        payload.mkdir()
        b_small = b"S" * 5000
        b_big = bytes([i % 251 for i in range(70000)])
        (payload / "small.bin").write_bytes(b_small)
        (payload / "big.bin").write_bytes(b_big)
        (payload / "empty.bin").write_bytes(b"")

        # 1. Pure v1 unaligned multi-file torrent: trackers omitted by default, 16 KiB reconstruction exact
        pl_v1 = 32768
        v1_stream = b_small + b_big
        v1_torrent = tdir / "v1.torrent"
        v1_torrent.write_bytes(bencode_encode({
            b"announce": b"udp://tracker.example:6969",
            b"info": {
                b"name": b"v1-unaligned",
                b"piece length": pl_v1,
                b"pieces": _make_v1_pieces(v1_stream, pl_v1),
                b"files": [
                    {b"length": len(b_small), b"path": [b"small.bin"]},
                    {b"length": len(b_big), b"path": [b"big.bin"], b"attr": b"x"},
                    {b"length": 0, b"path": [b"empty.bin"]},
                ],
            },
        }))
        v1_arbiv = tdir / "v1.arbiv"
        cmd_from_torrent(argparse.Namespace(
            torrent=str(v1_torrent), payload=str(payload), name=None,
            include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
            cache_layer=0, skip_bt_verify=False, output=str(v1_arbiv),
        ))
        w1 = decode_wrapper(v1_arbiv.read_bytes())
        src1 = w1[WRAPPER_KEY][0]
        check("trackers" not in src1 and "trackers" not in w1, "Trackers exported without opt-in")
        _, fr_big, _, _ = hash_file_single_pass(payload / "big.bin")
        _, fr_small, _, _ = hash_file_single_pass(payload / "small.bin")

        for li in range(5):
            p1 = plan_bt_requests(src1, fr_big, li, 1)
            rebuilt = bytearray()
            for r in p1["plans"]["v1"]:
                check(r["begin"] % BT_BLOCK == 0, "v1 REQUEST not 16 KiB aligned")
                abs_off = r["piece_index"] * pl_v1 + r["begin"]
                blk = v1_stream[abs_off:abs_off + r["block_len"]]
                rebuilt.extend(blk[r["slice_start"]:r["slice_end"]])
            check(bytes(rebuilt) == b_big[li * B:(li + 1) * B], f"v1 reconstructed leaf {li} mismatch")
        # Shared primitive digest check: layer-0 Arbiv hash_cache == BEP 52 16 KiB piece layer!
        _, big_16k_layer = _bep52_file_root_and_layer(b_big, BT_BLOCK)
        check(w1["hash_cache"][fr_big]["layer"] == 0 and w1["hash_cache"][fr_big]["hashes"] == big_16k_layer,
              "Arbiv layer-0 primitive hash_cache did not match BEP 52 16 KiB block digests")
        if core_mod is not None:
            check(core_mod.verify_hash_cache_entry(fr_big, len(b_big), w1["hash_cache"][fr_big]),
                  "Core failed to verify arbiv-bt layer-0 primitive hash_cache")
        # Bidirectional BEP 52 reuse: reconstruct pieces_root + piece_layers from Arbiv layer-0 hash_cache at any piece_length
        hc0_bytes = w1["hash_cache"][fr_big]["hashes"]
        hc0_digests = [hc0_bytes[i:i + 32] for i in range(0, len(hc0_bytes), 32)]
        tail_partial = (len(b_big) % B) != 0
        for target_pl in (16384, 32768, 65536, 262144, 1048576):
            rev_h = Bep52FileHasher(target_pl, collect_layer=True)
            for i_blk, dig in enumerate(hc0_digests):
                rev_h.feed_block_digest(dig, is_partial=(tail_partial and i_blk == len(hc0_digests) - 1))
            rev_root, rev_layer = rev_h.finish()
            exp_root, exp_layer = _bep52_file_root_and_layer(b_big, target_pl)
            check(
                rev_root == exp_root and rev_layer == exp_layer,
                f"Bidirectional BEP 52 reconstruction from Arbiv layer-0 cache failed at piece_length={target_pl}",
            )

        # 2. Private torrent (BEP 27): Core manifest created without BtSource by default; private source & trackers gated
        priv_torrent = tdir / "priv.torrent"
        priv_torrent.write_bytes(bencode_encode({
            b"announce": b"https://private.example/announce?passkey=SECRET",
            b"info": {
                b"name": b"small.bin",
                b"private": 1,
                b"piece length": 16384,
                b"length": len(b_small),
                b"pieces": _make_v1_pieces(b_small, 16384),
            },
        }))
        priv_default = tdir / "priv_default.arbiv"
        buf_priv = io.StringIO()
        with contextlib.redirect_stdout(buf_priv):
            cmd_from_torrent(argparse.Namespace(
                torrent=str(priv_torrent), payload=str(payload / "small.bin"), name=None,
                include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
                allow_private_source=False, cache_layer=None, skip_bt_verify=False, output=str(priv_default),
            ))
        w_priv = decode_wrapper(priv_default.read_bytes())
        check(WRAPPER_KEY not in w_priv and "trackers" not in w_priv,
              "Private torrent leaked BtSource or trackers by default")
        check("info_hash_v1:" not in buf_priv.getvalue() and "info_hash_v2:" not in buf_priv.getvalue(),
              "Private torrent printed info_hash by default when source embedding was omitted")
        # R4: Explicitly authorized private source carries advisory "private": True; false/int rejected
        priv_allowed = tdir / "priv_allowed.arbiv"
        cmd_from_torrent(argparse.Namespace(
            torrent=str(priv_torrent), payload=str(payload / "small.bin"), name=None,
            include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
            allow_private_source=True, cache_layer=None, skip_bt_verify=False, output=str(priv_allowed),
        ))
        w_priv_ok = decode_wrapper(priv_allowed.read_bytes())
        check(
            WRAPPER_KEY in w_priv_ok and w_priv_ok[WRAPPER_KEY][0].get("private") is True
            and "trackers" not in w_priv_ok[WRAPPER_KEY][0],
            "Explicitly authorized private BtSource missing advisory private=True or leaked trackers",
        )
        for bad_priv in (False, 1, "true"):
            try:
                validate_bt_source({**w_priv_ok[WRAPPER_KEY][0], "private": bad_priv})
            except BridgeError as exc:
                check("boolean true" in str(exc), f"Unexpected private validation error: {exc}")
            else:
                raise BridgeError(f"Expected rejection for private={bad_priv!r}")
        try:
            cmd_from_torrent(argparse.Namespace(
                torrent=str(priv_torrent), payload=str(payload / "small.bin"), name=None,
                include_bt_trackers=True, copy_trackers=False, allow_private_trackers=False,
                cache_layer=None, skip_bt_verify=False, output=str(tdir / "priv_fail.arbiv"),
            ))
        except BridgeError as exc:
            check("BEP 27 private torrent" in str(exc), f"Unexpected error: {exc}")
        else:
            raise BridgeError("Private torrent tracker exported without authorization")
        try:
            cmd_attach(argparse.Namespace(
                arbiv=str(v1_arbiv), torrent=str(priv_torrent), payload=str(payload / "small.bin"),
                include_bt_trackers=False, allow_private_trackers=False, allow_private_source=False,
                skip_bt_verify=False, output=str(tdir / "priv_att_fail.arbiv"),
                detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except BridgeError as exc:
            check("--allow-private-source" in str(exc), f"Unexpected error: {exc}")
        else:
            raise BridgeError("Private torrent source attached without --allow-private-source")

        # 3. Pure v2 + valid piece layers, plus tampered piece layer rejection
        pl_v2 = 65536
        big_v2_root, big_v2_layer = _bep52_file_root_and_layer(b_big, pl_v2)
        small_v2_root, small_v2_layer = _bep52_file_root_and_layer(b_small, pl_v2)
        check(big_v2_layer is not None and small_v2_layer is None, "Unexpected v2 piece layer presence")

        v2_torrent = tdir / "v2.torrent"
        v2_torrent.write_bytes(bencode_encode({
            b"info": {
                b"name": b"v2-only",
                b"meta version": 2,
                b"piece length": pl_v2,
                b"file tree": {
                    b"big.bin": {b"": {b"length": len(b_big), b"pieces root": big_v2_root}},
                    b"empty.bin": {b"": {b"length": 0}},
                    b"small.bin": {b"": {b"length": len(b_small), b"pieces root": small_v2_root}},
                },
            },
            b"piece layers": {big_v2_root: big_v2_layer},
        }))
        v2_arbiv = tdir / "v2.arbiv"
        cmd_from_torrent(argparse.Namespace(
            torrent=str(v2_torrent), payload=str(payload), name=None,
            include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
            cache_layer=None, skip_bt_verify=False, output=str(v2_arbiv),
        ))
        w2 = decode_wrapper(v2_arbiv.read_bytes())
        check(w2[WRAPPER_KEY][0]["files"][fr_big]["v2_piece_index"] == 0, "v2 big.bin index mismatch")
        check(w2[WRAPPER_KEY][0]["files"][fr_small]["v2_piece_index"] == 2, "v2 small.bin index mismatch")

        # Missing piece layers must fail metainfo validation
        bad_pl_torrent = tdir / "bad_pl.torrent"
        bad_pl_torrent.write_bytes(bencode_encode({
            b"info": {
                b"name": b"bad-pl",
                b"meta version": 2,
                b"piece length": pl_v2,
                b"file tree": {
                    b"big.bin": {b"": {b"length": len(b_big), b"pieces root": big_v2_root}},
                },
            },
            b"piece layers": {},
        }))
        try:
            decode_torrent(bad_pl_torrent.read_bytes())
        except BridgeError as exc:
            check("piece layers keys" in str(exc), f"Unexpected error: {exc}")
        else:
            raise BridgeError("Missing BEP 52 piece layer was accepted")

        # 4. Hybrid v1+v2 torrent with BEP 47 pad file + invalid hybrid ordering rejection
        pad_big = pl_v2 - (len(b_big) % pl_v2)
        hyb_stream = b_big + (b"\x00" * pad_big) + b_small
        hyb_torrent = tdir / "hybrid.torrent"
        hyb_torrent.write_bytes(bencode_encode({
            b"info": {
                b"name": b"hybrid-release",
                b"meta version": 2,
                b"piece length": pl_v2,
                b"pieces": _make_v1_pieces(hyb_stream, pl_v2),
                b"files": [
                    {b"length": len(b_big), b"path": [b"big.bin"]},
                    {b"length": pad_big, b"path": [b".pad", str(pad_big).encode()], b"attr": b"p"},
                    {b"length": 0, b"path": [b"empty.bin"]},
                    {b"length": len(b_small), b"path": [b"small.bin"]},
                ],
                b"file tree": {
                    b"big.bin": {b"": {b"length": len(b_big), b"pieces root": big_v2_root}},
                    b"empty.bin": {b"": {b"length": 0}},
                    b"small.bin": {b"": {b"length": len(b_small), b"pieces root": small_v2_root}},
                },
            },
            b"piece layers": {big_v2_root: big_v2_layer},
        }))

        # Misordered hybrid v1 files must fail
        bad_hyb = tdir / "bad_hyb.torrent"
        bad_hyb_stream = b_small + (b"\x00" * (pl_v2 - len(b_small))) + b_big
        bad_hyb.write_bytes(bencode_encode({
            b"info": {
                b"name": b"bad-hyb",
                b"meta version": 2,
                b"piece length": pl_v2,
                b"pieces": _make_v1_pieces(bad_hyb_stream, pl_v2),
                b"files": [
                    {b"length": len(b_small), b"path": [b"small.bin"]},
                    {b"length": pl_v2 - len(b_small), b"path": [b".pad", b"x"], b"attr": b"p"},
                    {b"length": len(b_big), b"path": [b"big.bin"]},
                ],
                b"file tree": {
                    b"big.bin": {b"": {b"length": len(b_big), b"pieces root": big_v2_root}},
                    b"small.bin": {b"": {b"length": len(b_small), b"pieces root": small_v2_root}},
                },
            },
            b"piece layers": {big_v2_root: big_v2_layer},
        }))
        try:
            decode_torrent(bad_hyb.read_bytes())
        except BridgeError as exc:
            check("order or path mismatch" in str(exc), f"Unexpected error: {exc}")
        else:
            raise BridgeError("Misordered hybrid torrent was accepted")

        # 4b. Duplicate identical sibling files in torrent match Core set-based struct_root & content_root
        dup_payload = tdir / "dup_data"
        dup_payload.mkdir()
        (dup_payload / "copy1.bin").write_bytes(b_small)
        (dup_payload / "copy2.bin").write_bytes(b_small)
        dup_stream = b_small + b_small
        dup_torrent = tdir / "dup.torrent"
        dup_torrent.write_bytes(bencode_encode({
            b"info": {
                b"name": b"dup-siblings",
                b"piece length": 16384,
                b"pieces": _make_v1_pieces(dup_stream, 16384),
                b"files": [
                    {b"length": len(b_small), b"path": [b"copy1.bin"]},
                    {b"length": len(b_small), b"path": [b"copy2.bin"]},
                ],
            },
        }))
        dup_arbiv = tdir / "dup.arbiv"
        cmd_from_torrent(argparse.Namespace(
            torrent=str(dup_torrent), payload=str(dup_payload), name=None,
            include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
            cache_layer=None, skip_bt_verify=False, output=str(dup_arbiv),
        ))
        w_dup = decode_wrapper(dup_arbiv.read_bytes())
        if core_mod is not None:
            core_info = core_mod.validate_manifest_local(w_dup["manifest"])
            check(len(core_info["live_files"]) == 2, "Expected 2 duplicate sibling files in manifest")

        # 5. Bundled child manifest support in attach + independent discarding of malformed BtSource in inspect
        child_raw = w2["manifest"]
        child_mid = manifest_id_of(child_raw)
        child_m = decode_manifest_map(child_raw)
        _, parent_raw = encode_set_manifest(
            [],
            mounts=[{"path": [b"sub"], "manifest_id": child_mid, "struct_root": child_m[MK_STRUCT_ROOT]}],
        )
        parent_arbiv = tdir / "parent.arbiv"
        parent_arbiv.write_bytes(cbor_encode({
            "manifest": parent_raw,
            "manifests": {child_mid: child_raw},
            WRAPPER_KEY: [{"version": 999, "bad": True}],  # malformed source that inspect must discard
        }))
        attached = tdir / "parent-attached.arbiv"
        cmd_attach(argparse.Namespace(
            arbiv=str(parent_arbiv), torrent=str(hyb_torrent), payload=str(payload),
            include_bt_trackers=False, allow_private_trackers=False, skip_bt_verify=False,
            output=str(attached), detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        w_att = decode_wrapper(attached.read_bytes())
        check(manifest_id_of(w_att["manifest"]) == manifest_id_of(parent_raw), "attach modified manifest_id")
        check(len(w_att[WRAPPER_KEY]) == 2, "Expected 1 malformed + 1 valid BtSource")
        # inspect must succeed and discard source[0] independently
        check(cmd_inspect(argparse.Namespace(
            arbiv=str(attached), detached=use_detached, arbiv_repo=args.arbiv_repo
        )) == EXIT_OK, "inspect failed on mixed valid/malformed sources")
        # F6: hybrid BtSource with v1_offset != v2_piece_index * piece_length must be rejected
        bad_hyb_src = dict(w_att[WRAPPER_KEY][1])
        bad_hyb_files = {k: dict(v) for k, v in bad_hyb_src["files"].items()}
        bad_hyb_files[fr_big]["v1_offset"] = bad_hyb_files[fr_big]["v2_piece_index"] * bad_hyb_src["piece_length"] + 1
        bad_hyb_src["files"] = bad_hyb_files
        try:
            validate_bt_source(bad_hyb_src)
        except BridgeError as exc:
            check("v1_offset must equal v2_piece_index * piece_length" in str(exc), f"Unexpected F6 error: {exc}")
        else:
            raise BridgeError("F6: misaligned hybrid BtSource coordinates were accepted")
        # F7: BtSource mapping a manifest body_root must match len(body_bytes)
        _, ch_body_root = parse_manifest_header(child_raw)
        _, _, _, _, _, att_s5_lens, _, _ = load_arbiv_inventory(attached, detached=use_detached, arbiv_repo=args.arbiv_repo)
        check(ch_body_root in att_s5_lens, "F7: bundled child body_root missing from Scope 5 length table")
        bad_body_src = {"version": 1, "info_hash_v1": b"\x22" * 20, "piece_length": 16384, "total_v1_length": 99999,
                        "files": {ch_body_root: {"length": att_s5_lens[ch_body_root] + 1, "v1_offset": 0}}}
        try:
            validate_bt_source(bad_body_src, att_s5_lens)
        except BridgeError as exc:
            check("Length mismatch" in str(exc), f"Unexpected F7 error: {exc}")
        else:
            raise BridgeError("F7: conflicting length against manifest body_root was accepted")
        # B3: default plan (source_index=None) skips malformed source[0] and uses valid source[1]
        buf_pl = io.StringIO()
        with contextlib.redirect_stdout(buf_pl):
            cmd_plan(argparse.Namespace(
                arbiv=str(attached), file_root=fr_big.hex(), leaf_index=0, leaf_count=1,
                source_index=None, max_requests=MAX_PLAN_REQUESTS,
                detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        pl_obj = json.loads(buf_pl.getvalue())
        check(
            pl_obj["expected_bytes"] == B and pl_obj["source_index"] == 1
            and "info_hash_v1" in pl_obj and "info_hash_v2" in pl_obj,
            f"Default plan failed to report selected source metadata: {pl_obj}",
        )

        # B5 / R5: reject unsorted bencode keys, ambiguous v1 length+files, incomplete v2 metadata, BEP 47 symlinks, empty v2 dir, sibling file key, non-bytes attr, non-int private
        for bad_raw, needle in (
            (b"d1:bi1e1:ai2ee", "Unsorted or duplicate bencode dict key"),
            (bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"pieces": b"\x00" * 20, b"length": 1, b"files": []}}), "both 'length' and 'files'"),
            (bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"pieces": b"\x00" * 20, b"meta version": 2}}), "missing 'file tree'"),
            (bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"pieces": b"", b"files": [{b"length": 0, b"path": [b"lnk"], b"attr": b"l"}]}}), "BEP 47 symlink"),
            (bencode_encode({b"info": {b"name": b"pad.bin", b"piece length": 16384, b"pieces": b"\x00" * 20, b"length": 4, b"attr": b"p"}}), "BEP 47 pad attribute"),
            (bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"meta version": 2, b"file tree": {b"empty_dir": {}}}, b"piece layers": {}}), "Empty v2 file tree directory"),
            (bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"meta version": 2, b"file tree": {b"f": {b"": {b"length": 0}, b"child": {b"": {b"length": 0}}}}}, b"piece layers": {}}), "sibling keys"),
            (bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"pieces": b"", b"files": [{b"length": 0, b"path": [b"a"], b"attr": 1}]}}), "BEP 47 'attr' must be a byte string"),
            (bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"meta version": 2, b"file tree": {b"a": {b"": {b"length": 0, b"attr": 1}}}}, b"piece layers": {}}), "BEP 47 'attr' must be a byte string"),
            (bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"pieces": b"", b"length": 0, b"private": b"1"}}), "BEP 27 'private' field must be a bencoded integer"),
        ):
            try:
                decode_torrent(bad_raw)
            except BridgeError as exc:
                check(needle in str(exc), f"Unexpected error for {needle}: {exc}")
            else:
                raise BridgeError(f"Expected metainfo rejection ({needle})")
        # R5: explicit private=0 is accepted as public
        pub0 = decode_torrent(bencode_encode({b"info": {b"name": b"x", b"piece length": 16384, b"pieces": b"", b"length": 0, b"private": 0}}))
        check(pub0["private"] is False, "Expected private=0 to parse as public")

        # C2: overwrite refusal without --force
        try:
            cmd_from_torrent(argparse.Namespace(
                torrent=str(v1_torrent), payload=str(payload), name=None,
                include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
                cache_layer=None, skip_bt_verify=False, output=str(v1_arbiv),
            ))
        except BridgeError as exc:
            check("already exists" in str(exc), f"Unexpected error: {exc}")
        else:
            raise BridgeError("Expected overwrite refusal without --force")

        # 5b. Metainfo-only conversion (payloadless) for BEP 52 16 KiB piece_length & small-file v2/hybrid torrents
        big_16k_root, big_16k_layer_v2 = _bep52_file_root_and_layer(b_big, BT_BLOCK)
        small_16k_root, _ = _bep52_file_root_and_layer(b_small, BT_BLOCK)
        v2_16k_torrent = tdir / "v2-16k.torrent"
        v2_16k_torrent.write_bytes(bencode_encode({
            b"info": {
                b"name": b"v2-16k-only",
                b"meta version": 2,
                b"piece length": BT_BLOCK,
                b"file tree": {
                    b"big.bin": {b"": {b"length": len(b_big), b"pieces root": big_16k_root}},
                    b"empty.bin": {b"": {b"length": 0}},
                    b"small.bin": {b"": {b"length": len(b_small), b"pieces root": small_16k_root}},
                },
            },
            b"piece layers": {big_16k_root: big_16k_layer_v2},
        }))
        for cl_test in (None, 0, 2):
            a_disk = tdir / f"v2-16k-disk-{cl_test}.arbiv"
            a_meta = tdir / f"v2-16k-meta-{cl_test}.arbiv"
            cmd_from_torrent(argparse.Namespace(
                torrent=str(v2_16k_torrent), payload=str(payload), name=None,
                include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
                cache_layer=cl_test, skip_bt_verify=False, metainfo_only=False, output=str(a_disk),
            ))
            cmd_from_torrent(argparse.Namespace(
                torrent=str(v2_16k_torrent), payload=None, name=None,
                include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
                cache_layer=cl_test, skip_bt_verify=False, metainfo_only=True, output=str(a_meta),
            ))
            check(a_disk.read_bytes() == a_meta.read_bytes(),
                  f"Metainfo-only 16 KiB v2 export differed from payload export (cache_layer={cl_test})")

        # Small-file hybrid torrent (piece_length = 65536, all files <= 16384 including exact 16384 boundary)
        b_exact16k = bytes([(i * 13 + 1) & 0xFF for i in range(BT_BLOCK)])
        small_dir = tdir / "small_data"
        small_dir.mkdir()
        (small_dir / "exact16k.bin").write_bytes(b_exact16k)
        (small_dir / "small.bin").write_bytes(b_small)
        (small_dir / "empty.bin").write_bytes(b"")
        r_ex16k, l_ex16k = _bep52_file_root_and_layer(b_exact16k, pl_v2)
        check(l_ex16k is None, "Exact 16 KiB file must not have piece layer for 64 KiB piece_length")
        pad_ex = pl_v2 - len(b_exact16k)
        small_hyb_stream = b_exact16k + (b"\x00" * pad_ex) + b_small
        small_hyb_torrent = tdir / "small-hyb.torrent"
        small_hyb_torrent.write_bytes(bencode_encode({
            b"info": {
                b"name": b"small-hybrid",
                b"meta version": 2,
                b"piece length": pl_v2,
                b"pieces": _make_v1_pieces(small_hyb_stream, pl_v2),
                b"files": [
                    {b"length": 0, b"path": [b"empty.bin"]},
                    {b"length": len(b_exact16k), b"path": [b"exact16k.bin"]},
                    {b"length": pad_ex, b"path": [b".pad", str(pad_ex).encode()], b"attr": b"p"},
                    {b"length": len(b_small), b"path": [b"small.bin"]},
                ],
                b"file tree": {
                    b"empty.bin": {b"": {b"length": 0}},
                    b"exact16k.bin": {b"": {b"length": len(b_exact16k), b"pieces root": r_ex16k}},
                    b"small.bin": {b"": {b"length": len(b_small), b"pieces root": small_v2_root}},
                },
            },
            b"piece layers": {},
        }))
        sh_disk, sh_meta = tdir / "sh-disk.arbiv", tdir / "sh-meta.arbiv"
        cmd_from_torrent(argparse.Namespace(
            torrent=str(small_hyb_torrent), payload=str(small_dir), name=None,
            include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
            cache_layer=0, skip_bt_verify=False, metainfo_only=False, output=str(sh_disk),
        ))
        cmd_from_torrent(argparse.Namespace(
            torrent=str(small_hyb_torrent), payload=None, name=None,
            include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
            cache_layer=0, skip_bt_verify=False, metainfo_only=True, output=str(sh_meta),
        ))
        check(sh_disk.read_bytes() == sh_meta.read_bytes(), "Metainfo-only small hybrid export differed from payload export")

        # attach --metainfo-only matches existing archive and preserves manifest_id
        att_meta = tdir / "att-meta.arbiv"
        cmd_attach(argparse.Namespace(
            arbiv=str(v1_arbiv), torrent=str(v2_16k_torrent), payload=None,
            include_bt_trackers=False, allow_private_trackers=False, allow_private_source=False,
            skip_bt_verify=False, metainfo_only=True, output=str(att_meta),
            detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        check(manifest_id_of(decode_wrapper(att_meta.read_bytes())["manifest"]) == manifest_id_of(w1["manifest"]),
              "attach --metainfo-only altered manifest_id")

        # Metainfo-only rejections: pure v1 torrent & v2 torrent with >16 KiB file and piece_length > 16 KiB
        for bad_t, needle in ((v1_torrent, "pure v1"), (v2_torrent, "piece_length is 65536")):
            try:
                cmd_from_torrent(argparse.Namespace(
                    torrent=str(bad_t), payload=None, name=None,
                    include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
                    cache_layer=None, skip_bt_verify=False, metainfo_only=True, output=str(tdir / "mo-fail.arbiv"),
                ))
            except BridgeError as exc:
                check(needle in str(exc), f"Unexpected metainfo-only error for {needle}: {exc}")
            else:
                raise BridgeError(f"Expected metainfo-only rejection ({needle})")

        # 6. Symlink rejection in payload directory
        if os.name == "posix":
            sym_dir = tdir / "sym_payload"
            sym_dir.mkdir()
            (sym_dir / "small.bin").symlink_to(payload / "small.bin")
            try:
                cmd_from_torrent(argparse.Namespace(
                    torrent=str(priv_torrent), payload=str(sym_dir / "small.bin"), name=None,
                    include_bt_trackers=False, copy_trackers=False, allow_private_trackers=False,
                    cache_layer=None, skip_bt_verify=False, output=str(tdir / "sym_fail.arbiv"),
                ))
            except BridgeError as exc:
                check("symlink" in str(exc).lower(), f"Unexpected error: {exc}")
            else:
                raise BridgeError("Symlink payload was accepted")

    core_note = "core=validated" if core_mod is not None else "core=detached(not found)"
    print(f"All arbiv-bt selftest checks passed ({core_note}, vectors={vec_path}).")
    return EXIT_OK


def _add_core_args(p):
    p.add_argument("--detached", action="store_true",
                   help="Skip Core Layer 1 validation on manifest_bytes (explicitly reported)")
    p.add_argument("--arbiv-repo", help="Explicit path to arbiv repository for Layer 1 validation")


def main():
    ap = argparse.ArgumentParser(prog="arbiv-bt", description="Arbiv BitTorrent Bridge v1.0.0 CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ft = sub.add_parser("from-torrent", help="Create a .arbiv with arbiv.bt.v1 hints from a .torrent + local files")
    p_ft.add_argument("torrent", help="Path to v1, v2, or hybrid .torrent file")
    p_ft.add_argument("payload", nargs="?", default=None,
                      help="Local file (single-file torrent) or directory (multi-file torrent); omit with --metainfo-only")
    p_ft.add_argument("--metainfo-only", action="store_true",
                      help="Convert v2/hybrid .torrent without local payload files (requires all files <= 16 KiB or piece_length == 16384)")
    p_ft.add_argument("-o", "--output", required=True)
    p_ft.add_argument("--name", help="Override advisory manifest name")
    p_ft.add_argument("--include-bt-trackers", action="store_true",
                      help="Explicitly embed torrent tracker URLs into BtSource.trackers")
    p_ft.add_argument("--copy-trackers", action="store_true",
                      help="Explicitly copy torrent tracker URLs to wrapper 'trackers'")
    p_ft.add_argument("--allow-private-source", action="store_true",
                      help="Explicitly authorize embedding arbiv.bt.v1 source mapping for a BEP 27 private torrent")
    p_ft.add_argument("--allow-private-trackers", action="store_true",
                      help="Explicitly authorize exporting tracker URLs from a BEP 27 private torrent")
    p_ft.add_argument("--cache-layer", type=int, help="Include hash_cache at layer K (0..63)")
    p_ft.add_argument("--skip-bt-verify", action="store_true", help="Skip v1 SHA-1 / v2 BEP 52 verification")
    p_ft.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    p_ft.set_defaults(fn=cmd_from_torrent)

    p_at = sub.add_parser("attach", help="Attach arbiv.bt.v1 hints from a .torrent onto an existing .arbiv")
    p_at.add_argument("arbiv", help="Existing .arbiv file (manifest_id stays unchanged)")
    p_at.add_argument("torrent", help="Path to v1, v2, or hybrid .torrent file")
    p_at.add_argument("payload", nargs="?", default=None,
                      help="Local payload matching torrent; omit with --metainfo-only")
    p_at.add_argument("--metainfo-only", action="store_true",
                      help="Match v2/hybrid .torrent without local payload files (requires all files <= 16 KiB or piece_length == 16384)")
    p_at.add_argument("-o", "--output", required=True)
    p_at.add_argument("--include-bt-trackers", action="store_true",
                      help="Explicitly embed torrent tracker URLs into BtSource.trackers")
    p_at.add_argument("--allow-private-source", action="store_true",
                      help="Explicitly authorize attaching a BEP 27 private torrent source mapping")
    p_at.add_argument("--allow-private-trackers", action="store_true",
                      help="Explicitly authorize exporting tracker URLs from a BEP 27 private torrent")
    p_at.add_argument("--skip-bt-verify", action="store_true", help="Skip v1 SHA-1 / v2 BEP 52 verification")
    p_at.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    _add_core_args(p_at)
    p_at.set_defaults(fn=cmd_attach)

    p_ins = sub.add_parser("inspect", help="Inspect arbiv.bt.v1 bridge hints in a .arbiv file")
    p_ins.add_argument("arbiv")
    _add_core_args(p_ins)
    p_ins.set_defaults(fn=cmd_inspect)

    p_pl = sub.add_parser("plan", help="Plan 16 KiB-aligned BitTorrent REQUESTs for an Arbiv leaf range")
    p_pl.add_argument("arbiv")
    p_pl.add_argument("file_root", help="Target 32-byte file_root (64 hex chars)")
    p_pl.add_argument("leaf_index", type=int)
    p_pl.add_argument("leaf_count", type=int, nargs="?", default=1)
    p_pl.add_argument("--source-index", type=int, default=None,
                      help="Explicit BtSource index (default: first valid source containing file_root)")
    p_pl.add_argument("--max-requests", type=int, default=MAX_PLAN_REQUESTS)
    _add_core_args(p_pl)
    p_pl.set_defaults(fn=cmd_plan)

    p_st = sub.add_parser("selftest", help="Verify vectors and run end-to-end BitTorrent bridge self-tests")
    p_st.add_argument("vectors", nargs="?")
    p_st.add_argument("--arbiv-repo", help="Explicit path to arbiv repository for Layer 1 validation")
    p_st.set_defaults(fn=cmd_selftest)

    args = ap.parse_args()
    try:
        rc = args.fn(args)
        sys.exit(rc if isinstance(rc, int) else EXIT_OK)
    except BridgeLimitError as exc:
        print(f"incomplete: {exc}", file=sys.stderr)
        sys.exit(EXIT_INCOMPLETE)
    except (BridgeError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERR)


if __name__ == "__main__":
    main()
