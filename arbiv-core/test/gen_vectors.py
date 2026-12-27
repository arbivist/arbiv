#!/usr/bin/env python3
import base64
import hashlib
import json
import struct
import sys
from collections import defaultdict, deque
from pathlib import Path

if not __debug__:
    raise RuntimeError("Run gen_vectors.py without -O so self-checks execute.")

B = 16384

T_FILE_LEAF, T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT = 0x00, 0x01, 0x02, 0x03
T_CONT_LEAF, T_CONT_NODE, T_CONT_BAG, T_CONT_ROOT = 0x04, 0x05, 0x06, 0x07
T_LOG_LEAF, T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT = 0x08, 0x09, 0x0A, 0x0B
T_DIR_LEAF, T_DIR_NODE, T_DIR_BAG, T_DIR_ROOT = 0x0C, 0x0D, 0x0E, 0x0F
T_MANIFEST = 0x10

LOG_OP_DELETE, LOG_OP_ADD = 0x00, 0x01
DIR_KIND_DIR, DIR_KIND_FILE = 0x00, 0x01
MODE_SET, MODE_LOG = 0, 1


def popcount(x: int) -> int:
    return bin(x).count("1")


def H(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def u64_be(x: int) -> bytes:
    return struct.pack(">Q", x)


def u8(x: int) -> bytes:
    return bytes([x])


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


def bag_only(peak_hashes, tag_bag: int) -> bytes:
    acc = peak_hashes[-1]
    for i in range(len(peak_hashes) - 2, -1, -1):
        acc = H(u8(tag_bag) + peak_hashes[i] + acc)
    return acc


def bag_and_root(root_count: int, peak_hashes, tag_bag: int, tag_root: int):
    if not peak_hashes:
        return H(u8(tag_root) + u64_be(0))
    return H(u8(tag_root) + u64_be(root_count) + bag_only(peak_hashes, tag_bag))


def verify_peak_bootstrap(
    leaf_count: int, root_count: int, peak_hashes, expected: bytes,
    tag_bag: int, tag_root: int,
) -> bool:
    if leaf_count == 0 or root_count == 0:
        return False
    if len(peak_hashes) != popcount(leaf_count):
        return False
    return bag_and_root(root_count, peak_hashes, tag_bag, tag_root) == expected


def build_layers(leaves, tag_node: int):
    layers = [list(leaves)]
    while len(layers[-1]) >= 2:
        prev = layers[-1]
        h = len(layers)
        nxt = [
            H(u8(tag_node) + u8(h) + prev[i] + prev[i + 1])
            for i in range(0, len(prev) - 1, 2)
        ]
        layers.append(nxt)
    return layers


def peaks_from_layers(n: int, layers):
    peaks = []
    for h in range(len(layers) - 1, -1, -1):
        if (n >> h) & 1:
            peaks.append((h, layers[h][(n >> h) - 1]))
    return peaks


def gen_proof(
    n: int, layers, start_pos: int, start_h: int, to_root: bool, tag_bag: int
):
    leaf_start = start_pos << start_h
    diff_width = (leaf_start ^ n).bit_length()
    base_steps = (diff_width - 1) - start_h
    peaks = peaks_from_layers(n, layers)
    peak_hashes = [p[1] for p in peaks]
    peak_idx = 0 if diff_width == 64 else popcount(n >> diff_width)

    siblings = []
    idx = start_pos
    for t in range(base_steps):
        siblings.append(layers[start_h + t][idx ^ 1])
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


def pattern_file(n_blocks: int, tail_len: int) -> bytes:
    return b"".join(
        bytes([i & 0xFF]) * (tail_len if i == n_blocks - 1 else B)
        for i in range(n_blocks)
    )


def file_tree(data: bytes):
    L = len(data)
    if L == 0:
        return 0, 0, bag_and_root(0, [], T_FILE_BAG, T_FILE_ROOT), [[]], [], []
    n = (L - 1) // B + 1
    prims = [H(data[i * B:(i + 1) * B]) for i in range(n)]
    leaves = [H(u8(T_FILE_LEAF) + d) for d in prims]
    layers = build_layers(leaves, T_FILE_NODE)
    peaks = mmr_peaks(leaves, T_FILE_NODE, 0)
    assert peaks == peaks_from_layers(n, layers)
    root = bag_and_root(L, [p[1] for p in peaks], T_FILE_BAG, T_FILE_ROOT)
    assert verify_peak_bootstrap(n, L, [p[1] for p in peaks], root, T_FILE_BAG, T_FILE_ROOT)
    return L, n, root, layers, peaks, prims


def compute_content_root(entries):
    inv = {}
    for fr, ln in entries:
        if fr in inv:
            assert inv[fr] == ln
        else:
            inv[fr] = ln
    uniq = sorted(inv.items(), key=lambda x: x[0])
    leaves = [H(u8(T_CONT_LEAF) + fr + u64_be(ln)) for fr, ln in uniq]
    layers = build_layers(leaves, T_CONT_NODE) if leaves else [[]]
    peaks = mmr_peaks(leaves, T_CONT_NODE, 0)
    root = bag_and_root(len(uniq), [p[1] for p in peaks], T_CONT_BAG, T_CONT_ROOT)
    return root, len(uniq), peaks, layers, uniq


def log_leaf_hash(op: int, fr: bytes, value: int) -> bytes:
    assert op in (LOG_OP_DELETE, LOG_OP_ADD)
    return H(u8(T_LOG_LEAF) + u8(op) + fr + u64_be(value))


def compute_log_root(ops):
    leaves = [log_leaf_hash(op, fr, val) for op, fr, val in ops]
    layers = build_layers(leaves, T_LOG_NODE) if leaves else [[]]
    peaks = mmr_peaks(leaves, T_LOG_NODE, 0)
    root = bag_and_root(len(ops), [p[1] for p in peaks], T_LOG_BAG, T_LOG_ROOT)
    return root, len(ops), peaks, layers


def check_disjoint_paths(paths):
    ordered = sorted(paths)
    for prev_p, cur_p in zip(ordered, ordered[1:]):
        assert cur_p[:len(prev_p)] != prev_p


def compute_struct_root(file_entries, empty_dirs, mounts=()):
    dirs = {()}

    def ensure_dir(p):
        for k in range(len(p) + 1):
            dirs.add(p[:k])

    for d in empty_dirs:
        ensure_dir(tuple(d))
    child_files = defaultdict(list)
    child_dirs = defaultdict(set)
    child_mounts = defaultdict(list)
    for fe in file_entries:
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
        descs = {(b"\x00", memo[sd]) for sd in child_dirs[d]}
        descs.update((b"\x00", msr) for msr in child_mounts[d])
        descs.update((b"\x01", fr) for fr in child_files[d])
        ordered = sorted(descs)
        leaves = [H(u8(T_DIR_LEAF) + k + h) for k, h in ordered]
        peaks = mmr_peaks(leaves, T_DIR_NODE, 0)
        memo[d] = bag_and_root(len(ordered), [p[1] for p in peaks], T_DIR_BAG, T_DIR_ROOT)
    return memo[()]


def build_canonical_manifest(
    mode_int: int,
    live_files,
    empty_dirs=(),
    mounts=(),
    dir_attrs=None,
    tombstones=(),
    log_root=None,
    content_root=None,
    name=None,
    parents=(),
    attrs=None,
):
    empty_dr = bag_and_root(0, [], T_DIR_BAG, T_DIR_ROOT)
    dir_attrs = dir_attrs or {}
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
            recs.append(("dir", sd, [DIR_KIND_DIR, memo[sd], sd[-1]], dir_attrs.get(sd)))
        for mname, mt in c_mounts[d]:
            recs.append(("mount", None, [DIR_KIND_DIR, mt["struct_root"], mname, mt["manifest_id"]], mt.get("attrs")))
        for fname, fe in c_files[d]:
            if mode_int == MODE_SET:
                e = [DIR_KIND_FILE, fe["file_root"], fname, fe["length"]]
            else:
                e = [DIR_KIND_FILE, fe["file_root"], fname, fe["length"], fe["slot"]]
            recs.append(("file", None, e, fe.get("attrs")))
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
    if () in dir_attrs:
        entry_attrs[0] = dir_attrs[()]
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
                if rtype == "dir" and e[1] != empty_dr:
                    q.append(sd)
            dirs_list.append(inv)

    header_m = {0: 1, 1: 1, 2: mode_int, 5: memo[()]}
    if log_root is not None:
        header_m[4] = log_root
    if content_root is not None:
        header_m[6] = content_root

    body_m = {7: dirs_list}
    if tombstones:
        body_m[8] = [[ds, ts, fr, ln] for ds, ts, fr, ln in sorted(tombstones, key=lambda x: x[0])]
    if name:
        body_m[9] = name
    if parents:
        body_m[10] = sorted(parents)
    if attrs:
        body_m[11] = attrs
    if entry_attrs:
        body_m[12] = entry_attrs

    body_bytes = b"".join(cbor_encode(k) + cbor_encode(body_m[k]) for k in sorted(body_m))
    _, _, body_root, _, _, _ = file_tree(body_bytes)
    header_m[3] = body_root
    header_bytes = cbor_head(5, len(header_m) + len(body_m)) + b"".join(
        cbor_encode(k) + cbor_encode(header_m[k]) for k in sorted(header_m)
    )
    raw = header_bytes + body_bytes
    m = {**header_m, **body_m}
    assert_canonical_cbor(raw)
    return m, raw, H(u8(T_MANIFEST) + header_bytes), len(header_bytes)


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
    return bytes([p | 27]) + struct.pack(">Q", n)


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
    raise TypeError(type(obj))


def cbor_decode_item(data: bytes, pos: int, canonical: bool, depth: int = 0):
    if depth > 128:
        raise ValueError("CBOR nesting depth exceeded")
    if pos >= len(data):
        raise ValueError("Truncated CBOR")
    head = data[pos]
    pos += 1
    major, ai = head >> 5, head & 0x1F
    if major == 7:
        if head == 0xF4:
            return False, pos
        if head == 0xF5:
            return True, pos
        raise ValueError(f"Disallowed simple/float CBOR byte 0x{head:02x}")
    if major == 6:
        raise ValueError("CBOR tags are disallowed")
    if ai < 24:
        val = ai
    elif ai == 24:
        val = data[pos]; pos += 1
        if canonical and val < 24:
            raise ValueError("Non-minimal CBOR uint8")
    elif ai == 25:
        val = struct.unpack(">H", data[pos:pos + 2])[0]; pos += 2
        if canonical and val < 256:
            raise ValueError("Non-minimal CBOR uint16")
    elif ai == 26:
        val = struct.unpack(">I", data[pos:pos + 4])[0]; pos += 4
        if canonical and val < 65536:
            raise ValueError("Non-minimal CBOR uint32")
    elif ai == 27:
        val = struct.unpack(">Q", data[pos:pos + 8])[0]; pos += 8
        if canonical and val < 2**32:
            raise ValueError("Non-minimal CBOR uint64")
    else:
        raise ValueError(f"Indefinite or invalid CBOR ai={ai}")

    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major == 2:
        end = pos + val
        if end > len(data):
            raise ValueError("Truncated bstr")
        return data[pos:end], end
    if major == 3:
        end = pos + val
        if end > len(data):
            raise ValueError("Truncated tstr")
        return data[pos:end].decode("utf-8"), end
    if major == 4:
        arr = []
        for _ in range(val):
            item, pos = cbor_decode_item(data, pos, canonical, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        out, seen, prev_kb = {}, set(), None
        for _ in range(val):
            k_start = pos
            k, pos = cbor_decode_item(data, pos, canonical, depth + 1)
            kb = data[k_start:pos]
            if canonical:
                if prev_kb is not None and not (prev_kb < kb):
                    raise ValueError("Non-canonical or duplicate CBOR map key")
                prev_kb = kb
            else:
                key_id = (type(k).__name__, k) if isinstance(k, (str, bytes, int, bool)) else ("raw", kb)
                if key_id in seen:
                    raise ValueError("Duplicate CBOR map key")
                seen.add(key_id)
            v, pos = cbor_decode_item(data, pos, canonical, depth + 1)
            out[k] = v
        return out, pos
    raise ValueError(f"Invalid CBOR major={major}")


def assert_canonical_cbor(raw: bytes):
    val, pos = cbor_decode_item(raw, 0, canonical=True)
    assert pos == len(raw) and isinstance(val, dict)
    assert cbor_encode(val) == raw
    return val


def assert_definite_wrapper_cbor(raw: bytes):
    val, pos = cbor_decode_item(raw, 0, canonical=False)
    assert pos == len(raw) and isinstance(val, dict)
    return val


def encode_base32_id(digest: bytes) -> str:
    assert len(digest) == 32
    s = base64.b32encode(digest).decode("ascii").rstrip("=").lower()
    assert len(s) == 52
    raw = base64.b32decode((s + "====").upper())
    assert raw == digest
    assert base64.b32encode(raw).decode("ascii").rstrip("=").lower() == s
    return s


def generate():
    empty_roots = {
        "EMPTY_FILE_ROOT": bag_and_root(0, [], T_FILE_BAG, T_FILE_ROOT).hex(),
        "EMPTY_CONTENT_ROOT": bag_and_root(0, [], T_CONT_BAG, T_CONT_ROOT).hex(),
        "EMPTY_LOG_ROOT": bag_and_root(0, [], T_LOG_BAG, T_LOG_ROOT).hex(),
        "EMPTY_DIR_ROOT": bag_and_root(0, [], T_DIR_BAG, T_DIR_ROOT).hex(),
    }

    file_vectors = []
    for name, n_blocks, tail_len in [
        ("n1_partial", 1, 5),
        ("n2_full", 2, B),
        ("n3_partial", 3, 100),
        ("n11_partial", 11, 17),
    ]:
        data = pattern_file(n_blocks, tail_len)
        L, n, root, layers, peaks, prims = file_tree(data)
        cases = [(0, 0)] if n == 1 else [(0, 0), (0, n - 1)]
        if n == 3:
            cases += [(1, 0), (0, 1)]
        if n == 11:
            cases += [(1, 1), (1, 4), (2, 1), (3, 0), (0, 5), (0, 8)]

        proofs = []
        for sh, sp in cases:
            node = layers[sh][sp]
            sib_r, _ = gen_proof(n, layers, sp, sh, True, T_FILE_BAG)
            sib_p, exp_p = gen_proof(n, layers, sp, sh, False, T_FILE_BAG)
            assert verify_mmr_proof(
                n, L, sp, sh, node, sib_r, True, root,
                T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT,
            )
            assert verify_mmr_proof(
                n, L, sp, sh, node, sib_p, False, exp_p,
                T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT,
            )
            assert not verify_mmr_proof(
                n, L, sp, sh, node, sib_r + [b"\x00" * 32], True, root,
                T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT,
            )
            proofs.append({
                "start_h": sh,
                "start_pos": sp,
                "node_hash": node.hex(),
                "peak_hash": exp_p.hex(),
                "siblings_to_peak": [s.hex() for s in sib_p],
                "siblings_to_root": [s.hex() for s in sib_r],
            })

        if n == 3:
            peak_hashes = [p[1] for p in peaks]
            forged_bag = [bag_only(peak_hashes, T_FILE_BAG)]
            assert bag_and_root(L, forged_bag, T_FILE_BAG, T_FILE_ROOT) == root
            assert not verify_peak_bootstrap(n, L, forged_bag, root, T_FILE_BAG, T_FILE_ROOT)
            assert not verify_mmr_proof(
                n, L, 0, 0, peak_hashes[0], [], False, peak_hashes[0],
                T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT,
            )
            assert not verify_mmr_proof(
                0, 0, 0, 0, layers[0][0], [], True, root,
                T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT,
            )
            assert not verify_mmr_proof(
                n, L, n, 0, layers[0][0], [], True, root,
                T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT,
            )

        entry = {
            "name": name,
            "pattern": f"block i filled with (i & 0xFF); last block length {tail_len}",
            "length": L,
            "leaf_count": n,
            "file_root": root.hex(),
            "peaks": [{"height": h, "hash": ph.hex()} for h, ph in peaks],
            "proofs": proofs,
        }
        if n == 3:
            entry["hash_cache_layer0_example"] = {
                "layer": 0,
                "hashes_hex": b"".join(prims).hex(),
            }
        if n == 11:
            k = 2
            hashes = layers[k]
            tail = [p for p in peaks if p[0] < k]
            assert len(tail) == popcount(n & ((1 << k) - 1)) == 2
            rebuilt = mmr_peaks(hashes, T_FILE_NODE, start_h=k) + tail
            assert bag_and_root(L, [p[1] for p in rebuilt], T_FILE_BAG, T_FILE_ROOT) == root
            entry["hash_cache_example"] = {
                "layer": k,
                "hashes_hex": b"".join(hashes).hex(),
                "tail_peaks_hex": b"".join(p[1] for p in tail).hex(),
            }
        file_vectors.append(entry)

    # Multi-file canonical CBOR manifests ("set", "log" with tombstone+re-add, sharded "set")
    _, _, fr_alpha, _, _, _ = file_tree(b"alpha")
    _, _, fr_beta, _, _, _ = file_tree(b"beta")
    fr_empty = bytes.fromhex(empty_roots["EMPTY_FILE_ROOT"])
    empty_dirs = [[b"empty_dir"], [b"nested", b"leaf"]]

    set_files = [
        {"path": [b"a", b"empty.txt"], "length": 0, "file_root": fr_empty},
        {"path": [b"a", b"run.sh"], "length": 5, "file_root": fr_alpha},
        {"path": [b"b.txt"], "length": 4, "file_root": fr_beta},
    ]
    check_disjoint_paths(
        [tuple(f["path"]) for f in set_files] + [tuple(d) for d in empty_dirs]
    )
    set_cr, set_cm, set_cpeaks, set_clayers, set_cuniq = compute_content_root(
        [(f["file_root"], f["length"]) for f in set_files]
    )
    assert verify_peak_bootstrap(
        set_cm, set_cm, [p[1] for p in set_cpeaks], set_cr, T_CONT_BAG, T_CONT_ROOT
    )
    set_sr = compute_struct_root(set_files, empty_dirs)
    set_manifest, set_bytes, set_mid, set_hdr_len = build_canonical_manifest(
        MODE_SET, set_files, empty_dirs=empty_dirs, content_root=set_cr, name="example-set",
    )
    assert set_manifest[5] == set_sr and set_hdr_len == 112

    live_m4 = [
        {"path": [b"dirA", b"first.bin"], "length": 5, "file_root": fr_alpha, "slot": 0},
        {"path": [b"empty.txt"], "length": 0, "file_root": fr_empty, "slot": 1},
        {"path": [b"second.bin"], "length": 4, "file_root": fr_beta, "slot": 2},
        {"path": [b"copy.bin"], "length": 5, "file_root": fr_alpha, "slot": 3},
    ]
    cr_m4, _, _, _, _ = compute_content_root([(f["file_root"], f["length"]) for f in live_m4])
    sr_m4 = compute_struct_root(live_m4, empty_dirs)

    live_m5 = [
        {"path": [b"empty.txt"], "length": 0, "file_root": fr_empty, "slot": 1},
        {"path": [b"second.bin"], "length": 4, "file_root": fr_beta, "slot": 2},
        {"path": [b"copy.bin"], "length": 5, "file_root": fr_alpha, "slot": 3},
    ]
    cr_m5, _, _, _, _ = compute_content_root([(f["file_root"], f["length"]) for f in live_m5])
    sr_m5 = compute_struct_root(live_m5, empty_dirs)
    assert cr_m4 == cr_m5 == set_cr
    assert sr_m4 != sr_m5

    log_live = live_m5 + [
        {"path": [b"dirA", b"first.bin"], "length": 5, "file_root": fr_alpha, "slot": 5},
    ]
    log_tombstones = [(4, 0, fr_alpha, 5)]
    log_ops = [
        (LOG_OP_ADD, fr_alpha, 5),
        (LOG_OP_ADD, fr_empty, 0),
        (LOG_OP_ADD, fr_beta, 4),
        (LOG_OP_ADD, fr_alpha, 5),
        (LOG_OP_DELETE, fr_alpha, 0),
        (LOG_OP_ADD, fr_alpha, 5),
    ]
    log_lr, log_lm, log_lpeaks, log_llayers = compute_log_root(log_ops)
    assert verify_peak_bootstrap(
        log_lm, log_lm, [p[1] for p in log_lpeaks], log_lr, T_LOG_BAG, T_LOG_ROOT
    )
    log_cr, log_cm, _, _, _ = compute_content_root(
        [(f["file_root"], f["length"]) for f in log_live]
    )
    assert log_cr == set_cr
    log_sr = compute_struct_root(log_live, empty_dirs)
    assert log_sr == sr_m4

    _, _, p_m1, _ = compute_log_root(log_ops[:3])
    assert len(p_m1) == 2
    ext = list(p_m1)
    for op, fr, val in log_ops[3:]:
        ch, cx = 0, log_leaf_hash(op, fr, val)
        while ext and ext[-1][0] == ch:
            _, lh = ext.pop()
            ch += 1
            cx = H(u8(T_LOG_NODE) + u8(ch) + lh + cx)
        ext.append((ch, cx))
    assert bag_and_root(6, [p[1] for p in ext], T_LOG_BAG, T_LOG_ROOT) == log_lr

    log_manifest, log_bytes, log_mid, log_hdr_len = build_canonical_manifest(
        MODE_LOG, log_live, empty_dirs=empty_dirs, tombstones=log_tombstones,
        log_root=log_lr, content_root=log_cr, name="example-log",
    )
    assert log_manifest[5] == log_sr and log_hdr_len == 147

    # Sharded parent manifest with `mounts` (child set manifest) and `parents` lineage
    child_files = [
        {"path": [b"leaf.bin"], "length": 4, "file_root": fr_beta},
    ]
    child_cr, _, _, _, _ = compute_content_root([(fr_beta, 4)])
    child_sr = compute_struct_root(child_files, [])
    child_manifest, child_bytes, child_mid, child_hdr_len = build_canonical_manifest(MODE_SET, child_files, content_root=child_cr)
    assert child_hdr_len == 112

    sharded_files = [
        {"path": [b"top.txt"], "length": 5, "file_root": fr_alpha},
    ]
    sharded_mounts = [
        {"path": [b"sub", b"shard"], "manifest_id": child_mid, "struct_root": child_sr},
    ]
    check_disjoint_paths(
        [tuple(f["path"]) for f in sharded_files] + [tuple(m["path"]) for m in sharded_mounts]
    )
    sharded_sr = compute_struct_root(sharded_files, [], sharded_mounts)
    # Must equal struct_root of the equivalent flattened tree
    flat_equiv_files = [
        {"path": [b"sub", b"shard", b"leaf.bin"], "length": 4, "file_root": fr_beta},
        {"path": [b"top.txt"], "length": 5, "file_root": fr_alpha},
    ]
    assert sharded_sr == compute_struct_root(flat_equiv_files, [])

    sharded_parents = sorted([set_mid, log_mid])
    assert len(set(sharded_parents)) == 2
    sharded_manifest, sharded_bytes, sharded_mid, sharded_hdr_len = build_canonical_manifest(
        MODE_SET, sharded_files, mounts=sharded_mounts, name="example-sharded", parents=sharded_parents,
    )
    assert sharded_manifest[5] == sharded_sr and sharded_hdr_len == 77

    # Manifest with `attrs` (key 11) and `entry_attrs` (key 12) exercising bytewise key order and negative ints
    attrs_files = [
        {"path": [b"leaf.bin"], "length": 4, "file_root": fr_beta, "attrs": {"org.example.git.v1": {"executable": True}}},
    ]
    attrs_manifest, attrs_bytes, attrs_mid, attrs_hdr_len = build_canonical_manifest(
        MODE_SET,
        attrs_files,
        dir_attrs={(): {"root_note": "example"}},
        content_root=child_cr,
        attrs={
            "b": 1,
            "aa": -42,
            "min_nint": -(1 << 64),
            "nested": {"z": True, "a": b"\xde\xad"},
        },
    )
    assert attrs_bytes.index(b"\x61b") < attrs_bytes.index(b"\x62aa")
    assert 11 in attrs_manifest and 12 in attrs_manifest and 0 in attrs_manifest[12] and 1 in attrs_manifest[12]

    # Self-checks: repeated DAG mounts (idempotent structural set & content dedup) & empty child mount
    dag_mounts = [
        {"path": [b"m1"], "manifest_id": child_mid, "struct_root": child_sr},
        {"path": [b"m2"], "manifest_id": child_mid, "struct_root": child_sr},
    ]
    check_disjoint_paths([tuple(m["path"]) for m in dag_mounts])
    sr_dag_one = compute_struct_root([], [], dag_mounts[:1])
    sr_dag_two = compute_struct_root([], [], dag_mounts)
    sr_dag_mixed = compute_struct_root(
        [{"path": [b"local", b"leaf.bin"], "length": 4, "file_root": fr_beta}],
        [],
        dag_mounts[:1],
    )
    assert sr_dag_one == sr_dag_two == sr_dag_mixed
    child_live_entries = [(f["file_root"], f["length"]) for f in child_files]
    cr_dag_one, _, _, _, _ = compute_content_root(child_live_entries)
    cr_dag_two, _, _, _, _ = compute_content_root(child_live_entries + child_live_entries)
    assert cr_dag_one == cr_dag_two == child_cr

    empty_child_sr = compute_struct_root([], [])
    assert empty_child_sr == bytes.fromhex(empty_roots["EMPTY_DIR_ROOT"])
    _, empty_child_bytes, empty_child_mid, empty_child_hdr_len = build_canonical_manifest(
        MODE_SET, [], content_root=bytes.fromhex(empty_roots["EMPTY_CONTENT_ROOT"]),
    )
    assert len(empty_child_bytes) == 114 and empty_child_hdr_len == 112
    empty_mount = [
        {"path": [b"empty_mnt"], "manifest_id": empty_child_mid, "struct_root": empty_child_sr},
    ]
    assert (
        compute_struct_root([], [], empty_mount)
        == compute_struct_root([], [[b"empty_mnt"]])
    )
    assert (
        compute_struct_root([], [[b"other_empty"]], empty_mount)
        == compute_struct_root([], [], empty_mount)
    )
    empty_mount_parent, empty_mount_parent_bytes, empty_mount_parent_mid, _ = build_canonical_manifest(
        MODE_SET, [], mounts=empty_mount,
    )

    # Complete .arbiv wrapper example (with bundled child manifest, peers, and hash_cache)
    _, _, _, _, _, alpha_prims = file_tree(b"alpha")
    _, _, _, _, _, beta_prims = file_tree(b"beta")
    wrapper_obj = {
        "manifest": sharded_bytes,
        "peers": ["198.51.100.1:4433", "[2001:db8::1]:4433"],
        "manifests": {child_mid: child_bytes},
        "hash_cache": {
            fr_alpha: {"layer": 0, "hashes": alpha_prims[0]},
            fr_beta: {"layer": 0, "hashes": beta_prims[0]},
        },
    }
    wrapper_bytes = cbor_encode(wrapper_obj)
    assert_definite_wrapper_cbor(wrapper_bytes)
    assert bag_and_root(5, [H(u8(T_FILE_LEAF) + alpha_prims[0])], T_FILE_BAG, T_FILE_ROOT) == fr_alpha
    assert bag_and_root(4, [H(u8(T_FILE_LEAF) + beta_prims[0])], T_FILE_BAG, T_FILE_ROOT) == fr_beta

    # Canonical arbiv:? URI examples (hex + 52-char base32 + direct peer hint)
    uri_file_hex = f"arbiv:?s=5:1:{fr_alpha.hex()}&pe=198.51.100.1:4433"
    uri_file_b32 = f"arbiv:?s=5:1:{encode_base32_id(fr_alpha)}&pe=%5B2001:db8::1%5D:4433"
    uri_struct_hex = f"arbiv:?s=3:1:{set_sr.hex()}"
    uri_struct_b32 = f"arbiv:?s=3:1:{encode_base32_id(set_sr)}"
    uri_struct_content = f"arbiv:?s=4:1:{set_cr.hex()}&s=3:1:{set_sr.hex()}"
    uri_multi_scope = (
        f"arbiv:?s=1:1:{log_mid.hex()}&s=2:1:{log_lr.hex()}"
        f"&s=3:1:{log_sr.hex()}&s=4:1:{log_cr.hex()}&dn=example-log"
    )

    content_proofs = []
    for j in range(set_cm):
        fr, ln = set_cuniq[j]
        leaf = set_clayers[0][j]
        sib_p, exp_p = gen_proof(set_cm, set_clayers, j, 0, False, T_CONT_BAG)
        sib_r, _ = gen_proof(set_cm, set_clayers, j, 0, True, T_CONT_BAG)
        assert verify_mmr_proof(
            set_cm, set_cm, j, 0, leaf, sib_p, False, exp_p,
            T_CONT_NODE, T_CONT_BAG, T_CONT_ROOT,
        )
        assert verify_mmr_proof(
            set_cm, set_cm, j, 0, leaf, sib_r, True, set_cr,
            T_CONT_NODE, T_CONT_BAG, T_CONT_ROOT,
        )
        content_proofs.append({
            "item_index": j,
            "op": LOG_OP_ADD,
            "file_root": fr.hex(),
            "value": ln,
            "peak_hash": exp_p.hex(),
            "siblings_to_peak": [s.hex() for s in sib_p],
            "siblings_to_root": [s.hex() for s in sib_r],
        })

    log_proofs = []
    for j in (0, 4, 5):
        op, fr, val = log_ops[j]
        if op == LOG_OP_DELETE:
            assert val < j
        leaf = log_llayers[0][j]
        sib_p, exp_p = gen_proof(log_lm, log_llayers, j, 0, False, T_LOG_BAG)
        sib_r, _ = gen_proof(log_lm, log_llayers, j, 0, True, T_LOG_BAG)
        assert verify_mmr_proof(
            log_lm, log_lm, j, 0, leaf, sib_p, False, exp_p,
            T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT,
        )
        assert verify_mmr_proof(
            log_lm, log_lm, j, 0, leaf, sib_r, True, log_lr,
            T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT,
        )
        log_proofs.append({
            "item_index": j,
            "op": op,
            "file_root": fr.hex(),
            "value": val,
            "peak_hash": exp_p.hex(),
            "siblings_to_peak": [s.hex() for s in sib_p],
            "siblings_to_root": [s.hex() for s in sib_r],
        })

    f_base = [{"path": [b"d1", b"f1"], "length": 5, "file_root": fr_alpha}]
    f_renamed = [{"path": [b"other_dir", b"other_name"], "length": 5, "file_root": fr_alpha}]
    f_dup_file = [
        {"path": [b"d1", b"f1"], "length": 5, "file_root": fr_alpha},
        {"path": [b"d1", b"f2"], "length": 5, "file_root": fr_alpha},
    ]
    f_dup_dir = [
        {"path": [b"d1", b"f1"], "length": 5, "file_root": fr_alpha},
        {"path": [b"d2", b"f2"], "length": 5, "file_root": fr_alpha},
    ]
    f_flat_alpha = [{"path": [b"f1"], "length": 5, "file_root": fr_alpha}]
    f_deeper_alpha = [{"path": [b"d1", b"d2", b"f1"], "length": 5, "file_root": fr_alpha}]

    cr_base, _, _, _, _ = compute_content_root([(fr_alpha, 5)])
    cr_dup, _, _, _, _ = compute_content_root([(fr_alpha, 5), (fr_alpha, 5)])
    sr_base = compute_struct_root(f_base, [])
    sr_renamed = compute_struct_root(f_renamed, [])
    sr_dup_file = compute_struct_root(f_dup_file, [])
    sr_dup_dir = compute_struct_root(f_dup_dir, [])
    sr_flat_alpha = compute_struct_root(f_flat_alpha, [])
    sr_deeper_alpha = compute_struct_root(f_deeper_alpha, [])
    assert cr_base == cr_dup
    assert sr_base == sr_renamed == sr_dup_file == sr_dup_dir
    assert len({sr_flat_alpha, sr_base, sr_deeper_alpha}) == 3

    # Distinct groupings of the same file set remain distinct under set-based struct_root
    f_flat_pair = [
        {"path": [b"x"], "length": 5, "file_root": fr_alpha},
        {"path": [b"y"], "length": 4, "file_root": fr_beta},
    ]
    f_grouped_one = [
        {"path": [b"folder", b"x"], "length": 5, "file_root": fr_alpha},
        {"path": [b"folder", b"y"], "length": 4, "file_root": fr_beta},
    ]
    f_grouped_two = [
        {"path": [b"folder_a", b"x"], "length": 5, "file_root": fr_alpha},
        {"path": [b"folder_b", b"y"], "length": 4, "file_root": fr_beta},
    ]
    cr_pair, _, _, _, _ = compute_content_root([(fr_alpha, 5), (fr_beta, 4)])
    sr_flat_pair = compute_struct_root(f_flat_pair, [])
    sr_grouped_one = compute_struct_root(f_grouped_one, [])
    sr_grouped_two = compute_struct_root(f_grouped_two, [])
    assert len({sr_flat_pair, sr_grouped_one, sr_grouped_two}) == 3
    assert bytes.fromhex(empty_roots["EMPTY_DIR_ROOT"]) != compute_struct_root([], [[b"e"]])

    # Synthetic uint64 diff_width == 64 boundary proof (log_root, m = 2^63 + 3)
    m_b64 = (1 << 63) + 3
    b64_node = H(b"arbiv_b64_node_h62_pos0")
    b64_sib = H(b"arbiv_b64_node_h62_pos1")
    b64_p0 = H(u8(T_LOG_NODE) + u8(63) + b64_node + b64_sib)
    b64_p1 = H(b"arbiv_b64_peak_h1")
    b64_p2 = H(b"arbiv_b64_peak_h0")
    b64_tail = H(u8(T_LOG_BAG) + b64_p1 + b64_p2)
    b64_root = bag_and_root(m_b64, [b64_p0, b64_p1, b64_p2], T_LOG_BAG, T_LOG_ROOT)
    assert verify_mmr_proof(
        m_b64, m_b64, 0, 62, b64_node, [b64_sib], False, b64_p0,
        T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT,
    )
    assert verify_mmr_proof(
        m_b64, m_b64, 0, 62, b64_node, [b64_sib, b64_tail], True, b64_root,
        T_LOG_NODE, T_LOG_BAG, T_LOG_ROOT,
    )

    core_vectors = {
        "spec_version": "1.0.0",
        "block_size": B,
        "hash_suite": 1,
        "empty_roots": empty_roots,
        "file_vectors": file_vectors,
        "manifests": {
            "inputs": {
                "alpha_utf8": "alpha", "alpha_file_root": fr_alpha.hex(),
                "beta_utf8": "beta", "beta_file_root": fr_beta.hex(),
            },
            "set_manifest": {
                "content_root": set_cr.hex(), "content_item_count": set_cm,
                "struct_root": set_sr.hex(), "manifest_bytes_len": len(set_bytes),
                "header_bytes_len": set_hdr_len, "body_root": set_manifest[3].hex(),
                "manifest_bytes_hex": set_bytes.hex(), "manifest_id": set_mid.hex(),
            },
            "log_manifest": {
                "content_root": log_cr.hex(), "content_item_count": log_cm,
                "log_root": log_lr.hex(), "log_item_count": log_lm,
                "struct_root": log_sr.hex(), "struct_root_after_delete_m5": sr_m5.hex(),
                "manifest_bytes_len": len(log_bytes), "header_bytes_len": log_hdr_len,
                "body_root": log_manifest[3].hex(),
                "manifest_bytes_hex": log_bytes.hex(), "manifest_id": log_mid.hex(),
                "append_m1_count": 3,
                "append_m1_peaks": [{"height": h, "hash": ph.hex()} for h, ph in p_m1],
            },
            "sharded_manifest": {
                "child_struct_root": child_sr.hex(),
                "child_manifest_bytes_len": len(child_bytes),
                "child_header_bytes_len": child_hdr_len,
                "child_body_root": child_manifest[3].hex(),
                "child_manifest_bytes_hex": child_bytes.hex(),
                "child_manifest_id": child_mid.hex(),
                "struct_root": sharded_sr.hex(),
                "parents": [p.hex() for p in sharded_parents],
                "manifest_bytes_len": len(sharded_bytes),
                "header_bytes_len": sharded_hdr_len,
                "body_root": sharded_manifest[3].hex(),
                "manifest_bytes_hex": sharded_bytes.hex(),
                "manifest_id": sharded_mid.hex(),
            },
            "attrs_manifest": {
                "content_root": child_cr.hex(),
                "struct_root": child_sr.hex(),
                "manifest_bytes_len": len(attrs_bytes),
                "header_bytes_len": attrs_hdr_len,
                "body_root": attrs_manifest[3].hex(),
                "manifest_bytes_hex": attrs_bytes.hex(),
                "manifest_id": attrs_mid.hex(),
            },
        },
        "mount_equivalence": {
            "single_child_struct_root": sr_dag_one.hex(),
            "repeated_child_struct_root": sr_dag_two.hex(),
            "repeated_child_content_root": cr_dag_two.hex(),
            "empty_child_manifest_bytes_hex": empty_child_bytes.hex(),
            "empty_child_manifest_id": empty_child_mid.hex(),
            "empty_mount_parent_bytes_hex": empty_mount_parent_bytes.hex(),
            "empty_mount_parent_id": empty_mount_parent_mid.hex(),
            "empty_mount_struct_root": empty_mount_parent[5].hex(),
        },
        "wrapper_example": {
            "sharded_wrapper_bytes_len": len(wrapper_bytes),
            "sharded_wrapper_bytes_hex": wrapper_bytes.hex(),
        },
        "uri_examples": {
            "scope5_hex_with_peer": uri_file_hex,
            "scope5_base32_with_ipv6_peer": uri_file_b32,
            "scope3_hex": uri_struct_hex,
            "scope3_base32": uri_struct_b32,
            "multi_scope_struct_content": uri_struct_content,
            "multi_scope_log": uri_multi_scope,
        },
        "collection_proofs": {
            "scope4_set_content_root": {
                "root_id": set_cr.hex(),
                "item_count": set_cm,
                "peaks": [{"height": h, "hash": ph.hex()} for h, ph in set_cpeaks],
                "proofs": content_proofs,
            },
            "scope2_log_root": {
                "root_id": log_lr.hex(),
                "item_count": log_lm,
                "peaks": [{"height": h, "hash": ph.hex()} for h, ph in log_lpeaks],
                "proofs": log_proofs,
            },
        },
        "struct_deduplication": {
            "content_root_alpha": cr_base.hex(),
            "single_subdir_struct_root": sr_base.hex(),
            "flat_alpha_struct_root": sr_flat_alpha.hex(),
            "deeper_alpha_struct_root": sr_deeper_alpha.hex(),
            "content_root_pair": cr_pair.hex(),
            "flat_pair_struct_root": sr_flat_pair.hex(),
            "grouped_one_dir_struct_root": sr_grouped_one.hex(),
            "grouped_two_dirs_struct_root": sr_grouped_two.hex(),
        },
        "u64_boundary_proof": {
            "tree": "log_root",
            "leaf_count": str(m_b64),
            "root_count": str(m_b64),
            "start_h": 62,
            "start_pos": 0,
            "node_hash": b64_node.hex(),
            "peak_hash": b64_p0.hex(),
            "root_hash": b64_root.hex(),
            "siblings_to_peak": [b64_sib.hex()],
            "siblings_to_root": [b64_sib.hex(), b64_tail.hex()],
        },
    }

    return core_vectors


def main():
    check_only = "--check" in sys.argv[1:]
    core_vectors = generate()
    out_dir = Path(__file__).resolve().parent
    path = out_dir / "core_vectors.json"
    rendered = json.dumps(core_vectors, indent=2) + "\n"

    if check_only:
        if not path.exists():
            print(f"Missing {path}", file=sys.stderr)
            sys.exit(1)
        if path.read_text(encoding="utf-8") != rendered:
            print(f"Mismatch in {path}; run without --check to regenerate.", file=sys.stderr)
            sys.exit(1)
        print("Verified core_vectors.json (all checks passed).")
        return

    path.write_text(rendered, encoding="utf-8")
    print("Wrote core_vectors.json (all checks passed).")


if __name__ == "__main__":
    main()
