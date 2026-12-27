#!/usr/bin/env python3
"""Arbiv Attest v1.0.0 reference CLI (Python 3.8+, stdlib core; optional coincurve/cryptography/pycryptodome)."""

import argparse
import base64
import hashlib
import hmac
import contextlib
import importlib.util
import io
import json
import os
import secrets
import struct
import sys
import tempfile
from pathlib import Path

HASH_SUITE = 1
ATTEST_VERSION = 1
WRAPPER_KEY = "arbiv.attest.v1"

B = 16384
T_FILE_LEAF, T_FILE_NODE, T_FILE_BAG, T_FILE_ROOT = 0x00, 0x01, 0x02, 0x03
T_MANIFEST = 0x10

TAG_SIGN = b"Arbiv/attest/sign/v1\x00"
TAG_LEAF = b"Arbiv/attest/leaf/v1\x00"
TAG_NODE = b"Arbiv/attest/node/v1\x00"
TAG_BAG = b"Arbiv/attest/bag/v1\x00"
TAG_ROOT = b"Arbiv/attest/root/v1\x00"
TAG_POE = b"Arbiv/attest/poe/v1\x00"

MOCK_ALG = "mock-insecure-hmac-sha256"
BIP340_ALG = "bip340-secp256k1"
BITCOIN_MSG_ALG = "bitcoin-msg-secp256k1"
ED25519_ALG = "ed25519"
P256_ALG = "ecdsa-p256-sha256"
SLH_DSA_ALG = "slh-dsa-sha2-128s"

MOCK_KEY_PREFIX = "ARBIV-INSECURE-MOCK-KEY-V1:"
BIP340_KEY_PREFIX = "ARBIV-ATTEST-BIP340-SECP256K1-SECRET-V1:"
BITCOIN_MSG_KEY_PREFIX = "ARBIV-ATTEST-BITCOIN-MSG-SECP256K1-SECRET-V1:"
ED25519_KEY_PREFIX = "ARBIV-ATTEST-ED25519-SECRET-V1:"
P256_KEY_PREFIX = "ARBIV-ATTEST-ECDSA-P256-SHA256-SECRET-V1:"
SLH_DSA_KEY_PREFIX = "ARBIV-ATTEST-SLH-DSA-SHA2-128S-SECRET-V1:"

BITCOIN_MSG_ASCII_PREFIX = "arbiv-attest-v1:"
BITCOIN_MSG_MAGIC = b"\x18Bitcoin Signed Message:\n\x50"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

MAX_CBOR_DEPTH = 128
MAX_ALG_LEN = 64

EXIT_OK = 0
EXIT_ERR = 1
EXIT_INCOMPLETE = 3

_CORE_CACHE = {}


class AttestError(Exception):
    pass


class AttestLimitError(AttestError):
    pass


def check(cond: bool, msg: str):
    if not cond:
        raise AttestError(msg)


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


def atomic_write(path: Path, data: bytes, overwrite: bool = False):
    if not overwrite and (path.exists() or path.is_symlink()):
        raise AttestError(f"Output file already exists: {path} (pass --force to overwrite)")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".arbiv-attest.tmp.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if not overwrite and (path.exists() or path.is_symlink()):
            raise AttestError(f"Output file already exists: {path} (pass --force to overwrite)")
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def write_secret_file(path: Path, content: bytes):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(str(path), flags, 0o600), "wb") as f:
        f.write(content)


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
    spec = importlib.util.spec_from_file_location("_arbiv_core_ref", cli_path)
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
    raise AttestError(f"CBOR integer out of uint64 range: {n}")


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
            raise AttestError(f"Invalid UTF-8 string: {exc}") from exc
        return cbor_head(3, len(b)) + b
    if isinstance(obj, list):
        return cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        items = [(cbor_encode(k), cbor_encode(v)) for k, v in obj.items()]
        items.sort(key=lambda kv: kv[0])
        return cbor_head(5, len(items)) + b"".join(k + v for k, v in items)
    if isinstance(obj, _CborSimple):
        if obj.ai < 24:
            return bytes([0xE0 | obj.ai])
        return bytes([0xF8, obj.ai])
    if isinstance(obj, _CborFloat):
        ai = {2: 25, 4: 26, 8: 27}[len(obj.raw)]
        return bytes([0xE0 | ai]) + obj.raw
    if isinstance(obj, _CborTag):
        return cbor_head(6, obj.tag) + cbor_encode(obj.inner)
    raise AttestError(f"Unsupported CBOR type: {type(obj).__name__}")


def _cbor_decode(data: bytes, pos: int, depth: int = 0):
    if depth > MAX_CBOR_DEPTH:
        raise AttestError(f"CBOR nesting depth exceeded limit ({MAX_CBOR_DEPTH})")
    if pos >= len(data):
        raise AttestError("Truncated CBOR")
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
            if pos >= len(data):
                raise AttestError("Truncated CBOR simple value")
            if data[pos] < 32:
                raise AttestError("Invalid two-byte CBOR simple value (< 32)")
            return _CborSimple(data[pos]), pos + 1
        if ai in (25, 26, 27):
            sz = 1 << (ai - 24)
            if pos + sz > len(data):
                raise AttestError("Truncated CBOR float")
            return _CborFloat(data[pos:pos + sz]), pos + sz
        raise AttestError(f"Invalid CBOR simple/float byte 0x{head:02x}")

    if ai < 24:
        val = ai
    elif ai == 24:
        if pos + 1 > len(data):
            raise AttestError("Truncated CBOR uint8")
        val = data[pos]
        pos += 1
    elif ai == 25:
        if pos + 2 > len(data):
            raise AttestError("Truncated CBOR uint16")
        val = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
    elif ai == 26:
        if pos + 4 > len(data):
            raise AttestError("Truncated CBOR uint32")
        val = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
    elif ai == 27:
        if pos + 8 > len(data):
            raise AttestError("Truncated CBOR uint64")
        val = struct.unpack(">Q", data[pos:pos + 8])[0]
        pos += 8
    else:
        raise AttestError(f"Indefinite or invalid CBOR ai={ai}")

    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major == 2:
        end = pos + val
        if end > len(data):
            raise AttestError("Truncated CBOR bstr")
        return data[pos:end], end
    if major == 3:
        end = pos + val
        if end > len(data):
            raise AttestError("Truncated CBOR tstr")
        try:
            return data[pos:end].decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise AttestError(f"Invalid UTF-8 in CBOR tstr: {exc}") from exc
    if major == 4:
        arr = []
        for _ in range(val):
            item, pos = _cbor_decode(data, pos, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        out = {}
        for _ in range(val):
            if pos >= len(data):
                raise AttestError("Truncated CBOR map key")
            key_major = data[pos] >> 5
            if key_major not in (0, 1, 2, 3):
                raise AttestError("Wrapper CBOR map keys must be tstr, bstr, or int")
            k, pos = _cbor_decode(data, pos, depth + 1)
            if k in out:
                raise AttestError("Duplicate key in CBOR map")
            v, pos = _cbor_decode(data, pos, depth + 1)
            out[k] = v
        return out, pos
    if major == 6:
        inner, pos = _cbor_decode(data, pos, depth + 1)
        return _CborTag(val, inner), pos
    raise AttestError(f"Invalid CBOR major={major}")


def decode_wrapper(raw: bytes) -> dict:
    obj, pos = _cbor_decode(raw, 0)
    if pos != len(raw) or not isinstance(obj, dict):
        raise AttestError(".arbiv wrapper must be one definite-length CBOR map with no trailing bytes")
    if "manifest" not in obj or not isinstance(obj["manifest"], bytes):
        raise AttestError(".arbiv wrapper missing bstr 'manifest' key")
    return obj


EMPTY_FILE_ROOT = H(u8(T_FILE_ROOT) + u64_be(0))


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
    acc = stack[-1][1]
    for i in range(len(stack) - 2, -1, -1):
        acc = H(u8(T_FILE_BAG) + stack[i][1] + acc)
    return H(u8(T_FILE_ROOT) + u64_be(L) + acc)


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
    if data[pos] == 6:
        check(n >= pos + 35 and data[pos:pos + 3] == b"\x06\x58\x20", "Invalid Core v1 content_root header")
        pos += 35
        hdr_keys += 1
    check(hdr_keys + 1 <= map_len <= hdr_keys + max_body_keys and n > pos and data[pos] == 7, "Core v1 manifest header/body boundary invalid")
    min_len = 152 if pos == 77 else pos + 2
    check(n >= min_len, f"Core v1 manifest shorter than minimum valid length ({min_len} bytes)")
    return pos, body_root


def manifest_id_of(manifest_bytes: bytes) -> bytes:
    header_len, body_root = parse_manifest_header(manifest_bytes)
    check(compute_bytes_file_root(manifest_bytes[header_len:]) == body_root, "Manifest body_root verification failed")
    return H(u8(T_MANIFEST) + manifest_bytes[:header_len])


def load_wrapper(path: Path, detached: bool = False, arbiv_repo: str = None):
    wrapper = decode_wrapper(path.read_bytes())
    raw = wrapper["manifest"]
    if detached:
        mid = manifest_id_of(raw)
        return wrapper, raw, mid, False
    core = locate_core_module(arbiv_repo)
    check(
        core is not None,
        "Could not locate Arbiv Core reference/arbiv.py for Layer 1 validation "
        "(set ARBIV_REPO, pass --arbiv-repo, place Core in ../arbiv-core or ../arbiv, or pass --detached)",
    )
    try:
        info = core.validate_manifest_local(raw)
    except core.ArbivLimitError as exc:
        raise AttestLimitError(f"Core Layer 1 resource limit reached: {exc}") from exc
    except core.ArbivError as exc:
        raise AttestError(f"Core Layer 1 manifest validation failed: {exc}") from exc
    mid = manifest_id_of(raw)
    check(info["manifest_id"] == mid, "Internal manifest_id mismatch with Core validator")
    return wrapper, raw, mid, True


# --- Layer 2: Deferred-Disclosure Signature & Commitment MMR ---

def validate_alg(alg: str) -> bytes:
    check(isinstance(alg, str) and 1 <= len(alg) <= MAX_ALG_LEN, f"Invalid alg: {alg!r}")
    try:
        b = alg.encode("ascii")
    except UnicodeEncodeError as exc:
        raise AttestError(f"alg must be ASCII: {alg!r}") from exc
    check(all(0x21 <= c <= 0x7E for c in b), f"alg must contain printable non-space ASCII: {alg!r}")
    return b


def signing_digest(alg: str, manifest_id: bytes, signer_msg: bytes = b"", hash_suite: int = HASH_SUITE) -> bytes:
    alg_b = validate_alg(alg)
    check(hash_suite == HASH_SUITE, f"Unsupported hash_suite: {hash_suite}")
    check(isinstance(manifest_id, bytes) and len(manifest_id) == 32, "manifest_id must be 32 bytes")
    check(isinstance(signer_msg, bytes), "signer_msg must be bytes")
    return H(TAG_SIGN + u8(len(alg_b)) + alg_b + u8(hash_suite) + manifest_id + H(signer_msg))


def compute_sig_leaf(alg: str, pubkey: bytes, sig: bytes, signer_msg: bytes = b"") -> bytes:
    alg_b = validate_alg(alg)
    check(isinstance(pubkey, bytes) and len(pubkey) > 0, "pubkey must be non-empty bytes")
    check(isinstance(sig, bytes) and len(sig) > 0, "sig must be non-empty bytes")
    check(isinstance(signer_msg, bytes), "signer_msg must be bytes")
    return H(TAG_LEAF + u8(len(alg_b)) + alg_b + H(pubkey) + H(signer_msg) + H(sig))


def bag_only(peak_hashes) -> bytes:
    acc = peak_hashes[-1]
    for i in range(len(peak_hashes) - 2, -1, -1):
        acc = H(TAG_BAG + peak_hashes[i] + acc)
    return acc


def bag_and_root(leaf_count: int, peak_hashes) -> bytes:
    if not peak_hashes:
        check(leaf_count == 0, "Empty peaks require leaf_count == 0")
        return H(TAG_ROOT + u64_be(0))
    check(len(peak_hashes) == popcount(leaf_count), "Peak count mismatch for leaf_count")
    return H(TAG_ROOT + u64_be(leaf_count) + bag_only(peak_hashes))


EMPTY_SIGS_ROOT = bag_and_root(0, [])


def peak_heights(leaf_count: int):
    return [h for h in range(leaf_count.bit_length() - 1, -1, -1) if (leaf_count >> h) & 1]


def mmr_peaks(leaves, start_h: int = 0):
    stack = []
    for item in leaves:
        cur_h, cur_hash = start_h, item
        while stack and stack[-1][0] == cur_h:
            _, left_hash = stack.pop()
            cur_h += 1
            cur_hash = H(TAG_NODE + u8(cur_h) + left_hash + cur_hash)
        stack.append((cur_h, cur_hash))
    return stack


def extend_peaks(old_count: int, old_peak_hashes, new_leaves):
    check(is_uint(old_count), f"Invalid old_count: {old_count!r}")
    check(len(new_leaves) <= ((1 << 64) - 1) - old_count, "Appended leaf_count exceeds uint64 maximum")
    heights = peak_heights(old_count)
    check(len(old_peak_hashes) == len(heights), "Peak count does not match popcount(old_count)")
    stack = list(zip(heights, old_peak_hashes))
    for leaf in new_leaves:
        check(isinstance(leaf, bytes) and len(leaf) == 32, "Each leaf must be 32 bytes")
        cur_h, cur_hash = 0, leaf
        while stack and stack[-1][0] == cur_h:
            _, left_hash = stack.pop()
            cur_h += 1
            cur_hash = H(TAG_NODE + u8(cur_h) + left_hash + cur_hash)
        stack.append((cur_h, cur_hash))
    return old_count + len(new_leaves), stack


def build_layers(leaves):
    layers = [list(leaves)]
    while len(layers[-1]) >= 2:
        prev = layers[-1]
        h = len(layers)
        nxt = [
            H(TAG_NODE + u8(h) + prev[i] + prev[i + 1])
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


def gen_sigs_proof(n: int, layers, start_pos: int, start_h: int = 0, to_root: bool = True):
    check(n > 0 and start_h < 64 and start_pos < (n >> start_h), "Proof target out of range")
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
            siblings.append(bag_only(peak_hashes[peak_idx + 1:]))
        for t in range(peak_idx - 1, -1, -1):
            siblings.append(peak_hashes[t])

    return siblings, peak_hashes[peak_idx]


def verify_sigs_proof(
    leaf_count: int,
    start_pos: int,
    node: bytes,
    siblings,
    expected: bytes,
    start_h: int = 0,
    to_root: bool = True,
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
        cur = H(TAG_NODE + u8(start_h + t + 1) + left + right)
        idx >>= 1

    if not to_root:
        return cur == expected

    if peak_count > 1 and peak_idx < peak_count - 1:
        sib = siblings[s_idx]
        if not isinstance(sib, bytes) or len(sib) != 32:
            return False
        cur = H(TAG_BAG + cur + sib)
        s_idx += 1
    for _ in range(peak_idx):
        sib = siblings[s_idx]
        if not isinstance(sib, bytes) or len(sib) != 32:
            return False
        cur = H(TAG_BAG + sib + cur)
        s_idx += 1

    return H(TAG_ROOT + u64_be(leaf_count) + cur) == expected


# --- Layer 3: PoE Commitments ---

def compute_poe_commitment(manifest_id: bytes, sigs_root: bytes) -> bytes:
    check(len(manifest_id) == 32 and len(sigs_root) == 32, "Expected 32-byte digests")
    return manifest_id + sigs_root


def compute_poe_digest(manifest_id: bytes, sigs_root: bytes, hash_suite: int = HASH_SUITE) -> bytes:
    check(hash_suite == HASH_SUITE, f"Unsupported hash_suite: {hash_suite}")
    return H(TAG_POE + u8(hash_suite) + compute_poe_commitment(manifest_id, sigs_root))


# --- Signature Backends (Optional Real Asymmetric + Isolated Test Mock) ---

def _mock_sign(secret: bytes, digest: bytes) -> bytes:
    check(len(secret) == 32, "Mock key must be 32 bytes")
    return hmac.new(secret, digest, hashlib.sha256).digest()


def _mock_verify(pubkey: bytes, digest: bytes, sig: bytes) -> bool:
    if len(pubkey) != 32 or len(sig) != 32:
        return False
    expected = hmac.new(pubkey, digest, hashlib.sha256).digest()
    return hmac.compare_digest(expected, sig)


def bitcoin_signed_message_ascii(digest: bytes) -> str:
    check(isinstance(digest, bytes) and len(digest) == 32, "signing_digest must be 32 bytes")
    return f"{BITCOIN_MSG_ASCII_PREFIX}{digest.hex()}"


def bitcoin_signed_message_hash(digest: bytes) -> bytes:
    ascii_b = bitcoin_signed_message_ascii(digest).encode("ascii")
    return H(H(BITCOIN_MSG_MAGIC + ascii_b))


def _try_import_coincurve():
    try:
        from coincurve import PrivateKey, PublicKey, PublicKeyXOnly  # type: ignore
        return PrivateKey, PublicKey, PublicKeyXOnly
    except ImportError:
        return None


def _try_import_ed25519():
    try:
        from cryptography.hazmat.primitives import serialization  # type: ignore
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        return Ed25519PrivateKey, Ed25519PublicKey, serialization
    except ImportError:
        return None


def _try_import_p256():
    try:
        from cryptography.hazmat.primitives import hashes, serialization  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import ec, utils  # type: ignore
        return ec, hashes, serialization, utils
    except ImportError:
        return None


def _try_import_slh_dsa():
    for pkg in ("Crypto", "Cryptodome"):
        try:
            pub_mod = __import__(f"{pkg}.PublicKey.SLHDSA", fromlist=["SLHDSA"])
            sig_mod = __import__(f"{pkg}.Signature.slhdsa", fromlist=["slhdsa"])
            param_set = getattr(pub_mod, "SLH_DSA_SHA2_128s", None)
            if param_set is not None:
                return pub_mod, sig_mod, param_set
        except ImportError:
            continue
    return None


def _make_bip340_verifier(PublicKeyXOnly):
    def _verify(pubkey: bytes, digest: bytes, sig: bytes) -> bool:
        if len(pubkey) != 32 or len(sig) != 64 or len(digest) != 32:
            return False
        try:
            return bool(PublicKeyXOnly(pubkey).verify(sig, digest))
        except Exception:
            return False
    return _verify


def _make_bitcoin_msg_verifier(PublicKey):
    def _verify(pubkey: bytes, digest: bytes, sig: bytes) -> bool:
        if (
            len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03)
            or len(sig) != 65 or not (31 <= sig[0] <= 42)
            or len(digest) != 32
        ):
            return False
        try:
            cc_sig = sig[1:65] + bytes([(sig[0] - 27) & 3])
            rec_pk = PublicKey.from_signature_and_message(cc_sig, bitcoin_signed_message_hash(digest), hasher=None)
            return rec_pk.format(compressed=True) == pubkey
        except Exception:
            return False
    return _verify


def _make_ed25519_verifier(Ed25519PublicKey):
    def _verify(pubkey: bytes, digest: bytes, sig: bytes) -> bool:
        if len(pubkey) != 32 or len(sig) != 64 or len(digest) != 32:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(pubkey).verify(sig, digest)
            return True
        except Exception:
            return False
    return _verify


def _make_p256_verifier(ec, hashes, utils):
    def _verify(pubkey: bytes, digest: bytes, sig: bytes) -> bool:
        if (
            len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03)
            or len(sig) != 64 or len(digest) != 32
        ):
            return False
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
            return False
        try:
            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pubkey)
            pk.verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False
    return _verify


def _make_slh_dsa_verifier(SLHDSA, slhdsa, param_set):
    def _verify(pubkey: bytes, digest: bytes, sig: bytes) -> bool:
        if len(pubkey) != 32 or len(sig) != 7856 or len(digest) != 32:
            return False
        try:
            pk = SLHDSA.construct(param_set=param_set, pk=pubkey)
            slhdsa.new(pk, context=b"").verify(digest, sig)
            return True
        except Exception:
            return False
    return _verify


def build_verifiers(allow_mock: bool = False, enabled_profiles=None) -> dict:
    avail = {}
    cc = _try_import_coincurve()
    if cc is not None:
        avail[BITCOIN_MSG_ALG] = _make_bitcoin_msg_verifier(cc[1])
        avail[BIP340_ALG] = _make_bip340_verifier(cc[2])
    ed = _try_import_ed25519()
    if ed is not None:
        avail[ED25519_ALG] = _make_ed25519_verifier(ed[1])
    p256 = _try_import_p256()
    if p256 is not None:
        avail[P256_ALG] = _make_p256_verifier(p256[0], p256[1], p256[3])
    slh = _try_import_slh_dsa()
    if slh is not None:
        avail[SLH_DSA_ALG] = _make_slh_dsa_verifier(slh[0], slh[1], slh[2])
    if allow_mock:
        avail[MOCK_ALG] = _mock_verify
    if enabled_profiles is None:
        return avail
    selected = {}
    for prof in enabled_profiles:
        validate_alg(prof)
        check(
            prof != MOCK_ALG or allow_mock,
            f"Refusing {MOCK_ALG} in --enable-profile without --allow-insecure-mock",
        )
        if prof not in avail:
            raise AttestLimitError(f"Requested cryptographic profile backend is unavailable: {prof}")
        selected[prof] = avail[prof]
    return selected


def parse_labeled_key(path: Path, expected_prefixes):
    raw = path.read_bytes()
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise AttestError(
            f"Unlabeled or binary key file rejected ({path}); "
            "use labeled key files generated by keygen or mock-keygen"
        )
    for item in expected_prefixes:
        prefix, alg = item[0], item[1]
        exp_bytes = item[2] if len(item) > 2 else 32
        exp_hex = exp_bytes * 2
        if text.startswith(prefix):
            hex_part = text[len(prefix):]
            check(
                len(hex_part) == exp_hex and all(c in "0123456789abcdefABCDEF" for c in hex_part),
                f"Malformed key hex in {path} (expected {exp_hex} hex chars)",
            )
            secret = bytes.fromhex(hex_part)
            return alg, secret
    if text.startswith(MOCK_KEY_PREFIX):
        raise AttestError(f"{path} is an INSECURE MOCK key; use mock-sign for test mock keys")
    raise AttestError(
        f"Unrecognized key file format in {path}; "
        "expected labeled key generated by keygen or mock-keygen"
    )


# --- Bundle Construction & Validation ---

BUNDLE_KEYS = {"version", "hash_suite", "leaf_count", "sigs_root", "leaves", "peaks", "disclosed", "witnesses"}
DISCLOSED_KEYS = {"index", "alg", "pubkey", "sig", "msg", "siblings"}


def build_bundle(leaves, disclosed_items, witnesses=(), compact: bool = False) -> dict:
    for lf in leaves:
        check(isinstance(lf, bytes) and len(lf) == 32, "Each leaf must be 32 bytes")
    m = len(leaves)
    if m == 0:
        peaks = []
        layers = [[]]
        sigs_root = EMPTY_SIGS_ROOT
    else:
        layers = build_layers(leaves)
        peaks = peaks_from_layers(m, layers)
        sigs_root = bag_and_root(m, [p[1] for p in peaks])

    bundle = {
        "version": ATTEST_VERSION,
        "hash_suite": HASH_SUITE,
        "leaf_count": m,
        "sigs_root": sigs_root,
    }
    if not compact and m > 0:
        bundle["leaves"] = list(leaves)
    if peaks:
        bundle["peaks"] = [p[1] for p in peaks]

    disclosed = []
    seen_indices = set()
    for item in disclosed_items:
        idx = item["index"]
        check(is_uint(idx) and idx < m, f"Disclosed index out of range: {idx}")
        check(idx not in seen_indices, f"Duplicate disclosed index: {idx}")
        seen_indices.add(idx)
        msg = item.get("msg", b"")
        leaf = compute_sig_leaf(item["alg"], item["pubkey"], item["sig"], msg)
        check(leaves[idx] == leaf, f"Disclosed item at index {idx} does not match leaf")
        entry = {
            "index": idx,
            "alg": item["alg"],
            "pubkey": item["pubkey"],
            "sig": item["sig"],
        }
        if msg:
            entry["msg"] = msg
        if compact:
            sibs, _ = gen_sigs_proof(m, layers, idx, 0, True)
            entry["siblings"] = sibs
        disclosed.append(entry)
    if disclosed:
        bundle["disclosed"] = disclosed

    clean_witnesses = [w for w in witnesses]
    for w in clean_witnesses:
        check(isinstance(w, str) and w != "", "Witness reference must be a non-empty UTF-8 string")
    if clean_witnesses:
        bundle["witnesses"] = clean_witnesses

    return bundle


def validate_bundle(manifest_id: bytes, bundle, verifiers=None, allow_mock: bool = False) -> dict:
    if verifiers is None:
        verifiers = build_verifiers(allow_mock=allow_mock)
    check(isinstance(bundle, dict), "Bundle must be a CBOR map")
    unknown = set(bundle.keys()) - BUNDLE_KEYS
    check(not unknown, f"Unknown keys in attestation bundle: {sorted(repr(k) for k in unknown)}")
    check(bundle.get("version") == ATTEST_VERSION and not isinstance(bundle.get("version"), bool),
          f"Unsupported attestation version: {bundle.get('version')!r}")
    check(bundle.get("hash_suite") == HASH_SUITE and not isinstance(bundle.get("hash_suite"), bool),
          f"Unsupported attestation hash_suite: {bundle.get('hash_suite')!r}")

    m = bundle.get("leaf_count")
    check(is_uint(m), f"Invalid leaf_count: {m!r}")
    sigs_root = bundle.get("sigs_root")
    check(isinstance(sigs_root, bytes) and len(sigs_root) == 32, "sigs_root must be 32-byte bstr")

    leaves = bundle.get("leaves")
    peaks = bundle.get("peaks")
    disclosed = bundle.get("disclosed", [])
    witnesses = bundle.get("witnesses", [])

    if m == 0:
        check(sigs_root == EMPTY_SIGS_ROOT, "Empty bundle must have EMPTY_SIGS_ROOT")
        check(leaves is None or leaves == [], "Empty bundle must not have leaves")
        check(peaks is None or peaks == [], "Empty bundle must not have peaks")
        check(disclosed == [], "Empty bundle must not have disclosed entries")

    computed_peaks = [] if m == 0 else None
    if leaves is not None:
        check(isinstance(leaves, list) and len(leaves) == m, "leaves length must equal leaf_count")
        for lf in leaves:
            check(isinstance(lf, bytes) and len(lf) == 32, "Each leaf must be 32 bytes")
        if m > 0:
            computed_peaks = [p[1] for p in mmr_peaks(leaves, 0)]
            check(bag_and_root(m, computed_peaks) == sigs_root, "Rebuilt sigs_root mismatch")

    if peaks is not None:
        check(isinstance(peaks, list) and len(peaks) == popcount(m), "peaks length must equal popcount(leaf_count)")
        for ph in peaks:
            check(isinstance(ph, bytes) and len(ph) == 32, "Each peak must be 32 bytes")
        if m > 0:
            check(bag_and_root(m, peaks) == sigs_root, "Peak bootstrap sigs_root mismatch")
            if computed_peaks is not None:
                check(peaks == computed_peaks, "peaks do not match leaves")

    check(isinstance(disclosed, list), "disclosed must be an array")
    disclosed_results = []
    verified_keys = set()
    seen_indices = set()
    for entry in disclosed:
        check(isinstance(entry, dict), "Disclosed entry must be a map")
        u_d = set(entry.keys()) - DISCLOSED_KEYS
        check(not u_d, f"Unknown keys in disclosed entry: {sorted(repr(k) for k in u_d)}")
        idx = entry.get("index")
        check(is_uint(idx) and idx < m, f"Disclosed index out of range: {idx!r}")
        check(idx not in seen_indices, f"Duplicate disclosed index: {idx}")
        seen_indices.add(idx)
        alg = entry.get("alg")
        validate_alg(alg)
        pubkey = entry.get("pubkey")
        sig = entry.get("sig")
        msg = entry.get("msg", b"")
        check(isinstance(pubkey, bytes) and len(pubkey) > 0, "Disclosed pubkey must be non-empty bstr")
        check(isinstance(sig, bytes) and len(sig) > 0, "Disclosed sig must be non-empty bstr")
        check(isinstance(msg, bytes), "Disclosed msg must be bstr")

        sig_leaf = compute_sig_leaf(alg, pubkey, sig, msg)
        sibs = entry.get("siblings")
        check(leaves is not None or sibs is not None,
              f"Disclosed entry at index {idx} requires siblings when leaves is omitted")
        if leaves is not None:
            check(leaves[idx] == sig_leaf, f"Disclosed entry at index {idx} does not match leaves[{idx}]")
        if sibs is not None:
            check(isinstance(sibs, list), "siblings must be an array")
            check(
                verify_sigs_proof(m, idx, sig_leaf, sibs, sigs_root, start_h=0, to_root=True),
                f"MMR inclusion proof failed for disclosed index {idx}",
            )

        digest = signing_digest(alg, manifest_id, msg, HASH_SUITE)
        verifier_fn = verifiers.get(alg)
        if verifier_fn is None:
            sig_status = "mock_disabled" if alg == MOCK_ALG else "unverified_alg"
        else:
            check(verifier_fn(pubkey, digest, sig),
                  f"Invalid cryptographic signature at index {idx} ({alg})")
            sig_status = "verified_mock" if alg == MOCK_ALG else "verified"
            verified_keys.add((alg, pubkey))

        disclosed_results.append({
            "index": idx,
            "alg": alg,
            "pubkey": pubkey,
            "msg": msg,
            "sig_leaf": sig_leaf,
            "status": sig_status,
        })

    if m == 0:
        tree_evidence = "empty_root"
    elif leaves is not None:
        tree_evidence = "full_leaves"
    elif peaks is not None:
        tree_evidence = "peaks_bootstrap"
    elif disclosed_results:
        tree_evidence = "selective_proofs"
    else:
        tree_evidence = "commitment_only"

    check(isinstance(witnesses, list), "witnesses must be an array")
    for w in witnesses:
        check(isinstance(w, str) and w != "", "Each witness entry must be a non-empty UTF-8 string")

    return {
        "leaf_count": m,
        "sigs_root": sigs_root,
        "poe_commitment": compute_poe_commitment(manifest_id, sigs_root),
        "poe_digest": compute_poe_digest(manifest_id, sigs_root, HASH_SUITE),
        "disclosed": disclosed_results,
        "verified_keys": verified_keys,
        "witnesses": list(witnesses),
        "has_leaves": leaves is not None or m == 0,
        "has_peaks": peaks is not None or computed_peaks is not None or m == 0,
        "peaks": peaks if peaks is not None else (computed_peaks or []),
        "tree_evidence": tree_evidence,
    }


def get_bundles(wrapper: dict) -> list:
    bundles = wrapper.get(WRAPPER_KEY)
    check(isinstance(bundles, list) and len(bundles) > 0,
          f"Wrapper does not contain a non-empty '{WRAPPER_KEY}' array")
    return bundles


def select_bundle_index(bundles: list, idx: int) -> int:
    if idx < 0:
        idx = len(bundles) + idx
    check(0 <= idx < len(bundles), f"Bundle index {idx} out of range (count={len(bundles)})")
    return idx


def load_sig_json(path: Path, expected_mid: bytes) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    check(isinstance(data, dict), f"Invalid signature JSON in {path}")
    check(
        data.get("version") == ATTEST_VERSION and not isinstance(data.get("version"), bool),
        f"Unsupported or missing version in {path}",
    )
    check(
        data.get("hash_suite") == HASH_SUITE and not isinstance(data.get("hash_suite"), bool),
        f"Unsupported or missing hash_suite in {path}",
    )
    for field in ("manifest_id", "alg", "pubkey_hex", "sig_hex"):
        check(isinstance(data.get(field), str), f"Missing or non-string '{field}' in {path}")
    msg_hex = data.get("msg_hex", "")
    check(isinstance(msg_hex, str), f"Non-string 'msg_hex' in {path}")
    mid = bytes.fromhex(data["manifest_id"])
    check(len(mid) == 32 and mid == expected_mid,
          f"Signature {path} is for manifest {mid.hex()}, expected {expected_mid.hex()}")
    alg = data["alg"]
    validate_alg(alg)
    pubkey = bytes.fromhex(data["pubkey_hex"])
    sig = bytes.fromhex(data["sig_hex"])
    msg = bytes.fromhex(msg_hex)
    leaf = compute_sig_leaf(alg, pubkey, sig, msg)
    if "sig_leaf_hex" in data:
        check(isinstance(data["sig_leaf_hex"], str), f"Non-string 'sig_leaf_hex' in {path}")
        check(bytes.fromhex(data["sig_leaf_hex"]) == leaf, f"sig_leaf_hex mismatch in {path}")
    return {"alg": alg, "pubkey": pubkey, "sig": sig, "msg": msg, "sig_leaf": leaf}


def parse_hex_32(s: str, label: str) -> bytes:
    try:
        raw = bytes.fromhex(s)
    except ValueError as exc:
        raise AttestError(f"Invalid hex for {label}: {exc}") from exc
    check(len(raw) == 32, f"{label} must be 32 bytes (64 hex chars)")
    return raw


def _extract_signer_msg(args) -> bytes:
    check(
        not (args.msg_text is not None and args.msg_hex is not None),
        "Specify at most one of --msg-text or --msg-hex",
    )
    if args.msg_text is not None:
        return args.msg_text.encode("utf-8")
    if args.msg_hex is not None:
        return bytes.fromhex(args.msg_hex)
    return b""


def _check_expected_mid(actual_mid: bytes, expected_hex):
    if expected_hex is None:
        return
    check(
        len(expected_hex) == 64 and all(c in "0123456789abcdef" for c in expected_hex),
        "--expect-manifest-id requires 64 lowercase hex chars",
    )
    check(
        actual_mid == bytes.fromhex(expected_hex),
        f"manifest_id mismatch: got {actual_mid.hex()}, expected {expected_hex}",
    )


# --- CLI Subcommands ---

def cmd_keygen(args):
    alg = args.alg
    if alg == BIP340_ALG:
        cc = _try_import_coincurve()
        check(cc is not None, "bip340-secp256k1 requires the 'coincurve' package")
        PrivateKey, _, PublicKeyXOnly = cc
        sk = PrivateKey()
        pk = PublicKeyXOnly.from_secret(sk.secret).format()
        write_secret_file(Path(args.key_file), f"{BIP340_KEY_PREFIX}{sk.secret.hex()}\n".encode("ascii"))
        print(f"{BIP340_ALG}:{pk.hex()}")
        return EXIT_OK
    if alg == BITCOIN_MSG_ALG:
        cc = _try_import_coincurve()
        check(cc is not None, "bitcoin-msg-secp256k1 requires the 'coincurve' package")
        PrivateKey, _, _ = cc
        sk = PrivateKey()
        pk = sk.public_key.format(compressed=True)
        write_secret_file(Path(args.key_file), f"{BITCOIN_MSG_KEY_PREFIX}{sk.secret.hex()}\n".encode("ascii"))
        print(f"{BITCOIN_MSG_ALG}:{pk.hex()}")
        return EXIT_OK
    if alg == ED25519_ALG:
        ed = _try_import_ed25519()
        check(ed is not None, "ed25519 requires the 'cryptography' package")
        Ed25519PrivateKey, _, serialization = ed
        sk = Ed25519PrivateKey.generate()
        seed = sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pk = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        write_secret_file(Path(args.key_file), f"{ED25519_KEY_PREFIX}{seed.hex()}\n".encode("ascii"))
        print(f"{ED25519_ALG}:{pk.hex()}")
        return EXIT_OK
    if alg == P256_ALG:
        p256 = _try_import_p256()
        check(p256 is not None, "ecdsa-p256-sha256 requires the 'cryptography' package")
        ec, _, serialization, _ = p256
        sk = ec.generate_private_key(ec.SECP256R1())
        secret_b = sk.private_numbers().private_value.to_bytes(32, "big")
        pk = sk.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint,
        )
        write_secret_file(Path(args.key_file), f"{P256_KEY_PREFIX}{secret_b.hex()}\n".encode("ascii"))
        print(f"{P256_ALG}:{pk.hex()}")
        return EXIT_OK
    if alg == SLH_DSA_ALG:
        slh = _try_import_slh_dsa()
        check(slh is not None, "slh-dsa-sha2-128s requires 'pycryptodome >= 4.6.0'")
        SLHDSA, _, param_set = slh
        key = SLHDSA.generate(param_set=param_set)
        check(len(key.sk) == 64 and len(key.pk) == 32, "Unexpected SLH-DSA-SHA2-128s key length")
        write_secret_file(Path(args.key_file), f"{SLH_DSA_KEY_PREFIX}{key.sk.hex()}\n".encode("ascii"))
        print(f"{SLH_DSA_ALG}:{key.pk.hex()}")
        return EXIT_OK
    raise AttestError(f"Unsupported keygen algorithm: {alg}")


def cmd_sign(args):
    arbiv_path = Path(args.arbiv)
    key_path = Path(args.key_file)
    out_path = Path(args.output)
    check(not is_same_path(out_path, key_path), "Output path must not overwrite secret key file")
    check(not is_same_path(out_path, arbiv_path), "Output path must not overwrite input .arbiv file")
    _, _, mid, core_ok = load_wrapper(arbiv_path, detached=args.detached, arbiv_repo=args.arbiv_repo)
    _check_expected_mid(mid, getattr(args, "expect_manifest_id", None))
    if not core_ok:
        print("warning: --detached enabled; Core Layer 1 manifest validation was skipped", file=sys.stderr)
    alg, secret = parse_labeled_key(
        key_path,
        [
            (BIP340_KEY_PREFIX, BIP340_ALG),
            (BITCOIN_MSG_KEY_PREFIX, BITCOIN_MSG_ALG),
            (ED25519_KEY_PREFIX, ED25519_ALG),
            (P256_KEY_PREFIX, P256_ALG),
            (SLH_DSA_KEY_PREFIX, SLH_DSA_ALG, 64),
        ],
    )
    msg = _extract_signer_msg(args)
    digest = signing_digest(alg, mid, msg, HASH_SUITE)

    if alg == BIP340_ALG:
        cc = _try_import_coincurve()
        check(cc is not None, "bip340-secp256k1 requires the 'coincurve' package")
        PrivateKey, _, PublicKeyXOnly = cc
        sk = PrivateKey(secret)
        pk_obj = PublicKeyXOnly.from_secret(secret)
        sig = sk.sign_schnorr(digest)
        check(pk_obj.verify(sig, digest), "Signature self-check failed")
        pubkey = pk_obj.format()
    elif alg == BITCOIN_MSG_ALG:
        cc = _try_import_coincurve()
        check(cc is not None, "bitcoin-msg-secp256k1 requires the 'coincurve' package")
        PrivateKey, PublicKey, _ = cc
        sk = PrivateKey(secret)
        cc_sig = sk.sign_recoverable(bitcoin_signed_message_hash(digest), hasher=None)
        sig = bytes([31 + cc_sig[64]]) + cc_sig[:64]
        pubkey = sk.public_key.format(compressed=True)
        check(_make_bitcoin_msg_verifier(PublicKey)(pubkey, digest, sig), "Signature self-check failed")
    elif alg == ED25519_ALG:
        ed = _try_import_ed25519()
        check(ed is not None, "ed25519 requires the 'cryptography' package")
        Ed25519PrivateKey, _, serialization = ed
        sk = Ed25519PrivateKey.from_private_bytes(secret)
        sig = sk.sign(digest)
        sk.public_key().verify(sig, digest)
        pubkey = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    elif alg == P256_ALG:
        p256 = _try_import_p256()
        check(p256 is not None, "ecdsa-p256-sha256 requires the 'cryptography' package")
        ec, hashes, serialization, utils = p256
        sk = ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1())
        der_sig = sk.sign(digest, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der_sig)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        pubkey = sk.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint,
        )
        check(_make_p256_verifier(ec, hashes, utils)(pubkey, digest, sig), "Signature self-check failed")
    elif alg == SLH_DSA_ALG:
        slh = _try_import_slh_dsa()
        check(slh is not None, "slh-dsa-sha2-128s requires 'pycryptodome >= 4.6.0'")
        SLHDSA, slhdsa, param_set = slh
        key = SLHDSA.construct(param_set=param_set, sk=secret)
        sig = slhdsa.new(key, context=b"").sign(digest)
        pubkey = key.pk
        check(len(sig) == 7856 and len(pubkey) == 32, "Unexpected SLH-DSA-SHA2-128s signature/pubkey length")
        check(_make_slh_dsa_verifier(SLHDSA, slhdsa, param_set)(pubkey, digest, sig), "Signature self-check failed")
    else:
        raise AttestError(f"Unsupported signing algorithm: {alg}")

    leaf = compute_sig_leaf(alg, pubkey, sig, msg)
    out = {
        "version": ATTEST_VERSION,
        "hash_suite": HASH_SUITE,
        "manifest_id": mid.hex(),
        "alg": alg,
        "pubkey_hex": pubkey.hex(),
        "msg_hex": msg.hex(),
        "sig_hex": sig.hex(),
        "sig_leaf_hex": leaf.hex(),
    }
    atomic_write(
        out_path,
        (json.dumps(out, indent=2) + "\n").encode("utf-8"),
        overwrite=getattr(args, "force", False),
    )
    print(f"Wrote {args.output} ({alg})")
    print(f"manifest_id: {mid.hex()}")
    print(f"sig_leaf:    {leaf.hex()}")
    return EXIT_OK


def cmd_bitcoin_msg_prepare(args):
    _, _, mid, core_ok = load_wrapper(Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    _check_expected_mid(mid, getattr(args, "expect_manifest_id", None))
    if not core_ok:
        print("warning: --detached enabled; Core Layer 1 manifest validation was skipped", file=sys.stderr)
    msg = _extract_signer_msg(args)
    digest = signing_digest(BITCOIN_MSG_ALG, mid, msg, HASH_SUITE)
    print(bitcoin_signed_message_ascii(digest))
    print(f"manifest_id: {mid.hex()}", file=sys.stderr)
    return EXIT_OK


def cmd_bitcoin_msg_import(args):
    arbiv_path = Path(args.arbiv)
    out_path = Path(args.output)
    check(not is_same_path(out_path, arbiv_path), "Output path must not overwrite input .arbiv file")
    cc = _try_import_coincurve()
    check(cc is not None, "bitcoin-msg-secp256k1 requires the 'coincurve' package")
    _, PublicKey, _ = cc
    _, _, mid, core_ok = load_wrapper(arbiv_path, detached=args.detached, arbiv_repo=args.arbiv_repo)
    _check_expected_mid(mid, getattr(args, "expect_manifest_id", None))
    if not core_ok:
        print("warning: --detached enabled; Core Layer 1 manifest validation was skipped", file=sys.stderr)
    msg = _extract_signer_msg(args)
    digest = signing_digest(BITCOIN_MSG_ALG, mid, msg, HASH_SUITE)
    try:
        sig = base64.b64decode(args.sig_base64.strip(), validate=True)
    except Exception as exc:
        raise AttestError(f"Invalid Base64 Bitcoin message signature: {exc}") from exc
    check(len(sig) == 65 and 31 <= sig[0] <= 42,
          "Expected 65-byte compressed Bitcoin Signed Message signature (header 31..42)")
    cc_sig = sig[1:65] + bytes([(sig[0] - 27) & 3])
    try:
        pubkey = PublicKey.from_signature_and_message(
            cc_sig, bitcoin_signed_message_hash(digest), hasher=None
        ).format(compressed=True)
    except Exception as exc:
        raise AttestError(f"Could not recover secp256k1 public key from Bitcoin signature: {exc}") from exc
    check(_make_bitcoin_msg_verifier(PublicKey)(pubkey, digest, sig), "Recovered Bitcoin message signature verification failed")
    leaf = compute_sig_leaf(BITCOIN_MSG_ALG, pubkey, sig, msg)
    out = {
        "version": ATTEST_VERSION,
        "hash_suite": HASH_SUITE,
        "manifest_id": mid.hex(),
        "alg": BITCOIN_MSG_ALG,
        "pubkey_hex": pubkey.hex(),
        "msg_hex": msg.hex(),
        "sig_hex": sig.hex(),
        "sig_leaf_hex": leaf.hex(),
    }
    atomic_write(out_path, (json.dumps(out, indent=2) + "\n").encode("utf-8"), overwrite=getattr(args, "force", False))
    print(f"Wrote {args.output} ({BITCOIN_MSG_ALG})")
    print(f"public_key:  {BITCOIN_MSG_ALG}:{pubkey.hex()}")
    print(f"sig_leaf:    {leaf.hex()}")
    return EXIT_OK


def cmd_mock_keygen(args):
    secret = secrets.token_bytes(32)
    write_secret_file(Path(args.key_file), f"{MOCK_KEY_PREFIX}{secret.hex()}\n".encode("ascii"))
    print(f"{MOCK_ALG}:{secret.hex()}")
    print(f"warning: generated INSECURE TEST MOCK key ({MOCK_ALG}) at {args.key_file}", file=sys.stderr)
    return EXIT_OK


def cmd_mock_sign(args):
    arbiv_path = Path(args.arbiv)
    key_path = Path(args.key_file)
    out_path = Path(args.output)
    check(not is_same_path(out_path, key_path), "Output path must not overwrite secret key file")
    check(not is_same_path(out_path, arbiv_path), "Output path must not overwrite input .arbiv file")
    _, _, mid, core_ok = load_wrapper(arbiv_path, detached=args.detached, arbiv_repo=args.arbiv_repo)
    if not core_ok:
        print("warning: --detached enabled; Core Layer 1 manifest validation was skipped", file=sys.stderr)
    _, secret = parse_labeled_key(key_path, [(MOCK_KEY_PREFIX, MOCK_ALG)])
    msg = _extract_signer_msg(args)
    digest = signing_digest(MOCK_ALG, mid, msg, HASH_SUITE)
    sig = _mock_sign(secret, digest)
    leaf = compute_sig_leaf(MOCK_ALG, secret, sig, msg)
    out = {
        "version": ATTEST_VERSION,
        "hash_suite": HASH_SUITE,
        "manifest_id": mid.hex(),
        "alg": MOCK_ALG,
        "pubkey_hex": secret.hex(),
        "msg_hex": msg.hex(),
        "sig_hex": sig.hex(),
        "sig_leaf_hex": leaf.hex(),
    }
    atomic_write(
        out_path,
        (json.dumps(out, indent=2) + "\n").encode("utf-8"),
        overwrite=getattr(args, "force", False),
    )
    print(f"warning: signed using INSECURE TEST MOCK ({MOCK_ALG}); key bytes are exposed in {args.output}", file=sys.stderr)
    print(f"Wrote {args.output}")
    print(f"manifest_id: {mid.hex()}")
    print(f"sig_leaf:    {leaf.hex()}")
    return EXIT_OK


def cmd_blind_leaf(args):
    data = json.loads(Path(args.sig_json).read_text(encoding="utf-8"))
    check(isinstance(data, dict), f"Invalid signature JSON in {args.sig_json}")
    check(
        isinstance(data.get("alg"), str)
        and isinstance(data.get("pubkey_hex"), str)
        and isinstance(data.get("sig_hex"), str),
        f"Missing or non-string alg/pubkey_hex/sig_hex in {args.sig_json}",
    )
    msg_hex = data.get("msg_hex", "")
    check(isinstance(msg_hex, str), f"Non-string msg_hex in {args.sig_json}")
    leaf = compute_sig_leaf(
        data["alg"],
        bytes.fromhex(data["pubkey_hex"]),
        bytes.fromhex(data["sig_hex"]),
        bytes.fromhex(msg_hex),
    )
    if "sig_leaf_hex" in data:
        check(isinstance(data["sig_leaf_hex"], str), f"Non-string sig_leaf_hex in {args.sig_json}")
        check(bytes.fromhex(data["sig_leaf_hex"]) == leaf, f"sig_leaf_hex mismatch in {args.sig_json}")
    print(leaf.hex())
    return EXIT_OK


def cmd_build(args):
    wrapper, _, mid, core_ok = load_wrapper(Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    if not core_ok:
        print("warning: --detached enabled; Core Layer 1 manifest validation was skipped", file=sys.stderr)
    leaves = []
    disclosed = []
    for sp in args.sig or []:
        rec = load_sig_json(Path(sp), mid)
        idx = len(leaves)
        leaves.append(rec["sig_leaf"])
        disclosed.append({
            "index": idx,
            "alg": rec["alg"],
            "pubkey": rec["pubkey"],
            "sig": rec["sig"],
            "msg": rec["msg"],
        })
    for bh in args.blind_leaf or []:
        leaves.append(parse_hex_32(bh, "--blind-leaf"))

    bundle = build_bundle(leaves, disclosed, witnesses=args.witness or (), compact=args.compact)
    res = validate_bundle(mid, bundle, allow_mock=args.allow_insecure_mock)

    out_w = dict(wrapper)
    existing = out_w.get(WRAPPER_KEY)
    if args.add_bundle and isinstance(existing, list):
        out_w[WRAPPER_KEY] = list(existing) + [bundle]
    else:
        if isinstance(existing, list) and len(existing) > 0:
            has_witnessed = any(isinstance(b, dict) and bool(b.get("witnesses")) for b in existing)
            if has_witnessed and not getattr(args, "replace", False):
                raise AttestError(
                    f"Input already contains witnessed '{WRAPPER_KEY}' snapshot(s); "
                    "pass --add-bundle to preserve them or --replace to overwrite"
                )
            print(
                f"warning: replacing existing '{WRAPPER_KEY}' bundle array (use --add-bundle to preserve prior snapshots)",
                file=sys.stderr,
            )
        out_w[WRAPPER_KEY] = [bundle]
    atomic_write(Path(args.output), cbor_encode(out_w), overwrite=getattr(args, "force", False))
    print(f"Wrote {args.output} (bundle count: {len(out_w[WRAPPER_KEY])})")
    n_ver = sum(1 for d in res["disclosed"] if d["status"] == "verified")
    n_mock = sum(1 for d in res["disclosed"] if d["status"] == "verified_mock")
    n_unver = sum(1 for d in res["disclosed"] if d["status"] == "unverified_alg")
    n_mdis = sum(1 for d in res["disclosed"] if d["status"] == "mock_disabled")
    n_opaque = res["leaf_count"] - len(res["disclosed"])
    print(f"manifest_id:    {mid.hex()}")
    print(f"leaf_count:     {res['leaf_count']}")
    print(
        f"disclosed:      {len(res['disclosed'])} "
        f"(verified={n_ver}, mock={n_mock}, unverified_alg={n_unver}, mock_disabled={n_mdis}, opaque={n_opaque})"
    )
    print(f"sigs_root:      {res['sigs_root'].hex()}")
    print(f"poe_commitment: {res['poe_commitment'].hex()}")
    print(f"poe_digest:     {res['poe_digest'].hex()}")
    return EXIT_OK


def cmd_append(args):
    wrapper, _, mid, core_ok = load_wrapper(Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    if not core_ok:
        print("warning: --detached enabled; Core Layer 1 manifest validation was skipped", file=sys.stderr)
    bundles = list(get_bundles(wrapper))
    b_idx = select_bundle_index(bundles, args.bundle_index)
    old_bundle = bundles[b_idx]
    old_res = validate_bundle(mid, old_bundle, allow_mock=args.allow_insecure_mock)
    check(old_res["has_leaves"] or old_res["has_peaks"],
          "Target bundle lacks both leaves and peaks; cannot append")

    new_leaves = []
    new_disclosed = []
    base_count = old_res["leaf_count"]
    for sp in args.sig or []:
        rec = load_sig_json(Path(sp), mid)
        idx = base_count + len(new_leaves)
        new_leaves.append(rec["sig_leaf"])
        new_disclosed.append({
            "index": idx,
            "alg": rec["alg"],
            "pubkey": rec["pubkey"],
            "sig": rec["sig"],
            "msg": rec["msg"],
        })
    for bh in args.blind_leaf or []:
        new_leaves.append(parse_hex_32(bh, "--blind-leaf"))
    check(len(new_leaves) > 0, "Specify at least one --sig or --blind-leaf to append")

    witnesses = list(args.witness or ())
    if old_res["has_leaves"]:
        all_leaves = list(old_bundle.get("leaves", [])) + new_leaves
        all_disclosed = []
        for d in old_bundle.get("disclosed", []):
            all_disclosed.append({
                "index": d["index"],
                "alg": d["alg"],
                "pubkey": d["pubkey"],
                "sig": d["sig"],
                "msg": d.get("msg", b""),
            })
        all_disclosed.extend(new_disclosed)
        updated = build_bundle(all_leaves, all_disclosed, witnesses=witnesses, compact=args.compact)
    else:
        check(
            not old_bundle.get("disclosed"),
            "This reference implementation does not support appending to a compact bundle "
            "containing disclosed entries; retain a full-leaf bundle when further appends are anticipated",
        )
        check(
            not new_disclosed,
            "This reference implementation does not compute sibling proofs for newly disclosed entries "
            "on a peak-only bundle without leaves; use --blind-leaf or append to a full-leaf bundle",
        )
        new_count, new_peaks = extend_peaks(base_count, old_res["peaks"], new_leaves)
        updated = {
            "version": ATTEST_VERSION,
            "hash_suite": HASH_SUITE,
            "leaf_count": new_count,
            "sigs_root": bag_and_root(new_count, [p[1] for p in new_peaks]),
            "peaks": [p[1] for p in new_peaks],
        }
        if witnesses:
            updated["witnesses"] = witnesses

    new_res = validate_bundle(mid, updated, allow_mock=args.allow_insecure_mock)
    if args.keep_snapshot:
        bundles.append(updated)
    else:
        if old_res["witnesses"] and not getattr(args, "replace", False):
            raise AttestError(
                f"bundle[{b_idx}] has {len(old_res['witnesses'])} witness hint(s) anchored to its prior sigs_root; "
                "pass --keep-snapshot to preserve the witnessed snapshot or --replace to overwrite it in place"
            )
        bundles[b_idx] = updated

    out_w = dict(wrapper)
    out_w[WRAPPER_KEY] = bundles
    atomic_write(Path(args.output), cbor_encode(out_w), overwrite=getattr(args, "force", False))
    print(f"Appended {len(new_leaves)} leaf(s) -> {args.output} (bundle count: {len(bundles)})")
    print(f"leaf_count:     {base_count} -> {new_res['leaf_count']}")
    print(f"sigs_root:      {new_res['sigs_root'].hex()}")
    print(f"poe_commitment: {new_res['poe_commitment'].hex()}")
    print(f"poe_digest:     {new_res['poe_digest'].hex()}")
    return EXIT_OK


def cmd_witness(args):
    wrapper, _, mid, core_ok = load_wrapper(Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    if not core_ok:
        print("warning: --detached enabled; Core Layer 1 manifest validation was skipped", file=sys.stderr)
    bundles = list(get_bundles(wrapper))
    b_idx = select_bundle_index(bundles, args.bundle_index)
    validate_bundle(mid, bundles[b_idx])
    bundle = dict(bundles[b_idx])
    wlist = list(bundle.get("witnesses", []))
    for ref in args.ref:
        check(isinstance(ref, str) and ref != "", "Witness reference must be non-empty")
        if ref not in wlist:
            wlist.append(ref)
    bundle["witnesses"] = wlist
    validate_bundle(mid, bundle)
    bundles[b_idx] = bundle
    out_w = dict(wrapper)
    out_w[WRAPPER_KEY] = bundles
    atomic_write(Path(args.output), cbor_encode(out_w), overwrite=getattr(args, "force", False))
    print(f"Updated witness hints on bundle[{b_idx}] -> {args.output} ({len(wlist)} total)")
    return EXIT_OK


def cmd_poe(args):
    wrapper, _, mid, core_ok = load_wrapper(Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    bundles = get_bundles(wrapper)
    b_idx = select_bundle_index(bundles, args.bundle_index)
    res = validate_bundle(mid, bundles[b_idx])
    print(f"core_manifest:  {'VALID (local)' if core_ok else 'NOT VALIDATED (--detached)'}")
    print(f"bundle_index:   {b_idx}")
    print(f"manifest_id:    {mid.hex()}")
    print(f"leaf_count:     {res['leaf_count']}")
    print(f"sigs_root:      {res['sigs_root'].hex()}")
    print(f"poe_commitment: {res['poe_commitment'].hex()}")
    print(f"poe_digest:     {res['poe_digest'].hex()}")
    return EXIT_OK


def cmd_inspect(args):
    wrapper, raw, mid, core_ok = load_wrapper(Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    bundles = get_bundles(wrapper)
    print(f"core_manifest: {'VALID (local)' if core_ok else 'NOT VALIDATED (--detached)'}")
    print(f"manifest_id:   {mid.hex()} ({len(raw)} bytes)")
    print(f"bundles:       {len(bundles)}")
    valid_count = 0
    for i, b in enumerate(bundles):
        try:
            res = validate_bundle(mid, b, allow_mock=args.allow_insecure_mock)
        except AttestError as exc:
            print(f"bundle[{i}]: INVALID (discarded: {sanitize_terminal(str(exc))})")
            continue
        valid_count += 1
        undisclosed = res["leaf_count"] - len(res["disclosed"])
        print(f"bundle[{i}]:")
        print(f"  leaf_count:     {res['leaf_count']} (disclosed: {len(res['disclosed'])}, undisclosed: {undisclosed})")
        print(f"  sigs_root:      {res['sigs_root'].hex()}")
        print(f"  poe_commitment: {res['poe_commitment'].hex()}")
        print(f"  poe_digest:     {res['poe_digest'].hex()}")
        for d in res["disclosed"]:
            msg_note = f" msg={sanitize_terminal(d['msg'].decode('utf-8', 'replace'))!r}" if d["msg"] else ""
            print(f"  sig[{d['index']}]: {d['alg']} pk={d['pubkey'].hex()[:16]}.. status={d['status']}{msg_note}")
        for w in res["witnesses"]:
            print(f"  witness_hint: {sanitize_terminal(w)} (unverified)")
    print(f"valid_bundles: {valid_count}/{len(bundles)}")
    return EXIT_OK


def parse_trust_key(spec: str):
    check(":" in spec, f"Invalid --trust-key '{spec}', expected ALG:PUBKEY_HEX")
    alg, pk_hex = spec.rsplit(":", 1)
    validate_alg(alg)
    try:
        pk = bytes.fromhex(pk_hex)
    except ValueError as exc:
        raise AttestError(f"Invalid hex in --trust-key: {exc}") from exc
    check(len(pk) > 0, "Trusted pubkey must be non-empty")
    return (alg, pk)


def cmd_verify(args):
    wrapper, _, mid, core_ok = load_wrapper(Path(args.arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    _check_expected_mid(mid, getattr(args, "expect_manifest_id", None))
    bundles = get_bundles(wrapper)
    b_idx = select_bundle_index(bundles, args.bundle_index)

    allow_any_msg = bool(getattr(args, "allow_any_msg", False))
    check(
        not (args.require_msg_text is not None and args.require_msg_hex is not None),
        "Specify at most one of --require-msg-text or --require-msg-hex",
    )
    has_claim_filter = (
        args.require_msg_text is not None
        or args.require_msg_hex is not None
        or args.require_msg_prefix is not None
    )
    check(
        not (allow_any_msg and has_claim_filter),
        "Do not combine --allow-any-msg with --require-msg-* claim filters",
    )
    req_exact = None
    if args.require_msg_text is not None:
        req_exact = args.require_msg_text.encode("utf-8")
    elif args.require_msg_hex is not None:
        req_exact = bytes.fromhex(args.require_msg_hex)
    if args.require_msg_prefix is not None:
        check(args.require_msg_prefix != "", "--require-msg-prefix must be non-empty (use --allow-any-msg for uninterpreted claims)")
    req_prefix = args.require_msg_prefix.encode("utf-8") if args.require_msg_prefix is not None else None

    trusted = [parse_trust_key(s) for s in (args.trust_key or [])]
    trusted_set = set(trusted)
    for alg, _ in trusted_set:
        check(
            alg != MOCK_ALG or args.allow_insecure_mock,
            f"Refusing {MOCK_ALG} in --trust-key without --allow-insecure-mock",
        )

    enable_profiles = getattr(args, "enable_profile", None)
    enabled_set = set(enable_profiles) if enable_profiles is not None else None
    for req_prof in getattr(args, "require_profile", None) or []:
        validate_alg(req_prof)
        check(
            req_prof != MOCK_ALG or args.allow_insecure_mock,
            f"Refusing {MOCK_ALG} in --require-profile without --allow-insecure-mock",
        )
        if enabled_set is not None:
            check(
                req_prof in enabled_set,
                f"Conflicting options: --require-profile {req_prof} is excluded by --enable-profile",
            )
    verifiers = build_verifiers(
        allow_mock=args.allow_insecure_mock,
        enabled_profiles=enable_profiles,
    )
    for req_prof in getattr(args, "require_profile", None) or []:
        if req_prof not in verifiers:
            raise AttestLimitError(f"Required cryptographic profile backend is unavailable: {req_prof}")

    res = validate_bundle(mid, bundles[b_idx], verifiers=verifiers, allow_mock=args.allow_insecure_mock)

    poe_status = "NOT CHECKED"
    if args.expect_poe is not None:
        exp = bytes.fromhex(args.expect_poe)
        if len(exp) == 64:
            check(exp == res["poe_commitment"], "64-byte poe_commitment mismatch")
            poe_status = "MATCHED (64-byte poe_commitment)"
        elif len(exp) == 32:
            check(exp == res["poe_digest"], "32-byte poe_digest mismatch")
            poe_status = "MATCHED (32-byte poe_digest)"
        else:
            raise AttestError("--expect-poe must be 64 bytes (128 hex) or 32 bytes (64 hex)")

    min_quorum = args.min_quorum
    if min_quorum is not None:
        check(min_quorum >= 1, "--min-quorum must be >= 1")
        check(bool(trusted_set), "--min-quorum requires at least one --trust-key")
    else:
        min_quorum = len(trusted_set)

    policy_configured = bool(trusted_set)
    check(
        policy_configured or (not has_claim_filter and not allow_any_msg),
        "Claim options (--require-msg-* / --allow-any-msg) require at least one --trust-key",
    )
    if policy_configured and not has_claim_filter and not allow_any_msg:
        req_exact = b""

    def msg_matches(m_bytes: bytes) -> bool:
        if req_exact is not None and m_bytes != req_exact:
            return False
        if req_prefix is not None and not m_bytes.startswith(req_prefix):
            return False
        return True

    matched_trusted = set()
    n_verified = 0
    n_verified_mock = 0
    n_unverified_alg = 0
    n_mock_disabled = 0
    for d in res["disclosed"]:
        st = d["status"]
        if st == "verified":
            n_verified += 1
        elif st == "verified_mock":
            n_verified_mock += 1
        elif st == "unverified_alg":
            n_unverified_alg += 1
        elif st == "mock_disabled":
            n_mock_disabled += 1
        if st in ("verified", "verified_mock") and (d["alg"], d["pubkey"]) in trusted_set and msg_matches(d["msg"]):
            matched_trusted.add((d["alg"], d["pubkey"]))

    if policy_configured:
        check(
            len(matched_trusted) >= min_quorum,
            f"Trust policy not met: {len(matched_trusted)} distinct trusted key(s) matched, required {min_quorum}",
        )

    for needle in args.require_witness_hint or []:
        check(needle != "", "--require-witness-hint must be non-empty")
        check(
            any(needle in w for w in res["witnesses"]),
            f"Required witness hint substring not found: {needle!r}",
        )

    if not policy_configured:
        claim_desc = "N/A (no trust policy configured)"
    elif allow_any_msg:
        claim_desc = "ANY_UNINTERPRETED (--allow-any-msg; signer presence only)"
    elif not has_claim_filter:
        claim_desc = "bare endorsement only (msg == b'')"
    else:
        claim_parts = []
        if req_exact is not None:
            claim_parts.append(f"exact={sanitize_terminal(req_exact.decode('utf-8', 'replace'))!r}")
        if req_prefix is not None:
            claim_parts.append(f"prefix={sanitize_terminal(req_prefix.decode('utf-8', 'replace'))!r}")
        claim_desc = ", ".join(claim_parts)

    undisclosed = res["leaf_count"] - len(res["disclosed"])
    tree_ev = res["tree_evidence"]
    tree_desc_map = {
        "empty_root": "EMPTY ROOT VERIFIED (leaves=0)",
        "full_leaves": f"RECONSTRUCTED FROM LEAVES (leaves={res['leaf_count']})",
        "peaks_bootstrap": f"PEAK BOOTSTRAP VERIFIED (leaves={res['leaf_count']})",
        "selective_proofs": f"SELECTIVE INCLUSION PROOFS VERIFIED ({len(res['disclosed'])}/{res['leaf_count']} leaf(s) proven)",
        "commitment_only": f"COMMITMENT ONLY (claimed leaves={res['leaf_count']}; tree NOT independently checked)",
    }
    disclosed_desc = (
        f"VERIFIED ({len(res['disclosed'])} disclosed, {undisclosed} undisclosed)"
        if res["disclosed"]
        else f"NONE (0 disclosed, {undisclosed} undisclosed)"
    )
    trust_desc = (
        f"SATISFIED (min_quorum={min_quorum}{', INSECURE MOCK ENABLED' if args.allow_insecure_mock else ''})"
        if policy_configured
        else "NOT CONFIGURED (structure check only)"
    )
    if policy_configured:
        overall = "TRUST POLICY SATISFIED (SIGNER PRESENCE ONLY)" if allow_any_msg else "TRUST POLICY SATISFIED"
    elif tree_ev == "commitment_only" and not res["disclosed"]:
        overall = "COMMITMENT SCHEMA VALID (UNCHECKED TREE; NO TRUST POLICY CONFIGURED)"
    else:
        overall = "STRUCTURE VALID (NO TRUST POLICY CONFIGURED)"
    if not core_ok:
        overall += " [CORE MANIFEST NOT VALIDATED]"

    print(f"core_manifest:        {'VALID (local)' if core_ok else 'NOT VALIDATED (--detached)'}")
    print(f"bundle_index:         {b_idx}")
    print(f"manifest_id:          {mid.hex()}")
    print(f"enabled_profiles:     {','.join(sorted(verifiers)) if verifiers else 'none'}")
    print("bundle_structure:     VALID")
    print(f"mmr_tree:             {tree_desc_map[tree_ev]}")
    print(f"disclosed_inclusion:  {disclosed_desc}")
    print(f"supported_sigs:       {n_verified} real, {n_verified_mock} mock (unverified_alg={n_unverified_alg}, mock_disabled={n_mock_disabled})")
    print(f"trusted_endorsements: {len(matched_trusted)}/{len(trusted_set)} distinct trusted key(s)")
    print(f"claim_policy:         {claim_desc}")
    print(f"trust_policy:         {trust_desc}")
    print(f"witness_hints:        {len(res['witnesses'])} (external witnessing NOT verified)")
    print(f"poe_expectation:      {poe_status}")
    print(f"result:               {overall}")
    return EXIT_OK


def cmd_check_append(args):
    w_old, _, mid_old, core_old = load_wrapper(Path(args.old_arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    w_new, _, mid_new, core_new = load_wrapper(Path(args.new_arbiv), detached=args.detached, arbiv_repo=args.arbiv_repo)
    if not (core_old and core_new):
        print("warning: --detached enabled; Core Layer 1 manifest validation was skipped", file=sys.stderr)
    check(mid_old == mid_new, "Manifest IDs differ between old and new .arbiv files")

    b_old_list = get_bundles(w_old)
    b_new_list = get_bundles(w_new)
    oi = select_bundle_index(b_old_list, args.old_index)
    ni = select_bundle_index(b_new_list, args.new_index)
    old_b = b_old_list[oi]
    new_b = b_new_list[ni]
    old_res = validate_bundle(mid_old, old_b)
    new_res = validate_bundle(mid_new, new_b)

    m1, m2 = old_res["leaf_count"], new_res["leaf_count"]
    check(m2 > m1, f"Expected strictly growing leaf_count, got {m1} -> {m2}")
    check(old_res["has_peaks"], "Old bundle must carry leaves or peaks to verify append continuity")

    if args.tail_leaf:
        tail = [parse_hex_32(x, "--tail-leaf") for x in args.tail_leaf]
        check(len(tail) == m2 - m1, f"Expected {m2 - m1} --tail-leaf value(s), got {len(tail)}")
        if new_b.get("leaves") is not None:
            check(new_b["leaves"][m1:m2] == tail, "--tail-leaf does not match new bundle leaves")
    else:
        check(new_b.get("leaves") is not None,
              "New bundle omits leaves; supply appended tail via --tail-leaf")
        tail = new_b["leaves"][m1:m2]

    ext_count, ext_peaks = extend_peaks(m1, old_res["peaks"], tail)
    ext_root = bag_and_root(ext_count, [p[1] for p in ext_peaks])
    check(ext_root == new_res["sigs_root"], "Append continuity verification failed")
    print(f"Append continuity OK: {m1} -> {m2} (+{len(tail)} leaves) sigs_root={ext_root.hex()}")
    return EXIT_OK


def _minimal_layer1_wrapper() -> bytes:
    """Build a valid minimal empty Core v1.0.0 .arbiv wrapper for offline self-testing."""
    empty_cr = H(b"\x07" + u64_be(0))
    empty_sr = H(b"\x0f" + u64_be(0))
    body_m = {7: [], 9: "selftest-empty"}
    body_bytes = b"".join(cbor_encode(k) + cbor_encode(body_m[k]) for k in sorted(body_m))
    header_m = {
        0: 1,
        1: 1,
        2: 0,
        3: compute_bytes_file_root(body_bytes),
        5: empty_sr,
        6: empty_cr,
    }
    raw_m = cbor_head(5, len(header_m) + len(body_m)) + b"".join(
        cbor_encode(k) + cbor_encode(header_m[k]) for k in sorted(header_m)
    ) + body_bytes
    return cbor_encode({"manifest": raw_m, "peers": ["198.51.100.1:4433"]})


def cmd_selftest(args):
    vec_path = (
        Path(args.vectors)
        if args.vectors
        else Path(__file__).resolve().parent.parent / "test" / "attest_vectors.json"
    )
    check(vec_path.is_file(), f"Missing canonical vector file: {vec_path}")
    v = json.loads(vec_path.read_text(encoding="utf-8"))
    check(v["EMPTY_SIGS_ROOT"] == EMPTY_SIGS_ROOT.hex(), "EMPTY_SIGS_ROOT mismatch")
    mid = bytes.fromhex(v["manifest_id"])
    for sv in v["signing_digests"]:
        got = signing_digest(sv["alg"], mid, bytes.fromhex(sv["msg_hex"]))
        check(got.hex() == sv["signing_digest_hex"], "signing_digest vector mismatch")
    for mv in v["mmr_vectors"]:
        leaves = [bytes.fromhex(x) for x in mv["leaves"]]
        m = mv["leaf_count"]
        peaks = mmr_peaks(leaves, 0)
        root = bag_and_root(m, [p[1] for p in peaks])
        check(root.hex() == mv["sigs_root"], f"MMR vector m={m} sigs_root mismatch")
        check(compute_poe_commitment(mid, root).hex() == mv["poe_commitment_hex"],
              f"MMR vector m={m} poe_commitment mismatch")
        check(compute_poe_digest(mid, root).hex() == mv["poe_digest_hex"],
              f"MMR vector m={m} poe_digest mismatch")
        for pr in mv["proofs"]:
            leaf = bytes.fromhex(pr["leaf_hash"])
            pk = bytes.fromhex(pr["peak_hash"])
            sib_p = [bytes.fromhex(s) for s in pr["siblings_to_peak"]]
            sib_r = [bytes.fromhex(s) for s in pr["siblings_to_root"]]
            check(verify_sigs_proof(m, pr["index"], leaf, sib_p, pk, 0, False), "peak proof failed")
            check(verify_sigs_proof(m, pr["index"], leaf, sib_r, root, 0, True), "root proof failed")
            check(not verify_sigs_proof(m, pr["index"], leaf, sib_r + [b"\x00" * 32], root, 0, True),
                  "extra sibling accepted")
    ac = v["append_continuity"]
    ext_m, ext_p = extend_peaks(
        ac["m1"],
        [bytes.fromhex(x) for x in ac["m1_peaks"]],
        [bytes.fromhex(x) for x in ac["appended_leaves"]],
    )
    check(ext_m == ac["m2"] and bag_and_root(ext_m, [p[1] for p in ext_p]).hex() == ac["m2_sigs_root"],
          "append continuity vector failed")
    w_raw = bytes.fromhex(v["wrapper_example"]["wrapper_bytes_hex"])
    w_obj = decode_wrapper(w_raw)
    w_mid = manifest_id_of(w_obj["manifest"])
    check(w_mid == mid, "wrapper vector manifest_id mismatch")
    for b in get_bundles(w_obj):
        # Without allow_mock, mock sigs must be marked mock_disabled and never enter verified_keys
        res_nomock = validate_bundle(w_mid, b, allow_mock=False)
        check(len(res_nomock["verified_keys"]) == 0, "Mock key trusted without allow_mock")
        check(all(d["status"] == "mock_disabled" for d in res_nomock["disclosed"]), "Expected mock_disabled status")
        res_mock = validate_bundle(w_mid, b, allow_mock=True)
        check(len(res_mock["verified_keys"]) == len(b["disclosed"]), "Expected mock verification under allow_mock")

    core_mod = locate_core_module(args.arbiv_repo)
    use_detached = core_mod is None

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        base_arbiv = tdir / "base.arbiv"
        base_arbiv.write_bytes(_minimal_layer1_wrapper())
        _, _, base_mid, _ = load_wrapper(base_arbiv, detached=use_detached, arbiv_repo=args.arbiv_repo)

        # Core Layer 1 rejection check when Core is available
        if core_mod is not None:
            bad_core = tdir / "bad_core.arbiv"
            # Valid Core header + body_root, but invalid struct_root for empty dirs
            bad_body = b"\x07\x80"
            bad_hdr_m = {
                0: 1, 1: 1, 2: 0, 3: compute_bytes_file_root(bad_body),
                5: b"\xaa" * 32, 6: H(b"\x07" + u64_be(0)),
            }
            bad_raw = cbor_head(5, 7) + b"".join(
                cbor_encode(k) + cbor_encode(bad_hdr_m[k]) for k in sorted(bad_hdr_m)
            ) + bad_body
            bad_core.write_bytes(cbor_encode({"manifest": bad_raw}))
            try:
                load_wrapper(bad_core, detached=False, arbiv_repo=args.arbiv_repo)
            except AttestError as exc:
                check("Core Layer 1 manifest validation failed" in str(exc), f"Unexpected error: {exc}")
            else:
                raise AttestError("Invalid Core manifest was accepted")
            # Detached mode validates header + body_root while skipping full Core Layer 1 validation
            _, _, _, core_ok = load_wrapper(bad_core, detached=True, arbiv_repo=args.arbiv_repo)
            check(not core_ok, "Expected core_ok == False in detached mode")

        # Even in detached mode, tampering body_bytes while keeping header_bytes intact must fail
        corrupt_body_arbiv = tdir / "corrupt_body.arbiv"
        w_base = decode_wrapper(base_arbiv.read_bytes())
        w_base["manifest"] = w_base["manifest"][:-1] + bytes([w_base["manifest"][-1] ^ 0x01])
        corrupt_body_arbiv.write_bytes(cbor_encode(w_base))
        try:
            load_wrapper(corrupt_body_arbiv, detached=True, arbiv_repo=args.arbiv_repo)
        except AttestError as exc:
            check("body_root verification failed" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Detached mode accepted manifest with tampered body_bytes")

        # Mock key isolation: raw 32-byte binary key must be rejected by mock-sign
        raw_bin_key = tdir / "real_32b.key"
        raw_bin_key.write_bytes(b"\x11" * 32)
        try:
            cmd_mock_sign(argparse.Namespace(
                arbiv=str(base_arbiv), key_file=str(raw_bin_key),
                msg_text=None, msg_hex=None, output=str(tdir / "nope.json"),
                detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("Unlabeled or binary key" in str(exc) or "Unrecognized key" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Raw binary key was accepted by mock-sign")

        # Generate labeled mock keys
        k1, k2, k3 = tdir / "k1.mockkey", tdir / "k2.mockkey", tdir / "k3.mockkey"
        for kp in (k1, k2, k3):
            cmd_mock_keygen(argparse.Namespace(key_file=str(kp)))
        _, pk1 = parse_labeled_key(k1, [(MOCK_KEY_PREFIX, MOCK_ALG)])
        _, pk2 = parse_labeled_key(k2, [(MOCK_KEY_PREFIX, MOCK_ALG)])
        _, pk3 = parse_labeled_key(k3, [(MOCK_KEY_PREFIX, MOCK_ALG)])

        # Mock key must be rejected by real sign
        try:
            cmd_sign(argparse.Namespace(
                arbiv=str(base_arbiv), key_file=str(k1),
                msg_text=None, msg_hex=None, output=str(tdir / "nope2.json"),
                detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("INSECURE MOCK key" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Mock key was accepted by real sign")

        s1, s2, s3 = tdir / "s1.json", tdir / "s2.json", tdir / "s3.json"
        cmd_mock_sign(argparse.Namespace(
            arbiv=str(base_arbiv), key_file=str(k1), msg_text="upstream:released",
            msg_hex=None, output=str(s1), detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        cmd_mock_sign(argparse.Namespace(
            arbiv=str(base_arbiv), key_file=str(k2), msg_text="rebuild:matched",
            msg_hex=None, output=str(s2), detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        cmd_mock_sign(argparse.Namespace(
            arbiv=str(base_arbiv), key_file=str(k3), msg_text="rebuild:failed",
            msg_hex=None, output=str(s3), detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        leaf1 = json.loads(s1.read_text())["sig_leaf_hex"]
        leaf2 = json.loads(s2.read_text())["sig_leaf_hex"]
        leaf3 = json.loads(s3.read_text())["sig_leaf_hex"]
        buf_bl = io.StringIO()
        with contextlib.redirect_stdout(buf_bl):
            cmd_blind_leaf(argparse.Namespace(sig_json=str(s1)))
        check(buf_bl.getvalue().strip() == leaf1, "blind-leaf output mismatch")

        # Empty bundle (m=0) -> append -> check-append from 0 -> 1
        empty_b = tdir / "empty.arbiv"
        cmd_build(argparse.Namespace(
            arbiv=str(base_arbiv), sig=[], blind_leaf=[], witness=[], compact=False,
            add_bundle=False, output=str(empty_b), detached=use_detached,
            arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
        ))
        day1 = tdir / "day1.arbiv"
        cmd_append(argparse.Namespace(
            arbiv=str(empty_b), sig=[str(s1)], blind_leaf=[leaf3],
            witness=["print:Daily Chronicle 2026-12-22 p.12"], bundle_index=0,
            compact=False, keep_snapshot=False, output=str(day1),
            detached=use_detached, arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
        ))
        cmd_check_append(argparse.Namespace(
            old_arbiv=str(empty_b), new_arbiv=str(day1), old_index=0, new_index=0,
            tail_leaf=None, detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))

        # Witness hint addition preserves manifest and sigs_root
        day1_w = tdir / "day1-w.arbiv"
        cmd_witness(argparse.Namespace(
            arbiv=str(day1), ref=["ots:sha256:mock"], bundle_index=-1, output=str(day1_w),
            detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        w1 = decode_wrapper(day1.read_bytes())
        w1_after = decode_wrapper(day1_w.read_bytes())
        check(w1["manifest"] == w1_after["manifest"], "witness altered manifest bytes")
        check(w1[WRAPPER_KEY][0]["sigs_root"] == w1_after[WRAPPER_KEY][0]["sigs_root"], "witness altered sigs_root")
        check(w1_after["peers"] == ["198.51.100.1:4433"], "wrapper peer hints lost")

        # Day 2: compact append (omits leaves) + check-append via --tail-leaf
        day2_compact = tdir / "day2-compact.arbiv"
        cmd_append(argparse.Namespace(
            arbiv=str(day1_w), sig=[str(s2)], blind_leaf=[], witness=[f"bitcoin:opreturn:{'de' * 32}:0"],
            bundle_index=0, compact=True, keep_snapshot=True, output=str(day2_compact),
            detached=use_detached, arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
        ))
        cmd_check_append(argparse.Namespace(
            old_arbiv=str(day1_w), new_arbiv=str(day2_compact), old_index=0, new_index=1,
            tail_leaf=[leaf2], detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))

        # Peak-only append on a compact bundle with disclosed entries must fail (no silent drop)
        try:
            cmd_append(argparse.Namespace(
                arbiv=str(day2_compact), sig=[], blind_leaf=[leaf1], witness=[],
                bundle_index=1, compact=True, keep_snapshot=False, output=str(tdir / "bad_app.arbiv"),
                detached=use_detached, arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
            ))
        except AttestError as exc:
            check("compact bundle containing disclosed entries" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Peak-only append silently dropped disclosed entries")

        # Mock trust without --allow-insecure-mock must fail closed
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(day2_compact), bundle_index=1,
                trust_key=[f"{MOCK_ALG}:{pk1.hex()}"], min_quorum=1,
                require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("--allow-insecure-mock" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Mock trust key accepted without --allow-insecure-mock")

        # Claim-aware quorum: Alice ("upstream:released"), Bob ("rebuild:matched"), Carol ("rebuild:failed")
        claims_arbiv = tdir / "claims.arbiv"
        cmd_build(argparse.Namespace(
            arbiv=str(base_arbiv), sig=[str(s1), str(s2), str(s3)], blind_leaf=[],
            witness=[f"bitcoin:opreturn:{'de' * 32}:0"], compact=True, add_bundle=False,
            output=str(claims_arbiv), detached=use_detached, arbiv_repo=args.arbiv_repo,
            allow_insecure_mock=True,
        ))
        # Requiring "rebuild:matched" matches Bob only (1), failing quorum 2 and passing quorum 1
        cmd_verify(argparse.Namespace(
            arbiv=str(claims_arbiv), bundle_index=0,
            trust_key=[f"{MOCK_ALG}:{pk2.hex()}", f"{MOCK_ALG}:{pk3.hex()}"], min_quorum=1,
            require_msg_text="rebuild:matched", require_msg_prefix=None, require_msg_hex=None,
            require_witness_hint=["bitcoin:opreturn:"], expect_poe=None,
            allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(claims_arbiv), bundle_index=0,
                trust_key=[f"{MOCK_ALG}:{pk2.hex()}", f"{MOCK_ALG}:{pk3.hex()}"], min_quorum=2,
                require_msg_text="rebuild:matched", require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("Trust policy not met" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Claim filter failed to exclude 'rebuild:failed'")

        # Empty --require-msg-prefix must fail closed (cannot silently act like --allow-any-msg)
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(claims_arbiv), bundle_index=0,
                trust_key=[f"{MOCK_ALG}:{pk3.hex()}"], min_quorum=1,
                require_msg_text=None, require_msg_prefix="", require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("--require-msg-prefix must be non-empty" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Empty --require-msg-prefix was accepted")

        # A1: Default trust policy must NOT accept uninterpreted non-empty claims (e.g., "rebuild:failed")
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(claims_arbiv), bundle_index=0,
                trust_key=[f"{MOCK_ALG}:{pk3.hex()}"], min_quorum=1,
                require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("Trust policy not met" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Uninterpreted 'rebuild:failed' satisfied default bare endorsement policy")
        # Explicit --allow-any-msg opts into uninterpreted signer-presence mode
        cmd_verify(argparse.Namespace(
            arbiv=str(claims_arbiv), bundle_index=0,
            trust_key=[f"{MOCK_ALG}:{pk3.hex()}"], min_quorum=1,
            require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
            require_witness_hint=None, expect_poe=None, allow_any_msg=True,
            allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        # Bare endorsement (msg == b"") satisfies default policy with no claim filter
        s_bare = tdir / "s_bare.json"
        cmd_mock_sign(argparse.Namespace(
            arbiv=str(base_arbiv), key_file=str(k3), msg_text=None,
            msg_hex=None, output=str(s_bare), detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        bare_arbiv = tdir / "bare.arbiv"
        cmd_build(argparse.Namespace(
            arbiv=str(base_arbiv), sig=[str(s_bare)], blind_leaf=[],
            witness=[], compact=True, add_bundle=False, output=str(bare_arbiv),
            detached=use_detached, arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
        ))
        cmd_verify(argparse.Namespace(
            arbiv=str(bare_arbiv), bundle_index=0,
            trust_key=[f"{MOCK_ALG}:{pk3.hex()}"], min_quorum=1,
            require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
            require_witness_hint=None, expect_poe=None,
            allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))

        # A2: Commitment-only bundle must report COMMITMENT ONLY, never verified inclusion
        commit_only = tdir / "commit-only.arbiv"
        cw_base = decode_wrapper(base_arbiv.read_bytes())
        cw_base[WRAPPER_KEY] = [{"version": 1, "hash_suite": 1, "leaf_count": 100, "sigs_root": b"\xaa" * 32}]
        atomic_write(commit_only, cbor_encode(cw_base))
        buf_co = io.StringIO()
        with contextlib.redirect_stdout(buf_co):
            cmd_verify(argparse.Namespace(
                arbiv=str(commit_only), bundle_index=0,
                trust_key=None, min_quorum=None,
                require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        check("COMMITMENT ONLY" in buf_co.getvalue() and "UNCHECKED TREE" in buf_co.getvalue(),
              "Commitment-only bundle output did not distinguish unchecked tree")

        # Selective-proof-only bundle (no leaves, no peaks, disclosed siblings) reports SELECTIVE INCLUSION PROOFS VERIFIED
        sel_only = tdir / "selective-only.arbiv"
        w_sel = decode_wrapper(claims_arbiv.read_bytes())
        b_sel = dict(w_sel[WRAPPER_KEY][0])
        b_sel.pop("peaks", None)
        b_sel.pop("leaves", None)
        w_sel[WRAPPER_KEY] = [b_sel]
        atomic_write(sel_only, cbor_encode(w_sel))
        buf_sel = io.StringIO()
        with contextlib.redirect_stdout(buf_sel):
            cmd_verify(argparse.Namespace(
                arbiv=str(sel_only), bundle_index=0,
                trust_key=None, min_quorum=None,
                require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        check("SELECTIVE INCLUSION PROOFS VERIFIED" in buf_sel.getvalue() and "COMMITMENT ONLY" not in buf_sel.getvalue(),
              f"Selective-proof bundle misreported tree evidence: {buf_sel.getvalue()}")

        # A4: uint64 overflow guard in extend_peaks
        try:
            extend_peaks((1 << 64) - 1, [b"\x00" * 32] * 64, [b"\x00" * 32])
        except AttestError as exc:
            check("uint64 maximum" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("extend_peaks did not reject uint64 overflow")

        # C2: Overwrite refused without --force
        try:
            cmd_build(argparse.Namespace(
                arbiv=str(base_arbiv), sig=[str(s_bare)], blind_leaf=[],
                witness=[], compact=True, add_bundle=False, output=str(bare_arbiv),
                detached=use_detached, arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
            ))
        except AttestError as exc:
            check("already exists" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Expected overwrite refusal without --force")
        # Witnessed-snapshot protection on build/append unless --add-bundle/--keep-snapshot or --replace
        try:
            cmd_append(argparse.Namespace(
                arbiv=str(day1_w), sig=[str(s2)], blind_leaf=[], witness=[],
                bundle_index=0, compact=False, keep_snapshot=False, output=str(tdir / "w_app_no.arbiv"),
                detached=use_detached, arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
            ))
        except AttestError as exc:
            check("--keep-snapshot" in str(exc) and "--replace" in str(exc), f"Unexpected append witness error: {exc}")
        else:
            raise AttestError("append silently replaced witnessed snapshot without --replace")
        cmd_append(argparse.Namespace(
            arbiv=str(day1_w), sig=[str(s2)], blind_leaf=[], witness=[],
            bundle_index=0, compact=False, keep_snapshot=False, replace=True, output=str(tdir / "w_app_ok.arbiv"),
            detached=use_detached, arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
        ))
        try:
            cmd_build(argparse.Namespace(
                arbiv=str(day1_w), sig=[str(s2)], blind_leaf=[], witness=[], compact=False,
                add_bundle=False, output=str(tdir / "w_bld_no.arbiv"),
                detached=use_detached, arbiv_repo=args.arbiv_repo, allow_insecure_mock=True,
            ))
        except AttestError as exc:
            check("--add-bundle" in str(exc) and "--replace" in str(exc), f"Unexpected build witness error: {exc}")
        else:
            raise AttestError("build silently replaced witnessed snapshot without --replace")
        # --expect-manifest-id & --require-profile checks on verify
        cmd_verify(argparse.Namespace(
            arbiv=str(bare_arbiv), bundle_index=0, expect_manifest_id=base_mid.hex(),
            enable_profile=[MOCK_ALG], require_profile=[MOCK_ALG], trust_key=[f"{MOCK_ALG}:{pk3.hex()}"], min_quorum=1,
            require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
            require_witness_hint=None, expect_poe=None,
            allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(bare_arbiv), bundle_index=0, expect_manifest_id="00" * 32,
                trust_key=None, min_quorum=None, require_msg_text=None, require_msg_prefix=None,
                require_msg_hex=None, require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("manifest_id mismatch" in str(exc), f"Unexpected expect-manifest-id error: {exc}")
        else:
            raise AttestError("Mismatched --expect-manifest-id was accepted")
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(bare_arbiv), bundle_index=0, require_profile=["nonexistent-profile-v9"],
                trust_key=None, min_quorum=None, require_msg_text=None, require_msg_prefix=None,
                require_msg_hex=None, require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestLimitError as exc:
            check("nonexistent-profile-v9" in str(exc), f"Unexpected require-profile error: {exc}")
        else:
            raise AttestError("Unavailable --require-profile did not raise AttestLimitError")
        # R3: --enable-profile selects ONLY the requested profile(s) and rejects unavailable backends
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(bare_arbiv), bundle_index=0, enable_profile=["nonexistent-profile-v9"],
                trust_key=None, min_quorum=None, require_msg_text=None, require_msg_prefix=None,
                require_msg_hex=None, require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestLimitError as exc:
            check("nonexistent-profile-v9" in str(exc), f"Unexpected enable-profile error: {exc}")
        else:
            raise AttestError("Unavailable --enable-profile did not raise AttestLimitError")
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(bare_arbiv), bundle_index=0, enable_profile=[MOCK_ALG],
                trust_key=None, min_quorum=None, require_msg_text=None, require_msg_prefix=None,
                require_msg_hex=None, require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("--allow-insecure-mock" in str(exc), f"Unexpected mock enable-profile error: {exc}")
        else:
            raise AttestError("--enable-profile mock accepted without --allow-insecure-mock")
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(bare_arbiv), bundle_index=0, enable_profile=[MOCK_ALG], require_profile=[ED25519_ALG],
                trust_key=None, min_quorum=None, require_msg_text=None, require_msg_prefix=None,
                require_msg_hex=None, require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check(not isinstance(exc, AttestLimitError) and "Conflicting options" in str(exc),
                  f"Unexpected F4 profile conflict error: {exc}")
        else:
            raise AttestError("Conflicting --enable-profile / --require-profile was accepted")

        # R6: check-append default --old-index=-1 extends the last snapshot consistently with append
        cmd_check_append(argparse.Namespace(
            old_arbiv=str(day1_w), new_arbiv=str(day2_compact), old_index=-1, new_index=-1,
            tail_leaf=[leaf2], detached=use_detached, arbiv_repo=args.arbiv_repo,
        ))

        # Same key at two distinct leaf indices must count only once toward quorum
        dup_key_arbiv = tdir / "dup-key.arbiv"
        cmd_build(argparse.Namespace(
            arbiv=str(base_arbiv), sig=[str(s2), str(s2)], blind_leaf=[],
            witness=["print:test"], compact=True, add_bundle=False,
            output=str(dup_key_arbiv), detached=use_detached, arbiv_repo=args.arbiv_repo,
            allow_insecure_mock=True,
        ))
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(dup_key_arbiv), bundle_index=0,
                trust_key=[f"{MOCK_ALG}:{pk2.hex()}", f"{MOCK_ALG}:{pk3.hex()}"], min_quorum=2,
                require_msg_text="rebuild:matched", require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("Trust policy not met" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Duplicate key across distinct indices satisfied quorum 2")
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(dup_key_arbiv), bundle_index=0,
                trust_key=None, min_quorum=None,
                require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=[""], expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("--require-witness-hint must be non-empty" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Empty --require-witness-hint was accepted")

        # Fail closed on --min-quorum 0 and claim filters without --trust-key
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(claims_arbiv), bundle_index=0,
                trust_key=[f"{MOCK_ALG}:{pk2.hex()}"], min_quorum=0,
                require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("--min-quorum must be >= 1" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("--min-quorum 0 was accepted")
        try:
            cmd_verify(argparse.Namespace(
                arbiv=str(claims_arbiv), bundle_index=0,
                trust_key=None, min_quorum=None,
                require_msg_text="rebuild:matched", require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=True, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        except AttestError as exc:
            check("require at least one --trust-key" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("--require-msg-text accepted without --trust-key")

        # Duplicate disclosed index must be rejected
        cw = decode_wrapper(claims_arbiv.read_bytes())
        dup_idx_bundle = dict(cw[WRAPPER_KEY][0])
        dup_idx_bundle["disclosed"] = [dup_idx_bundle["disclosed"][0], dup_idx_bundle["disclosed"][0]]
        try:
            validate_bundle(base_mid, dup_idx_bundle, allow_mock=True)
        except AttestError as exc:
            check("Duplicate disclosed index" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Duplicate disclosed index accepted")

        # Mixed-type unknown keys must raise AttestError, not TypeError
        bad_keys_bundle = dict(cw[WRAPPER_KEY][0])
        bad_keys_bundle[1] = "int-key"
        bad_keys_bundle["extra"] = "str-key"
        try:
            validate_bundle(base_mid, bad_keys_bundle, allow_mock=True)
        except AttestError as exc:
            check("Unknown keys" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Mixed-type unknown keys accepted")

        # Tampered signer_msg or alg fails MMR inclusion even when signature verification is disabled
        tampered = dict(cw[WRAPPER_KEY][0])
        tampered_disclosed = [dict(d) for d in tampered["disclosed"]]
        tampered_disclosed[0]["msg"] = b"upstream:tampered"
        tampered["disclosed"] = tampered_disclosed
        try:
            validate_bundle(base_mid, tampered, allow_mock=False)
        except AttestError as exc:
            check("MMR inclusion proof failed" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Tampered signer_msg accepted")
        tampered_alg = dict(cw[WRAPPER_KEY][0])
        tampered_alg_d = [dict(d) for d in tampered_alg["disclosed"]]
        tampered_alg_d[0]["alg"] = "slh-dsa-sha2-256s"
        tampered_alg["disclosed"] = tampered_alg_d
        try:
            validate_bundle(base_mid, tampered_alg, allow_mock=False)
        except AttestError as exc:
            check("MMR inclusion proof failed" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Tampered alg accepted under unknown algorithm")

        # Valid MMR leaf over forged signature must still fail cryptographic check when enabled
        forged_leaf = compute_sig_leaf(MOCK_ALG, pk1, b"\x00" * 32, b"upstream:forged")
        forged_bundle = build_bundle(
            [forged_leaf],
            [{"index": 0, "alg": MOCK_ALG, "pubkey": pk1, "sig": b"\x00" * 32, "msg": b"upstream:forged"}],
            compact=True,
        )
        try:
            validate_bundle(base_mid, forged_bundle, allow_mock=True)
        except AttestError as exc:
            check("Invalid cryptographic signature" in str(exc), f"Unexpected error: {exc}")
        else:
            raise AttestError("Forged signature accepted")

        # Per-bundle fault isolation in inspect: invalid sibling bundle is discarded without hiding valid bundle
        mixed_ins = tdir / "mixed-inspect.arbiv"
        w_mix = dict(cw)
        w_mix[WRAPPER_KEY] = [{"version": 999, "bad": True}, cw[WRAPPER_KEY][0]]
        atomic_write(mixed_ins, cbor_encode(w_mix))
        buf_ins = io.StringIO()
        with contextlib.redirect_stdout(buf_ins):
            rc_ins = cmd_inspect(argparse.Namespace(
                arbiv=str(mixed_ins), allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
        check(
            rc_ins == EXIT_OK
            and "bundle[0]: INVALID (discarded:" in buf_ins.getvalue()
            and "valid_bundles: 1/2" in buf_ins.getvalue(),
            f"inspect per-bundle isolation failed: {buf_ins.getvalue()}",
        )

        # Custom alg containing ':' parses cleanly via rsplit
        alg_colon, pk_colon = parse_trust_key("vendor:custom:v1:deadbeef")
        check(alg_colon == "vendor:custom:v1" and pk_colon == bytes.fromhex("deadbeef"),
              "parse_trust_key failed on alg containing ':'")

        # Optional real asymmetric round-trip tests (when libraries are installed)
        verified_profiles, skipped_profiles = [], []
        for real_alg, available in (
            (BIP340_ALG, _try_import_coincurve() is not None),
            (BITCOIN_MSG_ALG, _try_import_coincurve() is not None),
            (ED25519_ALG, _try_import_ed25519() is not None),
            (P256_ALG, _try_import_p256() is not None),
            (SLH_DSA_ALG, _try_import_slh_dsa() is not None),
        ):
            if not available:
                skipped_profiles.append(real_alg)
                continue
            verified_profiles.append(real_alg)
            rk = tdir / f"{real_alg}.key"
            rs = tdir / f"{real_alg}.sig.json"
            ra = tdir / f"{real_alg}.arbiv"
            cmd_keygen(argparse.Namespace(alg=real_alg, key_file=str(rk)))
            cmd_sign(argparse.Namespace(
                arbiv=str(base_arbiv), key_file=str(rk), msg_text="release:ok",
                msg_hex=None, output=str(rs), detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
            pub_hex = json.loads(rs.read_text())["pubkey_hex"]
            cmd_build(argparse.Namespace(
                arbiv=str(base_arbiv), sig=[str(rs)], blind_leaf=[], witness=[],
                compact=True, add_bundle=False, output=str(ra), detached=use_detached,
                arbiv_repo=args.arbiv_repo, allow_insecure_mock=False,
            ))
            cmd_verify(argparse.Namespace(
                arbiv=str(ra), bundle_index=0,
                trust_key=[f"{real_alg}:{pub_hex}"], min_quorum=1,
                require_msg_text="release:ok", require_msg_prefix=None, require_msg_hex=None,
                require_witness_hint=None, expect_poe=None,
                allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
            if real_alg == BIP340_ALG:
                # R3: enabling ONLY bitcoin-msg-secp256k1 disables bip340-secp256k1 even though coincurve is installed
                buf_ep = io.StringIO()
                with contextlib.redirect_stdout(buf_ep):
                    cmd_verify(argparse.Namespace(
                        arbiv=str(ra), bundle_index=0, enable_profile=[BITCOIN_MSG_ALG],
                        trust_key=None, min_quorum=None,
                        require_msg_text=None, require_msg_prefix=None, require_msg_hex=None,
                        require_witness_hint=None, expect_poe=None,
                        allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
                    ))
                check(
                    f"enabled_profiles:     {BITCOIN_MSG_ALG}" in buf_ep.getvalue()
                    and "unverified_alg=1" in buf_ep.getvalue(),
                    f"R3 --enable-profile did not isolate enabled set: {buf_ep.getvalue()}",
                )
                try:
                    cmd_verify(argparse.Namespace(
                        arbiv=str(ra), bundle_index=0, enable_profile=[BITCOIN_MSG_ALG],
                        trust_key=[f"{BIP340_ALG}:{pub_hex}"], min_quorum=1,
                        require_msg_text="release:ok", require_msg_prefix=None, require_msg_hex=None,
                        require_witness_hint=None, expect_poe=None,
                        allow_insecure_mock=False, detached=use_detached, arbiv_repo=args.arbiv_repo,
                    ))
                except AttestError as exc:
                    check("Trust policy not met" in str(exc), f"Unexpected R3 trust error: {exc}")
                else:
                    raise AttestError("R3 disabled profile satisfied trust policy")

        # Copy-paste Electrum / Electron Cash workflow check (including SegWit header 39..42 & uncompressed rejection)
        cc_mod = _try_import_coincurve()
        if cc_mod is not None:
            PrivateKey, PublicKey, _ = cc_mod
            buf_prep = io.StringIO()
            with contextlib.redirect_stdout(buf_prep), contextlib.redirect_stderr(io.StringIO()):
                cmd_bitcoin_msg_prepare(argparse.Namespace(
                    arbiv=str(base_arbiv), msg_text="wallet:ok", msg_hex=None,
                    detached=use_detached, arbiv_repo=args.arbiv_repo,
                ))
            prep_line = buf_prep.getvalue().strip()
            check(len(prep_line) == 80 and prep_line.startswith(BITCOIN_MSG_ASCII_PREFIX), f"Unexpected bitcoin-msg line: {prep_line!r}")
            w_sk = PrivateKey()
            w_pk = w_sk.public_key.format(compressed=True)
            w_cc_sig = w_sk.sign_recoverable(H(H(BITCOIN_MSG_MAGIC + prep_line.encode("ascii"))), hasher=None)
            segwit_sig = bytes([39 + w_cc_sig[64]]) + w_cc_sig[:64]
            imp_json = tdir / "wallet.sig.json"
            cmd_bitcoin_msg_import(argparse.Namespace(
                arbiv=str(base_arbiv), sig_base64=base64.b64encode(segwit_sig).decode("ascii"),
                msg_text="wallet:ok", msg_hex=None, output=str(imp_json), force=False,
                detached=use_detached, arbiv_repo=args.arbiv_repo,
            ))
            check(json.loads(imp_json.read_text())["pubkey_hex"] == w_pk.hex(), "bitcoin-msg recovered wrong pubkey")
            uncomp_sig = bytes([27 + w_cc_sig[64]]) + w_cc_sig[:64]
            try:
                cmd_bitcoin_msg_import(argparse.Namespace(
                    arbiv=str(base_arbiv), sig_base64=base64.b64encode(uncomp_sig).decode("ascii"),
                    msg_text="wallet:ok", msg_hex=None, output=str(tdir / "bad_uncomp.json"), force=False,
                    detached=use_detached, arbiv_repo=args.arbiv_repo,
                ))
            except AttestError as exc:
                check("header 31..42" in str(exc), f"Unexpected uncompressed bitcoin-msg error: {exc}")
            else:
                raise AttestError("Uncompressed Bitcoin message signature header 27..30 was accepted")

    core_note = "core=validated" if core_mod is not None else "core=detached(not found)"
    vp = ",".join(verified_profiles) if verified_profiles else "none"
    sp = ",".join(skipped_profiles) if skipped_profiles else "none"
    print(
        f"All arbiv-attest selftest checks passed ({core_note}, "
        f"profiles_verified=[{vp}], profiles_skipped=[{sp}], vectors={vec_path})."
    )
    return EXIT_OK


def _add_core_args(p):
    p.add_argument("--detached", action="store_true",
                   help="Skip Core Layer 1 validation on manifest_bytes (explicitly reported)")
    p.add_argument("--arbiv-repo", help="Explicit path to arbiv repository for Layer 1 validation")


def main():
    ap = argparse.ArgumentParser(prog="arbiv-attest", description="Arbiv Attest v1.0.0 companion CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate a real asymmetric signing key")
    p_kg.add_argument("--alg", choices=(BITCOIN_MSG_ALG, BIP340_ALG, ED25519_ALG, P256_ALG, SLH_DSA_ALG), default=BITCOIN_MSG_ALG)
    p_kg.add_argument("key_file")
    p_kg.set_defaults(fn=cmd_keygen)

    p_sg = sub.add_parser("sign", help="Sign a .arbiv manifest_id with a real asymmetric key")
    p_sg.add_argument("arbiv")
    p_sg.add_argument("key_file")
    p_sg.add_argument("--msg-text", help="Optional UTF-8 signer message")
    p_sg.add_argument("--msg-hex", help="Optional hex-encoded signer message")
    p_sg.add_argument("--expect-manifest-id", help="Expected manifest_id (64 lowercase hex chars)")
    p_sg.add_argument("-o", "--output", required=True)
    p_sg.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    _add_core_args(p_sg)
    p_sg.set_defaults(fn=cmd_sign)

    p_bm = sub.add_parser("bitcoin-msg", help="Copy-paste signing helpers for Electrum / Electron Cash (bitcoin-msg-secp256k1)")
    bm_sub = p_bm.add_subparsers(dest="bitcoin_msg_cmd", required=True)
    p_bmp = bm_sub.add_parser("prepare", help="Print the 80-char ASCII message to sign in a Bitcoin wallet")
    p_bmp.add_argument("arbiv")
    p_bmp.add_argument("--msg-text", help="Optional UTF-8 signer message")
    p_bmp.add_argument("--msg-hex", help="Optional hex-encoded signer message")
    p_bmp.add_argument("--expect-manifest-id", help="Expected manifest_id (64 lowercase hex chars)")
    _add_core_args(p_bmp)
    p_bmp.set_defaults(fn=cmd_bitcoin_msg_prepare)

    p_bmi = bm_sub.add_parser("import", help="Import a Base64 Bitcoin Signed Message signature into a .sig.json")
    p_bmi.add_argument("arbiv")
    p_bmi.add_argument("sig_base64", help="Base64-encoded 65-byte compact recoverable signature from wallet")
    p_bmi.add_argument("--msg-text", help="Optional UTF-8 signer message (must match prepare)")
    p_bmi.add_argument("--msg-hex", help="Optional hex-encoded signer message (must match prepare)")
    p_bmi.add_argument("--expect-manifest-id", help="Expected manifest_id (64 lowercase hex chars)")
    p_bmi.add_argument("-o", "--output", required=True)
    p_bmi.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    _add_core_args(p_bmi)
    p_bmi.set_defaults(fn=cmd_bitcoin_msg_import)

    p_mkg = sub.add_parser("mock-keygen", help=f"Generate an INSECURE test-only mock key ({MOCK_ALG})")
    p_mkg.add_argument("key_file")
    p_mkg.set_defaults(fn=cmd_mock_keygen)

    p_msg = sub.add_parser("mock-sign", help=f"Sign using an INSECURE test-only mock key ({MOCK_ALG})")
    p_msg.add_argument("arbiv")
    p_msg.add_argument("key_file")
    p_msg.add_argument("--msg-text", help="Optional UTF-8 signer message")
    p_msg.add_argument("--msg-hex", help="Optional hex-encoded signer message")
    p_msg.add_argument("-o", "--output", required=True)
    p_msg.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    _add_core_args(p_msg)
    p_msg.set_defaults(fn=cmd_mock_sign)

    p_bl = sub.add_parser("blind-leaf", help="Print the 32-byte sig_leaf hex from a signature JSON")
    p_bl.add_argument("sig_json")
    p_bl.set_defaults(fn=cmd_blind_leaf)

    p_bd = sub.add_parser("build", help="Build a Layer 2 MMR bundle and embed it into a .arbiv wrapper")
    p_bd.add_argument("arbiv")
    p_bd.add_argument("--sig", action="append", help="Disclosed signature JSON file (repeatable)")
    p_bd.add_argument("--blind-leaf", action="append", help="Opaque 32-byte commitment leaf hex (repeatable)")
    p_bd.add_argument("--witness", action="append", help="External PoE witness hint string (repeatable)")
    p_bd.add_argument("--compact", action="store_true", help="Omit full leaves array and store O(log m) siblings proofs")
    p_bd.add_argument("--add-bundle", action="store_true", help="Append as a new bundle instead of replacing existing")
    p_bd.add_argument("--replace", action="store_true",
                      help="Allow replacing an existing witnessed bundle array without --add-bundle")
    p_bd.add_argument("--allow-insecure-mock", action="store_true", help="Verify mock-insecure-hmac-sha256 entries")
    p_bd.add_argument("-o", "--output", required=True)
    p_bd.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    _add_core_args(p_bd)
    p_bd.set_defaults(fn=cmd_build)

    p_ap = sub.add_parser("append", help="Append new signatures or opaque leaves to an existing bundle MMR")
    p_ap.add_argument("arbiv")
    p_ap.add_argument("--sig", action="append", help="Disclosed signature JSON file (repeatable)")
    p_ap.add_argument("--blind-leaf", action="append", help="Opaque 32-byte commitment leaf hex (repeatable)")
    p_ap.add_argument("--witness", action="append", help="External PoE witness hint string for updated root")
    p_ap.add_argument("--bundle-index", type=int, default=-1, help="Target bundle index (default: last)")
    p_ap.add_argument("--compact", action="store_true", help="Store O(log m) siblings proofs without full leaves")
    p_ap.add_argument("--keep-snapshot", action="store_true", help="Keep prior snapshot and append extended bundle")
    p_ap.add_argument("--replace", action="store_true",
                      help="Allow overwriting an existing witnessed snapshot in place without --keep-snapshot")
    p_ap.add_argument("--allow-insecure-mock", action="store_true", help="Verify mock-insecure-hmac-sha256 entries")
    p_ap.add_argument("-o", "--output", required=True)
    p_ap.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    _add_core_args(p_ap)
    p_ap.set_defaults(fn=cmd_append)

    p_wt = sub.add_parser("witness", help="Attach Layer 3 witness hint string(s) to an existing bundle")
    p_wt.add_argument("arbiv")
    p_wt.add_argument("--ref", action="append", required=True, help="External witness hint string (repeatable)")
    p_wt.add_argument("--bundle-index", type=int, default=-1)
    p_wt.add_argument("-o", "--output", required=True)
    p_wt.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    _add_core_args(p_wt)
    p_wt.set_defaults(fn=cmd_witness)

    p_poe = sub.add_parser("poe", help="Print Layer 3 PoE commitment (64-byte) and digest (32-byte)")
    p_poe.add_argument("arbiv")
    p_poe.add_argument("--bundle-index", type=int, default=-1)
    _add_core_args(p_poe)
    p_poe.set_defaults(fn=cmd_poe)

    p_ins = sub.add_parser("inspect", help="Validate and inspect attestation bundles in a .arbiv wrapper")
    p_ins.add_argument("arbiv")
    p_ins.add_argument("--allow-insecure-mock", action="store_true", help="Verify mock-insecure-hmac-sha256 entries")
    _add_core_args(p_ins)
    p_ins.set_defaults(fn=cmd_inspect)

    p_ver = sub.add_parser("verify", help="Verify attestation bundle, trust policy, claim filters, and PoE")
    p_ver.add_argument("arbiv")
    p_ver.add_argument("--bundle-index", type=int, default=-1)
    p_ver.add_argument("--expect-manifest-id", help="Expected manifest_id (64 lowercase hex chars)")
    p_ver.add_argument("--enable-profile", action="append",
                       help="Enable ONLY the specified cryptographic profile(s) for reproducible verification (repeatable; exits 3 if missing)")
    p_ver.add_argument("--require-profile", action="append",
                       help="Require cryptographic backend availability for profile (repeatable; exits 3 if missing)")
    p_ver.add_argument("--trust-key", action="append", help="Trusted key as ALG:PUBKEY_HEX (repeatable)")
    p_ver.add_argument("--min-quorum", type=int, help="Minimum distinct trusted keys matching claim policy")
    p_ver.add_argument("--require-msg-text", help="Require exact UTF-8 signer_msg for trusted endorsements")
    p_ver.add_argument("--require-msg-prefix", help="Require UTF-8 signer_msg prefix for trusted endorsements")
    p_ver.add_argument("--require-msg-hex", help="Require exact hex signer_msg for trusted endorsements")
    p_ver.add_argument("--allow-any-msg", action="store_true",
                       help="Explicitly count trusted keys regardless of signer_msg (signer presence only)")
    p_ver.add_argument("--require-witness-hint", action="append",
                       help="Require matching substring in unverified witness hint list (repeatable)")
    p_ver.add_argument("--expect-poe", help="Expected 64-byte poe_commitment or 32-byte poe_digest (hex)")
    p_ver.add_argument("--allow-insecure-mock", action="store_true",
                       help="Explicitly allow INSECURE test-only mock-insecure-hmac-sha256 verification/trust")
    _add_core_args(p_ver)
    p_ver.set_defaults(fn=cmd_verify)

    p_ca = sub.add_parser("check-append", help="Verify append-only MMR continuity between two snapshots")
    p_ca.add_argument("old_arbiv")
    p_ca.add_argument("new_arbiv")
    p_ca.add_argument("--old-index", type=int, default=-1, help="Old snapshot bundle index (default: last)")
    p_ca.add_argument("--new-index", type=int, default=-1)
    p_ca.add_argument("--tail-leaf", action="append",
                      help="Appended 32-byte leaf hex (required when new bundle omits leaves; repeatable)")
    _add_core_args(p_ca)
    p_ca.set_defaults(fn=cmd_check_append)

    p_st = sub.add_parser("selftest", help="Verify canonical vectors and run end-to-end round-trip tests")
    p_st.add_argument("vectors", nargs="?")
    p_st.add_argument("--arbiv-repo", help="Explicit path to arbiv repository for Layer 1 validation")
    p_st.set_defaults(fn=cmd_selftest)

    args = ap.parse_args()
    try:
        rc = args.fn(args)
        sys.exit(rc if isinstance(rc, int) else EXIT_OK)
    except AttestLimitError as exc:
        print(f"incomplete: {exc}", file=sys.stderr)
        sys.exit(EXIT_INCOMPLETE)
    except (AttestError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERR)


if __name__ == "__main__":
    main()
