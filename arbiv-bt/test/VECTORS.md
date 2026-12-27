# Arbiv BT Bridge Test Vector Schema (`bt_vectors.json`)

*Non-normative schema and deterministic input specification for `test/bt_vectors.json`. Contains no expected digests or serialized CBOR bytes, allowing a clean-room implementation written solely from `BT-BRIDGE.md` and `arbiv-core/CORE.md` to verify `bt_vectors.json` blindly or independently generate a matching file.*

## Common Encoding Conventions

- `<hex20>`: 40-character lowercase hexadecimal string representing a 20-byte BitTorrent v1 SHA-1 `info_hash_v1`.
- `<hex32>`: 64-character lowercase hexadecimal string representing a 32-byte digest (`file_root`, `content_root`, `struct_root`, `manifest_id`, `info_hash_v2`, or BEP 52 `pieces root`).
- `<hex>`: even-length lowercase hexadecimal string representing raw bytes.
- All Arbiv hashes use `hash_suite = 1` (SHA-256) and `B = 16384` (`CORE.md`).
- Every torrent-backed fixture retains its exact bencoded `torrent_bytes_hex` and raw `info_bytes_hex` so implementations can either reproduce the fixture from the recipe below or directly ingest the preserved metainfo bytes.
- Because `.arbiv` wrappers require definite-length CBOR (`CORE.md` §3.3) rather than RFC 8949 Core Deterministic CBOR, independent encoders may emit different outer map key orders; validate `wrapper_bytes_hex` by decoding and checking canonical `manifest` bytes and semantic `"arbiv.bt.v1"` source contents (RFC 8949 Core Deterministic CBOR wrapper encoders additionally match `wrapper_bytes_hex` byte-for-byte).

### Common `Plan` and `BlockRequest` JSON Objects

Every request plan object in `bt_vectors.json` has shape:

```json
{
  "file_root": "<hex32>",
  "file_length": 0,
  "leaf_index": 0,
  "leaf_count": 0,
  "expected_bytes": 0,
  "info_hash_v1": "<hex20 (present iff v1/hybrid)>",
  "info_hash_v2": "<hex32 (present iff v2/hybrid)>",
  "private": true,
  "plans": {
    "v1": [
      {
        "piece_index": 0,
        "begin": 0,
        "block_len": 0,
        "slice_start": 0,
        "slice_end": 0
      }
    ],
    "v2": [ ]
  }
}
```

Omit `"private"` unless the `BtSource` sets `"private": true`, and include `"v1"` / `"v2"` inside `"plans"` if and only if the corresponding infohash is present.

## Top-Level JSON Object

```json
{
  "spec_version": "1.0.0",
  "hash_suite": 1,
  "wrapper_key": "arbiv.bt.v1",
  "hybrid_wrapper_example": { ... },
  "block_plans": [ ... ],
  "v1_unaligned_example": { ... },
  "v2_16k_metainfo_example": { ... },
  "private_source_example": { ... },
  "position_distinct_example": { ... },
  "large_offset_plans": { ... }
}
```

## 1. `hybrid_wrapper_example` & `block_plans`

JSON schema for `hybrid_wrapper_example`:

```json
{
  "torrent_bytes_hex": "<hex>",
  "info_bytes_hex": "<hex>",
  "info_hash_v1": "<hex20>",
  "info_hash_v2": "<hex32>",
  "manifest_id": "<hex32>",
  "content_root": "<hex32>",
  "struct_root": "<hex32>",
  "alpha_file_root": "<hex32>",
  "alpha_v2_pieces_root": "<hex32>",
  "big_file_root": "<hex32>",
  "big_v2_pieces_root": "<hex32>",
  "big_v2_piece_layer_hex": "<hex>",
  "wrapper_bytes_len": 0,
  "wrapper_bytes_hex": "<hex>"
}
```

`block_plans` is an array of 3 `Plan` objects for `big.bin`.

- **Payload files:**
  - `alpha.txt`: `"alpha"` (5 ASCII bytes).
  - `big.bin`: 70,000 bytes where byte `i` is `(i * 17 + 3) & 0xFF`.
- **Torrent metainfo (canonical sorted-key bencode):** Top-level keys `announce = "udp://tracker.example:6969"`, `info`, `piece layers = { big_v2_pieces_root: big_v2_piece_layer }`. Inside `info`: `file tree` (`alpha.txt`, `big.bin`), `files` (`alpha.txt`, 65,531-byte BEP 47 pad file at `[".pad", "65531"]` with `attr = "p"`, `big.bin`), `meta version = 2`, `name = "bt-bridge-vector"`, `piece length = 65536`, `pieces` (3 SHA-1 digests over `alpha || 0^65531 || big`).
- **Canonical manifest & wrapper:** `set` manifest (`mode = 0`, `name = "bt-bridge-vector"`, `content_root` included, no `entry_attrs`); outer wrapper `{"manifest": manifest_bytes, "arbiv.bt.v1": [bt_source]}` (no `trackers`, no `hash_cache`).
- **Retained metainfo fields:** `torrent_bytes_hex`, `info_bytes_hex`, `info_hash_v1`, `info_hash_v2`.
- **`block_plans`:** Three request plans for `big.bin`:
  1. `leaf_index = 0, leaf_count = 1` (`16384` bytes)
  2. `leaf_index = 0, leaf_count = 4` (`65536` bytes)
  3. `leaf_index = 4, leaf_count = 1` (`4464` bytes, final short leaf)
- In this piece-aligned hybrid fixture, `plans["v1"] == plans["v2"]` for all three plans.

## 2. `v1_unaligned_example`

Exercises pure BitTorrent v1 unaligned file offsets, cross-piece 16 KiB boundary slicing, BEP 47 executable attributes (`arbiv.bt.v1` `entry_attrs`), and empty files:

JSON schema:

```json
{
  "torrent_bytes_hex": "<hex>",
  "info_bytes_hex": "<hex>",
  "info_hash_v1": "<hex20>",
  "piece_length": 32768,
  "total_v1_length": 75000,
  "manifest_id": "<hex32>",
  "content_root": "<hex32>",
  "struct_root": "<hex32>",
  "wrapper_bytes_len": 0,
  "wrapper_bytes_hex": "<hex>",
  "block_plans": [ ]
}
```

- **Payload files:**
  - `small.bin`: 5,000 bytes of `0x53` (`b"S" * 5000`), `v1_offset = 0`.
  - `big.bin`: 70,000 bytes where byte `i` is `(i * 17 + 3) & 0xFF`, `v1_offset = 5000`, BEP 47 `attr = "x"`.
  - `empty.bin`: 0 bytes, `v1_offset = 75000` (present in manifest, omitted from `BtSource.files`).
- **Torrent metainfo:** Top-level `info` only (no `announce`): `files` in the order above (`small.bin`, `big.bin` with `attr = "x"`, `empty.bin`), `name = "v1-unaligned-vector"`, `piece length = 32768`, `pieces` (3 SHA-1 digests over `small || big`; `total_v1_length = 75000`, final piece `9464` bytes).
- **Canonical manifest & wrapper:** `set` manifest (`name = "v1-unaligned-vector"`, `content_root` included, `entry_attrs` recording `{"arbiv.bt.v1": {"executable": true}}` on `big.bin` only); outer wrapper `{"manifest": manifest_bytes, "arbiv.bt.v1": [bt_source]}` (no `hash_cache`).
- **`block_plans` for `big.bin`:**
  1. `leaf_index = 0, leaf_count = 1` (`16384` bytes): piece 0 block 0 `[5000:16384]` + piece 0 block 1 `[0:5000]`.
  2. `leaf_index = 1, leaf_count = 1` (`16384` bytes): piece 0 block 1 `[5000:16384]` + piece 1 block 0 `[0:5000]` (cross-piece boundary).
  3. `leaf_index = 4, leaf_count = 1` (`4464` bytes): piece 2 block 0 `[5000:9464]` (final short leaf inside final short piece).
  4. `leaf_index = 0, leaf_count = 5` (`70000` bytes): complete file reconstruction across all 3 pieces.
- Reconstructing bytes from the concatenated v1 stream `small.bin || big.bin` using each plan's `(piece_index, begin, block_len, slice_start, slice_end)` must match the exact target slice of `big.bin`.

## 3. `v2_16k_metainfo_example`

Exercises pure BitTorrent v2 (`piece length = 16384`), all 16 KiB leaf boundaries, payloadless `--metainfo-only` equivalence, `piece layers == layer-0 hash_cache` equivalence, and first-occurrence duplicate mapping:

JSON schema:

```json
{
  "torrent_bytes_hex": "<hex>",
  "info_bytes_hex": "<hex>",
  "info_hash_v2": "<hex32>",
  "piece_length": 16384,
  "manifest_id": "<hex32>",
  "content_root": "<hex32>",
  "struct_root": "<hex32>",
  "files": [
    {
      "name": "<string>",
      "length": 0,
      "file_root": "<hex32>",
      "v2_pieces_root": "<hex32 or null>",
      "v2_piece_index": 0
    }
  ],
  "wrapper_bytes_len": 0,
  "wrapper_bytes_hex": "<hex>",
  "g_32769_plan": { }
}
```

- **Payload files (sorted by path):**

| Filename | Length | Deterministic Bytes | `v2_piece_index` | In `piece layers`? |
| --- | ---: | --- | ---: | --- |
| `a_empty.bin` | 0 | `b""` | `null` | No |
| `b_one.bin` | 1 | `0x01` | 0 | No (`<= 16384`) |
| `c_16383.bin` | 16383 | `(i * 11 + 1) & 0xFF` | 1 | No (`<= 16384`) |
| `d_16384.bin` | 16384 | `(i * 13 + 2) & 0xFF` | 2 | No (`== 16384`) |
| `e_16385.bin` | 16385 | `(i * 19 + 5) & 0xFF` | 3 | Yes (2 hashes) |
| `f_32768.bin` | 32768 | `(i * 23 + 7) & 0xFF` | 5 | Yes (2 hashes) |
| `g_32769.bin` | 32769 | `(i * 29 + 11) & 0xFF` | 7 | Yes (3 hashes) |
| `h_dup_one.bin` | 1 | `0x01` (duplicate of `b_one.bin`) | 10 | No (`<= 16384`) |

- **Torrent metainfo:** Pure v2 torrent with top-level keys `info` and `piece layers` (no `announce`). Inside `info`: `file tree` with the 8 entries above, `meta version = 2`, `name = "v2-16k-boundaries"`, `piece length = 16384`.
- **Canonical manifest & wrapper:** `set` manifest (`name = "v2-16k-boundaries"`, `content_root` included, no `entry_attrs`); outer wrapper `{"manifest": manifest_bytes, "arbiv.bt.v1": [bt_source], "hash_cache": hash_cache_layer_0}` (6 non-empty layer-0 primitive `hash_cache` entries).
- **Checks:**
  - Payload import and `--metainfo-only` import (both with `cache_layer = 0`) must produce byte-for-byte identical `.arbiv` wrappers.
  - `BtSource.files` contains 6 unique non-empty `file_root`s; the duplicate `b_one.bin` / `h_dup_one.bin` `file_root` maps to `v2_piece_index = 0` (first occurrence in depth-first bytewise order).
  - For `e_16385.bin`, `f_32768.bin`, and `g_32769.bin`, the BEP 52 `piece layers` entry equals the Arbiv layer-0 `hash_cache` `hashes` byte-for-byte.
  - `g_32769_plan` plans leaves `[0, 3)` (`32769` bytes) across `v2_piece_index` `7, 8, 9`.

## 4. `private_source_example`

JSON schema (omits `manifest_id` because it reuses §1's canonical manifest):

```json
{
  "torrent_bytes_hex": "<hex>",
  "info_bytes_hex": "<hex>",
  "info_hash_v1": "<hex20>",
  "info_hash_v2": "<hex32>",
  "wrapper_bytes_len": 0,
  "wrapper_bytes_hex": "<hex>",
  "plan": { }
}
```

- **Torrent metainfo:** Same layout and `name = "bt-bridge-vector"` as §1 (`alpha.txt` + `big.bin`, `piece length = 65536`), adding `info["private"] = 1` and replacing `announce` with `"https://private.example/announce?passkey=SECRET"`.
- **Canonical manifest & wrapper:** Identical canonical manifest to §1 (`name = "bt-bridge-vector"`); outer wrapper `{"manifest": manifest_bytes, "arbiv.bt.v1": [priv_source]}` with `"private": true` and `"trackers"` omitted.
- **Checks:**
  - `plan` for `alpha.txt` (`leaf_index = 0, leaf_count = 1`, `5` bytes) carries `"private": true`, `"info_hash_v1"`, and `"info_hash_v2"`.

## 5. `position_distinct_example`

Exercises **position-distinct 16 KiB payload blocks** (every 16 KiB block has a distinct SHA-256 digest), nested directory path projection, and first-occurrence duplicate mapping across directories:

JSON schema:

```json
{
  "torrent_bytes_hex": "<hex>",
  "info_bytes_hex": "<hex>",
  "info_hash_v1": "<hex20>",
  "info_hash_v2": "<hex32>",
  "manifest_id": "<hex32>",
  "content_root": "<hex32>",
  "struct_root": "<hex32>",
  "file_root": "<hex32>",
  "v2_pieces_root": "<hex32>",
  "block_sha256_hex": [ "<hex32>" ],
  "wrapper_bytes_len": 0,
  "wrapper_bytes_hex": "<hex>",
  "block_plans": [ ]
}
```

- **Payload bytes (`pos_70k`):** 70,000 bytes where byte `i` is `(i * 17 + (i // 16384) * 31 + 3) & 0xFF` (5 distinct 16 KiB / 4,464-byte blocks).
- **Files (depth-first bytewise order):**
  - `dup/pos_70k_copy.bin`: `pos_70k` (`v1_offset = 0`, `v2_piece_index = 0`).
  - BEP 47 pad file `[".pad", "61072"]`: 61,072 zero bytes (`attr = "p"`, aligning the next file to `131072`).
  - `sub/pos_70k.bin`: `pos_70k` (`v1_offset = 131072`, `v2_piece_index = 2`).
- **Torrent metainfo:** Public hybrid torrent (no `announce`), `name = "position-distinct-vector"`, `piece length = 65536`, `piece layers = { pos_v2_pieces_root: pos_v2_piece_layer }` (1 shared key for both identical files).
- **Canonical manifest & wrapper:** `set` manifest (`name = "position-distinct-vector"`, `content_root` included, no `entry_attrs`); outer wrapper `{"manifest": manifest_bytes, "arbiv.bt.v1": [bt_source]}` where `BtSource.files[pos_file_root]` records the first occurrence (`v1_offset = 0`, `v2_piece_index = 0`).
- **`block_plans`:** Five singleton leaf plans (`leaf_index = 0..4, leaf_count = 1`), verifying each reconstructed block reproduces its distinct expected SHA-256 digest (`block_sha256_hex[leaf_index]`). Leaves `0..3` have identical `v1` and `v2` plans (`block_len = 16384`); leaf `4` exercises the hybrid BEP 47 pad boundary (`v1` requests `block_len = 16384` and slices `[0:4464]` before the pad bytes, while `v2` requests the exact `block_len = 4464` file tail).

## 6. `large_offset_plans` (Synthetic Coordinate Arithmetic Only)

Two **separate synthetic** `BtSource` fixtures (`v1_synthetic` and `v2_synthetic`) exercising independent 64-bit v1 offset and 32-bit wire-limit v2 piece-index planning arithmetic without requiring multi-gigabyte payloads (their identifiers and coordinates are synthetic test inputs, not physically realizable torrents):

JSON schema:

```json
{
  "v1_synthetic": {
    "info_hash_v1": "<hex20>",
    "piece_length": 1048576,
    "total_v1_length": 0,
    "file_root": "<hex32>",
    "file_length": 1050000,
    "v1_offset": 0,
    "plan": { }
  },
  "v2_synthetic": {
    "info_hash_v2": "<hex32>",
    "piece_length": 1048576,
    "file_root": "<hex32>",
    "file_length": 1050000,
    "v2_piece_index": 4294967294,
    "v2_pieces_root": "<hex32>",
    "plan": { }
  }
}
```

- **`v1_synthetic`:** `info_hash_v1 = SHA256("arbiv-bt-large-offset-v1")[0:20]`, `piece_length = 1048576` (1 MiB), `file_root = SHA256("arbiv-bt-large-offset-file")`, `file_length = 1050000` (`65` leaves), `v1_offset = 2^33 + 5000` (`8589939592`), `total_v1_length = v1_offset + file_length + 1000`. `plan` covers `leaf_index = 63, leaf_count = 2` (`17808` bytes), crossing piece boundary `8192 -> 8193`.
- **`v2_synthetic`:** `info_hash_v2 = SHA256("arbiv-bt-large-offset-v2")`, `piece_length = 1048576` (1 MiB), `file_root = SHA256("arbiv-bt-large-offset-file")`, `file_length = 1050000`, `v2_piece_index = 2^32 - 2` (`4294967294`), `v2_pieces_root = SHA256("arbiv-bt-large-offset-v2-root")`. `plan` covers `leaf_index = 63, leaf_count = 2` (`17808` bytes), crossing piece boundary `4294967294 -> 4294967295` (`2^32 - 1`).

## 7. Recommended Negative Conformance Checks

- Reject unsorted bencode dict keys, ambiguous v1 `info` with both `length` and `files`, `meta version != 2`, `file tree` without `meta version == 2`, missing or surplus `piece layers` keys, BEP 47 symlinks (`"l"`), single-file BEP 47 pad (`"p"`), and misordered or misaligned hybrid v1/v2 layouts.
- Reject `BtSource` with `"private": false` (or non-boolean), `total_v1_length` / `v1_offset` without `info_hash_v1`, `v2_piece_index` / `v2_pieces_root` without `info_hash_v2`, `EMPTY_FILE_ROOT` keys, or unknown keys.
- Reject `plan` requests whose `v1` or `v2` `piece_index` exceeds `2^32 - 1` (e.g., setting `v2_piece_index = 4294967295` in `v2_synthetic` for leaf `64`, or `v1_offset = 2^32 * 1048576` in `v1_synthetic` for leaf `0`).
- Discard malformed `BtSource` entries independently without invalidating the Layer 1 manifest or sibling valid sources.

## 8. Permanently Retained External Producer Corpus (`external_vectors.json`)

Alongside the synthetic deterministic fixtures in `bt_vectors.json`, `test/external_vectors.json` permanently retains 9 `.torrent` fixtures generated by independent external BitTorrent implementations (`libtorrent-rasterbar` and `transmission-create`) covering v1 single-file, v1 unaligned multi-file, v2 (64 KiB and 16 KiB metainfo-only), hybrid (with BEP 47 padding), position-distinct 5-block hybrid with cross-directory duplicate files, and BEP 27 private torrents. Verify offline with `python3 arbiv-bt/test/qualify_external.py --check` (stdlib only) and optionally against an unmodified loopback `libtorrent` peer with `--loopback`.

## License

This document is licensed under [MIT-0](LICENSE).
