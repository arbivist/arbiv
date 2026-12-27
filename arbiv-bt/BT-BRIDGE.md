# Arbiv BitTorrent Bridge Profile — v1.0.0

This companion specification defines how **Arbiv Core v1.0.0** applications interoperate with existing **BitTorrent v1, BitTorrent v2 (BEP 52), and hybrid** collections without modifying `arbiv-core/CORE.md` or requiring any changes to BitTorrent peers:

1. **Verified torrent indexing:** Importing v1, v2 (BEP 52), and hybrid `.torrent` files together with local payloads to verify BitTorrent hashes and compute Arbiv 16 KiB `file_root`s in a single streaming read pass, sharing plain SHA-256 block digests directly between BEP 52 and Arbiv.
2. **Legacy byte-source wrapper hints (`"arbiv.bt.v1"`):** Carrying unhashed BitTorrent source mappings inside `.arbiv` wrappers so Arbiv clients can locate and fetch matching bytes from existing BitTorrent swarms and verify them against `file_root`.
3. **16 KiB block request planning:** Mapping any Arbiv 16 KiB leaf range to 16 KiB-aligned BitTorrent `REQUEST(piece_index, begin, block_len)` calls.

Nothing in this document alters any Arbiv Layer 1 identifier (`file_root`, `content_root`, `struct_root`, `log_root`, or `manifest_id`). Core-only Arbiv readers ignore `"arbiv.bt.v1"` wrapper keys per `CORE.md` §3.3.

*Scope note:* This profile standardizes BitTorrent-to-Arbiv identity conversion, payload verification, `"arbiv.bt.v1"` source mappings, and 16 KiB block request planning. It does **not** mandate a single deterministic BitTorrent-to-Arbiv `manifest_id` producer profile (independent importers may include optional advisory `name` or application-defined executable attributes without affecting `file_root`, `content_root`, or `struct_root`). Note that `"arbiv.bt.v1"` has distinct context-dependent meanings: inside canonical manifest `entry_attrs`, it records optional occurrence metadata (such as executable flags) and contributes to `manifest_id`; inside the outer `.arbiv` wrapper, it carries mutable BitTorrent source mappings and never contributes to `manifest_id`.

## Conventions

- **Requirement terminology:** In normative provisions, "must", "must not", and "required" indicate mandatory requirements; "should" and "should not" indicate recommendations; and "may" and "optional" indicate permitted behavior, regardless of capitalization.
- All multi-byte integers in hash preimages are **unsigned big-endian**.
- Byte concatenation is denoted by `||`.
- `H(x) = SHA256(x)` for `hash_suite = 0x01`.
- Overflow-safe range checks (`a <= limit && b <= limit - a`) and ceiling division (`(L - 1) / B + 1`) follow `CORE.md`.
- Arbiv's leaf size is `B = 16384` bytes, matching the conventional BitTorrent request block size. Arbiv and BitTorrent v2 (BEP 52) additionally share the same plain SHA-256 primitive block digest `H(D[i])` over each exact 16 KiB block or shorter final block.
- **Version stability:** `"arbiv.bt.v1"` source mappings, supported payload identity derivation rules, and request-coordinate semantics are frozen in `v1.0.0`. Incompatible changes require a new bridge profile version and, where applicable, a new wrapper namespace. Subsequent transport extensions may reuse this profile without modifying Arbiv Core identifiers.

## 1. Torrent Metainfo & Payload Validation

Normative definitions shared across v1, v2, and hybrid torrents:

- **Torrent identifiers:** Let `info_bytes` be the exact contiguous bencoded byte representation of the `info` dictionary in the original `.torrent` metainfo document. For BitTorrent v1, `info_hash_v1 = SHA1(info_bytes)` (20 bytes). For BitTorrent v2, `info_hash_v2 = SHA256(info_bytes)` (32 bytes). Hybrid torrents derive both identifiers from the same `info_bytes`. Implementations must preserve the original encoded bytes or confirm byte-for-byte equivalence before computing these identifiers.
- **File coordinate assignment:** In BitTorrent v1, `v1_offset` is the sum of the declared byte lengths of all preceding stream entries in serialized order, including BEP 47 padding. In BitTorrent v2, `v2_piece_index` is the sum of the piece counts of all preceding files in depth-first raw-byte lexicographical `file tree` order, with each non-empty file contributing `(length - 1) / piece_length + 1` pieces; empty files have no addressable piece coordinate and consume `0` positions in the piece cursor.
- **Path projection:** Single-file v1 torrents contribute `info["name"]` as a single-segment path (`[info["name"]]`). Multi-file v1 torrents contribute their non-padding `path` segment arrays relative to the torrent root without prepending `info["name"]`. BitTorrent v2 torrents contribute the non-empty path segments of their `file tree` relative to its root without prepending `info["name"]`. No synthetic enclosing directory is introduced from the advisory torrent display name.

### 1.1 BitTorrent v1

- `info` must contain either `length` (single-file) or `files` (multi-file), never both, and bencoded dictionaries must have strictly ascending raw-byte keys.
- `info["pieces"]` must be a byte string whose length equals `20 * ceil(total_v1_length / piece_length)` (`0` bytes when `total_v1_length == 0`).
- Multi-file torrents must not contain duplicate non-pad relative paths, and non-pad paths must satisfy Arbiv path segment and prefix-disjointness rules (`CORE.md` §3.1).
- When present, BEP 47 `attr` must be a bencoded byte string (non-byte-string `attr` values are rejected). Multi-file BEP 47 pad files (`attr` containing `"p"`) contribute zero-valued (`0x00`) bytes of their declared length to the v1 piece stream and are excluded from the Arbiv archive inventory; single-file v1 torrents declaring `"p"` are rejected. BEP 47 symlinks (`attr` containing `"l"`) are rejected because Arbiv Core does not model symlinks as regular files.

### 1.2 BitTorrent v2 (BEP 52)

- `info["meta version"] == 2`, `info["file tree"]` is present, and `piece_length` is a power of 2 `>= 16384`. Ambiguous or incomplete v2 metadata (such as `meta version` != 2, or `file tree` without `meta version == 2`) must be rejected rather than silently treated as v1.
- `file tree` is a regular-file path projection: non-root `file tree` directory dictionaries must be non-empty (empty directory nodes without file descendants are rejected), and any node containing the `""` file-entry key must not contain sibling keys.
- Non-empty files carry a 32-byte `pieces root` computed over 16 KiB SHA-256 block hashes padded with `0^32` (`32` zero bytes) to the next power of 2 (short final blocks are hashed over their exact bytes without data padding). Empty files (`length == 0`) omit `pieces root`.
- Top-level `piece layers` must be a bencoded dictionary whose key set equals the exact set of distinct 32-byte `pieces root`s of files with `length > piece_length` (no missing or surplus keys). Each entry must contain `ceil(length / piece_length) * 32` bytes of piece-layer hashes, and folding those piece hashes using the height-`k` zero-subtree pad (`pad[0] = 0^32`, `pad[h] = SHA256(pad[h-1] || pad[h-1])`, where `2^k = piece_length / 16384`) must equal `pieces root`.
- When present on a `file tree` file entry, BEP 47 `attr` must be a bencoded byte string; BEP 47 pad (`"p"`) and symlink (`"l"`) attributes are rejected inside `file tree`.
- Streaming verifiers should compute SHA-256 once per 16 KiB payload block, feed the resulting primitive digest to both the BEP 52 and Arbiv `O(log n)` Merkle stacks, and avoid buffering all block hashes for a file. When every non-empty file in a v2 or hybrid `.torrent` has `length <= 16384` (where `pieces root` equals `SHA256(file)`) or `piece_length == 16384` (where `piece layers` directly contains every 16 KiB primitive digest), exact Arbiv `file_root`s can be derived offline from the `.torrent` metainfo alone without payload files; for larger files with `piece_length > 16384`, payloads or an external 16 KiB block-digest inventory are required.

### 1.3 Hybrid Torrents (v1 + v2)

A valid hybrid torrent must satisfy both §1.1 and §1.2 and preserve BEP 52 hybrid layout consistency:

- The projected non-padding v1 file list (for multi-file torrents, the non-padding `files` entries in serialized order; for single-file torrents, the single projected entry `[info["name"]]` with `info["length"]` and `v1_offset = 0`) must match the v2 `file tree` in exact file count, depth-first bytewise lexicographical path order, projected paths, and byte lengths.
- Every non-empty file must align on its exact v2 piece boundary in the v1 stream (`v1_offset == v2_piece_index * piece_length`), using BEP 47 pad files between non-aligned files.
- `total_v1_length` must not exceed the padded piece span of the v2 `file tree`.
- Advisory BEP 47 executable attributes (`attr` containing `"x"`) do not affect Core roots or hybrid layout validity; importers combine executable bits from either the v1 `files` entry or the v2 `file tree` entry.

### 1.4 Filesystem Confinement & Private Torrents (BEP 27)

- Local payload indexing must enforce `CORE.md` §3.1 confinement: reject symlinks, junctions, Windows reparse points, path traversal, and unsafe OS-reserved segments.
- **Private torrents (BEP 27):** When present, `info["private"]` must be a bencoded integer (`0` indicates public; any non-zero integer, canonically `1`, is treated as private; non-integer values are rejected).
  - Creating a local Core content inventory for a private torrent does not grant permission to publish its private swarm membership or tracker URLs.
  - Tools **must not** embed `"arbiv.bt.v1"` source mappings for a private torrent by default; exporting a private `BtSource` requires explicit user authorization separate from tracker export.
  - Tracker URLs may contain account-specific passkeys and **must never** be exported into `"arbiv.bt.v1"` or wrapper `"trackers"` by default. Tracker export must be explicitly opt-in for public torrents and refused for private torrents unless explicitly authorized by the user.
  - When a private `BtSource` is explicitly exported, encoders must set `"private": true` as an advisory restrictive distribution-policy hint. However, `"arbiv.bt.v1"` is an unauthenticated wrapper hint: the absence of `"private": true` **does not** establish that a torrent is public. Downstream BitTorrent networking implementations **must** establish applicable private-torrent policy independently from the original `.torrent` metainfo before announcing on public DHT, PEX, or trackers.

### 1.5 Compatibility & Requirement Boundaries

This profile targets a well-defined, strictly validated subset of BitTorrent v1, v2 (BEP 52), and hybrid metainfo rather than attempting to accept every non-conformant historical torrent accepted by permissive clients. Implementers should distinguish three requirement layers:

| Requirement | Layer | Notes |
| --- | --- | --- |
| Strict bencode dict ordering, exact raw `info` hashing, v1 SHA-1 pieces | BitTorrent interoperability | Required to reproduce canonical `info_hash_v1` / `info_hash_v2` |
| BEP 52 `file tree` traversal, `piece layers` folding, hybrid piece alignment | BitTorrent interoperability | Required for v2 / hybrid payload and metainfo-only conversion |
| BEP 27 `private` flag detection & BEP 47 pad/symlink handling | BitTorrent interoperability | Prevents policy leaks and handles v1/hybrid alignment pads |
| Core-disjoint paths, no symlinks as regular files, exact `piece layers` key set | Bridge profile requirement | Ensures unambiguous Core manifest and `BtSource` representation |
| Conditional `BtSource` fields (`v1_*` iff `info_hash_v1`, `v2_*` iff `info_hash_v2`) | Bridge profile requirement | Prevents ambiguous or contradictory wrapper mappings |
| 32-bit `piece_index` / `begin` wire bounds in `REQUEST` plans | BitTorrent wire compatibility | Overflowing ranges must fail planning rather than wrap |
| Caps on planned requests, pad synthesis, path depth, and bencode depth | Reference implementation policy | Local resource limits (e.g., `65,536` planned requests, `4 GiB` pad cap, depth `128`) |

### 1.6 Hash-Assisted Import (Optional Adapter Pattern)

Beyond payload import (§1.1–1.3) and metainfo-only conversion (§1.2, when every file is `<= 16 KiB` or `piece_length == 16384`), BitTorrent v2 clients that obtain authenticated 16 KiB BEP 52 leaf hashes externally (for example via BEP 52 peer hash requests) can compute exact Arbiv `file_root`s directly from those ordered 32-byte primitive SHA-256 digests (`CORE.md` §2.2) without downloading file payloads first. The exact file length, file-relative block ordering, and complete primitive digest inventory must be established from the applicable authenticated torrent metadata and verification evidence; BEP 52 zero-padding hashes, internal node hashes, and incomplete digest inventories must not be interpreted as complete Arbiv primitive block inventories. This adapter pattern does not imply that every BEP 52 peer will supply a complete leaf-hash inventory independently of payload transfer.

## 2. Wrapper Hint Schema (`"arbiv.bt.v1"`)

Unhashed BitTorrent source mappings travel inside a standard `.arbiv` wrapper (`CORE.md` §3.3) under the top-level text key `"arbiv.bt.v1"`:

```text
{
  "manifest": <bstr: exact Layer 1 manifest_bytes>,
  ...                                       // standard CORE.md §3.3 wrapper fields
  "arbiv.bt.v1": [                          // non-empty array of BtSource maps
    {
      "version": 1,                         // uint, must be 1
      "info_hash_v1": <bstr 20>,            // optional (present for v1 / hybrid)
      "info_hash_v2": <bstr 32>,            // optional (present for v2 / hybrid)
      "piece_length": <uint64>,             // > 0 (power of 2 >= 16384 if v2)
      "total_v1_length": <uint64>,          // optional (required when info_hash_v1 present)
      "private": true,                      // optional advisory BEP 27 hint (omit when false/public)
      "trackers": [ <tstr>, ... ],          // optional torrent-specific tracker URLs (opt-in)
      "files": {                            // map keyed by non-empty 32-byte file_root
        <file_root bstr (32)>: {
          "length": <uint64>,               // > 0
          "v1_offset": <uint64>,            // required when info_hash_v1 present
          "v2_piece_index": <uint64>,       // required when info_hash_v2 present
          "v2_pieces_root": <bstr 32>       // required when info_hash_v2 present
        }
      }
    }
  ]
}
```

Validation rules:

- `"arbiv.bt.v1"` is an unauthenticated wrapper extension; malformed `BtSource` entries **must be discarded independently** without invalidating the embedded Layer 1 manifest or other valid `BtSource` entries (`CORE.md` §3.3).
- No unknown keys are permitted inside a `BtSource` map or its per-file entry maps.
- Each `BtSource` map must have `version == 1`, at least one of `info_hash_v1` (20 bytes) or `info_hash_v2` (32 bytes), and `piece_length > 0`.
- If `"private"` is present, its value must be CBOR boolean `true` (omit `"private"` when false/public). As an unauthenticated hint, `"private": true` is strictly advisory and never affects Core identities; absence of `"private"` never authorizes treating a torrent as public without verifying the original `.torrent` metainfo.
- If `"trackers"` is present, it must be an array of non-empty UTF-8 text strings (encoders should omit empty `trackers`; decoders accept empty `trackers: []` and reject empty string elements `""`).
- `total_v1_length` and per-file `v1_offset` must be present **if and only if** `info_hash_v1` is present; when present, every file entry must satisfy `v1_offset <= total_v1_length` and `length <= total_v1_length - v1_offset`.
- Per-file `v2_piece_index` (`uint64`) and 32-byte `v2_pieces_root` must be present **if and only if** `info_hash_v2` is present; when `info_hash_v2` is present, `piece_length` must be a power of 2 `>= 16384`. (Per BEP 52, v2 DHT/tracker lookups use `info_hash_v2[0:20]`.)
- When both `info_hash_v1` and `info_hash_v2` are present (a hybrid `BtSource`), every entry in `files` must identify the same piece-aligned occurrence in both coordinate systems without integer overflow: `v1_offset % piece_length == 0` and `v1_offset / piece_length == v2_piece_index` (using unsigned integer division).
- `files` must be a CBOR map (an empty map `{}` is permitted when a torrent contains only empty files). Every key in `files` must be a 32-byte `bstr` not equal to `EMPTY_FILE_ROOT`, with `length > 0`. If that `file_root` appears as any Scope 5 byte-string identity in the embedded manifest or in any validated reachable bundled child manifest (`wrapper["manifests"]`)—a live file entry, a historical Add reconstructed from tombstones, or a manifest `body_root` with length `len(body_bytes)`—its `length` must match. Automatic `attach` matching targets archived file entries (live files and historical Adds) while still enforcing length consistency across all Scope 5 identities.
- **Duplicate file occurrences:** Because `files` is keyed by unique `file_root`, a torrent containing multiple identical non-empty files records one representative source location per `file_root` (importers should record the first encountered occurrence).
- **Verification boundary:** Bytes fetched from BitTorrent peers are **unverified** relative to Arbiv until their 16 KiB blocks or enclosing subtrees authenticate against `file_root` (`CORE.md` §2.2).

## 3. Mapping Arbiv Leaves to 16 KiB BitTorrent `REQUEST`s

Given a non-empty file of byte length `L` (`n = (L - 1) / 16384 + 1`) and a desired Arbiv leaf range `[leaf_index, leaf_index + leaf_count)` (`leaf_count >= 1`, `leaf_index < n`, `leaf_count <= n - leaf_index`):

```text
end_leaf   = leaf_index + leaf_count
file_start = leaf_index * 16384
file_end   = (end_leaf == n) ? L : end_leaf * 16384
```

(Using `(end_leaf == n) ? L : end_leaf * 16384` prevents `uint64` overflow when `L` approaches `2^64 - 1`.)

Every issued BitTorrent `REQUEST(piece_index, begin, block_len)` must fit BitTorrent's unsigned 32-bit wire integer fields (`0 <= piece_index <= 2^32 - 1`, `0 <= begin <= 2^32 - 1`, `1 <= block_len <= 16384`) and align to the 16 KiB (`16384`-byte) block grid within each piece (ranges whose computed `piece_index` or `begin` exceeds `2^32 - 1` must fail planning rather than wrap):

- **BitTorrent v2 (`v2_piece_index`, `piece_length`):**
  - Files are piece-aligned and `file_start` is a multiple of `16384` (1 aligned BitTorrent v2 block per Arbiv leaf).
  - For each byte offset `pos` stepping by `16384` from `file_start` to `file_end`:
    - `rel_piece = pos // piece_length`; require `v2_piece_index <= (2^32 - 1)` and `rel_piece <= (2^32 - 1) - v2_piece_index`, then `piece_index = v2_piece_index + rel_piece`
    - `begin = pos % piece_length`
    - `block_len = min(16384, L - pos, piece_length - begin)`
    - All returned bytes belong directly to `[file_start, file_end)` (`slice = [0, block_len)`).
- **BitTorrent v1 (`v1_offset`, `piece_length`, `total_v1_length`):**
  - Stream byte range is `[stream_start, stream_end) = [v1_offset + file_start, v1_offset + file_end)` (overflow-free because `file_end <= L <= total_v1_length - v1_offset`).
  - For each piece `p` from `stream_start // piece_length` through `(stream_end - 1) // piece_length`:
    - `piece_start = p * piece_length`
    - `piece_len = min(piece_length, total_v1_length - piece_start)`
    - `need_lo = (stream_start > piece_start) ? (stream_start - piece_start) : 0`
    - `need_hi = min(piece_len, stream_end - piece_start)`
    - For each 16 KiB block `blk` from `need_lo // 16384` through `(need_hi - 1) // 16384`:
      - `begin = blk * 16384`
      - `block_len = min(16384, piece_len - begin)`
      - `slice_start = (need_lo > begin) ? (need_lo - begin) : 0`
      - `slice_end = min(block_len, need_hi - begin)`
      - Extract `block[slice_start : slice_end]` and concatenate in order.
  - Because legacy v1 peers serve 16 KiB blocks, an Arbiv client holding authenticated leaf hashes avoids downloading entire neighboring files or full multi-megabyte v1 pieces, though the first and last 16 KiB boundary blocks of an unaligned file may include up to `< 16 KiB` of adjacent-file bytes that are sliced off and discarded locally.

**Hybrid request equivalence:** Although hybrid torrents align non-empty files to matching v1 and v2 piece coordinates, their underlying `REQUEST` lengths need not be identical. In particular, a v1 piece may continue into a BEP 47 pad file after the end of its regular-file payload (requiring a full 16 KiB block read sliced down locally), whereas the corresponding v2 file ends at its exact byte length. The required equivalence is the reconstructed file-relative byte sequence, not equality of the raw request lists.

Implementations generating request plans should enforce a practical bound on emitted requests per batch (or stream plans incrementally) when serving very large leaf ranges.

## 4. Status & Future BitTorrent Extension Intent (Non-Normative)

This specification is frozen at **`v1.0.0`** alongside the frozen Arbiv `v1.0.0` Essentials, qualified against permanently retained external `.torrent` fixtures produced by `libtorrent-rasterbar` and `transmission-create` (`test/external_vectors.json`), verified 16 KiB block retrieval against an unmodified BitTorrent v1/v2/hybrid peer over loopback (`127.0.0.1`), and independent clean-room Rust verification over `test/bt_vectors.json`.

`arbiv-bt` intentionally remains an offline identity-conversion and byte-source mapping standard requiring **no** changes to BitTorrent peers. Independent BitTorrent client developers and protocol implementers are encouraged to combine Arbiv Core, Arbiv Query, and the Arbiv BitTorrent Bridge in a **separate, additive optional BitTorrent extension** (and eventual narrow BitTorrent Enhancement Proposal, BEP) layered over BEP 10:

- Negotiating an optional extension message carrying frozen `arbiv-query` v1 messages (`HASH_*`, `MANIFEST_*`, `PROOF_*`, `LIST_*`) scoped strictly to objects authorized for the connected torrent.
- Exchanging optional torrent-to-Arbiv publication bootstrap hints without modifying torrent `info` dictionaries or infohashes.
- Preserving ordinary BitTorrent operation with unmodified v1/v2/hybrid peers, with graceful fallback whenever the optional extension is unsupported, while keeping global `file_root` discovery out of scope of the peer extension. No such extension is required for `arbiv-core`, `arbiv-query`, `arbiv-attest`, or `arbiv-bt` to remain complete and useful.

## License

This specification is licensed under [MIT-0](LICENSE).
