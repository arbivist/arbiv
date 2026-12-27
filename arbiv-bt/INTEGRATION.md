# Integrating Arbiv With BitTorrent Clients

*Non-normative implementation guide for BitTorrent client developers, indexers, and archival tooling built on `arbiv-core` v1.0.0 and `arbiv-bt` (`BT-BRIDGE.md`).*

Arbiv does not replace BitTorrent's swarm, tracker, DHT, piece-scheduling, or choking machinery. Instead, it gives BitTorrent clients an **independent, permanent identity and verification layer** (`file_root`, `dir_root`/`struct_root`, `content_root`, `manifest_id`) that outlives individual `.torrent` layouts—making existing BitTorrent swarms reusable as byte sources across renamed, reorganized, or rescued collections without modifying existing peers.

## 1. Why Integrate? Immediate Value Without Network Upgrades

A BitTorrent client can deliver immediate user value even if **zero** remote peers know Arbiv exists:

- **Automatic cross-seeding & duplicate recognition:** Match a newly added torrent against files already held on disk—even when renamed or kept in a different directory layout—using Scope 5 `file_root` and Scope 3 `dir_root` (generalizing BEP 38 without torrent-specific hints).
- **No duplicate payload hashing for BitTorrent v2:** Arbiv's primitive 16 KiB SHA-256 block digests (`SHA256(D[i])`) are byte-for-byte identical to BEP 52 block hashes. Clients can reuse those digests directly, requiring only Arbiv's additional fixed-size tagged-leaf, internal-node, bagging, and root commitment hashes ($2n$ small SHA-256 calls for an $n$-block file) without a second payload read.
- **Cross-swarm recovery of incomplete torrents:** When Torrent A lacks a complete seeder, individual missing files (or damaged 16 KiB regions) can be sourced from Torrent B, an HTTP mirror, or a local backup and authenticated locally against `file_root`.
- **Offline archival publishing:** Any verified torrent holding can be described by a compact `.arbiv` manifest (with optional `"arbiv.bt.v1"` source mappings) that remains verifiable after trackers or swarms vanish.

## 2. Computing Arbiv Roots During Ordinary Torrent Verification

When a client hashes payload files during torrent creation, force-recheck, or piece completion:

1. Stream each regular non-empty file sequentially in 16 KiB (`16384`-byte) blocks `D[0] .. D[n - 1]` (exact final block bytes, no data padding).
2. Compute the plain SHA-256 primitive digest once per block: `b[i] = SHA256(D[i])`.
3. Feed `b[i]` simultaneously to:
   - The BEP 52 Merkle stack (`O(log n)` RAM) to verify `piece layers` and `pieces root`.
   - The Arbiv file MMR accumulator (`CORE.md` §2.2, `O(log n)` RAM) via `l[i] = SHA256(0x00 || b[i])`.
4. For v1 or hybrid torrents, feed the same raw chunk bytes into the streaming SHA-1 piece verifier (emitting `0x00` bytes across BEP 47 pad files).

Sequential accumulation applies directly during ordered scans, torrent creation, offline import, and full rechecks (requiring no extra disk read pass and no full-file digest buffer). During an ordinary out-of-order BitTorrent download, clients may instead retain verified primitive digests indexed by file-relative block position, combine completed aligned power-of-two subtrees independently (`arbiv-core/MMR.md`), or defer final root computation until the file completes; logical block order must remain independent of network arrival order. For an empty file (`length == 0`), assign `EMPTY_FILE_ROOT` directly.

Conversely, an authenticated Arbiv layer-0 `hash_cache` plus exact file length contains all 16 KiB primitive SHA-256 digests needed to reconstruct BEP 52 `pieces root` and `piece layers` at any power-of-two piece length `>= 16384` without re-reading payload bytes.

## 3. Three Ways to Derive Arbiv Identities From `.torrent` Files

| Mode | Required Inputs | When Applicable | Assurance |
| --- | --- | --- | --- |
| **Payload import** | `.torrent` + local payload files | All v1, v2, and hybrid torrents | Verifies local bytes against torrent hashes and computes exact Arbiv roots |
| **Metainfo-only import** | `.torrent` alone | v2 / hybrid where `piece_length == 16384` or every non-empty file is `<= 16 KiB` | Derives exact Arbiv roots directly from BEP 52 16 KiB SHA-256 digests in metainfo (no payload bytes observed) |
| **Hash-assisted import** *(adapter pattern)* | `.torrent` + authenticated BEP 52 leaf hashes | Any v2 / hybrid torrent whose peers or metadata caches supply BEP 52 16 KiB leaf hashes | Feeds validated primitive digests directly into Core's `FileBlockDigestAccumulator` (~0.195% of payload size: ~2 GiB per TiB) without downloading payloads |

Never force one canonical `manifest_id` across all BitTorrent importers: conformant importers processing the same verified payload bytes and applying the torrent path projection of `BT-BRIDGE.md` §1 produce identical `file_root`, `content_root`, and `struct_root` values. Optional publication metadata such as `name` or `arbiv.bt.v1` executable `entry_attrs` may produce different `manifest_id`s without changing file, content, or structural identities; deliberately reorganizing the collection may additionally change `struct_root` while preserving `content_root` and individual `file_root`s.

## 4. Local Matching & Automatic Cross-Seeding

### Bootstrapping Target Identities

Automatic `file_root` matching requires known target Arbiv identities. Ordinary BitTorrent v1 metainfo alone does not generally establish individual `file_root`s, and larger-piece BitTorrent v2 metainfo may omit the required 16 KiB primitive digests:

| Available Target Information | Can Client Obtain Target `file_root`s Directly? |
| --- | --- |
| Validated `.arbiv` manifest | Yes |
| v1 `.torrent` alone | Generally no (requires accompanying `.arbiv`, external catalog, or local payload) |
| v2 / hybrid `.torrent` (`piece_length == 16384` or all files `<= 16 KiB`) | Yes (`--metainfo-only`) |
| v2 / hybrid `.torrent` with larger `piece_length` and files `> 16 KiB` | Requires accompanying `.arbiv`, external catalog, local payload, or authenticated BEP 52 leaf hashes |
| Independent verified identity mapping / future peer extension | Yes, subject to its verification evidence |

Where target `file_root`s are unavailable, conventional candidate matching and native BitTorrent piece verification remain available.

Maintain a local SQLite or embedded key-value index (modeled on `arbiv-index`) mapping:

- `file_root` → `(size, local_paths)`
- `dir_root` → `local_dir_paths`

When a user adds a new `.torrent` or `.arbiv`:

1. Obtain the target's `file_root`s (and optional `dir_root`s) from whichever authenticated source above is available.
2. Query the local index for exact `(file_root, length)` matches (and Scope 3 `dir_root` matches to surface intact renamed subcollections).
3. Materialize matched files into the torrent's storage path (via copy, hardlink on the same filesystem, or reflink/copy-on-write clone—remembering hardlinks share inodes and are unsuitable for mutable files).
4. **Always run native BitTorrent piece verification** on the materialized storage before advertising piece availability to the swarm.

## 5. Mapping Arbiv Leaf Ranges to 16 KiB `REQUEST`s

Given a valid `"arbiv.bt.v1"` source mapping (`BT-BRIDGE.md` §2–3) and a desired Arbiv leaf range `[leaf_index, leaf_index + leaf_count)`:

- **BitTorrent v2:** Each Arbiv 16 KiB leaf maps 1:1 to a single aligned BitTorrent `REQUEST(v2_piece_index + pos // piece_length, pos % piece_length, block_len)`. No neighbor-file bytes are fetched.
- **BitTorrent v1:** Map `[v1_offset + file_start, v1_offset + file_end)` onto 16 KiB-aligned blocks of each intersecting v1 piece, extract `[slice_start : slice_end]` locally, and discard adjacent-file bytes at unaligned boundaries. Each unaligned start or end boundary may overfetch fewer than 16 KiB (fewer than 32 KiB total per contiguous requested range); clients may coalesce adjacent leaf requests to avoid repeatedly fetching shared boundary blocks.
- Always validate `0 <= piece_index <= 2^32 - 1` and `0 <= begin <= 2^32 - 1` before emitting wire `REQUEST` messages (fail planning rather than wrapping).

## 6. Critical Separation: Arbiv Verification vs. BitTorrent Piece State

Keep two verification state machines strictly separate inside a client:

1. **Arbiv payload authentication:** Bytes received from any BitTorrent peer are **unverified relative to Arbiv** until their 16 KiB blocks (or enclosing aligned subtrees) authenticate against `file_root` (via local `hash_cache`, `arbiv-query` `HASH_*` proofs, or whole-file hashing).
2. **Native BitTorrent piece availability:** Possessing a complete Arbiv-verified file inside a multi-file **v1** torrent does **not** imply possessing a complete BitTorrent v1 piece if that piece is shared with neighboring files. A client must never set a piece bit in its BitTorrent `BITFIELD` / `HAVE` messages or serve `REQUEST`s for a piece until that full piece passes native BitTorrent SHA-1 / BEP 52 piece verification.

## 7. Private Torrents (BEP 27) & Metadata Isolation

- **Withhold by default:** Under this bridge profile, an absent `info["private"]` field or integer `0` is treated as public for metainfo import, while integer `1` (canonically) and any other non-zero integer are conservatively treated as private (non-integer values are rejected). Never embed `"arbiv.bt.v1"` source mappings or tracker URLs for a private torrent unless explicitly authorized by the user (with separate authorization for private sources vs. private tracker passkeys).
- **Treat `"private": true` as advisory only:** `"arbiv.bt.v1"` lives in the unauthenticated outer `.arbiv` wrapper. Presence of `"private": true` restricts public announcement; **absence** of `"private": true` never authorizes treating a torrent as public—clients must verify `info["private"]` directly from the original `.torrent` metainfo before touching public DHT, PEX, or trackers.
- **Local inventory privacy:** Because `file_root` and `dir_root` are universal digests, never expose a user's complete local index to remote peers; answer queries strictly for objects authorized for the active torrent/session.

## 8. Engine Integration Notes (e.g., `libtorrent-rasterbar`)

For an initial proof of concept in an engine such as `libtorrent-rasterbar`:

- **Session / torrent / peer plugins** (`plugin`, `torrent_plugin`, `peer_plugin`) are well suited for:
  - Observing completed/checked files and updating an external or sidecar Arbiv index.
  - Negotiating an optional BEP 10 extension and serving `arbiv-query` messages for authorized objects of the active torrent.
- **Storage remapping & cross-swarm byte recovery** (mapping one physical file across multiple torrent layouts or scheduling sub-piece 16 KiB boundary blocks across unrelated swarms) generally requires either a custom storage interface / pre-add hardlink-or-reflink staging step (cleanest first milestone) or deeper engine integration with the disk I/O and piece picker.

## 9. Roadmap & Post-Release Extension Intent

The inaugural release freezes the three Essential specifications (`arbiv-core`, `arbiv-query`, `arbiv-attest`) and the offline BitTorrent bridge profile (`arbiv-bt`) at **`v1.0.0`**.

### Completed Offline Interoperability Qualification (`arbiv-bt` `v1.0.0`)

1. Permanently retained external `.torrent` fixtures generated by `libtorrent-rasterbar` and `transmission-create` (`test/external_vectors.json`, verified offline with `test/qualify_external.py --check`).
2. Controlled loopback (`127.0.0.1`) 16 KiB block retrieval from an unmodified BitTorrent v1/v2/hybrid peer driven directly by `arbiv-bt plan` coordinates and authenticated against `file_root` (`test/qualify_external.py --check --loopback`).
3. Independent clean-room Rust verification over `arbiv-bt/test/bt_vectors.json` and `arbiv-bt/test/VECTORS.md`.

### Track 2 — Future Optional BEP 10 Extension & Narrow BEP (Post-Release)

**Future implementation opportunity:** Independent BitTorrent client developers and protocol implementers are encouraged to combine Arbiv Core, Arbiv Query, and the Arbiv BitTorrent Bridge in a **separate, additive optional BitTorrent extension** (drafted independently of `BT-BRIDGE.md`, and suitable for eventual submission as a focused BitTorrent Enhancement Proposal):

- **Scope:** Negotiate an optional BEP 10 extension, carry frozen `arbiv-query` v1 messages (`[uint32_be bt_len][0x14][negotiated_ext_id][QueryMessage]`, `QUERY.md` §4), exchange optional torrent-to-Arbiv publication bootstrap hints without altering torrent `info` dictionaries or infohashes, and enforce strict per-torrent authorization and BEP 27 private-torrent rules.
- **Explicit non-goals of the BEP:** Replacing BitTorrent's payload wire protocol, forcing one canonical `manifest_id` per torrent, defining global `file_root` DHT discovery, or mandating attestations or cross-swarm scheduling algorithms.
- **Fallback requirement:** Preserve ordinary BitTorrent operation with unmodified v1/v2/hybrid peers with graceful fallback whenever the optional extension is unsupported. No such extension is required for `arbiv-core`, `arbiv-query`, `arbiv-attest`, or `arbiv-bt` to remain complete or useful.

## License

This document is licensed under [MIT-0](LICENSE).
