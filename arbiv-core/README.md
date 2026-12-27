# Arbiv: A Content-Addressed Archival Format

**Arbiv** (*arbor* + *archive*) is an open, content-addressed archival format for describing, verifying, and preserving file collections of any size.

It gives identical files a common cryptographic identity across independently organized collections, allowing archives to be compared, reorganized, combined, and reconstructed from existing copies without requiring a common storage layout or distribution network.

An `.arbiv` file is a manifest wrapper, not a container for archived file payloads; file bytes may reside on local storage, offline media, institutional mirrors, existing BitTorrent swarms, or any other distribution system.

**Arbiv standardizes the identity and verification of information, not the infrastructure responsible for keeping it alive.**

Arbiv is useful without a network connection. It requires no server, registry, account, blockchain, or particular software implementation. Companion specifications and applications may provide stateless proof and collection queries (`arbiv-query`), publisher attestations and historical witnessing (`arbiv-attest`), BitTorrent collection interoperability (`arbiv-bt`), local SQLite inventory and verified recovery (`arbiv-index`), and application-specific metadata without changing the underlying archive identities.

See [FEATURES.md](FEATURES.md) for technical capabilities, comparisons, tradeoffs, and trust boundaries, and [MMR.md](MMR.md) for the shared Merkle Mountain Range architecture and parallel evaluation model (and [VISION.md](../VISION.md) and [MANIFESTO.md](../MANIFESTO.md) in the top-level repository for the long-term vision and philosophy).

## Identity Model

| Modification | file_root | content_root | struct_root | log_root | manifest_id |
| --- | --- | --- | --- | --- | --- |
| Rename a file or directory | Same | Same | Same | Same | Changes |
| Change advisory metadata or `parents` | Same | Same | Same | Same | Changes |
| Shard an equivalent `"set"` archive via `mounts` | Same | Same | Same | N/A | Changes |
| Duplicate an existing file at another path | Same | Same | May change | Changes (log) | Changes |
| Reorganize folder nesting | Same | Same | May change | Same | Changes |
| Tombstone one duplicate copy in `"log"` mode | Same | Same | May change | Changes | Changes |
| Add a novel file | New root | Changes | Changes | Changes | Changes |

*Note:* The `"log"` column describes logical transformations of an existing log that preserve existing operation slots unless an operation is explicitly appended. Independently creating a fresh `"log"` manifest from a filesystem snapshot (`create --mode log`) assigns initial Add slots in sorted path order, so renaming paths before initial log creation can change `log_root`.

## Key Properties

- **Single 16 KiB reusable leaf size:** Each 16 KiB block's plain SHA-256 digest is reusable across compatible systems and wrapped into Arbiv's binary Merkle tree; larger chunks are higher nodes in the same tree, with no archive-wide `piece length` splitting collections.
- **No phantom padding:** Base Merkle Mountain Range (MMR) with RFC 9162-style right-to-left peak bagging and strict domain separation (SHA-256).
- **Decoupled roots (full 32-byte digests):**
  - `file_root` — file bytes and length
  - `content_root` — unordered, deduplicated set of live files
  - `struct_root` — filename-free recursive set of files and substructures (composes natively across mounted manifest shards)
  - `log_root` — append-verifiable MMR history (adds and slot tombstones) for living archives
  - `manifest_id` — deterministic CBOR manifest (authenticated 77–147 byte header committing to collection roots and a Scope `5` Merkle-verifiable `body_root` over paths, mounts, lineage parents, and metadata)
- **Composable manifest sharding:** Parent `"set"` manifests can mount child manifests at leaf subtree paths while preserving exact `struct_root` equivalence with flat manifests and addressing shards via Scope `1` `manifest_id`s.
- **Transport-independent addressing:** Five independent address scopes (`manifest_id`, `log_root`, `dir_root`/`struct_root`, `content_root`, `file_root`) and compact `arbiv:?` URIs (hex or 52-char base32) work identically for local indexing, cold storage, BitTorrent cross-seeding, HTTP mirrors, or native P2P.
- **Offline-first and zero kitchen sink:** Requires only SHA-256, deterministic CBOR, and file I/O—no sockets, no TLS, no mandatory piece layers, no bencoding, and no built-in token layer.

## Repository Contents

This repository contains the frozen, self-contained Arbiv Core specification, reference CLI, and canonical test vectors:

- `CORE.md` — Arbiv Core Specification v1.0.0 (cryptographic roots, MMR proofs, deterministic CBOR manifests with `mounts` and `parents`, `.arbiv` wrappers, address scopes, and URIs).
- `reference/arbiv.py` — Minimal standard-library-only offline Python 3.8+ reference CLI (`hash`, `create`, `inspect`, `verify`, `append`, `delete`, `selftest`).
- `test/core_vectors.json` — Canonical core test vectors (empty roots, `file_root` / `verify_mmr_proof` for `n = 1, 2, 3, 11`, `hash_cache`, canonical CBOR `set` / `log` / sharded / `attrs` manifests, `.arbiv` wrapper, `arbiv:?` URIs, mount equivalence, scope `2`/`4` proofs, `struct_root` deduplication and nesting, and a `uint64` boundary proof; integers exceeding the IEEE-754 exact range are encoded as decimal strings).
- `test/VECTORS.md` — Blind schema and input specification for `test/core_vectors.json` (contains no expected digests; enables clean-room verifiers and independent vector generators).
- `test/gen_vectors.py` — Zero-dependency Python 3 generator and self-checker for `test/core_vectors.json`.
- `FEATURES.md` — Non-normative technical feature overview, comparison, trust model, and non-goals.
- `MMR.md` — Non-normative guide to Arbiv's base MMR construction, optimality bounds, and parallel subtree evaluation.
- `LICENSE` — MIT No Attribution (`MIT-0`).

## Reproducing Test Vectors & Offline Reference CLI

Requires Python 3.8+ (standard library only):

```bash
python3 test/gen_vectors.py          # regenerate test/core_vectors.json
python3 test/gen_vectors.py --check  # verify committed core_vectors.json matches
python3 reference/arbiv.py selftest  # check reference CLI against core vectors and round-trip tests
```

Basic offline CLI usage:

```bash
python3 reference/arbiv.py hash path/to/file.bin
python3 reference/arbiv.py create ./collection -o collection.arbiv
python3 reference/arbiv.py inspect collection.arbiv
python3 reference/arbiv.py verify collection.arbiv ./collection

# Sharded archives (mounts + optional offline bundling of child manifests)
python3 reference/arbiv.py create ./library/books -o books.arbiv
python3 reference/arbiv.py create ./library --mount books=books.arbiv --bundle-mounts -o library.arbiv
python3 reference/arbiv.py verify library.arbiv ./library --expect-manifest-id <manifest_id>

# Append-verifiable living archives (updates metadata only; does not modify payload files)
python3 reference/arbiv.py create ./collection --mode log --include-content-root -o snap-1.arbiv
python3 reference/arbiv.py append snap-1.arbiv new.bin --as new.bin -o snap-2.arbiv
python3 reference/arbiv.py delete snap-2.arbiv 0 -o snap-3.arbiv
```

`create` rejects symlinks, junctions, and detected reparse points by default (pass `--skip-symlinks` to omit and report them, except where a mount path conflicts). `verify` establishes per-entry payload and directory correspondence for declared live files, empty directories, and resolved mounts without modifying the verified directory (additional local files are permitted; application-defined attributes, physical removal of tombstoned files, and OS-level case/Unicode-normalization occurrence aliasing are not enforced by read-only `verify`—whereas `arbiv-index reconstruct` probes destination aliasing before materializing). Exit codes: `0` verified, `1` verification failure or error, `2` CLI usage error, `3` incomplete (unresolved mounts or local resource limit reached). The reference CLI is an illustrative offline tool rather than a hardened extraction utility; non-POSIX platforms may require additional native confinement checks.

## Status

Arbiv **v1.0.0** is a frozen, independently implementable archival specification published as a permanent reference artifact under MIT-0. No ongoing maintenance, central service, official daemon, or governance body is required or promised. Anyone may implement, mirror, archive, or extend Arbiv without permission; implementations claiming compatibility with v1 must preserve the identifier computations, canonical serialization, and format semantics defined here. `CORE.md` is normative; the reference implementation and test vectors are informative interoperability aids (in any disagreement, `CORE.md` takes precedence).

## License

All specifications, documentation, test vectors, and code in this repository are licensed under [MIT-0](LICENSE).
