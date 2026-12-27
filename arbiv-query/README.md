# Arbiv Query (`arbiv-query`)

Minimal, stateless, transport-neutral binary request/response operations for querying and independently verifying **Arbiv Core v1.0.0** cryptographic structures (`file_root` Merkle proofs, canonical `manifest_bytes`, and `log_root` / `dir_root` / `content_root` collection proofs, slices, and authenticated pages).

`arbiv-query` deliberately does **not** define a peer-to-peer transport, connection handshake, encryption layer, peer discovery mechanism, choking policy, or file-byte transfer protocol. Instead, it provides one common binary query algebra (`QUERY.md`) that can be carried over HTTP mirrors, BitTorrent BEP 10 extensions, local IPC, offline proof files, or any future distribution protocol.

*(Origin note: The four query operation families were extracted and generalized from the Meta/Hash layer of the archived experimental `arbiv-p2p` wire design.)*

## Four Operation Families

| Family | Request | Data | Reject | Purpose |
| --- | --- | --- | --- | --- |
| File Merkle proofs | `0x10` `HASH_REQ` | `0x11` `HASH_DATA` | `0x12` `HASH_REJECT` | File length, `O(log n)` peak bootstrap, and aligned power-of-two subtree proofs |
| Canonical manifests | `0x20` `MANIFEST_REQ` | `0x21` `MANIFEST_DATA` | `0x22` `MANIFEST_REJECT` | Chunked retrieval (`<= 64 KiB`) of canonical `manifest_bytes` by `manifest_id` |
| Collection proofs | `0x30` `PROOF_REQ` | `0x31` `PROOF_DATA` | `0x32` `PROOF_REJECT` | Peak bootstrap, membership, or log-tombstone proofs for scopes `2` (`log_root`), `3` (`dir_root`/`struct_root`), and `4` (`content_root`) |
| Collection lists | `0x40` `LIST_REQ` | `0x41` `LIST_DATA` | `0x42` `LIST_REJECT` | Index-range enumeration and aligned power-of-two authenticated pages (`1..512` entries) for scopes `2`, `3`, and `4` |

## Repository Contents

- `QUERY.md` — Arbiv Query Specification (`v1.0.0`, frozen).
- `reference/arbiv_query.py` — Zero-dependency Python 3.8+ codec, offline provider/responder, cryptographic response verifier, and CLI (`request`, `respond`, `verify`, `inspect`, `selftest`).
- `test/query_vectors.json` — Canonical query message vectors derived from frozen `arbiv-core/test/core_vectors.json`.
- `test/VECTORS.md` — Blind schema and deterministic input specification for `test/query_vectors.json` (contains no expected wire bytes; enables clean-room verifiers and generators).
- `test/gen_vectors.py` — Zero-dependency generator and `--check` verifier for `test/query_vectors.json`.
- `LICENSE` — MIT No Attribution (`MIT-0`).

## Quick Start

Requires Python 3.8+ (standard library only) and access to `arbiv-core` (via `--arbiv-repo`, `$ARBIV_REPO`, `contrib/arbiv`, `../arbiv-core`, or `../arbiv`; when running from an extracted versioned standalone tarball, set `export ARBIV_REPO=/path/to/arbiv-core-v1.0.0`):

```bash
python3 test/gen_vectors.py --check
python3 reference/arbiv_query.py selftest
python3 -O reference/arbiv_query.py selftest
```

Example offline request -> respond -> verify pipeline:

```bash
# Request peak bootstrap for a file_root, answer from an .arbiv + payload dir, and verify
python3 reference/arbiv_query.py request hash --file-root <64_HEX_FILE_ROOT> -o req.bin
python3 reference/arbiv_query.py respond archive.arbiv --payload-dir ./files -i req.bin -o resp.bin
python3 reference/arbiv_query.py verify -q req.bin -r resp.bin
```

### Reference Verifier APIs (`reference/arbiv_query.py`)

The reference module exposes four distinct verification helpers without adding any wire framing:

- `verify_response(expected_request, response, context=None)` — Verifies one correlated response against the caller's expected request and optional authenticated context (`known_L`, `known_m`, `peaks`, `expected_node`, `authenticated_total_length`, `prior_m`/`prior_peaks`/`prior_log_root`). When a single Scope 2 `LIST_DATA` response covers the complete appended tail `[prior_m, item_count)` (including initial sync from `prior_m = 0, prior_peaks = []`) and the caller supplies an authenticated prior accumulator, `verify_response()` additionally evaluates append continuity for all three `proof_to` modes (`0`, `1`, `2`); applications wanting one entry point for both single- and multi-exchange transitions may use `verify_assembled_log_tail()`. Manifest responses report uniform evidence flags (`header_verified`, `body_verified`, `digest_verified`, `local_validated`, `length_verified`, plus declared header roots whenever the header is authenticated).
- `assemble_and_verify_manifest(manifest_id, exchanges, context=None)` — Assembles multi-chunk `MANIFEST_DATA` exchanges, authenticates a bounded contiguous header prefix (`<= 148` bytes) even when `total_length` exceeds the local complete-assembly cap, and performs complete digest + Core Layer 1 validation when complete and within budget.
- `verify_assembled_list(root_type, root_id, exchanges, context=None)` — Assembles multi-chunk `LIST_DATA` exchanges covering a complete collection `[0, item_count)` across scopes `2`, `3`, and `4`, performing complete ordering/tombstone checks and deferred `proof_to=1` reverification.
- `verify_assembled_log_tail(new_log_root, prior_m, prior_peaks, exchanges, context=None)` — Assembles Scope 2 append tails `[prior_m, new_m)` of arbitrary protocol-supported length (subject to configurable local exchange and item limits) across multiple `<= 512`-entry `LIST_DATA` responses (including out-of-order or overlapping chunks, `proof_to` modes `0`/`1`/`2`, and sparse `O(delta)` assembly memory), validates tail-local semantics, extends the prior `O(log m)` peak accumulator to `new_log_root`, and returns the updated `peaks` for subsequent incremental sync. Complete historical tombstone validation (`tombstones_checked=True`) is reported only when `prior_m == 0`.

### Reference CLI Authorization & Exit Semantics

- `respond <archive.arbiv>` authorizes the embedded manifest, its validated reachable bundled child manifests, their Scope `5` `body_root` byte strings (enabling progressive manifest header and body-block verification), their **live** non-empty `file_root`s (pass `--include-historical-files` to also authorize tombstoned log file hashes), their non-empty structural directories (`dir_root`/`struct_root`), and their declared `log_root` / `content_root` collections. Mounted child inventories are never inferred from an unbundled parent mount declaration. When a `file_root` occurs at multiple paths under `--payload-dir`, `ArchiveProvider` tracks up to `MAX_FILE_CANDIDATES` (`64`) authorized candidate paths and falls back if an earlier candidate fails I/O or cryptographic verification. `ArchiveProvider` is an illustrative in-memory offline responder, not a production caching daemon: caching complete file layers in RAM uses roughly 6 GiB of raw digests per 1 TiB file (excluding Python object overhead), and `assemble_and_verify_manifest()` allocates full byte and coverage buffers within `max_total_length`; production implementations can use persistent layer stores, bounded caches, or interval-based coverage tracking without changing Query v1.
- `verify` exits `0` on `VERIFIED`, `1` on `INVALID` or error, `2` on CLI usage error, `3` on `PENDING`, and `4` on `REJECTED`.

## Status

`arbiv-query` is a frozen companion specification (**v1.0.0**). Implementing `arbiv-query` is optional; Core-only Arbiv implementations remain complete and self-contained.

## License

All specifications, documentation, test vectors, and code in this repository are licensed under [MIT-0](LICENSE).
