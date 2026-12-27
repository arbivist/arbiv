# Arbiv Index (`arbiv-index`)

Standalone, zero-dependency local SQLite inventory, cached manifest exporter, reverse-lookup, recovery-coverage, and verified reconstruction tool for **Arbiv Core v1.0.0**.

`arbiv-index` indexes local directories by **Scope 5 `file_root`** and **Scope 3 `dir_root`**, exports canonical `.arbiv` publications directly from cached scans, imports `.arbiv` manifests (storing their canonical `manifest_bytes` for full Core graph validation), answers reverse queries ("where have I seen this file or renamed directory?"), estimates local recovery coverage, and reconstructs collections with end-to-end cryptographic verification.

Nothing in this repository modifies `arbiv-core/CORE.md`.

## Requirements

- Python 3.8+ (standard library only, including built-in `sqlite3`).
- An Arbiv Core v1.0.0 directory located via `--arbiv-repo`, `$ARBIV_REPO`, `contrib/arbiv`, or a sibling `../arbiv-core` / `../arbiv` directory (when running from an extracted versioned standalone tarball, set `export ARBIV_REPO=/path/to/arbiv-core-v1.0.0`).

## Repository Contents

- `reference/arbiv_index.py` — Standalone CLI (`scan`, `export`, `import`, `bundle`, `forget`, `find`, `coverage`, `reconstruct`, `status`, `selftest`).
- `LICENSE` — MIT No Attribution (`MIT-0`).

## Quick Start

Run the built-in end-to-end self-test:

```sh
python3 reference/arbiv_index.py selftest
python3 -O reference/arbiv_index.py selftest
```

Typical local inventory, publishing, and recovery workflow (keep `--db` and exported `.arbiv` files outside scanned directories for clean, reproducible rescans):

```sh
DB=/path/outside/scan/arbiv-index.db

# 1. Scan local folders (resumable checkpoints; incremental on subsequent runs)
python3 reference/arbiv_index.py --db "$DB" scan /path/to/my-backups --progress 5
python3 reference/arbiv_index.py --db "$DB" scan /path/to/drive --skip-symlinks --ignore-errors --progress 10

# 2. Export a canonical .arbiv for any scanned root or subdirectory without re-hashing payloads
python3 reference/arbiv_index.py --db "$DB" export /path/to/my-backups/books -o /tmp/books.arbiv

# 3. Import one or more .arbiv manifests (stores canonical manifest_bytes for root & bundled children)
python3 reference/arbiv_index.py --db "$DB" import /path/to/vanished-library.arbiv

# 4. Reverse lookup by file_root, intermediate dir_root, manifest_id, or arbiv:? URI
python3 reference/arbiv_index.py --db "$DB" find <64_HEX_OR_BASE32_OR_URI>

# 5. Estimate recovery coverage from indexed holdings (regardless of local filenames or folder layout)
python3 reference/arbiv_index.py --db "$DB" coverage /path/to/vanished-library.arbiv
python3 reference/arbiv_index.py --db "$DB" coverage --all

# 6. Reconstruct verified files into a clean destination (re-hashes every byte against file_root)
python3 reference/arbiv_index.py --db "$DB" reconstruct /path/to/vanished-library.arbiv ./recovered --dry-run
python3 reference/arbiv_index.py --db "$DB" reconstruct /path/to/vanished-library.arbiv ./recovered
# Resume an interrupted reconstruction (cryptographically verifies and retains matching existing files)
python3 reference/arbiv_index.py --db "$DB" reconstruct /path/to/vanished-library.arbiv ./recovered --resume

# 7. Recover an imported publication (and available mounted children) back into a .arbiv wrapper
python3 reference/arbiv_index.py --db "$DB" bundle <64_HEX_MANIFEST_ID> -o /tmp/recovered.arbiv

# 8. Remove an imported manifest from the local catalog (does not touch local files on disk)
python3 reference/arbiv_index.py --db "$DB" forget <64_HEX_MANIFEST_ID>
```

## Assurance & Safety Boundaries

| Operation | Assurance |
| --- | --- |
| `scan` | Updates local inventory using fresh hashes for new/changed files and `(size, mtime_ns)` cache reuse for unchanged files |
| `scan --rehash` | Re-reads and re-hashes every file byte on disk (`--ignore-errors` exits `3` when errors occur) |
| `export` | Builds a canonical `.arbiv` from a `complete` cached scan state (always refuses `in_progress`; refuses `partial_errors` unless `--allow-partial` is passed; cross-checks structural `struct_root` agreement against cached `dir_root` without re-reading disk payloads or independently auditing exact names/multiplicity outside the DB) |
| `coverage` | Estimates recoverability from indexed holdings (not a live disk audit; offline drives or modified files are checked at reconstruction time) |
| `bundle` | Re-packages an imported canonical manifest and any available reachable child manifests into a fresh `.arbiv` wrapper preserving the exact `manifest_id` (Core-validated; exits `3` if mounts remain unresolved; optional wrapper extensions not stored in SQLite are not recreated) |
| `reconstruct --dry-run` | Plans reconstruction from indexed holdings without writing to disk, reporting existing destination conflicts (and verified matches under `--resume`) |
| `reconstruct` | Atomic per file (not transactional per archive); cryptographically verifies every candidate source file against `file_root` and exact byte length before placement, falling back to alternate local copies on mismatch; pass `--resume` to verify and retain already-reconstructed files |
| Core `arbiv.py verify` | Independently validates the resulting directory against the `.arbiv` publication |

Additional operational notes:

- **Hard-link mode (`--mode hardlink`):** Intended for storage-efficient alternative layouts and cross-seeding, **not** independent backups—a hard link shares the underlying inode with its source, so modifying either path alters both. Keep the default `--mode copy` for independent copies.
- **Database, symlink, and partial-rescan handling:** `scan` rejects symlinks, junctions, and Windows reparse points by default (pass `--skip-symlinks` to omit and report them) and automatically excludes its own active SQLite database and `-wal`/`-shm`/`-journal` sidecars. Under `--ignore-errors`, newly unreadable entries are omitted rather than recorded as empty directories, while previously indexed holdings under temporarily unreadable paths are retained (respecting any observed entry-type change and recomputing retained directory roots bottom-up for consistency) rather than treated as confirmed deletions; the root is marked `partial_errors` and `export` refuses it unless `--allow-partial` is passed.
- **Target resolution, discovery, and materialization:** `import` reports `bundled_graph_resolved` (whether the imported `.arbiv` wrapper itself bundled all mounted children), whereas `coverage`, `bundle`, and `reconstruct` resolve mounted children across the full SQLite catalog. `coverage` and `reconstruct` interpret targets in strict precedence order: `arbiv:?` URI, canonical 64-hex / 52-base32 `manifest_id`, then filesystem path (prefix `./` to disambiguate digest-like filenames). `coverage` requires both `file_root` and indexed byte length to match and reports length-mismatched local entries separately; `coverage --all` isolates per-manifest graph errors (`RESOLVED`, `UNRESOLVED`, `INVALID_GRAPH`, `LIMIT_EXCEEDED`) rather than aborting on a single invalid parent and exits `3` whenever any imported manifest is not complete and resolved. `find` reports manifests that directly declare the queried identity (not transitive umbrella ancestors). `reconstruct` runs a destination-root preflight checking existing file/directory conflicts and probing case-folded / Unicode-NFC sibling collisions (failing closed if aliased or indeterminate; it does not probe per-directory case-sensitivity overrides or nested mountpoints) and separates destination write errors from source availability, readability, integrity, and hardlink-compatibility failures. Dry runs report existing file/directory conflicts and potential name collisions without creating filesystem probes; actual destination compatibility is checked during materialization.
- **Concurrency, provisional, and partial reads:** Overlapping concurrent `scan` writers against the same SQLite database are unsupported (use a single writer at a time). Staged scan checkpoints are isolated in `scan_staging` until the final atomic commit; a root enters `in_progress` once a checkpoint is written, so a rescan interrupted before its first checkpoint leaves the prior committed snapshot intact. `export` reads its inventory in a single SQLite read transaction and refuses `in_progress` scan roots (and `partial_errors` unless `--allow-partial` is passed); `find` and `coverage` flag holdings from `in_progress` roots as `provisional` and holdings from `partial_errors` roots as `partial_observation`.
- **Privacy:** The SQLite database records local filesystem paths alongside universal Arbiv digests; store it with appropriate local permissions and do not publish it raw.
- **Exit codes:** `0` complete/success, `1` error or validation failure, `2` CLI usage error, `3` incomplete (partial `scan --ignore-errors`, missing files or unresolved mounts in `coverage`/`reconstruct --allow-partial`, any non-complete manifest in `coverage --all`, or Core local resource limit reached).

## License

All documentation and code in this repository are licensed under [MIT-0](LICENSE).
