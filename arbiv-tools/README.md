# Arbiv Tools (`arbiv-tools`)

Practical, non-normative archival utilities and minimal examples built on top of the frozen **Arbiv Core v1.0.0** specification.

All generated manifests remain ordinary Arbiv v1 manifests: core-only readers can validate their standard contents without understanding any extension metadata. Run these scripts only on trusted, stable source trees and repositories (never on a live untrusted or concurrently changing filesystem).

## Setup

Place an Arbiv Core v1.0.0 directory in `contrib/arbiv`, keep it in a sibling `../arbiv-core` (or `../arbiv`) directory, or set `ARBIV_REPO` (for extracted versioned standalone tarballs, set `export ARBIV_REPO=/path/to/arbiv-core-v1.0.0`):

```text
arbiv-tools/
├── contrib/arbiv/    # optional if ../arbiv-core, ../arbiv, or $ARBIV_REPO is set
└── examples/
    ├── _arbiv_ref.py
    ├── attrs.py
    ├── snapshot.py
    ├── release.py
    └── smoke.py
```

Requires a current supported CPython 3.

## Included Tools & Examples

| Script | Category | Purpose |
| --- | --- | --- |
| `examples/snapshot.py posix` | Practical tool | Preserve POSIX file metadata, symlinks, and optional Linux `user.*` xattrs in `attrs` |
| `examples/snapshot.py git` | Practical tool | Create reproducible Git commit or release snapshots with verified ancestry |
| `examples/attrs.py` | Practical tool | Attach structured JSON and `$hex` binary metadata to hashed manifest `attrs` |
| `examples/release.py` | Practical tool | Compose, verify, and package reproducible sharded monorepo (`--mount-dir`) or superproject + submodule Arbiv releases (`compose`, `verify`, `tarball`) |
| `examples/smoke.py` | Test suite | End-to-end integration smoke tests across all scripts |

## Usage

### Skipping Symlinks in Core `create`

Core `arbiv.py create` fails closed on symlinks and detected Windows reparse points by default. To omit and report descendant links instead:

```sh
python3 ../arbiv-core/reference/arbiv.py create ./collection --skip-symlinks -o ../collection.arbiv
```

`--skip-symlinks` still rejects a symlinked source root and any link/mount conflict, and treats directories containing only omitted links as empty in the core view.

### POSIX Snapshots

```sh
python3 examples/snapshot.py posix ./collection -o ../posix.arbiv
python3 examples/snapshot.py posix ./collection --user-xattrs -o ../with-xattrs.arbiv
python3 ../arbiv-core/reference/arbiv.py verify ../posix.arbiv ./collection
```

Records two non-normative tool metadata namespaces (`arbiv.posix.v1` and `arbiv.links.v1`, ignored by Core-only verifiers) using occurrence-level `entry_attrs` (including `entry_attrs[0]` for the source root directory) and publication-level `attrs`:

- `arbiv.posix.v1` — Attached directly to each file and directory occurrence in `entry_attrs` (`kind`, `mode`, numeric `uid`/`gid`, `mtime_ns`, plus sorted `[name_bstr, value_bstr]` `user.*` xattr pairs when `--user-xattrs` is passed on Linux), with any symlink POSIX records preserved in publication `attrs`.
- `arbiv.links.v1` — Path-sorted array of maps `{"path": [<bstr>, ...], "target": <bstr>}` in publication `attrs` storing exact symlink targets (since symlinks have no Core file entry). Links are not followed, materialized, or treated as file bytes; directories containing only links appear as empty directories to core readers.

No ACLs, filesystem flags, hardlink identity, devices, `security.*` xattrs, ownership mapping, or restore logic are included. Attributes and link targets can disclose private data—inspect before sharing. Attributes change `manifest_id` without affecting `file_root`, `content_root`, or `struct_root`, and Core `verify` does not compare snapshot `attrs` to disk.

### Git Commit and Release Snapshots

Run from inside a Git repository and write outputs outside the worktree:

```sh
# Per-commit lineage (default: requires one --parent per direct Git parent, or --baseline)
python3 examples/snapshot.py git HEAD~1 --baseline -o ../base.arbiv
python3 examples/snapshot.py git HEAD --parent ../base.arbiv -o ../tip.arbiv
python3 examples/snapshot.py git MERGE_REV --parent ../left.arbiv --parent ../right.arbiv -o ../merge.arbiv

# Per-release lineage (requires each --parent commit to be a strict Git ancestor)
python3 examples/snapshot.py git v1.0.1 --lineage releases --parent ../v1.0.0.arbiv -o ../v1.0.1.arbiv
```

Reads committed Git blobs directly (ignoring `.git/`, untracked files, and checkout CRLF filters), refuses submodules and non-standard tree modes, records Git `100755` executable bits per file in `entry_attrs` (`arbiv.git.v1`), records Git symlink blobs in `arbiv.links.v1`, records canonical lowercase hex `commit` and ordered `git_parents` in `arbiv.git.v1`, and stores sorted `manifest_id`s in Arbiv `parents`. Supplied `--parent` snapshots are checked against canonical hex commit OIDs declared in locally validated manifests; regenerate from a trusted repository to prove Git correspondence. LFS pointers remain pointers, and Git objects/messages/tags/signatures are not archived.

### Sharded Release Composition & Verification (`release.py`)

Composes an ordinary, reproducible Arbiv release from either a single Git repository with `--mount-dir` component shards or a pinned Git superproject and its submodules (without relaxing `snapshot.py git`'s submodule rejection):

```sh
# Baseline sharded monorepo release (writes independent child .arbiv files + bundled umbrella .arbiv outside the repo)
python3 examples/release.py compose /path/to/arbiv HEAD --baseline \
  --mount-dir arbiv-core --mount-dir arbiv-query --mount-dir arbiv-attest \
  --mount-dir arbiv-bt --mount-dir arbiv-tools --mount-dir arbiv-index \
  -o ../release-v1.0.0

# Verify complete mounted graph, Git metadata correspondence, reconstructed Git-blob payloads,
# and flattened-vs-mounted structural-address (scope 3) equivalence
python3 examples/release.py verify ../release-v1.0.0/arbiv.arbiv --repo /path/to/arbiv --expect-revision HEAD

# Successor release reusing unchanged child manifest_ids verbatim and chaining changed children
python3 examples/release.py compose /path/to/arbiv HEAD \
  --prev-release ../release-v1.0.0/arbiv.arbiv \
  --mount-dir arbiv-core --mount-dir arbiv-query --mount-dir arbiv-attest \
  --mount-dir arbiv-bt --mount-dir arbiv-tools --mount-dir arbiv-index \
  -o ../release-v1.0.1

# Deterministic gzip-compressed source tarball (whole repo or standalone --subdir)
python3 examples/release.py tarball /path/to/arbiv v1.0.0 --subdir arbiv-core --prefix arbiv-core-v1.0.0 -o ../release-v1.0.0/arbiv-core-v1.0.0.tar.gz
```

Release assurance boundaries:

| Check | What It Establishes |
| --- | --- |
| Core `arbiv.py verify` with `--expect-manifest-id` and payload directory | Canonical publication validity and declared payload correspondence |
| `release.py verify --expect-revision <rev>` | Git revision correspondence for `<rev>`, mounted graph validation, payload correspondence, and flattened Scope 3 equivalence |
| Independent `release.py compose` followed by `release.py verify --expect-manifest-id` | Reproduction of the expected canonical publication identity (`manifest_id`) |
| Direct byte comparison of generated `.arbiv` files | Byte-for-byte equality of complete outer `.arbiv` wrappers, including auxiliary data |

Exact `.arbiv` publication reproduction depends on the Git revision, `--mount-dir` set, `--baseline` vs `--prev-release` predecessor selection, optional `--name`, and `--no-content-root`.

`release.py tarball` normalizes PAX headers, file ordering, `mtime=0`, ownership (`0:0`), and gzip header fields (`mtime=0`, `compresslevel=9`); exact byte-for-byte `.tar.gz` identity across different Python or `zlib` implementations should be confirmed per environment rather than assumed universally.

### Adding Hashed `attrs` Metadata

```sh
python3 examples/attrs.py ../v1.0.0-raw.arbiv \
  --set 'backup_pq_key={"alg":"slh-dsa-sha2-256s","pubkey_sha256":{"$hex":"0000000000000000000000000000000000000000000000000000000000000000"}}' \
  -o ../v1.0.0.arbiv
```

Merges JSON keys into hashed `manifest.attrs` (use `{"$hex": "..."}` for CBOR `bstr`; floats, `null`, and duplicate JSON keys are rejected). Preserves existing `parents` by default; pass `--revision` to set `parents = [input.manifest_id]`. Preserves validated `manifests` and `hash_cache` entries, explicitly drops manifest-bound `arbiv.attest.v1` endorsements (since `manifest_id` changes), and warns on dropped unknown wrapper keys. Apply before signing.

## Checks

```sh
python3 -m py_compile examples/_arbiv_ref.py examples/attrs.py examples/snapshot.py examples/release.py examples/smoke.py
ARBIV_REPO=../arbiv-core python3 examples/smoke.py
```

## License

All examples and documentation in this repository are licensed under [MIT-0](LICENSE).
