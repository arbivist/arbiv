# Arbiv

**Arbiv** (*arbor* + *archive*) is an open, offline-verifiable archival format that lets independently maintained copies of files be recognized, verified, and used to reconstruct collections—even when original filenames, directory layouts, and distribution systems have disappeared.

Imagine losing an entire digital library while thousands of people still hold individual books scattered across personal backups. With a surviving Arbiv catalog, those copies can be identified and brought back together—even if everyone renamed and reorganized them differently.

An `.arbiv` file describes an archive without containing its payloads, so it can be preserved independently of the files it describes. **Arbiv standardizes the identity and verification of information, not the infrastructure responsible for keeping it alive.**

## Quick Start (Offline)

Requires Python 3.8+ with the standard library. No installation, network connection, account, or running service is required for the following examples:

```sh
# Create and verify an archival manifest entirely offline
python3 arbiv-core/reference/arbiv.py create ./collection -o collection.arbiv
python3 arbiv-core/reference/arbiv.py verify collection.arbiv ./collection
```

Now suppose the original directory has been lost, but copies of its files survive somewhere within `./my-backups` under different filenames and folder layouts. Reconstruct the collection into a fresh `./recovered` directory:

```sh
DB="$HOME/arbiv-index.db"
python3 arbiv-index/reference/arbiv_index.py --db "$DB" scan --skip-symlinks ./my-backups
python3 arbiv-index/reference/arbiv_index.py --db "$DB" import collection.arbiv
python3 arbiv-index/reference/arbiv_index.py --db "$DB" coverage collection.arbiv
python3 arbiv-index/reference/arbiv_index.py --db "$DB" reconstruct collection.arbiv ./recovered
python3 arbiv-core/reference/arbiv.py verify collection.arbiv ./recovered
```

Coverage is an estimate based on indexed holdings. Reconstruction cryptographically verifies candidate file bytes against their expected identities before placement, and the final Core verification independently checks the recovered collection against the manifest.

---

## What Makes Arbiv Different?

- **Rename every file and folder:** Scope 3 structural identity (`dir_root` / `struct_root`) survives.
- **Reorganize the collection:** Scope 4 unique content identity (`content_root`) survives.
- **Shard into independently maintained sub-archives:** Structural identity remains identical to an equivalent flattened archive.
- **Add files or retract earlier entries:** Followers can verify the continuity of an append-verifiable history (`log_root`).
- **Lose the original release tree:** Reconstruct and verify it from scattered local copies via `arbiv-index`.
- **Lose the original publisher or network:** Continue verifying surviving copies offline against independently preserved commitments.

Arbiv defines five complementary identities, each answering a different archival question:

| Question | Identity | Scope |
| --- | --- | --- |
| Is this the exact same archival publication? | `manifest_id` | 1 |
| Is this the same ordered operation history? | `log_root` | 2 |
| Are these files organized into the same recursive groups? | `dir_root` / `struct_root` | 3 |
| Do these collections contain the same unique files? | `content_root` | 4 |
| Are these exactly the same bytes? | `file_root` | 5 |

Files and canonical manifest bodies are divided into 16 KiB blocks (with an exact-length final block). Each block's plain SHA-256 digest is directly reusable with BitTorrent v2 (BEP 52) and is incorporated into Arbiv's shared Merkle Mountain Range construction ([CORE.md §2](arbiv-core/CORE.md#2-cryptographic-data-structures)).

Identical files share the same identity across independently published archives, so a single surviving copy can help reconstruct any number of collections that reference it.

**A cryptographic identifier is not a backup.** Recovery still requires surviving payload bytes and the archival descriptions needed to identify and organize them.

## Reading Guide

| If you want to... | Start here |
| --- | --- |
| Understand the vision | [VISION.md](VISION.md) |
| Explore capabilities, comparisons, and tradeoffs | [arbiv-core/FEATURES.md](arbiv-core/FEATURES.md) |
| Read the full architectural paper | [WHITEPAPER.md](WHITEPAPER.md) |
| Implement the core archival format | [arbiv-core/CORE.md](arbiv-core/CORE.md) |
| Implement stateless authenticated queries | [arbiv-query/QUERY.md](arbiv-query/QUERY.md) |
| Implement endorsements and historical commitments | [arbiv-attest/ATTEST.md](arbiv-attest/ATTEST.md) |
| Interoperate with BitTorrent v1/v2/hybrid | [arbiv-bt/BT-BRIDGE.md](arbiv-bt/BT-BRIDGE.md) and [arbiv-bt/INTEGRATION.md](arbiv-bt/INTEGRATION.md) |
| Understand the shared MMR construction and parallelism | [arbiv-core/MMR.md](arbiv-core/MMR.md) |
| Build interoperable `.arbiv` wrapper extensions | [EXTENSIONS.md](EXTENSIONS.md) |
| Preserve Arbiv objects across generations | [LONGEVITY.md](LONGEVITY.md) |
| Read the project's philosophy | [MANIFESTO.md](MANIFESTO.md) |

## Components (`3 + 3` Architecture)

Arbiv consists of three **Essential Specifications** (*identity*, *inquiry*, and *testimony*) and three **Applications and Interoperability** components. Each directory is independently packageable with its own `README.md`, `LICENSE`, and verification or self-test facilities.

**Core alone is complete.** Every non-Core component depends only on `arbiv-core` and its explicitly listed external prerequisites (no cross-application dependencies).

### Essential Specifications

| Directory | Responsibility | Version | Requires |
| --- | --- | --- | --- |
| [arbiv-core/](arbiv-core/) | Identity and offline verification (`CORE.md`, CLI, `core_vectors.json`) | `v1.0.0` (frozen) | Stdlib only |
| [arbiv-query/](arbiv-query/) | Stateless inquiry and authenticated retrieval (`QUERY.md`, vectors, responder/verifier) | `v1.0.0` (frozen) | `arbiv-core` |
| [arbiv-attest/](arbiv-attest/) | Independent testimony and historical commitments (`ATTEST.md`, vectors, CLI) | `v1.0.0` (frozen) | `arbiv-core` + optional signature backends |

### Applications and Interoperability

| Directory | Responsibility | Version | Requires |
| --- | --- | --- | --- |
| [arbiv-bt/](arbiv-bt/) | Existing BitTorrent v1/v2/hybrid interoperability (`BT-BRIDGE.md`, vectors, CLI) | `v1.0.0` (frozen) | `arbiv-core` |
| [arbiv-tools/](arbiv-tools/) | Archival production, metadata, and reproducible releases (`snapshot`, `attrs`, `release`) | `v0.1.0` | `arbiv-core` (+ Git) |
| [arbiv-index/](arbiv-index/) | Local inventory, reverse discovery, coverage, and verified reconstruction | `v0.1.0` | `arbiv-core` + Python built-in `sqlite3` |

### Deliberate Scope Boundary

Arbiv does **not** prescribe a global peer-to-peer transport, decentralized discovery network, storage engine, or central catalog. Peer discovery, reverse catalogs ("which collections contain `file_root`?"), and bulk byte transfer can evolve independently over BitTorrent, HTTP mirrors, institutional catalogs, local inventories, or future networks.

The frozen `arbiv-bt` `v1.0.0` profile already supports offline interoperability with existing BitTorrent collections without modifying peers. Independent developers are invited to build a separate, optional BEP 10 extension (and eventual narrow BEP) carrying `arbiv-query` messages between upgraded peers without altering torrent infohashes or ordinary BitTorrent operation; see [arbiv-bt/INTEGRATION.md](arbiv-bt/INTEGRATION.md).

## Incremental Adoption Path

| Use Case | Components Needed |
| --- | --- |
| Offline archive verification, deduplication, and comparison | `arbiv-core` (`CORE.md`) |
| Local SQLite inventory, reverse lookup, coverage estimation, and verified recovery | `arbiv-core` + `arbiv-index` |
| POSIX metadata snapshots, Git archival publications, and reproducible sharded releases | `arbiv-core` + `arbiv-tools` |
| Cross-seeding and indexing existing BitTorrent v1/v2/hybrid collections | `arbiv-core` + `arbiv-bt` (`BT-BRIDGE.md`) |
| Serving or verifying Merkle proofs, canonical manifests, and collection slices over HTTP, IPC, or BT extensions | `arbiv-core` + `arbiv-query` (`QUERY.md`) |
| Signed archival publications, rebuild quorums, and PoE witnessing | `arbiv-core` + `arbiv-attest` (`ATTEST.md`) |

## Checkout & Prerequisites

All six component directories live directly in this repository (no Git submodules required).

| Dependency | Core offline | Integrated suite (`test/all.py`) | Release qualification (`--release`) |
| --- | --- | --- | --- |
| Python 3.8+ standard library | Required | Required | Required |
| `git` | No | Required | Required |
| `coincurve` (BIP-340 & Bitcoin Signed Message) | No | Required | Required |
| `cryptography` (`ed25519` & `ecdsa-p256-sha256`) | No | Optional | Required |
| `pycryptodome >= 4.6.0` (`slh-dsa-sha2-128s`) | No | Optional | Required |
| `libtorrent` (loopback BT peer retrieval) | No | No | Required |

*Notes:*
- `arbiv-core`, `arbiv-query`, `arbiv-bt` (including offline verification of committed external producer fixtures), `arbiv-index` (via built-in `sqlite3`), and `arbiv-attest`'s canonical vector checks and mock self-tests require only the Python 3.8+ standard library. External cryptographic and BitTorrent packages follow their own Python version support matrices.
- **Standalone versioned tarballs:** When running a non-Core component extracted from a versioned standalone tarball (e.g., `arbiv-query-v1.0.0/` alongside `arbiv-core-v1.0.0/`), point it to Core via `export ARBIV_REPO=/path/to/arbiv-core-v1.0.0` (or `--arbiv-repo`).
- **Protocol vs. reference-implementation stability:** The four normative `v1.0.0` specifications (`CORE.md`, `QUERY.md`, `ATTEST.md`, `BT-BRIDGE.md`) are frozen. The Python reference modules demonstrate those specifications; their internal function signatures, data structures, CLI flags, SQLite schema, and local resource limits are not frozen protocol interfaces.

## Verifying a Tagged Release

Endorsed `.arbiv` release manifests are published on the independent orphan `releases` branch so `master` remains pure source. Obtain the tagged source and its release manifest:

```sh
git clone <REPO_URL> arbiv
cd arbiv
git checkout --detach v1.0.0
git restore --source=origin/releases -- arbiv-v1.0.0.arbiv
```

The remaining verification steps run completely offline. Obtain the release public keys (and, if available, an independently witnessed PoE commitment or digest) through an independently trusted channel:

```sh
# 1. Verify release endorsements
python3 arbiv-attest/reference/arbiv_attest.py verify arbiv-v1.0.0.arbiv \
    --enable-profile bitcoin-msg-secp256k1 \
    --enable-profile slh-dsa-sha2-128s \
    --trust-key "bitcoin-msg-secp256k1:<BITCOIN_MSG_PUBKEY_HEX>" \
    --trust-key "slh-dsa-sha2-128s:<SLH_DSA_PUBKEY_HEX>" \
    --min-quorum 2 \
    --require-msg-text "release:arbiv:v1.0.0"

# 2. Record the verified manifest_id from step 1 and verify declared files & mounts (stdlib only)
MID="<VERIFIED_MANIFEST_ID_HEX>"
python3 arbiv-core/reference/arbiv.py verify arbiv-v1.0.0.arbiv . --expect-manifest-id "$MID"

# 3. Optionally verify exact correspondence with the tagged Git revision (independent of checkout CRLF filters)
python3 arbiv-tools/examples/release.py verify arbiv-v1.0.0.arbiv \
    --repo . --expect-revision v1.0.0 --expect-manifest-id "$MID"
```

- **Single-profile verification:** Retain only the desired `--enable-profile` and `--trust-key` flags and set `--min-quorum 1`.
- **Historical PoE check:** Add `--expect-poe <HEX>` to step 1 to compare against an independently witnessed 64-byte `poe_commitment` or 32-byte `poe_digest`.
- **Core-only verification:** Given an independently trusted `manifest_id`, step 2 requires only the Python standard library.

## Running the Integrated Test Suite

Works from both a Git checkout and an extracted source tarball without `.git/`. Verifies committed canonical vectors without regenerating them, runs reference CLI self-tests under normal and optimized (`-O`) Python, exercises `arbiv-tools`, and runs cross-component interoperability tests:

```sh
# Standard integrated suite (uses a synthetic Git snapshot if .git/ is absent)
python3 test/all.py

# Full release qualification (requires clean committed Git checkout, all 5 Attest profiles, and libtorrent)
python3 test/all.py --release

# Cross-component interoperability tests only
python3 test/interoperability.py

# Local scan, cached export, metadata verify, and incremental rescan benchmark
python3 test/bench.py /path/to/sample-dir --skip-symlinks
```

## Independent Implementation & LLM-Friendly Review (`scripts/`)

Three helper scripts export self-contained plain-text bundles for independent engineers, researchers, and AI-assisted review or clean-room implementation:

```sh
# 1. Clean-room implementation (4 normative specs + 4 answer-free VECTORS.md recipes only):
python3 scripts/cleanroom_bundle.py -o /tmp/arbiv-cleanroom-specs.txt

# 2. Documentation and architecture review (all *.md and LICENSE files):
python3 scripts/dump_docs.py -o /tmp/arbiv-docs.txt

# 3. Complete source review (all tracked files except the 6 *_vectors.json corpora):
python3 scripts/dump_no_vectors.py -o /tmp/arbiv-no-vectors.txt
```

An independent, unpublished safe-Rust implementation constructed solely from the 8-file clean-room bundle reproduced all four deterministic vector corpora and subsequently verified all five standardized asymmetric signature-profile fixtures; see [WHITEPAPER.md §10](WHITEPAPER.md#10-reference-implementation-and-demonstration).

## Colophon

Arbiv v1.0.0 was built in a human-in-the-loop collaboration between a seed arbivist and AI models (Gemini 4 Neon, GPT 6.3 Astra, and Gemini 4 Carbon), and is gifted to the world under MIT-0.

## License

All specifications, documentation, test vectors, and reference code in this repository are licensed under [MIT-0](LICENSE).
