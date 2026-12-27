# Arbiv Features & Capabilities

*Non-normative technical overview of Arbiv `v1.0.0`. Normative requirements are defined in `CORE.md`.*

Arbiv separates three concerns that archival and distribution systems often bind together: **the identity of information, the organization of collections, and the means by which copies are exchanged.** A file can belong to many archives without acquiring a different identity in each one, an archive can be reorganized or divided into independently managed shards without abandoning underlying file identities, and a collection can be verified offline without relying on the network that distributed it.

## Core Archival Capabilities

- **One global 16 KiB leaf size with reusable primitive digests:** Each 16 KiB block's primitive digest is plain SHA-256 (`H(D[i])`), wrapped with Arbiv's leaf tag (`H(0x00 || H(D[i]))`). Eliminates collection-splitting `piece length` choices while sharing block-level verification work with compatible systems (and allowing `file_root` computation directly from ordinary whole-file SHA-256 checksums and exact byte lengths for non-empty files of at most 16 KiB).
- **Base MMR with RFC 9162-style peak bagging:** Full 32-byte SHA-256 digests with strict 1-byte domain separation tags (`0x00..0x10`), no phantom padding or duplicated sibling ambiguity, exact-length `O(log n)` inclusion proofs, and `O(log n)` peak bootstraps.
- **Strategy-independent evaluation:** The same aligned power-of-two subtrees serve as units of parallel hashing, `hash_cache` retention, query retrieval, and localized repair, all producing identical roots; see [MMR.md](MMR.md).
- **Deterministic, OS-neutral manifests:** Encoded in RFC 8949 §4.2.1 Core Deterministic CBOR with compact integer top-level keys, an authenticated 77–147 byte header (fixed 42-byte introductory prefix carrying `body_root = file_root(body_bytes)`), breadth-first directory inventories sorted by `(kind, root, name)`, paired historical tombstones, publication `attrs` and sparse occurrence `entry_attrs`, and explicit empty-state roots.
- **Clean wrapper separation (`.arbiv`):** Canonical `manifest_bytes` alone determine `manifest_id`. Unauthenticated distribution hints (`peers`, `trackers`, `webseeds`), independently verifiable auxiliary data (bundled child `manifests`, `hash_cache` layers), and companion extensions travel in the outer definite-length CBOR wrapper and can be added or updated without altering `manifest_id`.
- **Offline-first and transport-independent:** Archive creation, hashing, and verification require only SHA-256, deterministic CBOR, and local I/O—working identically across disks, tape, optical media, HTTP, or peer-to-peer networks.

## What These Properties Make Possible

### One file, many collections

An Arbiv `file_root` depends solely on exact file bytes and byte length—never on filename, containing directory, archive, publisher, or distribution mechanism. A single physical copy of a file can therefore satisfy references from any number of independently created archives: a university archive, a curated literature collection, a personal library, and several independent BitTorrent releases.

Applications indexing collections by `file_root` can recognize shared files without comparing filenames, reproducing directory layouts, or duplicating bytes on disk, and can reconstruct an archive from surviving copies recovered outside its original distribution channel.

### Five identities, five different questions

Arbiv deliberately avoids collapsing every interpretation of an archive into one hash. Each identity models a distinct abstract structure:

| Question | Identity | Abstract data model |
| --- | --- | --- |
| Are these exactly the same bytes? | `file_root` | Byte string |
| Do these collections contain the same unique files? | `content_root` | Flat set |
| Are these files organized into the same recursive groups? | `struct_root` | Recursive typed set |
| Do these snapshots commit to the same operation history? | `log_root` | Ordered sequence |
| Are these exactly the same archival publication? | `manifest_id` | Canonical document |

Applications can compare archives at whichever level matters—ignoring renames and metadata edits, comparing flat file holdings, comparing recursive groupings, checking append-only history, or matching an exact publication—without treating every curatorial change as an unrelated body of information.

### Five independent address scopes

Arbiv Core defines compact `arbiv:?` URIs (hex or 52-char base32) for five object scopes whose interpretation does not depend on any retrieval mechanism:

| Scope | Identifier | Useful for |
| --- | --- | --- |
| 1 | `manifest_id` | Addressing an exact archival publication |
| 2 | `log_root` | Following an append-verifiable operation history |
| 3 | `dir_root` / `struct_root` | Addressing a filename-free recursive set of files and substructures |
| 4 | `content_root` | Recognizing equivalent flat file inventories |
| 5 | `file_root` | Locating and verifying an individual non-empty file |

Scope `3` addresses any non-empty `dir_root` (including an archive's `struct_root` or an intermediate directory never published as a standalone manifest), allowing subcollections to be indexed, referenced, and compared independently of names, copy multiplicity, or publication metadata.

### Every directory is an independently reusable structure

The `dir_root` / `struct_root` of a directory is computed recursively from the deduplicated set of its immediate typed child descriptors: `(0x00, dir_root_or_struct_root)` for subdirectories and mounted child manifests, and `(0x01, file_root)` for files. Names, metadata, repeated identical siblings, and manifest sharding boundaries do not change that identity.

Consider three collections built from the same file bytes:

```text
Collection A          Collection B          Collection C
└── Books/            └── Literature/       ├── Books/
    ├── Hamlet            ├── Hamlet        │   ├── Hamlet
    └── Macbeth           ├── Hamlet-copy   │   └── Macbeth
                          └── Macbeth       └── Backup/
                                                ├── Hamlet
                                                └── Macbeth
```

All three share the exact same `content_root` and `struct_root` while keeping distinct `manifest_id`s (which preserve exact names, paths, and copy multiplicity). Grouping and nesting remain significant: a folder containing two files has a different `struct_root` from two folders each containing one of those files, and an empty directory differs from a directory containing an empty subdirectory.

Because this identity is defined at **every directory level**, applications can index and address intermediate `dir_root`s (via scope `3`) as well as archive roots—recognizing and sharing equivalent subcollections embedded inside unrelated archives even when those subtrees were never published as standalone manifests.

Because deduplication applies recursively at every level, an edit that leaves one subdirectory structurally identical to an existing sibling directory collapses those sibling descriptors into one (for example, deleting a file from folder `A` when another sibling folder `B` still preserves `A`'s original contents and a third folder `C` already matches `A`'s reduced contents leaves the parent's `dir_root` unchanged). Structural identity therefore captures the recursive set of distinct substructures at each level, while exact directory multiplicity and names remain committed by `manifest_id`.

### Idempotent structural composition

Because each directory commits to a set of immediate child descriptors, combining structural inventories at a chosen directory level obeys ordinary set-union laws:

- **Commutative:** `A union B == B union A`
- **Associative:** `(A union B) union C == A union (B union C)`
- **Idempotent:** `A union A == A`

Given the immediate child descriptors of two archives, an application can compute the `struct_root` of their union without fetching payload bytes or descending into referenced subtrees. Combining descriptors at the root does not automatically guess whether similarly named subdirectories should be recursively merged—naming, folder merging, and materialization multiplicity remain explicit curatorial choices committed in `manifest_id`.

### Archives built from independently maintained archives

Parent `"set"` manifests can incorporate independently published `"set"` or `"log"` child manifests via `mounts` as a Merkle DAG. Each mount records only the child's path, `manifest_id`, and `struct_root`, allowing a parent to verify its own `struct_root` offline without fetching every descendant.

This supports:

- Sharding massive collections across independently managed repositories or custodians.
- Mounting the same child archive into multiple larger collections without copying or re-hashing it.
- Reusing unchanged child `manifest_id`s across successive parent releases.
- Retrieving and verifying individual branches of a large archive selectively.

A sharded archive and its equivalent flattened representation produce the exact same `struct_root`; sharding is a publication choice, not a change to structural identity.

### Independent composition, lineage, and history

Arbiv separates three relationships that systems frequently conflate:

| Mechanism | Relationship |
| --- | --- |
| `mounts` | Which child archives this publication incorporates |
| `parents` | Which preceding publications this revision declares as its curatorial parents |
| `log_root` | Which ordered append-verifiable add/tombstone sequence this snapshot commits to |

Parent references record declarative lineage—they do not independently prove authorship, ancestry, or append-only continuity. Curators can fork, reorganize, or merge archival lineages (`parents`) without claiming an append-only history, while followers of a `"log"` archive can verify append-only history continuity (`m1 -> m2`) from prior verified peaks even as snapshot filenames, metadata, or curatorial descriptions evolve. (Validating tombstone targets additionally requires the referenced historical entries and deletion state.)

### Living streams, serial-index access, and epoch sharding

Because every `"log"` operation occupies a permanent 0-based serial slot in `log_root`—independent of filenames or folder layout—living collections support three practical workflows alongside full offline manifests:

- **Manifest-free incremental delta sync:** A mirror holding verified peaks for an earlier snapshot `m1` can fetch only the newly appended 41-byte tail entries (`[m1 .. m2 - 1]`) via Scope `2` queries, verify append-only continuity against the new `log_root`, and download newly added `file_root`s without re-downloading or diffing full manifests. Followers that also track live inventory across tombstones targeting prior slots must retain the corresponding historical slot and deletion state alongside the verified peak accumulator.
- **Serial-number random access and bisection:** Clients can fetch and authenticate any individual slot (`count = 1`) or aligned power-of-two page (up to `512` entries) directly against `log_root`. This suits chronological streams of self-describing records—such as sequential publications, time-series feeds, or blockchain initial block download (IBD), where each block is a file and tombstones record chain reorganizations without rewriting prior mountains. When an application's records expose a searchable key that is monotonic across the relevant operation slots, and that key can be determined at each probe, clients can locate records by bisection in `O(log m)` probes; streams involving retractions, reorganizations, or replacements may require additional application-specific indexing or search procedures. (An isolated Add proof establishes historical inclusion rather than current liveness unless checked against the tip or self-authenticating record rules such as a consensus header chain.)
- **Sealed `"set"` epochs + active `"log"` tip:** Because a `"set"` parent manifest may mount `"log"` children, very long-lived streams can seal finalized historical ranges into immutable `"set"` shards (bounding manifest size and tombstone history) while mounting a single active `"log"` child for ongoing appends and retractions or reorganizations. Epoch rotation is an application-level publication transition rather than an append extension of the previous `log_root`: sealing a log into a `"set"` preserves its selected live inventory, not its historical operation sequence or tombstones, so applications needing cross-epoch historical verification should retain the prior canonical log manifests and checkpoints.

### Verification data without payloads

Preservation is divisible: an archivist who cannot afford to store an entire collection can still preserve its canonical manifests and authenticated `hash_cache` layers, enabling others to verify and repair bytes recovered elsewhere.

Cache granularity is selectable per file without changing `file_root`:

| Cached layer | Nominal verification unit | Raw node hashes per TiB |
| --- | --- | --- |
| 0 | 16 KiB (primitive SHA-256 digests) | 2 GiB |
| 1 | 32 KiB | 1 GiB |
| 2 | 64 KiB | 512 MiB |
| 4 | 256 KiB | 128 MiB |
| 6 | 1 MiB | 32 MiB |
| 8 | 4 MiB | 8 MiB |
| 10 | 16 MiB | 2 MiB |
| 11 | 32 MiB | 1 MiB |
| 12 | 64 MiB | 512 KiB |

*Figures describe complete cached nodes for large aligned files, excluding per-file metadata, partial final blocks, and tail peaks.* Layer-0 caches store raw primitive SHA-256 block digests directly (enabling bidirectional reuse outside Arbiv); higher layers store Arbiv MMR node hashes. For 1 PiB of large-file data, raw layer-2 hashes require approximately 512 GiB (64 KiB granularity), while layer-11 hashes require approximately 1 GiB (32 MiB granularity).

Different participants can retain different verification layers for the same file without fragmenting its identity. One archive might preserve every 16 KiB primitive block digest for fine-grained repair, another might retain 1 MiB subtree hashes (layer 6) for routine integrity checks, and a third might retain only the file's length and authenticated peaks. All three describe the same `file_root`, and finer-grained hashes can be authenticated against previously established coarser commitments.

### Progressive verification and localized repair

A `file_root` alone authenticates a whole file, while authenticated `hash_cache` entries or Merkle proofs allow applications to verify arbitrary 16 KiB leaves or larger power-of-two subtrees without downloading the entire file first. For example, a 1 TiB file contains 67,108,864 16 KiB leaves, yet authenticating any individual leaf against its `file_root` requires only 26 sibling hashes (832 bytes, excluding leaf bytes and framing). An application auditing a large disk can compare coarse subtree hashes first, fetch finer-grained hashes only for mismatched regions, and pinpoint damage to individual 16 KiB leaves for targeted recovery—without archive-wide piece-size tradeoffs. (The Core reference CLI performs whole-file verification; automated partial repair is left to higher-level tools.)

## Distribution and Companion Capabilities

Arbiv standardizes the identity and verification of information, not the infrastructure responsible for keeping it alive. Applications may obtain bytes from local disks, offline media, HTTP mirrors, existing BitTorrent swarms, or Arbiv-aware applications and peers.

The optional companion specifications below build on Core without altering any Layer 1 identifier; a Core-only implementation remains complete on its own.

### Transport-neutral verification queries (`arbiv-query`)

`arbiv-query` defines a minimal, stateless binary request/response algebra for retrieving and authenticating:

- File length, `O(log n)` peak bootstraps, and aligned power-of-two subtree hashes (`HASH_*`).
- Canonical `manifest_bytes` chunks, including mounted children (`MANIFEST_*`).
- `log_root`, `dir_root` / `struct_root`, and `content_root` peak bootstraps, membership proofs, and tombstone proofs (`PROOF_*`).
- Indexed collection slices, aligned power-of-two authenticated collection pages, and append-only log tails (`LIST_*`).

The same operations can run over HTTP, local IPC, offline proof files, or BitTorrent extensions without prescribing connection handshakes, discovery networks, or bulk file transfer. Responders need not retain per-client session state, and verifiers authenticate responses against caller-supplied expectations while explicitly separating `VERIFIED`, `PENDING`, `REJECTED`, and `INVALID` states.

### Progressive collection browsing

Arbiv collections can be explored incrementally without retrieving their complete inventories. A reader holding a trusted `manifest_id` can authenticate the 77–147 byte manifest header immediately to obtain its declared collection roots and `body_root`, authenticate individual 16 KiB manifest body blocks via ordinary Scope `5` `HASH_*` proofs against `body_root`, or retrieve aligned authenticated collection pages of up to 512 entries from a `log_root`, `dir_root` / `struct_root`, or `content_root`, including individual entries by index.

Structural queries expose the immediate typed child descriptors of any indexed directory, including intermediate directories never published as standalone manifests. Applications can authenticate a directory inventory, select a child structure, and continue recursively using providers holding equivalent subcollections—even when those providers preserve differently sharded publications.

Structural traversal authenticates organization and file identities, not filenames or publication metadata. Applications requiring the original names and paths can instead navigate hierarchies of small mounted manifests, retrieving and authenticating only the selected branches of a publication.

Both approaches allow applications to stop after retrieving the information they need, without requiring a particular network transport or access to file payloads.

### Independent verification and payload providers

Because verification evidence can be checked locally against trusted Core commitments, independently of its source, the party supplying verification data need not hold payload bytes, and the party supplying payload bytes need not know Arbiv exists:

1. A recipient obtains a trusted `manifest_id` (or `file_root`).
2. A metadata-only archive or mirror supplies canonical manifests and authenticated leaf/subtree hashes.
3. An ordinary BitTorrent swarm, HTTP mirror, or local backup supplies raw file bytes.
4. The recipient verifies those bytes locally against Arbiv's cryptographic roots.

Losing the original publisher, server, or transport does not invalidate either the archive's identities or its surviving verification metadata.

### Interoperating with existing BitTorrent collections (`arbiv-bt`)

`arbiv-bt` bridges existing BitTorrent v1, v2 (BEP 52), and hybrid collections into Arbiv without modifying torrents, reorganizing files, or requiring changes to BitTorrent peers:

- Single-pass streaming import computes each 16 KiB block's SHA-256 digest once—feeding both BEP 52 piece-layer / `pieces root` verification and Arbiv `file_root` computation (plus v1 SHA-1 pieces when present).
- Payloadless metainfo-only import (`--metainfo-only`) derives exact Arbiv `file_root`s directly from v2 or hybrid `.torrent` metainfo without local payload files whenever `piece_length == 16384` or every non-empty file is `<= 16 KiB`.
- Optional `"arbiv.bt.v1"` wrapper hints map `file_root`s to torrent offsets and piece indices so clients can translate any Arbiv leaf range into ordinary 16 KiB-aligned BitTorrent `REQUEST` calls (one aligned 16 KiB block per Arbiv leaf in v2; unaligned v1 boundary blocks are sliced locally).
- Torrent source mappings are unauthenticated hints. Private-torrent (BEP 27) source mappings and tracker URLs are withheld by default; exporting them requires explicit authorization, with separate controls for private sources and private trackers. `arbiv-bt` itself is an offline importer and request planner, not a live BitTorrent client.

### Independent endorsements without republishing (`arbiv-attest`)

`arbiv-attest` enables independent parties—publishers, reproducible-build verifiers, archivists, or institutions—to sign `manifest_id` together with an optional claim message (`b""` for bare endorsements, or explicit claim payloads) without coordinating signing order or altering `manifest_id`.

Signatures and opaque commitments accumulate in a separate append-only Layer 2 MMR (`sigs_root`) with `O(log m)` selective disclosure proofs stored in the outer `.arbiv` wrapper (`"arbiv.attest.v1"`). Verifiers independently choose trusted keys, claim policies, and distinct-key quorums.

### Historical witnessing and deferred disclosure

A publication and its collected attestation commitments combine into a 64-byte `poe_commitment` (`manifest_id || sigs_root`) or compact 32-byte `poe_digest` suitable for external witnessing in printed media, timestamping services, or public ledgers. Signers may also commit opaque 32-byte leaves whose underlying signatures and claims are disclosed later against the witnessed root.

The evidentiary strength of historical witnessing depends on the external witness and local trust policy; witnessing does not establish payload availability, the truth of signer claims, or the validity of undisclosed commitments.

### Local inventory and verified reconstruction (`arbiv-index`)

`arbiv-index` illustrates a standalone local archival application built directly on frozen Core using Python's built-in SQLite library. It indexes local directories by Scope 5 `file_root` and Scope 3 `dir_root`, exports canonical `.arbiv` publications from cached scans without re-reading payloads, retains canonical `manifest_bytes` for imported publications and mounted children, estimates local recovery coverage independently of filenames or folder layouts, and reconstructs verified collections from surviving copies with automatic fallback if a candidate fails byte-for-byte verification.

## Demonstrated Interoperability

The integrated test suite (`test/interoperability.py`) exercises the reference implementations together end-to-end:

- Importing synthetic BitTorrent v1, v2, and hybrid fixtures (including duplicate sibling files and BEP 27 private-torrent disclosure gating) and checking compatibility with Core.
- Composing `"arbiv.bt.v1"` hints, `"arbiv.attest.v1"` bundles, and unknown CBOR wrapper extensions without altering `manifest_id`.
- Performing metadata revisions that drop manifest-bound endorsements with explicit warnings while preserving verified `hash_cache` entries and identity-neutral wrappers.
- Retrieving canonical parent and bundled child manifests through binary `arbiv-query` messages and resolving their mounted graph with Core.
- Verifying scope-4 membership, scope-2 adds/tombstones, multi-chunk list assembly, and strict append-only log continuity.
- Serving authenticated file leaf hashes from a metadata- and `hash_cache`-only Query provider configured without access to payload files, reconstructing file regions from simulated ordinary BitTorrent 16 KiB block responses, and authenticating the recovered bytes against those hashes.
- Traversing a common structural graph across two differently sharded metadata-only publications (one monolithic, one mounted hierarchy) using authenticated scope-3 pages and switching to an independent byte source, alongside named top-down navigation fetching only selected mounted branch manifests.
- Self-archiving the six standalone components into an endorsed mounted umbrella publication and reconstructing the complete portable regular-file hierarchy from scattered, renamed local copies via `arbiv-index`, independently verified by Core against the original `manifest_id`.

These reference tools and tests are illustrative interoperability aids; they do not establish or require a live Arbiv peer-to-peer network.

## Comparison With Existing Systems

These systems serve different purposes. The comparison describes their native data models and distribution mechanisms rather than every capability achievable through extensions or application-specific tooling.

| Capability | BitTorrent v1 | BitTorrent v2 | IPFS / UnixFS | Git | Arbiv v1 |
| --- | --- | --- | --- | --- | --- |
| Individual file identity | Torrent-dependent | Per-file Merkle root for non-empty files | Profile-dependent CID | Blob object ID | Universal `file_root` within suite |
| Verification granularity | Torrent piece | 16 KiB base blocks | Configurable blocks | Whole object | 16 KiB reusable base blocks |
| Deduplicated, layout-independent file-set ID | Not native | Not native | Not native to UnixFS | Not native | `content_root` |
| Filename-independent hierarchy ID | Not native | Not native | Not native to UnixFS | Not native | `struct_root` |
| Collection composition | External tooling | External tooling | Linked DAGs | Trees / submodules | Mounted manifest DAGs |
| Historical model | Immutable release | Immutable release | Immutable DAGs | Commit DAG | Optional append-verifiable operation log |
| Cross-collection sharing | Client-level reuse | Per-file reuse | Content-addressed blocks | Shared objects | Shared file and structure identities across independent collections |
| Independent offline representation | `.torrent` metadata | `.torrent` metadata | UnixFS / CAR | Object database | Canonical manifests / `.arbiv` |
| Distribution coupling | Torrent swarm | Torrent swarm | Block exchange | Repository sync | Transport-agnostic (5 address scopes) |

## Explicit Tradeoffs

- **`content_root` is not directly composable from child roots:** Computing a recursive `content_root` requires the globally sorted, deduplicated union of descendant file inventories, since child inventories may overlap or interleave in the global ordering. Recursive `content_root` is therefore optional when `mounts` is present, whereas each mounted subtree contributes a single constant-size descriptor to its parent's `struct_root` computation regardless of the mounted archive's size.
- **Canonical serialization is not delta-stable:** Because directory inventories sort by `(kind, root, name)` in breadth-first order, a small logical revision can reorder entries, shift BFS occurrence ordinals, and change serialized manifest bytes across multiple 16 KiB body blocks. Independently mounted manifests provide revision boundaries that limit the scope of such changes.
- **`log` manifests carry the full operation sequence:** Extending `log_root` verifies in `O(delta + log m)`, but each serialized `"log"` manifest lists all historical adds and tombstones so any offline verifier can validate tombstone semantics independently.
- **Tombstones are not physical deletion:** A tombstone removes a file slot from the live snapshot (`struct_root` and `content_root`) while preserving log continuity. It does not erase prior history, force peers to delete local bytes, or provide confidentiality.
- **A root is not a backup:** A cryptographic identifier can authenticate recovered information, but cannot reconstruct missing bytes or manifests. Long-term preservation still requires redundant copies of both payloads and archival metadata.
- **Fine-grained repair requires verification data:** A `file_root` alone is sufficient for whole-file verification. Localizing damage to individual leaves requires authenticated hashes or proofs at the corresponding granularity.
- **Stable file identities favor exact copies:** Renaming or moving a file preserves its identity, but recompressing, transcoding, or modifying its bytes produces a different `file_root`, even when the human-readable information appears identical.
- **Stable identifiers are not private identifiers:** Identical files intentionally share the same identity across collections. Publishing or querying an identifier can reveal interest in recognizable content even when its filename is never disclosed. Applications seeking lower-disclosure discovery can layer pull-side offline matching—such as distributing compact probabilistic set filters (Bloom, Binary Fuse, or Golomb-Coded sets) or fixed prefix buckets over `file_root`s—without modifying Core.

## Trust & Security Model

Arbiv verifies content against a trusted identifier. It does not establish who published that identifier, when it was published, whether it represents the latest release, or what security properties a given transport provides.

| Property | Provided by Arbiv v1 |
| --- | --- |
| Verify exact file bytes and length against `file_root` | Yes |
| Verify exact manifest contents against `manifest_id` | Yes |
| Verify live file-set membership against `content_root` | Yes |
| Verify historical operation inclusion against `log_root` | Yes |
| Verify current log-slot liveness from an Add proof alone | No |
| Verify log continuity from authenticated prior state | Yes |
| Authenticate publisher identity | No (companion layer) |
| Establish historical publication time independently | No |
| Establish snapshot freshness or prevent equivocation | No (external witnessing may help detect equivocation) |
| Guarantee continued availability or recovery | No |

Network transport properties (encryption, peer authentication, anonymity, and hosting policies) are defined by whichever transport or companion distribution protocol an application uses.

## Deliberate Non-Goals

To keep `v1.0.0` small, auditable, and durable for decades, Arbiv intentionally excludes:

- Blockchains, tokens, or built-in incentive layers.
- Mandatory network transports or peer wire protocols (left to companion specifications).
- Central registries, naming authorities, universal catalogs, or mutable DNS/PKI pointers.
- Mandatory search engines, DHTs, tracker wire protocols, or peer discovery networks (left to companion specifications).
- Semantic equivalence between differently encoded files.
- A requirement to migrate existing collections into an Arbiv-specific storage layout.
- Mandatory compression, at-rest encryption, or erasure coding (handled above or below the archive layer).
- Automatic execution of downloaded content (attributes are strictly application-defined metadata).
- Forced storage obligations or automatic mirroring.
