# Arbiv: A Content-Addressed Architecture for Independent Digital Preservation

*From arbor (tree) and archive.*

Arbiv Contributors  
December 2026 | Revision 1.0 (Arbiv Core v1.0.0) | License: MIT-0

**Abstract.** Digital preservation depends on copies of information maintained by independent individuals, institutions, and distribution systems. Identical files frequently occur across multiple collections under different names, directory structures, and distribution formats. When an original publisher disappears, surviving copies may remain difficult to recognize and reassemble, even when the underlying information has been preserved.

We present Arbiv, an offline-verifiable, content-addressed archival architecture that separates the identity of information from its organization, publication, and distribution. Arbiv defines five complementary cryptographic identities corresponding to byte strings, unordered content sets, recursive directory structures, append-verifiable operation histories, and exact archival publications. Independently maintained archives compose into larger hierarchies while preserving structural equivalence with their flattened representations.

These identities share a common Merkle Mountain Range construction for authenticated byte strings and collections. File contents and canonical manifest bodies use fixed 16 KiB blocks with conventional SHA-256 primitive digests, permitting verification work to be shared with compatible systems, including BitTorrent v2. The same aligned subtrees serve as units of streaming and parallel computation, reusable verification caches, compact inclusion proofs, and targeted recovery.

The architecture allows payloads, archival descriptions, verification evidence, and independent testimony to be preserved by different participants without requiring a common storage layout, mandatory network, central registry, or single custodian. A reference implementation demonstrates cross-publication structural traversal, selective authentication of archival metadata, and verification of recovered file regions using independent metadata and byte sources.

## 1. Introduction

Digital libraries rarely disappear all at once. A server goes offline, a domain expires, an institution shuts down, or a large torrent loses its last complete seeder. Yet in many cases much or all of the vanished collection still exists somewhere—scattered across personal backups, university mirrors, renamed folders, and overlapping releases maintained by people who never coordinated with one another.

Even when storage and bandwidth are available, a fundamental obstacle remains: identity. Whole-file checksums recognize identical bytes but do not describe how those files form collections. BitTorrent v1 verifies pieces of a collection-wide byte stream whose boundaries may depend on neighboring files, prompting proposals such as BEP 38 [15] to help clients hunt for duplicate local files across torrents. Git and other content-addressed systems identify individual objects independently, but their directory identities generally incorporate entry names and other representation-specific metadata. A checksum of a serialized archive identifies that particular container rather than the abstract collection it holds.

These mechanisms answer different questions well. What is often missing is a common archival model in which the identity of individual files, unique holdings, recursive organization, historical operations, and exact publications can be expressed and compared independently.

Arbiv does not introduce a new cryptographic primitive, storage engine, or peer-to-peer transport. Its contribution is a unified archival identity model built from established authenticated data structures and deterministic serialization. By distinguishing five complementary notions of archival equivalence, applying one shared Merkle construction to both payloads and canonical manifest bodies, and exposing conventional 16 KiB SHA-256 primitive block digests, Arbiv allows surviving copies, catalogs, verification caches, and historical witnesses to reinforce one another across changing infrastructure.

**Arbiv standardizes the identity and verification of information, not the infrastructure responsible for keeping it alive.**

## 2. Five Identities of an Archive

Asking whether two archives `A` and `B` are "the same" is underspecified. They may hold the same unique files under different folders, preserve the same folder groupings under translated filenames, commit to the same append-only history after a rename, or be byte-for-byte identical publications. One hash cannot both distinguish and ignore the same differences.

Arbiv resolves this by projecting an archive onto five complementary identities, each modeling a distinct abstract object and assigned an independent address scope (`1` through `5`):

| Scope | Identity | Abstract Object | Equality Disregards |
| --- | --- | --- | --- |
| 1 | `manifest_id` | Canonical document (publication) | Outer wrapper hints, transport, external attestations |
| 2 | `log_root` | Ordered add/delete sequence | Snapshot-specific paths, folder layout, attributes |
| 3 | `dir_root` / `struct_root` | Recursive typed set | Filenames, attributes, repeated identical siblings, sharding |
| 4 | `content_root` | Finite flat set | Directory nesting, filenames, copy multiplicity, metadata |
| 5 | `file_root` | Byte string (file or manifest body) | Filename, path, containing archive, distribution channel |

All five scopes use full 32-byte SHA-256 digests (`hash_suite = 1`) and compact `arbiv:?s=<scope>:<suite>:<id>` URIs (ascending precedence `1 > 2 > 3 > 4 > 5`), with empty-state roots (`EMPTY_LOG_ROOT`, `EMPTY_DIR_ROOT`, `EMPTY_CONTENT_ROOT`, `EMPTY_FILE_ROOT`) rejected as standalone URI or query targets.

Consider three publications containing the same underlying files:

| Publication | Transformation | `content_root` | `struct_root` | `manifest_id` |
| --- | --- | --- | --- | --- |
| A | Original library (`Books/Hamlet`, `Books/Macbeth`) | `C1` | `S1` | `M1` |
| B | Renamed and sharded (`Library/Play1`, `Library/Play2`, mounted) | `C1` | `S1` | `M2` |
| C | Regrouped into separate folders (`Denmark/Hamlet`, `Scotland/Macbeth`) | `C1` | `S2` | `M3` |

All three share `C1` because their unique file holdings match. Publications `A` and `B` also share `S1` because their recursive directory groupings match despite renames and manifest sharding, while `C` receives a distinct structural root `S2`. All three retain distinct publication identities (`M1`, `M2`, `M3`) preserving their exact names, layouts, and metadata.

The content identity `content_root` is computed by collecting the unique live `(file_root, length)` pairs across the resolved collection, sorting them by raw `file_root` bytes, and committing to the resulting sequence through the shared MMR construction described in §3. Each content leaf is `H(0x04 || file_root || uint64_be(length))`, allowing a membership proof to authenticate both file identity and declared length.

### Complementary Equivalence Relations

For any archive `A`, denote its content, structural, log (when in log mode), and manifest identities by `C(A)`, `S(A)`, `L(A)`, and `M(A)`, and let `F(A)` denote its set of unique live `file_root` values. Here `C(A)` denotes the content identity derived from the resolved live inventory (where that unique live-file inventory is representable under the applicable `hash_suite`), whether or not the optional `content_root` field is serialized in the publication. Under SHA-256 collision resistance on fully resolved, semantically valid archives, these identities form a hierarchy of complementary equivalence relations:

- **Publication equivalence:** `M(A) = M(B)` implies equality of all declared roots (`C`, `S`, and `L` where present).
- **Structural equivalence implies unique file holdings:** Flattening any abstract directory set `D` recursively (`flatten(D) = { r : (1, r) in D } union Union_{(0, d) in D} flatten(d)`) depends only on `D`, so `S(A) = S(B) => F(A) = F(B)`. When archives are backed by verified payload bytes (binding each `file_root` to its true byte length), `S(A) = S(B) => C(A) = C(B)`. The converse does not hold: `C(A) = C(B)` does not imply `S(A) = S(B)`.
- **Historical equivalence implies live content holdings:** A semantically valid operation sequence determines which Add slots remain live, so `L(A) = L(B) => C(A) = C(B)`, without constraining how those files are organized into directories.
- **Structure and history are independent:** Two archives may share `S` with different acquisition histories, or share `L` while presenting different directory layouts.

Arbiv is therefore not attaching five redundant hashes to an archive; it is naming five distinct mathematical views projected from that archive.

## 3. File Identity and the Shared Merkle Construction

Throughout this paper, `H` denotes SHA-256, `||` denotes byte concatenation, and multi-byte integers in hash preimages use unsigned big-endian encoding.

Every Arbiv-native Merkle commitment—`file_root`, `body_root`, `content_root`, `dir_root` / `struct_root`, `log_root`, and companion `sigs_root`—shares one parameterized construction: a **base Merkle Mountain Range (MMR)** [3] with **RFC 9162 §2.1-style right-to-left peak bagging** [4] and an explicit root commitment binding `root_count`.

Given an ordered sequence of `n >= 1` leaves, the base MMR partitions `n` according to its binary representation into `p = popcount(n)` perfect binary trees ("mountains") ordered strictly decreasing by height. Every base-MMR internal node binds its domain tag and explicit height `uint8(h)` as `H(TAG_NODE || uint8(h) || left || right)`. The `p` mountain peaks are folded right-to-left with `TAG_BAG`, and finalized with `H(TAG_ROOT || uint64_be(root_count) || bagged_peaks)`. Empty sequences (`n = 0`) hash directly to `H(TAG_ROOT || uint64_be(0))`.

For non-empty files (`L > 0`), the byte string is divided sequentially into `n = (L - 1) / B + 1` fixed 16 KiB (`B = 16,384`-byte) blocks `D[0] .. D[n - 1]`, with the final block hashed over its exact remaining bytes (`1 <= |D[n - 1]| <= 16,384`) and no data padding. Each block is hashed in two steps: first to its plain SHA-256 primitive digest `b[i] = H(D[i])` (no prefix, index, or length framing), and second to its domain-separated Arbiv file leaf `l[i] = H(0x00 || b[i])`. Empty files (`L = 0`) map to `EMPTY_FILE_ROOT = H(0x03 || uint64_be(0))`.

```text
                ┌──────────────────────────┐
                │        file_root         │
                └────────────▲─────────────┘
                             │ H(0x03 || uint64_be(L) || A)
                ┌────────────┴─────────────┐
                │  A = H(0x02 || P2 || P0) │   Right-to-left peak bag
                └▲────────────────────────▲┘
                 │                        │
      ┌──────────┴──────────┐             │
      │    Peak P2 (h=2)    │             │
      └▲───────────────────▲┘             │
       │                   │              │
  ┌────┴────┐         ┌────┴────┐         │
  │   h=1   │         │   h=1   │         │    Internal: H(0x01 || h || left || right)
  └▲───────▲┘         └▲───────▲┘         │
   │       │           │       │          │
 ┌─┴─┐   ┌─┴─┐       ┌─┴─┐   ┌─┴─┐      ┌─┴─┐
 │l0 │   │l1 │       │l2 │   │l3 │      │l4 │  Leaf:      l[i] = H(0x00 || b[i])
 └─▲─┘   └─▲─┘       └─▲─┘   └─▲─┘      └─▲─┘
   │       │           │       │          │
 ┌─┴─┐   ┌─┴─┐       ┌─┴─┐   ┌─┴─┐      ┌─┴─┐
 │b0 │   │b1 │       │b2 │   │b3 │      │b4 │  Primitive: b[i] = SHA256(D[i])
 └─▲─┘   └─▲─┘       └─▲─┘   └─▲─┘      └─▲─┘
   │       │           │       │          │
 ┌─┴─┐   ┌─┴─┐       ┌─┴─┐   ┌─┴─┐      ┌─┴─┐
 │D0 │   │D1 │       │D2 │   │D3 │      │D4 │  16 KiB blocks (1 <= |D4| <= 16 KiB)
 └───┘   └───┘       └───┘   └───┘      └───┘
```

Separating `b[i]` from `l[i]` achieves two goals at once. Within Arbiv Core, commitment hashes use distinct single-byte domain tags (`0x00..0x10`), while base-MMR internal nodes additionally encode their height; the construction requires neither phantom leaves nor duplicated siblings. Outside Arbiv, the primitive digests `b[i]` are conventional SHA-256 block hashes—identical to the 16 KiB block hashes of BitTorrent v2 (BEP 52) [14]. A bridge importing a BitTorrent v2 payload computes SHA-256 once per 16 KiB block and feeds the exact same digest to both trees; for any non-empty file of at most 16 KiB, `file_root` can be computed directly from an ordinary whole-file SHA-256 checksum and exact byte length.

## 4. Structural Identity and Composable Sharding

Large collections routinely outgrow a single curator or a single manifest. Arbiv allows independently published archives to compose into larger hierarchies while preserving their shared structural identity.

Every directory `D` projects each immediate child to a 33-byte typed structural descriptor `(kind, root)`: `(0x00, dir_root)` for a direct subdirectory or mounted child archive, and `(0x01, file_root)` for a direct live file. Duplicate descriptors within `D` collapse to one entry, the remaining set is sorted in raw 33-byte lexicographical order, each unique descriptor is hashed into a tagged directory leaf `H(0x0C || kind || root)`, and `dir_root(D)` is the base MMR over those leaves (`EMPTY_DIR_ROOT` if empty). The archive's `struct_root` is `dir_root([])`.

Because the structural projection retains only `(kind, root)`—discarding names and whether child directories are described locally or mounted from another manifest—replacing a local subtree with an equivalent mounted child preserves the containing directory's structural identity:

```text
  Monolithic Archive (manifest_id = M1)        Mounted Hierarchy (manifest_id = M2)
  ┌────────────────────────────────────┐       ┌────────────────────────────────────┐
  │ Root  struct_root = S              │       │ Root  struct_root = S              │
  │  ├─ (0x00, dr_books)  "Books"      │       │  ├─ (0x00, dr_books)  "Library" ───┼──┐
  │  │   ├─ (0x01, fr_h)  "Hamlet"     │       │  │   [mount: manifest_id = M_sub]  │  │
  │  │   └─ (0x01, fr_m)  "Macbeth"    │       │  └─ (0x01, fr_r)      "README"     │  │
  │  └─ (0x01, fr_r)      "README"     │       └────────────────────────────────────┘  │
  └────────────────────────────────────┘                                               │
                                               ┌────────────────────────────────────┐  │
                                               │ Child Archive (manifest_id = M_sub)│◄─┘
                                               │ Root  struct_root = dr_books       │
                                               │  ├─ (0x01, fr_h)  "Hamlet.txt"     │
                                               │  └─ (0x01, fr_m)  "Macbeth.txt"    │
                                               └────────────────────────────────────┘
               S(Monolithic) == S(Mounted),    while    M1 != M2
```

A parent manifest records only each mount's path, `manifest_id`, and `struct_root`, allowing the parent to verify its own `struct_root` offline without fetching child manifests. The same child archive can be mounted into many independent collections as a Merkle DAG, and unchanged child `manifest_id`s are reused verbatim across successive parent releases. Moreover, every non-empty directory—including intermediate directories never published as standalone manifests—carries a Scope 3 `dir_root`, enabling applications to recognize and traverse equivalent subcollections embedded inside unrelated archives.

Grouping remains significant: placing two distinct file identities in one folder yields a different `struct_root` from placing them in two separate folders, and an empty directory differs from a directory containing an empty subdirectory. A named directory inventory in a manifest is simply a curatorial enrichment of its underlying structural set.

## 5. Canonical Manifests and Progressive Verification

An Arbiv manifest is encoded as exactly one RFC 8949 §4.2.1 Core Deterministic CBOR map [25] with integer top-level keys `0..12`, ensuring that identical complete manifest data models serialize to identical bytes.

The map splits cleanly at the start of key `7` (`dirs`) into a bounded header and an arbitrary-length body. The header includes the top-level CBOR map header, while the body begins with the encoded key `7` itself; both are contiguous slices of the original canonical document. Keys `0..6` form `header_bytes` (`version`, `hash_suite`, `mode`, `body_root`, optional `log_root`, `struct_root`, and optional `content_root`). Every valid v1 manifest starts with a fixed 42-byte prefix placing `body_root` at offsets `[10, 42)`, and every valid header has one of three exact lengths: `77` bytes (mounted set without `content_root`), `112` bytes (set with `content_root`, or log without `content_root`), or `147` bytes (log with `content_root`). Keys `7..12` form `body_bytes`—breadth-first directory inventories sorted by `(kind, root, name)`, optional log tombstones, advisory `name`, sorted lineage `parents`, publication `attrs`, and sparse BFS-ordinal occurrence `entry_attrs`.

```text
  ┌────────────────────────────────────────────┐
  │ Canonical Manifest (Deterministic CBOR)    │
  │ ┌────────────────────────────────────────┐ │
  │ │ Header (77, 112, or 147 bytes)         ├─┼──► H(0x10 || header) = manifest_id
  │ │  version, hash_suite, mode             │ │                        (Scope 1)
  │ │  struct_root, [log_root], [content_rt] │ │
  │ │  ┌──────────────────────────────────┐  │ │
  │ │  │ body_root  (bytes 10..42)        │  │ │
  │ │  └────────────────▲─────────────────┘  │ │
  │ └───────────────────┼────────────────────┘ │
  │                     │ file_root(body)      │
  │ ┌───────────────────┴────────────────────┐ │
  │ │ Body (dirs, [tombstones], [name],      │ │
  │ │       [parents], [attrs], [entry])     │ │
  │ │ ┌──────┐ ┌──────┐ ┌──────┐ ┌──────┐    │ │
  │ │ │16 KiB│ │16 KiB│ │16 KiB│ │ ...  │    │ │  Scope 5 blocks, verified
  │ │ └──────┘ └──────┘ └──────┘ └──────┘    │ │  progressively via body_root
  │ └────────────────────────────────────────┘ │
  └────────────────────────────────────────────┘
```

The manifest body is committed as an ordinary Scope 5 byte string (`body_root = file_root(body_bytes)`), and `manifest_id = H(0x10 || header_bytes)`. Because `header_bytes` binds the map size, interpretation fields, and `body_root` (which binds exact `body_bytes` and its byte length), `manifest_id` uniquely fixes the entire canonical manifest. Yet a reader with a small metadata budget can fetch up to the first `147` bytes to authenticate `header_bytes` immediately, obtain `body_root` and all declared collection roots, authenticate the exact body length via a Scope 5 peak bootstrap, and authenticate selected 16 KiB body ranges progressively.

Authenticating the header establishes the publication's declared commitments, but does not independently establish the semantic validity of its body, the correctness of mounted descendants, or the availability of any payload; likewise, authenticating an isolated 16 KiB body block does not establish CBOR parsing boundaries, semantic validity, or random-access filename lookup inside a monolithic manifest. Arbiv therefore separates three progressive metadata capabilities: authenticating arbitrary manifest-body byte ranges via `body_root` (Scope 5), browsing structural inventories by structural identity (`dir_root`, Scope 3), and navigating exact named publication branches via mounted manifests (`manifest_id`, Scope 1). Complete publication validation additionally requires verifying the complete body commitment and Core manifest rules.

## 6. Append-Verifiable History

Living archives—newspapers, scientific datasets, software releases—grow over years while occasionally removing superseded or erroneous files. Arbiv keeps declarative curatorial lineage (`parents`, a sorted list of preceding `manifest_id`s supporting forks and merges) separate from append-verifiable operational history (`log_root`).

In `log` mode, every file addition occupies an integer slot `j` with leaf `H(0x08 || 0x01 || file_root || uint64_be(length))`. Removing a file appends a tombstone leaf `H(0x08 || 0x00 || target_file_root || uint64_be(target_slot))` with `target_slot < j`. Live files carry their Add slot index in `dirs`, while `tombstones` pairs each deleted Add with its Delete slot (`[delete_slot, target_slot, file_root, length]`). Writing `N_live` for live file entries and `N_deleted` for tombstones, all live slots, target slots, and delete slots form an exact bijection over `0 .. M - 1` where `M = N_live + 2 * N_deleted`. Meanwhile `struct_root` and optional `content_root` reflect only the live snapshot.

Because appending leaves to a base MMR never alters any previously completed mountain, a follower holding the `popcount(m1)` peaks of an earlier snapshot `m1` verifies continuity to `m2 > m1` by hashing only the `m2 - m1` new entries:

```text
  Verified snapshot m1 = 3                         Extended snapshot m2 = 5
  ┌───────┐      ┌───────┐                         ┌───────────────┐      ┌───────┐
  │ P1    │      │ P0    │                         │ New P2        │      │ New P0│
  │ (h=1) │      │ (h=0) │                         │ (h=2)         │      │ (h=0) │
  └──▲─▲──┘      └───▲───┘                         └──▲─────────▲──┘      └───▲───┘
     │ │             │                                │         │             │
    e0 e1            e2             + e3, e4  ───►  ┌─┴─┐     ┌─┴─┐          e4
                                                    │P1 │     │h=1│
                                                    └───┘     └▲─▲┘
                                                    (reused)   │ │
                                                              P0 e3
                                                           (reused)
```

The verifier then bags the extended peaks, applies the new operation-count commitment, and compares the result with the expected `log_root` of the later snapshot. Extending verified peaks proves strict historical continuity in `O((m2 - m1) + log m1)` time and `O(log m2)` memory. Confirming full tombstone validity—that every Delete targets a prior, not-yet-deleted Add—requires the referenced historical entries, which every serialized log manifest retains so offline verifiers can check the full history independently.

Because every operation occupies a permanent 0-based serial slot, `log_root` also serves as an authenticated random-access index without requiring the full manifest. Through Scope 2 `LIST_*` queries (`arbiv-query`), mirrors holding verified `m1` peaks can sync incrementally by fetching only the newly appended `[m1 .. m2 - 1]` 41-byte entries (retaining prior slot and deletion state if they also track live inventory across prior-slot tombstones), while clients seeking a specific historical record can request individual slots (`count = 1`) or aligned power-of-two pages (up to 512 entries) with `O(log m)` proofs. This fits chronological streams of self-describing records—such as sequential publications, time-series feeds, or blockchain initial block download, where each block is a file and tombstones represent chain reorganizations without rewriting prior mountains. When an application's records expose a searchable key that is monotonic across the relevant operation slots, and that key can be determined at each probe, clients can locate records by bisection in `O(log m)` probes; streams involving retractions, reorganizations, or replacements may require additional application-specific indexing or search procedures (and an isolated Add proof establishes historical inclusion rather than current liveness unless checked against the tip or self-authenticating record rules such as a consensus header chain). Finally, because a `set` parent manifest may mount `log` children, very long-lived streams can seal finalized historical ranges into immutable `set` shards while mounting a single active `log` child for ongoing appends and rollbacks. Such epoch rotation is an application-level publication transition rather than an append extension of the prior `log_root`: sealing a log into a `set` preserves its selected live inventory, not its operation order or tombstones, so applications requiring cross-epoch history verification should retain the preceding canonical log manifests and checkpoints.

## 7. Parallel Construction and Verification Caches

An MMR fixes the **shape** of the commitment tree, not the order in which it must be computed. Sequential left-to-right streaming holds at most `64` stack entries (`<= 2 KiB` of digest storage, excluding I/O buffers and hashing state), but any implementation can instead divide `n >= 1` leaves into `q = floor(n / 2^k)` aligned worker subtrees of `2^k` leaves plus `r = n mod 2^k` tail leaves (`0 <= k < 64`):

```text
   Worker 0         Worker 1         Worker 2         Worker 3        Tail
  [0 .. 2^k)      [2^k .. 2*2^k)  [2*2^k .. 3*2^k) [3*2^k .. 4*2^k)  [4*2^k .. n)
      │                │                │                │              │
      ▼                ▼                ▼                ▼              ▼
  ┌────────┐       ┌────────┐       ┌────────┐       ┌────────┐     ┌────────┐
  │  W0    │       │  W1    │       │  W2    │       │  W3    │     │ tail   │
  │(h = k) │       │(h = k) │       │(h = k) │       │(h = k) │     │ peaks  │
  └───┬────┘       └───┬────┘       └───┬────┘       └───┬────┘     └───┬────┘
      └────────┬───────┘                └────────┬───────┘              │
               ▼                                 ▼                      │
       mmr_peaks(W0..W3, TAG_NODE, start_h = k)  +  tail_peaks  ───►  Bag & Root
```

Each worker processes its contiguous aligned range independently and returns one 32-byte height-`k` base-MMR commitment. Because `q * 2^k` and `r` occupy disjoint bits of `n`, reducing the `q` worker outputs starting at height `k` and appending the `popcount(r)` tail peaks recovers the exact canonical peaks (`popcount(q) + popcount(r) = popcount(n)`). Workers need not even share the same height `k`: any non-overlapping partition into aligned perfect subtrees reduces identically provided equal-height canonical siblings are combined.

For any `n >= 1` leaves, the construction also hits the exact lower bounds for ordinary binary Merkle trees:

- **Minimum binary hashing work (`n - 1`):** Decomposing `n = sum(2^(h_i))` into `p` mountains yields `sum(2^(h_i) - 1) = n - p` internal hashes, and bagging the `p` peaks takes `p - 1` hashes, for `(n - p) + (p - 1) = n - 1` binary combinations total.
- **Optimal worst-case depth (`ceil(log2(n))`):** Any binary tree over `n` leaves has maximum depth at least `ceil(log2(n))`. If `n` is a power of two, the single perfect mountain has height `log2(n)`. Otherwise, writing `h = floor(log2(n))`, the largest mountain has height `h` and the remaining leaves form a recursively bagged right subtree of height at most `h`, giving maximum depth `h + 1 = ceil(log2(n))` for both inclusion proofs and ideal parallel binary-combination span.

**The intermediate results of parallel computation are themselves reusable verification data.** For `k >= 1` and `q >= 1`, the `q` worker outputs form the `hashes` component of a valid layer-`k` `hash_cache` when accompanied by the applicable tail peaks (`popcount(r)` peaks when `r > 0`). At `k = 0`, layer-0 file caches store the raw primitive SHA-256 block digests `b[i]` directly—matching BEP 52 block hashes universally, and matching BEP 52 piece-layer data verbatim when the torrent's piece length is 16 KiB and the corresponding piece-layer entry is present.

Consider a 1 TiB (`2^40`-byte) file containing `2^26 = 67,108,864` 16 KiB leaves:

| Verification Granularity | Cache Layer `k` | Raw Hashes per TiB | Raw Hashes per PiB |
| --- | --- | --- | --- |
| 16 KiB (primitive SHA-256) | 0 | 2 GiB | 2 TiB |
| 64 KiB | 2 | 512 MiB | 512 GiB |
| 1 MiB | 6 | 32 MiB | 32 GiB |
| 16 MiB | 10 | 2 MiB | 2 GiB |
| 64 MiB | 12 | 512 KiB | 512 MiB |

*Analytical figures for large aligned files (32 bytes per complete node), excluding per-file metadata, partial final blocks, and tail peaks.*

Hashing that 1 TiB file with worker height `k = 12` (64 MiB per job) runs 16,384 independent jobs whose 512 KiB of combined commitments serve immediately as a layer-12 `hash_cache`, while proving any single 16 KiB leaf against `file_root` requires only 26 sibling hashes (832 bytes). One aligned subtree thus serves as the unit of parallel hashing, caching, querying, and localized repair, and different participants can retain different layers for the same `file_root` without fragmenting its identity.

## 8. Digital Archaeology and Verifiable Recovery

Each Arbiv MMR supports inclusion proofs containing at most `ceil(log2(n))` sibling hashes for a tree of `n` leaves. By composing these proofs across successive commitments, small fragments of information can be linked cryptographically to much larger collections without transferring the rest of the archive.

```text
  Structural Proof Chain (Scope 3)              Content Proof Chain (Scope 4)
  ────────────────────────────────              ─────────────────────────────
  Vanished Library: struct_root = S             Vanished Library: content_root = C
                    ▲                                             ▲
                    │ Scope 3 proof: O(log m)                     │
             ┌──────┴───────┐                                     │ Scope 4 proof:
             │   dir_root   │  Subcollection                      │ O(log m)
             └──────▲───────┘                                     │
                    │ Scope 3 proof: O(log m)                     │
             ┌──────┴───────┐                             ┌───────┴───────────┐
             │  file_root   │                             │ (file_root, len)  │
             └──────▲───────┘                             └───────▲───────────┘
                    │ Scope 5 proof: O(log n)                     │ Scope 5 proof: O(log n)
             ┌──────┴───────┐                             ┌───────┴───────────┐
             │ 16 KiB block │                             │   16 KiB block    │
             └──────────────┘                             └───────────────────┘
```

### 8.1 Reconstructing Lost Collections

Suppose a historical commitment to a lost collection survives alongside partial catalogs, structural inventories, individual file identities, or retained inclusion proofs. Archivists can search personal backups, institutional mirrors, and legacy BitTorrent collections for matching Scope 3 structural identities or Scope 5 file identities, independently of their present filenames and locations. A surviving subcollection may be recognized even if every file and directory within it has been renamed. Because Scope 3 and Scope 5 identities are uniform 32-byte digests, catalogs or recovery initiatives can also distribute compact probabilistic set filters (such as Bloom, Binary Fuse, or Golomb-Coded filters) over missing or endangered `file_root`s, enabling holders to test large local inventories offline without disclosing unrelated holdings. Where the necessary membership evidence survives, recovered objects can be linked cryptographically to the historical collection without retrieving its complete inventory. The recovered bytes and their historical membership proofs need not be supplied by the same participant.

A root commitment alone cannot enumerate its unknown contents or reconstruct missing inclusion proofs. Preserving inventories and verification evidence is therefore valuable independently of preserving payload bytes.

### 8.2 Verifiable Recovery Bounties

An institution, preservation group, or collector seeking missing pieces of a vanished archive can publish a recovery request or bounty keyed directly to an exact cryptographic target—providing an objective, independently verifiable acceptance criterion for the requested bytes or archival object:

| Recovery Target | Objective Acceptance Criterion |
| --- | --- |
| Missing file | Submitted bytes reproduce the expected `file_root` |
| Missing named catalog | Canonical manifest validates against the expected `manifest_id` |
| Missing subcollection | Reconstructed structure reproduces the expected `dir_root`, with required payloads separately verified |
| Damaged file region | Replacement 16 KiB blocks authenticate at the specified leaf positions |
| Historical membership evidence | Submitted inclusion proof validates against the historical collection commitment |

Recovery requests must distinguish the delivery of payload bytes, canonical archival descriptions, and historical membership evidence. A valid inclusion proof establishes membership in a committed structure, not present possession or delivery of the referenced payload. Similarly, matching structural identities establish equivalent recursive organization, not exact filenames or materialized copy counts. Arbiv Core keeps payment rails, grants, and escrow strictly outside the specification; any coordination mechanism can anchor its release conditions to ordinary Core verification checks.

## 9. Independent Preservation, Distribution, and Testimony

Canonical `manifest_bytes` travel inside an outer definite-length CBOR `.arbiv` wrapper alongside optional unhashed hints (`peers`, `trackers`, `webseeds`), independently verifiable bundled child `manifests`, `hash_cache` layers, and companion extensions. Because outer wrapper fields never enter `manifest_id`, adding hints, verification caches, or endorsements never alters Layer 1 archive identity, and malformed optional wrapper fields are discarded independently.

Preservation need not be performed by a single participant, nor must every participant preserve the same kind of information. A curator may maintain the canonical description of a collection without possessing its payloads. A metadata mirror may preserve manifests and fine-grained verification commitments. An institution may retain complete physical copies of selected subcollections. Individual readers may hold only a handful of files. Independent witnesses may preserve dated commitments to historical publications.

These contributions are complementary. A surviving file becomes useful to every collection referencing its identity; a surviving structural inventory can describe a subcollection shared by otherwise unrelated publications; and surviving verification metadata can authenticate information recovered from sources that were never part of the original distribution system. **Preservation is therefore divisible not only by the quantity of information retained, but also by the kind of evidence preserved.**

Three optional companion specifications illustrate how distribution and testimony layer onto Core without modifying Layer 1 identifiers:

- **Stateless inquiry (`arbiv-query`):** Four binary request/response families (`HASH_*`, `MANIFEST_*`, `PROOF_*`, `LIST_*`) retrieve and verify file subtrees, manifest chunks, collection proofs, and aligned power-of-two collection pages across scopes `1..5` over HTTP, BitTorrent BEP 10 extensions, local IPC, or offline files. Verifiers check responses strictly against caller-supplied expectations (`VERIFIED`, `PENDING`, `REJECTED`, `INVALID`), and responders enforce authorization before bounds checks, assigning unauthorized and unheld targets the same rejection reason.
- **BitTorrent interoperability (`arbiv-bt`):** Imports BitTorrent v1, v2 (BEP 52), and hybrid collections in one streaming pass—sharing each 16 KiB SHA-256 block digest between BEP 52 and Arbiv, and deriving exact `file_root`s directly from `.torrent` metainfo without local payloads when a v2 or hybrid torrent has `piece_length == 16384` or every file `<= 16 KiB`—and carries optional `"arbiv.bt.v1"` source mappings that translate any Arbiv leaf range into ordinary 16 KiB-aligned BitTorrent `REQUEST` calls (1:1 aligned in v2; boundary-sliced locally in v1), while withholding BEP 27 private-torrent sources and tracker URLs by default. Verification metadata reuse is bidirectional: given an authenticated Arbiv layer-0 `hash_cache` and exact file byte length, an implementation can reconstruct the corresponding BEP 52 `pieces root` and applicable piece-layer hashes for different supported BitTorrent piece lengths without rereading payload bytes.
- **Independent testimony (`arbiv-attest`):** Separates publication identity (Layer 1, `manifest_id`) from an append-only Layer 2 MMR of signature or opaque commitments (`sigs_root`) and a 64-byte Layer 3 proof-of-existence commitment (`manifest_id || sigs_root`, or a 32-byte `poe_digest`) suitable for external witnessing in printed media, timestamping services, or public ledgers. Signers endorse `manifest_id` plus an optional claim message (`b""` for bare endorsements, or explicit claims such as `"rebuild:matched"`) offline in any order, and verifiers enforce distinct-key quorums over matching claims.

```text
  Trusted manifest_id ─────────────────────────────────────────────┐
                                                                   ▼
  ┌─────────────────────────┐  manifests + 32-byte digests  ┌─────────────┐
  │ Metadata / Cache Mirror │─ of 16 KiB blocks + proofs ──►│    Local    │
  │   (no payload bytes)    │        (arbiv-query)          │   Verifier  │
  └─────────────────────────┘                               └──────▲──────┘
                                                                   │
  ┌─────────────────────────┐    raw 16 KiB blocks                 │
  │ Ordinary Byte Sources   │─── (BitTorrent / HTTP / ─────────────┘
  │ (unaware of Arbiv)      │     local backups)
  └─────────────────────────┘

  External Testimony (never changes manifest_id):
  [ Layer 1: manifest_id ] + [ Layer 2: sigs_root (MMR) ] ──► [ Layer 3: poe_commitment ]
```

### Trust Boundaries

Arbiv authenticates information relative to an independently trusted commitment. A valid manifest does not establish who published it, whether it is current, or whether its contents are truthful. A valid signature establishes that a particular key signed a particular statement; authorization and interpretation of that statement remain policy decisions. Independently dated witnessing can provide evidence that a commitment existed no later than a particular date, but does not establish continued availability, prevent competing publications, or compel custodians to retain copies.

## 10. Reference Implementation and Demonstration

The Arbiv reference implementation is organized into six standalone component directories within a single repository (`arbiv` [30]): the three frozen Essential specifications—archival core (`arbiv-core` `v1.0.0` [26]), transport-neutral verification queries (`arbiv-query` `v1.0.0` [27]), and attestations (`arbiv-attest` `v1.0.0` [28])—one frozen companion profile for BitTorrent interoperability (`arbiv-bt` `v1.0.0` [29]), and two reference applications (`v0.1.0`) for practical archival utilities (`arbiv-tools`) and local SQLite inventory and verified recovery (`arbiv-index`). Each non-Core component depends only on `arbiv-core` and can be used or packaged independently, while the top-level integration suite exercises their interoperability through canonical test vectors and end-to-end tests. Core, Query, BT, Index, and all four vector suites require only the Python 3.8+ standard library.

Six cross-component demonstrations in `test/interoperability.py` validate the architectural properties over the real binary codecs and CLIs:

| Demonstration | Result |
| --- | --- |
| Structural equivalence | A monolithic library and an equivalent seven-manifest hierarchy produce identical `struct_root`s and distinct `manifest_id`s. |
| Selective traversal | A client traverses authenticated Scope 3 structural inventories across two independent metadata-only providers (`A -> B -> A`) by previously known structural identity and descriptor position without fetching manifests; separate original-name navigation via mounted canonical manifests fetches only 3 of 7 manifests. |
| Independent byte recovery | A metadata- and cache-only provider supplies authenticated primitive digests against which all 5 leaves of a 70,000-byte file are reconstructed and verified from simulated BitTorrent responses. |
| Progressive metadata verification | The 112-byte header of a 65,661-byte manifest is authenticated despite a 1,000-byte complete-assembly limit, after which interior leaf 1 (`16,384` B) and irregular tail leaf 4 (`13` B) are independently retrieved, envelope-checked, and authenticated without complete manifest assembly. |
| Local inventory and recovery | `arbiv-index` reconstructs both the self-archived 6-component Arbiv distribution (from scattered, renamed Git-blob copies) and a multi-branch library (reporting Scope 3 renamed-subcollection matches during coverage analysis and recovering files via Scope 5 candidates), verified by Core against original `manifest_id`s. |
| Live HTTP query binding | A loopback HTTP server (`POST /arbiv-query`, `application/octet-stream`) serves progressive manifest headers, Scope 5 `body_root` proofs, Scope 3 structural listings, Scope 2 serial-slot lookups and tail continuity sync, Query rejections (HTTP 200), and HTTP 400 on malformed wire messages without disrupting subsequent queries. |

The repository also archives and reconstructs itself. Each of the six component directories is represented by an independently verifiable publication generated from its committed Git tree. A seventh umbrella publication incorporates those components through mounted manifests while preserving exact `struct_root` equivalence with the flattened Git-blob source tree (as well as every per-component intermediate `dir_root`). The demonstration independently endorses the Core and umbrella publications using BIP-340 signatures, traverses their structural inventories through binary Scope 3 queries, authenticates the umbrella manifest body through ordinary Scope 5 queries without access to archived payloads, and reconstructs the complete portable regular-file hierarchy from scattered, renamed local copies indexed in `arbiv-index`.

In addition, an independent, unpublished safe-Rust implementation of all four specifications—Core `v1.0.0`, Query `v1.0.0`, Attest `v1.0.0`, and BT Bridge `v1.0.0`—was constructed solely from the four normative specifications and four answer-free vector recipes (`arbiv-core/CORE.md`, `arbiv-query/QUERY.md`, `arbiv-attest/ATTEST.md`, `arbiv-bt/BT-BRIDGE.md`, and each component's `test/VECTORS.md`), without access to informative guides (`MMR.md`), Python reference code, or expected `*.json` vectors. It reproduced all four deterministic vector corpora—`core_vectors.json` (all nine sections, including canonical CBOR manifest bytes, MMR proofs, `hash_cache` entries, and the `2^63 + 3` boundary proof), `query_vectors.json` (all 45 wire messages across all 12 opcodes), `attest_vectors.json` (Layer 2/3 digests, proofs, append-continuity transitions, and wrapper bundles), and `bt_vectors.json` (`.torrent` fixtures, `.arbiv` wrappers, and 16 KiB block request plans)—and subsequently verified the retained verification-only asymmetric fixtures in `profile_vectors.json` across all five standardized signature profiles, including a pure-Rust NIST FIPS 205 `slh-dsa-sha2-128s` verifier. Separately, `arbiv-bt` was qualified against permanently retained external `.torrent` fixtures produced by `libtorrent-rasterbar` and `transmission-create` plus controlled loopback (`127.0.0.1`) 16 KiB block retrieval from an unmodified BitTorrent v1/v2/hybrid peer.

These demonstrations establish interoperability among the reference implementations, external BitTorrent metainfo and loopback block-retrieval compatibility, and initial cross-language specification clarity; they do not yet constitute third-party multi-language adoption, a network-scale performance evaluation, or a demonstration of live public BitTorrent swarm recovery.

### 10.1 Local Inventory and Reconstruction

The standalone `arbiv-index` application maintains a local SQLite inventory associating file and directory identities with their filesystem locations. Individual canonical publications can be generated from previously indexed directories without rereading payload bytes. Imported manifests are retained in canonical form alongside reverse indexes, allowing independently imported mounted children to be resolved and validated through Core `resolve_graph()` as they become available.

Given a target publication, the application estimates recoverable holdings independently of local filenames and organization. During coverage analysis, Scope 3 structural identities recognize equivalent renamed subcollections, while reconstruction materializes the target publication from verified Scope 5 file candidates regardless of local filenames or directory layout. Candidate source bytes are verified against their expected `file_root` and exact byte length before atomic placement, with automatic fallback to alternate indexed copies when a candidate fails verification or is incompatible with the chosen materialization mode.

### 10.2 Practical Filesystem-Scale Evaluation

An exploratory evaluation indexed a local sample directory containing 1,132 regular files (947 unique `file_root`s) and 166 directories (162 unique `dir_root`s) totaling 50.18 GiB (53,876,857,773 bytes), with 8 symbolic links skipped via `--skip-symlinks` and 0 errors, using the standard-library Python reference implementations (`arbiv-index` `v0.1.0` and frozen `arbiv-core` `v1.0.0`) measured with GNU `time -v`:

| Operation | Elapsed | Peak RSS | Result |
| --- | --- | --- | --- |
| Initial scan (`arbiv-index scan`) | 66.63 s | 32.6 MiB | ~771 MiB/s wall throughput (49% CPU); 412 KiB SQLite DB |
| Cached export (`arbiv-index export`) | 0.08 s | 33.0 MiB | 83,675 B `.arbiv` (~74 B/file occurrence; no payload re-read) |
| Metadata validation (`arbiv.py verify`) | 0.06 s | 32.7 MiB | Full canonical CBOR, `body_root`, `struct_root`, and `content_root` check |
| Incremental rescan (`arbiv-index scan`) | 0.09 s | 31.7 MiB | 1,132/1,132 files reused from `(size, mtime_ns)` cache; 0 re-hashed |

Streaming file hashing requires only an `O(log n)` MMR peak stack in addition to I/O buffers and optional verification caches. On this dataset, the complete initial indexing process used 32.6 MiB peak RSS while processing 50.18 GiB of payload data, and single-threaded Python hashing ran at 49% CPU utilization (~1.5 GiB/s per CPU-second), consistent with a substantially I/O-limited workload on this system. These single-system measurements illustrate streaming throughput, bounded memory, and metadata compactness on a large-byte dataset (reproducible on any local directory via `test/bench.py`); they do not evaluate million-file catalog workloads or constitute a controlled multi-workload benchmark.

## 11. Related Work

Arbiv draws on several established lines of research rather than claiming to introduce new cryptographic primitives.

**Authenticated data structures.** Binary hash trees originate with Merkle [1], and tamper-evident append-only logs with persistent subtrees were formalized in Crosby and Wallach's history trees [2]. Todd introduced Merkle Mountain Ranges and peak bagging [3], while Certificate Transparency (RFC 9162 §2.1) [4] standardized the left-full binary split shape Arbiv adopts (with Arbiv's own domain tags, explicit heights, and root counts). Bonneau et al. [5] establish lower bounds on witness-update frequency for succinct append-only accumulators and show that a close variant of the MMR is essentially optimal under their model; these results concern witness maintenance rather than the elementary binary-tree work and depth bounds discussed in §7.

**Content addressing and archival identity.** Venti [6] demonstrated content-addressed deduplication for immutable archival storage, and RFC 6920 [7] standardized location-independent hash-based URIs (`ni:`). Git [8], IPFS / UnixFS [10], and Software Heritage SWHIDs [9] demonstrate immutable content-addressed object graphs and typed intrinsic identifiers; however, Git and SWHID directory hashes incorporate entry names and modes, and UnixFS CIDs depend on chunking and codec parameters. The Dirhash Standard [11] already supports configurable filename-independent recursive directory hashing over sorted lists; Arbiv differs by defining recursive typed-set semantics (collapsing identical sibling descriptors), sharding invariance across mounted manifests, structural membership proofs, and a simultaneous exact publication identity. The recursive structural semantics are also related to bisimulation-based structural summaries in semistructured data and XML indexing [12], where equivalent child relationships can be represented independently of repeated occurrences.

**Distribution and reusable verification.** BitTorrent v1 (BEP 3) [13] and BEP 38 [15] illustrate the practical difficulty of cross-release file reuse without intrinsic file identities, while BitTorrent v2 (BEP 52) [14] introduces per-file SHA-256 Merkle trees over 16 KiB blocks—whose primitive block digests Arbiv deliberately shares while avoiding zero-padded trees and swarm coupling. Metalink (RFC 5854) [17] decouples verification metadata from third-party byte mirrors, PPSPP (RFC 7574) [16] introduces peak-hash bootstrapping for authenticated streaming, and Bao [18] provides outboard Merkle verification data and authenticated range slices over BLAKE3.

**Digital preservation and historical testimony.** BagIt (RFC 8493) [19] standardizes transferable fixity packages and the Oxford Common File Layout (OCFL) [20] standardizes application-independent archival storage layouts; Arbiv leaves physical storage layout unspecified and focuses on portable cryptographic identities. For historical witnessing, Arbiv Attest builds on Haber and Stornetta's document timestamping [21], Bayer, Haber, and Stornetta's tree aggregation [22], Evidence Record Syntax (RFC 4998) [23], and OpenTimestamps [24]. Arbiv Core adopts RFC 8949 Core Deterministic CBOR [25] for canonical manifest serialization.

Arbiv's contribution is not a new cryptographic primitive or a replacement for these systems. It is a common archival identity model in which independently verifiable byte strings, content inventories, recursive organization, operational histories, and exact publications coexist, while the infrastructure used to preserve and distribute them remains replaceable.

## 12. Tradeoffs and Limitations

Arbiv accepts several explicit boundaries to keep its core small and durable:

- **Identifiers are not backups.** A cryptographic root authenticates surviving copies but cannot recreate vanished bytes or manifests. Preservation still requires physical redundancy.
- **Verification evidence must also survive.** A file root permits whole-file verification, but identifying damaged regions or proving historical collection membership requires the corresponding authenticated subtree commitments, inventories, or inclusion proofs. Compact identifiers do not replace the preservation of this evidence.
- **Exact-byte identity only.** Recompressing or changing a single byte yields a new `file_root`, even when human-perceived meaning is unchanged.
- **Universal hashes are correlatable.** Sharing one `file_root` or `dir_root` across collections is intentional; publishing or querying an identifier can reveal possession of or interest in recognizable content without disclosing filenames.
- **Recursive `content_root` is non-compositional.** Whereas each mounted subtree contributes one constant-size structural descriptor to its parent's `struct_root`, computing a recursive `content_root` requires the globally sorted union of descendant live files, so recursive `content_root` is optional on mounted manifests.
- **Canonical serialization is not delta-stable.** Because directory inventories sort by `(kind, root, name)` in breadth-first order, a small logical revision may reorder entries, shift BFS occurrence ordinals, and alter multiple 16 KiB manifest body blocks; independently mounted manifests provide revision boundaries that contain such changes.
- **Log manifests retain full tombstone history.** Continuity verifies in `O((m2 - m1) + log m1)`, but serialized log snapshots retain all historical tombstones for offline slot verification; tombstones mark logical removal and never force physical deletion. Sealing finalized epochs into mounted `set` shards bounds serialized growth as an application-level transition, but preserving cross-epoch historical verifiability requires retaining the prior log manifests and transition policy.
- **Reference implementations are illustrative.** The Python reference tools prioritize readability and standard-library portability over minimum memory footprint or catalog-scale throughput; independent native implementations can achieve much lower memory overhead (for example, bounded or memory-mapped Query providers) while reproducing identical Core identities.
- **No built-in transport, discovery, or freshness.** Core checks content against a trusted identifier. Publisher trust, timestamping, reverse catalogs ("which archives contain `file_root`?"), and network protocols remain independent layers.

## 13. Conclusion

Digital preservation is a problem of continuity across changing circumstances. Files move between disks, collections are reorganized, publishers disappear, institutions merge or close, and distribution protocols become obsolete. The identities of preserved information should not depend on the survival of any one of them.

We have presented an archival architecture that separates the identity of information from the infrastructure responsible for retaining and distributing it. By pairing five complementary identities—for byte strings, flat content sets, recursive structures, append-verifiable histories, and canonical publications—with a single Merkle Mountain Range construction and reusable 16 KiB SHA-256 primitive digests, Arbiv enables independently maintained copies, catalogs, verification caches, recovery proofs, and historical witnesses to reinforce one another offline and across changing networks.

No format can guarantee that copies will be kept, because preservation always depends on people and institutions choosing to retain them. What a format can do is provide a common language through which independently surviving copies can remain recognizable, verifiable, and useful to one another. A preservation ecosystem does not need to begin with a universal network, a universal catalog, or a universal custodian. It can begin with a common identity.

### Acknowledgments

Arbiv v1.0.0 was directed, designed, and integrated by its human author working in a human-in-the-loop collaboration with AI models—primarily Gemini 4 Neon (specification drafting, reference implementations, test suites, and clean-room Rust verification), alongside GPT 6.3 Astra (adversarial review and design critique) and Gemini 4 Carbon (supplementary review passes).

### References

1. R. C. Merkle, "A Digital Signature Based on a Conventional Encryption Function," CRYPTO '87, 1987.
2. S. A. Crosby and D. S. Wallach, "Efficient Data Structures for Tamper-Evident Logging," USENIX Security Symposium, 2009.
3. P. Todd, "Merkle Mountain Ranges," OpenTimestamps design documentation, 2012.
4. B. Laurie, E. Messeri, and R. Stradling, "Certificate Transparency Version 2.0," RFC 9162, December 2021.
5. J. Bonneau, J. Chen, M. Christ, and I. Karantaidou, "Merkle Mountain Ranges are Optimal: On Witness Update Frequency for Cryptographic Accumulators," CRYPTO 2025 (IACR ePrint 2025/234).
6. S. Quinlan and S. Dorward, "Venti: A New Approach to Archival Storage," USENIX FAST, 2002.
7. S. Farrell, D. Kutscher, C. Dannewitz, B. Ohlman, A. Keranen, and P. Hallam-Baker, "Naming Things with Hashes," RFC 6920, April 2013.
8. L. Torvalds and J. C. Hamano, "Git Distributed Version Control System," https://git-scm.com.
9. R. Di Cosmo, M. Gruenpeter, and S. Zacchiroli, "Identifiers for Digital Objects: The Case of Software Source Code Preservation," iPRES, 2018; Software Heritage SWHID Specification v1.2.
10. J. Benet, "IPFS - Content Addressed, Versioned, P2P File System," 2014; Protocol Labs, UnixFS Specification.
11. Dirhash Standard, "A Formal Procedure for Hashing of a Filesystem Directory," Version 0.1.0, https://github.com/andhus/dirhash.
12. T. Milo and D. Suciu, "Index Structures for Path Expressions," International Conference on Database Theory (ICDT), 1999.
13. B. Cohen, "The BitTorrent Protocol Specification," BEP 3, 2008.
14. B. Cohen, "The BitTorrent Protocol Specification v2," BEP 52 (draft), 2017.
15. A. Norberg and C. Brown, "Finding Local Data Via Torrent File Hints," BEP 38 (draft), 2012.
16. A. Bakker, R. Petrocco, and V. Grishchenko, "Peer-to-Peer Streaming Peer Protocol (PPSPP)," RFC 7574, July 2015.
17. A. Bryan, T. Tsujikawa, N. McNab, and P. Poeml, "The Metalink Download Description Format," RFC 5854, June 2010.
18. J. O'Connor, "Bao: Verified Streaming for BLAKE3," https://github.com/oconnor663/bao.
19. J. Kunze, J. Littman, E. Madden, J. Scancella, and C. Adams, "The BagIt File Packaging Format (V1.0)," RFC 8493, October 2018.
20. Oxford Common File Layout (OCFL) Specification, Version 1.1, https://ocfl.io/1.1/spec/.
21. S. Haber and W. S. Stornetta, "How to Time-Stamp a Digital Document," Journal of Cryptology, vol. 3, no. 2, pp. 99–111, 1991.
22. D. Bayer, S. Haber, and W. S. Stornetta, "Improving the Efficiency and Reliability of Digital Time-Stamping," Sequences II, pp. 329–334, 1993.
23. T. Gondrom, R. Brandner, and U. Pordesch, "Evidence Record Syntax (ERS)," RFC 4998, August 2007.
24. P. Todd, "OpenTimestamps: Trust-Minimized Timestamping," https://opentimestamps.org, 2016.
25. C. Bormann and P. Hoffman, "Concise Binary Object Representation (CBOR)," RFC 8949, December 2020.
26. Arbiv Contributors, "Arbiv Core Specification," v1.0.0 (`arbiv-core/CORE.md`).
27. Arbiv Contributors, "Arbiv Query Specification," v1.0.0 (`arbiv-query/QUERY.md`).
28. Arbiv Contributors, "Arbiv Attestation & Proof-of-Existence Companion Specification," v1.0.0 (`arbiv-attest/ATTEST.md`).
29. Arbiv Contributors, "Arbiv BitTorrent Bridge Profile," v1.0.0 (`arbiv-bt/BT-BRIDGE.md`).
30. Arbiv Contributors, "Arbiv Reference Repository and Integration Suite," Essentials & BT Bridge v1.0.0 / applications v0.1.0 (`arbiv`).
