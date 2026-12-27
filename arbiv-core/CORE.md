# Arbiv Core Specification — v1.0.0

Arbiv (from *arbor* + *archive*) is a minimal, content-addressed file and archive format designed for large, sharded, and long-lived collections whose files and archives form a single offline-verifiable graph.

This document defines the immutable archive core: cryptographic identifiers, Merkle proofs, manifests (including sharded `mounts` and lineage `parents`), `.arbiv` wrappers, and addressing. Peer-to-peer distribution, transport bindings, discovery, and attestations are outside this core and may be defined by independent companion specifications.

## Design Principles

- **One global leaf size:** Fixed 16 KiB (`16384`-byte) leaf blocks whose primitive SHA-256 digests are reusable across compatible systems. Larger chunks are higher nodes in the same binary Merkle tree; there is no archive-wide `piece length`.
- **No phantom padding or duplicate nodes:** Every tree uses a base Merkle Mountain Range (MMR) with **RFC 9162 §2.1**-style peak bagging—no zero-padded leaves and no duplicated sibling ambiguity.
- **Decoupled identities:** Separate `file_root` (file bytes), `content_root` (unordered deduplicated set of live files), `struct_root` (filename-free folder nesting), `log_root` (optional append-verifiable MMR history with adds and tombstones), and `manifest_id` (paths, mounts, lineage, and metadata).
- **Full digests, no truncation:** Full 32-byte SHA-256 digests everywhere, with `hash_suite` carried explicitly or inherited from the enclosing manifest or protocol context for future hash agility.
- **Offline-verifiable and transport-independent:** Archive identity and verification never depend on a server, registry, or specific network transport.
- **Zero kitchen sink:** No mandatory `piece layers` in manifests, no bencoding quirks, and no built-in blockchain or token layer.

## Conventions

- **Requirement terminology:** In normative provisions, "must", "must not", and "required" indicate mandatory requirements; "should" and "should not" indicate recommendations; and "may" and "optional" indicate permitted behavior, regardless of capitalization.
- All multi-byte integers in hash preimages are **unsigned big-endian**.
- Byte concatenation is denoted by `||`.
- `popcount(x)` is the number of `1`-bits in unsigned integer `x`.
- `bit_width(x)` is the minimum number of bits needed to represent unsigned integer `x` (`0` for `x == 0`, else `floor(log2(x)) + 1`).
- All range checks on unsigned integers (`a + b <= limit`) must be evaluated in an overflow-safe form (e.g., `a <= limit && b <= limit - a`).
- Ceiling division of a positive `uint64` byte length `L` by block size `B` must be evaluated in overflow-safe form: `n = (L - 1) / B + 1`.
- Protocol name: `Arbiv`. Manifest version: `1`. Spec revision: `v1.0.0`.

## 1. Parameters and Cryptography

### 1.1 Fixed Constants

| Parameter | Value | Description |
| --- | --- | --- |
| B | 16384 | Global leaf block size in bytes (16 KiB) |
| hash_suite | 0x01 | SHA-256 (32-byte output); reserved for future suites |
| D | 32 | Digest length in bytes for suite 0x01 |

A future hash suite assigns a new `hash_suite` byte rather than modifying suite `0x01`.

### 1.2 Domain Separation Tags

Every Arbiv-specific commitment hash begins with a single domain-separation byte. The reusable primitive block digests defined in §2.2 are ordinary SHA-256 hashes of exact block bytes and carry no domain-separation prefix.

| Tag | Purpose |
| --- | --- |
| 0x00 | File leaf (file_root) |
| 0x01 | File base-MMR internal node |
| 0x02 | File bag internal node (RFC 9162 §2.1 order) |
| 0x03 | File root (file_root) |
| 0x04 | Content leaf (content_root) |
| 0x05 | Content base-MMR internal node |
| 0x06 | Content bag internal node (RFC 9162 §2.1 order) |
| 0x07 | Content root (content_root) |
| 0x08 | Log leaf (log_root) |
| 0x09 | Log base-MMR internal node |
| 0x0A | Log bag internal node (RFC 9162 §2.1 order) |
| 0x0B | Log root (log_root) |
| 0x0C | Directory leaf (dir_root / struct_root) |
| 0x0D | Directory base-MMR internal node |
| 0x0E | Directory bag internal node (RFC 9162 §2.1 order) |
| 0x0F | Directory root (dir_root / struct_root) |
| 0x10 | Manifest digest (manifest_id) |

For `hash_suite = 0x01`, let `H(x) = SHA256(x)`.

## 2. Cryptographic Data Structures

### 2.1 Base MMR with RFC 9162-Style Peak Bagging

All four Merkle structures (`file_root`, `content_root`, `log_root`, and `dir_root`/`struct_root`) share a single construction parameterized by domain tags `(TAG_NODE, TAG_BAG, TAG_ROOT)`, a leaf count `n` (`uint64`), and a committed root count `root_count` (`uint64`). The tree uses the RFC 9162 §2.1 left-full split shape with Arbiv-specific domain-tagged node hashing and root commitments.

#### Building Base-MMR Peaks

Given an ordered sequence of `items` at layer `start_h` (e.g., `n` leaves `l[0] .. l[n - 1]` with `start_h = 0`):

```c
// Returns base-MMR peaks ordered strictly decreasing by height.
// Number of peaks equals popcount(items.length); heights match the
// set bits of items.length offset by start_h.
Peak[] mmr_peaks(Hash items[], uint8 TAG_NODE, unsigned start_h = 0) {
    Peak stack[] = [];
    for (uint64 j = 0; j < items.length; j++) {
        Peak cur = { height: start_h, hash: items[j] };
        while (stack.length > 0 && stack.back().height == cur.height) {
            Peak left = stack.pop_back();
            uint8 next_h = (uint8)(left.height + 1);
            cur = {
                height: next_h,
                hash: H(TAG_NODE || next_h || left.hash || cur.hash)
            };
        }
        stack.push_back(cur);
    }
    return stack;
}
```

#### Bagging Peaks (RFC 9162 §2.1 Order)

Following the left-full split rule of RFC 9162 §2.1 (splitting at the largest power of two strictly less than `n`), the base-MMR peaks `p[0], p[1], ..., p[r - 1]` are folded **right-to-left**:

```c
// peaks[] contains popcount(n) base-MMR peak hashes in decreasing height order.
Hash bag_and_root(uint64 root_count, Hash peaks[], uint8 TAG_BAG, uint8 TAG_ROOT) {
    if (peaks.length == 0) {
        return H(TAG_ROOT || uint64_be(0));
    }

    Hash acc = peaks[peaks.length - 1];
    for (int i = (int)peaks.length - 2; i >= 0; i--) {
        acc = H(TAG_BAG || peaks[i] || acc);
    }

    return H(TAG_ROOT || uint64_be(root_count) || acc);
}
```

`mmr_peaks()` and `bag_and_root()` are deterministic construction primitives operating on prevalidated inputs; callers are responsible for enforcing expected peak counts, count bindings, and scope-specific leaf preparation before invoking them.

Properties:

- **Zero phantom padding or duplicate nodes:** Every base-MMR node is computed strictly from real leaves; unpaired peaks are combined directly without duplication.
- **Strict domain separation:** `TAG_NODE` (with height `uint8(h)`) separates base-MMR nodes from `TAG_BAG` nodes, and `TAG_ROOT` binds `root_count`, preventing second-preimage and shape-ambiguity attacks (CVE-2012-2459-class).
- **Optimal worst-case proof size:** Total leaf-to-root proof length is `<= ceil(log2(n))` hashes for every leaf in the tree.
- **Append-only base mountains:** Appending new leaves only merges trailing equal-height mountains; every existing base-MMR node persists unchanged, and each merged peak becomes a left child in a taller mountain. (For files, appending bytes to a partial final block changes that last leaf while all complete preceding mountains persist.)
- **Cheap peak bootstrap:** Given `root_count` and the exact `popcount(n)` base-MMR peaks, any verifier checks `bag_and_root(root_count, peaks, TAG_BAG, TAG_ROOT) == root` in `O(log n)` hashes without touching the leaves.

#### Inclusion Proof (`verify_mmr_proof`)

To verify that `node` at base-MMR `(layer = start_h, index = start_pos)` inside an MMR of `leaf_count` leaves hashes to its enclosing mountain peak (`to_root = false`) or full committed root (`to_root = true`):

```c
// Preconditions:
//   - For a leaf: start_h = 0, start_pos = leaf_index.
//   - For a base-MMR node (layer = k, index = i): start_h = k, start_pos = i.
//   - Node exists iff start_h < 64 && start_pos < (leaf_count >> start_h).
//   - When to_root == false, `leaf_count` MUST come from a previously authenticated
//     length/count, and `expected` MUST be `peaks[peak_idx]` for the exact `peak_idx`
//     computed below (never an arbitrary element of `peaks[]`).
//   - When to_root == true, `expected` is the committed root.
bool verify_mmr_proof(
    uint64 leaf_count,
    uint64 root_count,
    uint64 start_pos,
    unsigned start_h,
    Hash node,
    Hash siblings[],
    bool to_root,
    Hash expected,
    uint8 TAG_NODE,
    uint8 TAG_BAG,
    uint8 TAG_ROOT
) {
    if (leaf_count == 0 || start_h >= 64 || start_pos >= (leaf_count >> start_h)) {
        return false;
    }

    // Locate the enclosing base-MMR mountain using leaf_start.
    // The precondition above guarantees leaf_start cannot overflow uint64 and
    // differs from leaf_count at some bit >= start_h, so mountain_height >= start_h.
    uint64 leaf_start = start_pos << start_h;
    uint64 diff = leaf_start ^ leaf_count;
    unsigned diff_width = bit_width(diff);
    unsigned mountain_height = diff_width - 1;
    unsigned base_steps = mountain_height - start_h;

    unsigned peak_count = popcount(leaf_count);
    unsigned peak_idx = (diff_width == 64) ? 0 : popcount(leaf_count >> diff_width);
    unsigned bag_steps = 0;
    if (to_root && peak_count > 1) {
        bag_steps = (peak_idx < peak_count - 1) ? (1 + peak_idx) : (peak_count - 1);
    }

    // Enforce exact proof length before hashing.
    if (siblings.length != base_steps + bag_steps) {
        return false;
    }

    // Step 1: Climb inside the base-MMR mountain to its peak.
    Hash cur = node;
    uint64 idx = start_pos;
    size_t s_idx = 0;
    for (unsigned t = 0; t < base_steps; t++) {
        Hash sib = siblings[s_idx++];
        Hash left  = (idx & 1) ? sib : cur;
        Hash right = (idx & 1) ? cur : sib;
        uint8 h = (uint8)(start_h + t + 1);
        cur = H(TAG_NODE || h || left || right);
        idx >>= 1;
    }

    if (!to_root) {
        return cur == expected;
    }

    // Step 2: Bag base-MMR peaks right-to-left (RFC 9162 §2.1 order).
    // If this is not the rightmost peak, first combine with the bagged right tail.
    if (peak_count > 1 && peak_idx < peak_count - 1) {
        Hash right_tail = siblings[s_idx++];
        cur = H(TAG_BAG || cur || right_tail);
    }
    // Then combine with each strictly larger peak to the left (peak_idx-1 .. 0).
    for (unsigned t = 0; t < peak_idx; t++) {
        Hash left_peak = siblings[s_idx++];
        cur = H(TAG_BAG || left_peak || cur);
    }

    Hash root = H(TAG_ROOT || uint64_be(root_count) || cur);
    return root == expected;
}
```

Callers of `verify_mmr_proof` and peak bootstrap verification must bind `leaf_count` and `root_count` according to the applicable tree construction; these two counts are not independent parameters:

| Tree | `leaf_count` (`n` / `m`) | `root_count` |
| --- | --- | --- |
| File (`file_root`, §2.2) | `0` if `L == 0`, else `(L - 1) / B + 1` | Exact byte length `L` |
| Manifest body (`body_root`, §3.2) | `(len(body_bytes) - 1) / B + 1` | Exact `len(body_bytes)` |
| Content (`content_root`, §2.3) | Unique live file count `m` | `m` |
| Directory (`dir_root` / `struct_root`, §2.5) | Unique direct descriptor count `c` | `c` |
| Log (`log_root`, §2.4) | Operation count `m` | `m` |

*(Companion specifications reusing this MMR construction, such as `arbiv-attest` `sigs_root`, define their own `leaf_count` / `root_count` binding.)*

### 2.2 File Tree (`file_root`)

Every file of byte length `L >= 0` has a unique `file_root` derived solely from its contents.

- **Empty files (`L == 0`):**

  ```text
  EMPTY_FILE_ROOT = H(0x03 || uint64_be(0))
  ```

- **Non-empty files (`L > 0`):**
  1. Split the file into `n = (L - 1) / B + 1` sequential blocks `D[0] .. D[n - 1]`, where `|D[i]| == B` for `0 <= i < n - 1` and `1 <= |D[n - 1]| <= B`.
  2. Compute primitive block digests: `b[i] = H(D[i])` for `0 <= i < n` (plain SHA-256 over the exact block bytes with no domain prefix, length prefix, or padding).
  3. Compute Arbiv file leaves: `l[i] = H(0x00 || b[i])` for `0 <= i < n`.
  4. Build base-MMR peaks over the `n` leaves with `TAG_NODE = 0x01`, `start_h = 0`.
  5. Compute `file_root = bag_and_root(L, peaks, 0x02, 0x03)` (binding exact byte length `L` as `root_count`).

Node `(layer = k, index = i)` in the base MMR exists **if and only if** `k < 64 && i < (n >> k)`. Let `start_leaf = i << k` and `end_leaf = start_leaf + ((1ULL << k) - 1)` (both `< n`). It covers leaf range `[start_leaf, end_leaf]` and byte range `[start_leaf * B, (end_leaf == n - 1) ? (L - 1) : (end_leaf * B + (B - 1))]` (overflow-safe across `uint64`).

### 2.3 Content Root (`content_root`)

Uniquely identifies an **unordered, deduplicated set of live files**, independent of directory paths, filenames, or manifest metadata.

1. Collect `(file_root, length)` for every **live** file in the archive (including live empty files as `(EMPTY_FILE_ROOT, 0)`, and recursively across mounted child manifests when `mounts` is present). In `"log"` mode, tombstoned entries are excluded.
2. Deduplicate by `file_root` (per §3.1, every occurrence of a given `file_root` must declare the identical `length`, and all live empty files collapse to a single `(EMPTY_FILE_ROOT, 0)` entry if at least one is present).
3. Sort ascending by `file_root` (raw 32-byte lexicographical order). Let `m` be the resulting count.
4. Compute leaves: `c[j] = H(0x04 || file_root[j] || uint64_be(L[j]))` for `0 <= j < m`.
5. Build base-MMR peaks over the `m` leaves with `TAG_NODE = 0x05`, and compute `content_root = bag_and_root(m, peaks, 0x06, 0x07)`.

When `m == 0`, this yields `EMPTY_CONTENT_ROOT = H(0x07 || uint64_be(0))`.

### 2.4 Append-Verifiable Log Root (`log_root`)

Secondary root for **append-verifiable immutable log snapshots** supporting both file additions and slot-specific deletions (tombstones). Appending entries preserves all previously computed base-MMR nodes; previously verified peaks and proof-to-peak proofs remain valid relative to their original snapshot (once a mountain merges leftward under a newer snapshot, additional siblings are needed to reach the new enclosing peak). `log_root` commits solely to the ordered sequence of add/delete operations—paths, directory structure, and metadata are snapshot-specific.

Given an ordered sequence of `m` log entries `e[0] .. e[m - 1]`, each entry `j` is either:

- **Add (`op = 0x01`):** `(file_root, length)` — duplicates and empty files allowed; previously deleted files may be re-added at a new index.

  ```text
  l[j] = H(0x08 || 0x01 || file_root || uint64_be(length))
  ```

- **Delete / tombstone (`op = 0x00`):** `(target_file_root, target_index)` where `target_index < j` targets a prior Add entry (each Add slot may be deleted at most once).

  ```text
  l[j] = H(0x08 || 0x00 || target_file_root || uint64_be(target_index))
  ```

Build base-MMR peaks over the `m` leaves with `TAG_NODE = 0x09`, and compute `log_root = bag_and_root(m, peaks, 0x0A, 0x0B)`.

When `m == 0`, this yields `EMPTY_LOG_ROOT = H(0x0B || uint64_be(0))`.

Append verification from `m1` to `m2 > m1`:

- Extend the verified `m1` base-MMR peaks with only entries `[m1 .. m2 - 1]` and confirm `bag_and_root(m2, new_peaks, 0x0A, 0x0B) == new_log_root`.
- **Continuity vs. tombstone validity:** Extending verified MMR peaks establishes historical continuity (`m1 -> m2`); validating tombstone semantics (that each `target_index` refers to a prior, not-yet-deleted Add entry with matching `target_file_root`) additionally requires knowledge of the referenced historical entries and their deletion state.

### 2.5 Structure Root (`dir_root` / `struct_root`)

Commits to the **recursive organization of live file identities into sets of files and substructures**, independently of filenames, directory names, attributes, repeated references to identical direct children, and manifest sharding boundaries (exact names, paths, entry multiplicity, and attributes remain committed by `manifest_id`). Always present in every manifest (in `log` mode, `struct_root` reflects only the live entries in `dirs` while `log_root` remains strictly append-verifiable). Mounted child manifests compose directly into `struct_root`, so a sharded manifest and an equivalent flattened manifest produce the exact same `struct_root` and a parent verifies its `struct_root` offline without fetching child manifests.

Each immediate child of a directory `D` projects to a 33-byte typed structural descriptor `(kind, root)`:

| `kind` | Meaning | `root` (32 bytes) |
| --- | --- | --- |
| `0x00` | Direct child directory or mounted manifest | `dir_root(sub)` or `mount.struct_root` |
| `0x01` | Direct child live file | `file_root` |

Evaluate `dir_root(D)` bottom-up from the deepest directories to the root `[]`:

- Collect `(kind, root)` for every direct child of `D`.
- Deduplicate identical `(kind, root)` descriptors, then sort ascending by raw 33-byte lexicographical order (all directories `0x00` precede all files `0x01`, each ordered by raw 32-byte digest). Multiple direct child entries referencing the same file or the same structural subtree contribute exactly one descriptor, regardless of their names or whether a subtree is described locally or through a mount.
- Let `c` be the number of unique child descriptors.
- Compute leaves: `d[j] = H(0x0C || uint8(kind[j]) || root[j])` for `0 <= j < c`.
- Build base-MMR peaks over the `c` leaves with `TAG_NODE = 0x0D`, and compute `dir_root(D) = bag_and_root(c, peaks, 0x0E, 0x0F)`.
- An empty directory (`c == 0`) produces `EMPTY_DIR_ROOT = H(0x0F || uint64_be(0))`.
- Define `struct_root = dir_root([])`.

## 3. Manifest Format

Manifests are encoded as **exactly one** **RFC 8949 Section 4.2.1 Core Deterministic CBOR** map with **no trailing bytes**. Top-level manifest keys and `entry_attrs` keys are CBOR unsigned integers (`uint`, Major Type 0); all keys inside `attrs` and inside each `entry_attrs[i]` map (at all nested levels) are strict RFC 3629 UTF-8 text strings (`tstr`), and all `tstr` values anywhere in the manifest must be valid strict UTF-8 (no unpaired surrogates). All fields and map keys specified as `uint` or `uint64` must be encoded as CBOR Major Type 0; boolean values and numerically equivalent values encoded using other CBOR major types are not permitted. Implementations must validate deterministic encoding on the raw bytes and reject non-deterministic CBOR, trailing bytes, duplicate map keys at any level, unknown keys (outside `attrs` / `entry_attrs`), or manifests whose verifiable roots fail validation.

**Local validation** checks deterministic CBOR, schema, `body_root`, local Scope 5 length consistency (across live files, historical Adds, and the manifest's own `body_root`), per-directory ordering and name uniqueness, BFS directory queue consistency, `struct_root`, repeated-mount `struct_root` consistency, `log_root`, `entry_attrs` bounds, and `content_root` (when no mounts are present); locally validated manifests may be stored and served under `manifest_id` while descendant checks remain pending. **Resolved validation** (once transitive mounted children are fetched) additionally checks each mount's `manifest_id`/`hash_suite`/`struct_root`, cross-manifest Scope 5 length consistency, and any optional recursive `content_root`. An unavailable descendant or local resource limit leaves dependent checks pending rather than establishing format invalidity; independently established inconsistencies among available descendants (such as a mount `hash_suite`/`struct_root` mismatch, a cross-manifest Scope 5 length conflict, or a failed recursive `content_root` on a resolved subtree) remain validation failures even when other descendants are unavailable, and a failed mount check invalidates the parent-child relationship without invalidating an independently valid child manifest.

| Check | Local | Resolved | Payload |
| --- | --- | --- | --- |
| Deterministic CBOR & schema | Required | Inherited | — |
| `body_root` & local Scope 5 length consistency | Required | Inherited | — |
| Directory ordering, BFS queue, `struct_root`, `entry_attrs` | Required | Inherited | — |
| `log_root` & log operation semantics | Required in log mode | Inherited | — |
| Flat `content_root` (without mounts) | Required in set mode; verified if declared in log mode | Inherited | — |
| Mounted child `manifest_id`, `hash_suite`, `struct_root` | Deferred | Required where applicable | — |
| Cross-manifest Scope 5 length consistency | Deferred | Required where applicable | — |
| Optional recursive `content_root` (with mounts) | Deferred | Required if declared | — |
| Archived payload bytes (`file_root` & byte length) | — | — | Verified separately |

### 3.1 Manifest Map

| Key | Name | Type | Required | Description |
| --- | --- | --- | --- | --- |
| 0 | version | uint | Yes | Must be 1 (validated before version-specific interpretation) |
| 1 | hash_suite | uint | Yes | Must be 1 (SHA-256) |
| 2 | mode | uint | Yes | Must be 0 (set) or 1 (log) |
| 3 | body_root | bstr (32) | Yes | Computed file_root (§2.2) of body_bytes (keys 7..12; never EMPTY_FILE_ROOT) |
| 4 | log_root | bstr (32) | mode == 1 only | Computed log_root matching reconstructed log operations |
| 5 | struct_root | bstr (32) | Yes | Computed struct_root matching dirs |
| 6 | content_root | bstr (32) | Required in mode == 0 without mounts; optional otherwise | Computed content_root matching live files |
| 7 | dirs | array | Yes | Breadth-first array of non-empty directory inventories ([] iff struct_root == EMPTY_DIR_ROOT) |
| 8 | tombstones | array | No (mode == 1 only) | Paired deleted Add + Tombstone tuples; omit if empty |
| 9 | name | tstr | No | Advisory non-empty UTF-8 display name; omit if empty |
| 10 | parents | array of bstr (32) | No | Immediately preceding manifest_id(s) for lineage; omit if none |
| 11 | attrs | map | No | Optional publication-level extension metadata; omit if empty |
| 12 | entry_attrs | map | No | Optional occurrence-level extension metadata keyed by BFS ordinal (0..N); omit if empty |

Keys `0..6` form a **bounded header** (`header_bytes`) and keys `7..12` form the **manifest body** (`body_bytes`, always beginning with key `7` and always non-empty). For every valid `v1` manifest, the introductory 42 bytes have a fixed layout (1-byte top-level map header, `0: 1`, `1: 1`, `2: mode`, `3: bstr(32)` with `body_root` at byte offsets `[10, 42)`), and the complete `header_bytes` prefix is exactly **77 bytes** (mounted `set` without `content_root`), **112 bytes** (`set` with `content_root`, or `log` without `content_root`), or **147 bytes** (`log` with `content_root`). Readers must still validate the CBOR headers and field values before interpreting those offsets.

#### Directory Inventories (`dirs`, Key `7`)

Each element of `dirs` is a **non-empty** array of immediate child entries for one directory. Each entry is a fixed-arity CBOR array whose first two elements are its §2.5 structural descriptor `(kind, root)`:

| Entry Type | Mode | CBOR Array | Enqueued in BFS? |
| --- | --- | --- | --- |
| Ordinary empty directory | 0 or 1 | [0, EMPTY_DIR_ROOT, name] | No |
| Ordinary non-empty directory | 0 or 1 | [0, dir_root, name] (dir_root != EMPTY_DIR_ROOT) | Yes |
| Mounted directory | 0 only | [0, struct_root, name, manifest_id] | No |
| Live file (set) | 0 | [1, file_root, name, length] | No |
| Live file (log) | 1 | [1, file_root, name, length, slot] | No |

Rules for every entry inside a directory inventory `inv`:

- `kind`: `uint` (Major Type 0), must be `0` (directory) or `1` (file).
- `root`: 32-byte `bstr` (`dir_root` / `mount.struct_root` when `kind == 0`; `file_root` when `kind == 1`).
- `name`: `bstr` single path segment—must be non-empty, not `.` or `..`, and contain neither `/` (`0x2F`) nor `\0` (`0x00`).
- `manifest_id` (mounted directory, `mode == 0` only): 32-byte `bstr` of the mounted child manifest (same `hash_suite`). All mount entries within the same manifest referencing the same `manifest_id` must declare the identical `struct_root`.
- `length` (file): `uint64`; `length == 0` **if and only if** `file_root == EMPTY_FILE_ROOT`.
- `slot` (`mode == 1` file): `uint64` log operation index.
- **Canonical ordering:** Entries within `inv` must be sorted **strictly ascending** by `(kind, root, name)`, comparing `kind` numerically and `root` and `name` by raw unsigned bytewise lexicographical order (not CBOR encoding).
- **Sibling name uniqueness:** All `name` values within `inv` must be distinct across both kinds (`0` and `1`).
- **Structural verification:** Because `inv` is sorted by `(kind, root, name)`, its canonical §2.5 structural descriptor list is obtained directly by projecting `(entry[0], entry[1])` and collapsing adjacent identical descriptors; its resulting `dir_root` must equal the expected `dir_root` popped from the BFS queue.
- **Aggregate entry bound:** The total number `N` of named entries across all directory inventories must fit in `uint64` (`0 <= N <= 2^64 - 1`). Implementations must accumulate `N` using overflow-safe arithmetic.

#### Breadth-First Queue Validation (`dirs`)

- If `dirs == []`: `struct_root` must equal `EMPTY_DIR_ROOT` (and `content_root`, if present, must equal `EMPTY_CONTENT_ROOT`).
- If `dirs` is non-empty:
  1. Initialize FIFO queue `Q = [(struct_root, 0)]` (storing `(expected_dir_root, depth)`).
  2. For each inventory `inv` in `dirs`:
     - Require `Q` is non-empty; pop `(expected_dr, depth)` from the front of `Q`.
     - Require `inv` is non-empty and `depth + 1` does not exceed local path-depth limits.
     - Validate all entries in `inv` and confirm its computed `dir_root == expected_dr`.
     - For each **ordinary non-empty directory** entry `[0, child_dr, name]` (`len == 3 && child_dr != EMPTY_DIR_ROOT`) in serialized order, append `(child_dr, depth + 1)` to the back of `Q`. Every ordinary non-empty occurrence is enqueued independently—never deduplicate `Q` by `dir_root`.
  3. After processing all elements of `dirs`, require `Q` is empty (no missing or surplus directory inventories).

*Progressive structural authentication note:* A streaming reader holding an independently trusted `struct_root` can verify each complete arriving directory inventory's structural projection against the `dir_root` authenticated in its parent, starting from the trusted `struct_root` for `dirs[0]`. This authenticates structural membership and grouping only. It does not independently authenticate filenames, name-to-identity associations, declared file lengths, materialized copy multiplicity, mount boundaries, child `manifest_id`s, log slots, or attributes, nor establish complete manifest validity. Authentication of the exact publication requires verification of the complete canonical manifest against the expected `manifest_id` and the applicable Core validation checks.

#### Paired Tombstones and Log Verification (`mode == 1`, Keys `4` and `8`)

- In `mode == 0` (`set`), keys `4` (`log_root`) and `8` (`tombstones`) must be absent, and `content_root` (key `6`) is required when no mounted directory entry appears anywhere in `dirs` (and optional when at least one mount is present, in which case it must equal the `content_root` over the recursive union of all live files across this manifest and its transitively mounted children).
- In `mode == 1` (`log`), mounted directory entries must not appear anywhere in `dirs`, and `log_root` (key `4`) is required.
- `tombstones` (key `8`, optional in `mode == 1`): when present, must be a non-empty array of 4-element arrays `[delete_slot, target_slot, file_root, length]` where:
  - `delete_slot`, `target_slot`, and `length` are `uint64`, and `file_root` is a 32-byte `bstr`.
  - `target_slot < delete_slot`.
  - `(length == 0) <=> (file_root == EMPTY_FILE_ROOT)`.
  - Entries are sorted strictly ascending by `delete_slot`.
- Let `L` be the total count of live file entries across `dirs`, and `T` be `len(tombstones)` (`0` if absent). Require overflow-safe `T <= UINT64_MAX / 2` and `L <= UINT64_MAX - 2 * T`, and define `M = L + 2 * T`. Enforce local limits on `M` before allocating an operation array.
- **Exact slot bijection:** Every slot in `{live file slots} ∪ {target_slot} ∪ {delete_slot}` must satisfy `0 <= slot < M`, and all `M` slot values must be distinct (covering `0 .. M - 1` exactly once).
- Reconstruct `ops[0 .. M - 1]`: each live file places `(0x01, file_root, length)` at `slot`; each tombstone places `(0x01, file_root, length)` at `target_slot` and `(0x00, file_root, target_slot)` at `delete_slot`. Confirm `compute_log_root(ops) == log_root`.
- In `mode == 1`, `content_root` (when present, enabling cross-seeding under scope `4`) is computed according to §2.3 over live file entries in `dirs` only. `struct_root` is computed according to §2.5 over all live file and directory entries in `dirs`. Historical entries reconstructed from `tombstones` contribute to `log_root`, `body_root`, and `manifest_id`, but not to the live structural or content inventories. Removing one duplicate copy via a tombstone leaves `content_root` unchanged as long as another live copy remains; it may or may not change `struct_root`, depending on whether the removal changes the recursive set of structural descriptors committed at the archive root.
- A log with no live file entries has `content_root == EMPTY_CONTENT_ROOT` when `content_root` is present. Its `struct_root` is `EMPTY_DIR_ROOT` if and only if `dirs == []`; remaining empty directories or directory substructures continue to contribute to structural identity. A log with non-empty `tombstones` retains a non-empty historical operation sequence even when no live files remain.

#### Publication Metadata, Lineage, and Attributes (Keys `9`–`12`)

- `name` (key `9`): non-empty UTF-8 `tstr`.
- `parents` (key `10`): non-empty array of 32-byte `bstr`s sorted strictly ascending by raw bytewise lexicographical order (no duplicates). Declarative lineage pointers in the containing manifest's `hash_suite`; do not affect `content_root`, `log_root`, or `struct_root`.
- `attrs` (key `11`): non-empty CBOR map whose keys (at all nested map levels) are strict UTF-8 `tstr`s and whose values are restricted to RFC 8949 Major Type 0/1 integers (`[-2^64, 2^64 - 1]`), `bool`, `bstr`, `tstr`, `array`, and `map` (no floats, tags, other simple values, or indefinite-length items).
- `entry_attrs` (key `12`): non-empty CBOR map whose keys are unsigned integers (Major Type 0) in `[0, N]`, where `N` is the total number of named entries summed across all inventories in `dirs`:
  - Key `0` addresses the manifest's root directory itself (valid even when `dirs == []`).
  - Keys `1 .. N` address each named entry in `dirs` by its 1-based ordinal in serialized BFS order (`dirs[0][0]` is `1`, `dirs[0][1]` is `2`, continuing across `dirs[1]`, etc.).
  - Each value `entry_attrs[i]` must be a non-empty CBOR map obeying the exact same key and value restrictions as `attrs`.
  - Entry ordinals are serialization-local coordinates, not stable object identities. When constructing a revised manifest, attributes retained for an occurrence must be associated with that occurrence's ordinal in the revised serialization; prior ordinal values must not be assumed to remain valid.
  - Attributes are scoped strictly to the referenced occurrence and affect `body_root` and `manifest_id`—never archived payload `file_root`s, `content_root`, `struct_root`, or `log_root`. On a mounted directory entry, parent mount-entry attributes and the child manifest's own `attrs` / `entry_attrs[0]` remain independent with no implicit inheritance or merging.
- Attributes (`attrs` and `entry_attrs`) are application-defined metadata and must never, by themselves, trigger automatic execution of archived content or bypass local materialization and security policies.

#### Global Length Consistency, Mounts, and Materialization

- Across a resolved manifest graph, every occurrence of the same Scope `5` byte-string identity—whether as a live file entry in `dirs`, a historical Add reconstructed from `tombstones`, or a manifest `body_root` (with byte length `len(body_bytes)`)—must have the same byte length, and `length == 0` **if and only if** `file_root == EMPTY_FILE_ROOT`. Manifest bodies remain verification objects and are not implicitly added to `content_root`.
- Mounted children (`mode == 0` only) may be `set` or `log` manifests, and the same `manifest_id` may be mounted at multiple disjoint paths (forming a Merkle DAG). A mounted child's root maps directly to the mount entry's path—even an empty child (`dirs == []`) materializes an empty directory there—and its `name`, `attrs`, `entry_attrs`, and `parents` remain scoped to that child. When resolved, the verifier must confirm `manifest_id(child_bytes) == mount.manifest_id`, `child.body_root == file_root(child_body_bytes)`, `child.hash_suite == parent.hash_suite`, and `child.struct_root == mount.struct_root`. Clients must enforce local limits on mount depth, total expanded mounts, materialized entries, and reconstructed log size `M`.
- Materialization to disk must remain confined to the selected destination directory: block traversal through pre-existing symlinks, junctions, or reparse points; sanitize or reject reserved OS names, separators, or alternate data streams; never overwrite unrelated existing files without explicit authorization; and never silently overwrite one manifest entry with another if distinct protocol names collide under OS sanitization, case-folding, or Unicode normalization (reject or apply an explicit collision-free local mapping).
- **Representability vs. local limits:** Format representability requires all byte lengths (`len(manifest_bytes) = header_length + len(body_bytes)`, `len(body_bytes)`, and individual file lengths) and all per-manifest and unique-identity counts (a manifest's own named directory entries `N`, log operations `M`, and the unique live-file count contributing to any declared `content_root`, including an optional recursive `content_root`) to fit in unsigned 64-bit integers (`<= 2^64 - 1`). Recursively expanded materialized occurrence counts across repeated mounts, along with local implementation resource limits and filesystem materialization limits, are separate operational bounds rather than format-level validity requirements.

### 3.2 Manifest Identity (`manifest_id`)

Partition the canonical `manifest_bytes` into two contiguous byte slices at the start of key `7` (`dirs`):

- `header_bytes`: the exact prefix of `manifest_bytes`, including the top-level CBOR map header and all key-value pairs for keys `0..6` (77, 112, or 147 bytes).
- `body_bytes`: the exact remaining suffix of `manifest_bytes`, beginning with encoded key `7` (`0x07`) and continuing through the final byte (`len(body_bytes) >= 2`).

The manifest body is committed as an ordinary Arbiv file (§2.2), and `manifest_id` commits to the authenticated header:

```text
manifest_bytes = header_bytes || body_bytes
body_root      = file_root(body_bytes)
manifest_id    = H(0x10 || header_bytes)
```

Because `header_bytes` carries `body_root` (which commits to the exact `body_bytes` and its byte length) together with the top-level map size and all interpretation fields, `manifest_id` uniquely determines the entire canonical `manifest_bytes`. Authenticating a complete `manifest_bytes` against `manifest_id` requires verifying **both** `H(0x10 || header_bytes) == manifest_id` and `file_root(body_bytes) == body_root`.

Minimum complete canonical Core v1 manifest lengths by header variant (necessary lower bounds, not sufficient conditions for validity; particular map lengths and fields may require additional bytes):

| Mode | `content_root` | `header_bytes` | Minimum `body_bytes` | Minimum `manifest_bytes` |
| --- | --- | ---: | ---: | ---: |
| `set` (with mounts) | Absent | 77 | 75 | 152 |
| `set` | Present | 112 | 2 | 114 |
| `log` | Absent | 112 | 2 | 114 |
| `log` | Present | 147 | 2 | 149 |

Every valid Core v1 canonical manifest is therefore at least `114` bytes long.

Authenticating `header_bytes` alone against a trusted `manifest_id` authenticates the header's declared fields (`version`, `hash_suite`, `mode`, `body_root`, and declared collection roots) without requiring the body; it does **not** independently establish that `body_bytes` is well-formed or that its inventories reproduce the declared collection roots. Because a complete 77-byte mounted `set` header (or 112-byte `log` header without `content_root`) whose `map_len` admits optional body keys shares the same prefix length as a truncated header that also carries key `6` (`content_root`), standalone header-prefix parsers operating on partial byte streams must disambiguate via the following byte (`0x06` vs. `0x07`) or by checking `H(0x10 || header_bytes) == expected_manifest_id`.

### 3.3 Distributable `.arbiv` Wrapper File

A `.arbiv` file is a CBOR map carrying the canonical manifest plus optional, unhashed hints:

```text
{
  "manifest": <bstr: exact manifest_bytes>,
  "trackers": [ <text URL>, ... ],          // optional
  "webseeds": [ <text URL>, ... ],          // optional
  "peers": [ <text host:port>, ... ],       // optional direct peer hints
  "manifests": {                            // optional bundled child manifests
    <manifest_id bstr (32)>: <bstr: exact child manifest_bytes>
  },
  "hash_cache": {                           // optional
    <file_root bstr (32)>: {
      "layer": <uint>,                      // k < 64, with (n >> k) > 0
      "hashes": <bstr: (n >> k) * 32 bytes>,// layer 0: primitive block digests b[i]; layer >= 1: MMR nodes at layer k
      "tail_peaks": <bstr>                  // optional; omitted when empty (always Arbiv MMR peaks)
    }
  }
}
```

A `.arbiv` file must contain exactly one CBOR map using definite-length CBOR items throughout (no indefinite-length items at any depth), with no trailing bytes, map keys at every level (including inside unknown extensions) restricted to `tstr`, `bstr`, or Major Type 0/1 integers (`[-2^64, 2^64 - 1]`) with no duplicate keys (comparing decoded type and value independently of CBOR encoding, with `tstr` compared without Unicode normalization), and a `manifest` byte-string (`bstr`) value. Both `manifests` and `hash_cache` use raw 32-byte `bstr` map keys. Unknown top-level wrapper keys (including non-`tstr` keys) are ignored; malformed optional `trackers`/`webseeds`/`peers`/`manifests`/`hash_cache` values—specifically non-array hint fields, individual non-`tstr` or empty (`""`) elements within hint arrays, non-map or non-32-byte-key entries, `manifests` entries failing `manifest_id` or `body_root` checks, failing local validation, or unreferenced by transitive `mounts`, and `hash_cache` entries failing verification below—are discarded independently rather than invalidating an otherwise valid embedded manifest. Mount-binding checks against parent mount declarations (`hash_suite`, `struct_root`, recursive `content_root`, and cross-manifest Scope 5 length consistency) remain part of resolved validation (§3) rather than wrapper extraction. Wrapper hints (`trackers`, `webseeds`, `peers`) are unauthenticated auxiliary metadata and must be vetted against local network and privacy policies before use.

Verification of a `hash_cache` entry for a non-empty file `(file_root, L)` with `n = (L - 1) / B + 1`:

1. Ignore any `hash_cache` key whose `file_root` does not occur as a live file entry in `dirs`, as a deleted Add represented by `tombstones`, or as the `body_root` (with byte length `len(body_bytes)`) of the embedded manifest or any valid reachable bundled child manifest. If multiple reachable manifests declare conflicting byte lengths for the same `file_root`, discard any `hash_cache` entry for that `file_root` (the cross-manifest length conflict itself is caught during resolved validation).
2. Discard if `file_root == EMPTY_FILE_ROOT`, the entry contains unknown keys outside `{"layer", "hashes", "tail_peaks"}`, `layer >= 64`, or `(n >> layer) == 0`.
3. Require `hashes.length == (n >> layer) * 32`.
4. Compute `tail_count = popcount(n & ((1ULL << layer) - 1))`. If `tail_count == 0`, `tail_peaks` must be absent; otherwise `tail_peaks.length` must equal `tail_count * 32` (ordered strictly decreasing by height, covering the set bits of `n` below `layer`).
5. When `layer == 0`, convert each 32-byte primitive block digest `b[i]` in `hashes` into its tagged Arbiv leaf `l[i] = H(0x00 || b[i])` and fold via `mmr_peaks(leaves, 0x01, start_h = 0)`. When `layer >= 1`, fold `hashes` directly via `mmr_peaks(hashes, 0x01, start_h = layer)` to obtain the peaks at heights `>= k` and append `tail_peaks` (which always store Arbiv MMR peak hashes, including any height-`0` leaf peak). Verify `bag_and_root(L, all_peaks, 0x02, 0x03) == file_root`.

## 4. Address Scopes and URI Format

Arbiv defines five independently addressable object scopes, always keyed by the **full 32-byte digest** plus `hash_suite`. Applications may use these addresses for local inventory lookups, catalog references, verification, discovery, or network distribution; the interpretation of an address does not depend on any particular retrieval mechanism:

| Scope ID | Key | Meaning |
| --- | --- | --- |
| 1 | manifest_id | Exact archive publication (paths, mounts, and contents) |
| 2 | log_root | Append-verifiable ordered archive operation history |
| 3 | dir_root / struct_root | Filename-independent recursive set of file identities and substructures |
| 4 | content_root | Deduplicated set of live file contents under any layout or name |
| 5 | file_root | Individual non-empty byte string (archived file or manifest `body_root`) |

Scope `3` addresses any non-empty directory structural identity (`dir_root`, including an archive's `struct_root`) computed according to §2.5, whether or not that directory has been published as a standalone manifest. A structural address commits only to the recursive typed-set organization defined in §2.5; it does not identify a particular manifest, naming scheme, materialized copy multiplicity, or metadata representation. A manifest's `body_root` is an ordinary Scope `5` byte-string address (`arbiv:?s=5:1:<body_root>`), distinct from the Scope `1` publication address (`arbiv:?s=1:1:<manifest_id>`).

The following empty-state identifiers are **not valid URI targets** under their corresponding scopes (and companion networking protocols must likewise reject them):

- `EMPTY_LOG_ROOT` in scope `2`
- `EMPTY_DIR_ROOT` in scope `3`
- `EMPTY_CONTENT_ROOT` in scope `4`
- `EMPTY_FILE_ROOT` in scope `5`

URI format:

```text
arbiv:?s=<scope>:<suite>:<id>     (repeatable; at least one s= required)
      &dn=<display name>          (optional)
      &tr=<tracker url>           (optional, repeatable)
      &pe=<host:port>             (optional, repeatable direct peer endpoint hint)
```

Encoding rules:

- **Character set and structure:** A valid URI must consist strictly of printable non-whitespace ASCII bytes (`0x21..0x7E`) and must not contain a `#` fragment (raw non-ASCII characters, control characters, whitespace, and `#` fragments must be rejected). Scheme matching is ASCII case-insensitive (`arbiv` is canonical lowercase), followed immediately by `:?` and a non-empty RFC 3986 §3.4 `query` component using the query character repertoire (`unreserved`, `pct-encoded`, `sub-delims`, `:`, `@`, `/`, and `?`; malformed `%` escapes anywhere in the query must be rejected). A literal `&` separates query items, and the first literal `=` separates a parameter name from its value (splitting occurs before percent-decoding; empty segments, empty `key` names, and items missing `=` must be rejected). Parameter names are case-sensitive and compared as literal ASCII strings without percent-decoding. Unknown `key=value` query parameters are ignored for forward compatibility.
- **Target parameters (`s=`):** Any non-empty subset of `s=1`, `s=2`, `s=3`, `s=4`, and `s=5` is valid (e.g., sharing a standalone file using `s=5` only, or a directory structure using `s=3` only), with at most one `s=` per `(scope, suite)`. `<scope>` and `<suite>` are canonical unsigned decimal integers in `0..255` without leading zeros (`0` or `[1-9][0-9]*`). Syntactically valid `s=<scope>:<suite>:<id>` entries (with non-empty `<id>` containing no `:`) whose `<scope>` or `<suite>` is unrecognized are ignored without enforcing suite-1 `<id>` length; malformed `s=` syntax, out-of-range `<scope>`/`<suite>`, duplicate `(scope, suite)`, or an invalid or empty-state `<id>` for a supported `(scope, suite)` must reject the URI (`EMPTY_LOG_ROOT` in scope `2`, `EMPTY_DIR_ROOT` in scope `3`, `EMPTY_CONTENT_ROOT` in scope `4`, `EMPTY_FILE_ROOT` in scope `5`). At least one supported `s=` target is required.
- When multiple supported scopes are present, primary target precedence follows ascending scope ID (`1 > 2 > 3 > 4 > 5`) and remaining scopes serve as auxiliary discovery hints (an inconsistent hint must not override the primary target); scopes `2`, `3`, `4`, and `5` alone do not carry filenames. If a future specification introduces additional hash suites and multiple recognized suites appear for the highest-precedence supported scope, selection among those suites is governed by the applicable suite-transition profile or explicit local policy; parameter order does not imply equivalence across suites.
- For supported `(scope, suite)` pairs with `suite = 1`, `<id>` is lowercase hex (64 chars) or lowercase unpadded RFC 4648 base32 (52 chars for 32 bytes; the 4 trailing pad bits must be zero).
- **Auxiliary hints (`dn=`, `tr=`, `pe=`):** `dn` may appear at most once (duplicate `dn=` must be rejected); `tr` and `pe` may repeat. Known auxiliary values (`dn`, `tr`, and `pe`) must be non-empty, are percent-decoded exactly once, and are interpreted as strict UTF-8 (`+` is literal, never a space; invalid UTF-8 must reject the URI). `pe` carries a transport-neutral direct peer endpoint hint (for example, `a.b.c.d:port`, `[ipv6]:port`, or `hostname:port`) and does not prescribe a mandatory transport protocol; malformed or unsupported endpoint syntax in `pe` or `tr` is discarded individually by transport layers according to local policy rather than altering target identity. All auxiliary hints are unauthenticated metadata, must be vetted against local network/privacy policies before use, and `dn` must never be treated as a trusted filesystem path.

*Note:* Network transports, peer wire protocols, `trackers`, `webseeds`, and DHT discovery are intentionally out of scope and belong in separate companion specifications.

## 5. Stability and Extensions

- **Versioning boundaries:** Arbiv separates four independent version axes:
  1. **Manifest `version` (Key `0`):** Permanent canonical document schema (`1`). Incompatible manifest changes require a new manifest `version`.
  2. **`hash_suite` (Key `1`):** Permanent cryptographic identity computation rules, including digest algorithm, domain tags, tree construction, leaf preparation, and root commitments (`1` = the SHA-256-based construction defined by this specification). Incompatible changes require a new `hash_suite`.
  3. **Specification revision:** Document edition (`v1.0.0`). Future editorial clarifications or errata must never alter the meaning of existing identifiers or invalidate previously valid canonical manifests.
  4. **Reference implementation version:** Evolving executable software. Implementation bug fixes, performance improvements, or local resource-limit adjustments do not alter Core archival identity.

  Incompatible changes to the interpretation of an existing identifier, address scope, canonical manifest, or hash suite are prohibited; historical `version = 1` / `hash_suite = 1` objects retain their original interpretation permanently. Changes requiring multiple version axes to advance must advance all applicable axes.
- **Extensions:** Future companion specifications may define additional hash suites, transport profiles, discovery mechanisms, mutable publication pointers, and metadata overlays (inside `attrs` or `.arbiv` wrapper keys). Extensions must preserve the interpretation of existing identifiers.

## License

This specification is licensed under [MIT-0](LICENSE).
