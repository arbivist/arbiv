# Arbiv's Merkle Mountain Range (MMR) Architecture

*Non-normative technical guide to the shared tree construction underlying Arbiv `v1.0.0`. Normative requirements are defined in `CORE.md` §2.1.*

Every Arbiv-native Merkle commitment in Core and Attest—`file_root`, `body_root`, `content_root`, `dir_root` / `struct_root`, `log_root`, and `sigs_root`—uses one shared construction: a **base Merkle Mountain Range (MMR)** combined with **RFC 9162 §2.1-style right-to-left peak bagging** and an explicit root commitment binding `root_count`.

This document explains why that primitive was chosen, its mathematical bounds, and how implementations can evaluate it sequentially, incrementally, or in parallel without altering any identifier.

## 1. Shape vs. Evaluation Order

**An MMR specifies the shape of the commitment tree, not the order in which that tree must be computed.**

The left-to-right stack accumulator in `CORE.md` §2.1 (`mmr_peaks`) is simply the most convenient single-threaded streaming strategy. Sequential streaming, parallel subtree reduction, layer-by-layer construction (for SIMD or GPU pipelines), and reconstruction from cached subtree commitments all produce byte-for-byte identical roots.

For any non-empty sequence of `n` leaves, the base MMR decomposes `n` according to its binary representation into `p = popcount(n)` perfect binary trees ("mountains") ordered strictly decreasing by height. Empty sequences (`n == 0`) bypass mountains altogether and hash directly to `H(TAG_ROOT || uint64_be(0))`.

## 2. Optimality Bounds

For any `n >= 1` leaves with `p = popcount(n)` base mountains, Arbiv's construction simultaneously achieves the optimal binary-tree bounds for hashing work, worst-case proof length, and parallel span:

| Metric | Arbiv MMR | Notes |
| --- | --- | --- |
| Base-mountain internal hashes | `n - p` | Each height-`h` mountain of `2^h` leaves has `2^h - 1` internal nodes |
| Peak-bagging hashes | `p - 1` | Right-to-left fold over `p` peaks (`0` when `p == 1`) |
| Total binary combination hashes | `n - 1` | `(n - p) + (p - 1) = n - 1` (minimum possible for any binary tree) |
| Maximum sibling proof length | `ceil(log2(n))` | Optimal worst-case depth for any binary tree distinguishing `n` leaves |
| Work (parallel model) | `Theta(n)` | Linear in leaf count |
| Span (critical path) | `Theta(log n)` | Longest binary-combination chain is `ceil(log2(n))` |
| Sequential streaming memory | `Theta(log n)` | At most `64` stack entries (`<= 2 KiB` of digests) |
| Phantom zero-padded leaves | `0` | Never pads to the next power of two |
| Duplicated sibling nodes | `0` | Avoids CVE-2012-2459-class sibling-duplication ambiguity |

Parallel span describes the critical path of the commitment tree with sufficient parallel resources, excluding leaf preparation and the final root commitment. A particular implementation's execution time additionally depends on worker granularity, scheduling, I/O, and the degree of parallelism used during upper reductions.

**Why both bounds are exact:**

- **Minimum binary combination work (`n - 1`):** Decomposing `n = sum(2^h_i)` into `p` perfect mountains produces `2^h_i - 1` internal nodes per mountain, summing to `n - p` base-mountain internal hashes. Bagging the `p` peaks requires `p - 1` additional binary hashes, for `(n - p) + (p - 1) = n - 1` binary combinations total—the minimum required by any binary tree reducing `n` independent inputs to one value. Parallel decomposition introduces zero extra Merkle hashes.
- **Optimal worst-case depth (`ceil(log2(n))`):** Any binary tree of height `h` holds at most `2^h` leaves, so every binary tree over `n` leaves has maximum depth at least `ceil(log2(n))`. When `n` is a power of two, the single perfect mountain achieves `log2(n)`. Otherwise, let `h = floor(log2(n))`: the largest mountain covers `2^h` leaves and the remaining mountains cover strictly fewer than `2^h` leaves. Right-to-left bagging places the height-`h` mountain as the left child of the final bag node and the recursively bagged remainder (height `<= h`) as its right child, giving maximum depth `h + 1 = ceil(log2(n))`.

These bounds are optimal for ordinary binary Merkle trees while preserving append-only base mountains. (Other tree shapes or higher-arity fanouts may optimize different hardware or average-proof-length tradeoffs; Arbiv fixes binary arity so every aligned power-of-two subtree maps cleanly across caching, proofs, and parallel workers.)

## 3. Parallel Mountain Construction

Because `CORE.md` §2.1 already defines `mmr_peaks(items, TAG_NODE, start_h)` with an explicit starting height `start_h`, parallel construction requires no special protocol mode, extra domain tag, or alternate tree shape.

### General Decomposition

Given `n` leaves and any chosen worker mountain height `0 <= k < 64` (covering `2^k` leaves per worker job), write:

```text
q = floor(n / 2^k)
r = n mod 2^k
```

1. **Map (parallel):** Assign `q` independent worker jobs covering aligned ranges `[0, 2^k), [2^k, 2 * 2^k), ..., [(q - 1) * 2^k, q * 2^k)`. Each worker streams its range locally using `O(k)` memory and returns one 32-byte height-`k` base-MMR commitment.
2. **Tail (independent):** Compute the canonical smaller mountains covering the final `r` leaves (`popcount(r)` tail peaks, each of height `< k`).
3. **Reduce:** Combine the `q` worker commitments in logical left-to-right order via `mmr_peaks(worker_roots, TAG_NODE, start_h = k)` to obtain the `popcount(q)` upper peaks at heights `>= k`.
4. **Finalize:** Append the `popcount(r)` tail peaks in decreasing height order, bag right-to-left with `TAG_BAG`, and apply `TAG_ROOT` with `root_count`.

Because `q * 2^k` and `r` occupy disjoint bit positions in `n`, the combined peak count is exact:

```text
popcount(q) + popcount(r) == popcount(n)
```

Reduction does not even need to wait for all workers to finish: whenever two adjacent canonical sibling subtrees complete, their parent node at height `h + 1` can be computed immediately.

Implementation invariants for parallel reduction:

- Align worker ranges strictly to `2^k` leaf boundaries.
- Return **base-MMR subtree commitments** (`TAG_NODE` folds), never finalized `TAG_ROOT` hashes.
- Hash every internal node with its true global height `uint8(h)`.
- Preserve logical left-to-right index ordering regardless of worker completion order.
- Preserve right-to-left RFC 9162 §2.1 bagging order over the final peaks.

### Worked Example: `n = 29` Leaves (`k = 2`)

A file of `n = 29` leaves has canonical mountain sizes `29 = 16 + 8 + 4 + 1` (heights `4, 3, 2, 0`). Choosing worker height `k = 2` (`4` leaves per worker) yields `q = 7`, `r = 1`:

```text
29 = (4 + 4 + 4 + 4) + (4 + 4) + (4) + (1)
      \____ 16 ____/    \_ 8 _/  \4/   \1/
```

| Worker | Leaf range | Leaves | Output height | Role in final peaks |
| --- | --- | --- | --- | --- |
| 0..3 | `[0, 16)` | 4 each | 2 | Fold into height-4 peak `P_4` |
| 4..5 | `[16, 24)` | 4 each | 2 | Fold into height-3 peak `P_3` |
| 6 | `[24, 28)` | 4 | 2 | Directly supplies height-2 peak `P_2` |
| 7 (tail) | `[28, 29)` | 1 | 0 | Directly supplies height-0 peak `P_0` |

Calling `mmr_peaks(worker_roots[0..6], TAG_NODE, start_h = 2)` produces `[P_4, P_3, P_2]`, appending `P_0` yields the exact canonical peaks `[P_4, P_3, P_2, P_0]`, and bagging produces the identical root to sequential streaming.

### Scale Example: Hashing a 1 TiB File

A 1 TiB (`2^40`-byte) file contains `n = 2^26 = 67,108,864` Arbiv 16 KiB leaves. Choosing worker height `k = 12` (`4,096` leaves = `64 MiB` per job):

| Property | Value |
| --- | --- |
| File size | 1 TiB (`2^40` bytes) |
| Global leaf size `B` | 16 KiB (`16,384` bytes) |
| Total leaves `n` | `67,108,864` (`2^26`) |
| Worker mountain height `k` | `12` (`4,096` leaves / `64 MiB` per job) |
| Independent worker jobs `q` | `16,384` (`2^14`, tail `r = 0`) |
| Output per worker | 32 bytes |
| Combined worker outputs | 512 KiB |
| Remaining coordinator reduction height | `14` (`16,383` hashes) |

Each worker reads its 64 MiB range sequentially with `O(log n)` RAM and emits 32 bytes—avoiding global per-layer memory allocation and cross-thread synchronization barriers while favoring CPU cache locality.

### Heterogeneous Decomposition

Worker subtrees need not all have the same height. Any canonical mountain may be recursively divided into aligned perfect subtrees of different sizes, provided their leaf ranges form an exact non-overlapping partition and reductions combine only canonical siblings at equal heights. This permits recursive task scheduling, heterogeneous workers, and reuse of existing commitments at different granularities without changing the resulting root.

## 4. One Boundary Across the Entire Lifecycle

Notice what the 512 KiB of worker outputs in the 1 TiB example actually are: they are a valid, complete **Arbiv layer-12 `hash_cache` inventory** (`CORE.md` §3.3).

Parallel production and cached verification are two applications of the exact same `mmr_peaks(..., start_h = k)` operation:

| Activity | Unit | Specification |
| --- | --- | --- |
| Parallel hashing | Aligned height-`k` mountain (`2^k` leaves) | This document §3 |
| Verification caching | Layer-`k` `hash_cache` + tail peaks | `CORE.md` §3.3 |
| Merkle subtree queries | Aligned power-of-two batch at `(base_layer, index, count)` | `arbiv-query/QUERY.md` §3.1, §3.4 |
| Localized repair | Coarse mismatch drill-down to 16 KiB leaf | `CORE.md` §2.1–2.2, `FEATURES.md` |
| Layer-0 cross-system reuse | Plain SHA-256 16 KiB primitive block digests (`b[i]`) | `CORE.md` §2.2, `arbiv-bt/BT-BRIDGE.md` |

**Layer-zero representation:** *Primitive digests describe block contents; tagged leaves commit those digests into the Arbiv tree.* For file and manifest body trees, worker outputs at heights `k >= 1` are directly reusable as layer-`k` cache hashes. At `k == 0`, the base-MMR commitment is the tagged leaf `H(0x00 || b[i])`, whereas layer-zero `hash_cache` entries and requested layer-zero Query base nodes carry the reusable primitive digest `b[i] = SHA256(D[i])`. Implementations retaining layer-zero verification data therefore preserve the primitive digests and apply the leaf tag before MMR reduction. Proof siblings and tail peaks always retain their Arbiv commitment representation.

**The same aligned subtree serves as the unit of computation, caching, verification, transmission, and repair**—and none of those operational choices ever alters the committed identity.

## 5. Append-Only Continuity and Mountain Merging

Appending new leaves to an MMR never mutates any existing base-MMR node. New leaves either start smaller trailing mountains or merge with equal-height trailing peaks into taller mountains where the old peak becomes a left child.

As a result, extending a verified snapshot of `m1` leaves (represented by its `popcount(m1)` peaks) to `m2 > m1` requires processing only the `m2 - m1` newly appended leaves in `O((m2 - m1) + log m1)` time and `O(log m2)` memory:

- **Logs (`log_root`) and attestation trees (`sigs_root`):** Leaves are fixed once appended, so peak extension proves strict historical continuity `m1 -> m2` without re-reading entries `0 .. m1 - 1`. (For `log_root`, validating tombstone target semantics still requires the referenced historical entries and deletion state.)
- **Files (`file_root`):** Appending bytes at a complete 16 KiB block boundary permits ordinary peak extension. If the previous final block was partial, its digest and tagged leaf must first be recomputed using the extended block bytes, together with the affected ancestor commitments. Previously retained peaks alone are not generally sufficient in this case; implementations may retain the final block and its authentication path or recompute the affected subtree. Unaffected base-MMR nodes remain reusable.
- **Proofs across snapshots:** A proof-to-peak (`to_root = false`) verified against an `m1` peak remains valid relative to that peak; once a later snapshot merges that peak leftward, additional sibling hashes climb from the old peak to the new enclosing peak.

## 6. Universal Reuse Across Arbiv Structures

Once a structure's canonical leaf sequence is prepared, the same parallel decomposition and peak-bagging mechanics apply uniformly everywhere:

| Commitment | Leaves | Parallelizable work |
| --- | --- | --- |
| `file_root` | `H(0x00 \|\| SHA256(D[i]))` over 16 KiB blocks | Independent aligned payload byte ranges |
| `body_root` | Same as `file_root` over canonical `body_bytes` | Independent aligned manifest body ranges |
| `content_root` | `H(0x04 \|\| file_root \|\| uint64_be(L))` | Independent ranges of the sorted, deduplicated live set |
| `dir_root` | `H(0x0C \|\| kind \|\| child_root)` | Independent ranges of sorted unique direct descriptors |
| `struct_root` | `dir_root([])` | Independent subdirectories evaluated bottom-up |
| `log_root` | `H(0x08 \|\| op \|\| file_root \|\| uint64_be(val))` | Independent ranges of the ordered operation sequence |
| `sigs_root` (`arbiv-attest`) | `H(TAG_LEAF \|\| uint8(len(alg)) \|\| alg \|\| H(pubkey) \|\| H(msg) \|\| H(sig))` or opaque 32-byte commitment | Independent ranges of ordered signature or opaque commitment leaves |

## License

This document is licensed under [MIT-0](LICENSE).
