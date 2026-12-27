# Arbiv Query Specification — v1.0.0

This companion specification defines a minimal, transport-neutral set of binary request/response operations for retrieving and independently verifying **Arbiv Core v1.0.0** (`CORE.md`) Merkle proofs, canonical manifests, and collection inventories.

`arbiv-query` intentionally leaves connection establishment, framing, encryption, peer discovery, congestion control, availability advertising, external namespace translation, and bulk file-byte transfer to the host transport or application binding.

Nothing in this document alters any Arbiv Core Layer 1 identifier (`file_root`, `content_root`, `struct_root`, `log_root`, or `manifest_id`).

## Conventions

- **Requirement terminology:** In normative provisions, "must", "must not", and "required" indicate mandatory requirements; "should" and "should not" indicate recommendations; and "may" and "optional" indicate permitted behavior, regardless of capitalization.
- All multi-byte integers are **unsigned big-endian**.
- Byte concatenation is denoted by `||`.
- `popcount(x)`, `bit_width(x)`, overflow-safe range checks, and ceiling division `(L - 1) / B + 1` follow `CORE.md`.
- Query version: `1`. Supported Core `hash_suite`: `1` (SHA-256, 32-byte digests, `B = 16384`).
- **Version stability:** Query version `1` message semantics are frozen; incompatible changes require a new Query `version`.

## 1. Common Envelope and Constants

| Parameter | Value | Description |
| --- | --- | --- |
| QUERY_VERSION | 1 | Query grammar and operation semantics version |
| MAX_MESSAGE_BYTES | 131072 | Maximum encoded Query message size (including 3-byte envelope, excluding transport framing) |
| MAX_HASH_BATCH | 512 | Maximum base-MMR nodes per `HASH_REQ` (`8 MiB` at layer 0; `32 MiB` at layer 2) |
| MAX_MANIFEST_CHUNK | 65536 | Maximum `manifest_bytes` bytes per `MANIFEST_REQ` |
| MAX_LIST_COUNT | 512 | Maximum entries per `LIST_REQ` / `LIST_DATA` |

Every Query message begins with a 3-byte self-describing envelope:

```c
struct QueryMessage {
    uint8 version;      // 1
    uint8 op;           // opcode (see Section 1.1)
    uint8 hash_suite;   // 1 = SHA-256
    uint8 payload[];    // exact operation-specific fields; no trailing bytes
};
```

### 1.1 Opcodes

| Family | Request | Data | Reject |
| --- | --- | --- | --- |
| File Merkle hashes | `0x10` `HASH_REQ` | `0x11` `HASH_DATA` | `0x12` `HASH_REJECT` |
| Canonical manifests | `0x20` `MANIFEST_REQ` | `0x21` `MANIFEST_DATA` | `0x22` `MANIFEST_REJECT` |
| Collection proofs | `0x30` `PROOF_REQ` | `0x31` `PROOF_DATA` | `0x32` `PROOF_REJECT` |
| Collection lists | `0x40` `LIST_REQ` | `0x41` `LIST_DATA` | `0x42` `LIST_REJECT` |

### 1.2 Rejection Reasons

All `*_REJECT` messages end with a single `uint8 reason` byte:

| Value | Meaning |
| --- | --- |
| 0 | Unspecified |
| 1 | Unavailable, not held, or not authorized |
| 2 | Invalid parameters |
| 3 | Rate limited or busy |
| 4 | Unsupported `hash_suite` |

Unknown `reason` values are treated as `0` (Unspecified). Unauthorized and unheld targets deliberately share reason `1` so responders do not disclose the existence of unauthorized objects.

### 1.3 Framing, Echoing, Errors, and Correlation

- **Exact length:** Every encoded message must match its exact decoded length (`<= MAX_MESSAGE_BYTES`) with **no trailing bytes**.
- **Echoing:** In every `*_DATA` and `*_REJECT` response, `version` and `hash_suite` match the request, `op` identifies the corresponding response/rejection opcode, and the operation-specific request fields are echoed byte-for-byte immediately after the 3-byte envelope (the 3-byte envelope is not duplicated).
- **Malformed and unrecognized messages:** Unsupported `version`, unknown `op`, or structurally malformed messages (truncated fixed fields or `LIST_DATA` entry arrays, unaligned 32-byte hash/sibling arrays, `LIST_DATA` with an unrecognized `root_type` outside `{2, 3, 4}`, trailing bytes, or exceeding `MAX_MESSAGE_BYTES`) do not require a Query-layer response and are handled by the host binding (for example, returning HTTP 400 or disabling a peer extension without tearing down unrelated traffic).
- **Unsupported `hash_suite`:** A recognized, structurally complete v1 request carrying an unsupported `hash_suite` (for v1 fixed 32-byte identifier fields) should be answered with the matching `*_REJECT(reason = 4)`.
- **Multiple rejection conditions:** Responders should check `hash_suite` (`reason = 4`) and object-independent parameter syntax (`reason = 2`), then check authorization (`reason = 1`) before any object-dependent bounds (`reason = 2`) or layer/entry availability (`reason = 1`). Where multiple non-leaking conditions apply, responders may return any applicable reason (`1..4`), except that unauthorized or unestablished targets must never disclose object-specific bounds.
- **Request correlation:** Echoing request fields correlates distinct queries without transaction IDs, but does not distinguish concurrent byte-identical requests. Host bindings must either prohibit concurrent indistinguishable requests within one correlation context, coalesce identical requests, or provide independent transaction framing (as HTTP and distinct streams naturally do).
- **Binding size limits:** `MAX_MESSAGE_BYTES` (`131072`) is an upper ceiling; host bindings may advertise smaller practical request limits or provide their own framing/fragmentation.

## 2. Hosting, Authorization, and Verification Context

### 2.1 Hosting and Authorization

A responder **must** serve only objects explicitly authorized for the request's externally established application or transport context. Possession of an object in a shared local backing store, knowledge of its identifier, or the ability to construct a valid response does **not** by itself establish authorization to disclose it.

- A host binding must define how the permitted object set is established and enforced. Where authorization derives from collection membership, the responder must establish the requested object's applicable membership before serving it.
- A responder must not disclose otherwise unauthorized objects through metadata, hash, proof, or enumeration operations (returning even a peak bootstrap reveals possession/indexing). Unauthorized or unestablished targets must be treated as unavailable (`reason = 1`), or denied without a Query response where required by the binding.
- Applications must enforce local limits on request processing, response generation, memory consumption, and disclosure of private inventory information.

### 2.2 Stateless Responders vs. Verifier Context

Query responders need not retain per-client session state. Requesters and verifiers may retain authenticated commitments, accumulator state, previously verified nodes, and partially assembled responses as required by individual operations. **Successful decoding or request correlation does not establish cryptographic authenticity.**

Verifiers must always compare an arriving response against the **expected request** supplied by the caller—never trusting echoed request fields as an independent statement of intent—and must distinguish:

- **Verified:** Required cryptographic evidence and trusted context are present and validation succeeded.
- **Pending:** Response is structurally valid and matches the request, but requires additional authenticated context or assembly (for example, a partial manifest chunk, a `proof_to == 0` hash batch without an expected parent node, a `proof_to == 1` / `mode == 1` proof without a verified peak bootstrap, or an incomplete collection slice).
- **Rejected:** Matching `*_REJECT` returned by responder.
- **Invalid:** Malformed message, mismatched fields, or failed cryptographic/semantic validation.

Any previously authenticated verifier context supplied for relative verification (`proof_to == 0`, `proof_to == 1`, `mode == 1`, or log-tail extension) must be explicitly bound, where applicable, to the matching `hash_suite`, scope, target commitment (`file_root` / `root_id`), authenticated count (`L` / `m`), and node coordinates rather than supplying bare unassociated digests. For `proof_to == 0`, the caller is responsible for associating the expected parent node with the requested `file_root` and `(start_h, start_pos)` coordinates; `file_length` remains unauthenticated unless an authenticated `known_L` is also held.

Verifiers must also reject as **Invalid** any `*_DATA` response whose echoed request fields violate the request syntax preconditions defined in §3 (even if supplied in `expected_request`).

Because `Verified` establishes different conclusions depending on the operation, verifiers should preserve the distinction between what each successful check proves:

| Verified Operation | What Is Established |
| --- | --- |
| `HASH_DATA` (`count == 0`) | Exact `file_length` and base-MMR peaks against `file_root` |
| `HASH_DATA` (`count >= 1`, `proof_to == 0`) | Subtree match against caller-bound `expected_node` (`file_length` unauthenticated unless `known_L` is held) |
| `HASH_DATA` (`count >= 1`, `proof_to == 1` or `2`) | Exact `file_length` (via `file_root` or authenticated `known_L`/`peaks`) and requested base nodes |
| `MANIFEST_DATA` (complete) | Canonical `manifest_bytes` match `manifest_id` (`header_bytes` + `body_root`) and pass Core Layer 1 local validation |
| `PROOF_DATA` (`mode == 0`) | Exact `item_count` and base-MMR peaks against `root_id` |
| `PROOF_DATA` (`mode == 1` or `2`) | Entry inclusion at `item_index` under `root_id` (not current log liveness or payload availability) |
| `LIST_DATA` (partial page, `proof_to == 1` or `2`) | Inclusion of returned entries at `[start_index, start_index + count)` only (not global validity or completeness) |
| `LIST_DATA` (complete assembly `[0, item_count)`) | Complete collection root, ordering, and scope-specific semantics (including full log tombstones for Scope 2) |
| `LIST_DATA` (Scope 2 tail `[m1, m2)`) | Strict append-only continuity `m1 -> m2` against `new_log_root` (historical tombstones require prior entries) |

**Offline evidence & forward replaceability:** Because Query messages are stateless and self-describing, an `(expected_request, response)` pair together with its trusted target commitment and any prerequisite context can be stored and re-verified offline long after the transport that carried it has disappeared. Future specifications may supersede Query version `1` without changing any Arbiv Core v1 identifier.

## 3. Query Operations

### 3.1 File Merkle Hashes (`HASH_REQ` / `HASH_DATA` / `HASH_REJECT`)

```c
struct HashRequestFields {    // 46 bytes
    uint8   file_root[32];
    uint8   base_layer;       // 0..63
    uint64  index;            // start node index at base_layer
    uint32  count;            // 0 = peak bootstrap; else power of 2 in [1, 512]
    uint8   proof_to;         // 0 = none, 1 = to mountain peak, 2 = to file_root
};

// 0x10 HASH_REQ:    version || 0x10 || hash_suite || HashRequestFields
// 0x11 HASH_DATA:   version || 0x11 || hash_suite || HashRequestFields || uint64 file_length || nodes[][32]
// 0x12 HASH_REJECT: version || 0x12 || hash_suite || HashRequestFields || uint8 reason
```

Rules:

- Reject with `reason = 2` if `file_root == EMPTY_FILE_ROOT`, `base_layer >= 64`, or `proof_to > 2`.
- **Peak bootstrap (`count == 0`):** Reject with `reason = 2` unless `base_layer == 0 && index == 0 && proof_to == 0`. Returns `file_length = L` and the exact `popcount(n)` base-MMR peaks in strictly decreasing height order (`n = (L - 1) / B + 1`). Verifier confirms `file_length > 0` (matching any held authenticated `known_L`), `nodes.length == popcount(n)`, and `bag_and_root(file_length, nodes, 0x02, 0x03) == file_root`.
- **Subtree batch (`count >= 1`):** Object-independent syntax requires `count` to be a power of 2 in `[1, 512]`, `base_layer + log2(count) < 64`, and `(index & (count - 1)) == 0` (otherwise reject with `reason = 2` before authorization). After authorization, object-dependent bounds require `index <= (n >> base_layer)` and `count <= (n >> base_layer) - index` (lying strictly inside one base-MMR mountain without padding; otherwise reject with `reason = 2`).
- **Verification of `HASH_DATA` (`count >= 1`):**
  - **Layer-0 primitive digest representation:** When `base_layer == 0`, `nodes[0..count - 1]` carry the raw 32-byte **primitive SHA-256 block digests** `b[index .. index + count - 1]` (`H(D[i])`, reusable outside Arbiv). When `base_layer >= 1`, `nodes[0..count - 1]` carry Arbiv base-MMR node hashes at `base_layer`. Proof siblings (`nodes[count..]`), peak bootstraps (`count == 0`, including any height-`0` mountain peak), and verifier-held expected MMR nodes **always** carry Arbiv MMR commitment hashes.
  - `nodes[0..count - 1]` are returned in strictly increasing base-layer index order (`index .. index + count - 1`), followed by any `verify_mmr_proof` sibling hashes (`nodes[count..]`) in `CORE.md` §2.1 proof order. Require `file_length > 0` (and `file_length == known_L` if an authenticated `known_L` is held), alignment/bounds above, and `nodes.length >= count` (`nodes.length == count` when `proof_to == 0`).
  - When `base_layer == 0`, first convert each primitive digest `nodes[i]` into its tagged Arbiv leaf `l[i] = H(0x00 || nodes[i])`. Fold the resulting `count` nodes up `log2(count)` levels using `TAG_NODE = 0x01` (heights `base_layer + 1 .. base_layer + log2(count)`) to obtain one Arbiv MMR node at `(start_h = base_layer + log2(count), start_pos = index / count)` (for `base_layer == 0 && count == 1`, this is the tagged leaf `l[index]`).
  - `proof_to == 0`: Cannot establish `known_L`. If the verifier lacks the applicable authenticated expected node for `(start_h, start_pos)`, the result is Pending; if the expected node is available, the folded Arbiv MMR node must equal it (a mismatch is Invalid). Successful verification does not independently authenticate `file_length`.
  - `proof_to == 1`: Verifier must first confirm `nodes[count..].length == base_steps` (else Invalid). Requires previously authenticated `known_L` and authenticated peak `peaks[peak_idx]` for that exact `peak_idx` formula (never an arbitrary peak), with `bag_and_root(known_L, peaks, 0x02, 0x03) == file_root`, and verifies `nodes[count..]` via `verify_mmr_proof` with `to_root = false` (otherwise Pending if context is absent).
  - `proof_to == 2`: Verifies `nodes[count..]` via `verify_mmr_proof` with `leaf_count = n`, `root_count = file_length`, `to_root = true`, `expected = file_root`, and tags `(0x01, 0x02, 0x03)`.
- Responders holding only an authenticated `hash_cache` at layer `K` can serve peak bootstraps (`count == 0`) and subtree batches at `base_layer >= K` without reading payload files, returning `reason = 1` for requests below `K`.
- A canonical manifest's `body_root` (`CORE.md` §3.1–3.2) is an ordinary Scope `5` byte-string identity; responders authorized to serve a canonical manifest may serve `HASH_*` requests for its `body_root` directly from `body_bytes` or an authenticated `hash_cache` entry.

### 3.2 Canonical Manifest Retrieval (`MANIFEST_REQ` / `MANIFEST_DATA` / `MANIFEST_REJECT`)

```c
struct ManifestRequestFields { // 44 bytes
    uint8   manifest_id[32];
    uint64  byte_offset;
    uint32  byte_length;       // 1 <= byte_length <= 65536
};

// 0x20 MANIFEST_REQ:    version || 0x20 || hash_suite || ManifestRequestFields
// 0x21 MANIFEST_DATA:   version || 0x21 || hash_suite || ManifestRequestFields || uint64 total_length || data[]
// 0x22 MANIFEST_REJECT: version || 0x22 || hash_suite || ManifestRequestFields || uint8 reason
```

Rules:

- Transfers canonical `manifest_bytes` (`CORE.md` §3.1–3.2) **only**—never outer `.arbiv` wrapper hints or companion extensions.
- Reject with `reason = 2` if `byte_length == 0` or `byte_length > 65536`; reject with `reason = 1` if `manifest_id` is not held or not authorized; reject with `reason = 2` if `byte_offset >= total_length`.
- `data.length` must equal `min(byte_length, total_length - byte_offset)` exactly (short reads are expected at the tail or on manifests smaller than `byte_length`).
- Verifiers require `total_length >= 114` (the minimum length of a Core v1 canonical manifest: 112-byte header plus 2-byte empty body; a 77-byte mounted-set header requires at least one mount entry, yielding at least 152 bytes, and a 147-byte log-with-`content_root` header yields at least 149 bytes; values `< 114` are immediately **Invalid** even on partial chunks at `byte_offset > 0`, and once a header variant is parsed its tighter minimum applies), `byte_offset < total_length`, exact `data.length`, consistent `total_length` across all chunks of `manifest_id`, and a local maximum `total_length` cap.
- **Header and body authentication:** A partial chunk starting at `byte_offset == 0` that contains a complete canonical header prefix (77, 112, or 147 bytes) immediately authenticates `H(0x10 || header_bytes) == manifest_id` (and any `expected_struct_root`)—even when `total_length` exceeds the local complete-assembly cap—exposing the authenticated `body_root` and declared collection roots while remaining **Pending** until the full manifest is validated; any invalid prefix syntax or mismatched header fails immediately as **Invalid**. A valid-so-far truncated header prefix (including an exact 77-byte `set` or 112-byte `log` prefix whose `map_len` admits either an omitted or present `content_root` and does not match `manifest_id`) remains **Pending** awaiting subsequent header bytes. Authenticating `header_bytes` does **not** independently authenticate the `total_length` supplied by `MANIFEST_DATA` (the body length can be authenticated through its Scope `5` `body_root` commitment, at which point the expected complete manifest length is `header_length + body_length`), and any bytes returned beyond the authenticated header remain unauthenticated until verified against `body_root` or authenticated as part of complete manifest verification. Individual 16 KiB body blocks starting at `byte_offset = header_length + leaf_index * 16384` may be authenticated progressively via `HASH_*` proofs against `body_root` (Scope `5`), with up to four blocks carried per 64 KiB `MANIFEST_REQ`. Complete manifest assembly verifies `H(0x10 || header_bytes) == manifest_id`, `file_root(body_bytes) == body_root`, and Core Layer 1 local validation (`CORE.md` §3, plus `child.hash_suite == parent.hash_suite` and `child.struct_root == mount.struct_root` when resolving a mount).

### 3.3 Collection Proofs (`PROOF_REQ` / `PROOF_DATA` / `PROOF_REJECT`)

```c
struct ProofRequestFields {    // 75 bytes
    uint8   root_type;         // 2 = log_root, 3 = dir_root/struct_root, 4 = content_root
    uint8   mode;              // 0 = peaks bootstrap, 1 = to peak, 2 = to root
    uint8   entry_kind;        // 0 when mode == 0; scope 2: 0=delete/1=add; scope 3: 0=dir/1=file; scope 4: 1=add
    uint8   root_id[32];
    uint8   entry_root[32];    // all zeros when mode == 0; file_root (scope 2/4) or child_root (scope 3)
    uint64  value;             // 0 when mode == 0 or scope 3; file_length (op=1) or target_index (op=0)
};

// 0x30 PROOF_REQ:    version || 0x30 || hash_suite || ProofRequestFields
// 0x31 PROOF_DATA:   version || 0x31 || hash_suite || ProofRequestFields || uint64 item_count || uint64 item_index || hashes[][32]
// 0x32 PROOF_REJECT: version || 0x32 || hash_suite || ProofRequestFields || uint8 reason
```

Rules:

- Reject with `reason = 2` if `root_type` is not `2`, `3`, or `4`; if `mode > 2`; if `(root_type == 2 && root_id == EMPTY_LOG_ROOT)`, `(root_type == 3 && root_id == EMPTY_DIR_ROOT)`, or `(root_type == 4 && root_id == EMPTY_CONTENT_ROOT)`; if `mode == 0` and (`entry_kind != 0` or `entry_root` is non-zero or `value != 0`); if `mode > 0 && root_type == 2 && entry_kind > 1`; if `mode > 0 && root_type == 3 && (entry_kind > 1 || value != 0)`; if `mode > 0 && root_type == 4 && entry_kind != 1`; or if `mode > 0 && root_type in (2, 4) && entry_kind == 1 && ((entry_root == EMPTY_FILE_ROOT) != (value == 0))`.
- For scope `3`, `EMPTY_DIR_ROOT` is forbidden as `root_id`, while `EMPTY_DIR_ROOT` (`entry_kind == 0`) and `EMPTY_FILE_ROOT` (`entry_kind == 1`) are valid terminal child descriptors inside a non-empty directory.
- Reject with `reason = 1` if `root_id` is not held/authorized or the requested entry is absent. For scope `3`, possession of a parent manifest's mount declaration (`mount.struct_root`) does **not** by itself authorize disclosing the mounted child's directory inventory unless that child manifest (or its directory inventory) is independently authorized.
- In `PROOF_DATA`, require `item_count > 0` (matching any held authenticated `known_m`).
  - `mode == 0`: require `item_index == 0`, `hashes.length == popcount(item_count)`, and `bag_and_root(item_count, hashes, TAG_BAG, TAG_ROOT) == root_id`.
  - `mode == 1` or `2`: require `item_index < item_count`. Leaf construction by scope:
    - Scope `2` (`log_root`): `H(0x08 || entry_kind || entry_root || uint64_be(value))` with tags `(0x09, 0x0A, 0x0B)` (and `value < item_index` when `entry_kind == 0`).
    - Scope `3` (`dir_root` / `struct_root`): `H(0x0C || entry_kind || entry_root)` with tags `(0x0D, 0x0E, 0x0F)`.
    - Scope `4` (`content_root`): `H(0x04 || entry_root || uint64_be(value))` with tags `(0x05, 0x06, 0x07)`.
  - Verify via `verify_mmr_proof` with `leaf_count = root_count = item_count` and `start_h = 0` (for `mode == 1`, verifier must first confirm `hashes.length == base_steps` else Invalid, then verify against authenticated `known_m` and `peaks[peak_idx]` whose peaks authenticate against `root_id`, otherwise Pending when context is absent).
- **Structural verification boundary:** A verified scope-3 descriptor establishes immediate structural membership only. It does not authenticate a filename, path segment, file length, materialized copy count, mount boundary, or the availability of the referenced child object.
- **Log add vs. tombstone semantics:** When a scope-2 Add proof request matches multiple historical occurrences in the log, a responder may return **any matching occurrence** with no implied liveness guarantee. Proving an add (`op = 1`) proves historical inclusion at `item_index` (it does not prove no later tombstone exists). Proving a delete (`op = 0`) at `item_index > target_index` proves the presence of that Delete operation in the committed log (and in a semantically valid log establishes slot `target_index` is tombstoned, while the same `file_root` may remain live at another slot or be re-added later).

### 3.4 Collection Enumeration (`LIST_REQ` / `LIST_DATA` / `LIST_REJECT`)

```c
struct ListRequestFields {     // 46 bytes
    uint8   root_type;         // 2 = log_root, 3 = dir_root/struct_root, 4 = content_root
    uint8   root_id[32];
    uint64  start_index;       // first entry index j
    uint32  count;             // 1 <= count <= 512
    uint8   proof_to;          // 0 = enumeration only, 1 = to mountain peak, 2 = to root_id
};

// Scope 2 (log_root) and Scope 4 (content_root): 41 bytes per entry
struct FileListEntry {         // 41 bytes
    uint8   op;                // 1 = add (scope 2/4); 0 = delete (scope 2)
    uint8   file_root[32];     // added file_root (op=1) or target_file_root (op=0)
    uint64  value;             // file_length (op=1) or target_index (op=0)
};

// Scope 3 (dir_root / struct_root): 33 bytes per entry
struct StructEntry {           // 33 bytes
    uint8   kind;              // 0 = directory, 1 = file
    uint8   child_root[32];    // dir_root/struct_root (kind=0) or file_root (kind=1)
};

// 0x40 LIST_REQ:    version || 0x40 || hash_suite || ListRequestFields
// 0x41 LIST_DATA:   version || 0x41 || hash_suite || ListRequestFields || uint64 item_count || uint32 entry_count || entries[entry_count] || siblings[][32]
// 0x42 LIST_REJECT: version || 0x42 || hash_suite || ListRequestFields || uint8 reason
```

Rules:

- Reject with `reason = 2` if `root_type` is not `2`, `3`, or `4`; if `proof_to > 2`; if `(root_type == 2 && root_id == EMPTY_LOG_ROOT)`, `(root_type == 3 && root_id == EMPTY_DIR_ROOT)`, or `(root_type == 4 && root_id == EMPTY_CONTENT_ROOT)`; if `count == 0` or `count > 512`; or if `proof_to > 0` and (`count` is not a power of 2 or `(start_index & (count - 1)) != 0`).
- Reject with `reason = 1` if `root_id` or the requested range is unavailable/unauthorized (check authorization before object-dependent bounds checks).
- Bounds checks against `item_count`:
  - `proof_to == 0`: reject with `reason = 2` if `start_index >= item_count`. Returns `entry_count = min(count, item_count - start_index)` entries and zero `siblings`.
  - `proof_to in (1, 2)`: reject with `reason = 2` unless `start_index <= item_count && count <= item_count - start_index` (an aligned power-of-two batch lying strictly inside one base-MMR mountain without padding). Returns exact `entry_count = count` entries plus `verify_mmr_proof` sibling hashes for node `(start_h = log2(count), start_pos = start_index / count)`.
- In `LIST_DATA`, require `item_count > 0` (matching any held authenticated `known_m`), `start_index < item_count`, exact `entry_count`, `siblings.length == 0` when `proof_to == 0`, and for each entry at index `j = start_index + i`:
  - Scope `2`: `op` is `0` or `1`; when `op == 0`, `value < j`.
  - Scope `3`: `kind` is `0` or `1`, and entries strictly ascending by raw 33-byte `(kind || child_root)` descriptor (no duplicates; `EMPTY_DIR_ROOT` with `kind == 0` and `EMPTY_FILE_ROOT` with `kind == 1` are valid terminal descriptors).
  - Scope `4`: `op == 1`, and entries strictly ascending by raw `file_root` bytes (each `file_root` appears at most once).
  - For scopes `2` and `4` when `op == 1`: `(file_root == EMPTY_FILE_ROOT) <=> (value == 0)`, and consistent `value` for any repeated `file_root`.
- **Authentication:**
  - **Enumeration only (`proof_to == 0`):** Partial slices are **Pending** until authenticated against `root_id`. Complete enumeration (`0 .. item_count - 1`) with consistent `item_count`, identical overlapping entries, cross-chunk ascending order (scopes `3` and `4`), and full tombstone validity (scope `2`) authenticates by rebuilding `root_id` (for Scope `2` incremental tails, see below).
  - **Incremental log-tail verification (Scope 2, all `proof_to` modes):** Given a previously authenticated `m1` base-MMR accumulator and an assembled tail covering `[m1 .. m2 - 1]` with `m2 > m1`, verifiers must establish consistent `item_count` (`m2`), identical overlapping entries, complete tail coverage, and **tail-local semantic validity** before accepting append continuity against `new_log_root`, independently of the `proof_to` modes used to retrieve individual pages: every Add (`op == 1`) must satisfy `(file_root == EMPTY_FILE_ROOT) <=> (value == 0)` with consistent `value` for repeated `file_root`s within the tail; every Delete (`op == 0`) at index `j` must satisfy `value < j` with no duplicate `value` (`target_index`) within the tail; and any intra-tail Delete (`value >= m1`) must target an Add (`op == 1`) at index `value` with matching `file_root`. Verifiers must extend the authenticated prior accumulator with the assembled operations in increasing slot order and confirm that the resulting root equals `new_log_root`, as specified in `CORE.md` §2.4. When `m1 == 0`, the assembled tail constitutes a complete log and all complete-enumeration semantic requirements apply. When `m1 > 0`, cross-boundary tombstones (`value < m1`), cross-boundary length consistency, and current live inventory cannot be independently established from the tail alone and require the referenced historical entries and deletion state.
  - **Authenticated collection pages (`proof_to in (1, 2)`):**
    - Hash each returned entry into its scope-specific leaf, fold the `count` leaves up `log2(count)` levels using the scope's `TAG_NODE` to obtain one node at `(start_h = log2(count), start_pos = start_index / count)`, and verify `siblings` via `verify_mmr_proof` with `leaf_count = root_count = item_count` (for `proof_to == 1`, verifier must first confirm `siblings.length == base_steps` and any applicable complete-collection semantics else Invalid, then verify against authenticated `known_m` and `peaks[peak_idx]` whose peaks authenticate against `root_id`, otherwise Pending when context is absent; `proof_to == 2` verifies directly against `root_id`).
    - **Partial-page boundary:** Authenticating a partial page (`entry_count < item_count`) establishes inclusion of those entries at their committed indices `[start_index, start_index + count)` only; it does **not** establish global collection validity, complete enumeration, log continuity, tombstone correctness, or absence of entries elsewhere.
    - **Complete-collection boundary:** When a single authenticated page or an assembly of pages covers the entire collection, complete-enumeration semantic checks apply regardless of `proof_to`, including global descriptor or file-root ordering where applicable, repeated-root length consistency, and full log tombstone validity. Complete log verification does not by itself establish append continuity from a prior snapshot.

## 4. Transport Binding Examples (Non-Normative)

- **HTTP:** `POST /arbiv-query` with `Content-Type: application/octet-stream` carrying one raw `QueryMessage` request body and returning one raw `QueryMessage` response body (HTTP status `400` on malformed messages or unsupported Query `version`).
- **BitTorrent BEP 10:** Extended message `[uint32_be bt_len][0x14][negotiated_ext_id][QueryMessage]`, scoped strictly to objects authorized for the connected torrent; disable the extension on malformed messages rather than closing the BitTorrent connection.
- **Local IPC / Files:** Length-prefixed `[uint32_be len][QueryMessage]` frames or standalone `.qmsg` binary files for offline proof exchange.

## License

This specification is licensed under [MIT-0](LICENSE).
