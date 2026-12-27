# Arbiv Query v1.0.0 Test Vector Schema (`query_vectors.json`)

*Non-normative schema and deterministic input specification for `test/query_vectors.json`. Contains no expected digests or encoded wire bytes, allowing a clean-room implementation written solely from `QUERY.md`, `arbiv-core/CORE.md`, and `arbiv-core/test/VECTORS.md` to either verify `query_vectors.json` blindly or independently generate a matching file.*

## Common Encoding Conventions

- `<hex32>`: 64-character lowercase hexadecimal string representing a 32-byte digest.
- `<hex>`: even-length lowercase hexadecimal string representing one complete encoded `QueryMessage` (`QUERY.md` §1).
- All messages use `version = 1` and `hash_suite = 1` (SHA-256, `B = 16384`) unless explicitly specified otherwise.
- All underlying Core objects (`alpha`, `n11_partial`, `set_manifest`, `sharded_manifest.child`, `log_manifest`) are defined deterministically in `arbiv-core/test/VECTORS.md`.

## Top-Level JSON Object

```json
{
  "spec_version": "1.0.0",
  "query_version": 1,
  "hash_suite": 1,
  "inputs": { ... },
  "messages": { ... }
}
```

## 1. `inputs`

Summary of the Core v1.0.0 anchor digests referenced by the query messages:

| Key | Type | Source (`arbiv-core/test/VECTORS.md`) |
| --- | --- | --- |
| `alpha_file_root` | `<hex32>` | `manifests.inputs.alpha_file_root` (`"alpha"`, 5 B) |
| `n11_file_root` | `<hex32>` | `file_vectors[name == "n11_partial"].file_root` (`n = 11`, `L = 163857`) |
| `set_manifest_id` | `<hex32>` | `manifests.set_manifest.manifest_id` |
| `set_content_root` | `<hex32>` | `manifests.set_manifest.content_root` (`m = 3`) |
| `set_struct_root` | `<hex32>` | `manifests.set_manifest.struct_root` (`m = 4` unique descriptors at root) |
| `set_dir_a_root` | `<hex32>` | Intermediate `dir_root` of directory `["a"]` inside `set_manifest` (`a/empty.txt` and `a/run.sh`) |
| `child_manifest_id` | `<hex32>` | `manifests.sharded_manifest.child_manifest_id` |
| `log_root` | `<hex32>` | `manifests.log_manifest.log_root` (`m = 6`) |
| `log_m1_peaks` | `<hex32>[2]` | Base-MMR peak hashes of `log_manifest` prefix `m1 = 3` (`append_m1_peaks[i].hash`, decreasing height) |

## 2. Authorized Provider State for Response Generation

Responses in `messages` are generated from an authorized provider holding:

- Canonical manifests: `set_manifest` (`set_manifest_id`) and `sharded_manifest.child` (`child_manifest_id`).
- Full file layers (including layer-0 primitive SHA-256 block digests): `n11_partial` (`n11_file_root`, `L = 163857`, `n = 11`).
- Structural directories (Scope 3): all non-empty directories declared by `set_manifest` (specifically `set_struct_root` and `set_dir_a_root`).
- Content collection (Scope 4): `set_content_root` (`3` live entries of `set_manifest`).
- Log collection (Scope 2): `log_root` (`6` operations of `log_manifest`).

## 3. `messages` (45 Canonical Wire Encodings)

Every entry in `messages` must round-trip `encode_message(decode_message(raw)) == raw`, and the full map covers all 12 opcodes (`0x10..0x12`, `0x20..0x22`, `0x30..0x32`, `0x40..0x42`).

### 3.1 File Merkle Hashes (`0x10..0x12`)

| Key | Opcode | Parameters / Construction |
| --- | --- | --- |
| `hash_req_n11_peaks_hex` | `0x10` | `file_root = n11_file_root`, `base_layer = 0`, `index = 0`, `count = 0`, `proof_to = 0` |
| `hash_data_n11_peaks_hex` | `0x11` | Provider response to `hash_req_n11_peaks_hex` (`file_length = 163857`, `3` Arbiv MMR peaks) |
| `hash_reject_n11_hex` | `0x12` | Rejection echoing `hash_req_n11_peaks_hex` with `reason = 3` (`RATE_LIMITED`) |
| `hash_req_n11_subtree_hex` | `0x10` | `file_root = n11_file_root`, `base_layer = 0`, `index = 4`, `count = 4`, `proof_to = 2` |
| `hash_data_n11_subtree_hex` | `0x11` | Provider response to `hash_req_n11_subtree_hex` (`4` raw primitive SHA-256 block digests `b[4..7]` + Arbiv MMR siblings to `file_root`) |
| `hash_req_bad_suite_hex` | `0x10` | Same fields as `hash_req_n11_peaks_hex`, with `hash_suite = 99` |
| `hash_reject_bad_suite_hex` | `0x12` | Provider response to `hash_req_bad_suite_hex` (`hash_suite = 99`, `reason = 4`) |

### 3.2 Canonical Manifests (`0x20..0x22`)

| Key | Opcode | Parameters / Construction |
| --- | --- | --- |
| `manifest_req_set_hex` | `0x20` | `manifest_id = set_manifest_id`, `byte_offset = 0`, `byte_length = 65536` |
| `manifest_data_set_hex` | `0x21` | Provider response to `manifest_req_set_hex` (complete canonical `set_manifest` bytes) |
| `manifest_req_child_hex` | `0x20` | `manifest_id = child_manifest_id`, `byte_offset = 0`, `byte_length = 65536` |
| `manifest_data_child_hex` | `0x21` | Provider response to `manifest_req_child_hex` (complete canonical `child` manifest bytes) |
| `manifest_reject_child_hex` | `0x22` | Rejection echoing `manifest_req_child_hex` with `reason = 1` (`UNAVAILABLE`) |
| `manifest_req_gt4g_hex` | `0x20` | `manifest_id = child_manifest_id`, `byte_offset = 2^32 + 65536` (`4295032832`), `byte_length = 65536` (tests 64-bit `byte_offset` encoding) |

### 3.3 Collection Proofs (`0x30..0x32`)

| Key | Opcode | Parameters / Construction |
| --- | --- | --- |
| `proof_req_scope4_add_hex` | `0x30` | `root_type = 4`, `mode = 2`, `entry_kind = 1`, `root_id = set_content_root`, `entry_root = alpha_file_root`, `value = 5` |
| `proof_data_scope4_add_hex` | `0x31` | Provider response to `proof_req_scope4_add_hex` |
| `proof_req_scope2_del_hex` | `0x30` | `root_type = 2`, `mode = 2`, `entry_kind = 0`, `root_id = log_root`, `entry_root = alpha_file_root`, `value = 0` |
| `proof_data_scope2_del_hex` | `0x31` | Provider response to `proof_req_scope2_del_hex` (`item_count = 6`, `item_index = 4`) |
| `proof_reject_scope2_del_hex` | `0x32` | Rejection echoing `proof_req_scope2_del_hex` with `reason = 1` (`UNAVAILABLE`) |
| `proof_req_scope3_peaks_hex` | `0x30` | `root_type = 3`, `mode = 0`, `entry_kind = 0`, `root_id = set_struct_root`, `entry_root = 0^32`, `value = 0` |
| `proof_data_scope3_peaks_hex` | `0x31` | Provider response to `proof_req_scope3_peaks_hex` (`item_count = 4`, `item_index = 0`, `1` peak) |
| `proof_req_scope3_dir_hex` | `0x30` | `root_type = 3`, `mode = 2`, `entry_kind = 0`, `root_id = set_struct_root`, `entry_root = set_dir_a_root`, `value = 0` |
| `proof_data_scope3_dir_hex` | `0x31` | Provider response to `proof_req_scope3_dir_hex` |
| `proof_req_scope3_empty_file_hex` | `0x30` | `root_type = 3`, `mode = 2`, `entry_kind = 1`, `root_id = set_dir_a_root`, `entry_root = EMPTY_FILE_ROOT`, `value = 0` |
| `proof_data_scope3_empty_file_hex` | `0x31` | Provider response to `proof_req_scope3_empty_file_hex` |
| `proof_req_scope3_bad_value_hex` | `0x30` | `root_type = 3`, `mode = 2`, `entry_kind = 1`, `root_id = set_dir_a_root`, `entry_root = alpha_file_root`, `value = 1` |
| `proof_reject_scope3_bad_value_hex` | `0x32` | Provider response to `proof_req_scope3_bad_value_hex` (`reason = 2`, nonzero `value` in Scope 3) |

### 3.4 Collection Lists & Authenticated Pages (`0x40..0x42`)

| Key | Opcode | Parameters / Construction |
| --- | --- | --- |
| `list_req_scope4_full_hex` | `0x40` | `root_type = 4`, `root_id = set_content_root`, `start_index = 0`, `count = 512`, `proof_to = 0` |
| `list_data_scope4_full_hex` | `0x41` | Provider response to `list_req_scope4_full_hex` (`3` entries, `0` siblings) |
| `list_req_scope4_page_hex` | `0x40` | `root_type = 4`, `root_id = set_content_root`, `start_index = 0`, `count = 2`, `proof_to = 2` |
| `list_data_scope4_page_hex` | `0x41` | Provider response to `list_req_scope4_page_hex` (`2` entries + siblings to `set_content_root`) |
| `list_req_scope3_full_hex` | `0x40` | `root_type = 3`, `root_id = set_struct_root`, `start_index = 0`, `count = 512`, `proof_to = 0` |
| `list_data_scope3_full_hex` | `0x41` | Provider response to `list_req_scope3_full_hex` (`4` 33-byte `StructEntry` items, `0` siblings) |
| `list_req_scope3_page_hex` | `0x40` | `root_type = 3`, `root_id = set_struct_root`, `start_index = 0`, `count = 2`, `proof_to = 2` |
| `list_data_scope3_page_hex` | `0x41` | Provider response to `list_req_scope3_page_hex` (`2` entries + siblings to `set_struct_root`) |
| `list_req_scope3_singleton_hex` | `0x40` | `root_type = 3`, `root_id = set_struct_root`, `start_index = 2`, `count = 1`, `proof_to = 2` |
| `list_data_scope3_singleton_hex` | `0x41` | Provider response to `list_req_scope3_singleton_hex` (`1` entry + siblings to `set_struct_root`) |
| `list_req_scope3_unaligned_hex` | `0x40` | `root_type = 3`, `root_id = set_struct_root`, `start_index = 1`, `count = 2`, `proof_to = 2` |
| `list_reject_scope3_unaligned_hex` | `0x42` | Provider response to `list_req_scope3_unaligned_hex` (`reason = 2`, unaligned `start_index`) |
| `list_req_scope3_empty_hex` | `0x40` | `root_type = 3`, `root_id = EMPTY_DIR_ROOT`, `start_index = 0`, `count = 1`, `proof_to = 0` |
| `list_reject_scope3_empty_hex` | `0x42` | Provider response to `list_req_scope3_empty_hex` (`reason = 2`, empty-state root forbidden) |
| `list_req_scope2_tail_hex` | `0x40` | `root_type = 2`, `root_id = log_root`, `start_index = 3`, `count = 3`, `proof_to = 0` |
| `list_data_scope2_tail_hex` | `0x41` | Provider response to `list_req_scope2_tail_hex` (`3` tail entries `[3..5]`, `0` siblings) |
| `list_reject_scope2_tail_hex` | `0x42` | Rejection echoing `list_req_scope2_tail_hex` with `reason = 1` (`UNAVAILABLE`) |
| `list_req_scope2_page_hex` | `0x40` | `root_type = 2`, `root_id = log_root`, `start_index = 4`, `count = 2`, `proof_to = 2` |
| `list_data_scope2_page_hex` | `0x41` | Provider response to `list_req_scope2_page_hex` (`2` entries `[4..5]` + siblings to `log_root`) |

## 4. Required Verification Checks

1. **Exact codec round-trip:** Decode every one of the 45 messages in `messages` and verify re-encoding matches byte-for-byte.
2. **Stateless pair verification (no extra context except Core Layer 1 validation for `MANIFEST_DATA`):**
   - **VERIFIED:** `(hash_req_n11_peaks, hash_data_n11_peaks)`, `(hash_req_n11_subtree, hash_data_n11_subtree)`, `(manifest_req_set, manifest_data_set)`, `(manifest_req_child, manifest_data_child)`, `(proof_req_scope4_add, proof_data_scope4_add)`, `(proof_req_scope2_del, proof_data_scope2_del)`, `(proof_req_scope3_peaks, proof_data_scope3_peaks)`, `(proof_req_scope3_dir, proof_data_scope3_dir)`, `(proof_req_scope3_empty_file, proof_data_scope3_empty_file)`, `(list_req_scope4_full, list_data_scope4_full)`, `(list_req_scope4_page, list_data_scope4_page)`, `(list_req_scope3_full, list_data_scope3_full)`, `(list_req_scope3_page, list_data_scope3_page)`, `(list_req_scope3_singleton, list_data_scope3_singleton)`, `(list_req_scope2_page, list_data_scope2_page)`.
   - **PENDING:** `(list_req_scope2_tail, list_data_scope2_tail)` without prior peaks.
   - **REJECTED:** `(hash_req_n11_peaks, hash_reject_n11)`, `(hash_req_bad_suite, hash_reject_bad_suite)` (`reason = 4`), `(manifest_req_child, manifest_reject_child)`, `(proof_req_scope2_del, proof_reject_scope2_del)`, `(proof_req_scope3_bad_value, proof_reject_scope3_bad_value)` (`reason = 2`), `(list_req_scope3_unaligned, list_reject_scope3_unaligned)` (`reason = 2`), `(list_req_scope3_empty, list_reject_scope3_empty)` (`reason = 2`), `(list_req_scope2_tail, list_reject_scope2_tail)`.
3. **Scope 2 tail continuity check:** Re-verify `(list_req_scope2_tail, list_data_scope2_tail)` with caller context `(prior_m = 3, prior_peaks = inputs.log_m1_peaks)` -> must transition from `PENDING` to `VERIFIED` (continuity verified; historical tombstones unchecked).

## 5. Recommended Negative Wire Conformance Checks

Clean-room decoders and verifiers should additionally confirm rejection (`decode` error or `INVALID`) on:

- Envelope shorter than 3 bytes, `version != 1`, unknown `op`, or message length `> 131072`.
- Trailing byte appended to any `*_REQ` or `*_REJECT` message.
- Unaligned trailing bytes (`len % 32 != 0`) in `HASH_DATA.nodes`, `PROOF_DATA.hashes`, or `LIST_DATA.siblings`.
- `LIST_DATA` with `root_type` outside `{2, 3, 4}`, or `entry_count` exceeding remaining payload bytes.
- Any echoed request field mutated between `expected_request` and `response`.
- `HASH_DATA` (`base_layer == 0`) carrying Arbiv tagged leaves `H(0x00 || b[i])` instead of raw primitive digests `b[i]`.
- `proof_to == 1` / `mode == 1` response with wrong `base_steps` sibling count (must be `INVALID`, never `PENDING`, even when `peaks` context is absent).
