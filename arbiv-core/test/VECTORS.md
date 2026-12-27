# Arbiv Core v1.0.0 Test Vector Schema (`core_vectors.json`)

*Non-normative schema and deterministic input specification for `test/core_vectors.json`. Contains no expected digests or serialized outputs, allowing a clean-room implementation written solely from `CORE.md` to either verify `core_vectors.json` blindly or independently generate a matching file.*

## Common Encoding Conventions

- `<hex32>`: 64-character lowercase hexadecimal string representing a 32-byte digest.
- `<hex>`: even-length lowercase hexadecimal string representing raw bytes.
- `<u64_str>`: base-10 unsigned integer string (used where values exceed the exact IEEE-754 double range `2^53 - 1`).
- `Peak`: `{"height": <int 0..63>, "hash": <hex32>}`, listed in strictly decreasing `height` order (`len == popcount(leaf_count)`).
- All hashes use `hash_suite = 1` (SHA-256) and `B = 16384` as defined in `CORE.md`.
- Exact JSON formatting (indentation, whitespace, and key ordering) is a repository `--check` reproducibility convention rather than an Arbiv protocol requirement; clean-room implementations should compare decoded fields semantically (except where byte-for-byte canonical CBOR or binary wire hex strings are explicitly required).

## Top-Level JSON Object

```json
{
  "spec_version": "1.0.0",
  "block_size": 16384,
  "hash_suite": 1,
  "empty_roots": { ... },
  "file_vectors": [ ... ],
  "manifests": { ... },
  "mount_equivalence": { ... },
  "wrapper_example": { ... },
  "uri_examples": { ... },
  "collection_proofs": { ... },
  "struct_deduplication": { ... },
  "u64_boundary_proof": { ... }
}
```

## 1. `empty_roots`

```json
{
  "EMPTY_FILE_ROOT": "<hex32>",
  "EMPTY_CONTENT_ROOT": "<hex32>",
  "EMPTY_LOG_ROOT": "<hex32>",
  "EMPTY_DIR_ROOT": "<hex32>"
}
```

**Verify / Generate:** Match the four empty-state roots from `CORE.md` §2.2–2.5 (`H(tag_root || uint64_be(0))` for tags `0x03`, `0x07`, `0x0B`, `0x0F`).

## 2. `file_vectors`

Array of 4 objects in order:

| `name` | `leaf_count` (`n`) | `length` (`L`) | `tail_len` | `proofs` `(start_h, start_pos)` list | Extra cache field |
| --- | ---: | ---: | ---: | --- | --- |
| `n1_partial` | 1 | 5 | 5 | `(0,0)` | — |
| `n2_full` | 2 | 32768 | 16384 | `(0,0), (0,1)` | — |
| `n3_partial` | 3 | 32868 | 100 | `(0,0), (0,2), (1,0), (0,1)` | `hash_cache_layer0_example` |
| `n11_partial` | 11 | 163857 | 17 | `(0,0), (0,10), (1,1), (1,4), (2,1), (3,0), (0,5), (0,8)` | `hash_cache_example` |

**Deterministic input byte pattern:** For each block `i` in `0 .. n - 1`, block `D[i]` consists of the byte `(i & 0xFF)` repeated `tail_len` times if `i == n - 1` else `16384` times, where `tail_len = L - (n - 1) * 16384`.

Each array element has shape:

```json
{
  "name": "<string>",
  "pattern": "block i filled with (i & 0xFF); last block length <tail_len>",
  "length": 0,
  "leaf_count": 0,
  "file_root": "<hex32>",
  "peaks": [ { "height": 0, "hash": "<hex32>" } ],
  "proofs": [
    {
      "start_h": 0,
      "start_pos": 0,
      "node_hash": "<hex32>",
      "peak_hash": "<hex32>",
      "siblings_to_peak": [ "<hex32>" ],
      "siblings_to_root": [ "<hex32>" ]
    }
  ],
  "hash_cache_layer0_example": {
    "layer": 0,
    "hashes_hex": "<hex>"
  },
  "hash_cache_example": {
    "layer": 2,
    "hashes_hex": "<hex>",
    "tail_peaks_hex": "<hex>"
  }
}
```

**Notes & Verification:**

- `node_hash` is the Arbiv base-MMR node at `(start_h, start_pos)`: at `start_h == 0`, this is the tagged file leaf `H(0x00 || SHA256(D[start_pos]))` (not the raw primitive digest).
- Verify each proof with `verify_mmr_proof` (`to_root = false` against `peak_hash`, `to_root = true` against `file_root`, and confirm rejecting `siblings_to_root` with an extra appended sibling).
- `hash_cache_layer0_example` (`n = 3`, `layer = 0`): `hashes_hex` is the concatenation of raw primitive digests `SHA256(D[0]) || SHA256(D[1]) || SHA256(D[2])` (no `tail_peaks_hex`).
- `hash_cache_example` (`n = 11`, `layer = 2`): `hashes_hex` is the concatenation of the `11 >> 2 = 2` height-2 Arbiv base-MMR nodes; `tail_peaks_hex` is the concatenation of the `popcount(11 & 3) = 2` Arbiv tail peaks (heights `1`, `0`). Both cache examples must pass `CORE.md` §3.3 `hash_cache` verification.

## 3. `manifests`

Shared byte inputs (`manifests.inputs`):

- `alpha_utf8`: `"alpha"` (5 ASCII/UTF-8 bytes) -> `alpha_file_root` (`<hex32>`)
- `beta_utf8`: `"beta"` (4 ASCII/UTF-8 bytes) -> `beta_file_root` (`<hex32>`)

All manifest entries share these common fields: `struct_root`, `manifest_bytes_len` (`int`), `header_bytes_len` (`int`), `body_root` (`<hex32>`), `manifest_bytes_hex` (`<hex>`), `manifest_id` (`<hex32>`).

### 3.1 `manifests.set_manifest`

- Additional fields: `content_root` (`<hex32>`), `content_item_count` (`int`, `3`).
- Input recipe: `mode = 0`, `name = "example-set"`, `content_root` included, `empty_dirs = [["empty_dir"], ["nested", "leaf"]]`, live files:
  - `a/empty.txt`: 0 bytes (`EMPTY_FILE_ROOT`)
  - `a/run.sh`: `"alpha"` (5 bytes)
  - `b.txt`: `"beta"` (4 bytes)
- Expected `header_bytes_len = 112`.

### 3.2 `manifests.log_manifest`

- Additional fields: `content_root` (`<hex32>`), `content_item_count` (`3`), `log_root` (`<hex32>`), `log_item_count` (`6`), `struct_root_after_delete_m5` (`<hex32>`), `append_m1_count` (`3`), `append_m1_peaks` (`Peak[]`).
- Input recipe: `mode = 1`, `name = "example-log"`, `content_root` included, `empty_dirs = [["empty_dir"], ["nested", "leaf"]]`, 6 log operations:
  - slot 0: Add `(alpha_file_root, 5)` (originally at `dirA/first.bin`, later tombstoned at slot 4)
  - slot 1: Add `(EMPTY_FILE_ROOT, 0)` (live at `empty.txt`)
  - slot 2: Add `(beta_file_root, 4)` (live at `second.bin`)
  - slot 3: Add `(alpha_file_root, 5)` (live at `copy.bin`)
  - slot 4: Delete `(alpha_file_root, target_slot = 0)` -> tombstone `[4, 0, alpha_file_root, 5]`
  - slot 5: Add `(alpha_file_root, 5)` (live at `dirA/first.bin`)
- `struct_root_after_delete_m5` is `struct_root` over slots `{1, 2, 3}` plus `empty_dirs` (before slot 5 re-adds `dirA/first.bin`).
- `append_m1_peaks` are the base-MMR peaks over `ops[0..2]` (`m1 = 3`); extending them with `ops[3..5]` must reproduce `log_root`.
- Expected `header_bytes_len = 147`.

### 3.3 `manifests.sharded_manifest`

- Additional fields: `child_struct_root`, `child_manifest_bytes_len`, `child_header_bytes_len` (`112`), `child_body_root`, `child_manifest_bytes_hex`, `child_manifest_id`, `parents` (`[<hex32>, <hex32>]`).
- Child recipe: `mode = 0`, no `name`, `content_root` included, single live file `leaf.bin` (`"beta"`, 4 bytes).
- Parent recipe: `mode = 0`, `name = "example-sharded"`, no `content_root`, live file `top.txt` (`"alpha"`, 5 bytes), mount at `sub/shard` referencing `(child_manifest_id, child_struct_root)`, `parents = sorted([set_manifest.manifest_id, log_manifest.manifest_id])` (raw 32-byte lexicographical order).
- Expected `header_bytes_len = 77`. Parent `struct_root` must equal the flat tree `{top.txt: "alpha", sub/shard/leaf.bin: "beta"}`, and resolved graph validation with the child manifest must pass.

### 3.4 `manifests.attrs_manifest`

- Additional fields: `content_root` (`<hex32>`).
- Input recipe: `mode = 0`, no `name`, `content_root` included, live file `leaf.bin` (`"beta"`, 4 bytes), with:
  - `entry_attrs[0]` (root directory): `{"root_note": "example"}`
  - `entry_attrs[1]` (`leaf.bin`): `{"org.example.git.v1": {"executable": true}}`
  - `attrs`: `{"b": 1, "aa": -42, "min_nint": -18446744073709551616, "nested": {"z": true, "a": <bstr 0xdead>}}`
- Verifies RFC 8949 Core Deterministic CBOR key sorting (`"b"` encodes before `"aa"`), minimum negative integer (`-2^64`), `bool`, and `bstr` inside `attrs`/`entry_attrs`. Expected `header_bytes_len = 112`.

## 4. `mount_equivalence`

```json
{
  "single_child_struct_root": "<hex32>",
  "repeated_child_struct_root": "<hex32>",
  "repeated_child_content_root": "<hex32>",
  "empty_child_manifest_bytes_hex": "<hex>",
  "empty_child_manifest_id": "<hex32>",
  "empty_mount_parent_bytes_hex": "<hex>",
  "empty_mount_parent_id": "<hex32>",
  "empty_mount_struct_root": "<hex32>"
}
```

- Mounting `sharded_manifest`'s child once at `m1` (`single_child_struct_root`) and twice at `m1`, `m2` (`repeated_child_struct_root`) must yield identical `struct_root`s, and `repeated_child_content_root` must equal the child's `content_root`.
- `empty_child_manifest`: empty `mode = 0` manifest (`dirs = []`, `struct_root = EMPTY_DIR_ROOT`, `content_root = EMPTY_CONTENT_ROOT`, exact length `114` bytes).
- `empty_mount_parent`: `mode = 0` manifest mounting `empty_child_manifest` at `empty_mnt` (no `content_root`); `empty_mount_struct_root` must equal a flat manifest containing empty directory `["empty_mnt"]`.

## 5. `wrapper_example`

```json
{
  "sharded_wrapper_bytes_len": 0,
  "sharded_wrapper_bytes_hex": "<hex>"
}
```

Definite-length CBOR `.arbiv` wrapper (`CORE.md` §3.3) containing:

- `"manifest"`: `sharded_manifest.manifest_bytes`
- `"peers"`: `["198.51.100.1:4433", "[2001:db8::1]:4433"]`
- `"manifests"`: `{ <bstr child_manifest_id>: <bstr child_manifest_bytes> }`
- `"hash_cache"`: `{ <bstr alpha_file_root>: {"layer": 0, "hashes": SHA256("alpha")}, <bstr beta_file_root>: {"layer": 0, "hashes": SHA256("beta")} }`

*Note:* Because `CORE.md` §3.3 requires definite-length CBOR rather than RFC 8949 Core Deterministic CBOR for `.arbiv` wrappers, independent encoders may emit different map key orders. Validate `sharded_wrapper_bytes_hex` by decoding and checking its semantic contents (unlike canonical manifests in §3 and §4, which must match byte-for-byte).

## 6. `uri_examples`

Map of 6 canonical `arbiv:?` URI strings (`CORE.md` §4):

- `scope5_hex_with_peer`: `s=5:1:<alpha_file_root hex>&pe=198.51.100.1:4433`
- `scope5_base32_with_ipv6_peer`: `s=5:1:<alpha_file_root base32>&pe=%5B2001:db8::1%5D:4433`
- `scope3_hex`: `s=3:1:<set_manifest.struct_root hex>`
- `scope3_base32`: `s=3:1:<set_manifest.struct_root base32>`
- `multi_scope_struct_content`: `s=4:1:<set_manifest.content_root hex>&s=3:1:<set_manifest.struct_root hex>` (primary must resolve to scope `3`)
- `multi_scope_log`: `s=1:1:<log_manifest.manifest_id>&s=2:1:<log_root>&s=3:1:<struct_root>&s=4:1:<content_root>&dn=example-log` (primary must resolve to scope `1`)

*Note:* Because RFC 3986 allows alternate percent-encoding choices (such as lowercase hex escapes or escaping `:`), validate `uri_examples` semantically by parsing and comparing decoded targets and hints; encoders using uppercase `%XX` and leaving unescaped `:` in `pe=` additionally match the strings byte-for-byte.

## 7. `collection_proofs`

Contains two objects with identical schema: `scope4_set_content_root` (all `3` sorted unique live entries of `set_manifest`) and `scope2_log_root` (`log_manifest` indices `0`, `4`, `5`):

```json
{
  "root_id": "<hex32>",
  "item_count": 0,
  "peaks": [ { "height": 0, "hash": "<hex32>" } ],
  "proofs": [
    {
      "item_index": 0,
      "op": 1,
      "file_root": "<hex32>",
      "value": 0,
      "peak_hash": "<hex32>",
      "siblings_to_peak": [ "<hex32>" ],
      "siblings_to_root": [ "<hex32>" ]
    }
  ]
}
```

- For scope `4`: `op = 1`, `value = file_length`, leaf `H(0x04 || file_root || uint64_be(value))`, tags `(0x05, 0x06, 0x07)`.
- For scope `2`: `op = 1` (Add, `value = file_length`) or `op = 0` (Delete, `value = target_slot < item_index`), leaf `H(0x08 || op || file_root || uint64_be(value))`, tags `(0x09, 0x0A, 0x0B)`.

## 8. `struct_deduplication`

All values are `<hex32>`:

- `content_root_alpha`: `content_root` of `alpha` (5 B)
- `single_subdir_struct_root`: `d1/f1 = alpha` (must equal `{d1/f1 = alpha, d1/f2 = alpha}` and `{d1/f1 = alpha, d2/f2 = alpha}`)
- `flat_alpha_struct_root`: `f1 = alpha`
- `deeper_alpha_struct_root`: `d1/d2/f1 = alpha` (the three alpha structures must all be distinct)
- `content_root_pair`: `content_root` of `{alpha (5 B), beta (4 B)}`
- `flat_pair_struct_root`: `{x = alpha, y = beta}`
- `grouped_one_dir_struct_root`: `{folder/x = alpha, folder/y = beta}`
- `grouped_two_dirs_struct_root`: `{folder_a/x = alpha, folder_b/y = beta}` (the three pair structures must all be distinct)

## 9. `u64_boundary_proof`

Synthetic `diff_width == 64` boundary test for `log_root` at `m = 2^63 + 3 = 9223372036854775811`:

```json
{
  "tree": "log_root",
  "leaf_count": "9223372036854775811",
  "root_count": "9223372036854775811",
  "start_h": 62,
  "start_pos": 0,
  "node_hash": "<hex32>",
  "peak_hash": "<hex32>",
  "root_hash": "<hex32>",
  "siblings_to_peak": [ "<hex32>" ],
  "siblings_to_root": [ "<hex32>", "<hex32>" ]
}
```

**Input recipe:** `node_hash = SHA256("arbiv_b64_node_h62_pos0")`, `sib = SHA256("arbiv_b64_node_h62_pos1")`, `peak_hash = SHA256(0x09 || 0x3f || node_hash || sib)`, `p1 = SHA256("arbiv_b64_peak_h1")`, `p2 = SHA256("arbiv_b64_peak_h0")`, `tail = SHA256(0x0a || p1 || p2)`, `root_hash = bag_and_root(2^63 + 3, [peak_hash, p1, p2], 0x0a, 0x0b)`, `siblings_to_peak = [sib]`, `siblings_to_root = [sib, tail]`. Verify with `verify_mmr_proof` using tags `(0x09, 0x0A, 0x0B)`.
