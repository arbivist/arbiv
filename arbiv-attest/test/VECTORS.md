# Arbiv Attest v1.0.0 Test Vector Schema (`attest_vectors.json`)

*Non-normative schema and deterministic input specification for `test/attest_vectors.json`. Contains no expected digests or serialized CBOR outputs, allowing a clean-room implementation written solely from `ATTEST.md` and `arbiv-core/CORE.md` to either verify `attest_vectors.json` blindly or independently generate a matching file.*

## Common Encoding Conventions

- `<hex32>`: 64-character lowercase hexadecimal string representing a 32-byte digest.
- `<hex64>`: 128-character lowercase hexadecimal string representing a 64-byte `poe_commitment`.
- `<hex>`: even-length lowercase hexadecimal string representing raw bytes.
- `Peak`: `{"height": <int 0..63>, "hash": <hex32>}`, listed in strictly decreasing `height` order (`len == popcount(leaf_count)`).
- All hashes use `hash_suite = 1` (SHA-256) and `ATTEST.md` domain prefixes.

## Top-Level JSON Object

```json
{
  "spec_version": "1.0.0",
  "hash_suite": 1,
  "wrapper_key": "arbiv.attest.v1",
  "EMPTY_SIGS_ROOT": "<hex32>",
  "manifest_bytes_hex": "<hex>",
  "manifest_id": "<hex32>",
  "signing_digests": [ ... ],
  "mmr_vectors": [ ... ],
  "append_continuity": { ... },
  "wrapper_example": { ... }
}
```

## 1. Layer 1 Anchor (`manifest_bytes_hex`, `manifest_id`) & `EMPTY_SIGS_ROOT`

- `EMPTY_SIGS_ROOT`: `H("Arbiv/attest/root/v1\x00" || uint64_be(0))`.
- `manifest_bytes_hex`: Canonical Core v1.0.0 `set` manifest (`CORE.md` §3.1) with:
  - `version = 1`, `hash_suite = 1`, `mode = 0` (`set`)
  - `struct_root = EMPTY_DIR_ROOT`, `content_root = EMPTY_CONTENT_ROOT`
  - `dirs = []`, `name = "attest-vector-archive"`
  - `body_root = file_root(body_bytes)`
- `manifest_id`: `H(0x10 || header_bytes)` (112-byte header).

## 2. Deterministic Signer & Leaf Inputs

All disclosed test signatures use the offline test-only profile `alg = "mock-insecure-hmac-sha256"` (`ATTEST.md` §4):

| Role | Key (`pubkey == secret`) | `signer_msg` (UTF-8 / bytes) |
| --- | --- | --- |
| Alice | `SHA256("arbiv-attest-vector-alice")` | `"upstream:v1.0.0"` |
| Bob | `SHA256("arbiv-attest-vector-bob")` | `"rebuilt:bit-for-bit"` |
| Carol | `SHA256("arbiv-attest-vector-carol")` | `""` (empty `b""`) |

Compute `signing_digest`, `sig = HMAC-SHA256(key, signing_digest)`, and `sig_leaf = H(TAG_LEAF || uint8(len(alg_ascii)) || alg_ascii || H(pubkey) || H(signer_msg) || H(sig))` for Alice, Bob, and Carol.

Ordered 5-leaf sequence `all_five[0..4]`:

| Index | Value |
| ---: | --- |
| 0 | `leaf_alice` |
| 1 | `SHA256("arbiv-attest-vector-blinded-leaf-1")` (opaque commitment) |
| 2 | `leaf_bob` |
| 3 | `SHA256("arbiv-attest-vector-blinded-leaf-2")` (opaque commitment) |
| 4 | `leaf_carol` |

## 3. `signing_digests`

Array of 2 objects in order: **Alice**, then **Carol** (`msg_hex = ""`):

```json
{
  "alg": "mock-insecure-hmac-sha256",
  "pubkey_hex": "<hex32>",
  "msg_hex": "<hex>",
  "signing_digest_hex": "<hex32>",
  "sig_hex": "<hex32>",
  "sig_leaf_hex": "<hex32>"
}
```

## 4. `mmr_vectors`

Array of 3 objects in order for `m = 1`, `m = 3`, and `m = 5`, built over `all_five[0 .. m - 1]`:

```json
{
  "leaf_count": 0,
  "leaves": [ "<hex32>" ],
  "peaks": [ { "height": 0, "hash": "<hex32>" } ],
  "sigs_root": "<hex32>",
  "poe_commitment_hex": "<hex64>",
  "poe_digest_hex": "<hex32>",
  "proofs": [
    {
      "index": 0,
      "leaf_hash": "<hex32>",
      "peak_hash": "<hex32>",
      "siblings_to_peak": [ "<hex32>" ],
      "siblings_to_root": [ "<hex32>" ]
    }
  ]
}
```

- `proofs` includes one entry for every leaf index `0 .. m - 1` in ascending order.
- Verify each proof with `verify_sigs_proof` (`to_root = false` against `peak_hash`, `to_root = true` against `sigs_root`, and confirm rejecting `siblings_to_root` with an extra appended sibling).

## 5. `append_continuity`

```json
{
  "m1": 3,
  "m1_peaks": [ "<hex32>", "<hex32>" ],
  "appended_leaves": [ "<hex32>", "<hex32>" ],
  "m2": 5,
  "m2_sigs_root": "<hex32>"
}
```

- `m1_peaks`: base-MMR peak hashes for `all_five[0..2]` (decreasing height order: heights `1`, `0`).
- `appended_leaves`: `[all_five[3], all_five[4]]`.
- Extending `m1_peaks` with `appended_leaves` must produce `m2_sigs_root == sigs_root(all_five)`.

## 6. `wrapper_example`

```json
{
  "wrapper_bytes_len": 0,
  "wrapper_bytes_hex": "<hex>"
}
```

Definite-length CBOR `.arbiv` wrapper `{"manifest": manifest_bytes, "arbiv.attest.v1": [bundle_day1, bundle_day2]}` containing two snapshots:

- **`bundle_day1`** (full MMR snapshot, `leaf_count = 3`, `all_five[0..2]`):
  - `version = 1`, `hash_suite = 1`, `leaf_count = 3`, `sigs_root = sigs_root(all_five[0..2])`
  - `leaves = all_five[0..2]`, `peaks = peaks(all_five[0..2])`
  - `disclosed`: index `0` (Alice, `msg = b"upstream:v1.0.0"`, no `siblings`) and index `2` (Bob, `msg = b"rebuilt:bit-for-bit"`, no `siblings`)
  - `witnesses`: `["print:Example Gazette 2026-12-22 p.A4"]`
- **`bundle_day2`** (compact selective-proof snapshot, `leaf_count = 5`, `all_five[0..4]`):
  - `version = 1`, `hash_suite = 1`, `leaf_count = 5`, `sigs_root = sigs_root(all_five)`
  - `leaves` omitted; `peaks = peaks(all_five)`
  - `disclosed`: index `0` (Alice, `msg = b"upstream:v1.0.0"`, `siblings = siblings_to_root(5, 0)`) and index `4` (Carol, `msg` omitted since empty `b""`, `siblings = siblings_to_root(5, 4)`)
  - `witnesses`: `["bitcoin:opreturn:0000000000000000000000000000000000000000000000000000000000000000:0", "ots:sha256:example-pending-receipt"]`

*Note:* Because `.arbiv` wrappers require definite-length CBOR (`CORE.md` §3.3) rather than RFC 8949 Core Deterministic CBOR, independent encoders may emit different map key orders. Validate `wrapper_bytes_hex` by decoding and checking its semantic bundle contents (encoders using RFC 8949 Core Deterministic CBOR map ordering will additionally match `wrapper_bytes_hex` byte-for-byte).

## 7. Recommended Negative Conformance Checks

- Mock isolation: with mock verification disabled, `bundle_day1` and `bundle_day2` must still validate structurally and verify MMR inclusion, but must mark mock entries as disabled (`MOCK_DISABLED`) and yield `0` trusted/verified keys.
- Quorum deduplication: the same `(alg, pubkey)` disclosed at two distinct leaf indices must count as `1` distinct key toward any quorum.
- Schema & cryptographic rejections: duplicate disclosed `index`, unknown keys in bundle or disclosed map, boolean values for `version`/`hash_suite`/`leaf_count`/`index`, empty `pubkey`/`sig`, `alg` with spaces or non-ASCII, disclosed entry missing both `leaves` and `siblings`, tampered `msg` or `alg` failing MMR inclusion even when `alg` verification is disabled, forged signature over a matching MMR leaf failing cryptographic verification when enabled, and `append` overflow past `2^64 - 1`.

## 8. Verification-Only Real-Profile Fixtures (`profile_vectors.json`)

Unlike the deterministic mock-profile vectors in `attest_vectors.json`, `test/profile_vectors.json` contains fixed, verification-only asymmetric signature fixtures generated once using fresh test keys for all five standardized `ATTEST.md` §2.2 profiles (`bitcoin-msg-secp256k1`, `ed25519`, `ecdsa-p256-sha256`, `bip340-secp256k1`, and `slh-dsa-sha2-128s`) anchored to the same `manifest_id`.

JSON schema:

```json
{
  "spec_version": "1.0.0",
  "hash_suite": 1,
  "note": "<string>",
  "manifest_id": "<hex32>",
  "profiles": [
    {
      "alg": "<string>",
      "msg_utf8": "<string>",
      "msg_hex": "<hex>",
      "signing_digest_hex": "<hex32>",
      "pubkey_len": 0,
      "pubkey_hex": "<hex>",
      "sig_len": 0,
      "sig_hex": "<hex>",
      "sig_leaf_hex": "<hex32>",
      "expected_valid": true,
      "bitcoin_ascii_msg": "<string (bitcoin-msg-secp256k1 only)>",
      "bitcoin_msg_hash_hex": "<hex32 (bitcoin-msg-secp256k1 only)>",
      "sig_base64": "<base64 (bitcoin-msg-secp256k1 only)>"
    }
  ],
  "combined_mmr": {
    "leaf_count": 5,
    "peaks": [ { "height": 0, "hash": "<hex32>" } ],
    "sigs_root": "<hex32>",
    "poe_commitment_hex": "<hex64>",
    "poe_digest_hex": "<hex32>"
  }
}
```

- Independent implementations reproduce the specified `signing_digest_hex`, `sig_leaf_hex`, `combined_mmr` peaks/root, and Layer 3 PoE commitments using only SHA-256, and verify the supplied public signatures against whichever standardized profiles they implement (plus negative 1-bit signature mutation and wrong-message checks).
- Regeneration (`gen_profile_vectors.py --generate --force`) creates fresh keys and signatures and is **not** a byte-for-byte reproducibility requirement; committed `profile_vectors.json` is retained as a permanent verification artifact.
- No private key material is distributed.
