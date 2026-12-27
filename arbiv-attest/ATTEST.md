# Arbiv Attestation & Proof-of-Existence Companion Specification — v1.0.0

This companion specification defines **Layer 2** (append-only signature and opaque-commitment Merkle Mountain Ranges) and **Layer 3** (proof-of-existence commitments and `.arbiv` wrapper attestation bundles) on top of the frozen **Arbiv Core Specification v1.0.0** (`CORE.md`).

Nothing in this document alters Layer 1 archive identifiers (`file_root`, `content_root`, `struct_root`, `log_root`, or `manifest_id`). Core-only Arbiv readers ignore `"arbiv.attest.v1"` wrapper keys per `CORE.md` §3.3.

## Conventions

- **Requirement terminology:** In normative provisions, "must", "must not", and "required" indicate mandatory requirements; "should" and "should not" indicate recommendations; and "may" and "optional" indicate permitted behavior, regardless of capitalization.
- All multi-byte integers in hash preimages are **unsigned big-endian**.
- Byte concatenation is denoted by `||`.
- `popcount(x)` and `bit_width(x)` follow `CORE.md`.
- For `hash_suite = 0x01`, `H(x) = SHA256(x)` (32 bytes).
- Verifiers **must** still perform Layer 1 validation (`CORE.md` §3) on `manifest_bytes` before trusting manifest contents; this specification authenticates `manifest_id` and its attestations only.
- **Version stability:** `"arbiv.attest.v1"` commitment and bundle semantics are frozen; incompatible changes require a new wrapper key or bundle `version`.

## 1. Layer Model

| Layer | Identifier | Covers | Where It Lives |
| --- | --- | --- | --- |
| 1 | manifest_id | Canonical manifest (roots, paths, mounts, parents, attrs) | CORE.md §3.1–3.2 (frozen) |
| 2 | sigs_root | Append-only MMR of signature/commitment leaves | Section 2 of this spec |
| 3 | poe_commitment | 64-byte manifest_id \|\| sigs_root + exposed bundle & witness hints | Section 3 of this spec |

Because Layer 2 and Layer 3 live outside `manifest_bytes`, adding attestations, selective proofs, or external witness references **never changes `manifest_id`**, never splits distribution swarms, and never invalidates prior signatures.

*Note on wrapper distribution:* Manifest-only transfer mechanisms (such as `arbiv-query` `MANIFEST_DATA` or bundled mounted child manifests in `.arbiv` wrappers) carry canonical `manifest_bytes`, not outer `.arbiv` wrapper extensions. Applications distributing `"arbiv.attest.v1"` bundles transfer complete `.arbiv` wrappers or exchange bundles out-of-band; out-of-band bundles allow clients to verify attestations against `manifest_id` (and optionally fetch only the 77–147 byte canonical header) before downloading large manifest bodies, though complete Layer 1 manifest validation still requires verifying `body_bytes` once fetched.

## 2. Layer 2: Append-Only Signature & Commitment MMR

### 2.1 Domain Separation Prefixes

All hashes use multi-byte NUL-terminated ASCII prefixes so they can never collide with `CORE.md`'s single-byte tags (`0x00..0x10`):

| Constant | ASCII + NUL Prefix | Purpose |
| --- | --- | --- |
| TAG_SIGN | "Arbiv/attest/sign/v1\x00" | Signing digest bound to manifest_id and optional signer message |
| TAG_LEAF | "Arbiv/attest/leaf/v1\x00" | Fixed-width Layer 2 MMR leaf over (alg, pubkey, msg, sig) |
| TAG_NODE | "Arbiv/attest/node/v1\x00" | Layer 2 base-MMR internal node |
| TAG_BAG | "Arbiv/attest/bag/v1\x00" | Layer 2 peak bagging internal node (RFC 9162 §2.1 order) |
| TAG_ROOT | "Arbiv/attest/root/v1\x00" | Layer 2 root commitment (sigs_root) |
| TAG_POE | "Arbiv/attest/poe/v1\x00" | Optional 32-byte compact Layer 3 PoE digest |

### 2.2 Signing Digest (`signing_digest`)

Every signer independently signs the same `manifest_id` together with an optional arbitrary byte string `signer_msg` (`b""` for a bare statement, or UTF-8/CBOR claims such as release channel, rebuild result, or audit note):

```text
signing_digest = H(
    TAG_SIGN
    || uint8(len(alg_ascii))
    || alg_ascii
    || uint8(hash_suite)
    || manifest_id[32]
    || H(signer_msg)
)
```

Rules:

- `alg_ascii` must be a non-empty string of `1..64` printable non-space ASCII bytes (`0x21..0x7E`) identifying the signature scheme profile (for example, `"ed25519"`, `"bitcoin-msg-secp256k1"`, `"slh-dsa-sha2-128s"`, `"ecdsa-p256-sha256"`, `"bip340-secp256k1"`, or the test-only mock `"mock-insecure-hmac-sha256"`).
- Signers do not sign leaf indices or other signers' signatures; signing is completely non-interactive and offline.
- A concrete signature profile defines how `signing_digest` is signed and verified with `(pubkey, sig)`. Standard profiles:
  - `"ed25519"`: 32-byte raw RFC 8032 §5.1 PureEdDSA (`Ed25519`, not `Ed25519ph` or `Ed25519ctx`) `pubkey` and 64-byte `sig` computed directly over the 32-byte `signing_digest`. Verifiers must enforce RFC 8032 §5.1.7 decoding with canonical point encodings for `pubkey` and `R` and canonical scalar `0 <= S < L`, and check the cofactorless group equation `[S]B == R + [k]A` (additional key restrictions, such as rejecting small-order public keys, belong to application trust policy rather than signature-profile validity).
  - `"bitcoin-msg-secp256k1"`: Legacy recoverable Bitcoin Signed Message ECDSA (compatible with Electrum, Electron Cash, Sparrow, Bitcoin Core, and hardware wallets). Format the 80-byte single-line printable ASCII string `ascii_msg = "arbiv-attest-v1:" || lowercase_hex(signing_digest)`, compute `bitcoin_msg_hash = SHA256(SHA256(0x18 || "Bitcoin Signed Message:\n" || 0x50 || ascii_msg))`, and sign/verify over `bitcoin_msg_hash` with a 33-byte SEC1 compressed secp256k1 `pubkey` (`0x02` or `0x03` prefix) and a 65-byte raw compact recoverable `sig` (`header[1] || r[32] || s[32]`, Base64-decoded from wallet output). Verifiers require `31 <= header <= 42` (compressed P2PKH `31..34`, P2SH-P2WPKH `35..38`, or P2WPKH `39..42`), recover the compressed secp256k1 public key using `recid = (header - 27) & 3`, and verify it equals `pubkey`; encoders should emit `header = 31 + recid` (compressed P2PKH) with RFC 6979 low-S.
  - `"slh-dsa-sha2-128s"`: 32-byte public key and 7,856-byte signature under NIST FIPS 205 Pure SLH-DSA (`SLH-DSA-SHA2-128s`, empty context string `ctx = b""`) computed directly over the 32-byte `signing_digest`.
  - `"ecdsa-p256-sha256"`: 33-byte SEC1 compressed NIST P-256 (`secp256r1`, `0x02` or `0x03` prefix) `pubkey` and 64-byte raw big-endian `r || s` (`1 <= r < n`, `1 <= s < n`) ECDSA signature computed over `SHA256(signing_digest)` (standard ECDSA-with-SHA-256 over the 32-byte `signing_digest`, matching IEEE P1363 / RFC 7515 ES256 and HSM/YubiKey/WebCrypto APIs; verifiers must accept both low-S and high-S signatures with `1 <= s < n`).
  - `"bip340-secp256k1"`: 32-byte x-only secp256k1 `pubkey` and 64-byte BIP-340 Schnorr `sig` passing the 32-byte `signing_digest` directly as BIP-340's 32-byte message `m` (with no additional hash wrapper outside BIP-340's internal `BIP0340/challenge` hash).

*Interoperability recommendation (non-normative):* All signature profiles are optional; general-purpose software implementations seeking a common baseline asymmetric profile are encouraged to support `"ed25519"`.

### 2.3 Deferred-Disclosure Leaf (`sig_leaf`)

Each disclosed signature maps to a fixed 32-byte MMR leaf:

```text
sig_leaf = H(TAG_LEAF || uint8(len(alg_ascii)) || alg_ascii || H(pubkey) || H(signer_msg) || H(sig))
```

Properties:

- **Algorithm-agnostic, fully bound, and fixed-width:** Leaves are always 32 bytes regardless of classical or post-quantum key and signature sizes. Neither `alg` nor `signer_msg` appears in plaintext inside the tree, while both remain cryptographically bound to the MMR leaf so tampering either field fails MMR inclusion even when the verifier lacks a cryptographic backend for `alg`.
- **Deferred disclosure / opaque commitments:** A signer or witness may submit only the 32-byte `sig_leaf` (or any opaque 32-byte commitment) to an aggregator and disclose `(alg, pubkey, msg, sig)` with an inclusion proof later. Deferred disclosure hides leaf contents from the MMR structure itself, but does **not** by itself guarantee anonymity, unlinkability, protection against submission-time metadata correlation, or confidentiality under low-entropy or deterministic signature schemes.
- **Duplicate leaves permitted:** Because `sig_leaf` depends on `(alg, pubkey, signer_msg, sig)`, identical 32-byte leaf values may legitimately appear at distinct MMR indices (for example, if submitted twice to an aggregator). Uniqueness is enforced on `disclosed[i].index`, and quorum policies deduplicate distinct `(alg, pubkey)` pairs.

### 2.4 Building `sigs_root` and Proofs

Given an ordered sequence of `m >= 0` 32-byte leaves `l[0] .. l[m - 1]`, construct the base MMR with RFC 9162 §2.1 right-to-left peak bagging exactly as defined in `CORE.md` §2.1, substituting the multi-byte prefixes `(TAG_NODE, TAG_BAG, TAG_ROOT)`:

- **Empty tree (`m == 0`):**
  ```text
  EMPTY_SIGS_ROOT = H(TAG_ROOT || uint64_be(0))
  ```
- **Base-MMR internal node at height `h >= 1`:**
  ```text
  node = H(TAG_NODE || uint8(h) || left[32] || right[32])
  ```
- **Peak bagging (right-to-left over `popcount(m)` decreasing-height peaks; `peaks` must have exact length `popcount(m)`, so empty `peaks` is valid only when `m == 0`):**
  ```text
  acc = H(TAG_BAG || peaks[i] || acc)
  sigs_root = H(TAG_ROOT || uint64_be(m) || acc)
  ```

Inclusion proofs (`verify_sigs_proof`) use the exact `verify_mmr_proof` procedure of `CORE.md` §2.1 with `leaf_count = m`, `root_count = m`, and `start_h = 0` for leaves.

Append-only continuity from `m1` to `m2 > m1`:

- Require `0 <= m1 < m2 <= 2^64 - 1` (checked overflow-safely as `appended_count <= (2^64 - 1) - m1`), and recover the `popcount(m1)` peak heights from the set bits of `m1` in strictly decreasing order (`[]` when `m1 == 0`).
- Confirm `bag_and_root(m1, peaks_m1) == sigs_root_1`.
- Extend `peaks_m1` with only the newly appended leaves `l[m1 .. m2 - 1]` and confirm `bag_and_root(m2, new_peaks) == sigs_root_2`.

## 3. Layer 3: Proof-of-Existence Commitments & Wrapper Schema

### 3.1 Witness Preimage

A Layer 3 proof-of-existence commitment binds `manifest_id` and `sigs_root` together:

```text
poe_commitment = manifest_id[32] || sigs_root[32]    // 64 bytes
```

- **64-byte form (`poe_commitment`):** Directly printable in physical media (newspapers, books) with `manifest_id` visibly readable alongside `sigs_root`, and fits directly inside an 80-byte Bitcoin `OP_RETURN` payload or OpenTimestamps input.
- **32-byte compact form (`poe_digest`):** For 32-byte-only witnessing channels:
  ```text
  poe_digest = H(TAG_POE || uint8(hash_suite) || manifest_id[32] || sigs_root[32])
  ```
  Even a verifier without signature bytes can verify `manifest_id` against `poe_digest` given only the 32-byte `sigs_root`.

#### Bitcoin `OP_RETURN` Witness Convention

For Bitcoin-script chains, a standard unspendable `OP_RETURN` output carries two canonical data pushes—the 4-byte ASCII protocol marker `"ARBV"` (`0x41 0x52 0x42 0x56`) followed by either the 64-byte `poe_commitment` or the 32-byte `poe_digest`:

```text
64-byte form (71 bytes): 0x6a 0x04 0x41 0x52 0x42 0x56 0x40 || poe_commitment[64]
32-byte form (39 bytes): 0x6a 0x04 0x41 0x52 0x42 0x56 0x20 || poe_digest[32]
```

- **Witness reference hint (`witnesses`):** `bitcoin:opreturn:<txid>:<vout>`, where `<txid>` is the 64-character lowercase hex transaction ID (standard display byte order) and `<vout>` is the unsigned decimal output index (e.g., `0`).
- **Verification:** Look up the raw transaction for `<txid>`, verify its block inclusion (for example via an SPV Merkle proof against a trusted block header chain), parse output `<vout>`'s `scriptPubKey`, and confirm exact match against one of the two `OP_RETURN <"ARBV"> <payload>` forms above.

Independent, reliably dated witnessing establishes that the specified commitment was recorded no later than the witnessed date. Subsequently disclosed manifests and attestations can be checked against that historical commitment. The evidentiary strength of this process depends on the external witness, the applicable trust policy, and the continued validity of the underlying verification mechanisms. Witnessing does not establish payload availability, the truth of signer statements, or the identity or cryptographic validity of undisclosed commitments.

### 3.2 `.arbiv` Wrapper Extension (`"arbiv.attest.v1"`)

Attestation bundles travel inside a standard `.arbiv` wrapper (`CORE.md` §3.3) under the top-level text key `"arbiv.attest.v1"`:

```text
{
  "manifest": <bstr: exact Layer 1 manifest_bytes>,
  ...                                       // standard CORE.md §3.3 wrapper fields
  "arbiv.attest.v1": [                      // non-empty array of Bundle maps
    {
      "version": 1,                         // uint, must be 1
      "hash_suite": 1,                      // uint, must be 1 (matches manifest)
      "leaf_count": <uint64>,               // m >= 0
      "sigs_root": <bstr 32>,               // Layer 2 root over m leaves
      "leaves": [ <bstr 32>, ... ],         // optional: all m leaves (full MMR mode)
      "peaks": [ <bstr 32>, ... ],          // optional: popcount(m) base peaks
      "disclosed": [                        // optional: exposed signatures & proofs
        {
          "index": <uint64>,                // 0 <= index < leaf_count (unique within disclosed)
          "alg": <tstr>,                    // 1..64 printable non-space ASCII chars
          "pubkey": <bstr>,                 // non-empty public key bytes
          "sig": <bstr>,                    // non-empty signature bytes
          "msg": <bstr>,                    // optional signer_msg (default b"")
          "siblings": [ <bstr 32>, ... ]    // optional if "leaves" present; required otherwise
        }
      ],
      "witnesses": [ <tstr>, ... ]          // optional: non-empty external PoE hint strings
    }
  ]
}
```

Validation rules:

- `"arbiv.attest.v1"` must be a non-empty array of bundle maps using definite-length CBOR with no unknown keys inside bundle or disclosed maps.
- **Independent bundle snapshots and failure isolation:** Each element of `"arbiv.attest.v1"` is an independent attestation bundle snapshot (for example, successive snapshots over time or snapshots from distinct aggregators; no global ordering between array elements is required). An invalid bundle fails validation for that bundle and must never satisfy trust or quorum policies, while never invalidating an otherwise valid Layer 1 manifest (`CORE.md` §3.3). Applications evaluating a selected bundle may validate it independently; applications ingesting the full extension may reject the extension or discard failing bundles independently according to local policy.
- Each bundle must have `version == 1`, `hash_suite == 1`, `leaf_count` in `0..2^64-1`, and 32-byte `sigs_root`.
- All fields specified as `uint` or `uint64` (`version`, `hash_suite`, `leaf_count`, `index`) must be encoded as CBOR Major Type 0 unsigned integers (booleans and other major types must be rejected).
- When `leaf_count == 0`: `sigs_root` must equal `EMPTY_SIGS_ROOT`, and `leaves`, `peaks`, and `disclosed` (if present) must be empty (encoders should omit empty `leaves`, `peaks`, `disclosed`, and `witnesses`).
- When `leaf_count > 0`, encoders should omit empty optional `disclosed`, `witnesses`, and `msg` fields; decoders must accept empty `disclosed: []`, `witnesses: []`, and `msg: b""`.
- If `leaves` is present: `len(leaves) == leaf_count`, each element is 32 bytes, and rebuilding the MMR over `leaves` must equal `sigs_root`.
- If `peaks` is present: `len(peaks) == popcount(leaf_count)`, each element is a 32-byte `bstr` ordered strictly decreasing by mountain height, `bag_and_root(leaf_count, peaks)` must equal `sigs_root`, and if `leaves` is also present, `peaks` must match the peaks computed from `leaves`.
- For each entry in `disclosed`:
  - `0 <= index < leaf_count`, `index` must be unique within `disclosed`, `alg` is 1..64 printable non-space ASCII characters (`0x21..0x7E`), `pubkey` and `sig` are non-empty `bstr`s, and `msg` (if present) is a `bstr`.
  - Compute `sig_leaf = H(TAG_LEAF || uint8(len(alg_ascii)) || alg_ascii || H(pubkey) || H(msg) || H(sig))`.
  - If `leaves` is present, `leaves[index]` must equal `sig_leaf`.
  - If `siblings` is present, it must be an array of 32-byte `bstr`s and `verify_sigs_proof(leaf_count, index, sig_leaf, siblings, to_root=True, expected=sigs_root)` must pass.
  - At least one of `leaves` or `siblings` must be present for every disclosed entry.
  - If the verifier enables `alg`, cryptographic signature verification over `signing_digest` **must** pass (an invalid signature for an enabled algorithm invalidates the bundle). Disclosed entries whose `alg` is unknown or disabled retain verified MMR inclusion (`UNVERIFIED_ALG` / `MOCK_DISABLED`) and must **never** satisfy trust or quorum policies.
- If `witnesses` is present, it must be an array of non-empty UTF-8 text strings (duplicate witness hint strings are permitted). Witness strings are unauthenticated reference hints until independently checked against external media or ledgers; standard witness URI/receipt formats may be defined in future profiles without changing this container.
- **Policy and quorum semantics:** Verifiers must distinguish **signature validity** (cryptographic verification of `(alg, pubkey, msg, sig)`), **key trust** (whether `(alg, pubkey)` is pinned for a given role), **claim interpretation** (whether `msg` expresses a positive endorsement rather than a warning or failed-rebuild report), and **policy satisfaction**. Quorum checks **must** count distinct cryptographically verified `(alg, pubkey)` pairs that also satisfy the policy's claim and authorization rules—never raw `leaf_count`, repeated indices of the same key, or uninterpreted `msg` payloads. A quorum of distinct keys does not by itself imply distinct people or independent organizations. Because the set of enabled cryptographic profiles determines which disclosed entries are actively verified versus reported as `UNVERIFIED_ALG`, applications performing reproducible archival verification should explicitly specify and record their enabled or required profile set rather than relying implicitly on ambient library availability.
- **Computational reproducibility vs. historical evidentiary strength:** Reproducing a historical signature verification computation establishes mathematical conformance with the archived bytes and signature profile; establishing its historical evidentiary strength additionally depends on independently retained key-authorization records, claim interpretation, witness records, and subsequent evidence renewal.
- **Local resource limits:** Verifiers processing untrusted bundles should enforce local bounds on bundle count, `len(leaves)`, `len(disclosed)`, `len(witnesses)`, and the byte lengths of `pubkey`, `sig`, and `msg` (accounting for larger post-quantum profiles such as `slh-dsa-sha2-128s` or future profiles like `slh-dsa-sha2-256s`) before allocating or verifying.

## 4. Test Mock Profile (`mock-insecure-hmac-sha256`)

**WARNING: NOT CRYPTOGRAPHICALLY SECURE. FOR OFFLINE TESTING AND INTEROPERABILITY VECTORS ONLY.**

To keep deterministic test vectors and dependency-free self-tests runnable with only the Python standard library, this specification defines one test-only mock algorithm profile `"mock-insecure-hmac-sha256"`:

- Key: 32 random bytes, where `pubkey == secret` (symmetric placeholder—anyone holding `pubkey` can forge signatures, and signing exposes the key bytes in plaintext).
- Signature: `sig = HMAC-SHA256(key=pubkey, msg=signing_digest)` (32 bytes). Verification requires `len(pubkey) == 32`, `len(sig) == 32`, and constant-time equality with the recomputed HMAC.
- Verifiers **must not** treat `"mock-insecure-hmac-sha256"` as a production trust root, and production tooling must isolate mock key material and require explicit opt-in test flags before accepting mock signatures.

## License

This specification is licensed under [MIT-0](LICENSE).
