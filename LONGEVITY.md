# Arbiv Long-Term Preservation & Protocol Succession

*Non-normative preservation guidance for maintaining, interpreting, and migrating Arbiv v1 archival records across decades and centuries.*

Arbiv's three Essential specifications (`arbiv-core/CORE.md`, `arbiv-query/QUERY.md`, `arbiv-attest/ATTEST.md`) are designed so that an archived collection remains independently interpretable even if the original software, repositories, network transports, publishers, and maintainers disappear. Versioning (`CORE.md` §5) prevents future revisions from silently changing existing identifiers; this document outlines how long-lived archives should handle **protocol succession**, **historical evidence renewal**, and **self-contained preservation**.

## 1. Permanent Interpretation of Historical v1 Objects

- **Supplement, do not silently reinterpret.** Historical `version = 1`, `hash_suite = 1` manifests, roots, and commitments retain their original definitions permanently. Future tools or successor formats should describe, wrap, or index historical v1 objects alongside new representations rather than rewriting or discarding the originals.
- **Retain canonical bytes.** Preserving original canonical `manifest_bytes` (in addition to derived database rows or successor encodings) ensures future verifiers can always reproduce exact `manifest_id`, `body_root`, `struct_root`, `content_root`, and `log_root` commitments independently.
- **Preserve original test artifacts.** Canonical vector files (`core_vectors.json`, `query_vectors.json`, `attest_vectors.json`, `profile_vectors.json`, and optionally `bt_vectors.json` and `external_vectors.json` for the BitTorrent bridge) and their answer-free recipes (`VECTORS.md`) serve as executable historical documentation for future clean-room implementations and should be archived unchanged alongside specifications.

## 2. Independent Succession of Layers

Arbiv separates identity, inquiry, testimony, and applications specifically so each layer can be replaced on its own timescale:

| Layer | If Superseded in the Future | Impact on Existing Core v1 Holdings |
| --- | --- | --- |
| Applications (`arbiv-index`, `arbiv-tools`, `arbiv-bt`) | Replaced by new tools, databases, or distribution bridges | None; Core identities remain unchanged |
| Network bindings (HTTP, BitTorrent, IPC) | Replaced by future transports | None; offline verification and Query messages remain unchanged |
| Inquiry (`arbiv-query` v1) | Superseded by a new query protocol or version | None; new query protocols can address existing Core v1 roots directly |
| Testimony (`arbiv-attest` v1 / signature profiles) | New signature profiles or testimony containers added | None; Layer 1 `manifest_id` is untouched and old bundles remain parseable |
| Core (`version = 1`, `hash_suite = 1`) | New `hash_suite` or manifest `version` introduced | Existing v1 publications remain valid historical artifacts under their own suite |

### Cross-Generation Identity Correspondence

Arbiv Core v1 requires mounted children to share their parent's `hash_suite`. When a future `hash_suite` or archival standard is introduced, cross-generation correspondence (linking a historical suite-1 `file_root` or `manifest_id` to a new suite's identifier) should be recorded in explicit external migration records or future companion profiles—never inferred implicitly from filenames or metadata alone. A durable migration record should preserve:

1. The original identifier and canonical object (`manifest_bytes` or payload reference).
2. The successor identifier and representation.
3. The verification evidence, party, or witness attesting that both represent the same underlying bytes or publication.

### Log Epoch Rotation

When a long-lived `"log"` archive seals a finalized historical range into an immutable `"set"` shard alongside an active `"log"` tip (`WHITEPAPER.md` §6), the transition is an application-level publication boundary rather than an append extension of the prior `log_root`. Institutions requiring verifiable history across epochs should retain the superseded canonical log manifests, their verified peak checkpoints, and any external witness records linking successive epochs.

## 3. Preserving and Renewing Historical Evidence

- **Offline Query evidence:** Because `arbiv-query` defines stateless operations with deterministic binary encodings, saving an `(expected_request, response)` pair together with its trusted target root and required verification context creates an offline-verifiable archival proof artifact that outlives the transport that delivered it.
- **Distinguish verification from historical strength:** Reproducing a historical `arbiv-attest` cryptographic verification establishes mathematical conformance with the archived signature profile. Establishing its historical evidentiary weight additionally requires retaining public-key ownership/authorization records, claim-interpretation policies, and independent witness records.
- **Distinguish kinds of testimony:** Preserve the distinction between (a) *original endorsement* (signed near publication), (b) *retrospective endorsement* (signed later, establishing at most that the object existed by the later signature's witness date), and (c) *independent dated witnessing* (Layer 3 `poe_commitment` / `poe_digest` recorded in dated external media or ledgers).
- **Evidence renewal:** Following established archival timestamp-renewal principles (such as RFC 4998 Evidence Record Syntax), long-lived custodians should periodically re-witness existing `poe_commitment`s and canonical manifests under stronger hash suites or signature profiles *before* earlier primitives weaken—retaining the entire chain of prior evidence rather than replacing it.

## 4. Self-Contained Preservation Posture

A preservation format should not depend on promises of ongoing maintenance. Institutions and individuals archiving important collections with Arbiv should assume no original website, Git host, package registry, or maintainer will remain reachable, and should archive alongside their collections:

1. The frozen normative specifications (`CORE.md`, `QUERY.md`, `ATTEST.md`, and optionally `BT-BRIDGE.md`) together with informative technical and preservation guides (`MMR.md`, `EXTENSIONS.md`, and this document).
2. The answer-free vector recipes (`VECTORS.md`) and canonical expected test vectors (`*.json`).
3. Copies or exact bibliographic editions of the external standards listed below, where redistribution terms permit.
4. Release qualification records capturing exact reference-implementation versions, external cryptographic/tooling dependency versions, and verification commands.
5. Offline recovery notes mapping canonical publication identifiers (`manifest_id`, `struct_root`, `content_root`) to archived specifications and vectors without relying on any original repository host.

### What to Preserve (Root vs. Complete Catalog)

For a sharded collection using `mounts`, preserving only the top-level canonical manifest preserves root-level metadata and child references, not the full named catalog of descendant shards:

| Preserved Artifact | What Survives |
| --- | --- |
| `manifest_id` alone | Exact publication reference and comparison target for recovered manifests |
| Root canonical manifest | Local catalog and direct mount references |
| All reachable canonical manifests | Complete named catalog across all mounted shards |
| Catalog + authenticated `hash_cache` | Complete catalog plus partial verification and damage localization at retained cache granularity (repair still requires replacement bytes) |
| Catalog + verified live payloads | Complete recoverable live archive holdings |
| Prior publications, historical payloads, attestations, and witness records | Historical publication and testimony evidence to the extent independently retained and verified |

## 5. External Dependency Inventory

### 5.1 Normatively Required for Arbiv Core v1.0.0 & Query v1.0.0

| Standard / Edition | Purpose |
| --- | --- |
| NIST FIPS 180-4 (August 2015) | SHA-256 (`hash_suite = 1`) digest definition |
| IETF RFC 8949 §4.2.1 (December 2020) | CBOR encoding and Core Deterministic CBOR for canonical manifests; definite-length CBOR for `.arbiv` wrappers |
| IETF RFC 3629 (November 2003) | Strict UTF-8 encoding for `tstr` values and URI auxiliary hints |
| IETF RFC 3986 §3.4 (January 2005) | `arbiv:?` URI query syntax and percent-encoding repertoire |
| IETF RFC 4648 §6 (October 2006) | Lowercase unpadded Base32 digest representation in `arbiv:?` URIs |

### 5.2 Required Only for Optional Attest v1.0.0 Signature Profiles

| Standard / Edition | Profile | Purpose |
| --- | --- | --- |
| IRTF RFC 8032 §5.1 (January 2017) | `ed25519` | PureEdDSA over 32-byte `signing_digest` |
| NIST FIPS 186-5 (February 2023) & SEC 1 v2.0 / SEC 2 v2.0 | `ecdsa-p256-sha256` | Compressed NIST P-256 (`secp256r1`) public keys and IEEE P1363 / RFC 7515 raw `r \|\| s` ECDSA-SHA256 |
| BIP 340 | `bip340-secp256k1` | 32-byte x-only secp256k1 public keys and 64-byte BIP-340 Schnorr signatures over 32-byte `signing_digest` |
| Bitcoin Signed Message convention & SEC 1 v2.0 / SEC 2 v2.0 | `bitcoin-msg-secp256k1` | Legacy recoverable compact secp256k1 ECDSA over double-SHA-256 magic-prefixed `arbiv-attest-v1:<hex>` |
| NIST FIPS 205 (August 2024) | `slh-dsa-sha2-128s` | Pure `SLH-DSA-SHA2-128s` (`ctx = b""`) stateless hash-based post-quantum signatures |

### 5.3 Test Fixture, Companion, and Informative References

| Standard / Edition | Role |
| --- | --- |
| IETF RFC 2104 (February 1997) | HMAC-SHA256 used solely by the non-production Attest test mock (`mock-insecure-hmac-sha256`) |
| IETF RFC 9162 §2.1 (December 2021) | Left-full binary split shape reference for right-to-left MMR peak bagging (Arbiv uses its own domain tags and root commitments) |
| BitTorrent BEP 3, BEP 27, BEP 47, BEP 52 | Optional BitTorrent interoperability profile (`arbiv-bt/BT-BRIDGE.md`) |
| IETF RFC 4998 (August 2007) | Informative reference for long-term evidence preservation and timestamp renewal |

## License

This document is licensed under [MIT-0](LICENSE).
