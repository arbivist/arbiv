# Arbiv `.arbiv` Wrapper Extension Policy

*Non-normative ecosystem interoperability guidance for tools that read or modify `.arbiv` wrappers (`arbiv-core/CORE.md` §3.3).*

An `.arbiv` file is a definite-length CBOR map pairing canonical `manifest` bytes (which solely determine `manifest_id`) with optional auxiliary hints and companion extensions. Because multiple independent companion tools may read or edit the same `.arbiv` wrapper, this document defines how extensions behave across **identity-preserving** and **identity-changing** edits.

## 1. Identity-Preserving Operations

Operations that leave `wrapper["manifest"]` byte-for-byte identical (for example, `arbiv-attest build/append/witness`, `arbiv-bt attach`, or adding `peers`/`hash_cache`):

- **Must not** alter `wrapper["manifest"]`.
- **Should** preserve all unrelated top-level wrapper keys unchanged so extensions compose cleanly (e.g., attaching `"arbiv.bt.v1"` preserves `"arbiv.attest.v1"`, and vice versa).
- Unless an extension defines otherwise, preservation refers to preserving decoded CBOR values rather than original outer map ordering or non-minimal CBOR encodings (`CORE.md` §3.3). Extensions requiring exact byte-for-byte representation preservation should encapsulate their independently encoded data inside a CBOR `bstr`.

## 2. Identity-Changing Operations (Revisions)

Operations that modify `wrapper["manifest"]` and therefore produce a new `manifest_id` (for example, `arbiv append`, `arbiv delete`, or `examples/attrs.py`):

| Wrapper Key | Cryptographic Binding | Recommended Behavior on Manifest Revision |
| --- | --- | --- |
| `trackers` | Unauthenticated distribution hint | Retain subject to local privacy policy |
| `peers` | Unauthenticated distribution hint | Retain subject to local privacy policy |
| `webseeds` | Unauthenticated distribution hint | Retain or reassess applicability |
| `hash_cache` | Bound to individual `file_root` | Retain entries that verify against surviving live files, historical Add entries represented by tombstones, or manifest `body_root`s in the revised manifest (and reachable bundled children) |
| `manifests` | Bound to child `manifest_id` | Retain validated child manifests still transitively reachable from revised `mounts` |
| `arbiv.attest.v1` | Bound to exact `manifest_id` | **Must not** be silently transferred as current endorsements of the new `manifest_id` (drop with an explicit warning, or archive alongside the previous snapshot) |
| `arbiv.bt.v1` | Bound to individual `file_root`s & legacy torrents | May be retained if re-validated against surviving `file_root` lengths, or dropped with an explicit warning if the editing tool is bridge-unaware |
| Unknown keys | Unknown | Preserve during identity-preserving edits; warn explicitly before dropping during identity-changing revisions |

Application-defined metadata inside canonical manifests (`attrs` and `entry_attrs`) is interpreted only by its defining profile; preserving its bytes across a revision does not imply that an editing tool has established its continued semantic applicability.

## 3. Wrapper Distribution Boundary

Canonical `manifest_bytes` and outer `.arbiv` wrappers travel differently:

- **Canonical manifest queries (`arbiv-query/QUERY.md` §3.2 `MANIFEST_DATA`)** transfer canonical `manifest_bytes` only—not outer `.arbiv` wrappers (`arbiv.attest.v1`, `arbiv.bt.v1`, `hash_cache`, `peers`, or `trackers`).
- **Bundled mounted children (`wrapper["manifests"]`, `CORE.md` §3.3)** likewise store canonical child `manifest_bytes`, not child `.arbiv` wrappers.

This boundary keeps Arbiv Core minimal and ensures `manifest_id` never depends on mutable or optional metadata. Companion applications distribute `.arbiv` wrappers (or out-of-band attestation and bridge records) independently of `MANIFEST_DATA`.

Exchanging `"arbiv.attest.v1"` bundles out-of-band also enables a low-bandwidth pre-download trust gate for large manifests: because attestations bind directly to `manifest_id`, a client can verify signatures, quorums, and PoE commitments before fetching any manifest bytes, then fetch at most `147` bytes via `MANIFEST_REQ` to authenticate `header_bytes` (and its declared roots and `body_root`) before retrieving `body_bytes` or browsing collection scopes. (By contrast, monolithic `.arbiv` wrappers encoded in RFC 8949 key order serialize `"manifest"` before `"arbiv.attest.v1"`.) Passing an attestation and header check gates bandwidth and publisher policy only; complete Layer 1 validation (`CORE.md` §3) still requires verifying `body_bytes` once retrieved.

## 4. Malformed Extension Isolation

Per `CORE.md` §3.3, malformed optional wrapper fields and companion extensions must not invalidate an otherwise valid Layer 1 manifest. Malformed standard Core auxiliary fields (`trackers`, `webseeds`, `peers`, `manifests`, `hash_cache`) are discarded independently as defined by `CORE.md`. Companion specifications define their own internal validation and failure-isolation policies; for example, malformed `"arbiv.bt.v1"` sources are discarded independently, while `"arbiv.attest.v1"` bundles are evaluated according to `ATTEST.md` §3.2.

Extension isolation applies strictly **inside a structurally valid outer `.arbiv` wrapper**. A structurally invalid outer CBOR document—such as truncated CBOR, indefinite-length items, disallowed map key types, duplicate map keys, trailing bytes, or a missing or non-`bstr` `"manifest"` field—is rejected as a malformed `.arbiv` wrapper rather than partially salvaged.

## 5. Extension Namespace Conventions

To reduce accidental key collisions across `.arbiv` wrapper extensions and manifest `attrs` / `entry_attrs` namespaces without introducing a central registry:

| Namespace Pattern | Intended Use |
| --- | --- |
| `arbiv.*` | Published Arbiv companion specifications and tools (e.g., `arbiv.attest.v1`, `arbiv.bt.v1`, `arbiv.git.v1`, `arbiv.posix.v1`, `arbiv.links.v1`) |
| Reverse-domain names | Independent application or institutional extensions |
| `org.example.*` | Illustrative and experimental examples |

## License

This document is licensed under [MIT-0](LICENSE).
