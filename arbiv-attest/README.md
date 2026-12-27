# Arbiv Attest (`arbiv-attest`)

Minimal frozen companion specification (**v1.0.0**) and reference CLI for **Layer 2** (append-only signature and opaque-commitment MMRs) and **Layer 3** (proof-of-existence commitments and `.arbiv` wrapper attestation bundles) on top of frozen **Arbiv Core v1.0.0**.

`arbiv-attest` never modifies Layer 1 `manifest_id` or core archive roots (`file_root`, `content_root`, `struct_root`, `log_root`). Core-only Arbiv tools continue to validate `.arbiv` files untouched.

## Why 3 Layers?

1. **Layer 1 (`arbiv-core/CORE.md`, frozen):** `manifest_id` commits to the archive contents, paths, mounts, parents, and any hashed `attrs`.
2. **Layer 2 (`ATTEST.md` §2):** Independent signers sign `manifest_id` (plus an optional `signer_msg`, such as a release channel or rebuild result) without coordinating signing order. Signatures—or opaque 32-byte commitments for deferred disclosure—are collected in an append-only MMR producing `sigs_root`. Each signer needs only an `O(log m)` proof to prove inclusion under `sigs_root`.
3. **Layer 3 (`ATTEST.md` §3):** Publish the 64-byte `manifest_id || sigs_root` (or its 32-byte `poe_digest`) in a newspaper, blockchain `OP_RETURN`, or OpenTimestamps proof. Embed exposed `(alg, pubkey, msg, sig, proof)` tuples and external witness reference hints under `"arbiv.attest.v1"` inside the `.arbiv` wrapper.

Because Layer 2 and Layer 3 are external to `manifest_bytes`, a release can accumulate endorsements, rebuild statements, and historical witnesses over time without changing `manifest_id` or splitting distribution swarms.

## Repository Contents

- `ATTEST.md` — Companion specification (`v1.0.0`, frozen).
- `reference/arbiv_attest.py` — Python 3.8+ reference CLI (`keygen`, `sign`, `bitcoin-msg`, `mock-keygen`, `mock-sign`, `blind-leaf`, `build`, `append`, `poe`, `witness`, `inspect`, `verify`, `check-append`, `selftest`).
- `test/attest_vectors.json` — Canonical Layer 2/3 test vectors.
- `test/VECTORS.md` — Blind schema and deterministic input specification for `test/attest_vectors.json` (contains no expected digests or CBOR bytes; enables clean-room verifiers and generators).
- `test/gen_vectors.py` — Zero-dependency generator and `--check` verifier for `test/attest_vectors.json`.
- `test/profile_vectors.json` — Verification-only conformance fixtures (no private keys) for all five standardized asymmetric signature profiles (`bitcoin-msg-secp256k1`, `ed25519`, `ecdsa-p256-sha256`, `bip340-secp256k1`, `slh-dsa-sha2-128s`).
- `test/gen_profile_vectors.py` — Generator and `--check` verifier for `test/profile_vectors.json`.
- `LICENSE` — MIT No Attribution (`MIT-0`).

## Signature Backends & Mock Isolation

- **Real asymmetric signing (optional dependencies):**
  - `bitcoin-msg-secp256k1` via `coincurve` (`keygen --alg bitcoin-msg-secp256k1`, or copy-paste signing in Electrum / Electron Cash / Sparrow / hardware wallets via `bitcoin-msg prepare` and `bitcoin-msg import`).
  - `bip340-secp256k1` via `coincurve` (`keygen --alg bip340-secp256k1`).
  - `ed25519` via `cryptography` (`keygen --alg ed25519`).
  - `ecdsa-p256-sha256` via `cryptography` (`keygen --alg ecdsa-p256-sha256`).
  - `slh-dsa-sha2-128s` via `pycryptodome >= 4.6.0` (`keygen --alg slh-dsa-sha2-128s`, NIST FIPS 205 Pure SLH-DSA; disclosed leaves still verify MMR inclusion on any verifier even without a local PQ backend).
  - Real key files use distinct labeled headers per algorithm (`ARBIV-ATTEST-...-SECRET-V1:...`).
- **Test-only mock profile (`mock-insecure-hmac-sha256`):**
  - Isolated under explicit `mock-keygen` / `mock-sign` commands using a distinct `ARBIV-INSECURE-MOCK-KEY-V1:...` key format (raw 32-byte binary secret keys are rejected so real signing keys can never be leaked).
  - Disabled during `verify` unless `--allow-insecure-mock` is explicitly passed.
- **Core Layer 1 validation:**
  - By default, commands locate `arbiv-core/reference/arbiv.py` (via `--arbiv-repo`, `$ARBIV_REPO`, `contrib/arbiv`, `../arbiv-core`, or `../arbiv`; for extracted versioned standalone tarballs, set `export ARBIV_REPO=/path/to/arbiv-core-v1.0.0`) and perform Layer 1 validation on `manifest_bytes`. Pass `--detached` to skip Core semantic validation while still reading `manifest_bytes` from an `.arbiv` wrapper (this is not a manifest-free workflow; out-of-band pre-download verification against a standalone `manifest_id` is supported by the `validate_bundle()` API).
- **Claim policy, snapshots, and overwrite safety:**
  - During `verify`, `--trust-key` without a `--require-msg-*` filter matches **bare endorsements (`msg == b""`) only**, preventing negative or uninterpreted statements (such as `"rebuild:failed"`) from satisfying a quorum. Pass `--require-msg-text` / `--require-msg-prefix` / `--require-msg-hex` for claim-based endorsements, or `--allow-any-msg` for explicit uninterpreted signer-presence checks.
  - `verify` reports `enabled_profiles` explicitly, accepts `--enable-profile <alg>` (enabling *only* the specified verification profile(s) for reproducible verification across environments, exiting `3` if any requested backend is unavailable) and `--require-profile <alg>` (requiring a minimum available backend set without disabling other installed profiles), and accepts `--expect-manifest-id <64_hex>` (also supported on `sign` and `bitcoin-msg prepare`/`import`).
  - Selecting `--bundle-index -1` (the default last element of `"arbiv.attest.v1"`) is a CLI convenience only, not evidence that it is the newest or most authoritative snapshot (`ATTEST.md` §3.2).
  - Output files are not overwritten unless `--force` is passed. Replacing an existing witness-hint-bearing snapshot in `build` (without `--add-bundle`) or `append` (without `--keep-snapshot`) is refused unless `--replace` is passed. This reference CLI requires a full-leaf bundle (without `--compact`) when appending to a bundle that retains or adds disclosed entries.
  - Exit codes: `0` success, `1` error or policy failure, `2` CLI usage error, `3` incomplete (Core Layer 1 local resource limit reached or a requested `--enable-profile` / `--require-profile` backend is unavailable).

## Quick Start

Requires Python 3.8+ (standard library only for vectors and `selftest`):

```bash
python3 test/gen_vectors.py --check
python3 reference/arbiv_attest.py selftest
python3 -O reference/arbiv_attest.py selftest
```

Copy-paste signing with Electrum / Electron Cash (`bitcoin-msg-secp256k1`, requires `coincurve`):

```bash
# 1. Print the 80-character ASCII line to paste into Electrum / Electron Cash (Tools -> Sign/verify message)
python3 reference/arbiv_attest.py bitcoin-msg prepare release.arbiv --msg-text "upstream:v1.0.0"

# 2. Paste the wallet's Base64 signature to recover the 33-byte compressed pubkey and write a .sig.json
python3 reference/arbiv_attest.py bitcoin-msg import release.arbiv "<BASE64_SIG>" --msg-text "upstream:v1.0.0" -o wallet.sig.json
```

Real signing workflow (example with `bip340-secp256k1` / `coincurve`):

```bash
# 1. Generate maintainer & rebuilder keys (prints ALG:PUBKEY_HEX)
ALICE_PUB=$(python3 reference/arbiv_attest.py keygen --alg bip340-secp256k1 alice.key)
BOB_PUB=$(python3 reference/arbiv_attest.py keygen --alg bip340-secp256k1 bob.key)

# 2. Sign independently with claim messages
python3 reference/arbiv_attest.py sign release.arbiv alice.key \
    --msg-text "upstream:v1.0.0" -o alice.sig.json
python3 reference/arbiv_attest.py sign release.arbiv bob.key \
    --msg-text "rebuild:matched" -o bob.sig.json

# 3. Build bundle + witness reference hint, then print 64-byte PoE commitment
python3 reference/arbiv_attest.py build release.arbiv \
    --sig alice.sig.json \
    --witness "print:Example Times 2026-12-22 p.14" \
    -o release-day1.arbiv
python3 reference/arbiv_attest.py poe release-day1.arbiv

# 4. Append Bob while retaining Day 1 snapshot, then verify append continuity
python3 reference/arbiv_attest.py append release-day1.arbiv \
    --sig bob.sig.json --keep-snapshot -o release-day2.arbiv
python3 reference/arbiv_attest.py check-append release-day1.arbiv release-day2.arbiv \
    --old-index 0 --new-index 1

# 5. Verify with explicit trust policy and claim filter (add --expect-poe <HEX> to check against a witnessed PoE)
python3 reference/arbiv_attest.py verify release-day2.arbiv \
    --bundle-index 1 \
    --trust-key "$BOB_PUB" \
    --min-quorum 1 \
    --require-msg-text "rebuild:matched"
```

## Interoperating With External Detached Signatures (GPG, SSH / GitHub, Package Managers)

Existing OpenPGP toolchains (`gpg`, `gpgv`, `sqv`), OpenSSH signing keys (`ssh-keygen -Y`, including `ssh-agent`, hardware FIDO2 `sk-*` keys, and GitHub `.keys`), and package managers (`apt`, `pacman`, `dnf`) can endorse Arbiv publications without changing key management. Always bind external signatures to the immutable Layer 1 `manifest_id` (or `signing_digest`) rather than signing the outer `.arbiv` wrapper file—so mirrors and companion tools can still attach `hash_cache`, `peers`, `"arbiv.bt.v1"`, or `"arbiv.attest.v1"` hints without invalidating the detached signature:

```bash
# 1. Use arbiv-core to extract the immutable manifest_id and prepare the statement to sign
MID=$(python3 ../arbiv-core/reference/arbiv.py inspect release.arbiv \
    | awk '/^manifest_id:/ {print $2}')
printf 'arbiv-manifest-v1:%s\n' "$MID" > release.manifest_id.txt

# 2a. Alternative A — OpenPGP: produce a binary detached signature and verify
gpg --detach-sign -o release.manifest_id.txt.gpg.sig release.manifest_id.txt
gpg --verify release.manifest_id.txt.gpg.sig release.manifest_id.txt

# 2b. Alternative B — OpenSSH (GitHub / ssh-agent / FIDO2): produce an SSHSIG detached signature and verify
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n arbiv-manifest-v1 release.manifest_id.txt
ssh-keygen -Y verify -f allowed_signers -I "alice@example.org" \
    -n arbiv-manifest-v1 -s release.manifest_id.txt.sig < release.manifest_id.txt

# 3. After external signature verification (2a or 2b) succeeds, authenticate the archive against the verified manifest_id
TRUSTED_MID=$(sed -n '1s/^arbiv-manifest-v1://p' release.manifest_id.txt)
python3 ../arbiv-core/reference/arbiv.py verify release.arbiv ./collection \
    --expect-manifest-id "$TRUSTED_MID"
```

*(For unattended verification against a pinned keyring, substitute `gpgv --keyring ./trusted.kbx release.manifest_id.txt.gpg.sig release.manifest_id.txt` or `sqv`.)*

### Including Detached Signatures in Layer 2 `sigs_root` and Layer 3 PoE

Because `ATTEST.md` §2.3 hashes `pubkey` and `sig` into a fixed 32-byte `sig_leaf`, an external detached signature can also be committed into `sigs_root` and Layer 3 `poe_commitment` via `--blind-leaf` (for OpenPGP: `alg = "openpgp-detached"`, canonical 20-byte v4 or 32-byte v6 primary fingerprint as `pubkey`, and binary detached signature as `sig`; for OpenSSH: `alg = "sshsig-detached"`, Base64-decoded canonical SSH public key blob from `.pub` / `github.com/<user>.keys` as `pubkey`, and Base64-decoded `SSHSIG` body as `sig`):

```bash
# Compute the 32-byte Layer 2 commitment over (alg, primary_fingerprint, msg, detached_sig)
GPG_LEAF=$(python3 -c '
import sys; sys.path.insert(0, "reference")
import arbiv_attest as aa
fpr = bytes.fromhex(sys.argv[1])
sig = open(sys.argv[2], "rb").read()
print(aa.compute_sig_leaf("openpgp-detached", fpr, sig, b"").hex())
' "<PRIMARY_KEY_FINGERPRINT_HEX>" release.manifest_id.txt.gpg.sig)

# Commit into Layer 2 MMR and print Layer 3 poe_commitment / poe_digest
python3 reference/arbiv_attest.py build release.arbiv --blind-leaf "$GPG_LEAF" -o release-poe.arbiv
python3 reference/arbiv_attest.py poe release-poe.arbiv
```

## License

All specifications, documentation, test vectors, and code in this repository are licensed under [MIT-0](LICENSE).
