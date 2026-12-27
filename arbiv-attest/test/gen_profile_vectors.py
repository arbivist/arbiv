#!/usr/bin/env python3
"""Generate and verify verification-only test/profile_vectors.json for all 5 standard Arbiv Attest v1.0.0 profiles.

No private key material is written to profile_vectors.json. In --check mode, all
signing_digest, sig_leaf, and combined Layer 2/3 MMR commitments are checked with
the Python standard library, and every profile whose optional backend is installed
is verified cryptographically (including negative 1-bit signature mutation checks).
"""

import argparse
import base64
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "reference"))

import arbiv_attest as aa  # noqa: E402

ALL_PROFILES = (
    (aa.BITCOIN_MSG_ALG, "profile:bitcoin-msg-secp256k1:v1", 33, 65),
    (aa.ED25519_ALG, "profile:ed25519:v1", 32, 64),
    (aa.P256_ALG, "profile:ecdsa-p256-sha256:v1", 33, 64),
    (aa.BIP340_ALG, "profile:bip340-secp256k1:v1", 32, 64),
    (aa.SLH_DSA_ALG, "profile:slh-dsa-sha2-128s:v1", 32, 7856),
)


def _load_anchor_manifest_id() -> bytes:
    av = json.loads((REPO_ROOT / "test" / "attest_vectors.json").read_text(encoding="utf-8"))
    mid = bytes.fromhex(av["manifest_id"])
    aa.check(len(mid) == 32, "Invalid anchor manifest_id in attest_vectors.json")
    return mid


def _sign_fixture(alg: str, mid: bytes, msg_text: str) -> dict:
    msg = msg_text.encode("utf-8")
    digest = aa.signing_digest(alg, mid, msg, aa.HASH_SUITE)
    extra = {}

    if alg == aa.BITCOIN_MSG_ALG:
        cc = aa._try_import_coincurve()
        aa.check(cc is not None, "bitcoin-msg-secp256k1 requires 'coincurve'")
        PrivateKey, PublicKey, _ = cc
        sk = PrivateKey()
        pubkey = sk.public_key.format(compressed=True)
        bhash = aa.bitcoin_signed_message_hash(digest)
        cc_sig = sk.sign_recoverable(bhash, hasher=None)
        sig = bytes([31 + cc_sig[64]]) + cc_sig[:64]
        aa.check(aa._make_bitcoin_msg_verifier(PublicKey)(pubkey, digest, sig), "bitcoin-msg self-check failed")
        extra["bitcoin_ascii_msg"] = aa.bitcoin_signed_message_ascii(digest)
        extra["bitcoin_msg_hash_hex"] = bhash.hex()
        extra["sig_base64"] = base64.b64encode(sig).decode("ascii")
    elif alg == aa.ED25519_ALG:
        ed = aa._try_import_ed25519()
        aa.check(ed is not None, "ed25519 requires 'cryptography'")
        Ed25519PrivateKey, Ed25519PublicKey, serialization = ed
        sk = Ed25519PrivateKey.generate()
        pubkey = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        sig = sk.sign(digest)
        aa.check(aa._make_ed25519_verifier(Ed25519PublicKey)(pubkey, digest, sig), "ed25519 self-check failed")
    elif alg == aa.P256_ALG:
        p256 = aa._try_import_p256()
        aa.check(p256 is not None, "ecdsa-p256-sha256 requires 'cryptography'")
        ec, hashes, serialization, utils = p256
        sk = ec.generate_private_key(ec.SECP256R1())
        pubkey = sk.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint,
        )
        der_sig = sk.sign(digest, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der_sig)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        aa.check(aa._make_p256_verifier(ec, hashes, utils)(pubkey, digest, sig), "ecdsa-p256-sha256 self-check failed")
    elif alg == aa.BIP340_ALG:
        cc = aa._try_import_coincurve()
        aa.check(cc is not None, "bip340-secp256k1 requires 'coincurve'")
        PrivateKey, _, PublicKeyXOnly = cc
        sk = PrivateKey()
        pk_obj = PublicKeyXOnly.from_secret(sk.secret)
        pubkey = pk_obj.format()
        sig = sk.sign_schnorr(digest)
        aa.check(aa._make_bip340_verifier(PublicKeyXOnly)(pubkey, digest, sig), "bip340 self-check failed")
    elif alg == aa.SLH_DSA_ALG:
        slh = aa._try_import_slh_dsa()
        aa.check(slh is not None, "slh-dsa-sha2-128s requires 'pycryptodome >= 4.6.0'")
        SLHDSA, slhdsa, param_set = slh
        key = SLHDSA.generate(param_set=param_set)
        pubkey = key.pk
        sig = slhdsa.new(key, context=b"").sign(digest)
        aa.check(aa._make_slh_dsa_verifier(SLHDSA, slhdsa, param_set)(pubkey, digest, sig), "slh-dsa self-check failed")
    else:
        raise aa.AttestError(f"Unsupported profile: {alg}")

    leaf = aa.compute_sig_leaf(alg, pubkey, sig, msg)
    rec = {
        "alg": alg,
        "msg_utf8": msg_text,
        "msg_hex": msg.hex(),
        "signing_digest_hex": digest.hex(),
        "pubkey_len": len(pubkey),
        "pubkey_hex": pubkey.hex(),
        "sig_len": len(sig),
        "sig_hex": sig.hex(),
        "sig_leaf_hex": leaf.hex(),
        "expected_valid": True,
    }
    rec.update(extra)
    return rec


def generate() -> dict:
    mid = _load_anchor_manifest_id()
    profiles = [_sign_fixture(alg, mid, msg_text) for alg, msg_text, _, _ in ALL_PROFILES]
    leaves = [bytes.fromhex(p["sig_leaf_hex"]) for p in profiles]
    peaks = aa.mmr_peaks(leaves, 0)
    root = aa.bag_and_root(len(leaves), [p[1] for p in peaks])
    return {
        "spec_version": "1.0.0",
        "hash_suite": aa.HASH_SUITE,
        "note": "Verification-only conformance fixtures for all 5 standard ATTEST.md §2.2 profiles (no private keys).",
        "manifest_id": mid.hex(),
        "profiles": profiles,
        "combined_mmr": {
            "leaf_count": len(leaves),
            "peaks": [{"height": h, "hash": ph.hex()} for h, ph in peaks],
            "sigs_root": root.hex(),
            "poe_commitment_hex": aa.compute_poe_commitment(mid, root).hex(),
            "poe_digest_hex": aa.compute_poe_digest(mid, root, aa.HASH_SUITE).hex(),
        },
    }


def verify_fixtures(data: dict, require_all_backends: bool = False):
    aa.check(isinstance(data, dict), "profile_vectors.json must be a JSON object")
    aa.check(
        data.get("spec_version") == "1.0.0"
        and aa.is_uint(data.get("hash_suite")) and data["hash_suite"] == aa.HASH_SUITE,
        "Unexpected profile_vectors.json version/hash_suite",
    )
    mid = _load_anchor_manifest_id()
    aa.check(isinstance(data.get("manifest_id"), str) and bytes.fromhex(data["manifest_id"]) == mid,
             "manifest_id mismatch vs attest_vectors.json")
    raw_profiles = data.get("profiles")
    aa.check(isinstance(raw_profiles, list) and len(raw_profiles) == len(ALL_PROFILES),
             f"Expected {len(ALL_PROFILES)} profile entries in profile_vectors.json")

    verifiers = aa.build_verifiers(allow_mock=False)
    leaves = []
    verified_algs = []
    skipped_algs = []
    for item, (exp_alg, exp_msg, exp_pk_len, exp_sig_len) in zip(raw_profiles, ALL_PROFILES):
        aa.check(isinstance(item, dict), f"Profile fixture for {exp_alg} must be a JSON object")
        alg = item.get("alg")
        aa.check(alg == exp_alg, f"Profile ordering/name mismatch: got {alg!r}, expected {exp_alg!r}")
        aa.check(item.get("expected_valid") is True, f"expected_valid must be JSON true for {alg}")
        for field in ("msg_utf8", "msg_hex", "signing_digest_hex", "pubkey_hex", "sig_hex", "sig_leaf_hex"):
            aa.check(isinstance(item.get(field), str), f"Missing or non-string {field!r} for {alg}")
        aa.check(aa.is_uint(item.get("pubkey_len")) and aa.is_uint(item.get("sig_len")),
                 f"Invalid pubkey_len/sig_len type for {alg}")
        msg = bytes.fromhex(item["msg_hex"])
        aa.check(item["msg_utf8"] == exp_msg and msg == exp_msg.encode("utf-8"),
                 f"msg_utf8/msg_hex mismatch for {alg}")
        pubkey = bytes.fromhex(item["pubkey_hex"])
        sig = bytes.fromhex(item["sig_hex"])
        aa.check(len(pubkey) == item["pubkey_len"] == exp_pk_len,
                 f"Unexpected pubkey length for {alg}: got {len(pubkey)}, expected {exp_pk_len}")
        aa.check(len(sig) == item["sig_len"] == exp_sig_len,
                 f"Unexpected sig length for {alg}: got {len(sig)}, expected {exp_sig_len}")

        digest = aa.signing_digest(alg, mid, msg, aa.HASH_SUITE)
        aa.check(digest.hex() == item["signing_digest_hex"], f"signing_digest mismatch for {alg}")
        leaf = aa.compute_sig_leaf(alg, pubkey, sig, msg)
        aa.check(leaf.hex() == item["sig_leaf_hex"], f"sig_leaf mismatch for {alg}")
        leaves.append(leaf)

        if alg == aa.BITCOIN_MSG_ALG:
            for bfield in ("bitcoin_ascii_msg", "bitcoin_msg_hash_hex", "sig_base64"):
                aa.check(isinstance(item.get(bfield), str), f"Missing or non-string {bfield!r} for {alg}")
            aa.check(item["bitcoin_ascii_msg"] == aa.bitcoin_signed_message_ascii(digest), "bitcoin_ascii_msg mismatch")
            aa.check(item["bitcoin_msg_hash_hex"] == aa.bitcoin_signed_message_hash(digest).hex(), "bitcoin_msg_hash mismatch")
            aa.check(base64.b64decode(item["sig_base64"], validate=True) == sig, "sig_base64 mismatch")

        vfn = verifiers.get(alg)
        if vfn is None:
            skipped_algs.append(alg)
        else:
            aa.check(vfn(pubkey, digest, sig), f"Cryptographic verification failed for {alg}")
            bad_sig = sig[:-1] + bytes([sig[-1] ^ 0x01])
            aa.check(not vfn(pubkey, digest, bad_sig), f"1-bit mutated signature accepted for {alg}")
            wrong_dig = aa.signing_digest(alg, mid, msg + b"!", aa.HASH_SUITE)
            aa.check(not vfn(pubkey, wrong_dig, sig), f"Wrong message digest accepted for {alg}")
            verified_algs.append(alg)

    cm = data.get("combined_mmr")
    aa.check(isinstance(cm, dict), "Missing combined_mmr object")
    peaks = aa.mmr_peaks(leaves, 0)
    root = aa.bag_and_root(len(leaves), [p[1] for p in peaks])
    aa.check(aa.is_uint(cm.get("leaf_count")) and cm["leaf_count"] == len(leaves), "combined_mmr leaf_count mismatch")
    raw_peaks = cm.get("peaks")
    aa.check(isinstance(raw_peaks, list) and len(raw_peaks) == len(peaks), "combined_mmr peaks mismatch")
    for got_p, (exp_h, exp_ph) in zip(raw_peaks, peaks):
        aa.check(
            isinstance(got_p, dict) and aa.is_uint(got_p.get("height"), 63)
            and got_p["height"] == exp_h and got_p.get("hash") == exp_ph.hex(),
            "combined_mmr peaks mismatch",
        )
    aa.check(cm["sigs_root"] == root.hex(), "combined_mmr sigs_root mismatch")
    aa.check(cm["poe_commitment_hex"] == aa.compute_poe_commitment(mid, root).hex(), "poe_commitment mismatch")
    aa.check(cm["poe_digest_hex"] == aa.compute_poe_digest(mid, root, aa.HASH_SUITE).hex(), "poe_digest mismatch")

    if require_all_backends and skipped_algs:
        raise aa.AttestError(f"Missing required cryptographic backend(s): {', '.join(skipped_algs)}")
    return verified_algs, skipped_algs


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Verify committed test/profile_vectors.json")
    mode.add_argument("--generate", action="store_true",
                      help="Generate fresh verification-only test/profile_vectors.json (requires all backends)")
    ap.add_argument("--force", action="store_true",
                    help="Overwrite an existing test/profile_vectors.json when used with --generate")
    ap.add_argument("--require-all-backends", action="store_true",
                    help="Fail --check if any optional signature backend is not installed")
    args = ap.parse_args()
    out_path = Path(__file__).resolve().parent / "profile_vectors.json"

    try:
        if args.check:
            if not out_path.is_file():
                raise aa.AttestError(
                    f"Missing {out_path}; run python3 arbiv-attest/test/gen_profile_vectors.py --generate to create it"
                )
            data = json.loads(out_path.read_text(encoding="utf-8"))
            v_algs, s_algs = verify_fixtures(data, require_all_backends=args.require_all_backends)
            vp = ",".join(v_algs) if v_algs else "none"
            sp = ",".join(s_algs) if s_algs else "none"
            print(f"Verified profile_vectors.json (profiles_verified=[{vp}], profiles_skipped=[{sp}]).")
            return

        if out_path.exists() and not args.force:
            raise aa.AttestError(
                f"Refusing to overwrite immutable fixture {out_path} without --force"
            )
        data = generate()
        v_algs, s_algs = verify_fixtures(data, require_all_backends=True)
        out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {out_path} (all {len(v_algs)} standardized profiles verified: {', '.join(v_algs)}).")
    except (aa.AttestError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
