#!/usr/bin/env python3
"""Generate and verify canonical test/attest_vectors.json for Arbiv Attest v1.0.0."""

import json
import sys
from pathlib import Path

if not __debug__:
    raise RuntimeError("Run gen_vectors.py without -O so self-checks execute.")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "reference"))

import arbiv_attest as aa  # noqa: E402


def generate():
    # Minimal deterministic Core v1.0.0 manifest (empty set) as Layer 1 anchor
    empty_cr = aa.H(b"\x07" + aa.u64_be(0))
    empty_sr = aa.H(b"\x0f" + aa.u64_be(0))
    body_m = {7: [], 9: "attest-vector-archive"}
    body_bytes = b"".join(aa.cbor_encode(k) + aa.cbor_encode(body_m[k]) for k in sorted(body_m))
    header_m = {
        0: 1,
        1: 1,
        2: 0,
        3: aa.compute_bytes_file_root(body_bytes),
        5: empty_sr,
        6: empty_cr,
    }
    manifest_bytes = aa.cbor_head(5, len(header_m) + len(body_m)) + b"".join(
        aa.cbor_encode(k) + aa.cbor_encode(header_m[k]) for k in sorted(header_m)
    ) + body_bytes
    mid = aa.manifest_id_of(manifest_bytes)

    # Deterministic mock keys and signer messages
    key_alice = aa.H(b"arbiv-attest-vector-alice")
    key_bob = aa.H(b"arbiv-attest-vector-bob")
    key_carol = aa.H(b"arbiv-attest-vector-carol")

    msg_alice = b"upstream:v1.0.0"
    msg_bob = b"rebuilt:bit-for-bit"
    msg_carol = b""

    dig_alice = aa.signing_digest(aa.MOCK_ALG, mid, msg_alice)
    dig_bob = aa.signing_digest(aa.MOCK_ALG, mid, msg_bob)
    dig_carol = aa.signing_digest(aa.MOCK_ALG, mid, msg_carol)

    sig_alice = aa._mock_sign(key_alice, dig_alice)
    sig_bob = aa._mock_sign(key_bob, dig_bob)
    sig_carol = aa._mock_sign(key_carol, dig_carol)
    assert aa._mock_verify(key_alice, dig_alice, sig_alice)
    assert aa._mock_verify(key_bob, dig_bob, sig_bob)
    assert aa._mock_verify(key_carol, dig_carol, sig_carol)

    leaf_alice = aa.compute_sig_leaf(aa.MOCK_ALG, key_alice, sig_alice, msg_alice)
    leaf_blind_1 = aa.H(b"arbiv-attest-vector-blinded-leaf-1")
    leaf_bob = aa.compute_sig_leaf(aa.MOCK_ALG, key_bob, sig_bob, msg_bob)
    leaf_blind_2 = aa.H(b"arbiv-attest-vector-blinded-leaf-2")
    leaf_carol = aa.compute_sig_leaf(aa.MOCK_ALG, key_carol, sig_carol, msg_carol)

    all_five = [leaf_alice, leaf_blind_1, leaf_bob, leaf_blind_2, leaf_carol]

    mmr_vectors = []
    roots_by_m = {}
    peaks_by_m = {}
    for m in (1, 3, 5):
        leaves = all_five[:m]
        layers = aa.build_layers(leaves)
        peaks = aa.mmr_peaks(leaves, 0)
        assert peaks == aa.peaks_from_layers(m, layers)
        root = aa.bag_and_root(m, [p[1] for p in peaks])
        roots_by_m[m] = root
        peaks_by_m[m] = [p[1] for p in peaks]
        poe64 = aa.compute_poe_commitment(mid, root)
        poe32 = aa.compute_poe_digest(mid, root)

        proofs = []
        for idx in range(m):
            sib_p, exp_p = aa.gen_sigs_proof(m, layers, idx, 0, False)
            sib_r, _ = aa.gen_sigs_proof(m, layers, idx, 0, True)
            assert aa.verify_sigs_proof(m, idx, leaves[idx], sib_p, exp_p, 0, False)
            assert aa.verify_sigs_proof(m, idx, leaves[idx], sib_r, root, 0, True)
            assert not aa.verify_sigs_proof(m, idx, leaves[idx], sib_r + [b"\x00" * 32], root, 0, True)
            proofs.append({
                "index": idx,
                "leaf_hash": leaves[idx].hex(),
                "peak_hash": exp_p.hex(),
                "siblings_to_peak": [s.hex() for s in sib_p],
                "siblings_to_root": [s.hex() for s in sib_r],
            })

        mmr_vectors.append({
            "leaf_count": m,
            "leaves": [x.hex() for x in leaves],
            "peaks": [{"height": h, "hash": ph.hex()} for h, ph in peaks],
            "sigs_root": root.hex(),
            "poe_commitment_hex": poe64.hex(),
            "poe_digest_hex": poe32.hex(),
            "proofs": proofs,
        })

    # Verify append continuity m1=3 -> m2=5
    ext_m, ext_peaks = aa.extend_peaks(3, peaks_by_m[3], all_five[3:5])
    assert ext_m == 5
    assert aa.bag_and_root(ext_m, [p[1] for p in ext_peaks]) == roots_by_m[5]

    # Build a dual-bundle .arbiv wrapper:
    #   bundle[0]: Day 1 full snapshot (m=3: Alice + blinded + Bob)
    #   bundle[1]: Day 2 compact selective-proof snapshot (m=5: discloses Alice & Carol only)
    bundle_day1 = aa.build_bundle(
        all_five[:3],
        [
            {"index": 0, "alg": aa.MOCK_ALG, "pubkey": key_alice, "sig": sig_alice, "msg": msg_alice},
            {"index": 2, "alg": aa.MOCK_ALG, "pubkey": key_bob, "sig": sig_bob, "msg": msg_bob},
        ],
        witnesses=["print:Example Gazette 2026-12-22 p.A4"],
        compact=False,
    )
    bundle_day2 = aa.build_bundle(
        all_five,
        [
            {"index": 0, "alg": aa.MOCK_ALG, "pubkey": key_alice, "sig": sig_alice, "msg": msg_alice},
            {"index": 4, "alg": aa.MOCK_ALG, "pubkey": key_carol, "sig": sig_carol, "msg": msg_carol},
        ],
        witnesses=[
            "bitcoin:opreturn:0000000000000000000000000000000000000000000000000000000000000000:0",
            "ots:sha256:example-pending-receipt",
        ],
        compact=True,
    )
    res1 = aa.validate_bundle(mid, bundle_day1, allow_mock=True)
    res2 = aa.validate_bundle(mid, bundle_day2, allow_mock=True)
    assert res1["sigs_root"] == roots_by_m[3]
    assert res2["sigs_root"] == roots_by_m[5]

    wrapper_bytes = aa.cbor_encode({
        "manifest": manifest_bytes,
        aa.WRAPPER_KEY: [bundle_day1, bundle_day2],
    })
    decoded = aa.decode_wrapper(wrapper_bytes)
    assert aa.manifest_id_of(decoded["manifest"]) == mid

    return {
        "spec_version": "1.0.0",
        "hash_suite": 1,
        "wrapper_key": aa.WRAPPER_KEY,
        "EMPTY_SIGS_ROOT": aa.EMPTY_SIGS_ROOT.hex(),
        "manifest_bytes_hex": manifest_bytes.hex(),
        "manifest_id": mid.hex(),
        "signing_digests": [
            {
                "alg": aa.MOCK_ALG,
                "pubkey_hex": key_alice.hex(),
                "msg_hex": msg_alice.hex(),
                "signing_digest_hex": dig_alice.hex(),
                "sig_hex": sig_alice.hex(),
                "sig_leaf_hex": leaf_alice.hex(),
            },
            {
                "alg": aa.MOCK_ALG,
                "pubkey_hex": key_carol.hex(),
                "msg_hex": msg_carol.hex(),
                "signing_digest_hex": dig_carol.hex(),
                "sig_hex": sig_carol.hex(),
                "sig_leaf_hex": leaf_carol.hex(),
            },
        ],
        "mmr_vectors": mmr_vectors,
        "append_continuity": {
            "m1": 3,
            "m1_peaks": [p.hex() for p in peaks_by_m[3]],
            "appended_leaves": [x.hex() for x in all_five[3:5]],
            "m2": 5,
            "m2_sigs_root": roots_by_m[5].hex(),
        },
        "wrapper_example": {
            "wrapper_bytes_len": len(wrapper_bytes),
            "wrapper_bytes_hex": wrapper_bytes.hex(),
        },
    }


def main():
    check_only = "--check" in sys.argv[1:]
    vectors = generate()
    out_path = Path(__file__).resolve().parent / "attest_vectors.json"
    rendered = json.dumps(vectors, indent=2) + "\n"

    if check_only:
        if not out_path.exists():
            print(f"Missing {out_path}", file=sys.stderr)
            sys.exit(1)
        if out_path.read_text(encoding="utf-8") != rendered:
            print(f"Mismatch in {out_path}; run without --check to regenerate.", file=sys.stderr)
            sys.exit(1)
        print("Verified attest_vectors.json (all checks passed).")
        return

    out_path.write_text(rendered, encoding="utf-8")
    print(f"Wrote {out_path} (all checks passed).")


if __name__ == "__main__":
    main()
