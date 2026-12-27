# Arbiv BT (`arbiv-bt`)

Minimal, zero-dependency frozen companion specification (**v1.0.0**) and offline Python 3.8+ helper CLI for interoperating **Arbiv Core v1.0.0** with existing **BitTorrent v1, v2 (BEP 52), and hybrid** collections—requiring no changes to BitTorrent peers and no additional Arbiv networking protocol.

This repository provides **offline torrent import, verification, wrapper hint generation, and 16 KiB block request planning**. It does **not** implement a live BitTorrent networking daemon.

## Scope (`BT-BRIDGE.md`, Core-Only)

- Single-pass streaming import of v1 (including BEP 47 pad files), v2 (BEP 52 `file tree` + `piece layers` + `O(log n)` Merkle verification sharing 16 KiB SHA-256 block digests with Arbiv), and hybrid `.torrent` files.
- Payloadless metainfo-only import (`--metainfo-only`) for v2 and hybrid `.torrent` files whose 16 KiB SHA-256 primitive digests are all present in metainfo (every file `<= 16 KiB`, or `piece_length == 16384`).
- Unhashed `"arbiv.bt.v1"` wrapper source mappings validated against the manifest and reachable bundled child manifests, with malformed sources discarded independently.
- 16 KiB-aligned BitTorrent `REQUEST` planning for any Arbiv 16 KiB leaf range (1:1 aligned blocks in v2; general slicing in v1).
- BEP 27 private-torrent policy: local Core inventories are created normally, while embedding private `"arbiv.bt.v1"` source mappings (`--allow-private-source`) and exporting private tracker URLs (`--allow-private-trackers`) each require explicit opt-in. Output files are not overwritten unless `--force` is passed.
- Exit codes: `0` success, `1` error or validation failure, `2` CLI usage error, `3` incomplete (Core Layer 1 local resource limit reached).

### Import Assurance Boundaries

| Workflow | What It Establishes |
| --- | --- |
| Verified payload import (default) | Local payload bytes match the torrent's v1 SHA-1 pieces and/or v2 BEP 52 piece layers and `pieces root`s, and Arbiv roots are computed from those bytes |
| `--metainfo-only` conversion | Arbiv roots are derived directly from BEP 52 16 KiB SHA-256 digests declared in `.torrent` metainfo without observing or verifying any local payload bytes |
| `--skip-bt-verify` | Arbiv roots are computed from local payload bytes without verifying BitTorrent v1/v2 payload correspondence |

Nothing in this repository modifies `arbiv-core/CORE.md`. Attaching `"arbiv.bt.v1"` hints never changes Layer 1 `manifest_id`.

## Repository Contents

- `BT-BRIDGE.md` — Core-only BitTorrent bridge specification (`v1.0.0`, frozen).
- `INTEGRATION.md` — Non-normative integration guide for BitTorrent client developers and roadmap toward a future optional BEP 10 extension.
- `reference/arbiv_bt.py` — Zero-dependency Python 3.8+ CLI (`from-torrent`, `attach`, `inspect`, `plan`, `selftest`).
- `test/bt_vectors.json` — Canonical bridge test vectors.
- `test/VECTORS.md` — Answer-free deterministic input specification and conformance matrix for `test/bt_vectors.json`.
- `test/gen_vectors.py` — Zero-dependency generator and `--check` verifier for `test/bt_vectors.json`.
- `test/external_vectors.json` — Permanently retained external `.torrent` fixtures produced by `libtorrent-rasterbar` and `transmission-create`.
- `test/qualify_external.py` — Offline verifier (`--check`, stdlib only) for `test/external_vectors.json` and live loopback (`127.0.0.1`) peer block-retrieval test (`--loopback`, requires `libtorrent`).
- `LICENSE` — MIT No Attribution (`MIT-0`).

*Status & post-release intent:* `arbiv-bt` is frozen at `v1.0.0` (`BT-BRIDGE.md` §4). Any future native BitTorrent peer extension (BEP 10 / narrow BEP carrying `arbiv-query` v1) will be specified separately after the inaugural release without altering `arbiv-core`, `arbiv-query`, or `arbiv-bt`.

## Quick Start

Requires Python 3.8+ (standard library only for offline checks; optional `libtorrent` for `--loopback`; when running from an extracted versioned standalone tarball, set `export ARBIV_REPO=/path/to/arbiv-core-v1.0.0`):

```bash
# Verify committed canonical vectors and run full selftest suite
python3 test/gen_vectors.py --check
python3 test/qualify_external.py --check
python3 reference/arbiv_bt.py selftest
python3 -O reference/arbiv_bt.py selftest
```

Example workflow:

```bash
# 1. Create a valid .arbiv archive from an existing .torrent + local files in one streaming read pass
#    (verifies v1 SHA-1 pieces and/or v2 BEP 52 piece layers + pieces roots; trackers are NOT exported by default)
python3 reference/arbiv_bt.py from-torrent release.torrent ./release-files -o release.arbiv

# 1b. Convert a v2/hybrid .torrent WITHOUT local payload files when all 16 KiB block digests are in metainfo
#     (every file <= 16 KiB, or piece_length == 16384)
python3 reference/arbiv_bt.py from-torrent small-v2.torrent --metainfo-only -o small-v2.arbiv

# 2. Explicitly opt in to exporting public tracker URLs (private BEP 27 torrents require --allow-private-source / --allow-private-trackers)
python3 reference/arbiv_bt.py from-torrent release.torrent ./release-files \
    --include-bt-trackers --copy-trackers -o release-with-trackers.arbiv

# 3. Attach BitTorrent bridge hints to an EXISTING .arbiv without changing manifest_id
#    (matches non-empty file_roots across the manifest and reachable bundled child manifests)
python3 reference/arbiv_bt.py attach existing.arbiv release.torrent ./release-files \
    -o existing-bridged.arbiv

# 4. Inspect bridged sources (schema-valid & inventory-consistent; malformed entries discarded independently)
python3 reference/arbiv_bt.py inspect release.arbiv

# 5. Plan exact 16 KiB-aligned BitTorrent REQUESTs (auto-selects first valid matching source unless --source-index is given)
python3 reference/arbiv_bt.py plan release.arbiv <64_HEX_FILE_ROOT> 0 2
```

## License

All specifications, documentation, test vectors, and code in this repository are licensed under [MIT-0](LICENSE).
