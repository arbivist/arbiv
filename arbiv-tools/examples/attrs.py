#!/usr/bin/env python3
"""Add/merge JSON metadata into a .arbiv manifest's hashed `attrs` map."""
import argparse
import json
import sys
from pathlib import Path

from _arbiv_ref import arbiv as a

KNOWN_WRAPPER_KEYS = {"manifest", "trackers", "webseeds", "peers", "manifests", "hash_cache"}


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise a.ArbivError(f"Duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def convert(obj):
    if isinstance(obj, bool) or isinstance(obj, (int, str)):
        return obj
    if isinstance(obj, list):
        return [convert(x) for x in obj]
    if isinstance(obj, dict):
        if list(obj.keys()) == ["$hex"] and isinstance(obj["$hex"], str):
            return bytes.fromhex(obj["$hex"])
        return {k: convert(v) for k, v in obj.items()}
    raise a.ArbivError(f"Unsupported attrs value type: {type(obj).__name__} (floats/null disallowed)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", type=Path, help="Input .arbiv file")
    ap.add_argument("-o", "--output", type=Path, required=True, help="Output .arbiv file")
    ap.add_argument("--set", action="append", default=[], metavar="KEY=JSON",
                    help="Set attrs[KEY] from JSON value (use {\"$hex\":\"...\"} for bstr)")
    ap.add_argument("--attrs-json", type=Path, help="JSON file of top-level attrs keys to merge")
    ap.add_argument("--revision", action="store_true",
                    help="Record input manifest_id as sole parent (successor curatorial revision)")
    ap.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    args = ap.parse_args()

    try:
        a.check(bool(args.set or args.attrs_json or args.revision),
                "Specify at least one of --set, --attrs-json, or --revision")
        if args.attrs_json:
            a.check(not a.is_same_path(args.output, args.attrs_json), "Output path must not overwrite --attrs-json")
        orig_bytes = args.input.read_bytes()
        wrapper = a.decode_wrapper(orig_bytes)
        orig_raw = wrapper["manifest"]
        info = a.validate_manifest_local(orig_raw)
        bundled = a.extract_bundled_manifests(info, wrapper)
        store = dict(bundled)
        store[info["manifest_id"]] = info
        resolved, _ = a.resolve_graph(info, store)
        if info["mounts"] and not resolved:
            print(
                "note: mounted child manifest(s) remain unresolved; recursive graph validation is incomplete",
                file=sys.stderr,
            )
        m = dict(info["manifest"])
        attrs = dict(m.get("attrs", {}))

        if args.attrs_json:
            loaded = json.loads(args.attrs_json.read_text(encoding="utf-8"), object_pairs_hook=_no_dup_pairs)
            a.check(isinstance(loaded, dict), "--attrs-json must contain a JSON object")
            for k, v in loaded.items():
                attrs[k] = convert(v)

        for item in args.set:
            a.check("=" in item, f"Expected KEY=JSON, got {item!r}")
            k, raw_v = item.split("=", 1)
            attrs[k] = convert(json.loads(raw_v, object_pairs_hook=_no_dup_pairs))

        if not attrs:
            a.check(args.revision, "No attrs specified")
        parents = [info["manifest_id"]] if args.revision else list(m.get("parents", []))
        has_mounts = bool(info["mounts"])
        raw, new_info = a.build_manifest(
            mode=m["mode"],
            live_files=info["live_files"],
            empty_dirs=info["empty_dirs"],
            mounts=info["mounts"],
            dir_attrs=info["dir_attrs"],
            tombstones=info["tombstones"],
            name=m.get("name"),
            parents=parents,
            attrs=(attrs if attrs else None),
            include_content_root=("content_root" in m and not has_mounts),
            content_root_override=(m["content_root"] if ("content_root" in m and has_mounts) else None),
        )
        if raw == orig_raw:
            a.atomic_write(args.output, orig_bytes, overwrite=args.force)
            print(f"No manifest change; preserved original wrapper verbatim -> {args.output}")
            print(f"manifest_id:  {info['manifest_id'].hex()}")
            if "content_root" in m:
                print(f"content_root: {m['content_root'].hex()}")
            print(f"struct_root:  {m['struct_root'].hex()}")
            return

        out_w = a.preserve_known_wrapper_fields(wrapper, raw)
        if bundled and isinstance(wrapper.get("manifests"), dict):
            out_w["manifests"] = {k: wrapper["manifests"][k] for k in bundled}
        if isinstance(wrapper.get("hash_cache"), dict):
            all_lens = a.cacheable_lengths(new_info, bundled)
            valid_hc = {}
            for k, v in wrapper["hash_cache"].items():
                if isinstance(k, bytes) and k in all_lens and a.verify_hash_cache_entry(k, all_lens[k], v):
                    entry = {"layer": v["layer"], "hashes": v["hashes"]}
                    if "tail_peaks" in v:
                        entry["tail_peaks"] = v["tail_peaks"]
                    valid_hc[k] = entry
            if valid_hc:
                out_w["hash_cache"] = valid_hc
        if "arbiv.attest.v1" in wrapper:
            print(
                "warning: dropped manifest-bound wrapper key 'arbiv.attest.v1' (re-attest revised manifest)",
                file=sys.stderr,
            )
        dropped = sorted(
            k if isinstance(k, str) else repr(k)
            for k in wrapper.keys()
            if k not in KNOWN_WRAPPER_KEYS and k != "arbiv.attest.v1"
        )
        if dropped:
            print("warning: dropped unknown wrapper key(s): " + ", ".join(dropped), file=sys.stderr)
        a.atomic_write(args.output, a.cbor_encode(out_w), overwrite=args.force)
    except a.ArbivLimitError as exc:
        ap.exit(a.EXIT_INCOMPLETE, "incomplete: " + ascii(str(exc)) + "\n")
    except (OSError, ValueError, a.ArbivError) as exc:
        ap.exit(1, "error: " + ascii(str(exc)) + "\n")

    print(f"Wrote {args.output} ({len(raw)} manifest bytes)")
    print(f"manifest_id:  {new_info['manifest_id'].hex()}")
    if "content_root" in m:
        print(f"content_root: {m['content_root'].hex()}")
    print(f"struct_root:  {m['struct_root'].hex()}")


if __name__ == "__main__":
    main()
