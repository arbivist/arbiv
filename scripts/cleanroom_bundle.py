#!/usr/bin/env python3
"""Export a clean-room specification bundle (normative specs + answer-free VECTORS.md only)."""

import argparse
import signal
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MODULES = {
    "core": (
        "arbiv-core/CORE.md",
        "arbiv-core/test/VECTORS.md",
    ),
    "query": (
        "arbiv-query/QUERY.md",
        "arbiv-query/test/VECTORS.md",
    ),
    "attest": (
        "arbiv-attest/ATTEST.md",
        "arbiv-attest/test/VECTORS.md",
    ),
    "bt": (
        "arbiv-bt/BT-BRIDGE.md",
        "arbiv-bt/test/VECTORS.md",
    ),
}


def build_bundle(selected_modules) -> str:
    rel_paths = []
    for mod in selected_modules:
        for rel in MODULES[mod]:
            if rel not in rel_paths:
                rel_paths.append(rel)

    parts = [
        "================================================================",
        "Arbiv v1.0.0 Clean-Room Specification Bundle",
        "Includes normative specs and answer-free VECTORS.md recipes only",
        "(no reference implementations, no expected *.json test vectors).",
        "Files:",
        *(f"  - {rel}" for rel in rel_paths),
        "================================================================",
        "",
    ]
    for rel in rel_paths:
        path = ROOT / rel
        if not path.is_file():
            raise SystemExit(f"error: missing specification file: {path}")
        parts.append("================================================================")
        parts.append(f"File: {rel}")
        parts.append("================================================================")
        parts.append(path.read_text(encoding="utf-8").rstrip("\n"))
        parts.append("")
    return "\n".join(parts)


def main():
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "-m", "--module", action="append", choices=tuple(MODULES.keys()),
        help="Include specific module(s) only (repeatable; default: all 4)",
    )
    ap.add_argument("-o", "--output", type=Path, help="Output file path (default: stdout)")
    ap.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    ap.add_argument("--list", action="store_true", help="Print included relative file paths and exit")
    args = ap.parse_args()

    selected = args.module if args.module else list(MODULES.keys())
    if args.list:
        for mod in selected:
            for rel in MODULES[mod]:
                print(rel)
        return

    rendered = build_bundle(selected)
    if args.output is None:
        sys.stdout.write(rendered)
        return
    if args.output.exists() and not args.force:
        raise SystemExit(f"error: output file already exists: {args.output} (pass --force to overwrite)")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"Wrote {args.output} ({len(rendered.encode('utf-8'))} bytes, modules={','.join(selected)})")


if __name__ == "__main__":
    main()
