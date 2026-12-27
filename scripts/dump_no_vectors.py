#!/usr/bin/env python3
"""Export all tracked repository files except *_vectors.json test vector corpora."""

import argparse
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def list_repo_files(root: Path):
    p = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-s", "-z"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if p.returncode == 0:
        out = []
        for rec in p.stdout.split(b"\x00"):
            if not rec:
                continue
            meta, rel = rec.split(b"\t", 1)
            mode = meta.split(b" ", 1)[0].decode("ascii")
            out.append((rel.decode("utf-8"), mode))
        return sorted(out, key=lambda x: x[0])
    out = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in (".git", "__pycache__") for part in rel.parts):
            continue
        if path.suffix in (".pyc", ".pyo"):
            continue
        mode = "100755" if (path.stat().st_mode & 0o111) else "100644"
        out.append((rel.as_posix(), mode))
    return sorted(out, key=lambda x: x[0])


def partition_files(root: Path):
    included = []
    excluded = []
    for rel, mode in list_repo_files(root):
        if Path(rel).name.endswith("_vectors.json"):
            excluded.append((rel, mode))
        else:
            included.append((rel, mode))
    return included, excluded


def build_bundle(root: Path, included, excluded) -> str:
    parts = [
        "================================================================",
        "Arbiv Repository Bundle (excluding *_vectors.json)",
        f"Included files ({len(included)}):",
        *(f"  - {mode} {rel}" for rel, mode in included),
        f"Excluded test vectors ({len(excluded)}):",
        *(f"  - {mode} {rel}" for rel, mode in excluded),
        "================================================================",
        "",
    ]
    for rel, mode in included:
        path = root / rel
        if not path.is_file():
            raise SystemExit(f"error: missing file: {path}")
        parts.append("================================================================")
        parts.append(f"File: {rel} ({mode})")
        parts.append("================================================================")
        parts.append(path.read_text(encoding="utf-8").rstrip("\n"))
        parts.append("")
    return "\n".join(parts)


def main():
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-o", "--output", type=Path, help="Output file path (default: stdout)")
    ap.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    ap.add_argument("--list", action="store_true", help="Print included relative file paths and exit")
    args = ap.parse_args()

    included, excluded = partition_files(ROOT)
    if args.list:
        for rel, mode in included:
            print(f"{mode} {rel}")
        return

    rendered = build_bundle(ROOT, included, excluded)
    if args.output is None:
        sys.stdout.write(rendered)
        return
    if args.output.exists() and not args.force:
        raise SystemExit(f"error: output file already exists: {args.output} (pass --force to overwrite)")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(
        f"Wrote {args.output} ({len(rendered.encode('utf-8'))} bytes, "
        f"{len(included)} included, {len(excluded)} excluded)"
    )


if __name__ == "__main__":
    main()
