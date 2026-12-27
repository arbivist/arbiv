#!/usr/bin/env python3
"""Reproducible local benchmark for arbiv-index (scan/export/rescan) and arbiv-core (verify)."""

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = ROOT / "arbiv-core"
CORE_CLI = CORE_DIR / "reference" / "arbiv.py"
INDEX_CLI = ROOT / "arbiv-index" / "reference" / "arbiv_index.py"


def _format_bytes(n: int) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    val = float(n)
    for unit in units[:-1]:
        if val < 1024.0:
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} {units[-1]}"


def _is_inside(path: Path, directory: Path) -> bool:
    d = directory.resolve()
    p = path.resolve()
    return p == d or d in p.parents


def _run_measured(cmd, env: dict, allowed_rc=(0,)) -> dict:
    t0 = time.monotonic()
    proc = subprocess.Popen(
        [str(x) for x in cmd],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=None,
    )
    stdout_bytes = proc.stdout.read()
    proc.stdout.close()

    user_s = None
    sys_s = None
    rss_mib = None
    if hasattr(os, "wait4"):
        _, status, ru = os.wait4(proc.pid, 0)
        if os.WIFEXITED(status):
            rc = os.WEXITSTATUS(status)
        elif os.WIFSIGNALED(status):
            rc = -os.WTERMSIG(status)
        else:
            rc = 1
        proc.returncode = rc
        user_s = ru.ru_utime
        sys_s = ru.ru_stime
        rss_kib = (ru.ru_maxrss / 1024.0) if sys.platform == "darwin" else float(ru.ru_maxrss)
        rss_mib = rss_kib / 1024.0
    else:
        rc = proc.wait()

    elapsed_s = time.monotonic() - t0
    if rc not in allowed_rc:
        raise SystemExit(f"error: command failed (rc={rc}): {' '.join(str(x) for x in cmd)}")

    cpu_pct = None
    if user_s is not None and sys_s is not None and elapsed_s > 0:
        cpu_pct = 100.0 * (user_s + sys_s) / elapsed_s

    return {
        "rc": rc,
        "elapsed_s": elapsed_s,
        "user_s": user_s,
        "sys_s": sys_s,
        "cpu_pct": cpu_pct,
        "peak_rss_mib": rss_mib,
        "stdout": stdout_bytes.decode("utf-8", "replace"),
    }


def _git_head() -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
        )
        return out.decode("ascii").strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _db_disk_bytes(db_path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = Path(str(db_path) + suffix)
        if p.is_file():
            total += p.stat().st_size
    return total


def run_bench(target_dir: Path, out_dir: Path, args) -> dict:
    db_path = out_dir / "arbiv-index.db"
    arbiv_path = out_dir / "snapshot.arbiv"
    if db_path.exists() or arbiv_path.exists():
        raise SystemExit(f"error: {out_dir} already contains benchmark artifacts; pass a fresh --out-dir")
    out_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env["ARBIV_REPO"] = str(CORE_DIR)

    scan_flags = ["--progress", str(args.progress)]
    if args.skip_symlinks:
        scan_flags.append("--skip-symlinks")
    if args.ignore_errors:
        scan_flags.append("--ignore-errors")
    scan_allowed = (0, 3) if args.ignore_errors else (0,)

    scan1 = _run_measured(
        [sys.executable, INDEX_CLI, "--db", db_path, "--json", "scan", target_dir, *scan_flags],
        env=env,
        allowed_rc=scan_allowed,
    )
    scan1_json = json.loads(scan1["stdout"])

    status_run = _run_measured(
        [sys.executable, INDEX_CLI, "--db", db_path, "--json", "status"],
        env=env,
    )
    status_json = json.loads(status_run["stdout"])

    export_cmd = [sys.executable, INDEX_CLI, "--db", db_path, "--json", "export", target_dir, "-o", arbiv_path]
    if args.ignore_errors:
        export_cmd.append("--allow-partial")
    export_run = _run_measured(export_cmd, env=env)
    export_json = json.loads(export_run["stdout"])

    verify_run = _run_measured(
        [sys.executable, CORE_CLI, "verify", arbiv_path],
        env=env,
    )

    scan2 = _run_measured(
        [sys.executable, INDEX_CLI, "--db", db_path, "--json", "scan", target_dir, *scan_flags],
        env=env,
        allowed_rc=scan_allowed,
    )
    scan2_json = json.loads(scan2["stdout"])

    total_bytes = status_json["local_total_bytes"]
    db_bytes = _db_disk_bytes(db_path)
    arbiv_bytes = arbiv_path.stat().st_size
    wall_mib_s = (total_bytes / (1024.0 * 1024.0)) / max(scan1["elapsed_s"], 1e-6)
    cpu_gib_s = None
    if scan1["user_s"] is not None and scan1["sys_s"] is not None:
        cpu_s = max(scan1["user_s"] + scan1["sys_s"], 1e-6)
        cpu_gib_s = (total_bytes / (1024.0 ** 3)) / cpu_s

    return {
        "environment": {
            "git_head": _git_head(),
            "python": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}",
        },
        "dataset": {
            "files": status_json["local_file_entries"],
            "unique_file_roots": status_json["local_unique_file_roots"],
            "dirs": status_json["local_dir_entries"],
            "unique_dir_roots": status_json["local_unique_dir_roots"],
            "total_bytes": total_bytes,
            "skipped_symlinks": scan1_json["skipped_symlinks"],
            "errors": scan1_json["errors"],
        },
        "artifacts": {
            "sqlite_db_bytes": db_bytes,
            "arbiv_bytes": arbiv_bytes,
            "bytes_per_file": (arbiv_bytes / status_json["local_file_entries"])
            if status_json["local_file_entries"] else 0.0,
        },
        "steps": {
            "initial_scan": {k: scan1[k] for k in ("rc", "elapsed_s", "user_s", "sys_s", "cpu_pct", "peak_rss_mib")},
            "cached_export": {k: export_run[k] for k in ("rc", "elapsed_s", "user_s", "sys_s", "cpu_pct", "peak_rss_mib")},
            "metadata_verify": {k: verify_run[k] for k in ("rc", "elapsed_s", "user_s", "sys_s", "cpu_pct", "peak_rss_mib")},
            "incremental_rescan": {k: scan2[k] for k in ("rc", "elapsed_s", "user_s", "sys_s", "cpu_pct", "peak_rss_mib")},
        },
        "throughput": {
            "wall_mib_per_s": wall_mib_s,
            "cpu_gib_per_s": cpu_gib_s,
        },
        "rescan_reused": scan2_json["reused"],
        "rescan_hashed": scan2_json["hashed"],
        "manifest_id": export_json["manifest_id"],
    }


def _fmt_rss(val) -> str:
    return "n/a" if val is None else f"{val:.1f} MiB"


def print_summary(res: dict):
    env = res["environment"]
    ds = res["dataset"]
    art = res["artifacts"]
    st = res["steps"]
    tp = res["throughput"]

    print(f"Environment: git={env['git_head']} | Python {env['python']} | {env['platform']}")
    err_note = f", errors={ds['errors']} (partial observation)" if ds["errors"] else ", errors=0"
    print(
        f"Dataset:     {ds['files']:,} files ({ds['unique_file_roots']:,} unique file_roots), "
        f"{ds['dirs']:,} dirs ({ds['unique_dir_roots']:,} unique dir_roots), "
        f"{_format_bytes(ds['total_bytes'])} ({ds['total_bytes']:,} B), "
        f"skipped_symlinks={ds['skipped_symlinks']}{err_note}"
    )
    print()
    print("| Operation | Elapsed | Peak RSS | Result |")
    print("| --- | --- | --- | --- |")

    cpu_note = ""
    if st["initial_scan"]["cpu_pct"] is not None:
        cpu_note = f" ({st['initial_scan']['cpu_pct']:.0f}% CPU"
        if tp["cpu_gib_per_s"] is not None:
            cpu_note += f", {tp['cpu_gib_per_s']:.2f} GiB/CPU-s"
        cpu_note += ")"
    print(
        f"| Initial scan (`arbiv-index scan`) | {st['initial_scan']['elapsed_s']:.2f} s | "
        f"{_fmt_rss(st['initial_scan']['peak_rss_mib'])} | "
        f"{tp['wall_mib_per_s']:.1f} MiB/s wall{cpu_note}; {_format_bytes(art['sqlite_db_bytes'])} SQLite DB |"
    )
    print(
        f"| Cached export (`arbiv-index export`) | {st['cached_export']['elapsed_s']:.2f} s | "
        f"{_fmt_rss(st['cached_export']['peak_rss_mib'])} | "
        f"{art['arbiv_bytes']:,} B `.arbiv` ({art['bytes_per_file']:.1f} B/file; no payload re-read) |"
    )
    print(
        f"| Metadata validation (`arbiv.py verify`) | {st['metadata_verify']['elapsed_s']:.2f} s | "
        f"{_fmt_rss(st['metadata_verify']['peak_rss_mib'])} | "
        f"Canonical CBOR, `body_root`, `struct_root`, and `content_root` OK |"
    )
    print(
        f"| Incremental rescan (`arbiv-index scan`) | {st['incremental_rescan']['elapsed_s']:.2f} s | "
        f"{_fmt_rss(st['incremental_rescan']['peak_rss_mib'])} | "
        f"{res['rescan_reused']:,}/{ds['files']:,} cached; {res['rescan_hashed']:,} hashed |"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target_dir", type=Path, help="Local directory to benchmark")
    ap.add_argument("--out-dir", type=Path, help="Keep DB and .arbiv in this fresh directory outside target_dir")
    ap.add_argument("--skip-symlinks", action="store_true", help="Pass --skip-symlinks to arbiv-index scan")
    ap.add_argument("--ignore-errors", action="store_true", help="Pass --ignore-errors to arbiv-index scan")
    ap.add_argument("--progress", type=float, default=10.0, metavar="SECONDS",
                    help="Progress interval in seconds on stderr (0 to disable; default: 10)")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary instead of Markdown table")
    args = ap.parse_args()

    if not args.target_dir.is_dir() or args.target_dir.is_symlink():
        raise SystemExit(f"error: target_dir must be a real directory: {args.target_dir}")
    target_dir = args.target_dir.resolve()

    if args.out_dir is not None:
        out_dir = args.out_dir.resolve()
        if _is_inside(out_dir, target_dir):
            raise SystemExit("error: --out-dir must reside outside target_dir")
        res = run_bench(target_dir, out_dir, args)
    else:
        with tempfile.TemporaryDirectory(prefix="arbiv-bench-") as td:
            res = run_bench(target_dir, Path(td), args)

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print_summary(res)


if __name__ == "__main__":
    main()
