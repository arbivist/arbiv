#!/usr/bin/env python3
"""Arbiv Index: standalone SQLite local inventory, cached exporter, reverse lookup, coverage, and reconstruction CLI."""

import argparse
import base64
import bisect
import contextlib
import errno
import io
import importlib.util
import json
import os
import sqlite3
import stat
import sys
import tempfile
import time
import unicodedata
from collections import defaultdict
from pathlib import Path

SCHEMA_VERSION = 1
DEFAULT_DB_NAME = "arbiv-index.db"
SQLITE_I64_MIN = -(1 << 63)
SQLITE_I64_MAX = (1 << 63) - 1
CHECKPOINT_BATCH = 5000

EXIT_OK = 0
EXIT_ERR = 1
EXIT_INCOMPLETE = 3

_CORE_CACHE = {}


class IndexCliError(Exception):
    pass


class IndexLimitError(IndexCliError):
    pass


def check(cond: bool, msg: str):
    if not cond:
        raise IndexCliError(msg)


def locate_core_module(arbiv_repo: str = None):
    repo_root = Path(__file__).resolve().parent.parent
    candidates = [
        arbiv_repo,
        os.environ.get("ARBIV_REPO"),
        repo_root / "contrib" / "arbiv",
        repo_root.parent / "arbiv-core",
        repo_root.parent / "arbiv",
    ]
    cli_path = None
    for cand in candidates:
        if not cand:
            continue
        p = (Path(cand) / "reference" / "arbiv.py").resolve()
        if p.is_file():
            cli_path = p
            break
    check(
        cli_path is not None,
        "Could not locate Arbiv Core reference/arbiv.py "
        "(pass --arbiv-repo, set ARBIV_REPO, or place Core in contrib/arbiv, ../arbiv-core, or ../arbiv)",
    )
    if cli_path in _CORE_CACHE:
        return _CORE_CACHE[cli_path]
    spec = importlib.util.spec_from_file_location("_arbiv_core_ref_index", cli_path)
    check(spec is not None and spec.loader is not None, f"Unable to load {cli_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    check(
        getattr(mod, "MANIFEST_VERSION", None) == 1 and getattr(mod, "HASH_SUITE", None) == 1,
        f"Incompatible Arbiv Core reference at {cli_path}",
    )
    _CORE_CACHE[cli_path] = mod
    return mod


# --- Path, Integer & Digest Helpers ---

def encode_rel_blob(segs) -> bytes:
    return b"\x00".join(segs)


def decode_rel_blob(blob: bytes) -> tuple:
    return () if blob == b"" else tuple(blob.split(b"\x00"))


def display_rel_path(segs) -> str:
    if not segs:
        return "."
    return "/".join(s.decode("utf-8", "replace") for s in segs)


def safe_utf8_text(text: str) -> str:
    return text.encode("utf-8", "replace").decode("utf-8")


def _to_sql_int(v: int):
    """Store signed 64-bit ints natively and out-of-range ints as lossless BLOBs (immune to SQLite float coercion)."""
    if SQLITE_I64_MIN <= v <= SQLITE_I64_MAX:
        return v
    return b"I:" + str(v).encode("ascii")


def _from_sql_int(v) -> int:
    if isinstance(v, int):
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        raw = bytes(v)
        check(raw.startswith(b"I:"), f"Malformed encoded SQLite integer blob: {raw!r}")
        return int(raw[2:].decode("ascii"))
    return int(v)


def _excluded_db_paths(db_path: Path) -> set:
    base = db_path.resolve()
    base_str = str(base)
    return {
        os.fsencode(p)
        for p in (base_str, base_str + "-wal", base_str + "-shm", base_str + "-journal")
    }


def parse_digest_or_uri(target: str, core):
    """Return (scope_or_None, digest_32b, uri_scopes_dict)."""
    if target.lower().startswith("arbiv:"):
        try:
            parsed = core.parse_uri(target)
        except core.ArbivLimitError as exc:
            raise IndexLimitError(str(exc)) from exc
        except core.ArbivError as exc:
            raise IndexCliError(str(exc)) from exc
        scope, digest = parsed["primary"]
        return scope, digest, parsed["scopes"]
    s = target.strip()
    if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
        return None, bytes.fromhex(s.lower()), {}
    if len(s) == 52 and s == s.lower():
        try:
            digest = base64.b32decode((s + "====").upper(), casefold=False)
        except Exception as exc:
            raise IndexCliError(f"Invalid base32 digest: {target!r}") from exc
        check(
            len(digest) == 32 and base64.b32encode(digest).decode("ascii").rstrip("=").lower() == s,
            f"Non-canonical base32 digest: {target!r}",
        )
        return None, digest, {}
    raise IndexCliError(f"Expected 64-hex digest, 52-char base32 digest, or arbiv:? URI, got {target!r}")


def _classify_manifest_target(target: str, core):
    """Resolve target precedence: 1) arbiv:? URI, 2) canonical digest, 3) filesystem path."""
    if target.lower().startswith("arbiv:"):
        scope, digest, _ = parse_digest_or_uri(target, core)
        check(scope == 1, f"Target URI must have Scope 1 manifest_id as primary target (got scope {scope})")
        return "digest", digest
    has_sep = ("/" in target) or ("\\" in target) or (os.altsep is not None and os.altsep in target)
    if not has_sep:
        s = target.strip()
        if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
            return "digest", bytes.fromhex(s.lower())
        if len(s) == 52 and s == s.lower() and all(c in "abcdefghijklmnopqrstuvwxyz234567" for c in s):
            try:
                digest = base64.b32decode((s + "====").upper(), casefold=False)
            except Exception:
                digest = None
            if digest is not None and len(digest) == 32 and base64.b32encode(digest).decode("ascii").rstrip("=").lower() == s:
                return "digest", digest
    return "path", Path(target)


# --- SQLite Database Layer ---

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_roots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root_path_blob BLOB UNIQUE NOT NULL,
    root_path_disp TEXT NOT NULL,
    last_scanned_ns INTEGER NOT NULL,
    scan_state TEXT NOT NULL,
    skip_symlinks INTEGER NOT NULL,
    skipped_symlinks INTEGER NOT NULL,
    error_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS local_files (
    root_id INTEGER NOT NULL REFERENCES scan_roots(id) ON DELETE CASCADE,
    rel_path_blob BLOB NOT NULL,
    rel_path_disp TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    file_root BLOB NOT NULL,
    PRIMARY KEY (root_id, rel_path_blob)
);
CREATE INDEX IF NOT EXISTS idx_local_files_froot ON local_files(file_root, size, root_id);

CREATE TABLE IF NOT EXISTS scan_staging (
    root_id INTEGER NOT NULL REFERENCES scan_roots(id) ON DELETE CASCADE,
    rel_path_blob BLOB NOT NULL,
    rel_path_disp TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    file_root BLOB NOT NULL,
    PRIMARY KEY (root_id, rel_path_blob)
);

CREATE TABLE IF NOT EXISTS local_dirs (
    root_id INTEGER NOT NULL REFERENCES scan_roots(id) ON DELETE CASCADE,
    rel_path_blob BLOB NOT NULL,
    rel_path_disp TEXT NOT NULL,
    dir_root BLOB NOT NULL,
    child_count INTEGER NOT NULL,
    PRIMARY KEY (root_id, rel_path_blob)
);
CREATE INDEX IF NOT EXISTS idx_local_dirs_droot ON local_dirs(dir_root);

CREATE TABLE IF NOT EXISTS manifests (
    manifest_id BLOB PRIMARY KEY,
    mode TEXT NOT NULL,
    name TEXT,
    struct_root BLOB NOT NULL,
    content_root BLOB,
    log_root BLOB,
    body_root BLOB NOT NULL,
    manifest_bytes BLOB NOT NULL,
    manifest_bytes_len INTEGER NOT NULL,
    source_hint TEXT,
    imported_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_manifests_struct ON manifests(struct_root);
CREATE INDEX IF NOT EXISTS idx_manifests_content ON manifests(content_root);
CREATE INDEX IF NOT EXISTS idx_manifests_log ON manifests(log_root);
CREATE INDEX IF NOT EXISTS idx_manifests_body ON manifests(body_root);

CREATE TABLE IF NOT EXISTS manifest_files (
    manifest_id BLOB NOT NULL REFERENCES manifests(manifest_id) ON DELETE CASCADE,
    rel_path_blob BLOB NOT NULL,
    rel_path_disp TEXT NOT NULL,
    file_root BLOB NOT NULL,
    length INTEGER NOT NULL,
    PRIMARY KEY (manifest_id, rel_path_blob)
);
CREATE INDEX IF NOT EXISTS idx_mfiles_froot ON manifest_files(file_root, length, manifest_id);

CREATE TABLE IF NOT EXISTS manifest_dirs (
    manifest_id BLOB NOT NULL REFERENCES manifests(manifest_id) ON DELETE CASCADE,
    rel_path_blob BLOB NOT NULL,
    rel_path_disp TEXT NOT NULL,
    dir_root BLOB NOT NULL,
    is_empty INTEGER NOT NULL,
    PRIMARY KEY (manifest_id, rel_path_blob)
);
CREATE INDEX IF NOT EXISTS idx_mdirs_droot ON manifest_dirs(dir_root);

CREATE TABLE IF NOT EXISTS manifest_mounts (
    parent_id BLOB NOT NULL REFERENCES manifests(manifest_id) ON DELETE CASCADE,
    rel_path_blob BLOB NOT NULL,
    rel_path_disp TEXT NOT NULL,
    child_id BLOB NOT NULL,
    child_struct_root BLOB NOT NULL,
    PRIMARY KEY (parent_id, rel_path_blob)
);
CREATE INDEX IF NOT EXISTS idx_mmounts_child ON manifest_mounts(child_id);
CREATE INDEX IF NOT EXISTS idx_mmounts_sr ON manifest_mounts(child_struct_root);
"""


def open_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    if row is None:
        conn.execute("INSERT INTO meta(key, value) VALUES('schema_version', ?)", (str(SCHEMA_VERSION),))
        conn.commit()
    else:
        check(
            row["value"] == str(SCHEMA_VERSION),
            f"Unsupported index schema version {row['value']!r} (expected {SCHEMA_VERSION}; remove old DB to recreate)",
        )
    return conn


@contextlib.contextmanager
def _read_transaction(conn: sqlite3.Connection):
    """Hold one consistent SQLite WAL read snapshot across multi-query reads."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN DEFERRED")
    try:
        yield
    finally:
        if conn.in_transaction:
            conn.rollback()


# --- Scanning, Export & Manifest Import ---

def _format_bytes(n: int) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    val = float(n)
    for unit in units[:-1]:
        if val < 1024.0:
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} {units[-1]}"


def _format_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def _short_label(text: str, max_len: int = 60) -> str:
    if len(text) <= max_len:
        return text
    return "..." + text[-(max_len - 3):]


def _hash_file_streaming(core, path: Path, on_bytes=None):
    acc = core.FileBlockDigestAccumulator(cache_layer=None)
    total_len = 0
    with path.open("rb", buffering=1024 * 1024) as f:
        while True:
            chunk = f.read(core.B)
            if not chunk:
                break
            clen = len(chunk)
            total_len += clen
            acc.push(core.H(chunk))
            if on_bytes is not None:
                on_bytes(clen)
    return acc.finish(total_len)


def scan_directory(
    conn: sqlite3.Connection,
    core,
    directory: Path,
    db_path: Path = None,
    skip_symlinks: bool = False,
    rehash: bool = False,
    progress_interval: float = 0.0,
    ignore_errors: bool = False,
) -> dict:
    try:
        st_root = os.lstat(directory)
    except OSError as exc:
        raise IndexCliError(f"Cannot access scan directory {directory}: {exc}") from exc
    check(not core._is_linklike_stat(st_root), f"Scan root must not be a symlink or reparse point: {directory}")
    check(stat.S_ISDIR(st_root.st_mode), f"Not a directory: {directory}")

    root_dir = directory.resolve()
    root_blob = os.fsencode(str(root_dir))
    root_disp = safe_utf8_text(str(root_dir))
    excluded_paths = _excluded_db_paths(db_path) if db_path is not None else set()

    existing_root = conn.execute(
        "SELECT id FROM scan_roots WHERE root_path_blob = ?",
        (root_blob,),
    ).fetchone()
    root_id = existing_root["id"] if existing_root is not None else None
    cached_files = {}
    cached_dirs = {}
    staged_files = {}
    if root_id is not None:
        for r in conn.execute(
            "SELECT rel_path_blob, size, mtime_ns, file_root FROM local_files WHERE root_id = ?",
            (root_id,),
        ):
            cached_files[bytes(r["rel_path_blob"])] = (
                _from_sql_int(r["size"]),
                _from_sql_int(r["mtime_ns"]),
                bytes(r["file_root"]),
            )
        for r in conn.execute(
            "SELECT rel_path_blob, rel_path_disp, dir_root, child_count FROM local_dirs WHERE root_id = ?",
            (root_id,),
        ):
            cached_dirs[bytes(r["rel_path_blob"])] = (
                r["rel_path_disp"],
                bytes(r["dir_root"]),
                r["child_count"],
            )
        for r in conn.execute(
            "SELECT rel_path_blob, size, mtime_ns, file_root FROM scan_staging WHERE root_id = ?",
            (root_id,),
        ):
            staged_files[bytes(r["rel_path_blob"])] = (
                _from_sql_int(r["size"]),
                _from_sql_int(r["mtime_ns"]),
                bytes(r["file_root"]),
            )

    sorted_cached_files = sorted(cached_files.keys())
    sorted_cached_dirs = sorted(cached_dirs.keys())

    seen_files = set()
    staged_reused = set()
    newly_staged = set()
    retained_file_blobs = set()
    retained_dir_rows = {}
    pending_upserts = []
    scanned_dirs = []
    stats = {
        "hashed": 0, "reused": 0, "changed": 0, "skipped_symlinks": 0,
        "excluded_db_files": 0, "errors": 0, "total_bytes": 0, "hashed_bytes": 0,
        "retained_unobserved": 0, "retained_bytes": 0,
    }

    start_t = time.monotonic()
    last_t = start_t
    last_flush_t = start_t
    pending_check_bytes = 0
    cur_item = "."

    def _retain_unobserved_subtree(pfx_blob: bytes, expected_kind=None):
        """Preserve previously known cached holdings under a temporarily unreadable path.

        Respects any observed filesystem entry kind (expected_kind) and recomputes
        retained directory roots bottom-up from the retained cached rows so finalized
        local_dirs always match local_files even after an earlier interrupted scan.
        """
        if expected_kind in (None, core.DIR_KIND_FILE) and pfx_blob in cached_files:
            if pfx_blob not in retained_file_blobs:
                retained_file_blobs.add(pfx_blob)
                stats["retained_unobserved"] += 1
                stats["retained_bytes"] += cached_files[pfx_blob][0]
            return core.DIR_KIND_FILE, cached_files[pfx_blob][2]
        if expected_kind in (None, core.DIR_KIND_DIR) and pfx_blob in cached_dirs:
            lo = pfx_blob + b"\x00"
            hi = pfx_blob + b"\x01"
            f_lo = bisect.bisect_left(sorted_cached_files, lo)
            f_hi = bisect.bisect_left(sorted_cached_files, hi)
            sub_files = sorted_cached_files[f_lo:f_hi]
            d_lo = bisect.bisect_left(sorted_cached_dirs, lo)
            d_hi = bisect.bisect_left(sorted_cached_dirs, hi)
            sub_dirs = [pfx_blob] + sorted_cached_dirs[d_lo:d_hi]

            root_segs = decode_rel_blob(pfx_blob)
            dirs_by_segs = {decode_rel_blob(db): db for db in sub_dirs}
            child_files_map = defaultdict(list)
            child_dirs_map = defaultdict(set)
            for rb in sub_files:
                if rb not in retained_file_blobs:
                    retained_file_blobs.add(rb)
                    stats["retained_unobserved"] += 1
                    stats["retained_bytes"] += cached_files[rb][0]
                fsegs = decode_rel_blob(rb)
                for k in range(len(root_segs), len(fsegs)):
                    p_s = fsegs[:k]
                    if p_s not in dirs_by_segs:
                        dirs_by_segs[p_s] = encode_rel_blob(p_s)
                child_files_map[fsegs[:-1]].append(cached_files[rb][2])
            for dsegs in list(dirs_by_segs.keys()):
                if dsegs != root_segs:
                    for k in range(len(root_segs), len(dsegs)):
                        p_s = dsegs[:k]
                        if p_s not in dirs_by_segs:
                            dirs_by_segs[p_s] = encode_rel_blob(p_s)
                    child_dirs_map[dsegs[:-1]].add(dsegs)
            memo = {}
            for dsegs in sorted(dirs_by_segs.keys(), key=len, reverse=True):
                descs = {(core.DIR_KIND_DIR, memo[sd]) for sd in child_dirs_map[dsegs]}
                descs.update((core.DIR_KIND_FILE, fr) for fr in child_files_map[dsegs])
                ordered = sorted(descs)
                dr = core.compute_dir_root_from_descs(ordered)
                memo[dsegs] = dr
                db = dirs_by_segs[dsegs]
                retained_dir_rows[db] = (db, display_rel_path(dsegs), dr, len(ordered))
            return core.DIR_KIND_DIR, memo[root_segs]
        return None

    def ensure_root_in_progress() -> int:
        nonlocal root_id
        if root_id is None:
            cur = conn.execute(
                "INSERT INTO scan_roots(root_path_blob, root_path_disp, last_scanned_ns, scan_state, "
                "skip_symlinks, skipped_symlinks, error_count) VALUES(?, ?, ?, 'in_progress', ?, 0, 0)",
                (root_blob, root_disp, 0, int(skip_symlinks)),
            )
            root_id = cur.lastrowid
        else:
            conn.execute("UPDATE scan_roots SET scan_state = 'in_progress' WHERE id = ?", (root_id,))
        return root_id

    def flush_pending():
        nonlocal last_flush_t
        if not pending_upserts:
            return
        with conn:
            rid = ensure_root_in_progress()
            conn.executemany(
                "INSERT OR REPLACE INTO scan_staging(root_id, rel_path_blob, rel_path_disp, size, mtime_ns, file_root) "
                "VALUES(?, ?, ?, ?, ?, ?)",
                [(rid, rb, rd, sz, mt, fr) for rb, rd, sz, mt, fr in pending_upserts],
            )
        for rb, _, _, _, _ in pending_upserts:
            newly_staged.add(rb)
        pending_upserts.clear()
        last_flush_t = time.monotonic()

    def report_progress(force: bool = False):
        nonlocal last_t
        if progress_interval <= 0:
            return
        now = time.monotonic()
        if not force and (now - last_t) < progress_interval:
            return
        elapsed = max(now - start_t, 1e-6)
        rate_mib = (stats["hashed_bytes"] / (1024.0 * 1024.0)) / elapsed
        err_note = f" errors={stats['errors']}" if stats["errors"] else ""
        label = _short_label(core.sanitize_terminal(cur_item))
        print(
            f"[{_format_duration(elapsed)}] files={len(seen_files)} "
            f"(hashed={stats['hashed']}, cached={stats['reused']}{err_note}) "
            f"dirs={len(scanned_dirs)} total={_format_bytes(stats['total_bytes'])} "
            f"hashed={_format_bytes(stats['hashed_bytes'])} ({rate_mib:.1f} MiB/s) "
            f"cur={label}",
            file=sys.stderr,
            flush=True,
        )
        last_t = now

    def on_hash_bytes(n: int):
        nonlocal pending_check_bytes
        stats["hashed_bytes"] += n
        pending_check_bytes += n
        if progress_interval > 0 and pending_check_bytes >= 1024 * 1024:
            pending_check_bytes = 0
            report_progress()

    def walk(cur: Path, rel_segs: tuple):
        nonlocal cur_item
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: os.fsencode(e.name))
        except OSError as exc:
            if ignore_errors:
                stats["errors"] += 1
                print(f"skipped unreadable dir: {core.sanitize_terminal(str(cur))} ({exc})", file=sys.stderr)
                if rel_segs:
                    retained = _retain_unobserved_subtree(encode_rel_blob(rel_segs), expected_kind=core.DIR_KIND_DIR)
                    if retained is not None and retained[0] == core.DIR_KIND_DIR:
                        return retained[1]
                return None
            raise IndexCliError(f"Cannot scan directory {cur}: {exc}") from exc

        descs = set()
        for de in entries:
            seg = os.fsencode(de.name)
            check(b"\x00" not in seg and b"/" not in seg, f"Unsupported filename bytes: {seg!r}")
            sub_segs = rel_segs + (seg,)
            if excluded_paths and os.fsencode(de.path) in excluded_paths:
                stats["excluded_db_files"] += 1
                print(
                    f"excluded active index db/sidecar: {core.sanitize_terminal(display_rel_path(sub_segs))}",
                    file=sys.stderr,
                )
                continue
            try:
                st = de.stat(follow_symlinks=False)
            except OSError as exc:
                if ignore_errors:
                    stats["errors"] += 1
                    print(f"skipped unreadable entry: {core.sanitize_terminal(de.path)} ({exc})", file=sys.stderr)
                    retained = _retain_unobserved_subtree(encode_rel_blob(sub_segs), expected_kind=None)
                    if retained is not None:
                        descs.add(retained)
                    continue
                raise IndexCliError(f"Cannot stat {de.path}: {exc}") from exc
            if core._is_linklike_stat(st):
                if skip_symlinks:
                    stats["skipped_symlinks"] += 1
                    print(
                        f"skipped symlink/junction: {core.sanitize_terminal(display_rel_path(sub_segs))}",
                        file=sys.stderr,
                    )
                    continue
                raise IndexCliError(
                    f"Symlink or reparse point encountered: {de.path} (pass --skip-symlinks to omit)"
                )
            if stat.S_ISDIR(st.st_mode):
                sub_dr = walk(Path(de.path), sub_segs)
                if sub_dr is not None:
                    descs.add((core.DIR_KIND_DIR, sub_dr))
            elif stat.S_ISREG(st.st_mode):
                rel_blob = encode_rel_blob(sub_segs)
                rel_disp = display_rel_path(sub_segs)
                cur_item = rel_disp
                size, mtime_ns = st.st_size, st.st_mtime_ns
                prev_staged = staged_files.get(rel_blob)
                prev = cached_files.get(rel_blob)
                if not rehash and prev_staged is not None and prev_staged[0] == size and prev_staged[1] == mtime_ns:
                    fr = prev_staged[2]
                    staged_reused.add(rel_blob)
                    stats["reused"] += 1
                elif not rehash and prev is not None and prev[0] == size and prev[1] == mtime_ns:
                    fr = prev[2]
                    stats["reused"] += 1
                else:
                    try:
                        ln, _, fr, _, _ = _hash_file_streaming(
                            core, Path(de.path), on_bytes=(on_hash_bytes if progress_interval > 0 else None),
                        )
                    except OSError as exc:
                        if ignore_errors:
                            stats["errors"] += 1
                            print(f"skipped unreadable file: {core.sanitize_terminal(de.path)} ({exc})", file=sys.stderr)
                            retained = _retain_unobserved_subtree(rel_blob, expected_kind=core.DIR_KIND_FILE)
                            if retained is not None:
                                descs.add(retained)
                            continue
                        raise IndexCliError(f"Cannot read {de.path}: {exc}") from exc
                    size = ln
                    stats["hashed"] += 1
                    if prev is not None and prev[2] != fr:
                        stats["changed"] += 1
                    pending_upserts.append((rel_blob, rel_disp, _to_sql_int(size), _to_sql_int(mtime_ns), fr))
                    if len(pending_upserts) >= CHECKPOINT_BATCH or (time.monotonic() - last_flush_t) >= 60.0:
                        flush_pending()
                stats["total_bytes"] += size
                seen_files.add(rel_blob)
                descs.add((core.DIR_KIND_FILE, fr))
                report_progress()
            else:
                if ignore_errors:
                    stats["errors"] += 1
                    print(f"skipped special entry: {core.sanitize_terminal(de.path)}", file=sys.stderr)
                    continue
                raise IndexCliError(f"Unsupported special filesystem entry: {de.path}")

        unique_descs = sorted(descs)
        dr = core.compute_dir_root_from_descs(unique_descs)
        scanned_dirs.append((encode_rel_blob(rel_segs), display_rel_path(rel_segs), dr, len(unique_descs)))
        report_progress()
        return dr

    root_struct = walk(root_dir, ())
    check(root_struct is not None, f"Scan root directory could not be read: {root_dir}")
    report_progress(force=True)
    if progress_interval > 0:
        print(f"Committing {len(seen_files)} files and {len(scanned_dirs)} dirs to SQLite...", file=sys.stderr, flush=True)

    now_ns = time.time_ns()
    stale_blobs = [rb for rb in cached_files if rb not in seen_files and rb not in retained_file_blobs]
    all_dir_rows = list(scanned_dirs) + [row for db, row in retained_dir_rows.items()]
    total_file_count = len(seen_files) + len(retained_file_blobs)
    pruned_files = len(stale_blobs)
    final_state = "partial_errors" if stats["errors"] > 0 else "complete"
    keep_staged = staged_reused | newly_staged
    drop_staged = [rb for rb in staged_files if rb not in keep_staged]

    with conn:
        rid = ensure_root_in_progress()
        for off in range(0, len(drop_staged), 500):
            batch = drop_staged[off:off + 500]
            placeholders = ",".join("?" for _ in batch)
            conn.execute(
                f"DELETE FROM scan_staging WHERE root_id = ? AND rel_path_blob IN ({placeholders})",
                [rid, *batch],
            )
        if keep_staged:
            conn.execute(
                "INSERT OR REPLACE INTO local_files(root_id, rel_path_blob, rel_path_disp, size, mtime_ns, file_root) "
                "SELECT root_id, rel_path_blob, rel_path_disp, size, mtime_ns, file_root "
                "FROM scan_staging WHERE root_id = ?",
                (rid,),
            )
        conn.execute("DELETE FROM scan_staging WHERE root_id = ?", (rid,))
        if pending_upserts:
            conn.executemany(
                "INSERT OR REPLACE INTO local_files(root_id, rel_path_blob, rel_path_disp, size, mtime_ns, file_root) "
                "VALUES(?, ?, ?, ?, ?, ?)",
                [(rid, rb, rd, sz, mt, fr) for rb, rd, sz, mt, fr in pending_upserts],
            )
            pending_upserts.clear()
        for off in range(0, len(stale_blobs), 500):
            batch = stale_blobs[off:off + 500]
            placeholders = ",".join("?" for _ in batch)
            conn.execute(
                f"DELETE FROM local_files WHERE root_id = ? AND rel_path_blob IN ({placeholders})",
                [rid, *batch],
            )
        conn.execute("DELETE FROM local_dirs WHERE root_id = ?", (rid,))
        conn.execute(
            "UPDATE scan_roots SET root_path_disp = ?, last_scanned_ns = ?, scan_state = ?, "
            "skip_symlinks = ?, skipped_symlinks = ?, error_count = ? WHERE id = ?",
            (
                root_disp,
                _to_sql_int(now_ns),
                final_state,
                int(skip_symlinks),
                stats["skipped_symlinks"],
                stats["errors"],
                rid,
            ),
        )
        conn.executemany(
            "INSERT INTO local_dirs(root_id, rel_path_blob, rel_path_disp, dir_root, child_count) "
            "VALUES(?, ?, ?, ?, ?)",
            [(rid, rb, rd, dr, cc) for rb, rd, dr, cc in all_dir_rows],
        )

    observed_bytes = stats["total_bytes"]
    return {
        "root_path": root_disp,
        "scan_state": final_state,
        "struct_root": root_struct.hex(),
        "files": total_file_count,
        "observed_files": len(seen_files),
        "dirs": len(all_dir_rows),
        "hashed": stats["hashed"],
        "reused": stats["reused"],
        "changed": stats["changed"],
        "pruned_files": pruned_files,
        "retained_unobserved": stats["retained_unobserved"],
        "retained_bytes": stats["retained_bytes"],
        "observed_bytes": observed_bytes,
        "skipped_symlinks": stats["skipped_symlinks"],
        "excluded_db_files": stats["excluded_db_files"],
        "errors": stats["errors"],
        "total_bytes": observed_bytes + stats["retained_bytes"],
    }


def _store_manifest_info(
    conn: sqlite3.Connection, core, minfo: dict, raw_bytes: bytes, source_hint: str, now_ns: int,
) -> bool:
    mid = minfo["manifest_id"]
    exists = conn.execute("SELECT 1 FROM manifests WHERE manifest_id = ?", (mid,)).fetchone()
    if exists is not None:
        conn.execute(
            "UPDATE manifests SET source_hint = COALESCE(source_hint, ?) WHERE manifest_id = ?",
            (source_hint, mid),
        )
        return False

    m = minfo["manifest"]
    conn.execute(
        "INSERT INTO manifests(manifest_id, mode, name, struct_root, content_root, log_root, "
        "body_root, manifest_bytes, manifest_bytes_len, source_hint, imported_ns) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            mid,
            m["mode"],
            m.get("name"),
            m["struct_root"],
            m.get("content_root"),
            m.get("log_root"),
            minfo["body_root"],
            raw_bytes,
            len(raw_bytes),
            source_hint,
            _to_sql_int(now_ns),
        ),
    )
    conn.executemany(
        "INSERT INTO manifest_files(manifest_id, rel_path_blob, rel_path_disp, file_root, length) "
        "VALUES(?, ?, ?, ?, ?)",
        [
            (mid, encode_rel_blob(fe["path"]), display_rel_path(fe["path"]), fe["file_root"], _to_sql_int(fe["length"]))
            for fe in minfo["live_files"]
        ],
    )
    empty_set = set(minfo["empty_dirs"])
    conn.executemany(
        "INSERT INTO manifest_dirs(manifest_id, rel_path_blob, rel_path_disp, dir_root, is_empty) "
        "VALUES(?, ?, ?, ?, ?)",
        [
            (
                mid,
                encode_rel_blob(dp),
                display_rel_path(dp),
                dr,
                int(dp in empty_set or dr == core.EMPTY_DIR_ROOT),
            )
            for dp, dr in minfo["dir_roots"].items()
        ],
    )
    conn.executemany(
        "INSERT INTO manifest_mounts(parent_id, rel_path_blob, rel_path_disp, child_id, child_struct_root) "
        "VALUES(?, ?, ?, ?, ?)",
        [
            (mid, encode_rel_blob(mt["path"]), display_rel_path(mt["path"]), mt["manifest_id"], mt["struct_root"])
            for mt in minfo["mounts"]
        ],
    )
    return True


def import_arbiv_file(conn: sqlite3.Connection, core, arbiv_path: Path) -> dict:
    try:
        wrapper, raw, info, bundled = core.load_arbiv_file(arbiv_path)
        store = dict(bundled)
        store[info["manifest_id"]] = info
        resolved, _ = core.resolve_graph(info, store)
    except core.ArbivLimitError as exc:
        raise IndexLimitError(f"Core resource limit reached for {arbiv_path}: {exc}") from exc
    except core.ArbivError as exc:
        raise IndexCliError(f"Invalid .arbiv file {arbiv_path}: {exc}") from exc

    now_ns = time.time_ns()
    src_hint = safe_utf8_text(str(arbiv_path.resolve()))
    raw_bundled = wrapper.get("manifests", {}) if isinstance(wrapper.get("manifests"), dict) else {}

    inserted = 0
    with conn:
        if _store_manifest_info(conn, core, info, raw, src_hint, now_ns):
            inserted += 1
        for cmid, cinfo in bundled.items():
            cbytes = raw_bundled.get(cmid)
            check(isinstance(cbytes, bytes), f"Missing canonical manifest_bytes for bundled child {cmid.hex()}")
            if _store_manifest_info(conn, core, cinfo, cbytes, src_hint, now_ns):
                inserted += 1

    return {
        "manifest_id": info["manifest_id"].hex(),
        "name": info["manifest"].get("name"),
        "mode": info["manifest"]["mode"],
        "struct_root": info["manifest"]["struct_root"].hex(),
        "bundled_children": len(bundled),
        "newly_imported": inserted,
        "bundled_graph_resolved": resolved,
    }


def export_cached_dir(
    conn: sqlite3.Connection,
    core,
    directory: Path,
    out_path: Path,
    db_path: Path = None,
    mode: str = "set",
    name: str = None,
    include_content_root: bool = False,
    allow_partial: bool = False,
    force: bool = False,
) -> dict:
    """Materialize a previously scanned root or subdirectory from SQLite into a canonical .arbiv file."""
    target = directory.resolve()
    if db_path is not None:
        check(
            os.fsencode(str(out_path.resolve())) not in _excluded_db_paths(db_path),
            f"Output path must not overwrite index database: {out_path}",
        )

    with _read_transaction(conn):
        roots = conn.execute(
            "SELECT id, root_path_blob, root_path_disp, scan_state, skipped_symlinks, error_count FROM scan_roots"
        ).fetchall()
        best = None  # (depth, row, prefix_segs)
        for r in roots:
            rpath = Path(os.fsdecode(bytes(r["root_path_blob"])))
            if target == rpath:
                cand = (len(rpath.parts), r, ())
            else:
                try:
                    rel = target.relative_to(rpath)
                except ValueError:
                    continue
                cand = (len(rpath.parts), r, tuple(os.fsencode(p) for p in rel.parts))
            if best is None or cand[0] > best[0]:
                best = cand
        check(best is not None, f"Directory is not inside any scanned root in the index: {target}")

        _, root_row, prefix_segs = best
        root_id = root_row["id"]
        check(
            root_row["scan_state"] != "in_progress",
            f"Scan for {root_row['root_path_disp']} was interrupted ('in_progress'); finish scanning before exporting",
        )
        check(
            root_row["scan_state"] != "partial_errors" or allow_partial,
            f"Scan for {root_row['root_path_disp']} recorded {root_row['error_count']} error(s) ('partial_errors'); "
            "rescan cleanly or pass --allow-partial to export the partial/cached observation",
        )

        prefix_blob = encode_rel_blob(prefix_segs)
        dir_row = conn.execute(
            "SELECT dir_root FROM local_dirs WHERE root_id = ? AND rel_path_blob = ?",
            (root_id, prefix_blob),
        ).fetchone()
        check(dir_row is not None, f"Directory not found in cached index (rescan needed?): {target}")
        expected_dr = bytes(dir_row["dir_root"])

        n_prefix = len(prefix_segs)
        if n_prefix == 0:
            file_rows = conn.execute(
                "SELECT rel_path_blob, size, file_root FROM local_files WHERE root_id = ?",
                (root_id,),
            ).fetchall()
            empty_rows = conn.execute(
                "SELECT rel_path_blob FROM local_dirs WHERE root_id = ? AND child_count = 0 AND rel_path_blob != X''",
                (root_id,),
            ).fetchall()
        else:
            lo = prefix_blob + b"\x00"
            hi = prefix_blob + b"\x01"
            file_rows = conn.execute(
                "SELECT rel_path_blob, size, file_root FROM local_files "
                "WHERE root_id = ? AND rel_path_blob >= ? AND rel_path_blob < ?",
                (root_id, lo, hi),
            ).fetchall()
            empty_rows = conn.execute(
                "SELECT rel_path_blob FROM local_dirs "
                "WHERE root_id = ? AND child_count = 0 AND rel_path_blob >= ? AND rel_path_blob < ?",
                (root_id, lo, hi),
            ).fetchall()

    live_files = []
    for r in file_rows:
        sub_segs = list(decode_rel_blob(bytes(r["rel_path_blob"]))[n_prefix:])
        live_files.append({"path": sub_segs, "length": _from_sql_int(r["size"]), "file_root": bytes(r["file_root"])})
    live_files.sort(key=lambda f: f["path"])
    if mode == "log":
        for idx, fe in enumerate(live_files):
            fe["slot"] = idx

    empty_dirs = sorted(
        list(decode_rel_blob(bytes(r["rel_path_blob"]))[n_prefix:])
        for r in empty_rows
    )

    try:
        raw, info = core.build_manifest(
            mode=mode,
            live_files=live_files,
            empty_dirs=empty_dirs,
            name=name,
            include_content_root=include_content_root,
        )
        check(
            info["manifest"]["struct_root"] == expected_dr,
            "Exported struct_root mismatch against cached dir_root (rescan recommended)",
        )
        core.atomic_write(out_path, core.cbor_encode({"manifest": raw}), overwrite=force)
    except core.ArbivLimitError as exc:
        raise IndexLimitError(f"Core resource limit reached during export: {exc}") from exc
    except core.ArbivError as exc:
        raise IndexCliError(f"Export failed: {exc}") from exc
    if root_row["error_count"] > 0 or root_row["skipped_symlinks"] > 0:
        print(
            f"note: exported from scan with {root_row['error_count']} error(s) "
            f"and {root_row['skipped_symlinks']} skipped symlink(s) (state={root_row['scan_state']})",
            file=sys.stderr,
        )
    m = info["manifest"]
    return {
        "output": str(out_path),
        "scan_state": root_row["scan_state"],
        "manifest_bytes": len(raw),
        "manifest_id": info["manifest_id"].hex(),
        "struct_root": m["struct_root"].hex(),
        "content_root": m["content_root"].hex() if "content_root" in m else None,
        "log_root": m["log_root"].hex() if "log_root" in m else None,
        "files": len(live_files),
        "empty_dirs": len(empty_dirs),
        "uri": core.format_uri(info),
    }


def forget_manifest(conn: sqlite3.Connection, core, target: str) -> dict:
    """Remove an imported manifest from the SQLite catalog without touching local files."""
    kind, val = _classify_manifest_target(target, core)
    check(kind == "digest", f"forget expects a manifest_id (64-hex / 52-base32) or Scope 1 arbiv:? URI, got {target!r}")
    mid = val
    with conn:
        row = conn.execute(
            "SELECT manifest_id, mode, name FROM manifests WHERE manifest_id = ?",
            (mid,),
        ).fetchone()
        check(row is not None, f"Manifest {mid.hex()} not found in index database")
        refs = conn.execute(
            "SELECT COUNT(DISTINCT parent_id) FROM manifest_mounts WHERE child_id = ? AND parent_id != ?",
            (mid, mid),
        ).fetchone()[0]
        conn.execute("DELETE FROM manifests WHERE manifest_id = ?", (mid,))
    return {
        "manifest_id": mid.hex(),
        "mode": row["mode"],
        "name": row["name"],
        "referencing_parents": refs,
    }


def bundle_manifest(
    conn: sqlite3.Connection,
    core,
    target: str,
    out_path: Path,
    db_path: Path = None,
    force: bool = False,
) -> dict:
    """Re-bundle an imported canonical manifest and available reachable children into a fresh .arbiv wrapper."""
    kind, val = _classify_manifest_target(target, core)
    check(kind == "digest", f"bundle expects a manifest_id (64-hex / 52-base32) or Scope 1 arbiv:? URI, got {target!r}")
    root_mid = val
    if db_path is not None:
        check(
            os.fsencode(str(out_path.resolve())) not in _excluded_db_paths(db_path),
            f"Output path must not overwrite index database: {out_path}",
        )

    with _read_transaction(conn):
        row = conn.execute("SELECT manifest_bytes FROM manifests WHERE manifest_id = ?", (root_mid,)).fetchone()
        check(row is not None, f"Manifest {root_mid.hex()} not found in index database")
        root_raw = bytes(row["manifest_bytes"])
        try:
            root_info = core.validate_manifest_local(root_raw)
        except core.ArbivLimitError as exc:
            raise IndexLimitError(f"Core resource limit reached validating {root_mid.hex()}: {exc}") from exc
        except core.ArbivError as exc:
            raise IndexCliError(f"Stored manifest {root_mid.hex()} failed Core local validation: {exc}") from exc
        check(root_info["manifest_id"] == root_mid, f"Stored manifest_id mismatch for {root_mid.hex()}")

        raw_store = {root_mid: root_raw}
        info_store = {root_mid: root_info}
        missing_manifests = []
        queue = [root_info]
        visited = {root_mid}
        while queue:
            cur = queue.pop()
            for mt in cur["mounts"]:
                cmid = mt["manifest_id"]
                if cmid in visited:
                    continue
                visited.add(cmid)
                crow = conn.execute("SELECT manifest_bytes FROM manifests WHERE manifest_id = ?", (cmid,)).fetchone()
                if crow is None:
                    missing_manifests.append({
                        "parent_id": cur["manifest_id"].hex(),
                        "path": display_rel_path(mt["path"]),
                        "child_id": cmid.hex(),
                    })
                    continue
                craw = bytes(crow["manifest_bytes"])
                try:
                    cinfo = core.validate_manifest_local(craw)
                except core.ArbivLimitError as exc:
                    raise IndexLimitError(f"Core resource limit reached validating child {cmid.hex()}: {exc}") from exc
                except core.ArbivError as exc:
                    raise IndexCliError(f"Stored child manifest {cmid.hex()} failed Core local validation: {exc}") from exc
                check(cinfo["manifest_id"] == cmid, f"Stored child manifest_id mismatch for {cmid.hex()}")
                raw_store[cmid] = craw
                info_store[cmid] = cinfo
                queue.append(cinfo)

    try:
        resolved, _ = core.resolve_graph(root_info, info_store)
        wrapper = {"manifest": root_raw}
        bundled_children = {cmid: craw for cmid, craw in raw_store.items() if cmid != root_mid}
        if bundled_children:
            wrapper["manifests"] = bundled_children
        core.atomic_write(out_path, core.cbor_encode(wrapper), overwrite=force)
    except core.ArbivLimitError as exc:
        raise IndexLimitError(f"Core resource limit reached bundling {root_mid.hex()}: {exc}") from exc
    except core.ArbivError as exc:
        raise IndexCliError(f"Bundle failed for {root_mid.hex()}: {exc}") from exc

    return {
        "output": str(out_path),
        "manifest_id": root_mid.hex(),
        "name": root_info["manifest"].get("name"),
        "mode": root_info["manifest"]["mode"],
        "struct_root": root_info["manifest"]["struct_root"].hex(),
        "manifest_bytes": len(root_raw),
        "bundled_children": len(bundled_children),
        "resolved": resolved,
        "missing_manifests": missing_manifests,
        "uri": core.format_uri(root_info),
    }


# --- Reverse Lookup ---

def reverse_find(conn: sqlite3.Connection, core, target: str) -> dict:
    scope, digest, uri_scopes = parse_digest_or_uri(target, core)
    res = {
        "query": target,
        "scope": scope,
        "digest": digest.hex(),
        "provisional": False,
        "partial_observation": False,
        "local_files": [],
        "local_dirs": [],
        "manifests": [],
        "manifest_files": [],
        "manifest_dirs": [],
        "manifest_mounts": [],
    }
    if uri_scopes:
        res["uri_scopes"] = {str(k): v.hex() for k, v in uri_scopes.items()}

    with _read_transaction(conn):
        if scope in (None, 5):
            for r in conn.execute(
                "SELECT sr.root_path_disp, sr.scan_state, lf.rel_path_disp, lf.size "
                "FROM local_files lf JOIN scan_roots sr ON sr.id = lf.root_id "
                "WHERE lf.file_root = ? ORDER BY sr.root_path_disp, lf.rel_path_disp",
                (digest,),
            ):
                is_prov = (r["scan_state"] == "in_progress")
                is_part = (r["scan_state"] == "partial_errors")
                if is_prov:
                    res["provisional"] = True
                if is_part:
                    res["partial_observation"] = True
                res["local_files"].append({
                    "root": r["root_path_disp"],
                    "path": r["rel_path_disp"],
                    "size": _from_sql_int(r["size"]),
                    "scan_state": r["scan_state"],
                    "provisional": is_prov,
                    "partial_observation": is_part,
                })
            for r in conn.execute(
                "SELECT mf.manifest_id, m.name, mf.rel_path_disp, mf.length "
                "FROM manifest_files mf JOIN manifests m ON m.manifest_id = mf.manifest_id "
                "WHERE mf.file_root = ? ORDER BY mf.manifest_id, mf.rel_path_disp",
                (digest,),
            ):
                res["manifest_files"].append({
                    "manifest_id": bytes(r["manifest_id"]).hex(),
                    "manifest_name": r["name"],
                    "path": r["rel_path_disp"],
                    "length": _from_sql_int(r["length"]),
                })

        if scope in (None, 3):
            for r in conn.execute(
                "SELECT sr.root_path_disp, sr.scan_state, ld.rel_path_disp, ld.child_count "
                "FROM local_dirs ld JOIN scan_roots sr ON sr.id = ld.root_id "
                "WHERE ld.dir_root = ? ORDER BY sr.root_path_disp, ld.rel_path_disp",
                (digest,),
            ):
                is_prov = (r["scan_state"] == "in_progress")
                is_part = (r["scan_state"] == "partial_errors")
                if is_prov:
                    res["provisional"] = True
                if is_part:
                    res["partial_observation"] = True
                res["local_dirs"].append({
                    "root": r["root_path_disp"],
                    "path": r["rel_path_disp"],
                    "child_count": r["child_count"],
                    "scan_state": r["scan_state"],
                    "provisional": is_prov,
                    "partial_observation": is_part,
                })
            for r in conn.execute(
                "SELECT md.manifest_id, m.name, md.rel_path_disp, md.is_empty "
                "FROM manifest_dirs md JOIN manifests m ON m.manifest_id = md.manifest_id "
                "WHERE md.dir_root = ? ORDER BY md.manifest_id, md.rel_path_disp",
                (digest,),
            ):
                res["manifest_dirs"].append({
                    "manifest_id": bytes(r["manifest_id"]).hex(),
                    "manifest_name": r["name"],
                    "path": r["rel_path_disp"],
                    "is_empty": bool(r["is_empty"]),
                })
            for r in conn.execute(
                "SELECT mm.parent_id, m.name, mm.rel_path_disp, mm.child_id "
                "FROM manifest_mounts mm JOIN manifests m ON m.manifest_id = mm.parent_id "
                "WHERE mm.child_struct_root = ? ORDER BY mm.parent_id, mm.rel_path_disp",
                (digest,),
            ):
                res["manifest_mounts"].append({
                    "parent_id": bytes(r["parent_id"]).hex(),
                    "parent_name": r["name"],
                    "path": r["rel_path_disp"],
                    "child_id": bytes(r["child_id"]).hex(),
                })

        if scope in (None, 1, 2, 3, 4, 5):
            clauses = []
            params = []
            if scope in (None, 1):
                clauses.append("manifest_id = ?")
                params.append(digest)
            if scope in (None, 2):
                clauses.append("log_root = ?")
                params.append(digest)
            if scope in (None, 3):
                clauses.append("struct_root = ?")
                params.append(digest)
            if scope in (None, 4):
                clauses.append("content_root = ?")
                params.append(digest)
            if scope in (None, 5):
                clauses.append("body_root = ?")
                params.append(digest)
            if clauses:
                q = (
                    "SELECT manifest_id, mode, name, struct_root, content_root, log_root, body_root, source_hint "
                    "FROM manifests WHERE " + " OR ".join(clauses) + " ORDER BY manifest_id"
                )
                for r in conn.execute(q, params):
                    matched_roles = []
                    if bytes(r["manifest_id"]) == digest:
                        matched_roles.append("manifest_id")
                    if r["log_root"] is not None and bytes(r["log_root"]) == digest:
                        matched_roles.append("log_root")
                    if bytes(r["struct_root"]) == digest:
                        matched_roles.append("struct_root")
                    if r["content_root"] is not None and bytes(r["content_root"]) == digest:
                        matched_roles.append("content_root")
                    if bytes(r["body_root"]) == digest:
                        matched_roles.append("body_root")
                    res["manifests"].append({
                        "manifest_id": bytes(r["manifest_id"]).hex(),
                        "mode": r["mode"],
                        "name": r["name"],
                        "matched_as": matched_roles,
                        "source_hint": r["source_hint"],
                    })

    return res


# --- Manifest Graph Expansion with Full Core resolve_graph() Validation ---

def _load_core_info_from_db(conn: sqlite3.Connection, core, mid: bytes):
    row = conn.execute("SELECT manifest_bytes FROM manifests WHERE manifest_id = ?", (mid,)).fetchone()
    if row is None:
        return None
    raw = bytes(row["manifest_bytes"])
    try:
        info = core.validate_manifest_local(raw)
    except core.ArbivLimitError as exc:
        raise IndexLimitError(f"Core resource limit reached validating stored manifest {mid.hex()}: {exc}") from exc
    except core.ArbivError as exc:
        raise IndexCliError(f"Stored manifest {mid.hex()} failed Core local validation: {exc}") from exc
    check(info["manifest_id"] == mid, f"Stored manifest_id mismatch for {mid.hex()}")
    return info


def _expand_validated_root(core, root_info: dict, store: dict) -> dict:
    """Run full Core resolve_graph() and expand a validated manifest graph under Core resource limits."""
    root_mid = root_info["manifest_id"]
    try:
        resolved, _ = core.resolve_graph(root_info, store)
    except core.ArbivLimitError as exc:
        raise IndexLimitError(f"Core resource limit reached resolving {root_mid.hex()}: {exc}") from exc
    except core.ArbivError as exc:
        raise IndexCliError(f"Core graph validation failed for {root_mid.hex()}: {exc}") from exc

    max_depth = getattr(core, "MAX_MOUNT_DEPTH", 64)
    max_mounts = getattr(core, "MAX_EXPANDED_MOUNTS", 100000)
    max_entries = getattr(core, "MAX_MATERIALIZED_ENTRIES", 10000000)

    all_files = []          # (full_segs, file_root, length)
    all_empty_dirs = []     # full_segs
    all_dirs = []           # (full_segs, dir_root)
    unresolved_mounts = []  # (full_segs, child_id, child_struct_root)
    expanded_mounts = 0
    materialized_entries = 0

    def walk(info: dict, prefix: tuple, depth: int):
        nonlocal expanded_mounts, materialized_entries
        if depth > max_depth:
            raise IndexLimitError(f"Mount depth exceeded limit ({max_depth})")
        for fe in info["live_files"]:
            materialized_entries += 1
            if materialized_entries > max_entries:
                raise IndexLimitError(f"Materialized entry limit exceeded ({max_entries})")
            all_files.append((prefix + tuple(fe["path"]), fe["file_root"], fe["length"]))
        for ed in info["empty_dirs"]:
            all_empty_dirs.append(prefix + tuple(ed))
        for dp, dr in info["dir_roots"].items():
            if dp != () or depth == 0:
                materialized_entries += 1
                if materialized_entries > max_entries:
                    raise IndexLimitError(f"Materialized entry limit exceeded ({max_entries})")
            all_dirs.append((prefix + tuple(dp), dr))
        for mt in info["mounts"]:
            expanded_mounts += 1
            if expanded_mounts > max_mounts:
                raise IndexLimitError(f"Expanded mount count exceeded limit ({max_mounts})")
            materialized_entries += 1
            if materialized_entries > max_entries:
                raise IndexLimitError(f"Materialized entry limit exceeded ({max_entries})")
            mpath = prefix + tuple(mt["path"])
            cmid = mt["manifest_id"]
            if cmid not in store:
                unresolved_mounts.append((mpath, cmid, mt["struct_root"]))
                all_dirs.append((mpath, mt["struct_root"]))
            else:
                child = store[cmid]
                if not child["live_files"] and not child["empty_dirs"] and not child["mounts"]:
                    all_empty_dirs.append(mpath)
                walk(child, mpath, depth + 1)

    walk(root_info, (), 0)
    return {
        "manifest_id": root_mid,
        "name": root_info["manifest"].get("name"),
        "mode": root_info["manifest"]["mode"],
        "struct_root": root_info["manifest"]["struct_root"],
        "resolved": resolved,
        "files": all_files,
        "empty_dirs": sorted(set(all_empty_dirs)),
        "dirs": all_dirs,
        "unresolved_mounts": unresolved_mounts,
    }


def expand_target_manifest(conn: sqlite3.Connection, core, target: str) -> dict:
    """Resolve and Core-validate a target .arbiv file or imported manifest_id across all available children."""
    store = {}
    kind, val = _classify_manifest_target(target, core)
    if kind == "path":
        p = val
        try:
            exists_file = p.is_file()
        except OSError as exc:
            raise IndexCliError(f"Invalid target path {target!r}: {exc}") from exc
        check(exists_file, f"Target .arbiv file not found: {p}")
        try:
            _, _, root_info, bundled = core.load_arbiv_file(p)
        except core.ArbivLimitError as exc:
            raise IndexLimitError(f"Core resource limit reached loading {p}: {exc}") from exc
        except core.ArbivError as exc:
            raise IndexCliError(f"Invalid .arbiv file {p}: {exc}") from exc
        root_mid = root_info["manifest_id"]
        store[root_mid] = root_info
        store.update(bundled)
    else:
        root_mid = val
        root_info = _load_core_info_from_db(conn, core, root_mid)
        check(root_info is not None, f"Manifest {root_mid.hex()} not found in index database")
        store[root_mid] = root_info

    # Load any transitive mounted children present in SQLite into store for complete Core validation
    queue = [root_info]
    visited = {root_mid}
    while queue:
        cur = queue.pop()
        for mt in cur["mounts"]:
            cmid = mt["manifest_id"]
            if cmid in visited:
                continue
            visited.add(cmid)
            if cmid not in store:
                cinfo = _load_core_info_from_db(conn, core, cmid)
                if cinfo is not None:
                    store[cmid] = cinfo
            if cmid in store:
                queue.append(store[cmid])
    return _expand_validated_root(core, root_info, store)


def _lookup_local_sources(conn: sqlite3.Connection, file_roots) -> dict:
    """Return {file_root: [{'path', 'size', 'root', 'scan_state'}, ...]} for requested file_roots."""
    found = defaultdict(list)
    root_list = list(file_roots)
    for off in range(0, len(root_list), 500):
        batch = root_list[off:off + 500]
        placeholders = ",".join("?" for _ in batch)
        q = (
            "SELECT lf.file_root, lf.size, sr.root_path_blob, sr.root_path_disp, sr.scan_state, lf.rel_path_blob "
            "FROM local_files lf JOIN scan_roots sr ON sr.id = lf.root_id "
            f"WHERE lf.file_root IN ({placeholders}) "
            "ORDER BY sr.root_path_disp, lf.rel_path_disp"
        )
        for r in conn.execute(q, batch):
            base = Path(os.fsdecode(bytes(r["root_path_blob"])))
            segs = decode_rel_blob(bytes(r["rel_path_blob"]))
            p = base
            for seg in segs:
                p = p / os.fsdecode(seg)
            found[bytes(r["file_root"])].append({
                "path": p,
                "size": _from_sql_int(r["size"]),
                "root": r["root_path_disp"],
                "scan_state": r["scan_state"],
            })
    return found


def _lookup_local_coverage(conn: sqlite3.Connection, file_roots) -> dict:
    """Covering-index lookup returning {file_root: [{'size', 'root', 'scan_state'}, ...]} without touching paths."""
    found = defaultdict(list)
    root_list = list(file_roots)
    for off in range(0, len(root_list), 500):
        batch = root_list[off:off + 500]
        placeholders = ",".join("?" for _ in batch)
        q = (
            "SELECT lf.file_root, lf.size, sr.root_path_disp, sr.scan_state "
            "FROM local_files lf JOIN scan_roots sr ON sr.id = lf.root_id "
            f"WHERE lf.file_root IN ({placeholders})"
        )
        for r in conn.execute(q, batch):
            found[bytes(r["file_root"])].append({
                "size": _from_sql_int(r["size"]),
                "root": r["root_path_disp"],
                "scan_state": r["scan_state"],
            })
    return found


def compute_coverage(conn: sqlite3.Connection, core, target: str) -> dict:
    with _read_transaction(conn):
        exp = expand_target_manifest(conn, core, target)

    unique_nonempty = {}  # file_root -> length
    example_paths = defaultdict(list)
    empty_occ = 0
    nonempty_occ = 0
    for segs, fr, ln in exp["files"]:
        if fr == core.EMPTY_FILE_ROOT:
            empty_occ += 1
        else:
            nonempty_occ += 1
            unique_nonempty[fr] = ln
            if len(example_paths[fr]) < 3:
                example_paths[fr].append(display_rel_path(segs))

    provisional_roots = set()
    partial_roots = set()
    with _read_transaction(conn):
        local_map = _lookup_local_coverage(conn, unique_nonempty.keys())

        have_unique = 0
        have_bytes = 0
        total_bytes = 0
        missing = []
        length_mismatches = []
        compatible_roots = set()
        for fr, ln in sorted(unique_nonempty.items(), key=lambda kv: kv[0]):
            total_bytes += ln
            cands = local_map.get(fr, [])
            compat = [c for c in cands if c["size"] == ln]
            incompat = [c for c in cands if c["size"] != ln]
            if compat:
                compatible_roots.add(fr)
                have_unique += 1
                have_bytes += ln
                for c in compat:
                    if c["scan_state"] == "in_progress":
                        provisional_roots.add(c["root"])
                    elif c["scan_state"] == "partial_errors":
                        partial_roots.add(c["root"])
            else:
                missing.append({
                    "file_root": fr.hex(),
                    "length": ln,
                    "paths": example_paths[fr],
                })
            if incompat:
                length_mismatches.append({
                    "file_root": fr.hex(),
                    "declared_length": ln,
                    "observed_sizes": sorted({c["size"] for c in incompat}),
                    "paths": example_paths[fr],
                    "has_compatible_copy": bool(compat),
                })

        have_occ = sum(
            1 for _, fr, _ in exp["files"] if fr != core.EMPTY_FILE_ROOT and fr in compatible_roots
        )

        target_d_roots = {}
        for segs, dr in exp["dirs"]:
            if dr != core.EMPTY_DIR_ROOT:
                target_d_roots.setdefault(dr, []).append(display_rel_path(segs))
        matched_dirs = []
        dr_list = list(target_d_roots.keys())
        for off in range(0, len(dr_list), 500):
            batch = dr_list[off:off + 500]
            placeholders = ",".join("?" for _ in batch)
            q = (
                "SELECT ld.dir_root, sr.root_path_disp, sr.scan_state, ld.rel_path_disp "
                "FROM local_dirs ld JOIN scan_roots sr ON sr.id = ld.root_id "
                f"WHERE ld.dir_root IN ({placeholders}) "
                "ORDER BY sr.root_path_disp, ld.rel_path_disp"
            )
            for r in conn.execute(q, batch):
                dr = bytes(r["dir_root"])
                if r["scan_state"] == "in_progress":
                    provisional_roots.add(r["root_path_disp"])
                elif r["scan_state"] == "partial_errors":
                    partial_roots.add(r["root_path_disp"])
                matched_dirs.append({
                    "dir_root": dr.hex(),
                    "target_paths": target_d_roots[dr],
                    "local_root": r["root_path_disp"],
                    "local_path": r["rel_path_disp"],
                    "provisional": (r["scan_state"] == "in_progress"),
                    "partial_observation": (r["scan_state"] == "partial_errors"),
                })

    return {
        "manifest_id": exp["manifest_id"].hex(),
        "name": exp["name"],
        "mode": exp["mode"],
        "struct_root": exp["struct_root"].hex(),
        "resolved": exp["resolved"],
        "provisional": bool(provisional_roots),
        "provisional_roots": sorted(provisional_roots),
        "partial_observation": bool(partial_roots),
        "partial_roots": sorted(partial_roots),
        "unresolved_mounts": [
            {"path": display_rel_path(p), "child_id": cid.hex(), "struct_root": csr.hex()}
            for p, cid, csr in exp["unresolved_mounts"]
        ],
        "unique_files_have": have_unique,
        "unique_files_total": len(unique_nonempty),
        "occurrences_have": have_occ,
        "occurrences_total": nonempty_occ,
        "empty_file_occurrences": empty_occ,
        "bytes_have": have_bytes,
        "bytes_total": total_bytes,
        "matched_struct_dirs": matched_dirs,
        "missing_files": missing,
        "length_mismatches": length_mismatches,
    }


def _lookup_local_dir_coverage(conn: sqlite3.Connection, dir_roots) -> dict:
    """Return {dir_root: [(root_disp, scan_state), ...]} for requested non-empty dir_roots."""
    found = defaultdict(list)
    dr_list = list(dir_roots)
    for off in range(0, len(dr_list), 500):
        batch = dr_list[off:off + 500]
        placeholders = ",".join("?" for _ in batch)
        q = (
            "SELECT ld.dir_root, sr.root_path_disp, sr.scan_state "
            "FROM local_dirs ld JOIN scan_roots sr ON sr.id = ld.root_id "
            f"WHERE ld.dir_root IN ({placeholders})"
        )
        for r in conn.execute(q, batch):
            found[bytes(r["dir_root"])].append((r["root_path_disp"], r["scan_state"]))
    return found


def compute_coverage_all(conn: sqlite3.Connection, core) -> dict:
    """Rank local recovery coverage across every imported manifest in one snapshot and batched lookup."""
    with _read_transaction(conn):
        mids = [bytes(r[0]) for r in conn.execute("SELECT manifest_id FROM manifests ORDER BY manifest_id")]
        if not mids:
            return {
                "manifests_total": 0,
                "manifests_complete": 0,
                "manifests_invalid": 0,
                "manifests_limit_exceeded": 0,
                "provisional": False,
                "provisional_roots": [],
                "partial_observation": False,
                "partial_roots": [],
                "manifests": [],
            }
        meta_rows = {
            bytes(r["manifest_id"]): (r["mode"], r["name"], bytes(r["struct_root"]))
            for r in conn.execute("SELECT manifest_id, mode, name, struct_root FROM manifests")
        }
        store = {}
        failed_summaries = []
        for mid in mids:
            try:
                info = _load_core_info_from_db(conn, core, mid)
                check(info is not None, f"Manifest {mid.hex()} disappeared during read transaction")
                store[mid] = info
            except IndexLimitError as exc:
                m_mode, m_name, m_sr = meta_rows[mid]
                failed_summaries.append(("LIMIT_EXCEEDED", mid, m_mode, m_name, m_sr, str(exc)))
            except IndexCliError as exc:
                m_mode, m_name, m_sr = meta_rows[mid]
                failed_summaries.append(("INVALID_GRAPH", mid, m_mode, m_name, m_sr, str(exc)))

        expanded = []
        for mid in mids:
            if mid not in store:
                continue
            try:
                expanded.append(_expand_validated_root(core, store[mid], store))
            except IndexLimitError as exc:
                m_mode, m_name, m_sr = meta_rows[mid]
                failed_summaries.append(("LIMIT_EXCEEDED", mid, m_mode, m_name, m_sr, str(exc)))
            except IndexCliError as exc:
                m_mode, m_name, m_sr = meta_rows[mid]
                failed_summaries.append(("INVALID_GRAPH", mid, m_mode, m_name, m_sr, str(exc)))

        all_file_roots = set()
        all_dir_roots = set()
        for exp in expanded:
            for _, fr, _ in exp["files"]:
                if fr != core.EMPTY_FILE_ROOT:
                    all_file_roots.add(fr)
            for _, dr in exp["dirs"]:
                if dr != core.EMPTY_DIR_ROOT:
                    all_dir_roots.add(dr)

        local_map = _lookup_local_coverage(conn, all_file_roots)
        dir_map = _lookup_local_dir_coverage(conn, all_dir_roots)

    global_prov_roots = set()
    global_part_roots = set()
    summaries = []
    complete_count = 0
    invalid_count = 0
    limit_count = 0
    for exp in expanded:
        unique_nonempty = {}
        empty_occ = 0
        nonempty_occ = 0
        for _, fr, ln in exp["files"]:
            if fr == core.EMPTY_FILE_ROOT:
                empty_occ += 1
            else:
                nonempty_occ += 1
                unique_nonempty[fr] = ln

        have_unique = 0
        have_bytes = 0
        total_bytes = 0
        missing_count = 0
        mismatch_count = 0
        compatible_roots = set()
        m_prov_roots = set()
        m_part_roots = set()
        for fr, ln in unique_nonempty.items():
            total_bytes += ln
            cands = local_map.get(fr, [])
            compat = [c for c in cands if c["size"] == ln]
            if compat:
                compatible_roots.add(fr)
                have_unique += 1
                have_bytes += ln
                for c in compat:
                    if c["scan_state"] == "in_progress":
                        m_prov_roots.add(c["root"])
                    elif c["scan_state"] == "partial_errors":
                        m_part_roots.add(c["root"])
            else:
                missing_count += 1
            if any(c["size"] != ln for c in cands):
                mismatch_count += 1

        have_occ = sum(
            1 for _, fr, _ in exp["files"] if fr != core.EMPTY_FILE_ROOT and fr in compatible_roots
        )
        target_drs = {dr for _, dr in exp["dirs"] if dr != core.EMPTY_DIR_ROOT}
        matched_dir_hits = 0
        for dr in target_drs:
            hits = dir_map.get(dr, ())
            matched_dir_hits += len(hits)
            for rdisp, sstate in hits:
                if sstate == "in_progress":
                    m_prov_roots.add(rdisp)
                elif sstate == "partial_errors":
                    m_part_roots.add(rdisp)

        global_prov_roots |= m_prov_roots
        global_part_roots |= m_part_roots
        is_complete = exp["resolved"] and missing_count == 0
        if is_complete:
            complete_count += 1
        summaries.append({
            "state": "RESOLVED" if exp["resolved"] else "UNRESOLVED",
            "manifest_id": exp["manifest_id"].hex(),
            "name": exp["name"],
            "mode": exp["mode"],
            "struct_root": exp["struct_root"].hex(),
            "resolved": exp["resolved"],
            "unresolved_mounts": len(exp["unresolved_mounts"]),
            "unique_files_have": have_unique,
            "unique_files_total": len(unique_nonempty),
            "bytes_have": have_bytes,
            "bytes_total": total_bytes,
            "occurrences_have": have_occ,
            "occurrences_total": nonempty_occ,
            "empty_file_occurrences": empty_occ,
            "matched_struct_dirs": matched_dir_hits,
            "missing_files_count": missing_count,
            "length_mismatches_count": mismatch_count,
            "provisional": bool(m_prov_roots),
            "partial_observation": bool(m_part_roots),
        })

    for fstate, fmid, fmode, fname, fsr, ferr in failed_summaries:
        if fstate == "LIMIT_EXCEEDED":
            limit_count += 1
        else:
            invalid_count += 1
        summaries.append({
            "state": fstate,
            "manifest_id": fmid.hex(),
            "name": fname,
            "mode": fmode,
            "struct_root": fsr.hex(),
            "resolved": False,
            "unresolved_mounts": 0,
            "unique_files_have": 0,
            "unique_files_total": 0,
            "bytes_have": 0,
            "bytes_total": 0,
            "occurrences_have": 0,
            "occurrences_total": 0,
            "empty_file_occurrences": 0,
            "matched_struct_dirs": 0,
            "missing_files_count": 0,
            "length_mismatches_count": 0,
            "provisional": False,
            "partial_observation": False,
            "error": ferr,
        })

    def _rank_key(r: dict):
        tier = {"RESOLVED": 0, "UNRESOLVED": 1, "LIMIT_EXCEEDED": 2, "INVALID_GRAPH": 3}[r["state"]]
        complete = (r["state"] == "RESOLVED" and r["missing_files_count"] == 0)
        b_pct = 100.0 if r["bytes_total"] == 0 else (100.0 * r["bytes_have"] / r["bytes_total"])
        f_pct = 100.0 if r["unique_files_total"] == 0 else (100.0 * r["unique_files_have"] / r["unique_files_total"])
        return (0 if complete else (1 + tier), -b_pct, -f_pct, -r["bytes_have"], -r["unique_files_have"], r["manifest_id"])

    summaries.sort(key=_rank_key)
    return {
        "manifests_total": len(summaries),
        "manifests_complete": complete_count,
        "manifests_invalid": invalid_count,
        "manifests_limit_exceeded": limit_count,
        "provisional": bool(global_prov_roots),
        "provisional_roots": sorted(global_prov_roots),
        "partial_observation": bool(global_part_roots),
        "partial_roots": sorted(global_part_roots),
        "manifests": summaries,
    }


# --- Verified Reconstruction ---

def _filesystem_aliases_names(probe_parent: Path, name_a: str, name_b: str) -> bool:
    """Return True if probe_parent's filesystem treats name_a and name_b as the same entry."""
    probe_dir = None
    try:
        probe_dir = Path(tempfile.mkdtemp(prefix=".arbiv-fsprobe.", dir=str(probe_parent)))
        pa = probe_dir / name_a
        pb = probe_dir / name_b
        pa.mkdir()
        try:
            os.lstat(pb)
        except FileNotFoundError:
            return False
        return os.path.samefile(pa, pb)
    except OSError as exc:
        raise IndexCliError(
            f"Indeterminate destination filesystem alias check in {probe_parent}: {exc}"
        ) from exc
    finally:
        if probe_dir is not None:
            try:
                for child in list(probe_dir.iterdir()):
                    try:
                        child.rmdir()
                    except OSError:
                        pass
            except OSError:
                pass
            try:
                probe_dir.rmdir()
            except OSError:
                pass


def _preflight_dest_root(core, dest_dir: Path) -> str:
    """Validate destination root suitability in both dry-run and real reconstruction."""
    try:
        st = os.lstat(dest_dir)
    except FileNotFoundError:
        return "absent"
    except NotADirectoryError as exc:
        raise IndexCliError(f"Destination parent path is not a directory: {dest_dir}") from exc
    except OSError as exc:
        raise IndexCliError(f"Cannot inspect destination root {dest_dir}: {exc}") from exc
    check(not core._is_linklike_stat(st), f"Destination must not be a symlink or junction: {dest_dir}")
    check(stat.S_ISDIR(st.st_mode), f"Destination exists and is not a directory: {dest_dir}")
    return "existing_dir"


def _preflight_materialization_paths(core, dest_dir: Path, files, empty_dirs, dry_run: bool) -> list:
    """Validate destination paths and reject distinct protocol siblings aliased by the destination filesystem."""
    siblings_by_parent = defaultdict(set)
    all_paths = []
    for segs, _, _ in files:
        all_paths.append(segs)
        for k in range(len(segs)):
            siblings_by_parent[segs[:k]].add(segs[k])
    for ed in empty_dirs:
        all_paths.append(ed)
        for k in range(len(ed)):
            siblings_by_parent[ed[:k]].add(ed[k])

    for segs in all_paths:
        try:
            core.safe_resolve_under(dest_dir, segs)
        except core.ArbivError as exc:
            raise IndexCliError(str(exc)) from exc

    potential_aliases = []
    for parent, seg_set in sorted(siblings_by_parent.items()):
        if len(seg_set) < 2:
            continue
        by_norm = defaultdict(list)
        for seg in sorted(seg_set):
            decoded = os.fsdecode(seg)
            norm_key = unicodedata.normalize("NFC", decoded).casefold()
            by_norm[norm_key].append(decoded)
        for names in by_norm.values():
            if len(names) > 1:
                potential_aliases.append((parent, names))

    if potential_aliases and not dry_run:
        check(not core.is_link_or_junction(dest_dir), f"Destination must not be a symlink or junction: {dest_dir}")
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise IndexCliError(f"Destination directory error for {dest_dir}: {exc}") from exc
        for parent, names in potential_aliases:
            for i in range(len(names)):
                for j in range(i + 1, len(names)):
                    if _filesystem_aliases_names(dest_dir, names[i], names[j]):
                        parent_disp = display_rel_path(parent)
                        raise IndexCliError(
                            f"Destination filesystem aliases distinct manifest entries under '{parent_disp}': "
                            f"{names[i]!r} and {names[j]!r} cannot coexist without collapsing occurrences"
                        )

    return [
        {"parent": display_rel_path(parent), "names": names}
        for parent, names in potential_aliases
    ]


def _copy_and_verify(core, src: Path, dest: Path, expected_fr: bytes, expected_len: int):
    """Stream-copy src into a temp file beside dest while separating source vs destination errors."""
    try:
        st = os.lstat(src)
    except OSError:
        return False, "source_unavailable"
    if core._is_linklike_stat(st) or not stat.S_ISREG(st.st_mode):
        return False, "source_unavailable"
    try:
        fin = src.open("rb", buffering=1024 * 1024)
    except OSError:
        return False, "source_unreadable"

    tmp_path = None
    fout = None
    try:
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".arbiv-reconstruct.", dir=str(dest.parent))
            tmp_path = Path(tmp_name)
            try:
                fout = os.fdopen(fd, "wb")
            except Exception:
                os.close(fd)
                raise
        except OSError as exc:
            raise IndexCliError(f"Destination error preparing {dest}: {exc}") from exc

        acc = core.FileBlockDigestAccumulator(cache_layer=None)
        total = 0
        while True:
            try:
                chunk = fin.read(core.B)
            except OSError:
                return False, "source_read_error"
            if not chunk:
                break
            total += len(chunk)
            if total > expected_len:
                return False, "length_mismatch"
            acc.push(core.H(chunk))
            try:
                fout.write(chunk)
            except OSError as exc:
                raise IndexCliError(f"Destination write error for {dest}: {exc}") from exc

        try:
            fout.flush()
            os.fsync(fout.fileno())
            fout.close()
            fout = None
        except OSError as exc:
            raise IndexCliError(f"Destination write/sync error for {dest}: {exc}") from exc

        if total != expected_len:
            return False, "length_mismatch"
        _, _, got_fr, _, _ = acc.finish(total)
        if got_fr != expected_fr:
            return False, "root_mismatch"

        check(not dest.exists() and not core.is_link_or_junction(dest), f"Destination already exists: {dest}")
        try:
            os.replace(tmp_path, dest)
            tmp_path = None
        except OSError as exc:
            raise IndexCliError(f"Destination placement error for {dest}: {exc}") from exc
        return True, "ok"
    finally:
        try:
            fin.close()
        except OSError:
            pass
        if fout is not None:
            try:
                fout.close()
            except OSError:
                pass
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _hardlink_and_verify(core, src: Path, dest: Path, expected_fr: bytes, expected_len: int):
    try:
        st = os.lstat(src)
    except OSError:
        return False, "source_unavailable"
    if core._is_linklike_stat(st) or not stat.S_ISREG(st.st_mode):
        return False, "source_unavailable"
    try:
        ln, _, got_fr, _, _ = core.hash_file_stream(src)
    except OSError:
        return False, "source_read_error"
    except core.ArbivError:
        return False, "root_mismatch"
    if ln != expected_len:
        return False, "length_mismatch"
    if got_fr != expected_fr:
        return False, "root_mismatch"
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise IndexCliError(f"Destination directory error for {dest}: {exc}") from exc
    check(not dest.exists() and not core.is_link_or_junction(dest), f"Destination already exists: {dest}")
    try:
        os.link(src, dest)
    except OSError as exc:
        if exc.errno in (errno.EXDEV, errno.EMLINK) or getattr(exc, "winerror", None) == 17:
            return False, "hardlink_incompatible"
        if exc.errno == errno.ENOENT and dest.parent.is_dir():
            return False, "source_unavailable"
        raise IndexCliError(f"Destination hardlink error for {dest}: {exc}") from exc
    return True, "ok"


def _verify_existing_dest(core, dest: Path, expected_fr: bytes, expected_len: int) -> str:
    """Return 'absent', 'verified', or 'conflict' for an existing destination path."""
    if not dest.exists() and not core.is_link_or_junction(dest):
        return "absent"
    if core.is_link_or_junction(dest) or not dest.is_file():
        return "conflict"
    try:
        ln, _, got_fr, _, _ = core.hash_file_stream(dest)
    except (OSError, core.ArbivError):
        return "conflict"
    if ln == expected_len and got_fr == expected_fr:
        return "verified"
    return "conflict"


def reconstruct_archive(
    conn: sqlite3.Connection,
    core,
    target: str,
    dest_dir: Path,
    mode: str = "copy",
    allow_partial: bool = False,
    dry_run: bool = False,
    resume: bool = False,
) -> dict:
    with _read_transaction(conn):
        exp = expand_target_manifest(conn, core, target)
        needed_lengths = {fr: ln for _, fr, ln in exp["files"] if fr != core.EMPTY_FILE_ROOT}
        local_map = _lookup_local_sources(conn, needed_lengths.keys())

    if exp["unresolved_mounts"] and not allow_partial:
        raise IndexCliError(
            f"Target has {len(exp['unresolved_mounts'])} unresolved mount(s); "
            "import missing child manifests or pass --allow-partial"
        )

    dest_root_state = _preflight_dest_root(core, dest_dir)
    compat_map = {}
    length_mismatched_roots = 0
    for fr, ln in needed_lengths.items():
        cands = local_map.get(fr, [])
        compat = [c["path"] for c in cands if c["size"] == ln]
        if compat:
            compat_map[fr] = compat
        elif cands:
            length_mismatched_roots += 1

    potential_aliases = _preflight_materialization_paths(core, dest_dir, exp["files"], exp["empty_dirs"], dry_run)

    # Check existing destination paths (for --resume verification & dry-run conflict reporting)
    existing_conflicts = []
    required_dirs = set()
    for dsegs, _ in exp["dirs"]:
        if dsegs:
            required_dirs.add(dsegs)
    for ed in exp["empty_dirs"]:
        if ed:
            required_dirs.add(ed)
    for segs, _, _ in exp["files"]:
        for k in range(1, len(segs)):
            required_dirs.add(segs[:k])
    for dsegs in sorted(required_dirs):
        dp = core.safe_resolve_under(dest_dir, dsegs)
        if core.is_link_or_junction(dp) or (dp.exists() and not dp.is_dir()):
            existing_conflicts.append(display_rel_path(dsegs))

    existing_states = {}  # segs -> 'absent' | 'verified' | 'conflict'
    for segs, fr, ln in exp["files"]:
        out_p = core.safe_resolve_under(dest_dir, segs)
        if out_p.exists() or core.is_link_or_junction(out_p):
            if resume:
                st_ex = _verify_existing_dest(core, out_p, fr, ln)
            else:
                st_ex = "conflict"
            existing_states[segs] = st_ex
            if st_ex == "conflict":
                existing_conflicts.append(display_rel_path(segs))
        else:
            existing_states[segs] = "absent"

    if existing_conflicts and not dry_run:
        hint = "" if resume else " (pass --resume to verify and retain matching existing files)"
        raise IndexCliError(
            f"Destination conflict on {len(existing_conflicts)} existing path(s), "
            f"e.g. {existing_conflicts[0]!r}{hint}"
        )

    # Any non-empty file not yet verified on disk requires a compatible local candidate
    missing_roots = sorted({
        fr for segs, fr, _ in exp["files"]
        if fr != core.EMPTY_FILE_ROOT and existing_states[segs] != "verified" and fr not in compat_map
    })
    if missing_roots and not allow_partial:
        mm_note = (
            f" ({length_mismatched_roots} had only length-mismatched indexed entries)"
            if length_mismatched_roots else ""
        )
        raise IndexCliError(
            f"Missing {len(missing_roots)} required file_root(s) in local index{mm_note} "
            "(pass --allow-partial to materialize available files only)"
        )

    if not dry_run:
        check(not core.is_link_or_junction(dest_dir), f"Destination must not be a symlink or junction: {dest_dir}")
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise IndexCliError(f"Destination directory error for {dest_dir}: {exc}") from exc

    written = 0
    empty_created = 0
    already_verified = 0
    skipped_missing = 0
    failure_totals = {
        "unavailable": 0,
        "unreadable": 0,
        "integrity_mismatch": 0,
        "hardlink_incompatible": 0,
    }

    for segs, fr, ln in exp["files"]:
        rel_disp = display_rel_path(segs)
        ex_st = existing_states[segs]
        if ex_st == "verified":
            already_verified += 1
            continue
        if ex_st == "conflict":
            continue  # only reachable in dry_run (reported in existing_conflicts)
        if fr == core.EMPTY_FILE_ROOT:
            if not dry_run:
                try:
                    out_p = core.safe_resolve_under(dest_dir, segs)
                    check(not out_p.exists() and not core.is_link_or_junction(out_p), f"Destination already exists: {out_p}")
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    core.atomic_write(out_p, b"", overwrite=False)
                except (core.ArbivError, OSError) as exc:
                    raise IndexCliError(f"Destination error creating empty file {rel_disp}: {exc}") from exc
            empty_created += 1
            continue

        candidates = compat_map.get(fr, [])
        if not candidates:
            skipped_missing += 1
            continue

        if dry_run:
            written += 1
            continue

        try:
            out_p = core.safe_resolve_under(dest_dir, segs)
        except core.ArbivError as exc:
            raise IndexCliError(str(exc)) from exc
        check(not out_p.exists() and not core.is_link_or_junction(out_p), f"Destination already exists: {out_p}")
        ok = False
        file_counts = {"unavailable": 0, "unreadable": 0, "integrity_mismatch": 0, "hardlink_incompatible": 0}
        for cand in candidates:
            if mode == "hardlink":
                ok, reason = _hardlink_and_verify(core, cand, out_p, fr, ln)
            else:
                ok, reason = _copy_and_verify(core, cand, out_p, fr, ln)
            if ok:
                break
            if reason == "source_unavailable":
                cat = "unavailable"
            elif reason in ("source_unreadable", "source_read_error"):
                cat = "unreadable"
            elif reason == "hardlink_incompatible":
                cat = "hardlink_incompatible"
            else:
                cat = "integrity_mismatch"
            file_counts[cat] += 1
            failure_totals[cat] += 1
        if not ok:
            detail_parts = []
            if file_counts["unavailable"]:
                detail_parts.append(f"{file_counts['unavailable']} unavailable/missing")
            if file_counts["unreadable"]:
                detail_parts.append(f"{file_counts['unreadable']} unreadable/read error")
            if file_counts["integrity_mismatch"]:
                detail_parts.append(f"{file_counts['integrity_mismatch']} failed cryptographic verification")
            if file_counts["hardlink_incompatible"]:
                detail_parts.append(f"{file_counts['hardlink_incompatible']} cross-device/incompatible for hardlink")
            detail_str = ", ".join(detail_parts)
            if allow_partial:
                skipped_missing += 1
                print(
                    f"warning: could not reconstruct {core.sanitize_terminal(rel_disp)} ({fr.hex()}): {detail_str}",
                    file=sys.stderr,
                )
            else:
                hint = ""
                if mode == "hardlink" and file_counts["hardlink_incompatible"] > 0 and file_counts["integrity_mismatch"] == 0:
                    hint = " (use --mode copy for cross-filesystem reconstruction)"
                elif file_counts["integrity_mismatch"] > 0:
                    hint = " (rescan with --rehash)"
                raise IndexCliError(f"Could not reconstruct {rel_disp} ({fr.hex()}): {detail_str}{hint}")
        else:
            written += 1

    dirs_created = 0
    dirs_retained = 0
    for ed in exp["empty_dirs"]:
        dp = core.safe_resolve_under(dest_dir, ed)
        existed = dp.is_dir() and not core.is_link_or_junction(dp)
        if not dry_run:
            try:
                dp.mkdir(parents=True, exist_ok=True)
            except (core.ArbivError, OSError) as exc:
                raise IndexCliError(f"Destination error creating directory {display_rel_path(ed)}: {exc}") from exc
        if existed:
            dirs_retained += 1
        else:
            dirs_created += 1

    stale_total = (
        failure_totals["unavailable"]
        + failure_totals["unreadable"]
        + failure_totals["integrity_mismatch"]
    )
    return {
        "manifest_id": exp["manifest_id"].hex(),
        "dest": str(dest_dir),
        "initial_dest_root_state": dest_root_state,
        "mode": mode,
        "dry_run": dry_run,
        "resume": resume,
        "files_written": written,
        "empty_files_created": empty_created,
        "already_verified": already_verified,
        "existing_conflicts": existing_conflicts,
        "empty_dirs_created": dirs_created,
        "dirs_retained": dirs_retained,
        "skipped_missing": skipped_missing,
        "unresolved_mounts": len(exp["unresolved_mounts"]),
        "stale_candidates_rejected": stale_total,
        "hardlink_incompatible_candidates": failure_totals["hardlink_incompatible"],
        "candidate_failures": failure_totals,
        "length_mismatched_roots": length_mismatched_roots,
        "potential_fs_aliases": potential_aliases,
    }


# --- CLI Subcommands ---

def cmd_scan(args):
    check(args.progress >= 0, "--progress must be >= 0")
    core = locate_core_module(args.arbiv_repo)
    db_path = Path(args.db)
    conn = open_db(db_path)
    try:
        res = scan_directory(
            conn, core, Path(args.dir), db_path=db_path,
            skip_symlinks=args.skip_symlinks, rehash=args.rehash,
            progress_interval=args.progress, ignore_errors=args.ignore_errors,
        )
    finally:
        conn.close()
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Scanned:     {core.sanitize_terminal(res['root_path'])} (state={res['scan_state']})")
        print(f"struct_root: {res['struct_root']}")
        print(
            f"files:       {res['files']} (hashed: {res['hashed']}, cached: {res['reused']}, "
            f"changed: {res['changed']}, pruned: {res['pruned_files']}, retained_unobserved: {res['retained_unobserved']})"
        )
        print(f"dirs:        {res['dirs']}")
        print(f"total_bytes: {res['total_bytes']}")
        if res["excluded_db_files"]:
            print(f"excluded_db: {res['excluded_db_files']}")
        if res["errors"]:
            print(f"errors:      {res['errors']} (skipped)")
    return EXIT_INCOMPLETE if res["errors"] > 0 else EXIT_OK


def cmd_import(args):
    core = locate_core_module(args.arbiv_repo)
    conn = open_db(Path(args.db))
    results = []
    try:
        for p in args.arbiv:
            results.append(import_arbiv_file(conn, core, Path(p)))
    finally:
        conn.close()
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            name_note = f" ({core.sanitize_terminal(r['name'])})" if r["name"] else ""
            print(
                f"Imported {r['manifest_id']}{name_note}: mode={r['mode']}, "
                f"bundled_children={r['bundled_children']}, new={r['newly_imported']}, bundled_resolved={r['bundled_graph_resolved']}"
            )
    return EXIT_OK


def cmd_export(args):
    core = locate_core_module(args.arbiv_repo)
    db_path = Path(args.db)
    conn = open_db(db_path)
    try:
        res = export_cached_dir(
            conn, core, Path(args.dir), Path(args.output), db_path=db_path,
            mode=args.mode, name=args.name,
            include_content_root=args.include_content_root,
            allow_partial=args.allow_partial, force=args.force,
        )
    finally:
        conn.close()
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Exported {core.sanitize_terminal(res['output'])} ({res['manifest_bytes']} manifest bytes)")
        print(f"manifest_id:  {res['manifest_id']}")
        if res["content_root"]:
            print(f"content_root: {res['content_root']}")
        if res["log_root"]:
            print(f"log_root:     {res['log_root']}")
        print(f"struct_root:  {res['struct_root']}")
        print(f"files:        {res['files']} (empty_dirs: {res['empty_dirs']}, scan_state={res['scan_state']})")
        print(f"uri:          {res['uri']}")
    return EXIT_OK


def cmd_forget(args):
    core = locate_core_module(args.arbiv_repo)
    conn = open_db(Path(args.db))
    try:
        res = forget_manifest(conn, core, args.target)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        nm = f" ({core.sanitize_terminal(res['name'])})" if res["name"] else ""
        print(f"Forgot manifest {res['manifest_id']}{nm} (mode={res['mode']})")
        if res["referencing_parents"]:
            print(
                f"note: {res['referencing_parents']} imported parent manifest(s) still declare this child as a mount",
                file=sys.stderr,
            )
    return EXIT_OK


def cmd_bundle(args):
    core = locate_core_module(args.arbiv_repo)
    db_path = Path(args.db)
    conn = open_db(db_path)
    try:
        res = bundle_manifest(conn, core, args.target, Path(args.output), db_path=db_path, force=args.force)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        nm = f" ({core.sanitize_terminal(res['name'])})" if res["name"] else ""
        print(f"Bundled {res['manifest_id']}{nm} -> {core.sanitize_terminal(res['output'])} ({res['manifest_bytes']} manifest bytes)")
        print(f"struct_root:      {res['struct_root']}")
        print(f"bundled_children: {res['bundled_children']} (resolved={res['resolved']})")
        if res["missing_manifests"]:
            print(
                f"warning: {len(res['missing_manifests'])} mounted child manifest(s) were not in the index",
                file=sys.stderr,
            )
        print(f"uri:              {res['uri']}")
    return EXIT_OK if res["resolved"] else EXIT_INCOMPLETE


def cmd_find(args):
    core = locate_core_module(args.arbiv_repo)
    conn = open_db(Path(args.db))
    try:
        res = reverse_find(conn, core, args.target)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(res, indent=2))
        return EXIT_OK
    scope_note = f" (scope {res['scope']})" if res["scope"] else " (all scopes)"
    print(f"digest: {res['digest']}{scope_note}")
    if res["local_files"]:
        print(f"local_files ({len(res['local_files'])}):")
        for item in res["local_files"]:
            prov = " [provisional: scan in_progress]" if item.get("provisional") else ""
            part = " [partial: incomplete scan]" if item.get("partial_observation") else ""
            print(f"  [{item['size']} B] {core.sanitize_terminal(item['root'])} :: {core.sanitize_terminal(item['path'])}{prov}{part}")
    if res["local_dirs"]:
        print(f"local_dirs ({len(res['local_dirs'])}):")
        for item in res["local_dirs"]:
            prov = " [provisional: scan in_progress]" if item.get("provisional") else ""
            part = " [partial: incomplete scan]" if item.get("partial_observation") else ""
            print(f"  [{item['child_count']} entries] {core.sanitize_terminal(item['root'])} :: {core.sanitize_terminal(item['path'])}{prov}{part}")
    if res["manifests"]:
        print(f"manifests ({len(res['manifests'])}):")
        for item in res["manifests"]:
            roles = ",".join(item["matched_as"])
            nm = f" name={core.sanitize_terminal(item['name'])!r}" if item["name"] else ""
            print(f"  {item['manifest_id']} ({item['mode']}, matched={roles}{nm})")
    if res["manifest_files"]:
        print(f"manifest_files ({len(res['manifest_files'])}):")
        for item in res["manifest_files"]:
            print(f"  {item['manifest_id'][:16]}.. :: {core.sanitize_terminal(item['path'])} ({item['length']} B)")
    if res["manifest_dirs"]:
        print(f"manifest_dirs ({len(res['manifest_dirs'])}):")
        for item in res["manifest_dirs"]:
            print(f"  {item['manifest_id'][:16]}.. :: {core.sanitize_terminal(item['path'])}")
    if res["manifest_mounts"]:
        print(f"manifest_mounts ({len(res['manifest_mounts'])}):")
        for item in res["manifest_mounts"]:
            print(f"  {item['parent_id'][:16]}.. :: {core.sanitize_terminal(item['path'])} -> {item['child_id'][:16]}..")
    total_hits = sum(
        len(res[k]) for k in ("local_files", "local_dirs", "manifests", "manifest_files", "manifest_dirs", "manifest_mounts")
    )
    if total_hits == 0:
        print("No matching local holdings or imported manifests found.")
    return EXIT_OK


def cmd_coverage(args):
    core = locate_core_module(args.arbiv_repo)
    if getattr(args, "all", False):
        check(args.target is None, "Do not pass a target path/digest together with --all")
        check(not args.all_missing, "--all-missing applies only to single-target coverage")
        conn = open_db(Path(args.db))
        try:
            res = compute_coverage_all(conn, core)
        finally:
            conn.close()
        if args.json:
            print(json.dumps(res, indent=2))
        elif res["manifests_total"] == 0:
            print("No imported manifests in index.")
        else:
            fail_note = ""
            if res["manifests_invalid"] or res["manifests_limit_exceeded"]:
                fail_note = f", invalid: {res['manifests_invalid']}, limit_exceeded: {res['manifests_limit_exceeded']}"
            print(
                f"Imported manifests: {res['manifests_total']} "
                f"(complete: {res['manifests_complete']}, incomplete: {res['manifests_total'] - res['manifests_complete']}{fail_note}) "
                "[inventory estimate]"
            )
            if res["provisional"]:
                proots = ", ".join(core.sanitize_terminal(p) for p in res["provisional_roots"])
                print(f"provisional: YES (includes interrupted scan root(s): {proots})")
            if res["partial_observation"]:
                proots = ", ".join(core.sanitize_terminal(p) for p in res["partial_roots"])
                print(f"partial_obs: YES (includes incomplete scan root(s): {proots})")
            for item in res["manifests"]:
                nm = core.sanitize_terminal(item["name"]) if item["name"] else "-"
                if item["state"] in ("INVALID_GRAPH", "LIMIT_EXCEEDED"):
                    print(f"  {item['manifest_id'][:16]}..  {nm}  [{item['state']}: {core.sanitize_terminal(item['error'])}]")
                    continue
                uf_h, uf_t = item["unique_files_have"], item["unique_files_total"]
                by_h, by_t = item["bytes_have"], item["bytes_total"]
                f_pct = 100.0 if uf_t == 0 else (100.0 * uf_h / uf_t)
                b_pct = 100.0 if by_t == 0 else (100.0 * by_h / by_t)
                parts = []
                if item["resolved"] and item["missing_files_count"] == 0:
                    parts.append("complete")
                else:
                    if item["missing_files_count"]:
                        parts.append(f"{item['missing_files_count']} missing")
                    if item["unresolved_mounts"]:
                        parts.append(f"{item['unresolved_mounts']} unresolved mount(s)")
                if item["matched_struct_dirs"]:
                    parts.append(f"{item['matched_struct_dirs']} dir match(es)")
                if item["provisional"]:
                    parts.append("provisional")
                if item["partial_observation"]:
                    parts.append("partial_obs")
                print(
                    f"  {item['manifest_id'][:16]}..  {nm}  "
                    f"files={uf_h}/{uf_t} ({f_pct:.1f}%)  "
                    f"bytes={_format_bytes(by_h)}/{_format_bytes(by_t)} ({b_pct:.1f}%)  "
                    f"[{', '.join(parts)}]"
                )
        return EXIT_OK if res["manifests_complete"] == res["manifests_total"] else EXIT_INCOMPLETE

    check(args.target is not None, "Specify a target (.arbiv path, manifest_id, or URI) or pass --all")
    conn = open_db(Path(args.db))
    try:
        res = compute_coverage(conn, core, args.target)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        uf_h, uf_t = res["unique_files_have"], res["unique_files_total"]
        by_h, by_t = res["bytes_have"], res["bytes_total"]
        f_pct = 100.0 if uf_t == 0 else (100.0 * uf_h / uf_t)
        b_pct = 100.0 if by_t == 0 else (100.0 * by_h / by_t)
        mounts_label = (
            "all resolved"
            if res["resolved"]
            else f"{len(res['unresolved_mounts'])} unresolved"
        )
        print(f"manifest_id:   {res['manifest_id']}")
        if res["name"]:
            print(f"name:          {core.sanitize_terminal(res['name'])}")
        print(f"struct_root:   {res['struct_root']}")
        print(f"mounts:        {mounts_label}")
        est_label = "[inventory estimate]" if res["resolved"] else "[resolved subset estimate]"
        print(f"unique_files:  {uf_h}/{uf_t} ({f_pct:.1f}%) {est_label}")
        if res["provisional"]:
            proots = ", ".join(core.sanitize_terminal(p) for p in res["provisional_roots"])
            print(f"provisional:   YES (includes interrupted scan root(s): {proots})")
        if res["partial_observation"]:
            proots = ", ".join(core.sanitize_terminal(p) for p in res["partial_roots"])
            print(f"partial_obs:   YES (includes holdings from incomplete scan root(s): {proots})")
        print(f"bytes:         {by_h}/{by_t} ({b_pct:.1f}%)")
        print(
            f"occurrences:   {res['occurrences_have']}/{res['occurrences_total']} non-empty "
            f"(+{res['empty_file_occurrences']} empty)"
        )
        if res["matched_struct_dirs"]:
            print(f"matched_dirs:  {len(res['matched_struct_dirs'])} Scope 3 subcollection match(es)")
            for md in res["matched_struct_dirs"][:10]:
                tpaths = ", ".join(core.sanitize_terminal(p) for p in md["target_paths"])
                print(
                    f"  {md['dir_root'][:16]}.. target=[{tpaths}] == "
                    f"{core.sanitize_terminal(md['local_root'])} :: {core.sanitize_terminal(md['local_path'])}"
                )
        if res["missing_files"]:
            limit = len(res["missing_files"]) if args.all_missing else min(20, len(res["missing_files"]))
            print(f"missing_files: {len(res['missing_files'])} (showing {limit})")
            for mf in res["missing_files"][:limit]:
                ex = ", ".join(core.sanitize_terminal(p) for p in mf["paths"])
                print(f"  {mf['file_root']} ({mf['length']} B) e.g. {ex}")
        if res["length_mismatches"]:
            print(f"length_mismatches: {len(res['length_mismatches'])} (indexed size != manifest length)")
            for mm in res["length_mismatches"][:20]:
                ex = ", ".join(core.sanitize_terminal(p) for p in mm["paths"])
                obs = ",".join(str(x) for x in mm["observed_sizes"])
                print(f"  {mm['file_root']} declared={mm['declared_length']} B observed=[{obs}] B e.g. {ex}")
    if not res["resolved"] or res["missing_files"]:
        return EXIT_INCOMPLETE
    return EXIT_OK


def cmd_reconstruct(args):
    core = locate_core_module(args.arbiv_repo)
    conn = open_db(Path(args.db))
    try:
        res = reconstruct_archive(
            conn, core, args.target, Path(args.dest),
            mode=args.mode, allow_partial=args.allow_partial,
            dry_run=args.dry_run, resume=args.resume,
        )
    finally:
        conn.close()
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        tag = "[DRY RUN] " if res["dry_run"] else ""
        partial_tag = "PARTIAL " if (res["skipped_missing"] or res["unresolved_mounts"]) else ""
        print(
            f"{tag}{partial_tag}Reconstructed {res['manifest_id']} -> {core.sanitize_terminal(res['dest'])} "
            f"(mode={res['mode']}, files={res['files_written']}, already_verified={res['already_verified']}, "
            f"empty_files={res['empty_files_created']}, conflicts={len(res['existing_conflicts'])}, "
            f"empty_dirs={res['empty_dirs_created']}, missing={res['skipped_missing']}, "
            f"unresolved_mounts={res['unresolved_mounts']})"
        )
        if res["existing_conflicts"]:
            shown = ", ".join(core.sanitize_terminal(p) for p in res["existing_conflicts"][:10])
            print(f"conflicts: {len(res['existing_conflicts'])} existing path(s), e.g. {shown}", file=sys.stderr)
        cf = res["candidate_failures"]
        note_parts = []
        if cf["unavailable"]:
            note_parts.append(f"{cf['unavailable']} unavailable/missing")
        if cf["unreadable"]:
            note_parts.append(f"{cf['unreadable']} unreadable")
        if cf["integrity_mismatch"]:
            note_parts.append(f"{cf['integrity_mismatch']} integrity mismatch")
        if cf["hardlink_incompatible"]:
            note_parts.append(f"{cf['hardlink_incompatible']} cross-device/incompatible hardlink")
        if note_parts:
            print("note: skipped candidate(s): " + ", ".join(note_parts), file=sys.stderr)
    if res["existing_conflicts"]:
        return EXIT_ERR
    return EXIT_INCOMPLETE if (res["skipped_missing"] or res["unresolved_mounts"]) else EXIT_OK


def _sum_local_bytes(conn: sqlite3.Connection) -> int:
    """Sum local_files.size inside SQLite C with lossless fallback for >int64 blobs or >8 EiB totals."""
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(CASE WHEN typeof(size) = 'integer' THEN size ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN typeof(size) != 'integer' THEN 1 ELSE 0 END), 0) "
            "FROM local_files"
        ).fetchone()
        total = row[0]
        if row[1]:
            total += sum(
                _from_sql_int(r[0])
                for r in conn.execute("SELECT size FROM local_files WHERE typeof(size) != 'integer'")
            )
        return total
    except sqlite3.OperationalError:
        return sum(_from_sql_int(r[0]) for r in conn.execute("SELECT size FROM local_files"))


def cmd_status(args):
    core = locate_core_module(args.arbiv_repo)
    conn = open_db(Path(args.db))
    try:
        with _read_transaction(conn):
            roots = conn.execute(
                "SELECT root_path_disp, scan_state, skipped_symlinks, error_count FROM scan_roots ORDER BY root_path_disp"
            ).fetchall()
            n_lfiles = conn.execute("SELECT COUNT(*), COUNT(DISTINCT file_root) FROM local_files").fetchone()
            total_bytes = _sum_local_bytes(conn)
            n_ldirs = conn.execute("SELECT COUNT(*), COUNT(DISTINCT dir_root) FROM local_dirs").fetchone()
            n_man = conn.execute("SELECT COUNT(*), COALESCE(SUM(manifest_bytes_len), 0) FROM manifests").fetchone()
            n_mfiles = conn.execute("SELECT COUNT(*), COUNT(DISTINCT file_root) FROM manifest_files").fetchone()
    finally:
        conn.close()
    out = {
        "db": str(Path(args.db).resolve()),
        "scan_roots": [
            {
                "path": r["root_path_disp"],
                "state": r["scan_state"],
                "skipped_symlinks": r["skipped_symlinks"],
                "errors": r["error_count"],
            }
            for r in roots
        ],
        "local_file_entries": n_lfiles[0],
        "local_unique_file_roots": n_lfiles[1],
        "local_total_bytes": total_bytes,
        "local_dir_entries": n_ldirs[0],
        "local_unique_dir_roots": n_ldirs[1],
        "imported_manifests": n_man[0],
        "imported_manifest_bytes": n_man[1],
        "manifest_file_entries": n_mfiles[0],
        "manifest_unique_file_roots": n_mfiles[1],
    }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"db:                 {core.sanitize_terminal(out['db'])}")
        print(f"scan_roots:         {len(out['scan_roots'])}")
        for r in out["scan_roots"]:
            print(
                f"  - {core.sanitize_terminal(r['path'])} "
                f"(state={r['state']}, errors={r['errors']}, skipped_symlinks={r['skipped_symlinks']})"
            )
        print(
            f"local_files:        {out['local_file_entries']} entries "
            f"({out['local_unique_file_roots']} unique file_roots, {out['local_total_bytes']} bytes)"
        )
        print(f"local_dirs:         {out['local_dir_entries']} entries ({out['local_unique_dir_roots']} unique dir_roots)")
        print(
            f"imported_manifests: {out['imported_manifests']} ({out['imported_manifest_bytes']} canonical bytes; "
            f"{out['manifest_file_entries']} file entries, {out['manifest_unique_file_roots']} unique file_roots)"
        )
    return EXIT_OK


def cmd_selftest(args):
    core = locate_core_module(args.arbiv_repo)
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        db_path = tdir / "index.db"

        # 1. Build a source archive with nested dirs, multi-leaf file (>64 KiB), empty file, empty dir, and mount
        orig = tdir / "orig_library"
        (orig / "Books").mkdir(parents=True)
        (orig / "Data").mkdir(parents=True)
        (orig / "EmptyShelf").mkdir(parents=True)
        b_hamlet = b"To be, or not to be"
        b_macbeth = b"Fair is foul, and foul is fair"
        b_big = bytes([(i * 23 + 11) & 0xFF for i in range(70000)])
        (orig / "Books" / "Hamlet.txt").write_bytes(b_hamlet)
        (orig / "Books" / "Macbeth.txt").write_bytes(b_macbeth)
        (orig / "Data" / "big.bin").write_bytes(b_big)
        (orig / "zero.bin").write_bytes(b"")

        books_arbiv = tdir / "books.arbiv"
        lib_arbiv = tdir / "library.arbiv"
        lib_unbundled = tdir / "library-unbundled.arbiv"
        core.cmd_create(argparse.Namespace(
            dir=str(orig / "Books"), output=str(books_arbiv), mode="set", name="books-shard",
            parent=None, mount=None, bundle_mounts=False, cache_layer=None,
            include_content_root=False, peer=None, tracker=None,
        ))
        stage = tdir / "stage"
        (stage / "Books").mkdir(parents=True)
        (stage / "Data").mkdir(parents=True)
        (stage / "EmptyShelf").mkdir(parents=True)
        (stage / "Data" / "big.bin").write_bytes(b_big)
        (stage / "zero.bin").write_bytes(b"")
        core.cmd_create(argparse.Namespace(
            dir=str(stage), output=str(lib_arbiv), mode="set", name="vanished-library",
            parent=None, mount=[f"Books={books_arbiv}"], bundle_mounts=True, cache_layer=None,
            include_content_root=False, peer=None, tracker=None,
        ))
        core.cmd_create(argparse.Namespace(
            dir=str(stage), output=str(lib_unbundled), mode="set", name="vanished-library",
            parent=None, mount=[f"Books={books_arbiv}"], bundle_mounts=False, cache_layer=None,
            include_content_root=False, peer=None, tracker=None,
        ))
        _, _, lib_info, _ = core.load_arbiv_file(lib_arbiv)
        _, _, books_info, _ = core.load_arbiv_file(books_arbiv)
        fr_big = core.compute_bytes_file_root(b_big)
        books_sr = books_info["manifest"]["struct_root"]

        conn = open_db(db_path)
        try:
            # I7: Lossless round-trip of out-of-range uint64 & far-future mtime_ns through SQLite INTEGER columns
            huge_u64 = (1 << 64) - 1
            far_future_ns = (1 << 63) + 123456789
            with conn:
                conn.execute(
                    "INSERT INTO scan_roots(root_path_blob, root_path_disp, last_scanned_ns, scan_state, "
                    "skip_symlinks, skipped_symlinks, error_count) VALUES(X'01', '/tmp/i7', 0, 'complete', 0, 0, 0)"
                )
                i7_rid = conn.execute("SELECT id FROM scan_roots WHERE root_path_blob = X'01'").fetchone()["id"]
                conn.execute(
                    "INSERT INTO local_files(root_id, rel_path_blob, rel_path_disp, size, mtime_ns, file_root) "
                    "VALUES(?, X'61', 'a', ?, ?, ?)",
                    (i7_rid, _to_sql_int(huge_u64), _to_sql_int(far_future_ns), fr_big),
                )
            row_i7 = conn.execute("SELECT size, mtime_ns FROM local_files WHERE root_id = ?", (i7_rid,)).fetchone()
            check(_from_sql_int(row_i7["size"]) == huge_u64, "I7 uint64 precision lost in SQLite")
            check(_from_sql_int(row_i7["mtime_ns"]) == far_future_ns, "I7 extreme mtime_ns precision lost in SQLite")
            check(_sum_local_bytes(conn) == huge_u64, "SQLite C sum missed blob-encoded uint64 size")
            with conn:
                conn.executemany(
                    "INSERT INTO local_files(root_id, rel_path_blob, rel_path_disp, size, mtime_ns, file_root) "
                    "VALUES(?, ?, ?, ?, 0, ?)",
                    [
                        (i7_rid, b"b", "b", SQLITE_I64_MAX, fr_big),
                        (i7_rid, b"c", "c", SQLITE_I64_MAX, fr_big),
                    ],
                )
            check(_sum_local_bytes(conn) == huge_u64 + 2 * SQLITE_I64_MAX, "SQLite C sum int64 overflow fallback failed")
            idx_cols = [r[2] for r in conn.execute("PRAGMA index_info('idx_local_files_froot')").fetchall()]
            check(idx_cols == ["file_root", "size", "root_id"], f"Unexpected idx_local_files_froot columns: {idx_cols}")
            midx_cols = [r[2] for r in conn.execute("PRAGMA index_info('idx_mfiles_froot')").fetchall()]
            check(midx_cols == ["file_root", "length", "manifest_id"], f"Unexpected idx_mfiles_froot columns: {midx_cols}")
            with conn:
                conn.execute("DELETE FROM scan_roots WHERE id = ?", (i7_rid,))

            # 2. Import unbundled parent first (unresolved), then import child separately -> full Core resolution!
            imp_unb = import_arbiv_file(conn, core, lib_unbundled)
            check(imp_unb["bundled_children"] == 0 and not imp_unb["bundled_graph_resolved"], f"Expected unresolved unbundled import: {imp_unb}")
            cov_unr = compute_coverage(conn, core, lib_info["manifest_id"].hex())
            check(not cov_unr["resolved"] and len(cov_unr["unresolved_mounts"]) == 1, f"Expected 1 unresolved mount: {cov_unr}")
            imp_ch = import_arbiv_file(conn, core, books_arbiv)
            check(imp_ch["newly_imported"] == 1 and imp_ch["bundled_graph_resolved"], f"Child import failed: {imp_ch}")

            # I4: Tampered recursive content_root in separately-imported parent MUST be caught by Core resolve_graph()
            bad_par_raw, bad_par_info = core.build_manifest(
                mode="set",
                mounts=[{"path": [b"Books"], "manifest_id": books_info["manifest_id"], "struct_root": books_sr}],
                content_root_override=b"\x00" * 32,
            )
            bad_par_path = tdir / "bad-rec-cr.arbiv"
            bad_par_path.write_bytes(core.cbor_encode({"manifest": bad_par_raw}))
            import_arbiv_file(conn, core, bad_par_path)
            try:
                compute_coverage(conn, core, bad_par_info["manifest_id"].hex())
            except IndexCliError as exc:
                check("Recursive content_root" in str(exc), f"Unexpected I4 error: {exc}")
            else:
                raise IndexCliError("I4: invalid recursive content_root was not caught on DB-resolved graph")
            # R6: coverage --all isolates INVALID_GRAPH instead of aborting, and forget removes it cleanly
            cov_iso = compute_coverage_all(conn, core)
            iso_by_id = {m["manifest_id"]: m for m in cov_iso["manifests"]}
            check(
                cov_iso["manifests_total"] == 3 and cov_iso["manifests_invalid"] == 1
                and iso_by_id[bad_par_info["manifest_id"].hex()]["state"] == "INVALID_GRAPH"
                and iso_by_id[books_info["manifest_id"].hex()]["state"] == "RESOLVED"
                and iso_by_id[lib_info["manifest_id"].hex()]["state"] == "RESOLVED",
                f"R6 per-publication failure isolation failed: {cov_iso}",
            )
            fg = forget_manifest(conn, core, bad_par_info["manifest_id"].hex())
            check(fg["manifest_id"] == bad_par_info["manifest_id"].hex(), f"R6 forget mismatch: {fg}")
            check(
                conn.execute("SELECT COUNT(*) FROM manifests WHERE manifest_id = ?", (bad_par_info["manifest_id"],)).fetchone()[0] == 0,
                "R6 forget did not remove manifest",
            )

            # C6: forget counts DISTINCT referencing parents (not duplicate mount occurrences) and leaves parents intact
            dup_mnt_raw, dup_mnt_info = core.build_manifest(
                mode="set",
                mounts=[
                    {"path": [b"m1"], "manifest_id": books_info["manifest_id"], "struct_root": books_sr},
                    {"path": [b"m2"], "manifest_id": books_info["manifest_id"], "struct_root": books_sr},
                ],
            )
            dup_mnt_path = tdir / "dup-mnt-parent.arbiv"
            dup_mnt_path.write_bytes(core.cbor_encode({"manifest": dup_mnt_raw}))
            import_arbiv_file(conn, core, dup_mnt_path)
            fg_books = forget_manifest(conn, core, books_info["manifest_id"].hex())
            check(fg_books["referencing_parents"] == 2, f"C6 expected 2 distinct referencing parents (lib + dup_mnt), got {fg_books}")
            cov_after_fg = compute_coverage_all(conn, core)
            check(all(m["state"] == "UNRESOLVED" for m in cov_after_fg["manifests"]),
                  f"C6 parents did not transition to UNRESOLVED after forgetting child: {cov_after_fg}")
            forget_manifest(conn, core, dup_mnt_info["manifest_id"].hex())
            import_arbiv_file(conn, core, books_arbiv)

            # Re-import bundled archive is idempotent
            imp_dup = import_arbiv_file(conn, core, lib_arbiv)
            check(imp_dup["newly_imported"] == 0, f"Re-import should be idempotent: {imp_dup}")

            # 3. Scan renamed holdings + verify I1 active DB exclusion & incremental rescan/pruning
            backup1 = tdir / "my_backup"
            (backup1 / "renamed_plays").mkdir(parents=True)
            (backup1 / "renamed_plays" / "play_one.bak").write_bytes(b_hamlet)
            (backup1 / "renamed_plays" / "play_two.bak").write_bytes(b_macbeth)
            (backup1 / "ephemeral.tmp").write_bytes(b"temporary")

            # I1: scan with DB residing inside the scanned tree must auto-exclude DB and sidecars
            inside_db = backup1 / "local-self.db"
            inside_conn = open_db(inside_db)
            try:
                s_in = scan_directory(inside_conn, core, backup1, db_path=inside_db)
                check(s_in["files"] == 3 and s_in["excluded_db_files"] >= 1,
                      f"I1 active DB exclusion failed: {s_in}")
            finally:
                inside_conn.close()
            for p_clean in list(backup1.glob("local-self.db*")):
                p_clean.unlink()

            s1 = scan_directory(conn, core, backup1, db_path=db_path)
            check(s1["files"] == 3 and s1["hashed"] == 3 and s1["reused"] == 0 and s1["scan_state"] == "complete",
                  f"Initial scan mismatch: {s1}")
            s2 = scan_directory(conn, core, backup1, db_path=db_path)
            check(s2["hashed"] == 0 and s2["reused"] == 3, f"Incremental rescan did not reuse cache: {s2}")
            (backup1 / "ephemeral.tmp").unlink()
            s3 = scan_directory(conn, core, backup1, db_path=db_path)
            check(s3["files"] == 2 and s3["pruned_files"] == 1, f"Vanished file was not pruned: {s3}")

            # I3 & I8: Interrupted ('in_progress') root blocks export and flags find/coverage as provisional
            with conn:
                conn.execute("UPDATE scan_roots SET scan_state = 'in_progress'")
            try:
                export_cached_dir(conn, core, backup1, tdir / "nope.arbiv", db_path=db_path)
            except IndexCliError as exc:
                check("interrupted" in str(exc), f"Unexpected I3 error: {exc}")
            else:
                raise IndexCliError("I3: exported an interrupted 'in_progress' scan")
            f_prov = reverse_find(conn, core, f"arbiv:?s=3:1:{books_sr.hex()}")
            check(f_prov["provisional"] is True and f_prov["local_dirs"][0]["provisional"] is True,
                  f"I8: find did not mark in_progress scan root as provisional: {f_prov}")
            cov_prov = compute_coverage(conn, core, lib_info["manifest_id"].hex())
            check(cov_prov["provisional"] is True and len(cov_prov["provisional_roots"]) == 1,
                  f"I8: coverage did not mark in_progress scan root as provisional: {cov_prov}")
            cov_all_prov = compute_coverage_all(conn, core)
            check(cov_all_prov["provisional"] is True and len(cov_all_prov["provisional_roots"]) == 1,
                  f"I8: coverage --all did not mark in_progress scan root as provisional: {cov_all_prov}")
            with conn:
                conn.execute("UPDATE scan_roots SET scan_state = 'complete'")

            # I9: Materialized entry limit must account for directories as well as files
            dir_heavy_raw, _ = core.build_manifest(mode="set", empty_dirs=[[b"d1"], [b"d2"], [b"d3"]])
            dir_heavy_path = tdir / "dir-heavy.arbiv"
            dir_heavy_path.write_bytes(core.cbor_encode({"manifest": dir_heavy_raw}))
            orig_max_entries = core.MAX_MATERIALIZED_ENTRIES
            try:
                core.MAX_MATERIALIZED_ENTRIES = 2
                try:
                    expand_target_manifest(conn, core, str(dir_heavy_path))
                except IndexLimitError as exc:
                    check("Materialized entry limit exceeded" in str(exc), f"Unexpected I9 error: {exc}")
                else:
                    raise IndexCliError("I9: directory-heavy manifest bypassed materialized entry limit")
            finally:
                core.MAX_MATERIALIZED_ENTRIES = orig_max_entries

            # 4. Reverse lookup by Scope 3 books_sr finds BOTH renamed local dir AND imported manifest/mount
            f_s3 = reverse_find(conn, core, f"arbiv:?s=3:1:{books_sr.hex()}")
            check(len(f_s3["local_dirs"]) == 1 and f_s3["local_dirs"][0]["path"] == "renamed_plays",
                  f"Scope 3 reverse lookup missed renamed local subcollection: {f_s3}")
            check(len(f_s3["manifests"]) == 1 and len(f_s3["manifest_mounts"]) == 1,
                  f"Scope 3 reverse lookup missed imported manifest/mount: {f_s3}")

            # 5. Partial coverage (2 of 3 unique non-empty files found; big.bin missing; Scope 3 dir matched)
            cov1 = compute_coverage(conn, core, lib_info["manifest_id"].hex())
            check(
                cov1["resolved"]
                and cov1["unique_files_have"] == 2
                and cov1["unique_files_total"] == 3
                and len(cov1["missing_files"]) == 1
                and cov1["missing_files"][0]["file_root"] == fr_big.hex()
                and len(cov1["matched_struct_dirs"]) >= 1,
                f"Partial coverage report mismatch: {cov1}",
            )
            cov_all1 = compute_coverage_all(conn, core)
            check(
                cov_all1["manifests_total"] == 2
                and cov_all1["manifests_complete"] == 1
                and cov_all1["provisional"] is False
                and cov_all1["manifests"][0]["manifest_id"] == books_info["manifest_id"].hex()
                and cov_all1["manifests"][0]["missing_files_count"] == 0
                and cov_all1["manifests"][1]["manifest_id"] == lib_info["manifest_id"].hex()
                and cov_all1["manifests"][1]["missing_files_count"] == 1
                and cov_all1["manifests"][1]["matched_struct_dirs"] >= 1,
                f"coverage --all partial ranking mismatch: {cov_all1}",
            )

            # 6. Scan two copies of big.bin -> 100% coverage
            backup2 = tdir / "a_bad_drive"
            backup3 = tdir / "z_good_drive"
            backup2.mkdir()
            backup3.mkdir()
            (backup2 / "archive_blob.dat").write_bytes(b_big)
            (backup3 / "verified_copy.bin").write_bytes(b_big)
            scan_directory(conn, core, backup2, db_path=db_path)
            scan_directory(conn, core, backup3, db_path=db_path)

            f_s5 = reverse_find(conn, core, f"arbiv:?s=5:1:{fr_big.hex()}")
            check(len(f_s5["local_files"]) == 2 and len(f_s5["manifest_files"]) == 1,
                  f"Scope 5 reverse lookup mismatch: {f_s5}")

            cov2 = compute_coverage(conn, core, str(lib_arbiv))
            check(
                cov2["unique_files_have"] == 3
                and cov2["unique_files_total"] == 3
                and cov2["bytes_have"] == cov2["bytes_total"]
                and not cov2["missing_files"],
                f"Full coverage report mismatch: {cov2}",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc_all_ok = cmd_coverage(argparse.Namespace(
                    db=str(db_path), arbiv_repo=args.arbiv_repo, json=False,
                    target=None, all=True, all_missing=False,
                ))
            check(rc_all_ok == EXIT_OK, f"Expected EXIT_OK from full coverage --all, got {rc_all_ok}")
            for bad_args in (
                argparse.Namespace(db=str(db_path), arbiv_repo=args.arbiv_repo, json=False, target=str(lib_arbiv), all=True, all_missing=False),
                argparse.Namespace(db=str(db_path), arbiv_repo=args.arbiv_repo, json=False, target=None, all=False, all_missing=False),
                argparse.Namespace(db=str(db_path), arbiv_repo=args.arbiv_repo, json=False, target=None, all=True, all_missing=True),
            ):
                try:
                    cmd_coverage(bad_args)
                except IndexCliError:
                    pass
                else:
                    raise IndexCliError(f"Expected CLI validation error for {bad_args}")

            # 7. Corrupt first local copy WITHOUT rescanning -> reconstruct rejects stale copy & falls back
            (backup2 / "archive_blob.dat").write_bytes(b"X" * len(b_big))
            recovered = tdir / "recovered"
            rec = reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), recovered, mode="copy")
            check(
                rec["files_written"] == 3
                and rec["empty_files_created"] == 1
                and rec["empty_dirs_created"] == 1
                and rec["skipped_missing"] == 0
                and rec["stale_candidates_rejected"] == 1,
                f"Reconstruction fallback mismatch: {rec}",
            )

            # R2: Resumable reconstruction + dry-run conflict reporting
            rec_dry_conf = reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), recovered, mode="copy", dry_run=True, resume=False)
            check(len(rec_dry_conf["existing_conflicts"]) == 4, f"R2 dry-run conflict count mismatch: {rec_dry_conf}")
            rec_dry_res = reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), recovered, mode="copy", dry_run=True, resume=True)
            check(rec_dry_res["already_verified"] == 4 and rec_dry_res["empty_dirs_created"] == 0
                  and rec_dry_res["dirs_retained"] == 1 and not rec_dry_res["existing_conflicts"],
                  f"R2 dry-run resume mismatch: {rec_dry_res}")
            # Delete one file and resume -> verifies 3 existing files, rewrites only the 1 missing file
            (recovered / "Data" / "big.bin").unlink()
            rec_resumed = reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), recovered, mode="copy", resume=True)
            check(
                rec_resumed["already_verified"] == 3 and rec_resumed["files_written"] == 1
                and rec_resumed["empty_dirs_created"] == 0 and rec_resumed["dirs_retained"] == 1 and not rec_resumed["existing_conflicts"],
                f"R2 resume reconstruction mismatch: {rec_resumed}",
            )
            # Corrupt one existing destination file -> --resume rejects conflict without overwriting
            (recovered / "Books" / "Hamlet.txt").write_bytes(b"TAMPERED")
            rec_dry_tamper = reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), recovered, mode="copy", dry_run=True, resume=True)
            check(rec_dry_tamper["existing_conflicts"] == ["Books/Hamlet.txt"] and rec_dry_tamper["already_verified"] == 3,
                  f"R2 dry-run tampered conflict mismatch: {rec_dry_tamper}")
            try:
                reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), recovered, mode="copy", resume=True)
            except IndexCliError as exc:
                check("Destination conflict" in str(exc), f"Unexpected R2 conflict error: {exc}")
            else:
                raise IndexCliError("R2: --resume overwrote conflicting destination file")
            (recovered / "Books" / "Hamlet.txt").write_bytes(b_hamlet)
            # C5: Existing regular file occupying a required empty directory is reported in dry-run & rejected
            (recovered / "EmptyShelf").rmdir()
            (recovered / "EmptyShelf").write_bytes(b"blocking-file")
            rec_dir_conf = reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), recovered, mode="copy", dry_run=True, resume=True)
            check("EmptyShelf" in rec_dir_conf["existing_conflicts"],
                  f"C5 dry-run missed existing file blocking required directory: {rec_dir_conf}")
            (recovered / "EmptyShelf").unlink()
            (recovered / "EmptyShelf").mkdir()

            # R3: Dry-run validates destination root itself (even on empty archive, file-as-root, file-as-parent, symlink)
            empty_raw, _ = core.build_manifest(mode="set")
            empty_arbiv = tdir / "empty-r3.arbiv"
            empty_arbiv.write_bytes(core.cbor_encode({"manifest": empty_raw}))
            file_as_root = tdir / "file_as_root.txt"
            file_as_root.write_bytes(b"not-a-dir")
            for bad_dest, needle in (
                (file_as_root, "exists and is not a directory"),
                (file_as_root / "nested", "parent path is not a directory"),
            ):
                try:
                    reconstruct_archive(conn, core, str(empty_arbiv), bad_dest, dry_run=True)
                except IndexCliError as exc:
                    check(needle in str(exc), f"Unexpected R3 dry-run error: {exc}")
                else:
                    raise IndexCliError(f"R3: dry-run accepted invalid destination root {bad_dest}")
            if os.name == "posix":
                sym_root = tdir / "sym_dest_root"
                sym_root.symlink_to(recovered)
                try:
                    reconstruct_archive(conn, core, str(empty_arbiv), sym_root, dry_run=True)
                except IndexCliError as exc:
                    check("symlink or junction" in str(exc), f"Unexpected R3 symlink error: {exc}")
                else:
                    raise IndexCliError("R3: dry-run accepted symlink destination root")

            # 8. Core verify confirms reconstructed directory matches vanished-library.arbiv bit-for-bit
            rc = core.cmd_verify(argparse.Namespace(
                arbiv=str(lib_arbiv), dir=str(recovered), child=None,
                expect_manifest_id=lib_info["manifest_id"].hex(), verbosity="failed",
            ))
            check(rc == core.EXIT_OK, f"Core verify failed on reconstructed archive (rc={rc})")

            # 9. Export cached renamed subdirectory straight from SQLite without rehashing
            exp_sub = tdir / "exported_plays.arbiv"
            exp_res = export_cached_dir(conn, core, backup1 / "renamed_plays", exp_sub, db_path=db_path, name="exported-plays")
            check(
                exp_res["struct_root"] == books_sr.hex() and exp_res["files"] == 2,
                f"Cached subdirectory export mismatch: {exp_res}",
            )
            rc_exp = core.cmd_verify(argparse.Namespace(
                arbiv=str(exp_sub), dir=str(backup1 / "renamed_plays"), child=None,
                expect_manifest_id=exp_res["manifest_id"], verbosity="failed",
            ))
            check(rc_exp == core.EXIT_OK, f"Core verify failed on exported .arbiv (rc={rc_exp})")

            # 9b. bundle recovers imported canonical manifest + mounted children preserving exact manifest_id
            rebundled = tdir / "rebundled_library.arbiv"
            bun_res = bundle_manifest(conn, core, lib_info["manifest_id"].hex(), rebundled, db_path=db_path)
            check(
                bun_res["manifest_id"] == lib_info["manifest_id"].hex()
                and bun_res["bundled_children"] == 1 and bun_res["resolved"] is True
                and not bun_res["missing_manifests"],
                f"bundle_manifest resolved recovery mismatch: {bun_res}",
            )
            check(
                core.cmd_verify(argparse.Namespace(
                    arbiv=str(rebundled), dir=str(recovered), child=None,
                    expect_manifest_id=lib_info["manifest_id"].hex(), verbosity="failed",
                )) == core.EXIT_OK,
                "Core verify failed on re-bundled .arbiv",
            )
            # Unresolved mount during bundle still recovers canonical parent & returns EXIT_INCOMPLETE via CLI
            forget_manifest(conn, core, books_info["manifest_id"].hex())
            rebundled_partial = tdir / "rebundled_partial.arbiv"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_bun_inc = cmd_bundle(argparse.Namespace(
                    db=str(db_path), arbiv_repo=args.arbiv_repo, json=False,
                    target=lib_info["manifest_id"].hex(), output=str(rebundled_partial), force=False,
                ))
            check(
                rc_bun_inc == EXIT_INCOMPLETE
                and core.load_arbiv_file(rebundled_partial)[2]["manifest_id"] == lib_info["manifest_id"],
                f"Partial bundle CLI check failed (rc={rc_bun_inc})",
            )
            import_arbiv_file(conn, core, books_arbiv)

            # F9: Export onto an existing output without force raises clean IndexCliError (not raw core.ArbivError)
            try:
                export_cached_dir(conn, core, backup1 / "renamed_plays", exp_sub, db_path=db_path, force=False)
            except IndexCliError as exc:
                check("already exists" in str(exc), f"Unexpected F9 error: {exc}")
            else:
                raise IndexCliError("F9: export without force overwrote existing file or raised wrong exception")

            # F1: Coverage and dry-run must NOT count indexed files whose observed size != manifest declared length
            fake_len_raw, fake_len_info = core.build_manifest(
                mode="set",
                live_files=[{"path": [b"mismatched.bin"], "length": 123, "file_root": fr_big}],
            )
            fake_len_path = tdir / "fake-len.arbiv"
            fake_len_path.write_bytes(core.cbor_encode({"manifest": fake_len_raw}))
            cov_mm = compute_coverage(conn, core, str(fake_len_path))
            check(
                cov_mm["unique_files_have"] == 0
                and cov_mm["bytes_have"] == 0
                and len(cov_mm["missing_files"]) == 1
                and len(cov_mm["length_mismatches"]) == 1
                and cov_mm["length_mismatches"][0]["declared_length"] == 123
                and cov_mm["length_mismatches"][0]["observed_sizes"] == [len(b_big)],
                f"F1 length-mismatch coverage check failed: {cov_mm}",
            )
            try:
                reconstruct_archive(conn, core, str(fake_len_path), tdir / "mm_dry", dry_run=True)
            except IndexCliError as exc:
                check("length-mismatched" in str(exc), f"Unexpected F1 dry-run error: {exc}")
            else:
                raise IndexCliError("F1: dry-run treated length-mismatched local entry as recoverable")

            # F2: Target precedence: long multi-scope arbiv:? URI (>255 chars) & cwd digest-named file
            long_uri = (
                f"arbiv:?s=1:1:{lib_info['manifest_id'].hex()}"
                f"&s=3:1:{lib_info['manifest']['struct_root'].hex()}"
                f"&s=4:1:{books_info['manifest']['content_root'].hex()}"
                f"&s=5:1:{fr_big.hex()}"
                f"&dn={'x' * 80}"
            )
            check(len(long_uri) > 300, "Expected long multi-scope URI > 300 chars")
            cov_uri = compute_coverage(conn, core, long_uri)
            check(
                cov_uri["manifest_id"] == lib_info["manifest_id"].hex() and cov_uri["unique_files_have"] == 3,
                f"F2 long URI target parsing failed: {cov_uri}",
            )
            shadow_file = tdir / lib_info["manifest_id"].hex()
            shadow_file.write_bytes(b"not-valid-cbor")
            old_cwd = os.getcwd()
            try:
                os.chdir(str(tdir))
                cov_bare = compute_coverage(conn, core, lib_info["manifest_id"].hex())
                check(cov_bare["manifest_id"] == lib_info["manifest_id"].hex(), "F2 bare digest shadowed by local file")
                try:
                    compute_coverage(conn, core, f"./{lib_info['manifest_id'].hex()}")
                except IndexCliError as exc:
                    check("Invalid .arbiv file" in str(exc), f"Unexpected F2 explicit path error: {exc}")
                else:
                    raise IndexCliError("F2: explicit ./<64-hex> did not target local file")
            finally:
                os.chdir(old_cwd)

            # F3: Hardlink cross-device (EXDEV) fallback selects compatible intact candidate
            (backup2 / "archive_blob.dat").write_bytes(b_big)  # restore first copy so both copies are intact
            orig_link = os.link
            bad_drive_res = (backup2 / "archive_blob.dat").resolve()
            good_drive_res = (backup3 / "verified_copy.bin").resolve()

            def _sim_exdev_link(src_p, dst_p):
                if Path(src_p).resolve() == bad_drive_res:
                    raise OSError(errno.EXDEV, "Invalid cross-device link", str(src_p), None, str(dst_p))
                return orig_link(src_p, dst_p)

            hl_dest = tdir / "recovered_hl"
            try:
                os.link = _sim_exdev_link
                rec_hl = reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), hl_dest, mode="hardlink")
            finally:
                os.link = orig_link
            check(
                rec_hl["files_written"] == 3
                and rec_hl["hardlink_incompatible_candidates"] == 1
                and rec_hl["stale_candidates_rejected"] == 0
                and os.path.samefile(hl_dest / "Data" / "big.bin", good_drive_res),
                f"F3 hardlink EXDEV fallback mismatch: {rec_hl}",
            )

            def _sim_all_exdev_link(src_p, dst_p):
                raise OSError(errno.EXDEV, "Invalid cross-device link", str(src_p), None, str(dst_p))

            try:
                os.link = _sim_all_exdev_link
                try:
                    reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), tdir / "hl_fail", mode="hardlink")
                except IndexCliError as exc:
                    check("cross-device" in str(exc) and "cryptographic verification" not in str(exc),
                          f"Unexpected F3 all-EXDEV error: {exc}")
                else:
                    raise IndexCliError("F3: expected EXDEV failure when no hardlink-compatible copy exists")
            finally:
                os.link = orig_link

            # F4: Destination write error fails fast on first attempt and is NOT misreported as source corruption
            orig_replace = os.replace
            replace_calls = 0

            def _sim_enospc_replace(src_p, dst_p):
                nonlocal replace_calls
                if Path(dst_p).name == "big.bin":
                    replace_calls += 1
                    raise OSError(errno.ENOSPC, "No space left on device", str(dst_p))
                return orig_replace(src_p, dst_p)

            try:
                os.replace = _sim_enospc_replace
                try:
                    reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), tdir / "dest_full", mode="copy")
                except IndexCliError as exc:
                    check("Destination placement error" in str(exc) and "cryptographic verification" not in str(exc),
                          f"Unexpected F4 destination error: {exc}")
                else:
                    raise IndexCliError("F4: destination write error was not raised")
            finally:
                os.replace = orig_replace
            check(replace_calls == 1, f"F4: expected 1 placement attempt before aborting, got {replace_calls}")

            # R3: Missing/offline local copies report 'unavailable', not 'cryptographic verification'
            (backup2 / "archive_blob.dat").unlink()
            (backup3 / "verified_copy.bin").unlink()
            try:
                reconstruct_archive(conn, core, lib_info["manifest_id"].hex(), tdir / "offline_dest", mode="copy")
            except IndexCliError as exc:
                check("unavailable/missing" in str(exc) and "cryptographic verification" not in str(exc),
                      f"Unexpected R3 offline error: {exc}")
            else:
                raise IndexCliError("R3: missing local copies were not reported as unavailable")
            (backup2 / "archive_blob.dat").write_bytes(b_big)
            (backup3 / "verified_copy.bin").write_bytes(b_big)

            # F5: Case/normalization directory aliasing preflight rejects colliding dirs before writing
            alias_raw, alias_info = core.build_manifest(
                mode="set",
                live_files=[
                    {"path": [b"Books", b"Hamlet.txt"], "length": len(b_hamlet), "file_root": core.compute_bytes_file_root(b_hamlet)},
                    {"path": [b"books", b"Macbeth.txt"], "length": len(b_macbeth), "file_root": core.compute_bytes_file_root(b_macbeth)},
                ],
            )
            alias_arbiv = tdir / "alias-dirs.arbiv"
            alias_arbiv.write_bytes(core.cbor_encode({"manifest": alias_raw}))
            orig_alias_probe = globals()["_filesystem_aliases_names"]
            alias_dest = tdir / "alias_dest"
            try:
                globals()["_filesystem_aliases_names"] = lambda parent, a, b: True
                try:
                    reconstruct_archive(conn, core, str(alias_arbiv), alias_dest, mode="copy")
                except IndexCliError as exc:
                    check("aliases distinct manifest entries" in str(exc), f"Unexpected F5 error: {exc}")
                else:
                    raise IndexCliError("F5: aliased directories were not rejected")
                check(not any(alias_dest.iterdir()), "F5: files were written before alias preflight rejected destination")
            finally:
                globals()["_filesystem_aliases_names"] = orig_alias_probe
            # On case-sensitive filesystems, real reconstruction succeeds without false positive
            if not _filesystem_aliases_names(tdir, "Books", "books"):
                alias_ok = tdir / "alias_ok"
                rec_al = reconstruct_archive(conn, core, str(alias_arbiv), alias_ok, mode="copy")
                check(
                    rec_al["files_written"] == 2 and (alias_ok / "Books" / "Hamlet.txt").is_file()
                    and (alias_ok / "books" / "Macbeth.txt").is_file(),
                    f"F5 case-sensitive reconstruction failed: {rec_al}",
                )
        finally:
            conn.close()

        # I2 & I10: Partial observation workflow (unreadable descendant omitted, EXIT_INCOMPLETE, export warning, recovery)
        partial_tree = tdir / "partial_tree"
        locked_dir = partial_tree / "locked_dir"
        locked_dir.mkdir(parents=True)
        (partial_tree / "ok.txt").write_bytes(b"observable")
        (locked_dir / "hidden.txt").write_bytes(b"restricted")
        expected_partial_sr = core.compute_struct_root(
            [{"path": [b"ok.txt"], "length": 10, "file_root": core.compute_bytes_file_root(b"observable")}],
            [],
        ).hex()

        partial_db = tdir / "partial.db"
        chmod_effective = False
        if os.name == "posix":
            try:
                os.chmod(locked_dir, 0o000)
                try:
                    with os.scandir(locked_dir):
                        pass
                except PermissionError:
                    chmod_effective = True
            except OSError:
                chmod_effective = False

        orig_scandir = os.scandir
        locked_res = locked_dir.resolve()

        def _blocked_scandir(p):
            if Path(p).resolve() == locked_res:
                raise PermissionError(13, "Simulated unreadable directory", str(p))
            return orig_scandir(p)

        try:
            if not chmod_effective:
                os.scandir = _blocked_scandir
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_partial = cmd_scan(argparse.Namespace(
                    db=str(partial_db), arbiv_repo=args.arbiv_repo, json=True,
                    dir=str(partial_tree), skip_symlinks=False, rehash=False,
                    progress=0.0, ignore_errors=True,
                ))
            check(rc_partial == EXIT_INCOMPLETE, f"I10: expected EXIT_INCOMPLETE on partial scan, got {rc_partial}")
            pconn = open_db(partial_db)
            try:
                prow = pconn.execute("SELECT id, scan_state, error_count FROM scan_roots").fetchone()
                check(prow["scan_state"] == "partial_errors" and prow["error_count"] == 1,
                      f"I10: unexpected partial scan_roots row: {dict(prow)}")
                pdirs = [r["rel_path_disp"] for r in pconn.execute("SELECT rel_path_disp FROM local_dirs")]
                check("locked_dir" not in pdirs, f"I10: unreadable dir recorded in local_dirs: {pdirs}")
                # R1: export from partial_errors refused by default, permitted with --allow-partial
                try:
                    export_cached_dir(pconn, core, partial_tree, tdir / "partial-refused.arbiv", db_path=partial_db)
                except IndexCliError as exc:
                    check("--allow-partial" in str(exc), f"Unexpected R1 export refusal: {exc}")
                else:
                    raise IndexCliError("R1: export succeeded on partial_errors without --allow-partial")
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    pexp = export_cached_dir(
                        pconn, core, partial_tree, tdir / "partial-export.arbiv",
                        db_path=partial_db, allow_partial=True,
                    )
                check("partial_errors" in err_buf.getvalue(),
                      f"I10: missing export partial warning: {err_buf.getvalue()!r}")
                check(pexp["struct_root"] == expected_partial_sr and pexp["files"] == 1,
                      f"I10: partial export included unreadable dir as empty dir: {pexp}")
            finally:
                pconn.close()
        finally:
            os.scandir = orig_scandir
            if os.name == "posix":
                os.chmod(locked_dir, 0o755)

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_fixed = cmd_scan(argparse.Namespace(
                db=str(partial_db), arbiv_repo=args.arbiv_repo, json=True,
                dir=str(partial_tree), skip_symlinks=False, rehash=False,
                progress=0.0, ignore_errors=True,
            ))
        check(rc_fixed == EXIT_OK, f"I10: expected EXIT_OK after restoring readability, got {rc_fixed}")
        pconn = open_db(partial_db)
        try:
            prow2 = pconn.execute("SELECT scan_state, error_count FROM scan_roots").fetchone()
            pfiles2 = pconn.execute("SELECT COUNT(*) FROM local_files").fetchone()[0]
            pdirs2 = [r["rel_path_disp"] for r in pconn.execute("SELECT rel_path_disp FROM local_dirs")]
            check(
                prow2["scan_state"] == "complete" and prow2["error_count"] == 0
                and pfiles2 == 2 and "locked_dir" in pdirs2,
                f"I10: scan did not restore complete state: row={dict(prow2)}, files={pfiles2}, dirs={pdirs2}",
            )
        finally:
            pconn.close()

        # R1 + C1 + C2: Simulate checkpointed file update + interrupted scan, then unreadable locked_dir on retry:
        # retained dir_root MUST be recomputed from checkpointed file rows so --allow-partial export succeeds cleanly!
        b_updated = b"restricted-v2-longer"
        fr_updated = core.compute_bytes_file_root(b_updated)
        pconn = open_db(partial_db)
        try:
            with pconn:
                pconn.execute("UPDATE scan_roots SET scan_state = 'in_progress'")
                pconn.execute(
                    "UPDATE local_files SET size = ?, file_root = ? WHERE rel_path_disp = 'locked_dir/hidden.txt'",
                    (len(b_updated), fr_updated),
                )
        finally:
            pconn.close()
        try:
            if chmod_effective:
                os.chmod(locked_dir, 0o000)
            else:
                os.scandir = _blocked_scandir
            buf_r1 = io.StringIO()
            with contextlib.redirect_stdout(buf_r1), contextlib.redirect_stderr(io.StringIO()):
                rc_r1 = cmd_scan(argparse.Namespace(
                    db=str(partial_db), arbiv_repo=args.arbiv_repo, json=True,
                    dir=str(partial_tree), skip_symlinks=False, rehash=False,
                    progress=0.0, ignore_errors=True,
                ))
            r1_res = json.loads(buf_r1.getvalue())
            check(
                rc_r1 == EXIT_INCOMPLETE and r1_res["scan_state"] == "partial_errors"
                and r1_res["retained_unobserved"] == 1 and r1_res["retained_bytes"] == len(b_updated)
                and r1_res["total_bytes"] == len(b"observable") + len(b_updated)
                and r1_res["pruned_files"] == 0 and r1_res["files"] == 2,
                f"R1/C1/C2 partial rescan retention or byte accounting mismatch: {r1_res}",
            )
            pconn = open_db(partial_db)
            try:
                f_hid = reverse_find(pconn, core, fr_updated.hex())
                check(
                    len(f_hid["local_files"]) == 1 and f_hid["partial_observation"] is True
                    and f_hid["local_files"][0]["partial_observation"] is True,
                    f"C2 retained holding missing partial_observation provenance: {f_hid}",
                )
                # C1: export --allow-partial MUST succeed because retained dir_roots were recomputed from checkpointed files
                c1_exp = export_cached_dir(
                    pconn, core, partial_tree, tdir / "c1-partial-export.arbiv",
                    db_path=partial_db, allow_partial=True,
                )
                check(c1_exp["files"] == 2 and c1_exp["struct_root"] == r1_res["struct_root"],
                      f"C1 recomputed retained dir_root mismatch on partial export: {c1_exp}")
                # C2: coverage flags partial_observation when matched holding comes from partial_errors root
                c2_cov = compute_coverage(pconn, core, str(tdir / "c1-partial-export.arbiv"))
                check(c2_cov["partial_observation"] is True and len(c2_cov["partial_roots"]) == 1,
                      f"C2 coverage did not report partial_observation: {c2_cov}")
            finally:
                pconn.close()
        finally:
            os.scandir = orig_scandir
            if os.name == "posix":
                os.chmod(locked_dir, 0o755)

        # P1: Interrupted initial scan stages checkpoints in scan_staging without polluting local_files/local_dirs
        stg_tree = tdir / "stg_tree"
        stg_tree.mkdir()
        (stg_tree / "a_first.bin").write_bytes(b"first-staged")
        (stg_tree / "b_second.bin").write_bytes(b"second-staged")
        stg_db = tdir / "staging.db"
        sconn = open_db(stg_db)
        orig_batch = globals()["CHECKPOINT_BATCH"]
        orig_hash_fn = globals()["_hash_file_streaming"]
        try:
            globals()["CHECKPOINT_BATCH"] = 1
            seen_calls = []

            def _fail_on_second(core_m, path_p, on_bytes=None):
                seen_calls.append(path_p.name)
                if path_p.name == "b_second.bin":
                    raise OSError(errno.EIO, "Simulated mid-scan crash")
                return orig_hash_fn(core_m, path_p, on_bytes=on_bytes)

            globals()["_hash_file_streaming"] = _fail_on_second
            try:
                scan_directory(sconn, core, stg_tree, db_path=stg_db)
            except IndexCliError:
                pass
            else:
                raise IndexCliError("Expected simulated mid-scan crash")
            check(
                sconn.execute("SELECT COUNT(*) FROM local_files").fetchone()[0] == 0
                and sconn.execute("SELECT COUNT(*) FROM local_dirs").fetchone()[0] == 0
                and sconn.execute("SELECT COUNT(*) FROM scan_staging").fetchone()[0] == 1
                and sconn.execute("SELECT scan_state FROM scan_roots").fetchone()[0] == "in_progress",
                "Interrupted initial scan polluted local_files/local_dirs or failed to populate scan_staging",
            )
            globals()["_hash_file_streaming"] = orig_hash_fn
            res_resume_scan = scan_directory(sconn, core, stg_tree, db_path=stg_db)
            check(
                res_resume_scan["scan_state"] == "complete"
                and res_resume_scan["reused"] == 1
                and res_resume_scan["hashed"] == 1
                and res_resume_scan["files"] == 2
                and sconn.execute("SELECT COUNT(*) FROM scan_staging").fetchone()[0] == 0
                and sconn.execute("SELECT COUNT(*) FROM local_files").fetchone()[0] == 2,
                f"Resumed scan did not reuse/promote/clear scan_staging cleanly: {res_resume_scan}",
            )
        finally:
            globals()["CHECKPOINT_BATCH"] = orig_batch
            globals()["_hash_file_streaming"] = orig_hash_fn
            sconn.close()

    print("All arbiv-index selftest checks passed.")
    return EXIT_OK


def main():
    ap = argparse.ArgumentParser(prog="arbiv-index", description="Arbiv Core v1.0.0 local SQLite inventory & recovery CLI")
    ap.add_argument("--db", default=DEFAULT_DB_NAME, help=f"SQLite index path (default: {DEFAULT_DB_NAME})")
    ap.add_argument("--arbiv-repo", help="Explicit path to arbiv Core repository")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_sc = sub.add_parser("scan", help="Scan or incrementally rescan a local directory into the index")
    p_sc.add_argument("dir", help="Local directory to index")
    p_sc.add_argument("--skip-symlinks", action="store_true", help="Skip symlinks/junctions instead of failing")
    p_sc.add_argument("--rehash", action="store_true", help="Ignore (size, mtime_ns) cache and re-hash all files")
    p_sc.add_argument(
        "--progress", type=float, default=5.0, metavar="SECONDS",
        help="Emit progress to stderr every N seconds (0 to disable; default: 5)",
    )
    p_sc.add_argument("--ignore-errors", action="store_true",
                      help="Skip unreadable or special filesystem entries instead of aborting")
    p_sc.set_defaults(fn=cmd_scan)

    p_im = sub.add_parser("import", help="Validate and import .arbiv manifest(s) into the index")
    p_im.add_argument("arbiv", nargs="+", help="Path(s) to .arbiv file(s)")
    p_im.set_defaults(fn=cmd_import)

    p_ex = sub.add_parser("export", help="Materialize a cached directory (or subdirectory) from SQLite as a .arbiv")
    p_ex.add_argument("dir", help="Scanned root or subdirectory to export")
    p_ex.add_argument("-o", "--output", required=True, help="Output .arbiv path")
    p_ex.add_argument("--mode", choices=("set", "log"), default="set")
    p_ex.add_argument("--name", help="Optional advisory manifest name")
    p_ex.add_argument("--include-content-root", action="store_true", help="Include content_root in log mode")
    p_ex.add_argument("--allow-partial", action="store_true",
                      help="Allow exporting from a scan root in partial_errors state")
    p_ex.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    p_ex.set_defaults(fn=cmd_export)

    p_fg = sub.add_parser("forget", help="Remove an imported manifest from the local index catalog")
    p_fg.add_argument("target", help="Manifest ID (64-hex / 52-base32) or Scope 1 arbiv:? URI")
    p_fg.set_defaults(fn=cmd_forget)

    p_bn = sub.add_parser("bundle", help="Recover an imported canonical manifest and mounted children into a .arbiv")
    p_bn.add_argument("target", help="Manifest ID (64-hex / 52-base32) or Scope 1 arbiv:? URI")
    p_bn.add_argument("-o", "--output", required=True, help="Output .arbiv path")
    p_bn.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    p_bn.set_defaults(fn=cmd_bundle)

    p_fd = sub.add_parser("find", help="Reverse lookup by digest (64-hex / 52-base32) or arbiv:? URI")
    p_fd.add_argument("target", help="Digest or arbiv:? URI")
    p_fd.set_defaults(fn=cmd_find)

    p_cv = sub.add_parser("coverage", help="Estimate local recovery coverage for a .arbiv, manifest_id, or all imported manifests")
    p_cv.add_argument("target", nargs="?", help="Path to .arbiv file, 64-hex/52-base32 manifest_id, or arbiv:? URI")
    p_cv.add_argument("--all", action="store_true", help="Rank local coverage across all imported manifests in the index")
    p_cv.add_argument("--all-missing", action="store_true", help="List every missing file_root without truncating")
    p_cv.set_defaults(fn=cmd_coverage)

    p_rc = sub.add_parser("reconstruct", help="Reconstruct and verify an archive from locally indexed copies")
    p_rc.add_argument("target", help="Path to .arbiv file or 64-hex manifest_id")
    p_rc.add_argument("dest", help="Target destination directory")
    p_rc.add_argument("--mode", choices=("copy", "hardlink"), default="copy", help="Materialization mode (default: copy)")
    p_rc.add_argument("--allow-partial", action="store_true", help="Materialize available files even if some are missing")
    p_rc.add_argument("--dry-run", action="store_true", help="Plan reconstruction without writing to disk")
    p_rc.add_argument("--resume", action="store_true",
                      help="Cryptographically verify and retain already-matching files at the destination")
    p_rc.set_defaults(fn=cmd_reconstruct)

    p_st = sub.add_parser("status", help="Show summary statistics for the SQLite index")
    p_st.set_defaults(fn=cmd_status)

    p_self = sub.add_parser("selftest", help="Run end-to-end self-test suite")
    p_self.set_defaults(fn=cmd_selftest)

    args = ap.parse_args()
    try:
        rc = args.fn(args)
        sys.exit(rc if isinstance(rc, int) else EXIT_OK)
    except IndexLimitError as exc:
        print(f"incomplete: {exc}", file=sys.stderr)
        sys.exit(EXIT_INCOMPLETE)
    except (IndexCliError, OSError, sqlite3.Error, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERR)


if __name__ == "__main__":
    main()
