#!/usr/bin/env python3
"""Compose, verify, and package reproducible Arbiv releases from pinned Git repositories."""
import argparse
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from _arbiv_ref import ARBIV_CLI, ARBIV_ROOT, ROOT, arbiv as a

LINKS = "arbiv.links.v1"
GIT = "arbiv.git.v1"
SNAPSHOT_CLI = ROOT / "examples" / "snapshot.py"


def is_inside_dir(path: Path, directory: Path) -> bool:
    dir_res = directory.resolve()
    out_res = path.resolve()
    return out_res == dir_res or dir_res in out_res.parents


def git_cmd(repo: Path, *args, stdout=subprocess.PIPE) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", *args],
        check=True,
        stdout=stdout,
        stderr=subprocess.PIPE,
    ).stdout


def is_git_ancestor(repo: Path, ancestor_oid: str, desc_oid: str) -> bool:
    p = subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", "merge-base", "--is-ancestor",
         ancestor_oid, desc_oid],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return p.returncode == 0


def parse_git_commit(repo: Path, revision: str):
    a.check(isinstance(revision, str) and revision != "" and not revision.startswith("-"),
            f"Expected a Git revision, got {revision!r}")
    oid = git_cmd(repo, "rev-parse", "--verify", revision + "^{commit}").strip().decode("ascii")
    header = git_cmd(repo, "cat-file", "commit", oid).split(b"\n\n", 1)[0]
    parents = [line[7:].decode("ascii") for line in header.split(b"\n") if line.startswith(b"parent ")]
    a.check(len(set(parents)) == len(parents), "Duplicate Git parent IDs")
    return oid, parents


def read_git_tree(repo: Path, oid: str, allow_submodules: bool):
    blobs = []      # (path_tuple, blob_oid_ascii, executable)
    links = []      # (path_tuple, target_bytes)
    submodules = [] # (path_tuple, commit_oid_ascii)
    dirs = set()
    for record in git_cmd(repo, "ls-tree", "-rz", "--full-tree", oid).split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, kind, obj = meta.split()
        path = a.validate_path(name.split(b"/"))
        if kind == b"commit" and mode == b"160000":
            a.check(allow_submodules, "Unsupported Git submodule entry: " + ascii(name))
            dirs.update(path[:i] for i in range(1, len(path)))
            submodules.append((path, obj.decode("ascii")))
            continue
        a.check(kind == b"blob" and mode in (b"100644", b"100755", b"120000"),
                "Unsupported Git entry: " + ascii(name))
        dirs.update(path[:i] for i in range(1, len(path)))
        if mode == b"120000":
            links.append((path, git_cmd(repo, "cat-file", "blob", obj.decode("ascii"))))
        else:
            blobs.append((path, obj.decode("ascii"), mode == b"100755"))
    blobs.sort(key=lambda x: x[0])
    links.sort(key=lambda x: x[0])
    submodules.sort(key=lambda x: x[0])
    return blobs, links, submodules, dirs


def parse_git_tree_oid(repo: Path, commit_oid: str, subdir_posix: str) -> str:
    tree_oid = git_cmd(
        repo, "rev-parse", "--verify", f"{commit_oid}:{subdir_posix}",
    ).strip().decode("ascii")
    kind = git_cmd(repo, "cat-file", "-t", tree_oid).strip().decode("ascii")
    a.check(kind == "tree", f"Git path {subdir_posix!r} at {commit_oid} is {kind!r}, expected 'tree'")
    return tree_oid


def _filter_mounted_tree(blobs, links, dirs, mount_paths):
    """Strip entries belonging to mounted subdirectories while keeping ancestor directories."""
    def _under_mount(path_tup: tuple) -> bool:
        return any(len(path_tup) >= len(mp) and path_tup[:len(mp)] == mp for mp in mount_paths)

    f_blobs = [b for b in blobs if not _under_mount(b[0])]
    f_links = [lk for lk in links if not _under_mount(lk[0])]
    f_dirs = {d for d in dirs if not _under_mount(d)}
    for mp in mount_paths:
        f_dirs.update(mp[:i] for i in range(1, len(mp)))
    return f_blobs, f_links, f_dirs


def _hash_git_blobs(repo: Path, blobs, tmp_blob: Path):
    out = []
    for bpath, blob_oid, is_exec in blobs:
        with tmp_blob.open("wb") as out_f:
            git_cmd(repo, "cat-file", "blob", blob_oid, stdout=out_f)
        size, _, fr, _, _ = a.hash_file_stream(tmp_blob)
        fe = {"path": list(bpath), "length": size, "file_root": fr}
        if is_exec:
            fe["attrs"] = {GIT: {"executable": True}}
        out.append(fe)
    out.sort(key=lambda f: f["path"])
    return out


def _build_subdir_manifest(
    repo: Path,
    oid: str,
    git_parents: list,
    tree_oid: str,
    subdir_posix: str,
    tmp_blob: Path,
    parents=(),
):
    c_blobs, c_links, _, c_dirs = read_git_tree(repo, tree_oid, allow_submodules=False)
    c_files = _hash_git_blobs(repo, c_blobs, tmp_blob)
    c_link_recs = [{"path": list(p), "target": tgt} for p, tgt in c_links]
    a.check_disjoint_paths([tuple(f["path"]) for f in c_files] + [tuple(lk["path"]) for lk in c_link_recs])
    c_nonempty = {tuple(f["path"])[:-1] for f in c_files} | {d[:-1] for d in c_dirs}
    c_empty = [list(d) for d in sorted(c_dirs - c_nonempty)]
    c_attrs = {
        GIT: {
            "commit": oid,
            "git_parents": git_parents,
            "subdir": subdir_posix,
            "tree": tree_oid,
        }
    }
    if c_link_recs:
        c_attrs[LINKS] = c_link_recs
    return a.build_manifest(
        mode="set",
        live_files=c_files,
        empty_dirs=c_empty,
        parents=list(parents),
        attrs=c_attrs,
    )


def run_snapshot_git(sub_repo: Path, child_oid: str, out_file: Path, parent_file: Path = None):
    env = dict(os.environ)
    env["ARBIV_REPO"] = str(ARBIV_ROOT)
    cmd = [sys.executable, str(SNAPSHOT_CLI), "git", child_oid]
    if parent_file is not None:
        cmd += ["--lineage", "releases", "--parent", str(parent_file)]
    else:
        cmd += ["--baseline"]
    cmd += ["-o", str(out_file)]
    p = subprocess.run(cmd, cwd=str(sub_repo), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise a.ArbivError(
            f"snapshot.py git failed for {sub_repo}@{child_oid}: "
            f"{p.stderr.decode('utf-8', 'replace').strip()}"
        )


def _child_filename(mount_path: tuple) -> str:
    parts = [os.fsdecode(seg) for seg in mount_path]
    return "__".join(parts) + ".arbiv"


def _validate_git_attr(info: dict, expected_len: int = None) -> dict:
    g = info["manifest"].get("attrs", {}).get(GIT)
    a.check(isinstance(g, dict) and isinstance(g.get("commit"), str),
            f"Manifest does not declare {GIT} commit metadata")
    commit = g["commit"]
    a.check(
        commit != "" and all(c in "0123456789abcdef" for c in commit)
        and (expected_len is None or len(commit) == expected_len),
        f"Invalid canonical lowercase hex Git commit OID: {commit!r}",
    )
    gp = g.get("git_parents")
    a.check(isinstance(gp, list) and all(isinstance(x, str) for x in gp),
            f"Invalid git_parents in {GIT}")
    return g


def cmd_compose(args):
    repo = args.repo.resolve()
    a.check(repo.is_dir(), f"Not a directory: {repo}")
    out_dir = args.out_dir.resolve()
    a.check(not is_inside_dir(out_dir, repo),
            f"Output directory {out_dir} must reside outside source repository {repo}")
    a.check(not (args.baseline and args.prev_release is not None),
            "--baseline conflicts with --prev-release")

    mount_dir_paths = []
    for md in args.mount_dir or []:
        cleaned = md.strip("/")
        a.check(cleaned != "", f"Invalid --mount-dir: {md!r}")
        mount_dir_paths.append(tuple(a.parse_cli_relpath(cleaned)))
    if mount_dir_paths:
        a.check_disjoint_paths(mount_dir_paths)
        mount_dir_paths.sort()

    oid, git_parents = parse_git_commit(repo, args.revision)
    blobs, links, submodules, dirs = read_git_tree(repo, oid, allow_submodules=(not mount_dir_paths))
    if mount_dir_paths:
        a.check(not submodules, "--mount-dir cannot be combined with Git submodules")
        blobs, links, dirs = _filter_mounted_tree(blobs, links, dirs, mount_dir_paths)

    # Validate previous umbrella release when supplied
    prev_umbrella_mid = None
    prev_children = {}  # mount_path_tuple -> (child_raw_bytes, child_info, child_commit_oid, child_tree_oid_or_None)
    if args.prev_release is not None:
        pw, _, pinfo, pbundled = a.load_arbiv_file(args.prev_release)
        pstore = dict(pbundled)
        pstore[pinfo["manifest_id"]] = pinfo
        presolved, _ = a.resolve_graph(pinfo, pstore)
        a.check(presolved, "--prev-release has unresolved mounted children")
        pg = _validate_git_attr(pinfo, expected_len=len(oid))
        a.check(pg["commit"] != oid and is_git_ancestor(repo, pg["commit"], oid),
                f"--prev-release commit {pg['commit']} is not a strict Git ancestor of {oid}")
        prev_umbrella_mid = pinfo["manifest_id"]
        raw_map = pw.get("manifests", {})
        for mt in pinfo["mounts"]:
            cmid = mt["manifest_id"]
            a.check(cmid in pbundled and isinstance(raw_map.get(cmid), bytes),
                    f"--prev-release missing bundled child manifest for mount {mt['path']!r}")
            cinfo = pbundled[cmid]
            cg = _validate_git_attr(cinfo)
            prev_children[tuple(mt["path"])] = (raw_map[cmid], cinfo, cg["commit"], cg.get("tree"))
    elif not args.baseline:
        a.check(not git_parents,
                "Supply --prev-release <prior.arbiv> or --baseline for a non-root umbrella commit")

    umbrella_fname = args.umbrella_name if args.umbrella_name else (repo.name + ".arbiv")
    a.check("/" not in umbrella_fname and "\\" not in umbrella_fname and umbrella_fname not in ("", ".", ".."),
            f"Invalid --umbrella-name: {umbrella_fname!r}")

    child_outputs = {}  # mount_path -> (filename, child_raw, child_info, reused_bool, child_ref_label)
    used_names = {umbrella_fname}

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        tmp_blob = tdir / "git_blob"
        # 1a. Submodule mode: independently snapshot each pinned submodule commit via snapshot.py git
        for idx, (mpath, child_oid) in enumerate(submodules):
            sub_repo = a.safe_resolve_under(repo, mpath)
            a.check(sub_repo.is_dir(), f"Missing submodule checkout for {mpath!r}: {sub_repo}")
            resolved_oid, _ = parse_git_commit(sub_repo, child_oid)
            a.check(resolved_oid == child_oid, f"Pinned submodule OID mismatch for {mpath!r}")

            fname = _child_filename(mpath)
            a.check(fname not in used_names, f"Colliding child output filename: {fname}")
            used_names.add(fname)

            reused = False
            prev_rec = prev_children.get(mpath)
            if prev_rec is not None and prev_rec[2] == child_oid:
                # Independently verify pinned Git commit matches previous child manifest before reusing verbatim
                check_out = tdir / f"check_{idx}.arbiv"
                run_snapshot_git(sub_repo, child_oid, check_out, parent_file=None)
                _, _, chk_info, _ = a.load_arbiv_file(check_out)
                prev_raw, prev_info, _, _ = prev_rec
                _verify_repo_inventory(sub_repo, child_oid, prev_info, allow_submodules=False)
                for key in ("live_files", "empty_dirs", "dir_attrs"):
                    a.check(prev_info[key] == chk_info[key],
                            f"Previous child inventory for {mpath!r} does not match pinned commit {child_oid}")
                for key in ("struct_root", "content_root"):
                    a.check(prev_info["manifest"].get(key) == chk_info["manifest"].get(key),
                            f"Previous child manifest for {mpath!r} does not match pinned commit {child_oid}")
                a.check(prev_info["manifest"].get("attrs", {}).get(GIT) == chk_info["manifest"]["attrs"][GIT],
                        f"Previous child Git attrs mismatch for {mpath!r}")
                a.check(prev_info["manifest"].get("attrs", {}).get(LINKS) == chk_info["manifest"]["attrs"].get(LINKS),
                        f"Previous child links attrs mismatch for {mpath!r}")
                child_raw, child_info = prev_raw, prev_info
                reused = True
            elif prev_rec is not None:
                prev_raw, _, prev_c_oid, _ = prev_rec
                a.check(is_git_ancestor(sub_repo, prev_c_oid, child_oid),
                        f"Submodule {mpath!r}: previous commit {prev_c_oid} is not an ancestor of {child_oid}")
                prev_tmp = tdir / f"prev_child_{idx}.arbiv"
                prev_tmp.write_bytes(a.cbor_encode({"manifest": prev_raw}))
                snap_out = tdir / f"child_{idx}.arbiv"
                run_snapshot_git(sub_repo, child_oid, snap_out, parent_file=prev_tmp)
                _, child_raw, child_info, _ = a.load_arbiv_file(snap_out)
            else:
                snap_out = tdir / f"child_{idx}.arbiv"
                run_snapshot_git(sub_repo, child_oid, snap_out, parent_file=None)
                _, child_raw, child_info, _ = a.load_arbiv_file(snap_out)

            child_outputs[mpath] = (fname, child_raw, child_info, reused, f"commit={child_oid[:12]}")

        # 1b. Monorepo --mount-dir mode: snapshot each committed component directory by Git tree OID
        for mpath in mount_dir_paths:
            rel_posix = "/".join(os.fsdecode(s) for s in mpath)
            tree_oid = parse_git_tree_oid(repo, oid, rel_posix)

            fname = _child_filename(mpath)
            a.check(fname not in used_names, f"Colliding child output filename: {fname}")
            used_names.add(fname)

            reused = False
            prev_rec = prev_children.get(mpath)
            if prev_rec is not None and prev_rec[3] == tree_oid:
                prev_raw, prev_info, _, _ = prev_rec
                _verify_monorepo_child(repo, oid, rel_posix, tree_oid, prev_info)
                _, chk_info = _build_subdir_manifest(repo, oid, git_parents, tree_oid, rel_posix, tmp_blob)
                for key in ("live_files", "empty_dirs", "dir_attrs"):
                    a.check(prev_info[key] == chk_info[key],
                            f"Previous child inventory for {rel_posix!r} does not match tree {tree_oid}")
                for key in ("struct_root", "content_root"):
                    a.check(prev_info["manifest"].get(key) == chk_info["manifest"].get(key),
                            f"Previous child manifest for {rel_posix!r} does not match tree {tree_oid}")
                child_raw, child_info = prev_raw, prev_info
                reused = True
            elif prev_rec is not None:
                _, prev_info, prev_c_oid, _ = prev_rec
                a.check(
                    prev_c_oid != oid and is_git_ancestor(repo, prev_c_oid, oid),
                    f"Mounted dir {rel_posix!r}: previous commit {prev_c_oid} is not a strict ancestor of {oid}",
                )
                child_raw, child_info = _build_subdir_manifest(
                    repo, oid, git_parents, tree_oid, rel_posix, tmp_blob,
                    parents=[prev_info["manifest_id"]],
                )
            else:
                child_raw, child_info = _build_subdir_manifest(
                    repo, oid, git_parents, tree_oid, rel_posix, tmp_blob,
                )

            child_outputs[mpath] = (fname, child_raw, child_info, reused, f"tree={tree_oid[:12]}")

        # 2. Hash ordinary committed umbrella blobs directly from Git object database
        umbrella_files = _hash_git_blobs(repo, blobs, tmp_blob)

    umbrella_links = [{"path": list(p), "target": tgt} for p, tgt in links]
    mounts = [
        {
            "path": list(mpath),
            "manifest_id": child_outputs[mpath][2]["manifest_id"],
            "struct_root": child_outputs[mpath][2]["manifest"]["struct_root"],
        }
        for mpath in sorted(child_outputs.keys())
    ]
    mounts.sort(key=lambda m: m["path"])

    all_paths = (
        [tuple(f["path"]) for f in umbrella_files]
        + [tuple(lk["path"]) for lk in umbrella_links]
        + [tuple(mt["path"]) for mt in mounts]
    )
    a.check_disjoint_paths(all_paths)

    nonempty = (
        {tuple(f["path"])[:-1] for f in umbrella_files}
        | {tuple(mt["path"])[:-1] for mt in mounts}
        | {d[:-1] for d in dirs}
    )
    empty_dirs = [list(d) for d in sorted(dirs - nonempty)]

    attrs = {GIT: {"commit": oid, "git_parents": git_parents}}
    if umbrella_links:
        attrs[LINKS] = umbrella_links

    rec_cr = None
    if not mounts or not args.no_content_root:
        all_live = [(f["file_root"], f["length"]) for f in umbrella_files]
        for _, _, cinfo, _, _ in child_outputs.values():
            for fe in cinfo["live_files"]:
                all_live.append((fe["file_root"], fe["length"]))
        rec_cr = a.compute_content_root(all_live)

    umbrella_raw, umbrella_info = a.build_manifest(
        mode="set",
        live_files=umbrella_files,
        empty_dirs=empty_dirs,
        mounts=mounts,
        name=args.name,
        parents=([prev_umbrella_mid] if prev_umbrella_mid is not None else ()),
        attrs=attrs,
        content_root_override=rec_cr,
    )
    manifest = umbrella_info["manifest"]
    store = {umbrella_info["manifest_id"]: umbrella_info}
    bundled_canonical = {}
    for _, child_raw, cinfo, _, _ in child_outputs.values():
        store[cinfo["manifest_id"]] = cinfo
        bundled_canonical[cinfo["manifest_id"]] = child_raw
    resolved, _ = a.resolve_graph(umbrella_info, store)
    a.check(resolved, "Composed umbrella graph failed resolution")

    umbrella_wrapper = {"manifest": umbrella_raw}
    if bundled_canonical:
        umbrella_wrapper["manifests"] = bundled_canonical

    # Write independent child wrappers and bundled umbrella wrapper outside source repo
    out_dir.mkdir(parents=True, exist_ok=True)
    for mpath in sorted(child_outputs.keys()):
        fname, child_raw, cinfo, reused, child_ref = child_outputs[mpath]
        a.atomic_write(out_dir / fname, a.cbor_encode({"manifest": child_raw}), overwrite=args.force)
        tag = "reused" if reused else "new"
        rel = "/".join(os.fsdecode(s) for s in mpath)
        print(f"child[{rel}]: {cinfo['manifest_id'].hex()} ({tag}, {child_ref}) -> {fname}")

    umbrella_out = out_dir / umbrella_fname
    a.atomic_write(umbrella_out, a.cbor_encode(umbrella_wrapper), overwrite=args.force)
    print(f"umbrella:      {umbrella_info['manifest_id'].hex()} (commit={oid[:12]}) -> {umbrella_out}")
    if "content_root" in manifest:
        print(f"content_root:  {manifest['content_root'].hex()}")
    print(f"struct_root:   {manifest['struct_root'].hex()}")
    print(f"uri:           {a.format_uri(umbrella_info)}")
    return a.EXIT_OK


def _is_git_executable(fe: dict) -> bool:
    f_attrs = fe.get("attrs")
    if not f_attrs or GIT not in f_attrs:
        return False
    g = f_attrs[GIT]
    a.check(isinstance(g, dict),
            f"Invalid {GIT} entry_attrs namespace on {fe['path']!r}: expected map")
    if "executable" not in g:
        return False
    a.check(g["executable"] is True,
            f"Invalid {GIT}.executable value on {fe['path']!r}: expected boolean True")
    return True


def _verify_tree_inventory(blobs, links, mount_paths, dirs, info: dict, label: str):
    expected_files = [(p, ex) for p, _, ex in blobs]
    actual_files = sorted(
        (tuple(f["path"]), _is_git_executable(f))
        for f in info["live_files"]
    )
    a.check(actual_files == expected_files,
            f"File inventory/executable mismatch against Git tree for {label}")

    expected_links = [{"path": list(p), "target": tgt} for p, tgt in links]
    actual_links = info["manifest"].get("attrs", {}).get(LINKS, [])
    a.check(actual_links == expected_links,
            f"Symlink inventory mismatch against Git tree for {label}")

    actual_mounts = [tuple(mt["path"]) for mt in info["mounts"]]
    a.check(actual_mounts == list(mount_paths),
            f"Mount inventory mismatch against Git tree for {label}")

    nonempty = (
        {p[:-1] for p, _, _ in blobs}
        | {p[:-1] for p in mount_paths}
        | {d[:-1] for d in dirs}
    )
    expected_empty = sorted(dirs - nonempty)
    a.check(info["empty_dirs"] == expected_empty,
            f"empty_dirs mismatch against Git tree for {label}")
    return expected_empty


def _verify_repo_inventory(repo: Path, oid: str, info: dict, allow_submodules: bool):
    g = _validate_git_attr(info, expected_len=len(oid))
    resolved_oid, git_parents = parse_git_commit(repo, oid)
    a.check(resolved_oid == oid and g["commit"] == oid, f"Commit OID mismatch for {repo}")
    a.check(g["git_parents"] == git_parents, f"git_parents mismatch for {repo}@{oid}")
    blobs, links, submodules, dirs = read_git_tree(repo, oid, allow_submodules=allow_submodules)
    expected_empty = _verify_tree_inventory(blobs, links, [p for p, _ in submodules], dirs, info, f"{repo}@{oid}")
    return blobs, submodules, expected_empty


def _verify_monorepo_child(repo: Path, u_oid: str, rel_posix: str, expected_tree: str, cinfo: dict):
    cg = _validate_git_attr(cinfo, expected_len=len(u_oid))
    a.check(cg.get("subdir") == rel_posix, f"Mounted dir subdir mismatch: {cg.get('subdir')!r} != {rel_posix!r}")
    a.check(cg.get("tree") == expected_tree, f"Mounted dir tree OID mismatch for {rel_posix!r}")
    c_oid = cg["commit"]
    a.check(c_oid == u_oid or is_git_ancestor(repo, c_oid, u_oid),
            f"Mounted dir commit {c_oid} is not an ancestor of {u_oid}")
    c_res_oid, c_gp = parse_git_commit(repo, c_oid)
    a.check(c_res_oid == c_oid and cg["git_parents"] == c_gp,
            f"Mounted dir git_parents mismatch for {rel_posix!r}")
    a.check(parse_git_tree_oid(repo, c_oid, rel_posix) == expected_tree,
            f"Mounted dir tree OID at child commit {c_oid} != {expected_tree}")
    c_blobs, c_links, _, c_dirs = read_git_tree(repo, expected_tree, allow_submodules=False)
    c_empty = _verify_tree_inventory(c_blobs, c_links, [], c_dirs, cinfo, f"{repo}@{u_oid}:{rel_posix}")
    return c_blobs, c_empty


def _materialize_blobs(repo: Path, blobs, empty_dirs, dest: Path):
    dest.mkdir(parents=True, exist_ok=True)
    for bpath, blob_oid, is_exec in blobs:
        out_path = a.safe_resolve_under(dest, bpath)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("wb") as out_f:
            git_cmd(repo, "cat-file", "blob", blob_oid, stdout=out_f)
        if is_exec and os.name == "posix":
            os.chmod(out_path, 0o755)
    for ed in empty_dirs:
        a.safe_resolve_under(dest, ed).mkdir(parents=True, exist_ok=True)


def cmd_verify(args):
    repo = args.repo.resolve()
    a.check(repo.is_dir(), f"Not a directory: {repo}")
    exp_mid = None
    if args.expect_manifest_id is not None:
        s = args.expect_manifest_id
        a.check(len(s) == 64 and all(c in "0123456789abcdef" for c in s),
                "--expect-manifest-id requires 64 lowercase hex chars")
        exp_mid = bytes.fromhex(s)

    _, _, u_info, bundled = a.load_arbiv_file(args.arbiv, expect_mid=exp_mid)
    store = dict(bundled)
    store[u_info["manifest_id"]] = u_info
    resolved, _ = a.resolve_graph(u_info, store)
    a.check(resolved, "Umbrella release has unresolved mounted children")

    u_git = _validate_git_attr(u_info)
    u_oid = u_git["commit"]
    if args.expect_revision is not None:
        exp_oid, _ = parse_git_commit(repo, args.expect_revision)
        a.check(u_oid == exp_oid,
                f"Umbrella commit {u_oid} != expected revision {args.expect_revision!r} ({exp_oid})")
    resolved_u_oid, u_git_parents = parse_git_commit(repo, u_oid)
    a.check(resolved_u_oid == u_oid and u_git["git_parents"] == u_git_parents,
            f"Umbrella Git commit/parents mismatch for {repo}@{u_oid}")
    all_blobs, all_links, submodules, all_dirs = read_git_tree(repo, u_oid, allow_submodules=True)

    sub_records = []
    if submodules:
        u_blobs = all_blobs
        u_empty = _verify_tree_inventory(all_blobs, all_links, [p for p, _ in submodules], all_dirs, u_info, f"{repo}@{u_oid}")
        for mt, (mpath, child_oid) in zip(u_info["mounts"], submodules):
            cinfo = store[mt["manifest_id"]]
            sub_repo = a.safe_resolve_under(repo, mpath)
            a.check(sub_repo.is_dir(), f"Missing submodule checkout for {mpath!r}: {sub_repo}")
            c_blobs, _, c_empty = _verify_repo_inventory(sub_repo, child_oid, cinfo, allow_submodules=False)
            sub_records.append((mpath, sub_repo, child_oid, cinfo, c_blobs, c_empty))
    elif u_info["mounts"]:
        mount_paths = [tuple(mt["path"]) for mt in u_info["mounts"]]
        u_blobs, u_links, u_dirs = _filter_mounted_tree(all_blobs, all_links, all_dirs, mount_paths)
        u_empty = _verify_tree_inventory(u_blobs, u_links, mount_paths, u_dirs, u_info, f"{repo}@{u_oid}")
        for mt in u_info["mounts"]:
            mpath = tuple(mt["path"])
            rel_posix = "/".join(os.fsdecode(s) for s in mpath)
            expected_tree = parse_git_tree_oid(repo, u_oid, rel_posix)
            cinfo = store[mt["manifest_id"]]
            c_blobs, c_empty = _verify_monorepo_child(repo, u_oid, rel_posix, expected_tree, cinfo)
            sub_records.append((mpath, repo, expected_tree, cinfo, c_blobs, c_empty))
    else:
        u_blobs = all_blobs
        u_empty = _verify_tree_inventory(all_blobs, all_links, [], all_dirs, u_info, f"{repo}@{u_oid}")

    # Materialize an independent flattened Git-blob staging tree & run Core verify + Criterion 13 checks
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        stage = tdir / "staging"
        _materialize_blobs(repo, u_blobs, u_empty, stage)
        for mpath, sub_repo, _, _, c_blobs, c_empty in sub_records:
            mount_dest = a.safe_resolve_under(stage, mpath)
            _materialize_blobs(sub_repo, c_blobs, c_empty, mount_dest)

        env = dict(os.environ)
        env["ARBIV_REPO"] = str(ARBIV_ROOT)
        p_ver = subprocess.run(
            [sys.executable, str(ARBIV_CLI), "verify", str(args.arbiv), str(stage),
             "--expect-manifest-id", u_info["manifest_id"].hex()],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        a.check(p_ver.returncode == 0,
                f"Core verify failed against reconstructed Git-blob staging tree: "
                f"{p_ver.stderr.decode('utf-8', 'replace').strip()}")

        # Criterion 13: Reconstruct flattened manifest & confirm root + per-repo scope-3 structural equivalence
        flat_arbiv = tdir / "flattened.arbiv"
        p_crt = subprocess.run(
            [sys.executable, str(ARBIV_CLI), "create", str(stage), "-o", str(flat_arbiv)],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        a.check(p_crt.returncode == 0,
                f"Core create on flattened staging tree failed: {p_crt.stderr.decode('utf-8', 'replace').strip()}")
        _, _, flat_info, _ = a.load_arbiv_file(flat_arbiv)

        u_sr = u_info["manifest"]["struct_root"]
        a.check(flat_info["manifest"]["struct_root"] == u_sr,
                "Flattened struct_root does not match mounted umbrella struct_root")
        if "content_root" in u_info["manifest"]:
            a.check(flat_info["manifest"]["content_root"] == u_info["manifest"]["content_root"],
                    "Flattened content_root does not match mounted umbrella content_root")
        if sub_records:
            a.check(flat_info["manifest_id"] != u_info["manifest_id"],
                    "Mounted and flattened publications should have distinct manifest_ids")

        flat_dirs = flat_info["dir_roots"]
        a.check(flat_dirs[()] == u_sr, "Internal flattened root dir_root mismatch")
        if u_sr != a.EMPTY_DIR_ROOT:
            s3_root = f"arbiv:?s=3:1:{u_sr.hex()}"
            a.check(a.parse_uri(s3_root)["primary"] == (3, u_sr), "Root scope-3 URI check failed")
        for mpath, _, _, cinfo, _, _ in sub_records:
            c_sr = cinfo["manifest"]["struct_root"]
            a.check(flat_dirs.get(mpath) == c_sr,
                    f"Flattened intermediate dir_root at {mpath!r} != child struct_root")
            if c_sr != a.EMPTY_DIR_ROOT:
                s3_child = f"arbiv:?s=3:1:{c_sr.hex()}"
                a.check(a.parse_uri(s3_child)["primary"] == (3, c_sr),
                        f"Child scope-3 URI check failed for {mpath!r}")

    print(f"Verified umbrella release: {u_info['manifest_id'].hex()} (commit={u_oid[:12]})")
    print(f"Mounted children verified: {len(sub_records)} (Git metadata, payloads, and scope-3 equivalence OK)")
    print(f"Flattened struct_root == Mounted struct_root: {u_sr.hex()}")
    return a.EXIT_OK


def cmd_tarball(args):
    repo = args.repo.resolve()
    a.check(repo.is_dir(), f"Not a directory: {repo}")
    out_path = args.output.resolve()
    a.check(not is_inside_dir(out_path, repo),
            f"Output path {out_path} must reside outside source repository {repo}")
    prefix = args.prefix.strip("/")
    a.check(prefix != "" and ".." not in prefix.split("/") and "\\" not in prefix,
            f"Invalid tarball --prefix: {args.prefix!r}")

    oid, _ = parse_git_commit(repo, args.revision)
    if args.subdir:
        sub_segs = a.parse_cli_relpath(args.subdir.strip("/"))
        sub_posix = "/".join(os.fsdecode(s) for s in sub_segs)
        tree_ref = parse_git_tree_oid(repo, oid, sub_posix)
    else:
        tree_ref = oid
    blobs, links, _, _ = read_git_tree(repo, tree_ref, allow_submodules=False)

    entries = [(p, "blob", blob_oid, is_exec) for p, blob_oid, is_exec in blobs]
    entries += [(p, "link", tgt, False) for p, tgt in links]
    entries.sort(key=lambda x: x[0])

    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for path_tup, kind, payload, is_exec in entries:
            rel = "/".join(seg.decode("utf-8") for seg in path_tup)
            ti = tarfile.TarInfo(name=f"{prefix}/{rel}")
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            if kind == "link":
                ti.type = tarfile.SYMTYPE
                ti.mode = 0o777
                ti.linkname = payload.decode("utf-8")
                tf.addfile(ti)
            else:
                data = git_cmd(repo, "cat-file", "blob", payload)
                ti.type = tarfile.REGTYPE
                ti.mode = 0o755 if is_exec else 0o644
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(raw_tar.getvalue())
    gz_bytes = gz_buf.getvalue()
    a.atomic_write(out_path, gz_bytes, overwrite=args.force)
    digest = hashlib.sha256(gz_bytes).hexdigest()
    print(f"{digest}  {out_path.name}")
    return a.EXIT_OK


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_cmp = sub.add_parser("compose", help="Compose reproducible umbrella + child .arbiv release manifests")
    p_cmp.add_argument("repo", type=Path, help="Git repository root")
    p_cmp.add_argument("revision", nargs="?", default="HEAD", help="Git revision (default: HEAD)")
    p_cmp.add_argument("-o", "--out-dir", type=Path, required=True, help="Output directory outside repo")
    p_cmp.add_argument("--umbrella-name", help="Output filename for umbrella .arbiv (default: <repo>.arbiv)")
    p_cmp.add_argument("--name", help="Optional advisory manifest name for umbrella only")
    p_cmp.add_argument("--mount-dir", action="append",
                       help="Shard a committed subdirectory into an independently mounted child manifest (repeatable)")
    p_cmp.add_argument("--prev-release", type=Path, help="Previous umbrella .arbiv for successor lineage")
    p_cmp.add_argument("--baseline", action="store_true", help="Create baseline umbrella release without parents")
    p_cmp.add_argument("--no-content-root", action="store_true", help="Omit optional recursive content_root on umbrella")
    p_cmp.add_argument("--force", action="store_true", help="Overwrite existing output files")
    p_cmp.set_defaults(fn=cmd_compose)

    p_ver = sub.add_parser("verify", help="Verify umbrella release against pinned Git trees and flattened structure")
    p_ver.add_argument("arbiv", type=Path, help="Umbrella .arbiv release file")
    p_ver.add_argument("--repo", type=Path, default=Path("."), help="Umbrella Git repository root")
    p_ver.add_argument("--expect-manifest-id", help="Expected umbrella manifest_id (64 lowercase hex)")
    p_ver.add_argument("--expect-revision", help="Expected Git revision/tag/commit OID for the umbrella publication")
    p_ver.set_defaults(fn=cmd_verify)

    p_tar = sub.add_parser("tarball", help="Create a deterministic .tar.gz archive directly from a Git revision")
    p_tar.add_argument("repo", type=Path, help="Git repository root (no submodules)")
    p_tar.add_argument("revision", nargs="?", default="HEAD", help="Git revision (default: HEAD)")
    p_tar.add_argument("--subdir", help="Optional committed subdirectory to package standalone")
    p_tar.add_argument("--prefix", required=True, help="Top-level directory prefix inside tarball")
    p_tar.add_argument("-o", "--output", type=Path, required=True, help="Output .tar.gz path outside repo")
    p_tar.add_argument("--force", action="store_true", help="Overwrite existing output file")
    p_tar.set_defaults(fn=cmd_tarball)

    args = ap.parse_args()
    try:
        rc = args.fn(args)
        sys.exit(rc if isinstance(rc, int) else a.EXIT_OK)
    except (OSError, ValueError, a.ArbivError, subprocess.CalledProcessError) as exc:
        ap.exit(1, "error: " + ascii(str(exc)) + "\n")


if __name__ == "__main__":
    main()
