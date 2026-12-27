#!/usr/bin/env python3
"""Two example set snapshot producers. Run from a checkout of Arbiv."""
import argparse
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from _arbiv_ref import arbiv as a

LINKS = 'arbiv.links.v1'
POSIX = 'arbiv.posix.v1'
GIT = 'arbiv.git.v1'


def add_file(files, path, source, attrs=None):
    size, _, root, _, _ = a.hash_file_stream(source)
    entry = {'path': list(path), 'length': size, 'file_root': root}
    if attrs:
        entry['attrs'] = attrs
    files.append(entry)


def write_snapshot(output, files, dirs, links, attrs, parents, dir_attrs=None):
    files.sort(key=lambda f: f['path'])
    links.sort(key=lambda link: link['path'])
    if links:
        attrs[LINKS] = links
    a.check_disjoint_paths([tuple(e['path']) for e in files + links])
    # A directory with only extension links is empty to a core reader.
    nonempty = {tuple(f['path'][:-1]) for f in files} | {d[:-1] for d in dirs}
    empty = [list(d) for d in sorted(dirs - nonempty)]
    raw, info = a.build_manifest(
        mode='set', live_files=files, empty_dirs=empty,
        dir_attrs=dir_attrs, attrs=(attrs if attrs else None), parents=list(parents),
    )
    a.atomic_write(output, a.cbor_encode({'manifest': raw}), overwrite=False)
    print('manifest_id:', info['manifest_id'].hex())
    print('files:', len(files), 'recorded links:', len(links))


def posix_snapshot(args):
    a.check(os.name == 'posix', 'This example requires POSIX')
    a.check(not args.user_xattrs or (sys.platform.startswith('linux') and
            hasattr(os, 'listxattr')), 'Linux xattr support required')
    a.check(stat.S_ISDIR(os.lstat(args.source).st_mode),
            'Use a real directory, not a symlink')
    base = args.source.resolve()
    a.check(base not in args.output.resolve().parents, 'Output inside source')
    s_root = os.lstat(base)
    root_row = {'kind': 'dir', 'mode': stat.S_IMODE(s_root.st_mode),
                'uid': s_root.st_uid, 'gid': s_root.st_gid, 'mtime_ns': s_root.st_mtime_ns}
    if args.user_xattrs:
        names = os.listxattr(base, follow_symlinks=False)
        root_row['xattrs'] = [[os.fsencode(n), os.getxattr(base, n, follow_symlinks=False)]
                              for n in sorted(names, key=os.fsencode) if n.startswith('user.')]
    files, dirs, links, link_records = [], set(), [], []
    dir_attrs = {(): {POSIX: root_row}}

    def walk(current, prefix):
        with os.scandir(current) as entries:
            children = sorted(entries, key=lambda e: os.fsencode(e.name))
        for ent in children:
            path = prefix + (os.fsencode(ent.name),)
            a.validate_path(list(path))
            s = ent.stat(follow_symlinks=False)
            mode = s.st_mode
            row = {'mode': stat.S_IMODE(mode), 'uid': s.st_uid,
                   'gid': s.st_gid, 'mtime_ns': s.st_mtime_ns}
            if stat.S_ISLNK(mode):
                target = os.readlink(os.fsencode(ent.path))
                links.append({'path': list(path), 'target': target})
                row['path'] = list(path)
                row['kind'] = 'symlink'
                link_records.append(row)
            elif stat.S_ISDIR(mode):
                row['kind'] = 'dir'
                if args.user_xattrs:
                    names = os.listxattr(ent.path, follow_symlinks=False)
                    row['xattrs'] = [[os.fsencode(n), os.getxattr(
                        ent.path, n, follow_symlinks=False)]
                        for n in sorted(names, key=os.fsencode) if n.startswith('user.')]
                dirs.add(path)
                dir_attrs[path] = {POSIX: row}
                walk(Path(ent.path), path)
            elif stat.S_ISREG(mode):
                row['kind'] = 'file'
                if args.user_xattrs:
                    names = os.listxattr(ent.path, follow_symlinks=False)
                    row['xattrs'] = [[os.fsencode(n), os.getxattr(
                        ent.path, n, follow_symlinks=False)]
                        for n in sorted(names, key=os.fsencode) if n.startswith('user.')]
                add_file(files, path, Path(ent.path), attrs={POSIX: row})
            else:
                raise a.ArbivError('Unsupported special file: ' + ascii(ent.path))

    walk(base, ())
    attrs = {}
    if link_records:
        link_records.sort(key=lambda row: row['path'])
        attrs[POSIX] = link_records
    write_snapshot(args.output, files, dirs, links, attrs, [], dir_attrs=dir_attrs)


def git(*args, **kwargs):
    return subprocess.run(['git', '--no-replace-objects', *args], check=True,
                          stdout=kwargs.get('stdout', subprocess.PIPE)).stdout


def is_git_ancestor(ancestor_oid: str, desc_oid: str) -> bool:
    p = subprocess.run(['git', '--no-replace-objects', 'merge-base', '--is-ancestor',
                        ancestor_oid, desc_oid], check=False)
    return p.returncode == 0


def git_snapshot(args):
    a.check(not args.revision.startswith('-'), 'Expected a revision')
    oid = git('rev-parse', '--verify', args.revision + '^{commit}').strip().decode('ascii')
    header = git('cat-file', 'commit', oid).split(b'\n\n', 1)[0]
    ancestry = [line[7:].decode('ascii') for line in header.split(b'\n')
                if line.startswith(b'parent ')]
    a.check(len(set(ancestry)) == len(ancestry), 'Duplicate Git parent IDs')
    declared = {}
    for filename in args.parent:
        info = a.load_arbiv_file(filename)[2]
        m = info['manifest']
        g = m.get('attrs', {}).get(GIT)
        a.check(isinstance(g, dict) and isinstance(g.get('commit'), str),
                'Parent does not declare Git snapshot metadata')
        key = g['commit']
        a.check(len(key) == len(oid) and all(c in '0123456789abcdef' for c in key),
                'Parent Git commit must be a canonical lowercase hex object ID')
        a.check(key not in declared, 'Duplicate Git parent snapshot')
        if args.lineage == 'commits':
            a.check(key in ancestry, 'Unexpected Git parent (not a direct parent commit)')
        else:
            a.check(key != oid and is_git_ancestor(key, oid),
                    'Parent snapshot commit is not a strict Git ancestor')
        declared[key] = info['manifest_id']
    if args.baseline:
        a.check(not declared, '--baseline conflicts with --parent')
    elif args.lineage == 'commits':
        a.check(set(declared) == set(ancestry),
                'Supply each direct parent snapshot or use --baseline')
    else:
        a.check(bool(declared) or not ancestry,
                'Supply at least one ancestor release --parent or use --baseline')
    files, dirs, links = [], set(), []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / 'blob'
        for record in git('ls-tree', '-rz', '--full-tree', oid).split(b'\0'):
            if not record:
                continue
            meta, name = record.split(b'\t', 1)
            mode, kind, blob = meta.split()
            path = a.validate_path(name.split(b'/'))
            dirs.update(path[:i] for i in range(1, len(path)))
            a.check(kind == b'blob' and mode in (b'100644', b'100755', b'120000'),
                    'Unsupported Git entry (including submodule): ' + ascii(name))
            if mode == b'120000':
                links.append({'path': list(path), 'target': git('cat-file', 'blob', blob)})
            else:
                with tmp.open('wb') as out:
                    git('cat-file', 'blob', blob, stdout=out)
                f_attrs = {GIT: {'executable': True}} if mode == b'100755' else None
                add_file(files, path, tmp, attrs=f_attrs)
    attrs = {GIT: {'commit': oid, 'git_parents': ancestry}}
    write_snapshot(args.output, files, dirs, links, attrs, declared.values())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(required=True)
    p = sub.add_parser('posix')
    p.add_argument('source', type=Path)
    p.add_argument('--user-xattrs', action='store_true')
    p.set_defaults(run=posix_snapshot)
    g = sub.add_parser('git')
    g.add_argument('revision')
    g.add_argument('--parent', type=Path, action='append', default=[])
    g.add_argument('--baseline', action='store_true')
    g.add_argument('--lineage', choices=('commits', 'releases'), default='commits',
                   help='Parent check: direct Git parents (commits) or strict ancestors (releases)')
    g.set_defaults(run=git_snapshot)
    for cmd in (g, p):
        cmd.add_argument('-o', '--output', type=Path, required=True)
    args = ap.parse_args()
    try:
        args.run(args)
    except (OSError, a.ArbivError, subprocess.CalledProcessError) as exc:
        ap.exit(1, 'error: ' + ascii(str(exc)) + '\n')


if __name__ == '__main__':
    main()
