#!/usr/bin/env python3
"""Integration smoke tests; requires Arbiv repo and Git."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from _arbiv_ref import ARBIV_CLI, ARBIV_ROOT, ROOT, arbiv as a

os.environ['ARBIV_REPO'] = str(ARBIV_ROOT)


def run(*cmd, fail=False, cwd=None):
    p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if (p.returncode != 0) != fail:
        raise RuntimeError((cmd, p.returncode, p.stdout, p.stderr))
    return p


def tool(script, *args, **kw):
    return run(sys.executable, ROOT / script, *args, **kw)


def arbiv_cli(*args, **kw):
    return run(sys.executable, ARBIV_CLI, *args, **kw)


def smoke():
    snap = 'examples/snapshot.py'
    attrs_tool = 'examples/attrs.py'
    run('git', 'init', '-q')
    run('git', 'config', 'user.email', 'test@example.org')
    run('git', 'config', 'user.name', 'Test')
    run('git', 'config', 'commit.gpgsign', 'false')
    for branch in ('base', 'left', 'right'):
        if branch != 'base':
            run('git', 'checkout', '-qb', branch, 'anchor')
        Path(branch).write_bytes(branch.encode('ascii'))
        run('git', 'add', branch)
        run('git', 'commit', '-qm', branch)
        extra = [] if branch == 'base' else ['--parent', 'base.arbiv']
        tool(snap, 'git', 'HEAD', *extra, '-o', branch + '.arbiv')
        if branch == 'base':
            run('git', 'tag', 'anchor')
    run('git', 'merge', '--no-ff', '-qm', 'merge', 'left')
    tool(snap, 'git', 'HEAD', '--parent', 'left.arbiv', '-o', 'bad.arbiv', fail=True)
    for name, parents in [('m', ['left', 'right']), ('n', ['right', 'left'])]:
        tool(snap, 'git', 'HEAD', '--parent', parents[0] + '.arbiv',
             '--parent', parents[1] + '.arbiv', '-o', name + '.arbiv')
    a.check(Path('m.arbiv').read_bytes() == Path('n.arbiv').read_bytes(),
            'Parent input order changed snapshot')
    # Release-mode lineage allows skipping intermediate commits (merge descends from base)
    tool(snap, 'git', 'HEAD', '--lineage', 'releases', '--parent', 'base.arbiv', '-o', 'rel.arbiv')
    rel_info = a.load_arbiv_file(Path('rel.arbiv'))[2]
    base_mid = a.load_arbiv_file(Path('base.arbiv'))[2]['manifest_id']
    a.check(rel_info['manifest']['parents'] == [base_mid], 'Release parent mismatch')
    # Non-canonical Git revision string (not a full hex OID) in parent metadata must fail
    tool(attrs_tool, 'base.arbiv',
         '--set', 'arbiv.git.v1={"commit":"anchor","git_parents":[]}',
         '-o', 'forged-parent.arbiv')
    bad_rel = tool(snap, 'git', 'HEAD', '--lineage', 'releases',
                   '--parent', 'forged-parent.arbiv', '-o', 'bad-rel.arbiv', fail=True)
    a.check(b'canonical lowercase hex' in bad_rel.stderr, 'Non-canonical Git commit ID was accepted')
    tool(attrs_tool, 'm.arbiv',
         '--set', 'backup_pq_key={"alg":"slh-dsa-sha2-256s","pubkey_sha256":{"$hex":"' + 'ab' * 32 + '"}}',
         '-o', 'm-attrs.arbiv')
    tool(attrs_tool, 'm.arbiv', '--revision', '--set', 'note="revised"', '-o', 'm-rev.arbiv')
    m_orig = a.load_arbiv_file(Path('m.arbiv'))[2]
    m_att = a.load_arbiv_file(Path('m-attrs.arbiv'))[2]
    m_rev = a.load_arbiv_file(Path('m-rev.arbiv'))[2]
    a.check(m_orig['manifest_id'] != m_att['manifest_id'], 'attrs should change manifest_id')
    a.check(m_orig['manifest']['content_root'] == m_att['manifest']['content_root'], 'attrs changed content_root')
    a.check(m_orig['manifest']['struct_root'] == m_att['manifest']['struct_root'], 'attrs changed struct_root')
    a.check(m_att['manifest']['attrs']['backup_pq_key']['pubkey_sha256'] == bytes.fromhex('ab' * 32), 'bstr $hex mismatch')
    a.check(m_att['manifest']['parents'] == m_orig['manifest']['parents'], 'Default attrs edit altered parents')
    a.check(m_rev['manifest']['parents'] == [m_orig['manifest_id']], '--revision did not set parent to input manifest_id')
    # E1: Identity-neutral attrs edit preserves entire wrapper (including extensions) verbatim
    w_noop, _, _, _ = a.load_arbiv_file(Path('m-rev.arbiv'))
    w_noop['org.example.ext'] = {'keep': True}
    Path('m-rev-ext.arbiv').write_bytes(a.cbor_encode(w_noop))
    tool(attrs_tool, 'm-rev-ext.arbiv', '--set', 'note="revised"', '-o', 'm-rev-noop.arbiv')
    a.check(Path('m-rev-noop.arbiv').read_bytes() == Path('m-rev-ext.arbiv').read_bytes(),
            'Identity-neutral attrs edit did not preserve original wrapper verbatim')
    tool(attrs_tool, 'm.arbiv', '--set', 'dup={"a":1,"a":2}', '-o', 'bad-attrs.arbiv', fail=True)
    # --revision alone on an attr-less archive creates a valid parent-linked revision without empty attrs
    plain_dir = Path('plain_dir')
    plain_dir.mkdir()
    (plain_dir / 'a.txt').write_bytes(b'hello')
    arbiv_cli('create', plain_dir, '-o', 'plain.arbiv')
    tool(attrs_tool, 'plain.arbiv', '--revision', '-o', 'plain-rev.arbiv')
    plain_orig = a.load_arbiv_file(Path('plain.arbiv'))[2]
    plain_rev = a.load_arbiv_file(Path('plain-rev.arbiv'))[2]
    a.check('attrs' not in plain_rev['manifest'], 'Revision-only edit should not inject empty attrs')
    a.check(plain_rev['manifest']['parents'] == [plain_orig['manifest_id']], 'Revision-only parent mismatch')
    # R2: attrs.py refuses an established mounted-graph inconsistency (e.g., mismatched child struct_root)
    plain_raw = a.decode_wrapper(Path('plain.arbiv').read_bytes())['manifest']
    bad_mnt_raw, _ = a.build_manifest(
        mode='set',
        mounts=[{'path': [b'sub'], 'manifest_id': plain_orig['manifest_id'], 'struct_root': b'\x00' * 32}],
    )
    Path('bad-mounted.arbiv').write_bytes(a.cbor_encode({
        'manifest': bad_mnt_raw,
        'manifests': {plain_orig['manifest_id']: plain_raw},
    }))
    p_r2 = tool(attrs_tool, 'bad-mounted.arbiv', '--set', 'note="x"', '-o', 'bad-mounted-out.arbiv', fail=True)
    a.check(b'struct_root mismatch' in p_r2.stderr, f'R2 unexpected attrs.py stderr: {p_r2.stderr!r}')

    if os.name == 'posix':
        folder = Path('folder')
        (folder / 'empty').mkdir(parents=True)
        (folder / 'empty' / 'dangling').symlink_to('../missing')
        (folder / 'cycle').symlink_to('.')
        (folder / 'data').write_bytes(b'local file')
        arbiv_cli('create', folder, '-o', 'strict.arbiv', fail=True)
        out = arbiv_cli('create', folder, '--skip-symlinks', '-o', 'skip.arbiv')
        a.check(out.stderr.count(b'skipped symlink/junction:') == 2, 'Expected two skipped links')
        tool(snap, 'posix', folder, '-o', 'posix.arbiv')
        skip_info = a.load_arbiv_file(Path('skip.arbiv'))[2]
        m1 = skip_info['manifest']
        posix_info = a.load_arbiv_file(Path('posix.arbiv'))[2]
        m2 = posix_info['manifest']
        a.check([f['path'] for f in skip_info['live_files']] == [[b'data']], 'Skipped links appeared in live_files')
        a.check(skip_info['empty_dirs'] == [(b'empty',)], 'Link-only directory should be empty in core view')
        for name in ('content_root', 'struct_root'):
            a.check(m1[name] == m2[name], 'Core root changed: ' + name)
        a.check(len(m2['attrs']['arbiv.links.v1']) == 2,
                'Missing recorded links')
        a.check('arbiv.posix.v1' in posix_info['live_files'][0].get('attrs', {}),
                'Missing per-file POSIX occurrence attrs')
        a.check('arbiv.posix.v1' in posix_info['dir_attrs'].get((b'empty',), {}),
                'Missing per-directory POSIX occurrence attrs')
        a.check('arbiv.posix.v1' in posix_info['dir_attrs'].get((), {}),
                'Missing root-directory POSIX occurrence attrs (entry_attrs[0])')
        arbiv_cli('verify', 'posix.arbiv', folder)

    # Release composition & verification smoke tests (Criteria 1-10, 12, 13 + deterministic tarball)
    rel_tool = 'examples/release.py'
    sub_a = Path('rel_sub_a').resolve()
    sub_b = Path('rel_sub_b').resolve()
    umb = Path('rel_umbrella').resolve()
    for rdir, fname, body in ((sub_a, 'core.txt', b'core-v1'), (sub_b, 'tool.txt', b'tool-v1')):
        rdir.mkdir()
        run('git', 'init', '-q', cwd=rdir)
        run('git', 'config', 'user.email', 'test@example.org', cwd=rdir)
        run('git', 'config', 'user.name', 'Test', cwd=rdir)
        run('git', 'config', 'commit.gpgsign', 'false', cwd=rdir)
        (rdir / fname).write_bytes(body)
        run('git', 'add', fname, cwd=rdir)
        if fname == 'tool.txt':
            (rdir / 'run.sh').write_bytes(b'#!/bin/sh\necho ok\n')
            run('git', 'add', 'run.sh', cwd=rdir)
            run('git', 'update-index', '--chmod=+x', 'run.sh', cwd=rdir)
        run('git', 'commit', '-qm', 'init', cwd=rdir)
    umb.mkdir()
    run('git', 'init', '-q', cwd=umb)
    run('git', 'config', 'user.email', 'test@example.org', cwd=umb)
    run('git', 'config', 'user.name', 'Test', cwd=umb)
    run('git', 'config', 'commit.gpgsign', 'false', cwd=umb)
    (umb / 'README.md').write_bytes(b'# Umbrella\n')
    run('git', 'add', 'README.md', cwd=umb)
    run('git', '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', str(sub_a), 'mod_a', cwd=umb)
    run('git', '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', str(sub_b), 'mod_b', cwd=umb)
    run('git', 'commit', '-qm', 'rel-1', cwd=umb)

    # Criterion 3: general-purpose snapshot.py git STILL rejects submodules
    p_sub_fail = run(sys.executable, ROOT / snap, 'git', 'HEAD', '--baseline', '-o', str(Path('nope.arbiv').resolve()),
                     cwd=umb, fail=True)
    a.check(b'submodule' in p_sub_fail.stderr, 'snapshot.py git failed to reject submodule')

    # Criterion 1: advance submodule local HEAD WITHOUT updating umbrella Gitlink -> compose must archive pinned OID!
    mod_b_co = umb / 'mod_b'
    run('git', 'config', 'user.email', 'test@example.org', cwd=mod_b_co)
    run('git', 'config', 'user.name', 'Test', cwd=mod_b_co)
    run('git', 'config', 'commit.gpgsign', 'false', cwd=mod_b_co)
    (mod_b_co / 'tool.txt').write_bytes(b'tool-v2-unpinned')
    run('git', 'add', 'tool.txt', cwd=mod_b_co)
    run('git', 'commit', '-qm', 'unpinned-v2', cwd=mod_b_co)

    # Criterion 12: refuse output inside source repo
    tool(rel_tool, 'compose', umb, 'HEAD', '--baseline', '-o', umb / 'bad_out', fail=True)

    rel1_a = Path('rel1_a').resolve()
    rel1_b = Path('rel1_b').resolve()
    tool(rel_tool, 'compose', umb, 'HEAD', '--baseline', '-o', rel1_a)
    tool(rel_tool, 'compose', umb, 'HEAD', '--baseline', '-o', rel1_b)
    # Criterion 9: byte-for-byte reproducibility across repeated builds
    for fn in ('rel_umbrella.arbiv', 'mod_a.arbiv', 'mod_b.arbiv'):
        a.check((rel1_a / fn).read_bytes() == (rel1_b / fn).read_bytes(), f'Non-reproducible output: {fn}')
    # Criterion 12: overwrite refusal without --force
    tool(rel_tool, 'compose', umb, 'HEAD', '--baseline', '-o', rel1_a, fail=True)
    # Criteria 4, 7, 8, 13: verify complete release, .gitmodules inclusion, payloads, and flattened scope-3 equivalence
    u1_w, _, u1_info, u1_bund = a.load_arbiv_file(rel1_a / 'rel_umbrella.arbiv')
    a.check(any(f['path'] == [b'.gitmodules'] for f in u1_info['live_files']), 'Expected .gitmodules in umbrella files')
    tool(rel_tool, 'verify', rel1_a / 'rel_umbrella.arbiv', '--repo', umb,
         '--expect-manifest-id', u1_info['manifest_id'].hex(), '--expect-revision', 'HEAD')

    # Verify release.py rejects truthy non-bool executable metadata and non-map Git entry_attrs
    _, _, b1_check_info, _ = a.load_arbiv_file(rel1_a / 'mod_b.arbiv')
    for bad_git_attr, needle in (
        ({'executable': 'false'}, b'expected boolean True'),
        ({'executable': 1}, b'expected boolean True'),
        ('not-a-map', b'expected map'),
    ):
        bad_files = []
        for fe in b1_check_info['live_files']:
            copy_fe = dict(fe)
            if fe['path'] == [b'run.sh']:
                copy_fe['attrs'] = {'arbiv.git.v1': bad_git_attr}
            bad_files.append(copy_fe)
        bad_child_raw, bad_child_info = a.build_manifest(
            mode='set', live_files=bad_files, attrs=b1_check_info['manifest']['attrs'],
        )
        bad_mounts = [
            {**mt, 'manifest_id': bad_child_info['manifest_id']}
            if mt['path'] == [b'mod_b'] else mt
            for mt in u1_info['mounts']
        ]
        bad_u_raw, _ = a.build_manifest(
            mode='set', live_files=u1_info['live_files'], empty_dirs=u1_info['empty_dirs'],
            mounts=bad_mounts, attrs=u1_info['manifest']['attrs'],
            content_root_override=u1_info['manifest']['content_root'],
        )
        bad_bundles = dict(u1_w['manifests'])
        bad_bundles.pop(b1_check_info['manifest_id'])
        bad_bundles[bad_child_info['manifest_id']] = bad_child_raw
        bad_u_path = Path('bad_exec_umbrella.arbiv').resolve()
        bad_u_path.write_bytes(a.cbor_encode({'manifest': bad_u_raw, 'manifests': bad_bundles}))
        p_bad_ex = tool(rel_tool, 'verify', bad_u_path, '--repo', umb, fail=True)
        a.check(needle in p_bad_ex.stderr, f'Expected {needle!r} in stderr, got {p_bad_ex.stderr!r}')

    # Criterion 10: commit updated Gitlink for mod_b ONLY -> successor release reuses mod_a unchanged
    run('git', 'add', 'mod_b', cwd=umb)
    run('git', 'commit', '-qm', 'rel-2', cwd=umb)
    rel2 = Path('rel2').resolve()
    tool(rel_tool, 'compose', umb, 'HEAD', '--prev-release', rel1_a / 'rel_umbrella.arbiv', '-o', rel2)
    tool(rel_tool, 'verify', rel2 / 'rel_umbrella.arbiv', '--repo', umb)
    # R8: --expect-revision fails when pointing at a different commit than the release's declared commit
    p_bad_rev = tool(rel_tool, 'verify', rel1_a / 'rel_umbrella.arbiv', '--repo', umb,
                     '--expect-revision', 'HEAD', fail=True)
    a.check(b'expected revision' in p_bad_rev.stderr, f'Unexpected --expect-revision error: {p_bad_rev.stderr!r}')

    _, _, a1_info, _ = a.load_arbiv_file(rel1_a / 'mod_a.arbiv')
    _, _, a2_info, _ = a.load_arbiv_file(rel2 / 'mod_a.arbiv')
    _, _, b1_info, _ = a.load_arbiv_file(rel1_a / 'mod_b.arbiv')
    _, _, b2_info, _ = a.load_arbiv_file(rel2 / 'mod_b.arbiv')
    _, _, u2_info, _ = a.load_arbiv_file(rel2 / 'rel_umbrella.arbiv')
    a.check((rel1_a / 'mod_a.arbiv').read_bytes() == (rel2 / 'mod_a.arbiv').read_bytes(),
            'Unchanged submodule child manifest changed across successor release')
    a.check(a1_info['manifest_id'] == a2_info['manifest_id'], 'Unchanged child manifest_id differed')
    a.check(b1_info['manifest_id'] != b2_info['manifest_id'], 'Changed child manifest_id did not change')
    a.check(b2_info['manifest']['parents'] == [b1_info['manifest_id']], 'Changed child parent lineage mismatch')
    a.check(u2_info['manifest']['parents'] == [u1_info['manifest_id']], 'Umbrella parent lineage mismatch')
    u2_mount_ids = {tuple(m['path']): m['manifest_id'] for m in u2_info['mounts']}
    a.check(u2_mount_ids[(b'mod_a',)] == a1_info['manifest_id'] and u2_mount_ids[(b'mod_b',)] == b2_info['manifest_id'],
            'Umbrella successor mounts did not reuse unchanged child ID')

    # Deterministic tarball generation (rejects submodules & output inside repo)
    tar1 = Path('sub_a_1.tar.gz').resolve()
    tar2 = Path('sub_a_2.tar.gz').resolve()
    tool(rel_tool, 'tarball', sub_a, 'HEAD', '--prefix', 'sub-a-v1.0.0', '-o', tar1)
    tool(rel_tool, 'tarball', sub_a, 'HEAD', '--prefix', 'sub-a-v1.0.0', '-o', tar2)
    a.check(tar1.read_bytes() == tar2.read_bytes(), 'Tarball output was not byte-for-byte deterministic')
    tool(rel_tool, 'tarball', umb, 'HEAD', '--prefix', 'umb', '-o', Path('bad.tar.gz').resolve(), fail=True)
    tool(rel_tool, 'tarball', sub_a, 'HEAD', '--prefix', 'sub-a', '-o', sub_a / 'inside.tar.gz', fail=True)

    # Monorepo --mount-dir sharded release & unchanged-component reuse + tarball --subdir
    mono = Path('rel_monorepo').resolve()
    (mono / 'comp_a').mkdir(parents=True)
    (mono / 'comp_b').mkdir(parents=True)
    run('git', 'init', '-q', cwd=mono)
    run('git', 'config', 'user.email', 'test@example.org', cwd=mono)
    run('git', 'config', 'user.name', 'Test', cwd=mono)
    run('git', 'config', 'commit.gpgsign', 'false', cwd=mono)
    (mono / 'README.md').write_bytes(b'# Monorepo\n')
    (mono / 'comp_a' / 'core.txt').write_bytes(b'core-v1')
    (mono / 'comp_b' / 'app.txt').write_bytes(b'app-v1')
    run('git', 'add', '.', cwd=mono)
    run('git', 'commit', '-qm', 'mono-v1', cwd=mono)

    mrel1 = Path('mrel1').resolve()
    tool(rel_tool, 'compose', mono, 'HEAD', '--baseline',
         '--mount-dir', 'comp_a', '--mount-dir', 'comp_b', '-o', mrel1)
    tool(rel_tool, 'verify', mrel1 / 'rel_monorepo.arbiv', '--repo', mono)

    # Modify comp_b only -> successor release reuses comp_a.arbiv byte-for-byte verbatim!
    (mono / 'comp_b' / 'app.txt').write_bytes(b'app-v2')
    run('git', 'add', 'comp_b/app.txt', cwd=mono)
    run('git', 'commit', '-qm', 'mono-v2', cwd=mono)
    mrel2 = Path('mrel2').resolve()
    tool(rel_tool, 'compose', mono, 'HEAD', '--prev-release', mrel1 / 'rel_monorepo.arbiv',
         '--mount-dir', 'comp_a', '--mount-dir', 'comp_b', '-o', mrel2)
    tool(rel_tool, 'verify', mrel2 / 'rel_monorepo.arbiv', '--repo', mono)

    a.check((mrel1 / 'comp_a.arbiv').read_bytes() == (mrel2 / 'comp_a.arbiv').read_bytes(),
            'Unchanged monorepo component manifest changed across successor release')
    _, _, ma1_i, _ = a.load_arbiv_file(mrel1 / 'comp_a.arbiv')
    _, _, mb1_i, _ = a.load_arbiv_file(mrel1 / 'comp_b.arbiv')
    _, _, mb2_i, _ = a.load_arbiv_file(mrel2 / 'comp_b.arbiv')
    _, _, mu2_i, _ = a.load_arbiv_file(mrel2 / 'rel_monorepo.arbiv')
    a.check(mb2_i['manifest']['parents'] == [mb1_i['manifest_id']], 'Changed monorepo child parent mismatch')
    mu2_mids = {tuple(m['path']): m['manifest_id'] for m in mu2_i['mounts']}
    a.check(mu2_mids[(b'comp_a',)] == ma1_i['manifest_id'] and mu2_mids[(b'comp_b',)] == mb2_i['manifest_id'],
            'Monorepo umbrella mounts did not reuse unchanged child ID')

    # F8: Monorepo compose reuse must reject forged git_parents on retained child (matching verify)
    mw1, _, mu1_i, _ = a.load_arbiv_file(mrel1 / 'rel_monorepo.arbiv')
    bad_ma_attrs = {**ma1_i['manifest']['attrs']}
    bad_ma_attrs['arbiv.git.v1'] = {**bad_ma_attrs['arbiv.git.v1'], 'git_parents': ['0' * 40]}
    bad_ma_raw, bad_ma_i = a.build_manifest(
        mode='set', live_files=ma1_i['live_files'], empty_dirs=ma1_i['empty_dirs'], attrs=bad_ma_attrs,
    )
    bad_m_mounts = [
        {**mt, 'manifest_id': bad_ma_i['manifest_id']} if mt['path'] == [b'comp_a'] else mt
        for mt in mu1_i['mounts']
    ]
    bad_mu_raw, _ = a.build_manifest(
        mode='set', live_files=mu1_i['live_files'], empty_dirs=mu1_i['empty_dirs'],
        mounts=bad_m_mounts, attrs=mu1_i['manifest']['attrs'],
        content_root_override=mu1_i['manifest']['content_root'],
    )
    bad_m_bund = dict(mw1['manifests'])
    bad_m_bund.pop(ma1_i['manifest_id'])
    bad_m_bund[bad_ma_i['manifest_id']] = bad_ma_raw
    bad_mrel1 = Path('bad_mrel1.arbiv').resolve()
    bad_mrel1.write_bytes(a.cbor_encode({'manifest': bad_mu_raw, 'manifests': bad_m_bund}))
    p_f8 = tool(rel_tool, 'compose', mono, 'HEAD', '--prev-release', bad_mrel1,
                '--mount-dir', 'comp_a', '--mount-dir', 'comp_b', '-o', Path('mrel_f8_fail').resolve(), fail=True)
    a.check(b'git_parents mismatch' in p_f8.stderr, f'F8 unexpected stderr: {p_f8.stderr!r}')
    mtar1, mtar2 = Path('mono_a_1.tar.gz').resolve(), Path('mono_a_2.tar.gz').resolve()
    tool(rel_tool, 'tarball', mono, 'HEAD', '--subdir', 'comp_a', '--prefix', 'comp-a-v1', '-o', mtar1)
    tool(rel_tool, 'tarball', mono, 'HEAD', '--subdir', 'comp_a', '--prefix', 'comp-a-v1', '-o', mtar2)
    a.check(mtar1.read_bytes() == mtar2.read_bytes(), 'Subdir tarball was not deterministic')


if __name__ == '__main__':
    original = Path.cwd()
    with tempfile.TemporaryDirectory() as td:
        try:
            os.chdir(td)
            smoke()
        finally:
            os.chdir(original)
    print('Example smoke tests passed.')
