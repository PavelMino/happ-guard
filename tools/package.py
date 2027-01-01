#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Happ Guard contributors
"""Build a source ZIP from an explicit list. Never traverse the local checkout."""
import ast
import hashlib
from pathlib import Path
import re
import stat
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    '.gitattributes',
    '.gitignore',
    'LICENSE',
    'README.md',
    'SECURITY.md',
    'happ_guard.py',
    'tests/__init__.py',
    'tests/test_cli.py',
    'tests/test_guard.py',
    'tests/test_migration.py',
    'tests/test_sync.py',
    'tests/test_upgrades.py',
    'tools/package.py',
)


def source_bytes(name):
    path = ROOT / name
    if not path.is_file() or path.resolve() != path:
        raise ValueError(f'Expected a regular, non-symlink source file: {name}')
    data = path.read_bytes()
    text = data.decode('utf-8')
    if '\x00' in text or '\r' in text:
        raise ValueError(f'Expected UTF-8 text with LF endings: {name}')
    if name.endswith('.py'):
        ast.parse(text, filename=name, feature_version=(3, 10))
    return data


def build():
    files = {name: source_bytes(name) for name in FILES}
    version = re.search(rb"^VERSION = '(\d+\.\d+\.\d+)'$", files['happ_guard.py'], re.M)
    if not version:
        raise ValueError('Missing VERSION')
    folder = ROOT / 'dist'
    if folder.is_symlink():
        raise ValueError('dist must be a local directory')
    folder.mkdir(exist_ok=True)
    target = folder / ('happ-guard-' + version[1].decode('ascii') + '.zip')
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        draft = Path(temp) / target.name
        with zipfile.ZipFile(draft, 'w') as archive:
            for name, data in files.items():
                entry = zipfile.ZipInfo('happ-guard/' + name)
                entry.create_system = 3
                perms = 0o755 if name in ('happ_guard.py', 'tools/package.py') else 0o644
                entry.external_attr = (stat.S_IFREG | perms) << 16
                archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        with zipfile.ZipFile(draft) as check:
            if check.testzip() is not None or len(check.namelist()) != len(FILES):
                raise ValueError('Archive verification failed')
        draft.replace(target)
    print(hashlib.sha256(target.read_bytes()).hexdigest(), target.relative_to(ROOT))


if __name__ == '__main__':
    build()
