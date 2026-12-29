#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check this local fork's independent native scope without displaying SEL code."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys


def git(root: Path, *args: str) -> bytes:
    return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.PIPE)


def protected_blocks(content: bytes, name: str) -> list[bytes]:
    blocks, current = [], None
    for line in content.splitlines(keepends=True):
        if b'SPDX-SnippetBegin' in line:
            if current is not None:
                raise ValueError(f'{name}: nested protected snippet')
            current = []
        if current is not None:
            current.append(line)
        if b'SPDX-SnippetEnd' in line:
            if current is None:
                raise ValueError(f'{name}: unmatched protected snippet end')
            blocks.append(b''.join(current))
            current = None
    if current is not None:
        raise ValueError(f'{name}: unclosed protected snippet')
    return blocks


def fully_protected(content: bytes) -> bool:
    # Inspect only the file's SPDX license metadata, never use its implementation.
    for line in content.splitlines()[:16]:
        marker = b'SPDX-License-Identifier:'
        if marker in line:
            expression = line.split(marker, 1)[1].strip(b' */\r\n')
            return expression == b'LicenseRef-SEL'
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', default='8bfeff87a', help='upstream v1.4.0 before independent native changes')
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent.parent.parent)
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        base = git(root, 'rev-parse', '--verify', args.base + '^{commit}').decode().strip()
        tracked = git(root, 'ls-tree', '-r', '--name-only', '-z', base).split(b'\0')
        failures, checked, protected_files, protected_count = [], 0, 0, 0
        fully_protected_files = 0
        forbidden = (
            'crates/store/src/backend/composite/',
            'crates/registry/src/schema/',
            'resources/schema/',
        )
        for raw_name in tracked:
            if not raw_name:
                continue
            name = raw_name.decode('utf-8')
            # Inspect all Rust license snippets even when git's status is clean.
            # Do not render or reuse their contents in diagnostics.
            old = git(root, 'show', base + ':' + name)
            if name.endswith('.rs'):
                checked += 1
                blocks = protected_blocks(old, name)
                if blocks:
                    protected_files += 1
                    protected_count += len(blocks)
                    path = root / name
                    if not path.is_file() or protected_blocks(path.read_bytes(), name) != blocks:
                        failures.append(name + ': protected snippet bytes changed')
            complete = name.startswith(forbidden) or '/enterprise/' in name or name.endswith('/enterprise.rs') or fully_protected(old)
            if complete:
                fully_protected_files += 1
                path = root / name
                if not path.is_file() or path.read_bytes() != old:
                    failures.append(name + ': protected implementation/schema changed')
        changed = git(root, 'diff', '--name-only', '-z', base).split(b'\0')
        new = git(root, 'ls-files', '--others', '--exclude-standard', '-z').split(b'\0')
        for raw_name in new:
            if raw_name:
                name = raw_name.decode('utf-8')
                if name.startswith(forbidden) or '/enterprise/' in name or name.endswith('/enterprise.rs') or fully_protected((root / name).read_bytes()):
                    failures.append(name + ': new file in protected scope')
        report = {
            'baseCommit': base,
            'rustFilesChecked': checked,
            'protectedFilesChecked': protected_files,
            'protectedSnippetsChecked': protected_count,
            'fullyProtectedFilesChecked': fully_protected_files,
            'changedTrackedFiles': len([name for name in changed if name]),
            'untrackedFiles': len([name for name in new if name]),
            'failures': failures,
            'passed': not failures,
            'scope': 'Local byte-preservation check; not a license opinion or provenance proof.',
        }
        print(json.dumps(report, indent=2))
        return int(bool(failures))
    except (subprocess.CalledProcessError, OSError, ValueError, UnicodeDecodeError):
        print('Cannot verify local native scope; no protected source content was printed.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
