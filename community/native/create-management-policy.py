#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Create a private, read-only-by-default Community management policy. Never overwrites."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

FEATURES = ['history', 'recovery', 'replicas', 'shards', 'directories', 'provisioning',
            'backups', 'certificates', 'feedback', 'secrets', 'branding']


def account_id(text):
    if text.startswith('jmap:'):
        text = text[5:]
        if not 1 <= len(text) <= 7:
            raise argparse.ArgumentTypeError('Invalid JMAP account ID')
        number = 0
        for symbol in text:
            index = 'abcdefghijklmnopqrstuvwxyz792013'.find(symbol)
            if index < 0:
                raise argparse.ArgumentTypeError('Invalid JMAP account ID')
            number = (number << 5) | index
    else:
        try:
            number = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError('Use a numeric ID or jmap:encoded-id') from None
    if not 0 <= number < 2**32 - 1:
        raise argparse.ArgumentTypeError('Use a regular native account, not the recovery administrator')
    return number


def private_path(path, directory=False):
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Paths must be absolute and contain no parent traversal')
    # Reject symlinked ancestors too. The daemon repeats descriptor checks.
    for ancestor in [path, *path.parents]:
        if stat.S_ISLNK(ancestor.lstat().st_mode):
            raise ValueError('Symlinked paths are not accepted')
    info = path.stat()
    valid_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid_type or info.st_mode & 0o077 or (not directory and info.st_nlink != 1):
        raise ValueError('Configured files/directories must be private regular files/directories')
    if not directory and info.st_size > 65536:
        raise ValueError('Configured documents must be at most 64 KiB')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--origin', required=True, help='Exact HTTPS origin, without trailing slash')
    parser.add_argument('--instance', required=True)
    parser.add_argument('--operator-id', required=True, type=account_id)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--journal-directory', type=Path)
    parser.add_argument('--title', default='Community mail management')
    parser.add_argument('--accent', default='#176b63')
    parser.add_argument('--read', nargs='+', choices=FEATURES, default=FEATURES)
    parser.add_argument('--write', nargs='+', choices=FEATURES, default=[])
    parser.add_argument('--document', action='append', default=[], metavar='FEATURE=/absolute/private.json')
    args = parser.parse_args()
    try:
        url = urlsplit(args.origin)
        try:
            loopback = ipaddress.ip_address(url.hostname or '').is_loopback
        except ValueError:
            loopback = False
        if (url.scheme != 'https' and not (url.scheme == 'http' and loopback)) or not url.hostname or url.username or url.password or url.path or url.query or url.fragment:
            raise ValueError('Origin must be HTTPS (or literal loopback HTTP), with no path or credentials')
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', args.instance):
            raise ValueError('Invalid instance slug')
        if not 1 <= len(args.title.encode()) <= 80 or any(ord(c) < 32 or ord(c) == 127 for c in args.title):
            raise ValueError('Title must be 1..80 UTF-8 bytes without control characters')
        if not re.fullmatch(r'#[0-9a-fA-F]{6}', args.accent):
            raise ValueError('Accent must be #RRGGBB')
        if not set(args.write) <= set(args.read):
            raise ValueError('Write features must also be readable')
        if not args.output.is_absolute() or '..' in args.output.parts:
            raise ValueError('Output must be an absolute private path')
        private_path(args.output.parent, directory=True)
        if args.journal_directory:
            private_path(args.journal_directory, directory=True)
        if args.write and args.journal_directory is None:
            raise ValueError('Writes require an existing private journal directory')
        documents = []
        seen = set()
        for item in args.document:
            feature, separator, text = item.partition('=')
            if not separator or feature not in FEATURES or feature in seen or feature == 'branding':
                raise ValueError('Document needs a unique feature=path; branding uses the new policy itself')
            path = Path(text)
            private_path(path)
            documents.append({'feature': feature, 'path': str(path), 'writable': feature in args.write})
            seen.add(feature)
        # This editor can change title/accent only, never grants/actions/paths.
        documents.append({'feature': 'branding', 'path': str(args.output), 'writable': 'branding' in args.write})
        policy = {'version': 1, 'instance': args.instance, 'origin': args.origin,
                  'title': args.title, 'accent': args.accent,
                  'grants': [{'account_id': args.operator_id, 'read': list(dict.fromkeys(args.read)),
                              'write': list(dict.fromkeys(args.write))}],
                  'documents': documents, 'actions': [],
                  'journal_directory': str(args.journal_directory) if args.journal_directory else None}
        encoded = (json.dumps(policy, indent=2) + '\n').encode()
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        print('Created private management policy. Verify service ownership before restarting Stalwart.')
    except (ValueError, OSError):
        parser.exit(1, 'Could not create policy: check origin, grants, private paths, existing output and ownership.\n')


if __name__ == '__main__':
    main()
