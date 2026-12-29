# SPDX-License-Identifier: AGPL-3.0-only
"""Private generator I/O. Root and the effective UID are the trust boundary.

Kept identical in the two standalone companion deploy directories.
"""
import os
from pathlib import Path
import stat


def _check(ok):
    if not ok:
        raise ValueError('private file ownership, permissions or identity rejected')


def _directory(meta, private):
    return stat.S_ISDIR(meta.st_mode) and (
        meta.st_uid == os.geteuid() and not meta.st_mode & 0o077 if private else
        meta.st_uid in (0, os.geteuid()) and
        (not meta.st_mode & 0o022 or meta.st_uid == 0 and meta.st_mode & stat.S_ISVTX))


def _parent(path, private):
    value = Path(path)
    _check('..' not in value.parts and len(os.fsencode(value)) <= 4096)
    value = Path(os.path.abspath(value))
    _check(1 < len(value.parts) <= 128)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open('/', flags)
    try:
        _check(_directory(os.fstat(parent), False))
        for part in value.parts[1:-1]:
            next_fd = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = next_fd
            _check(_directory(os.fstat(parent), False))
        _check(_directory(os.fstat(parent), private))
        return parent, value.name
    except BaseException:
        os.close(parent)
        raise


def _same(parent, name, descriptor):
    meta = os.fstat(descriptor)
    entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
    _check(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
           and not meta.st_mode & 0o077 and meta.st_nlink == 1)
    _check((meta.st_dev, meta.st_ino, meta.st_uid, meta.st_mode, meta.st_nlink)
           == (entry.st_dev, entry.st_ino, entry.st_uid, entry.st_mode, entry.st_nlink))
    return meta


def read_private(path, limit):
    _check(type(limit) is int and 0 <= limit <= 65536)
    parent, name = _parent(path, False)
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
        try:
            _check(_same(parent, name, descriptor).st_size <= limit)
            value = bytearray()
            while len(value) <= limit:
                part = os.read(descriptor, limit + 1 - len(value))
                if not part:
                    break
                value.extend(part)
            _check(len(value) <= limit)
            _same(parent, name, descriptor)
            return bytes(value)
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def create_private(path, value):
    _check(isinstance(value, bytes) and len(value) <= 65536)
    parent, name = _parent(path, True)
    try:
        descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                             | os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=parent)
        try:
            _same(parent, name, descriptor)
            with os.fdopen(descriptor, 'wb', closefd=False) as output:
                output.write(value)
                output.flush()
                os.fsync(descriptor)
            _same(parent, name, descriptor)
            os.fsync(parent)
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)
