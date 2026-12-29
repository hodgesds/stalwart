#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Connect existing history readers to one local collector without exposing its other credentials."""
import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import stat
from urllib.parse import urlsplit
import urllib.error
import urllib.request

LIMIT = 65536


class SetupError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise SetupError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON keys are not accepted')
        result[key] = value
    return result


def decode(value):
    document = json.loads(value, object_pairs_hook=unique_object)
    require(type(document) is dict, 'Configuration must be a JSON object')
    return document


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *unused):
        return None


def probe(endpoint, token, source):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(endpoint + 'v1/history/status', headers={
        'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
    try:
        with opener.open(request, timeout=3) as response:
            value = response.read(16385)
            require(response.status == 200 and len(value) <= 16384, 'Collector status response is invalid')
    except urllib.error.HTTPError as error:
        error.close()
        raise SetupError('Collector rejected the read credential or status request') from None
    require(decode(value).get('source') == source, 'Collector returned a different source')


class PrivateFile:
    def __init__(self, path, owner, trusted, private_parent=False):
        require(path.is_absolute() and '..' not in path.parts and len(os.fsencode(path)) <= 4096,
                'Use absolute paths without parent traversal')
        self.owner = owner
        self.parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for part in path.parts[1:-1]:
                descriptor = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     dir_fd=self.parent)
                os.close(self.parent)
                self.parent = descriptor
                meta = os.fstat(descriptor)
                sticky_root = meta.st_uid == 0 and bool(meta.st_mode & stat.S_ISVTX)
                require(meta.st_uid in trusted and (not meta.st_mode & 0o022 or sticky_root),
                        'Untrusted or writable parent directory')
            if private_parent:
                meta = os.fstat(self.parent)
                require(meta.st_uid == owner and not meta.st_mode & 0o077,
                        'Output parent must be private and owned by the Stalwart service user')
            self.name = path.name
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()

    def close(self):
        if self.parent is not None:
            os.close(self.parent)
            self.parent = None

    def read(self, mode=None, optional=False):
        try:
            descriptor = os.open(self.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                 dir_fd=self.parent)
        except FileNotFoundError:
            if optional:
                return None
            raise
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == self.owner
                    and before.st_nlink == 1 and not before.st_mode & 0o077 and before.st_size <= LIMIT,
                    'Input must be a private regular file with its expected owner and one link')
            require(mode is None or stat.S_IMODE(before.st_mode) == mode,
                    'Existing output has unexpected permissions')
            data = bytearray()
            while len(data) <= LIMIT:
                part = os.read(descriptor, LIMIT + 1 - len(data))
                if not part:
                    break
                data.extend(part)
            after = os.fstat(descriptor)
            entry = os.stat(self.name, dir_fd=self.parent, follow_symlinks=False)
            identity = lambda meta: (meta.st_dev, meta.st_ino, meta.st_uid, meta.st_mode,
                                     meta.st_nlink, meta.st_size, meta.st_mtime_ns)
            require(len(data) <= LIMIT and identity(before) == identity(after) == identity(entry),
                    'Input changed while being read')
            return bytes(data)
        finally:
            os.close(descriptor)

    def create(self, data, mode, group):
        require(len(data) <= LIMIT, 'Generated output is too large')
        descriptor = os.open(self.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                             | os.O_CLOEXEC, mode, dir_fd=self.parent)
        try:
            os.fchown(descriptor, self.owner, group)
            os.fchmod(descriptor, mode)
            with os.fdopen(descriptor, 'wb', closefd=False) as output:
                output.write(data)
                output.flush()
                os.fsync(descriptor)
            os.fsync(self.parent)
        finally:
            os.close(descriptor)


def prepare(args):
    service = pwd.getpwnam(args.service_user)
    require(os.geteuid() in {0, service.pw_uid}, 'Run as root or the configured Stalwart service user')
    trusted = {0, os.geteuid(), service.pw_uid}
    paths = [args.management_policy, args.history_config, args.operations_policy, args.read_token_file]
    require(len(set(paths)) == 4, 'Input and output paths must be distinct')
    with ExitStack() as stack:
        management_file = stack.enter_context(PrivateFile(args.management_policy, service.pw_uid, trusted))
        collector_file = stack.enter_context(PrivateFile(args.history_config, os.geteuid(), trusted))
        management = decode(management_file.read())
        collector = decode(collector_file.read())
        require(management.get('version') == 1, 'Unsupported management policy version')
        instance = management.get('instance')
        require(type(instance) is str and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', instance),
                'Invalid management instance')
        grants = management.get('grants')
        require(type(grants) is list, 'Invalid management grants')
        readers = set()
        for grant in grants:
            require(type(grant) is dict and type(grant.get('read')) is list, 'Invalid management grant')
            if 'history' in grant['read']:
                account = grant.get('account_id')
                require(type(account) is int and 0 <= account < 2**32 - 1, 'Invalid history reader account')
                readers.add(account)
        require(1 <= len(readers) <= 64, 'Configure 1..64 existing management history readers first')
        sources = collector.get('sources')
        require(type(sources) is list and sources and all(type(item) is dict for item in sources),
                'Invalid collector sources')
        require(args.source is not None or len(sources) == 1, 'Use --source when the collector has multiple sources')
        candidates = sources if args.source is None else [item for item in sources if item.get('id') == args.source]
        require(len(candidates) == 1, 'Select exactly one existing collector source')
        source = candidates[0]
        require(type(source.get('id')) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', source['id']),
                'Invalid collector source ID')
        token = source.get('read_token')
        require(type(token) is str and re.fullmatch(r'[a-fA-F0-9]{64}', token) and int(token, 16) != 0,
                'Collector read credential is invalid')
        other_tokens = [collector.get('hmac_key_hex')]
        for item in sources:
            other_tokens.extend(item.get(key) for key in ('ingest_token', 'acknowledgement_token', 'operations_token'))
        other_tokens.extend(item.get('read_token') for item in sources if item is not source)
        require(all(not isinstance(value, str) or value.lower() != token.lower() for value in other_tokens),
                'Collector credentials must have distinct scopes')
        listen = collector.get('listen')
        require(type(listen) is str and re.fullmatch(r'[0-9a-fA-F:.\[\]]+', listen), 'Invalid collector listener')
        address = urlsplit('http://' + listen)
        host = ipaddress.ip_address(address.hostname or '')
        require(host.is_loopback and address.port is not None and 1 <= address.port <= 65535,
                'Only an existing literal loopback collector is supported')
        endpoint = f'http://[{host}]:{address.port}/' if host.version == 6 else f'http://{host}:{address.port}/'
        policy = {'version': 1, 'instance': instance, 'source': source['id'], 'endpoint': endpoint,
                  'allowed_upstream_ips': [str(host)], 'allow_loopback_http': True,
                  'read_token_file': str(args.read_token_file), 'operator_account_ids': sorted(readers),
                  'title': 'Delivery observations', 'accent': '#176b63', 'logo_png_file': None}
        operations_file = stack.enter_context(PrivateFile(args.operations_policy, service.pw_uid, trusted, True))
        token_file = stack.enter_context(PrivateFile(args.read_token_file, service.pw_uid, trusted, True))
        existing_policy = operations_file.read(0o600, optional=True)
        existing_token = token_file.read(0o400, optional=True)
        require(existing_policy is None or decode(existing_policy) == policy,
                'Operations policy already exists with different settings; no files were overwritten')
        require(existing_token is None or existing_token in {token.encode(), token.encode() + b'\n'},
                'Read credential already exists with a different value; no files were overwritten')
        if args.probe:
            probe(endpoint, token, source['id'])
        if not args.dry_run:
            if existing_token is None:
                token_file.create(token.encode() + b'\n', 0o400, service.pw_gid)
            if existing_policy is None:
                operations_file.create((json.dumps(policy, indent=2) + '\n').encode(), 0o600, service.pw_gid)
        return len(readers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--management-policy', required=True, type=Path)
    parser.add_argument('--history-config', required=True, type=Path)
    parser.add_argument('--operations-policy', required=True, type=Path)
    parser.add_argument('--read-token-file', required=True, type=Path)
    parser.add_argument('--service-user', default='stalwart')
    parser.add_argument('--source', help='Required only for collectors with multiple sources')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--probe', action='store_true', help='Verify the fixed loopback collector using its read credential')
    args = parser.parse_args()
    try:
        count = prepare(args)
        print(('Validated' if args.dry_run else 'Prepared') + f' the history connection for {count} existing history reader(s).')
        print('Management grants, collector configuration and existing credentials were preserved.')
        print('Set STALWART_COMMUNITY_OPERATIONS_FILE to the operations policy and restart Stalwart after starting the collector.')
        print('Configure the native OTLP log exporter separately; the dashboard remains empty until observations arrive.')
    except SetupError as error:
        # Only our fixed, value-free validation messages are safe to print.
        parser.exit(1, str(error) + '. No existing files were overwritten.\n')
    except (OSError, ValueError, KeyError, TypeError):
        # Configuration and exception text may include credentials. Do not print them.
        parser.exit(1, 'Could not connect history: check private file ownership, paths, source selection, existing reader grants and conflicting outputs. No existing files are overwritten.\n')


if __name__ == '__main__':
    main()
