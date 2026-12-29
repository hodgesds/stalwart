#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual encrypted local secondary + real rclone stdio acceptance; no cloud access.

The rclone fixture validates the restricted Drive argv/environment and replaces
only its fixed remote with a private local directory before executing real rclone.
No OAuth credentials or Google endpoints are contacted. Fake systemctl only.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

from backup_smoke import (FAKE_SYSTEMCTL, clean_environment, execute, file_digest,
                          private_directory, private_json, require, service_actions,
                          snapshot_id)

RCLONE_WRAPPER = r'''#!PYTHON
import json
import os
from pathlib import Path
import sys
root = Path(FIXTURE_ROOT)
real = REAL_RCLONE
args = sys.argv[1:]
if args == ['version']:
    os.execve(real, [real, 'version'], {})
required = ['serve', 'restic', '--stdio', '--config', '/dev/null', '--contimeout', '10s',
            '--timeout', '60s', '--retries', '1', '--low-level-retries', '1', '--checkers',
            '2', '--transfers', '2', '--buffer-size', '4M', '--drive-use-trash=true',
            '--drive-skip-shortcuts', '--drive-skip-gdocs', 'operations_drive:backups/test']
if args != required:
    sys.exit(10)
keys = {k for k in os.environ if k.startswith('RCLONE_CONFIG_OPERATIONS_DRIVE_')}
expected = {'RCLONE_CONFIG_OPERATIONS_DRIVE_' + k for k in
            ('TYPE','SCOPE','CLIENT_ID','CLIENT_SECRET','TOKEN','ROOT_FOLDER_ID')}
token = json.loads(os.environ.get('RCLONE_CONFIG_OPERATIONS_DRIVE_TOKEN', '{}'))
valid = (keys == expected and os.environ['RCLONE_CONFIG_OPERATIONS_DRIVE_TYPE'] == 'drive'
         and os.environ['RCLONE_CONFIG_OPERATIONS_DRIVE_SCOPE'] == 'drive.file'
         and os.environ['RCLONE_CONFIG_OPERATIONS_DRIVE_ROOT_FOLDER_ID'] == 'synthetic_folder_id'
         and os.environ['RCLONE_CONFIG_OPERATIONS_DRIVE_CLIENT_ID'] == 'synthetic.apps.googleusercontent.com'
         and token.get('refresh_token') == 'synthetic-refresh-token'
         and not any(k.startswith('AWS_') for k in os.environ)
         and not any(k in os.environ for k in ('HOME','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','RCLONE_CONFIG')))
if not valid:
    sys.exit(11)
with open(root / 'rclone-invocations.jsonl', 'a') as stream:
    os.chmod(stream.name, 0o600)
    stream.write(json.dumps({'fixed_arguments': True, 'isolated_drive_scope': True,
                             'credential_keys': sorted(keys), 'network': False}) + '\n')
args[-1] = str(root / 'drive-repository')
env = {k:v for k,v in os.environ.items() if not k.startswith(('RCLONE_', 'AWS_'))}
os.execve(real, [real] + args, env)
'''


def run(args):
    binary, restic, rclone = (v.resolve(strict=True) for v in (args.binary, args.restic, args.rclone))
    checks = []
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='stalwart-secondary-acceptance-') as text:
            root = Path(text)
            root.chmod(0o700)
            env = clean_environment()
            tools = private_directory(root / 'tools')
            manager = tools / 'systemctl-fixture'
            manager.write_text(FAKE_SYSTEMCTL.replace('PYTHON', sys.executable, 1)
                               .replace('FIXTURE_ROOT', repr(str(tools)), 1))
            manager.chmod(0o700)
            private_json(tools / 'service-state.json', {'active': 'active'})
            primary = private_directory(root / 'primary')
            secondary = private_directory(root / 'secondary')
            staging = private_directory(root / 'staging')
            state = private_directory(root / 'state')
            source = private_directory(root / 'source')
            private_directory(source / 'empty')
            marker = b'synthetic secondary content\n'
            (source / 'marker').write_bytes(marker)
            (source / 'marker').chmod(0o600)
            password = root / 'primary-password'
            secondary_password = root / 'secondary-password'
            password.write_text(secrets.token_hex(32) + '\n')
            secondary_password.write_text(secrets.token_hex(32) + '\n')
            password.chmod(0o600)
            secondary_password.chmod(0o600)
            correct_secondary = secondary_password.read_text()
            config = {'version': 1, 'instance': 'test', 'state_directory': str(state), 'backup': {
                'restic_binary': str(restic), 'systemctl_binary': str(manager),
                'repository': {'type': 'local', 'path': str(primary)},
                'password_file': str(password), 'staging_directory': str(staging),
                'units': ['synthetic.service'], 'sources': [
                    {'id': 'store', 'kind': 'tree', 'path': str(source),
                     'roles': ['registry', 'mail_data', 'blobs', 'configuration']}],
                'max_bytes': 8 * 1024 * 1024, 'max_files': 128,
                'timeout_seconds': 120, 'stale_after_seconds': 300,
                'secondary': {'repository': {'type': 'local', 'path': str(secondary)},
                              'password_file': str(secondary_password), 'automatic': False}}}
            config_path = root / 'operations.json'
            private_json(config_path, config)

            def operations(command, *extra, expected=True):
                result = execute([binary, command, '--config', config_path, *extra], env,
                                 expected=expected, timeout=180)
                return json.loads(result.stdout) if expected else result

            def repository(repo, passfile, command, *extra, expected=True):
                return execute([restic, '--repo', repo, '--password-file', passfile,
                                '--no-cache', '--json', command, *extra], env,
                               expected=expected, timeout=120)

            def snapshots(repo=secondary, passfile=secondary_password):
                value = json.loads(repository(repo, passfile, 'snapshots').stdout)
                require(isinstance(value, list), 'Expected snapshot list')
                return value

            def restored(target):
                require((target / 'data/store/marker').read_bytes() == marker,
                        'Secondary restore lost marker')
                require((target / 'data/store/empty').is_dir(), 'Secondary restore lost empty directory')
                require((target / 'manifest.json').is_file(), 'Secondary restore lost manifest')

            plan = operations('plan')
            require({v['id'] for v in plan['expected_checks']} == {
                'backup.age', 'backup.integrity', 'backup.secondary_age', 'backup.secondary_integrity'},
                'Secondary health policy missing')
            operations('backup-init')
            operations('secondary-init')
            first = snapshot_id(operations('backup')['snapshot_id'])
            require(not snapshots(), 'Manual secondary unexpectedly copied')
            receipt = operations('secondary-copy', '--snapshot', first)
            target_id = snapshot_id(receipt['snapshot_id'])
            require(receipt['source_snapshot_id'] == first and receipt['secondary_copied_and_verified'],
                    'Secondary copy did not verify receipt')
            require(len(snapshots()) == 1 and snapshots()[0]['original'] == first,
                    'Secondary provenance missing')
            operations('secondary-copy', '--snapshot', first)
            require(len(snapshots()) == 1, 'Retry duplicated secondary snapshot')
            require(not (state / 'secondary-relay').exists(), 'Successful copy retained relay')
            repository(secondary, password, 'snapshots', expected=False)
            wrong = root / 'wrong-password'
            wrong.write_text('synthetic-wrong-password\n')
            wrong.chmod(0o600)
            repository(secondary, wrong, 'snapshots', expected=False)
            checks.append('independent-encryption-provenance-idempotent-copy-and-read-data-verification')

            actions = list(service_actions(tools))
            operations('secondary-check')
            operations('secondary-restore', '--snapshot', target_id, '--target', root / 'restored')
            restored(root / 'restored')
            operations('secondary-restore', '--snapshot', target_id, '--target', root / 'restored', expected=False)
            require(service_actions(tools) == actions, 'Secondary read commands changed service state')
            primary.rename(root / 'primary-unavailable')
            password.rename(root / 'primary-password-unavailable')
            try:
                operations('secondary-check')
                operations('secondary-restore', '--snapshot', target_id, '--target', root / 'disaster-restored')
                restored(root / 'disaster-restored')
            finally:
                (root / 'primary-unavailable').rename(primary)
                (root / 'primary-password-unavailable').rename(password)
            checks.append('secondary-recovery-without-primary-repository-or-primary-password')

            config['backup']['secondary']['automatic'] = True
            private_json(config_path, config)
            second = snapshot_id(operations('backup')['snapshot_id'])
            require(len(snapshots()) == 2 and any(v['original'] == second for v in snapshots()),
                    'Automatic secondary copy missing')
            secondary_password.write_text('incorrect-secondary-password\n')
            try:
                operations('backup', expected=False)
                journal = json.loads((state / 'secondary-state.json').read_text())
                failed_id = snapshot_id(journal['pending_source'])
                require(journal['phase'] == 'failed' and (state / 'secondary-relay/repository/config').is_file(),
                        'Secondary failure did not preserve encrypted retry state')
                require(not list(staging.iterdir()), 'Secondary failure retained plaintext capture')
                require(json.loads((tools / 'service-state.json').read_text())['active'] == 'active',
                        'Secondary failure stopped source service')
                require(len(snapshots(primary, password)) == 3, 'Primary snapshot was lost on secondary failure')
            finally:
                secondary_password.write_text(correct_secondary)
            retried = operations('secondary-copy', '--snapshot', failed_id)
            require(retried['secondary_copied_and_verified'] and len(snapshots()) == 3,
                    'Durable same-snapshot secondary retry failed')
            require(not (state / 'secondary-relay').exists(), 'Retry retained encrypted relay')
            checks.append('automatic-copy-failure-preserves-primary-service-and-encrypted-durable-retry')

            secondary_password.write_text('incorrect-secondary-password\n')
            try:
                operations('secondary-copy', '--snapshot', first, expected=False)
                require((state / 'secondary-relay').is_dir(), 'Expected failed retry relay')
                operations('secondary-discard')
                require(not (state / 'secondary-relay').exists(), 'Discard retained relay')
            finally:
                secondary_password.write_text(correct_secondary)
            require(len(snapshots()) == 3, 'Discard deleted destination snapshots')
            operations('secondary-copy', '--snapshot', first)
            require(len(snapshots()) == 3, 'Copy after discard duplicated snapshot')
            checks.append('explicit-relay-discard-never-prunes-destination')

            foreign = json.loads(repository(primary, password, 'backup', source, '--host', 'foreign',
                                           '--tag', 'operations-v1', '--tag', 'instance:test').stdout
                                 .decode().strip().splitlines()[-1])['snapshot_id']
            operations('secondary-copy', '--snapshot', snapshot_id(foreign), expected=False)
            require(len(snapshots()) == 3, 'Foreign-instance snapshot reached secondary')
            checks.append('foreign-instance-snapshot-denied-before-copy')

            drive_repository = private_directory(tools / 'drive-repository')
            wrapper = tools / 'restricted-rclone-fixture'
            wrapper.write_text(RCLONE_WRAPPER.replace('PYTHON', sys.executable, 1)
                               .replace('FIXTURE_ROOT', repr(str(tools)), 1)
                               .replace('REAL_RCLONE', repr(str(rclone)), 1))
            wrapper.chmod(0o700)
            credentials = root / 'synthetic-drive-credentials.json'
            private_json(credentials, {
                'client_id': 'synthetic.apps.googleusercontent.com', 'client_secret': 'synthetic-secret',
                'token': {'access_token': 'synthetic-access-token', 'token_type': 'Bearer',
                          'refresh_token': 'synthetic-refresh-token', 'expiry': '2030-01-01T00:00:00Z'}})
            config['backup']['secondary']['repository'] = {
                'type': 'drive', 'rclone_binary': str(wrapper), 'credentials_file': str(credentials),
                'root_folder_id': 'synthetic_folder_id', 'prefix': 'backups/test'}
            private_json(config_path, config)
            operations('secondary-init')
            drive_receipt = operations('secondary-copy', '--snapshot', first)
            operations('secondary-check')
            operations('secondary-restore', '--snapshot', snapshot_id(drive_receipt['snapshot_id']),
                       '--target', root / 'drive-restored')
            restored(root / 'drive-restored')
            require(len(snapshots(drive_repository, secondary_password)) == 1,
                    'Real rclone stdio repository did not contain copied snapshot')
            invocations = [json.loads(v) for v in (tools / 'rclone-invocations.jsonl').read_text().splitlines()]
            require(len(invocations) >= 6 and all(v['fixed_arguments'] and v['isolated_drive_scope']
                                                 and not v['network'] for v in invocations),
                    'Restricted rclone argv/environment proof missing')
            checks.append('actual-rclone-stdio-pinned-helper-fixed-drive-contract-local-backend-only')
            return {'version': 1, 'passed': len(checks), 'checks': checks,
                    'operations_binary_sha256': file_digest(binary),
                    'restic': {'version': execute([restic, 'version'], env).stdout.decode().strip(),
                               'binary_sha256': file_digest(restic)},
                    'rclone': {'version': execute([rclone, 'version'], env).stdout.decode().splitlines()[0],
                               'binary_sha256': file_digest(rclone)},
                    'real_cloud_access': False, 'production_services': False,
                    'rclone_protocol_invocations': len(invocations)}
    finally:
        os.umask(old_umask)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--restic', type=Path, required=True)
    parser.add_argument('--rclone', type=Path, required=True)
    options = parser.parse_args()
    try:
        print(json.dumps(run(options), indent=2))
    except Exception as error:
        print(json.dumps({'error': str(error), 'synthetic_only': True}), file=sys.stderr)
        sys.exit(1)
