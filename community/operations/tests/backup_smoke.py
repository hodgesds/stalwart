#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable actual-Restic acceptance. Only a fixture-owned fake systemctl runs.

Download/verify an official Restic >=0.20.0 separately; this script never fetches
or installs software. All repositories, services and source data are synthetic.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile


FAKE_SYSTEMCTL = r'''#!PYTHON
import json
import os
from pathlib import Path
import sys

root = Path(FIXTURE_ROOT)
state_path = root / 'service-state.json'
args = sys.argv[1:]
state = json.loads(state_path.read_text())
with open(root / 'service-log.jsonl', 'a') as stream:
    os.chmod(stream.name, 0o600)
    stream.write(json.dumps(args) + '\n')
if len(args) < 2 or args[1] != 'synthetic.service':
    sys.exit(2)
if args[0] == 'show':
    names = [arg.removeprefix('--property=') for arg in args[2:] if arg.startswith('--property=')]
    if len(names) != 1 or '--value' not in args:
        sys.exit(2)
    values = {'LoadState': 'loaded', 'KillMode': 'control-group', 'SendSIGKILL': 'yes',
              'ActiveState': state['active']}
    if names[0] not in values:
        sys.exit(2)
    print(values[names[0]])
elif args[0] in ('stop', 'start') and len(args) == 2:
    if (root / ('fail-' + args[0])).exists():
        sys.exit(1)
    state['active'] = 'inactive' if args[0] == 'stop' else 'active'
    temporary = state_path.with_suffix('.pending')
    temporary.write_text(json.dumps(state))
    temporary.chmod(0o600)
    os.replace(temporary, state_path)
else:
    sys.exit(2)
'''


def require(value, label):
    if not value:
        raise AssertionError(label)


def private_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')
    path.chmod(0o600)


def private_directory(path):
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def clean_environment():
    prefixes = ('RESTIC_', 'STALWART_', 'AWS_', 'AZURE_', 'GOOGLE_', 'OTEL_')
    discarded = {'CONFIG_PATH', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
                 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'RCLONE_CONFIG'}
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(prefixes) and key not in discarded}
    env.update({'RUST_BACKTRACE': '0', 'TOKIO_WORKER_THREADS': '2'})
    return env


def execute(command, env, *, expected=True, cwd=None, timeout=90):
    result = subprocess.run([str(part) for part in command], cwd=cwd, env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout)
    require(len(result.stdout) <= 128 * 1024 and len(result.stderr) <= 128 * 1024,
            'Fixture command exceeded bounded output')
    if expected:
        require(result.returncode == 0, 'Fixture command failed: ' + str(command[1])
                + ' (exit ' + str(result.returncode) + ')')
    else:
        require(result.returncode != 0, 'Fixture command unexpectedly succeeded: ' + str(command[1]))
    return result


def file_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while value := stream.read(64 * 1024):
            digest.update(value)
    return digest.hexdigest()


def service_log(root):
    path = root / 'service-log.jsonl'
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def service_actions(root):
    return [item[0] for item in service_log(root) if item[0] in ('stop', 'start')]


def snapshot_id(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value),
            'Expected full snapshot identity')
    return value


def run(args):
    binary, restic = args.binary.resolve(strict=True), args.restic.resolve(strict=True)
    require(binary.is_file() and restic.is_file(), 'Expected local executable files')
    checks = []
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='stalwart-backup-acceptance-') as text:
            root = Path(text)
            root.chmod(0o700)
            env = clean_environment()
            version = execute([restic, 'version'], env).stdout.decode().strip()
            match = re.match(r'restic (\d+)\.(\d+)\.(\d+)\b', version)
            require(match and tuple(map(int, match.groups())) >= (0, 20, 0),
                    'Restic >=0.20.0 is required')
            tools = private_directory(root / 'tools')
            manager = tools / 'systemctl-fixture'
            manager.write_text(FAKE_SYSTEMCTL.replace('PYTHON', sys.executable, 1)
                               .replace('FIXTURE_ROOT', repr(str(tools)), 1))
            manager.chmod(0o700)
            private_json(tools / 'service-state.json', {'active': 'active'})
            repository = private_directory(root / 'repository')
            staging = private_directory(root / 'staging')
            state = private_directory(root / 'state')
            sources = private_directory(root / 'sources')
            blobs = private_directory(sources / 'blobs')
            private_directory(blobs / 'empty')
            private_directory(private_directory(blobs / 'nested') / 'also-empty')
            marker = b'synthetic-blob-content-which-must-survive-backup\n'
            (blobs / 'message.blob').write_bytes(marker)
            (blobs / 'message.blob').chmod(0o600)
            setting = sources / 'config.json'
            private_json(setting, {'synthetic': True, 'setting': 'restored-configuration'})
            database = sources / 'registry.sqlite3'
            connection = sqlite3.connect(database)
            try:
                require(connection.execute('PRAGMA journal_mode=WAL').fetchone()[0] == 'wal',
                        'Expected WAL fixture mode')
                connection.execute('PRAGMA wal_autocheckpoint=0')
                connection.execute('CREATE TABLE fixture(id INTEGER PRIMARY KEY,value TEXT NOT NULL)')
                connection.execute("INSERT INTO fixture(value) VALUES('checkpoint-row')")
                connection.commit()
                connection.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                connection.execute("INSERT INTO fixture(value) VALUES('wal-only-row')")
                connection.commit()
                require(Path(str(database) + '-wal').stat().st_size > 32, 'Expected nonempty WAL')
                immutable = sqlite3.connect(database.as_uri() + '?immutable=1', uri=True)
                try:
                    require(immutable.execute("SELECT COUNT(*) FROM fixture WHERE value='wal-only-row'")
                            .fetchone()[0] == 0, 'WAL marker unexpectedly checkpointed')
                finally:
                    immutable.close()
                database.chmod(0o600)
                password = root / 'repository-password'
                password.write_text(secrets.token_hex(32) + '\n')
                password.chmod(0o600)
                config = {'version': 1, 'instance': 'test', 'state_directory': str(state), 'backup': {
                    'restic_binary': str(restic), 'systemctl_binary': str(manager),
                    'repository': {'type': 'local', 'path': str(repository)},
                    'password_file': str(password), 'staging_directory': str(staging),
                    'units': ['synthetic.service'], 'sources': [
                        {'id': 'database', 'kind': 'sqlite', 'path': str(database),
                         'roles': ['registry', 'mail_data']},
                        {'id': 'blobs', 'kind': 'tree', 'path': str(blobs), 'roles': ['blobs']},
                        {'id': 'config', 'kind': 'file', 'path': str(setting),
                         'roles': ['configuration']}],
                    'max_bytes': 8 * 1024 * 1024, 'max_files': 128,
                    'timeout_seconds': 60, 'stale_after_seconds': 300}}
                config_path = root / 'operations.json'
                private_json(config_path, config)

                def operations(command, *extra, expected=True):
                    return execute([binary, command, '--config', config_path, *extra], env,
                                   expected=expected)

                def repository_command(command, *extra, expected=True, cwd=None, passfile=password):
                    return execute([restic, '--repo', repository, '--password-file', passfile,
                                    '--no-cache', '--json', command, *extra], env,
                                   expected=expected, cwd=cwd)

                def snapshots():
                    value = json.loads(repository_command('snapshots').stdout)
                    require(isinstance(value, list), 'Expected repository snapshot list')
                    for item in value:
                        snapshot_id(item.get('id'))
                    return value

                operations('plan')
                require(service_actions(tools) == [], 'Plan changed synthetic service state')
                operations('backup-init')
                operations('backup')
                actions = service_actions(tools)
                require(actions == ['stop', 'start'], 'Backup did not stop/capture/restart in order')
                require(json.loads((tools / 'service-state.json').read_text())['active'] == 'active',
                        'Backup left synthetic service stopped')
                values = snapshots()
                require(len(values) == 1, 'Expected exactly one initial snapshot')
                original_snapshot = values[0]
                identity = snapshot_id(original_snapshot['id'])
                stats = json.loads(repository_command('stats', '--mode', 'restore-size', identity).stdout)
                listing = [json.loads(line) for line in repository_command('ls', identity).stdout.splitlines()
                           if line.strip()]
                nodes = [item for item in listing if item.get('type') in ('file', 'dir')]
                require(nodes and isinstance(stats.get('total_file_count'), int),
                        'Expected actual Restic node-count evidence')
                count_evidence = {'reported_total_file_count': stats['total_file_count'],
                                  'listed_regular_files': sum(item['type'] == 'file' for item in nodes),
                                  'listed_directories': sum(item['type'] == 'dir' for item in nodes),
                                  'listed_nodes': len(nodes)}
                require(not list(staging.iterdir()), 'Successful backup retained plaintext staging')
                checks.append('actual-restic-encrypted-backup-with-synthetic-service-order')

                operations('backup-check')
                require(service_actions(tools) == actions, 'Repository check changed service state')
                wrong_password = root / 'wrong-password'
                wrong_password.write_text(secrets.token_hex(32) + '\n')
                wrong_password.chmod(0o600)
                repository_command('snapshots', expected=False, passfile=wrong_password)
                checks.append('repository-check-and-wrong-password-denial')

                target = root / 'restored'
                operations('restore', '--snapshot', identity, '--target', target)
                require(target.is_dir() and (target / 'manifest.json').is_file(),
                        'Restore omitted bounded manifest')
                manifest = json.loads((target / 'manifest.json').read_text())
                require(isinstance(manifest, dict), 'Restore manifest was not an object')
                for source in ('database', 'blobs', 'config'):
                    require((target / 'data' / source).exists(), 'Restore lost fixed source layout')
                restored_blobs = list((target / 'data' / 'blobs').rglob('message.blob'))
                require(len(restored_blobs) == 1 and restored_blobs[0].read_bytes() == marker,
                        'Restored blob differs')
                empty = list((target / 'data' / 'blobs').rglob('empty'))
                nested_empty = list((target / 'data' / 'blobs').rglob('also-empty'))
                require(len(empty) == 1 and empty[0].is_dir() and not list(empty[0].iterdir())
                        and len(nested_empty) == 1 and nested_empty[0].is_dir(),
                        'Restore lost empty directories')
                db_files = [path for path in (target / 'data' / 'database').rglob('*') if path.is_file()]
                require(len(db_files) == 1, 'Expected one standalone restored SQLite snapshot')
                restored_db = sqlite3.connect(db_files[0].as_uri() + '?mode=ro', uri=True)
                try:
                    require(restored_db.execute('PRAGMA quick_check').fetchone()[0] == 'ok',
                            'Restored SQLite quick_check failed')
                    require(restored_db.execute('SELECT value FROM fixture ORDER BY id').fetchall()
                            == [('checkpoint-row',), ('wal-only-row',)], 'Restore omitted WAL-only row')
                finally:
                    restored_db.close()
                configs = [path for path in (target / 'data' / 'config').rglob('*') if path.is_file()]
                require(len(configs) == 1 and json.loads(configs[0].read_text())['synthetic'] is True,
                        'Restore lost configuration')
                checks.append('standalone-sqlite-wal-inclusion-files-and-empty-directories')

                before = file_digest(restored_blobs[0])
                operations('restore', '--snapshot', identity, '--target', target, expected=False)
                require(file_digest(restored_blobs[0]) == before, 'Existing restore target changed')
                existing_empty = private_directory(root / 'existing-empty')
                operations('restore', '--snapshot', identity, '--target', existing_empty, expected=False)
                require(not list(existing_empty.iterdir()), 'Existing empty target changed')
                invalid_target = root / 'invalid-selector-target'
                operations('restore', '--snapshot', 'latest', '--target', invalid_target, expected=False)
                require(not invalid_target.exists(), 'Invalid snapshot created restore target')
                checks.append('existing-destination-and-nonexplicit-snapshot-protection')

                fail_start = tools / 'fail-start'
                fail_start.write_text('synthetic restart failure\n')
                fail_start.chmod(0o600)
                operations('backup', expected=False)
                require(json.loads((tools / 'service-state.json').read_text())['active'] == 'inactive',
                        'Synthetic restart failure did not hold stopped state')
                pending = json.loads((state / 'backup-state.json').read_text())
                require(pending['phase'] == 'failed'
                        and pending['resume_units'] == ['synthetic.service'],
                        'Failed restart did not preserve exact durable resume state')
                capture_marker = json.loads((staging / 'capture' / 'data' / 'operations-state'
                                             / 'capture.json').read_text())
                require(capture_marker['instance'] == 'test'
                        and capture_marker['run_id'] == pending['run_id'],
                        'Failed restart did not preserve its bound reviewable capture')
                require(len(snapshots()) == 1, 'Failed restart uploaded capture before service recovery')
                operations('resume-services', expected=False)
                fail_start.unlink()
                operations('resume-services')
                require(json.loads((state / 'backup-state.json').read_text())['resume_units'] == [],
                        'Explicit resume retained pending service state')
                require(json.loads((tools / 'service-state.json').read_text())['active'] == 'active',
                        'Explicit resume did not restore synthetic service')
                operations('discard-capture')
                require(not list(staging.iterdir()), 'Explicit discard retained plaintext capture')
                operations('backup')
                require(len(snapshots()) == 2, 'Recovered service could not create a new backup')
                checks.append('durable-restart-failure-explicit-resume-discard-and-recovery')

                # A correctly encrypted fixture snapshot with inconsistent plaintext
                # inventory tests wrapper manifest validation, not cryptographic attacks.
                tampered = root / 'mismatched-fixture'
                shutil.copytree(target, tampered)
                tags = [str(tag) for tag in original_snapshot.get('tags', [])]
                parameters = ['--host', original_snapshot.get('hostname', 'synthetic')]
                for tag in tags:
                    parameters += ['--tag', tag]

                def upload_fixture():
                    uploaded = repository_command('backup', *parameters, str(tampered), cwd=tampered)
                    events = [json.loads(line) for line in uploaded.stdout.splitlines() if line.strip()]
                    summaries = [item for item in events if item.get('message_type') == 'summary']
                    require(len(summaries) == 1, 'Expected fixture upload summary')
                    return snapshot_id(summaries[0].get('snapshot_id'))

                # A valid control proves that rejection below concerns the changed
                # inventory, rather than merely an independently uploaded snapshot.
                control = upload_fixture()
                control_metadata = next(item for item in snapshots() if item['id'] == control)
                require(control_metadata['paths'] == [str(tampered)],
                        'Independent fixture must use an absolute snapshot root')
                control_target = root / 'control-restore'
                operations('restore', '--snapshot', control, '--target', control_target)
                require((control_target / restored_blobs[0].relative_to(target)).read_bytes() == marker,
                        'Valid independently uploaded fixture did not restore')
                checks.append('valid-independent-encrypted-snapshot-restore-control')
                changed = tampered / restored_blobs[0].relative_to(target)
                changed.chmod(0o600)
                changed.write_bytes(b'X' + marker[1:])
                mismatched = upload_fixture()
                rejected = root / 'mismatched-restore'
                operations('restore', '--snapshot', mismatched, '--target', rejected, expected=False)
                require(not rejected.exists(), 'Manifest mismatch promoted final restore target')
                checks.append('mismatched-plaintext-manifest-rejected-before-restore-promotion')
                require(all(item[1] == 'synthetic.service' for item in service_log(tools)),
                        'Unexpected synthetic service identity')
                return {'passed': True, 'checks': checks, 'check_count': len(checks),
                        'restic_version': version, 'sqlite_fixture_version': sqlite3.sqlite_version,
                        'restic_binary_sha256': file_digest(restic),
                        'operations_binary_sha256': file_digest(binary),
                        'restic_restore_size_counts': count_evidence,
                        'production_services_used': False, 'repository_destroyed_on_exit': True}
            finally:
                connection.close()
    finally:
        os.umask(old_umask)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--restic', type=Path, required=True)
    parser.add_argument('--evidence', type=Path)
    args = parser.parse_args()
    result = run(args)
    encoded = json.dumps(result, indent=2) + '\n'
    if args.evidence:
        args.evidence.write_text(encoded)
        args.evidence.chmod(0o600)
    print(encoded, end='')


if __name__ == '__main__':
    main()
