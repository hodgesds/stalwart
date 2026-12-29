# SPDX-License-Identifier: AGPL-3.0-only
"""Ordinary private generator I/O checks, both independent companion adapters."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

COMMUNITY = Path(__file__).resolve().parents[2]
HELPERS = []
for package in ('mail-history', 'provisioning'):
    spec = importlib.util.spec_from_file_location(package + '_private_files', COMMUNITY / package / 'deploy/private_files.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    HELPERS.append(module)


class PrivateFilesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='stalwart-private-generator-')
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)

    def tearDown(self):
        self.temp.cleanup()

    def rejects(self, call):
        with self.assertRaises((ValueError, OSError)):
            call()

    def test_bounded_private_read_and_nonblocking_special_file_rejection(self):
        path = self.root / 'credential'
        path.write_bytes(b'synthetic private bytes')
        path.chmod(0o600)
        for helper in HELPERS:
            self.assertEqual(helper.read_private(path, 64), path.read_bytes())
            self.rejects(lambda: helper.read_private(path, 2))
        fifo = self.root / 'fifo'
        os.mkfifo(fifo, 0o600)
        for helper in HELPERS:
            self.rejects(lambda: helper.read_private(fifo, 64))

    def test_link_alias_and_nonprivate_modes_are_refused(self):
        path = self.root / 'credential'
        path.write_bytes(b'synthetic')
        path.chmod(0o600)
        alias = self.root / 'alias'
        alias.symlink_to(path)
        for helper in HELPERS:
            self.rejects(lambda: helper.read_private(alias, 64))
        alias.unlink()
        os.link(path, alias)
        for helper in HELPERS:
            self.rejects(lambda: helper.read_private(path, 64))
        alias.unlink()
        path.chmod(0o640)
        for helper in HELPERS:
            self.rejects(lambda: helper.read_private(path, 64))

    def test_ancestors_are_anchored_and_outputs_need_a_private_parent(self):
        child = self.root / 'real'
        child.mkdir(mode=0o700)
        alias = self.root / 'alias'
        alias.symlink_to(child, target_is_directory=True)
        for helper in HELPERS:
            self.rejects(lambda: helper.create_private(alias / 'output', b'synthetic'))
        self.assertFalse((child / 'output').exists())
        child.chmod(0o770)
        for helper in HELPERS:
            self.rejects(lambda: helper.create_private(child / 'output', b'synthetic'))
        self.assertFalse((child / 'output').exists())

    def test_exclusive_output_cannot_replace_an_existing_file_or_link(self):
        for index, helper in enumerate(HELPERS):
            path = self.root / str(index)
            helper.create_private(path, b'synthetic immutable output')
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.stat().st_nlink, 1)
            self.rejects(lambda: helper.create_private(path, b'replacement'))
            self.assertEqual(path.read_bytes(), b'synthetic immutable output')
            link = self.root / ('link' + str(index))
            link.symlink_to(path)
            self.rejects(lambda: helper.create_private(link, b'replacement'))

    def test_real_generators_preserve_output_contract_and_never_print_credentials(self):
        credential = 'API_' + base64.urlsafe_b64encode(b'a' * 28).decode().rstrip('=')
        source = self.root / 'reader'
        source.write_text(credential)
        source.chmod(0o600)
        entries = [
            ('mail-history', 'create-config.py', []),
            ('mail-history', 'create-notification-token.py', []),
            ('provisioning', 'create-config.py', ['--tenant', 'example', '--endpoint', 'http://127.0.0.1:9/jmap',
                '--loopback-http', '--account-id', 'admin1', '--domain-id', 'domain1', '--email-domain', 'example.test',
                '--database', str(self.root / 'journal.sqlite'), '--admin-token-file', str(source)]),
        ]
        for index, (package, name, options) in enumerate(entries):
            output = self.root / ('output' + str(index))
            argv = [sys.executable, str(COMMUNITY / package / 'deploy' / name), str(output), *options]
            result = subprocess.run(argv, capture_output=True, timeout=10, check=True)
            self.assertNotIn(credential.encode(), result.stdout + result.stderr)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            if name == 'create-config.py':
                data = json.loads(output.read_text())
                keys = [data['tenants'][0]['scim_token']] if package == 'provisioning' else [data['hmac_key_hex'], data['sources'][0]['ingest_token']]
                for key in keys:
                    self.assertNotIn(key.encode(), result.stdout + result.stderr)
            else:
                self.assertNotIn(output.read_bytes().strip(), result.stdout + result.stderr)
            self.assertNotEqual(subprocess.run(argv, capture_output=True, timeout=10).returncode, 0)


if __name__ == '__main__':
    unittest.main()
