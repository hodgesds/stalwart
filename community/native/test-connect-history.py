#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the host connector against disposable private files, without services or mail."""
import importlib.util
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
import unittest

SCRIPT = Path(__file__).with_name('connect-history.py')
spec = importlib.util.spec_from_file_location('connector', SCRIPT)
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


class ConnectorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='stalwart-history-connector-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.management = {'version': 1, 'instance': 'mail-example', 'origin': 'https://mail.example.test',
                           'grants': [{'account_id': 7, 'read': ['history', 'branding'], 'write': ['branding']},
                                      {'account_id': 8, 'read': ['branding'], 'write': []},
                                      {'account_id': 9, 'read': ['history'], 'write': []}],
                           'documents': [{'feature': 'branding', 'path': '/unchanged/private.json', 'writable': True}]}
        self.collector = {'listen': '127.0.0.1:4319', 'hmac_key_hex': 'aa' * 32,
                          'sources': [{'id': 'source-a', 'ingest_token': 'bb' * 32,
                                       'read_token': 'cc' * 32, 'acknowledgement_token': 'dd' * 32}]}
        self.args = SimpleNamespace(management_policy=self.root/'management.json',
                                    history_config=self.root/'collector.json',
                                    operations_policy=self.root/'operations.json',
                                    read_token_file=self.root/'read-token',
                                    service_user=pwd.getpwuid(os.geteuid()).pw_name,
                                    source=None, dry_run=False, probe=False)
        self.save_inputs()

    def private(self, path, value, mode=0o600):
        if path.exists():
            path.chmod(0o600)
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        path.chmod(mode)

    def save_inputs(self):
        self.private(self.args.management_policy, self.management)
        self.private(self.args.history_config, self.collector)

    def no_outputs(self):
        self.assertFalse(self.args.operations_policy.exists())
        self.assertFalse(self.args.read_token_file.exists())

    def test_connection_preserves_grants_and_collector_secrets(self):
        before = [p.read_bytes() for p in (self.args.management_policy, self.args.history_config)]
        self.assertEqual(C.prepare(self.args), 2)
        policy = json.loads(self.args.operations_policy.read_bytes())
        self.assertEqual(policy['operator_account_ids'], [7, 9])
        self.assertEqual(policy['source'], 'source-a')
        self.assertEqual(policy['endpoint'], 'http://127.0.0.1:4319/')
        self.assertEqual(self.args.read_token_file.read_bytes(), b'cc' * 32 + b'\n')
        for path, mode in ((self.args.read_token_file, 0o400), (self.args.operations_policy, 0o600)):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
            self.assertEqual(path.stat().st_uid, os.geteuid())
        after = [p.read_bytes() for p in (self.args.management_policy, self.args.history_config)]
        self.assertEqual(before, after)
        for token in ('aa' * 32, 'bb' * 32, 'cc' * 32, 'dd' * 32):
            self.assertNotIn(token, self.args.operations_policy.read_text())

    def test_identical_rerun_preserves_output_inodes(self):
        C.prepare(self.args)
        paths = [self.args.operations_policy, self.args.read_token_file]
        before = [(p.stat().st_ino, p.read_bytes()) for p in paths]
        C.prepare(self.args)
        self.assertEqual(before, [(p.stat().st_ino, p.read_bytes()) for p in paths])

    def test_dry_run_has_no_output_mutations(self):
        self.args.dry_run = True
        self.assertEqual(C.prepare(self.args), 2)
        self.no_outputs()

    def test_conflicting_policy_is_not_overwritten_or_given_a_new_token(self):
        self.private(self.args.operations_policy, {'different': True})
        before = self.args.operations_policy.read_bytes()
        with self.assertRaises(ValueError):
            C.prepare(self.args)
        self.assertEqual(before, self.args.operations_policy.read_bytes())
        self.assertFalse(self.args.read_token_file.exists())

    def test_conflicting_or_writable_token_is_not_overwritten(self):
        for value, mode in ((b'ee' * 32, 0o400), (b'cc' * 32, 0o600)):
            self.private(self.args.read_token_file, value, mode)
            with self.assertRaises(ValueError):
                C.prepare(self.args)
            self.assertEqual(value, self.args.read_token_file.read_bytes())
            self.assertFalse(self.args.operations_policy.exists())

    def test_resumes_with_an_existing_identical_private_token(self):
        self.private(self.args.read_token_file, b'cc' * 32, 0o400)
        C.prepare(self.args)
        self.assertTrue(self.args.operations_policy.is_file())

    def test_shared_credential_scopes_are_rejected(self):
        self.collector['sources'][0]['read_token'] = self.collector['sources'][0]['ingest_token']
        self.save_inputs()
        with self.assertRaises(ValueError):
            C.prepare(self.args)
        self.no_outputs()

    def test_no_reader_or_recovery_sentinel_is_not_granted_access(self):
        for grants in ([], [{'account_id': 2**32-1, 'read': ['history']}],
                       [{'account_id': True, 'read': ['history']}],
                       [{'account_id': 7, 'read': 'history'}]):
            self.management['grants'] = grants
            self.save_inputs()
            with self.assertRaises(ValueError):
                C.prepare(self.args)
            self.no_outputs()

    def test_public_input_and_duplicate_json_are_rejected(self):
        self.args.history_config.chmod(0o644)
        with self.assertRaises(ValueError):
            C.prepare(self.args)
        self.private(self.args.history_config, b'{"sources":[],"sources":[]}')
        with self.assertRaises(ValueError):
            C.prepare(self.args)
        self.no_outputs()

    def test_input_hardlinks_and_output_symlinks_are_rejected(self):
        link = self.root/'linked-input'
        os.link(self.args.history_config, link)
        with self.assertRaises(ValueError):
            C.prepare(self.args)
        link.unlink()
        self.args.read_token_file.symlink_to(self.args.history_config)
        with self.assertRaises((ValueError, OSError)):
            C.prepare(self.args)
        self.assertFalse(self.args.operations_policy.exists())

    def test_output_parent_symlinks_and_writable_directories_are_rejected(self):
        directory = self.root/'output'
        directory.mkdir(mode=0o700)
        link = self.root/'output-link'
        link.symlink_to(directory, target_is_directory=True)
        self.args.operations_policy = link/'operations.json'
        with self.assertRaises((ValueError, OSError)):
            C.prepare(self.args)
        self.assertFalse((directory/'operations.json').exists())
        self.args.operations_policy = directory/'operations.json'
        directory.chmod(0o777)
        try:
            with self.assertRaises(ValueError):
                C.prepare(self.args)
        finally:
            directory.chmod(0o700)
        self.assertFalse(self.args.read_token_file.exists())

    def test_remote_dns_and_ambiguous_listeners_are_rejected(self):
        for listen in ('169.254.169.254:80', '8.8.8.8:4319', 'localhost:4319',
                       '127.0.0.1:4319/extra', '127.0.0.1:0'):
            self.collector['listen'] = listen
            self.save_inputs()
            with self.assertRaises(ValueError):
                C.prepare(self.args)
            self.no_outputs()

    def test_ipv6_loopback_keeps_brackets_and_exact_address(self):
        self.collector['listen'] = '[::1]:4319'
        self.save_inputs()
        C.prepare(self.args)
        policy = json.loads(self.args.operations_policy.read_bytes())
        self.assertEqual(policy['endpoint'], 'http://[::1]:4319/')
        self.assertEqual(policy['allowed_upstream_ips'], ['::1'])

    def test_multiple_sources_require_an_explicit_exact_selection(self):
        self.collector['sources'].append({'id': 'source-b', 'read_token': '22' * 32,
                                         'ingest_token': '33' * 32})
        self.save_inputs()
        with self.assertRaises(ValueError):
            C.prepare(self.args)
        self.no_outputs()
        self.args.source = 'source-b'
        C.prepare(self.args)
        self.assertEqual(json.loads(self.args.operations_policy.read_bytes())['source'], 'source-b')

    def test_aliased_paths_and_oversized_inputs_are_rejected(self):
        self.args.read_token_file = self.args.history_config
        with self.assertRaises(ValueError):
            C.prepare(self.args)
        self.args.read_token_file = self.root/'read-token'
        self.private(self.args.history_config, b' ' * 65537)
        with self.assertRaises(ValueError):
            C.prepare(self.args)
        self.no_outputs()

    def test_cli_never_prints_collector_credentials(self):
        command = [sys.executable, str(SCRIPT), '--management-policy', str(self.args.management_policy),
                   '--history-config', str(self.args.history_config), '--operations-policy',
                   str(self.args.operations_policy), '--read-token-file', str(self.args.read_token_file),
                   '--service-user', self.args.service_user]
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 0)
        output = result.stdout + result.stderr
        for token in ('aa' * 32, 'bb' * 32, 'cc' * 32, 'dd' * 32):
            self.assertNotIn(token.encode(), output)

    def test_probe_checks_authentication_and_source_without_creating_files(self):
        calls = []
        class Handler(BaseHTTPRequestHandler):
            source = 'source-a'
            redirect = False
            def do_GET(self):
                calls.append((self.path, self.headers.get('Authorization')))
                self.send_response(302 if self.redirect else 200)
                if self.redirect:
                    self.send_header('Location', '/do-not-forward-credential')
                self.end_headers()
                self.wfile.write(json.dumps({'source': self.source}).encode())
            def log_message(self, *unused):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self.collector['listen'] = '127.0.0.1:' + str(server.server_port)
            self.save_inputs()
            self.args.probe = self.args.dry_run = True
            C.prepare(self.args)
            self.assertEqual(calls, [('/v1/history/status', 'Bearer ' + 'cc' * 32)])
            self.no_outputs()
            Handler.source = 'source-b'
            with self.assertRaises(ValueError):
                C.prepare(self.args)
            Handler.redirect = True
            with self.assertRaises(ValueError):
                C.prepare(self.args)
            self.assertTrue(all(path == '/v1/history/status' for path, _ in calls))
            self.no_outputs()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == '__main__':
    unittest.main()
