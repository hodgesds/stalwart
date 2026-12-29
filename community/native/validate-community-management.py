#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual native authorization and file edits on disposable loopback SQLite state."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import urllib.error
import urllib.request

ROOT = Path(os.environ.get('STALWART_MANAGEMENT_TEST_ROOT', Path(__file__).resolve().parents[2]))
spec = importlib.util.spec_from_file_location('helpers', ROOT / 'community/native/validate-community-server.py')
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)
BASE = '/api/community/management'


def raw(client, path):
    request = urllib.request.Request(client.origin + path)
    try:
        response = client.opener.open(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.headers, response.read(2 * 1024 * 1024)


def run(args):
    checks = []
    env = {k: v for k, v in os.environ.items() if not k.startswith(('STALWART_', 'OTEL_'))
           and k not in {'CONFIG_PATH', 'API_TOKEN_ADMIN', 'INSERT_TEST_DATA'}}
    env.update(RUST_MIN_STACK='16777216', TOKIO_WORKER_THREADS='2', RUST_BACKTRACE='0')
    server = None
    with tempfile.TemporaryDirectory(prefix='stalwart-native-acceptance-') as directory:
        root = Path(directory)
        os.chmod(root, 0o700)
        seed = subprocess.run([str(args.fixture.resolve()), str(root)], env=env,
                              capture_output=True, timeout=45)
        H.check(seed.returncode == 0, 'Disposable fixture failed')
        recovery = json.loads(seed.stdout)['recoveryAccountId']
        origin = f'http://127.0.0.1:{H.port()}'
        password = secrets.token_urlsafe(32)
        operator = 'management-fixture-operator'
        env.update(STALWART_RECOVERY_MODE='true', STALWART_RECOVERY_MODE_BIND='127.0.0.1',
                   STALWART_RECOVERY_MODE_PORT=origin.rsplit(':', 1)[1],
                   STALWART_RECOVERY_ADMIN=operator + ':' + password,
                   STALWART_HOSTNAME='mail.management.test', STALWART_PUBLIC_URL=origin)
        admin = H.Client(origin, H.basic(operator, password))
        anonymous = H.Client(origin)
        log = open(root / 'native.log', 'wb')

        def start(phase):
            child = subprocess.Popen([str(args.server.resolve()), '--config', str(root / 'config.json')],
                                     env=env, stdout=log, stderr=subprocess.STDOUT, preexec_fn=H.child_limits)
            try:
                H.wait_ready(child, admin)
                return child
            except H.CheckFailure as error:
                H.stop(child)
                raise H.CheckFailure(phase + ": " + str(error)) from None
            except BaseException:
                H.stop(child)
                raise

        try:
            server = start('initial startup')
            domain = H.created(admin.jmap(recovery, 'x:Domain/set', {'create': {'domain': {
                'name': 'management.test', 'enable': True, 'dkimManagement': {'@type': 'Manual'},
                'dnsManagement': {'@type': 'Manual'}, 'certificateManagement': {'@type': 'Manual'},
            }}}), 'domain')['id']
            ids, keys, accounts, logins, key_ids = {}, {}, {}, {}, {}
            for name in ['writer', 'viewer', 'unlisted', 'limited']:
                permissions = {'sysApiKeyCreate': True}
                if name != 'limited':
                    permissions['sysAccountGet'] = True
                if name == 'writer':
                    permissions.update(sysCertificateGet=True, sysCertificateQuery=True)
                account = H.created(admin.jmap(recovery, 'x:Account/set', {'create': {'user': {
                    '@type': 'User', 'name': name, 'domainId': domain, 'roles': {'@type': 'User'},
                    'permissions': {'@type': 'Merge', 'enabledPermissions': permissions},
                }}}), 'user')['id']
                number = 0
                for symbol in account:
                    number = (number << 5) | 'abcdefghijklmnopqrstuvwxyz792013'.index(symbol)
                ids[name], accounts[name] = number, account
                login = H.Client(origin, H.basic(name + '@management.test%' + operator, password))
                logins[name] = login
                key = H.created(login.jmap(account, 'x:ApiKey/set', {'create': {'key': {
                    'description': 'Disposable management acceptance', 'permissions': {'@type': 'Inherit'},
                    'allowedIps': {'127.0.0.1/32': True},
                }}}), 'key')
                keys[name], key_ids[name] = key['secret'], key['id']
            if args.webui:
                apps = admin.jmap(recovery, 'x:Application/get', {'ids': None, 'properties': ['id', 'enable']})['list']
                H.check(len(apps) == 1, 'Fixture application missing')
                changed = admin.jmap(recovery, 'x:Application/set', {'update': {apps[0]['id']: {
                    'enable': True, 'resourceUrl': args.webui.resolve().as_uri(),
                    'urlPrefix': {'/admin': True, '/account': True},
                }}})
                H.check(apps[0]['id'] in changed.get('updated', {}), 'Fixture WebUI not enabled')
            H.stop(server)
            server = None
            journal = root / 'management-journal'
            journal.mkdir(mode=0o700)
            branding = root / 'branding.json'
            H.private_json(branding, {'title': 'Private fixture title', 'accent': '#176b63',
                                     'credential': 'synthetic-secret-must-be-preserved'})
            policy = root / 'management.json'
            config = {'version': 1, 'instance': 'management-fixture', 'origin': origin,
                      'title': 'Fixture management', 'accent': '#176b63',
                      'grants': [{'account_id': ids[name], 'read': ['branding', 'recovery', 'certificates'],
                                  'write': ['branding'] if name == 'writer' else []}
                                 for name in ['writer', 'viewer', 'limited']],
                      'documents': [{'feature': 'branding', 'path': str(branding), 'writable': True}],
                      'actions': [], 'journal_directory': str(journal)}
            H.private_json(policy, config)
            env['STALWART_COMMUNITY_MANAGEMENT_FILE'] = str(policy)
            server = start('configured startup')
            status, headers, page = raw(anonymous, BASE)
            H.check(status == 200 and b'id="signin"' in page, 'Login shell missing')
            H.check('no-store' in headers['Cache-Control'] and "script-src 'self'" in headers['Content-Security-Policy'], 'Shell headers missing')
            clients = {name: H.Client(origin, 'Bearer ' + key) for name, key in keys.items()}
            H.check(anonymous.request('GET', BASE + '/session')[0] == 401, 'Anonymous API access accepted')
            H.check(admin.request('GET', BASE + '/session')[0] == 401, 'Basic recovery access accepted')
            H.check(clients['unlisted'].request('GET', BASE + '/session')[0] == 403, 'Unlisted account accepted')
            H.check(clients['limited'].request('GET', BASE + '/session')[0] == 403, 'Native permission bypassed')
            checks.append('native-api-key-account-allowlist-and-native-permission')
            writer, viewer = clients['writer'], clients['viewer']
            capability = writer.request('GET', BASE + '/session')[2]
            H.check(capability['account_id'] == ids['writer'] and len(capability['features']) == 3, 'Capabilities escaped feature scope')
            H.check(writer.request('GET', BASE + '/documents/backups')[0] == 403, 'Feature scope bypassed')
            revision = writer.request('GET', BASE + '/documents/branding')[2]['revision']
            read = viewer.request('GET', BASE + '/documents/branding')[2]
            H.check('synthetic-secret' not in json.dumps(read) and str(root) not in json.dumps(read), 'Private path/credential leaked')
            edit = {'revision': revision, 'request_id': '1' * 32, 'confirmation': 'SAVE', 'changes': {'/title': 'Updated fixture'}}
            csrf = {'Origin': origin, 'X-Community-Action': 'confirm'}
            H.check(viewer.request('POST', BASE + '/documents/branding', edit, csrf)[0] == 403, 'Read-only write accepted')
            H.check(writer.request('POST', BASE + '/documents/branding', edit)[0] == 400, 'Missing origin accepted')
            H.check(writer.request('POST', BASE + '/documents/branding', edit, {'Origin': origin})[0] == 400, 'Missing CSRF header accepted')
            H.check(writer.request('POST', BASE + '/documents/branding', edit, {**csrf, 'Origin': 'https://foreign.invalid'})[0] == 400, 'Foreign origin accepted')
            H.check(writer.request('POST', BASE + '/documents/branding', edit, {**csrf, 'Content-Type': 'text/plain'})[0] == 400, 'Non-JSON accepted')
            H.check(writer.request('POST', BASE + '/documents/branding', {**edit, 'changes': {'/credential': 'replace'}}, csrf)[0] == 400, 'Private scalar edit accepted')
            status, _, result = writer.request('POST', BASE + '/documents/branding', edit, csrf)
            H.check(status == 200 and result['restart_required'], 'Real native save failed')
            H.check(json.loads(branding.read_bytes())['credential'] == 'synthetic-secret-must-be-preserved', 'Credential changed during save')
            H.check(writer.request('POST', BASE + '/documents/branding', edit, csrf)[0] == 200, 'Exact replay failed')
            H.check(writer.request('POST', BASE + '/documents/branding', {**edit, 'request_id': '2' * 32}, csrf)[0] == 409, 'Stale edit accepted')
            H.check(len(writer.request('GET', BASE + '/jobs')[2]['jobs']) == 1, 'Writer journal missing')
            H.check(viewer.request('GET', BASE + '/jobs')[2]['jobs'] == [], 'Another operator journal leaked')
            H.check(writer.request('GET', BASE + '/native/recovery/records')[0] == 409, 'Unconfigured recovery fabricated data')
            checks.extend(['native-feature-and-write-grants', 'pinned-origin-json-and-custom-header',
                           'private-scalar-redaction-and-edit-denial', 'atomic-native-edit-replay-and-stale-revision',
                           'operator-scoped-journal-and-unconfigured-feature'])
            if args.webui:
                bundle_hash = hashlib.sha256(args.webui.read_bytes()).hexdigest()
                status, _, admin_page = raw(anonymous, '/admin/')
                H.check(status == 200 and b'/api/community/management/webui-link.js' in admin_page, 'Stock WebUI navigation entry missing')
                H.check(hashlib.sha256(args.webui.read_bytes()).hexdigest() == bundle_hash, 'Official bundle changed')
                checks.append('stock-webui-served-navigation-with-unchanged-source-bundle')
                if args.browser:
                    browser_input = {'origin': origin, 'username': 'writer@management.test%' + operator,
                                     'password': password, 'directory': str(root)}
                    browser = subprocess.run(['node', str(args.browser.resolve())], input=json.dumps(browser_input).encode(),
                                             capture_output=True, timeout=100)
                    # Never print protocol traces or values that can contain credentials.
                    result = json.loads(browser.stdout) if browser.stdout else {}
                    H.check(browser.returncode == 0 and result.get('passed'),
                            'Native OAuth browser check failed: ' + str(result.get('stage', 'unknown'))[:80] + ' ' + str(result.get('failure', ''))[:80])
                    checks.extend(result['checks'])
            revoked = logins['writer'].jmap(accounts['writer'], 'x:ApiKey/set', {'destroy': [key_ids['writer']]})
            H.check(key_ids['writer'] in revoked.get('destroyed', []), 'Fixture key revocation failed')
            H.check(writer.request('GET', BASE + '/session')[0] == 401, 'Revoked key accepted')
            checks.append('native-key-revocation-enforced-on-next-request')
            H.stop(server)
            server = None
            os.chmod(policy, 0o644)
            failed = subprocess.Popen([str(args.server.resolve()), '--config', str(root / 'config.json')], env=env,
                                      stdout=log, stderr=subprocess.STDOUT, preexec_fn=H.child_limits)
            try:
                H.check(failed.wait(timeout=15) != 0, 'Public policy accepted at startup')
            finally:
                H.stop(failed)
            checks.append('unsafe-private-policy-fails-startup')
        finally:
            H.stop(server)
            log.close()
        logs = (root / 'native.log').read_bytes()
        H.check(all(value.encode() not in logs for value in [password, *keys.values()]), 'Credentials found in native logs')
        checks.append('credential-free-native-logs')
    return {'passed': True, 'checks': checks, 'database': 'disposable SQLite', 'mail_sent': False,
            'production_data': False, 'systemd_jobs_executed': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--webui', type=Path, help='Optional authorized local WebUI ZIP, exercised as a black box')
    parser.add_argument('--browser', type=Path, help='Optional native OAuth browser script (requires --webui)')
    args = parser.parse_args()
    try:
        print(json.dumps(run(args), indent=2))
    except H.CheckFailure as error:
        raise SystemExit(str(error))
