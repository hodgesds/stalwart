#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise a disposable native Community server and optional SCIM companion."""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import resource
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


class CheckFailure(Exception):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def port() -> int:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def private_json(path: Path, value: object) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream)


class Client:
    def __init__(self, origin: str, authorization: str = ''):
        self.origin = origin
        self.authorization = authorization
        # No inherited proxy or redirect may send the disposable credential away.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *_args, **_kwargs):
                return None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, method: str, path: str, body=None, headers=None):
        check(path.startswith('/') and not path.startswith('//'), 'Invalid local test path')
        payload = None if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
        check(payload is None or len(payload) <= 1024 * 1024,
              'Native acceptance request exceeds test bound')
        request_headers = {'Content-Type': 'application/json'}
        if self.authorization:
            request_headers['Authorization'] = self.authorization
        request_headers.update(headers or {})
        request = urllib.request.Request(self.origin + path, payload, request_headers, method=method)
        try:
            response = self.opener.open(request, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read(1024 * 1024 + 1)
            check(len(raw) <= 1024 * 1024, 'Native response exceeds test bound')
            value = json.loads(raw) if raw else None
            return response.status, response.headers, value

    def jmap(self, account: str, method: str, args: dict, allow_forbidden=False):
        status, _headers, value = self.request('POST', '/jmap', {
            'using': ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail', 'urn:stalwart:jmap'],
            'methodCalls': [[method, {'accountId': account, **args}, 'native-check']],
        })
        check(status == 200, 'Native JMAP HTTP status for ' + method + ' ' + str(status))
        calls = value.get('methodResponses', [])
        if allow_forbidden and len(calls) == 1 and calls[0][0] == 'error' and calls[0][1].get('type') == 'forbidden':
            return {'forbidden': True}
        error_type = calls[0][1].get('type', '') if len(calls) == 1 and calls[0][0] == 'error' else ''
        error_type = error_type if isinstance(error_type, str) and error_type.isascii() and error_type.isalnum() else ''
        check(len(calls) == 1 and calls[0][0] == method, 'Native JMAP method failed: ' + method + ' ' + error_type)
        result = calls[0][1]
        check(result.get('accountId') == account, 'Native JMAP account mismatch')
        return result


def basic(username: str, password: str) -> str:
    return 'Basic ' + base64.b64encode((username + ':' + password).encode()).decode()


def created(result: dict, name: str) -> dict:
    error = result.get('notCreated', {}).get(name, {})
    kind = error.get('type', '')
    kind = kind if isinstance(kind, str) and kind.isascii() and kind.isalnum() else ''
    properties = [p for p in error.get('properties', []) if isinstance(p, str) and len(p) < 80 and p.isascii() and all(c.isalnum() or c in '@/_-' for c in p)]
    check(name in result.get('created', {}), 'Native object creation failed for ' + name + ' ' + kind + ' properties=' + ','.join(properties))
    return result['created'][name]


def wait_ready(process: subprocess.Popen, client: Client) -> None:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        check(process.poll() is None, 'Disposable native server exited before readiness')
        try:
            status, _headers, _value = client.request('GET', '/api/account')
            if status == 200:
                return
        except (OSError, json.JSONDecodeError):
            pass
        time.sleep(0.2)
    raise CheckFailure('Disposable native server readiness timeout')


def wait_scim(process: subprocess.Popen, client: Client) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        check(process.poll() is None, 'Native-linked provisioning companion exited')
        try:
            if client.request('GET', '/scim/v2/ServiceProviderConfig')[0] == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise CheckFailure('Provisioning readiness timeout')


def native_account(admin: Client, account: str, target: str) -> dict:
    result = admin.jmap(account, 'x:Account/get', {
        'ids': [target], 'properties': ['id', 'name', 'domainId', 'quotas'],
    })
    accounts = result.get('list', [])
    check(len(accounts) == 1 and accounts[0].get('id') == target,
          'Native acceptance target account is missing or mismatched')
    return accounts[0]


def check_quotas(account: dict, expected: dict, stage: str) -> None:
    quotas = account.get('quotas', {})
    check(isinstance(quotas, dict) and all(quotas.get(key) == limit for key, limit in expected.items()),
          'Native account quotas differ during ' + stage)


def import_synthetic_email(client: Client, account: str, mailbox: str, label: str) -> dict:
    # Different Message-IDs, subjects and bodies avoid a duplicate-message no-op.
    # These are local imports only: no SMTP submission or recipient delivery.
    message = (
        'From: fixture-sender@native.test\r\n'
        'To: ada@native.test\r\n'
        'Date: Tue, 22 Dec 2026 12:00:00 +0000\r\n'
        f'Message-ID: <native-acceptance-{label}@native.test>\r\n'
        f'Subject: Native quota fixture {label}\r\n'
        'MIME-Version: 1.0\r\n'
        'Content-Type: text/plain; charset=utf-8\r\n\r\n'
        f'Synthetic native quota acceptance body {label}.\r\n'
    ).encode('ascii')
    status, _headers, upload = client.request('POST', '/jmap/upload/' + account + '/',
                                             message, {'Content-Type': 'message/rfc822'})
    check(status in (200, 201) and isinstance(upload, dict)
          and upload.get('accountId') == account and isinstance(upload.get('blobId'), str),
          'Native synthetic message upload failed')
    check(upload.get('size') == len(message), 'Native uploaded fixture size mismatch')
    return client.jmap(account, 'Email/import', {'emails': {label: {
        'blobId': upload['blobId'], 'mailboxIds': {mailbox: True}, 'keywords': {},
    }}})


def child_limits() -> None:
    # Debug builds of the full upstream server have large startup futures. Keep
    # this rehearsal bounded and avoid writing credential-bearing core dumps.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
    wanted = 64 * 1024 * 1024
    if soft != resource.RLIM_INFINITY and soft < wanted:
        resource.setrlimit(resource.RLIMIT_STACK, (wanted if hard == resource.RLIM_INFINITY else min(wanted, hard), hard))


def stop(process: subprocess.Popen | None) -> None:
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def run(args) -> dict:
    server_bin = args.server.resolve(strict=True)
    fixture_bin = args.fixture.resolve(strict=True)
    companion_bin = args.provisioning.resolve(strict=True) if args.provisioning else None
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('STALWART_', 'OTEL_'))
           and key not in {'CONFIG_PATH', 'API_TOKEN_ADMIN', 'INSERT_TEST_DATA'}}
    env['RUST_BACKTRACE'] = '0'
    env['RUST_MIN_STACK'] = '16777216'
    env['TOKIO_WORKER_THREADS'] = '2'
    checks = []
    server = companion = None
    with tempfile.TemporaryDirectory(prefix='stalwart-native-acceptance-') as root_text:
        root = Path(root_text)
        os.chmod(root, 0o700)
        seeded = subprocess.run([str(fixture_bin), str(root)], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
        check(seeded.returncode == 0, 'Native fixture initialization failed')
        seed = json.loads(seeded.stdout)
        recovery_account = seed['recoveryAccountId']
        secret = secrets.token_urlsafe(32)
        operator = 'native-acceptance-operator'
        native_port = port()
        origin = f'http://127.0.0.1:{native_port}'
        env.update({'STALWART_RECOVERY_MODE': 'true',
                    'STALWART_RECOVERY_MODE_BIND': '127.0.0.1',
                    'STALWART_RECOVERY_MODE_PORT': str(native_port),
                    'STALWART_RECOVERY_ADMIN': operator + ':' + secret,
                    'STALWART_HOSTNAME': 'mail.native.test',
                    'STALWART_PUBLIC_URL': origin})
        admin = Client(origin, basic(operator, secret))
        with open(root / 'native.log', 'wb') as server_log:
            try:
                server = subprocess.Popen([str(server_bin), '--config', str(root / 'config.json')],
                                          env=env, stdout=server_log, stderr=subprocess.STDOUT, preexec_fn=child_limits)
                wait_ready(server, admin)
                status, _headers, account = admin.request('GET', '/api/account')
                check(status == 200 and account.get('data', account).get('edition') == 'oss',
                      'Native binary is not the tested Community edition')
                check(Client(origin).request('GET', '/api/account')[0] == 401,
                      'Native account endpoint accepted an unauthenticated request')
                checks.append('community-binary-and-native-authentication')
                domain = created(admin.jmap(recovery_account, 'x:Domain/set', {'create': {'domain': {
                    'name': 'native.test', 'enable': True,
                    'dkimManagement': {'@type': 'Manual'},
                    'dnsManagement': {'@type': 'Manual'},
                    'certificateManagement': {'@type': 'Manual'},
                }}}), 'domain')['id']
                checks.append('native-domain-create')
                # This role is deliberately limited to account management and its
                # own credential issuance, plus normal User inherited grants.
                service = created(admin.jmap(recovery_account, 'x:Account/set', {'create': {'service': {
                    '@type': 'User', 'name': 'provisioner', 'domainId': domain,
                    'roles': {'@type': 'User'},
                    'permissions': {'@type': 'Merge', 'enabledPermissions': {
                        'sysAccountGet': True, 'sysAccountQuery': True,
                        'sysAccountCreate': True, 'sysAccountUpdate': True, 'sysDomainGet': True,
                        'sysApiKeyCreate': True,
                    }},
                }}}), 'service')['id']
                service_login = Client(origin, basic('provisioner@native.test%' + operator, secret))
                key = created(service_login.jmap(service, 'x:ApiKey/set', {'create': {'key': {
                    'description': 'Disposable least-privilege native acceptance key',
                    'allowedIps': {'127.0.0.1/32': True},
                    'permissions': {'@type': 'Inherit'},
                }}}), 'key')['secret']
                check(isinstance(key, str) and key.startswith('API_'), 'Native API key format mismatch')
                service_api = Client(origin, 'Bearer ' + key)
                service_api.jmap(service, 'x:Account/query', {'filter': {'domainId': domain}, 'limit': 5})
                checks.append('native-least-privilege-service-api-key')
                forbidden = service_api.jmap(service, 'x:Account/set', {'destroy': [service]}, allow_forbidden=True)
                check(forbidden.get('forbidden') or service in forbidden.get('notDestroyed', {}), 'Service key could destroy an account')
                checks.append('native-service-destroy-denial')
                if companion_bin:
                    companion_port = port()
                    scim_secret = secrets.token_urlsafe(32)
                    journal = root / 'provisioning'
                    journal.mkdir(mode=0o700)
                    config = root / 'provisioning.json'
                    quotas = {'maxEmails': 1, 'maxDiskQuota': 1048576, 'maxMailboxes': 5}
                    config_value = {
                        'listen': f'127.0.0.1:{companion_port}',
                        'database': str(journal / 'journal.sqlite3'),
                        'allowed_upstream_ips': ['127.0.0.1'], 'allow_loopback_http': True,
                        'tenants': [{'id': 'native-acceptance', 'scim_token': scim_secret,
                                     'endpoint': origin + '/jmap', 'admin_bearer': key,
                                     'account_id': service, 'domain_id': domain, 'email_domain': 'native.test',
                                     'account_quotas': quotas}],
                    }
                    private_json(config, config_value)
                    with open(root / 'provisioning.log', 'wb') as companion_log:
                        scim = Client(f'http://127.0.0.1:{companion_port}', 'Bearer ' + scim_secret)
                        companion = subprocess.Popen([str(companion_bin), str(config)],
                                                     env=env, stdout=companion_log, stderr=subprocess.STDOUT, preexec_fn=child_limits)
                        wait_scim(companion, scim)
                        status, headers, user = scim.request('POST', '/scim/v2/Users', {
                            'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
                            'externalId': 'native-fixture-1', 'userName': 'ada@native.test',
                            'displayName': 'Disposable acceptance user', 'active': True,
                        })
                        check(status == 201, 'SCIM creation failed against real native JMAP')
                        user_id = user['id']
                        # SCIM IDs identify journal records. Discover the native
                        # account using a scoped query, then verify its identity.
                        targets = service_api.jmap(service, 'x:Account/query', {
                            'filter': {'operator': 'AND', 'conditions': [
                                {'name': 'ada'}, {'domainId': domain},
                            ]}, 'limit': 2, 'calculateTotal': True,
                        })
                        ids = targets.get('ids', [])
                        check(len(ids) == 1 and targets.get('total') == 1,
                              'SCIM creation did not resolve one native target account')
                        ada_id = ids[0]
                        ada_record = native_account(admin, recovery_account, ada_id)
                        check(ada_record.get('name') == 'ada' and ada_record.get('domainId') == domain,
                              'Native provisioned account name/domain mismatch')
                        check_quotas(ada_record, quotas, 'SCIM account creation')
                        checks.append('real-native-scim-created-account-quotas')
                        changed = admin.jmap(recovery_account, 'x:Account/set', {'update': {
                            ada_id: {'quotas/maxContactCards': 17},
                        }})
                        check(ada_id in changed.get('updated', {}),
                              'Native unmanaged quota fixture update failed')
                        check_quotas(native_account(admin, recovery_account, ada_id),
                                     {**quotas, 'maxContactCards': 17}, 'unmanaged quota setup')

                        # Reload a changed operator-owned policy into the same
                        # durable journal; reconciliation must patch individual
                        # owned keys while preserving the administrator's key.
                        stop(companion)
                        companion = None
                        quotas['maxMailboxes'] = 6
                        config.unlink()
                        private_json(config, config_value)
                        companion = subprocess.Popen([str(companion_bin), str(config)],
                                                     env=env, stdout=companion_log, stderr=subprocess.STDOUT, preexec_fn=child_limits)
                        wait_scim(companion, scim)
                        status, _headers, _result = scim.request('POST', '/scim/v2/_reconcile')
                        check(status == 200, 'Real native quota-policy reconciliation failed')
                        check_quotas(native_account(admin, recovery_account, ada_id),
                                     {**quotas, 'maxContactCards': 17}, 'quota policy reconciliation')
                        checks.append('real-native-quota-policy-reconcile-preserves-unmanaged-key')

                        ada = Client(origin, basic('ada@native.test%' + operator, secret))
                        status, _headers, session = ada.request('GET', '/jmap/session')
                        check(status == 200 and session.get('primaryAccounts', {}).get(
                            'urn:ietf:params:jmap:mail') == ada_id,
                            'Native Basic master login did not select the provisioned user')
                        mailboxes = ada.jmap(ada_id, 'Mailbox/get', {'properties': ['id', 'role']}).get('list', [])
                        check(mailboxes, 'Provisioned native mailbox fixture is empty')
                        mailbox_id = next((box['id'] for box in mailboxes if box.get('role') == 'inbox'),
                                          mailboxes[0]['id'])
                        imported = import_synthetic_email(ada, ada_id, mailbox_id, 'first')
                        check('first' in imported.get('created', {}) and not imported.get('notCreated'),
                              'First native Email/import failed below maxEmails=1')
                        rejected = import_synthetic_email(ada, ada_id, mailbox_id, 'second')
                        check('second' not in rejected.get('created', {}) and rejected.get(
                            'notCreated', {}).get('second', {}).get('type') == 'overQuota',
                            'Second distinct native Email/import did not enforce maxEmails=1')
                        # Query stored messages to distinguish a refusal from a
                        # response-only error after a second message was stored.
                        emails = ada.jmap(ada_id, 'Email/query', {'limit': 5, 'calculateTotal': True})
                        check(len(emails.get('ids', [])) == 1 and emails.get('total') == 1,
                              'Native quota refusal left an unexpected email count')
                        checks.append('real-native-email-import-maxemails-enforcement')

                        status, headers, user = scim.request('GET', '/scim/v2/Users/' + user_id)
                        check(status == 200 and user.get('active') is True,
                              'SCIM user was not active before deactivation')
                        status, headers, user = scim.request('PATCH', '/scim/v2/Users/' + user_id, {
                            'schemas': ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
                            'Operations': [{'op': 'replace', 'path': 'active', 'value': False}],
                        }, {'If-Match': headers['ETag']})
                        check(status == 200 and user['active'] is False,
                              'SCIM deactivation failed against real native JMAP')
                        # This is deliberately the first target HTTP request
                        # after deactivation, with the same warmed Basic login.
                        # Do not wait/retry through stale authentication caches.
                        status, _headers, _body = ada.request('GET', '/jmap/session')
                        check(status in (401, 403),
                              'First native HTTP authentication after SCIM deactivation was accepted')
                        checks.append('real-native-first-http-auth-denied-after-scim-deactivation')
                        check_quotas(native_account(admin, recovery_account, ada_id),
                                     {**quotas, 'maxContactCards': 17}, 'SCIM deactivation')
                        status, _headers, _body = scim.request('DELETE', '/scim/v2/Users/' + user_id,
                                                             headers={'If-Match': headers['ETag']})
                        check(status == 204, 'SCIM tombstone failed against real native JMAP')
                        check(scim.request('GET', '/scim/v2/Users/' + user_id)[0] == 404,
                              'SCIM tombstoned user remained readable')
                        check_quotas(native_account(admin, recovery_account, ada_id),
                                     {**quotas, 'maxContactCards': 17}, 'SCIM tombstone')
                        checks.append('real-native-scim-create-deactivate-tombstone')
                        stop(companion)
                        companion = None
                stop(server)
                server = None
                server = subprocess.Popen([str(server_bin), '--config', str(root / 'config.json')],
                                          env=env, stdout=server_log, stderr=subprocess.STDOUT, preexec_fn=child_limits)
                wait_ready(server, admin)
                result = service_api.jmap(service, 'x:Account/get', {'ids': [service], 'properties': ['id', 'name']})
                check(len(result.get('list', [])) == 1, 'Native account/key did not survive restart')
                checks.append('native-account-api-key-restart-durability')
            finally:
                stop(companion)
                stop(server)
    return {'passed': True, 'checks': checks, 'scope': 'Disposable loopback native Community server; no SMTP delivery, DNS publication or production services.'}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True, type=Path)
    parser.add_argument('--fixture', required=True, type=Path)
    parser.add_argument('--provisioning', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args), indent=2))
        return 0
    except CheckFailure as error:
        print(json.dumps({'passed': False, 'error': str(error)}))
        return 1
    except (OSError, KeyError, ValueError, TypeError, IndexError, subprocess.SubprocessError):
        # Requests, responses, environment and subprocess logs may contain the
        # disposable credentials. Do not render them on either success/failure.
        print(json.dumps({'passed': False, 'error': 'Native acceptance I/O, response or subprocess failure; credentials and logs suppressed.'}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
