#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse native Community deleted-mail recovery in a disposable instance."""
from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time


def helpers():
    path = Path(__file__).with_name('validate-community-server.py')
    spec = importlib.util.spec_from_file_location('native_server_acceptance', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


h = helpers()


class MailClient(h.Client):
    def jmap(self, account, method, args):
        status, _headers, value = self.request('POST', '/jmap', {
            'using': ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail', 'urn:stalwart:jmap'],
            'methodCalls': [[method, {'accountId': account, **args}, 'recovery-check']],
        })
        h.check(status == 200, 'Native JMAP HTTP failure: ' + method)
        calls = value.get('methodResponses', [])
        h.check(len(calls) == 1 and calls[0][0] == method,
                'Native JMAP method failure: ' + method)
        result = calls[0][1]
        h.check(result.get('accountId') == account, 'Native JMAP account mismatch')
        return result


def inbox(client, account):
    result = client.jmap(account, 'Mailbox/get', {})
    boxes = result.get('list', [])
    matches = [item['id'] for item in boxes if item.get('role') == 'inbox']
    h.check(len(matches) == 1, 'Native account Inbox was not initialized')
    return matches[0]


def ingest(client, account, mailbox, suffix):
    raw = ('From: sender@native.test\r\nTo: recovery@native.test\r\n'
           'Subject: Synthetic recovery acceptance\r\n'
           f'Message-ID: <recovery-{suffix}@native.test>\r\n'
           'Date: Tue, 22 Dec 2026 12:00:00 +0000\r\n'
           '\r\nSynthetic disposable recovery payload.\r\n').encode()
    status, _headers, blob = client.request('POST', '/jmap/upload/' + account + '/',
                                            raw, {'Content-Type': 'message/rfc822'})
    h.check(status in {200, 201}, 'Native synthetic message upload failed')
    imported = h.created(client.jmap(account, 'Email/import', {'emails': {'mail': {
        'blobId': blob['blobId'], 'mailboxIds': {mailbox: True},
        'keywords': {'$seen': True}, 'receivedAt': '2026-12-22T12:00:00Z',
    }}}), 'mail')
    return imported['id']


def ids(client, account):
    return client.jmap(account, 'Email/query', {'limit': 20}).get('ids', [])


def destroy_mail(client, account, email):
    result = client.jmap(account, 'Email/set', {'destroy': [email]})
    h.check(email in result.get('destroyed', []), 'Native email deletion failed')


def records(admin):
    status, _headers, body = admin.request('GET', '/api/community/recovery?limit=100')
    h.check(status == 200 and isinstance(body.get('records'), list), 'Recovery listing failed')
    return body['records']


def assert_mail(client, account, mailbox, count):
    found = ids(client, account)
    h.check(len(found) == count, 'Native recovery created wrong message count')
    if count:
        mail = client.jmap(account, 'Email/get', {'ids': found,
                           'properties': ['id', 'subject', 'receivedAt', 'keywords', 'mailboxIds']})['list']
        h.check(all(item['subject'] == 'Synthetic recovery acceptance'
                    and item['receivedAt'] == '2026-12-22T12:00:00Z'
                    and item['keywords'].get('$seen') is True
                    and item['mailboxIds'].get(mailbox) is True for item in mail),
                'Recovered content/metadata/Inbox did not match')
    return found


def run(args):
    server_bin = args.server.resolve(strict=True)
    fixture_bin = args.fixture.resolve(strict=True)
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('STALWART_', 'OTEL_'))
           and key not in {'CONFIG_PATH', 'API_TOKEN_ADMIN', 'INSERT_TEST_DATA'}}
    env.update({'RUST_BACKTRACE': '0', 'RUST_MIN_STACK': '16777216', 'TOKIO_WORKER_THREADS': '2'})
    server = None
    checks = []
    with tempfile.TemporaryDirectory(prefix='stalwart-native-acceptance-') as text:
        root = Path(text)
        os.chmod(root, 0o700)
        seeded = subprocess.run([str(fixture_bin), str(root)], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
        h.check(seeded.returncode == 0, 'Native fixture initialization failed')
        recovery_account = json.loads(seeded.stdout)['recoveryAccountId']
        secret, operator = secrets.token_urlsafe(32), 'recovery-acceptance-operator'
        origin = 'http://127.0.0.1:' + str(h.port())
        key_path = root / 'recovery.key'
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(base64.b64encode(secrets.token_bytes(32)))
        policy = root / 'recovery.json'
        policy_value = {
            'initialize': True,
            'instanceId': secrets.token_hex(16), 'directory': str(root / 'capsules'),
            'keyFile': str(key_path), 'retentionSeconds': 600,
            'maxBytes': 4194304, 'maxRecords': 16, 'maxMessageBytes': 65536,
            'operatorIds': [4294967295], 'captureAllAccounts': True,
            'allowCrossAccountRestore': True,
        }
        h.private_json(policy, policy_value)
        env.update({'STALWART_RECOVERY_MODE': 'true',
                    'STALWART_RECOVERY_MODE_BIND': '127.0.0.1',
                    'STALWART_RECOVERY_MODE_PORT': origin.rsplit(':', 1)[1],
                    'STALWART_RECOVERY_ADMIN': operator + ':' + secret,
                    'STALWART_HOSTNAME': 'mail.native.test', 'STALWART_PUBLIC_URL': origin,
                    'STALWART_COMMUNITY_RECOVERY_FILE': str(policy)})
        admin = MailClient(origin, h.basic(operator, secret))
        with open(root / 'native.log', 'wb') as log:
            def launch():
                process = subprocess.Popen([str(server_bin), '--config', str(root / 'config.json')],
                                           env=env, stdout=log, stderr=subprocess.STDOUT,
                                           preexec_fn=h.child_limits)
                try:
                    h.wait_ready(process, admin)
                except BaseException:
                    h.stop(process)
                    raise
                return process
            try:
                server = launch()
                # Bootstrap is a one-time action, never a missing-store fallback.
                policy_value['initialize'] = False
                next_policy = policy.with_name('recovery.next.json')
                h.private_json(next_policy, policy_value)
                with next_policy.open('rb') as stream:
                    os.fsync(stream.fileno())
                os.replace(next_policy, policy)
                directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                h.check(h.Client(origin).request('GET', '/api/community/recovery')[0] == 401,
                        'Recovery accepted missing authentication')
                domain = h.created(admin.jmap(recovery_account, 'x:Domain/set', {'create': {'domain': {
                    'name': 'native.test', 'enable': True, 'dkimManagement': {'@type': 'Manual'},
                    'dnsManagement': {'@type': 'Manual'}, 'certificateManagement': {'@type': 'Manual'},
                }}}), 'domain')['id']
                users = {}
                for name in ['source', 'replacement']:
                    account = h.created(admin.jmap(recovery_account, 'x:Account/set', {'create': {'user': {
                        '@type': 'User', 'name': name, 'domainId': domain, 'roles': {'@type': 'User'},
                    }}}), 'user')['id']
                    client = MailClient(origin, h.basic(name + '@native.test%' + operator, secret))
                    users[name] = (account, client, inbox(client, account))
                source, source_client, source_inbox = users['source']
                target, target_client, target_inbox = users['replacement']
                h.check(source_client.request('GET', '/api/community/recovery')[0] in {401, 403},
                        'Non-operator could read recovery records')
                checks.append('native-recovery-authentication-and-operator-allowlist')
                email = ingest(source_client, source, source_inbox, 'source')
                destroy_mail(source_client, source, email)
                assert_mail(source_client, source, source_inbox, 0)
                retained = records(admin)
                h.check(len(retained) == 1 and retained[0]['status'] == 'ready',
                        'Deletion did not create exactly one Ready capsule')
                capsule = retained[0]['id']
                path = '/api/community/recovery/' + capsule + '/restore'
                request_id = secrets.token_hex(16)
                cross_status = admin.request('POST', path, {'requestId': request_id},
                                             {'Origin': 'https://unrelated.example'})[0]
                h.check(cross_status in {400, 401, 403},
                        'Recovery cross-origin denial failed: ' + str(cross_status))
                status, _headers, receipt = admin.request('POST', path, {'requestId': request_id})
                h.check(status == 200, 'Same-account recovery failed')
                assert_mail(source_client, source, source_inbox, 1)
                status, _headers, replay = admin.request('POST', path, {'requestId': request_id})
                h.check(status == 200 and replay == receipt, 'Recovery receipt replay was not idempotent')
                h.check(admin.request('POST', path, {'requestId': secrets.token_hex(16)})[0] == 409,
                        'Different request could restore completed capsule again')
                checks.append('native-delete-capture-inbox-restore-and-exact-receipt-replay')
                h.stop(server)
                server = None
                server = launch()
                h.check(admin.request('POST', path, {'requestId': request_id})[2] == receipt,
                        'Recovery receipt did not survive native restart')
                assert_mail(source_client, source, source_inbox, 1)
                h.check(admin.request('DELETE', '/api/community/recovery/' + capsule)[0] == 200,
                        'Retained-copy erasure failed')
                h.check(not records(admin), 'Erased retained copy remained listed')
                assert_mail(source_client, source, source_inbox, 1)
                checks.append('native-recovery-restart-and-retained-copy-only-erasure')
                # Recovery-mode listeners deliberately do not run background
                # services. Switch this disposable instance to a normal HTTP
                # listener and a narrow maintenance role to test real purging.
                listener = h.created(admin.jmap(recovery_account, 'x:NetworkListener/set', {
                    'create': {'http': {'name': 'recovery-acceptance-http',
                        'protocol': 'http', 'bind': {origin.removeprefix('http://'): True},
                        'useTls': False, 'implicitTls': False, 'maxConnections': 16}}}), 'http')['id']
                h.created(admin.jmap(recovery_account, 'x:ClusterRole/set', {'create': {'role': {
                    'name': 'recovery-acceptance-maintenance',
                    'listeners': {'@type': 'EnableSome', 'listenerIds': {listener: True}},
                    'tasks': {'@type': 'EnableSome', 'taskTypes': {
                        'accountMaintenance': True, 'taskQueueProcessing': True,
                        'taskScheduler': True, 'searchIndexing': True}},
                }}}), 'role')
                h.stop(server)
                server = None
                env['STALWART_RECOVERY_MODE'] = 'false'
                env['STALWART_ROLE'] = 'recovery-acceptance-maintenance'
                server = launch()
                checks.append('normal-native-mode-http-and-maintenance-only-role')
                # Derive the target numeric identity from its own synthetic
                # capture, using the public API rather than duplicating Id codecs.
                target_email = ingest(target_client, target, target_inbox, 'target-identity')
                destroy_mail(target_client, target, target_email)
                target_record = records(admin)[0]
                h.check(admin.request('DELETE', '/api/community/recovery/' + target_record['id'])[0] == 200,
                        'Synthetic target capsule cleanup failed')
                result = admin.jmap(recovery_account, 'x:Account/set', {'destroy': [source]})
                h.check(source in result.get('destroyed', []), 'Native account destruction was not scheduled')
                retained = records(admin)
                h.check(len(retained) == 1, 'Account destruction did not capture retained mail')
                path = '/api/community/recovery/' + retained[0]['id'] + '/restore'
                cross_request = {'requestId': secrets.token_hex(16),
                                 'targetAccountId': target_record['sourceAccountId'],
                                 'targetCreatedAt': target_record['sourceCreatedAt']}
                wrong = {**cross_request, 'targetCreatedAt': cross_request['targetCreatedAt'] + 1}
                h.check(admin.request('POST', path, wrong)[0] == 409,
                        'Deleted-account recovery accepted wrong target identity')
                deadline = time.monotonic() + 35
                while True:
                    status, _headers, restored = admin.request('POST', path, cross_request)
                    if status == 200:
                        break
                    h.check(status == 409 and restored.get('error') == 'recovery_state_conflict',
                            'Deleted-account recovery failed beyond primary-existence precondition')
                    h.check(time.monotonic() < deadline, 'Native account purge did not finish within rehearsal bound')
                    time.sleep(0.2)
                h.check(restored['targetAccountId'] == target_record['sourceAccountId'],
                        'Deleted-account recovery selected wrong target')
                assert_mail(target_client, target, target_inbox, 1)
                h.check(admin.request('POST', path, cross_request)[2] == restored,
                        'Cross-account receipt replay changed')
                checks.append('native-account-destroy-capture-and-explicit-identity-bound-replacement')
            finally:
                h.stop(server)
    return {'passed': True, 'checks': checks,
            'scope': 'Disposable loopback Community server and synthetic mail; no SMTP sends or live accounts.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True, type=Path)
    parser.add_argument('--fixture', required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args), indent=2))
        return 0
    except h.CheckFailure as error:
        print(json.dumps({'passed': False, 'error': str(error)}))
        return 1
    except (OSError, KeyError, ValueError, TypeError, IndexError, subprocess.SubprocessError):
        print(json.dumps({'passed': False, 'error': 'Recovery acceptance I/O, response or subprocess failure; credentials/logs suppressed.'}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
