#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Owned disposable Community API/key/certificate checks. No ACME issuance."""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile


def load_helpers(repository):
    spec = importlib.util.spec_from_file_location('native_fixture_helpers', repository / 'community/native/validate-community-server.py')
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    return helpers


def run(args):
    repository = Path(__file__).resolve().parents[3]
    h = load_helpers(repository)
    server_bin, fixture_bin = args.server.resolve(strict=True), args.fixture.resolve(strict=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('STALWART_', 'OTEL_'))
           and k not in {'CONFIG_PATH', 'API_TOKEN_ADMIN', 'INSERT_TEST_DATA'}}
    env.update({'RUST_BACKTRACE': '0', 'RUST_MIN_STACK': '16777216', 'TOKIO_WORKER_THREADS': '2'})
    process = None
    checks = []
    with tempfile.TemporaryDirectory(prefix='stalwart-native-acceptance-') as text:
        root = Path(text)
        os.chmod(root, 0o700)
        seeded = subprocess.run([str(fixture_bin), str(root), '--certificate-operations-fixture'], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
        h.check(seeded.returncode == 0, 'Synthetic native certificate fixture failed')
        seed = json.loads(seeded.stdout)
        account = seed['recoveryAccountId']
        provider = seed['syntheticAcmeProviderId']
        secret, operator = secrets.token_urlsafe(32), 'certificate-fixture-operator'
        port = h.port()
        origin = f'http://127.0.0.1:{port}'
        env.update({'STALWART_RECOVERY_MODE': 'true', 'STALWART_RECOVERY_MODE_BIND': '127.0.0.1',
                    'STALWART_RECOVERY_MODE_PORT': str(port), 'STALWART_RECOVERY_ADMIN': operator + ':' + secret,
                    'STALWART_HOSTNAME': 'mail.native.test', 'STALWART_PUBLIC_URL': origin})
        admin = h.Client(origin, h.basic(operator, secret))
        with open(root / 'server.log', 'wb') as log:
            try:
                process = subprocess.Popen([str(server_bin), '--config', str(root / 'config.json')],
                                           env=env, stdout=log, stderr=subprocess.STDOUT, preexec_fn=h.child_limits)
                h.wait_ready(process, admin)
                h.check(admin.request('GET', '/api/account')[2].get('data', {}).get('edition') == 'oss'
                        or admin.request('GET', '/api/account')[2].get('edition') == 'oss', 'Expected Community binary')
                checks.append('community-recovery-workers-disabled')
                domain = h.created(admin.jmap(account, 'x:Domain/set', {'create': {'domain': {
                    'name': 'native.test', 'enable': True, 'dkimManagement': {'@type': 'Manual'},
                    'dnsManagement': {'@type': 'Manual'}, 'certificateManagement': {'@type': 'Manual'},
                }}}), 'domain')['id']
                automatic = h.created(admin.jmap(account, 'x:Domain/set', {'create': {'automatic': {
                    'name': 'synthetic.invalid', 'enable': True, 'dkimManagement': {'@type': 'Manual'},
                    'dnsManagement': {'@type': 'Manual'}, 'certificateManagement': {'@type': 'Automatic',
                        'acmeProviderId': provider, 'subjectAlternativeNames': {'mail': True}},
                }}}), 'automatic')['id']
                # Established local OpenSSL only. Private key is synthetic and never printed.
                certificate_path, key_path = root / 'synthetic.pem', root / 'synthetic.key'
                generated = subprocess.run(['openssl', 'req', '-newkey', 'rsa:2048', '-x509', '-nodes', '-days', '90',
                    '-subj', '/CN=synthetic.invalid', '-addext', 'subjectAltName=DNS:synthetic.invalid',
                    '-keyout', str(key_path), '-out', str(certificate_path)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
                h.check(generated.returncode == 0, 'Local synthetic certificate generation failed')
                os.chmod(key_path, 0o600)
                certificate = h.created(admin.jmap(account, 'x:Certificate/set', {'create': {'synthetic': {
                    'certificate': {'@type': 'Text', 'value': certificate_path.read_text()},
                    'privateKey': {'@type': 'Text', 'secret': key_path.read_text()},
                }}}), 'synthetic')['id']
                checks.append('native-validated-synthetic-certificate')

                monitor_permissions = ['sysCertificateGet', 'sysCertificateQuery']
                renewal_permissions = ['sysDomainGet', 'sysTaskCreate', 'taskAcmeRenewal']
                service = h.created(admin.jmap(account, 'x:Account/set', {'create': {'certoperator': {
                    '@type': 'User', 'name': 'certoperator', 'domainId': domain, 'roles': {'@type': 'User'},
                    'permissions': {'@type': 'Merge', 'enabledPermissions': {
                        'sysApiKeyCreate': True, **{p: True for p in monitor_permissions + renewal_permissions}}},
                }}}), 'certoperator')['id']
                login = h.Client(origin, h.basic('certoperator@native.test%' + operator, secret))
                def credential(permissions):
                    return h.created(login.jmap(service, 'x:ApiKey/set', {'create': {'key': {
                        'description': 'Disposable certificate operations key', 'allowedIps': {'127.0.0.1/32': True},
                        'permissions': {'@type': 'Replace', 'permissions': {
                            'authenticate': True, **{p: True for p in permissions}}},
                    }}}), 'key')['secret']
                monitor_key = credential(monitor_permissions)
                renewal_key = credential(renewal_permissions)
                denied_key = credential(['sysDomainGet', 'sysTaskCreate'])
                task = {'create': {'renewal': {'@type': 'AcmeRenewal', 'domainId': automatic,
                    'status': {'@type': 'Pending', 'due': '2026-12-23T00:00:00Z'}}}}
                monitor = h.Client(origin, 'Bearer ' + monitor_key)
                refused_monitor = monitor.jmap(service, 'x:Task/set', task, allow_forbidden=True)
                h.check(refused_monitor.get('forbidden') or refused_monitor.get('notCreated', {}).get('renewal', {}).get('type') == 'forbidden',
                        'Monitor key was allowed native task creation')
                denied = h.Client(origin, 'Bearer ' + denied_key)
                refused = denied.jmap(service, 'x:Task/set', task)
                refusal = refused.get('notCreated', {}).get('renewal', {})
                kind = refusal.get('type', 'unexpected')
                kind = kind if isinstance(kind, str) and kind.isascii() and kind.isalnum() and len(kind) < 64 else 'unexpected'
                properties = [p for p in refusal.get('properties', []) if isinstance(p, str) and len(p) < 64
                              and p.isascii() and all(c.isalnum() or c in '@/_-' for c in p)]
                h.check(kind == 'forbidden',
                        'Native per-task permission denial missing: ' + kind + ' properties=' + ','.join(properties))
                checks.append('native-monitor-and-task-permission-denials')
                # Native account IDs identify scope and must match the particular credential.
                # Certificate registry objects are global here, while each request remains bound.
                read_path, renew_path = root / 'monitor.key', root / 'renewal.key'
                for path, key in [(read_path, monitor_key), (renew_path, renewal_key)]:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, 'w') as stream:
                        stream.write(key)
                profile = {'native': {'origin': origin, 'allowed_ips': ['127.0.0.1'], 'allow_loopback_http': True,
                    'account_id': service, 'api_key_file': str(read_path), 'renewal_api_key_file': str(renew_path)},
                    'certificate_id': certificate, 'automatic_domain_id': automatic, 'manual_domain_id': domain}
                # Distinct restricted native API keys share one explicitly bound
                # service-account identity; accountId never switches between modes.
                config = root / 'operations-certificate-test.json'
                h.private_json(config, profile)
                test_env = {**env, 'STALWART_CERTIFICATE_TEST_FILE': str(config)}
                result = subprocess.run([str(args.test_binary.resolve(strict=True)), '--ignored', '--exact',
                    'actual_native_certificate_inventory_and_task_scheduling'], env=test_env,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
                h.check(result.returncode == 0, 'Rust native certificate module acceptance failed')
                checks.append('actual-inventory-policy-redaction-and-explicit-renewal')
                ids = admin.jmap(account, 'x:Task/query', {'limit': 100})['ids']
                tasks = admin.jmap(account, 'x:Task/get', {'ids': ids,
                    'properties': ['id', '@type', 'domainId', 'status']})['list']
                scheduled = [t for t in tasks if t.get('@type') == 'AcmeRenewal' and t.get('domainId') == automatic]
                h.check(len(scheduled) == 1 and scheduled[0].get('status', {}).get('@type') == 'Pending',
                        'Expected singleton pending native renewal task')
                checks.append('native-singleton-task-pending-no-issuance')
            finally:
                h.stop(process)
    return {'result': 'passed', 'checks': checks,
            'limitations': ['No live ACME issuance; synthetic provider and Recovery-mode disabled workers',
                'Inventory is registry metadata, not served TLS/chain/revocation verification']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--test-binary', type=Path, required=True)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    try:
        report = run(args)
    except Exception as error:
        # Avoid credential-bearing provider responses, command stderr and tracebacks.
        detail = str(error) if error.__class__.__name__ == 'CheckFailure' else 'local fixture operation failed'
        print('Native certificate acceptance failed: ' + detail, file=sys.stderr)
        return 1
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
