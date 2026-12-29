#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual native SMTP/OTLP acceptance using only disposable loopback peers.

Fixture policy deliberately permits plaintext AUTH and sender overrides only on a
loopback-only SMTP listener. This is a synthetic test, never a deployment recipe.
No existing server, mailbox or credential is opened. Native crate inputs stay unchanged.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import secrets
import smtplib
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import traceback
import uuid


def helpers(path):
    spec = importlib.util.spec_from_file_location('native_server_fixture_helpers', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fields(data):
    """Bounded public protobuf wire envelope reader, only for synthetic OTLP."""
    position = 0
    count = 0
    def varint():
        nonlocal position
        value = 0
        for shift in range(0, 70, 7):
            assert position < len(data), 'truncated synthetic OTLP'
            byte = data[position]
            position += 1
            assert shift != 63 or byte <= 1, 'invalid synthetic OTLP integer'
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise AssertionError('invalid synthetic OTLP integer')
    while position < len(data):
        count += 1
        assert count <= 4096, 'synthetic OTLP field budget exceeded'
        tag = varint()
        number, wire = tag >> 3, tag & 7
        assert number > 0, 'invalid synthetic OTLP field'
        if wire == 0:
            value = varint()
        else:
            size = varint() if wire == 2 else 8 if wire == 1 else 4 if wire == 5 else -1
            assert 0 <= size <= len(data) - position, 'invalid synthetic OTLP length'
            value = data[position:position+size]
            position += size
        yield number, wire, value


def any_value(data):
    for number, wire, value in fields(data):
        if (number, wire) == (1, 2):
            return value.decode('utf-8')
        if (number, wire) == (3, 0):
            return value
        if (number, wire) == (5, 2):
            return [any_value(item) for field, form, item in fields(value) if (field, form) == (1, 2)]
    return None


def records(data):
    output = []
    for number, wire, resource in fields(data):
        if (number, wire) != (1, 2):
            continue
        for number, wire, scope in fields(resource):
            if (number, wire) != (2, 2):
                continue
            for number, wire, record in fields(scope):
                if (number, wire) != (2, 2):
                    continue
                row = {'name': '', 'attributes': {}}
                for number, wire, value in fields(record):
                    if (number, wire) == (1, 1):
                        row['nanos'] = int.from_bytes(value, 'little')
                    elif (number, wire) == (12, 2):
                        row['name'] = value.decode('utf-8')
                    elif (number, wire) == (6, 2):
                        key = val = None
                        for field, form, content in fields(value):
                            if (field, form) == (1, 2):
                                key = content.decode('utf-8')
                            elif (field, form) == (2, 2):
                                val = any_value(content)
                        if key is not None:
                            assert key not in row['attributes'], 'duplicate native attribute'
                            row['attributes'][key] = val
                output.append(row)
                assert len(output) <= 2048, 'synthetic OTLP record budget exceeded'
    return output


def run(args):
    h = helpers(args.helpers.resolve(strict=True))
    server_bin, fixture_bin = args.server.resolve(strict=True), args.fixture.resolve(strict=True)
    lock = threading.Lock()
    captured = []
    frames = []
    capture_active = {'value': False}
    synthetic_cases = []
    capture_dir = args.capture_dir
    if capture_dir is not None:
        h.check(capture_dir.is_absolute() and capture_dir.parent == Path(tempfile.gettempdir())
                and capture_dir.name.startswith('stalwart-native-smtp-capture-')
                and not capture_dir.exists(), 'Capture needs a new direct private temporary directory')
        capture_dir.mkdir(mode=0o700)
    peer = {'requests': 0, 'messages': 0, 'hard': 0, 'temporary': 0, 'dns': 0, 'error': False}

    class Otlp(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_POST(self):
            try:
                assert self.path == '/v1/logs'
                assert self.headers.get('Content-Type') == 'application/x-protobuf'
                assert self.headers.get('Content-Encoding') is None
                size = int(self.headers.get('Content-Length', '-1'))
                assert 0 <= size <= 1024 * 1024
                raw = self.rfile.read(size)
                value = records(raw)
                with lock:
                    peer['requests'] += 1
                    assert peer['requests'] <= 128 and len(captured) + len(value) <= 2048
                    captured.extend(value)
                    if capture_dir is not None and capture_active['value']:
                        name = f'{peer["requests"]:04d}.pb'
                        with os.fdopen(os.open(capture_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                            stream.write(raw)
                        frames.append({'name': name, 'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw)})
                self.send_response(200)
                self.send_header('Content-Type', 'application/x-protobuf')
                self.send_header('Content-Length', '0')
                self.end_headers()
            except Exception:
                peer['error'] = True
                self.send_response(400)
                self.end_headers()

    class Mta(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(10)
            def reply(value):
                self.wfile.write(value + b'\r\n')
                self.wfile.flush()
            reply(b'220 synthetic-loopback.invalid ESMTP')
            while True:
                line = self.rfile.readline(8193)
                if not line:
                    return
                if len(line) > 8192:
                    peer['error'] = True
                    return
                command = line.split(b' ', 1)[0].upper().strip()
                if command in (b'EHLO', b'LHLO'):
                    reply(b'250-synthetic-loopback.invalid')
                    reply(b'250 SIZE 131072')
                elif command == b'HELO':
                    reply(b'250 synthetic-loopback.invalid')
                elif command == b'RCPT':
                    if b'<hard-' in line.lower():
                        peer['hard'] += 1
                        reply(b'550 5.1.1 Synthetic permanent recipient refusal')
                    elif b'<temp-' in line.lower():
                        peer['temporary'] += 1
                        reply(b'450 4.2.0 Synthetic temporary recipient refusal')
                    else:
                        reply(b'250 2.1.5 Synthetic recipient accepted')
                elif command == b'DATA':
                    reply(b'354 Synthetic data follows')
                    total = 0
                    while True:
                        value = self.rfile.readline(131073)
                        total += len(value)
                        if value == b'.\r\n':
                            break
                        if not value or total > 131072:
                            peer['error'] = True
                            return
                    peer['messages'] += 1
                    if peer['messages'] > 64:
                        peer['error'] = True
                        return
                    reply(b'250 2.0.0 Synthetic remote acceptance')
                elif command == b'QUIT':
                    reply(b'221 Bye')
                    return
                elif command in (b'MAIL', b'RSET', b'NOOP'):
                    reply(b'250 Synthetic command accepted')
                else:
                    reply(b'500 Synthetic unsupported command')

    class Dns(socketserver.BaseRequestHandler):
        def handle(self):
            packet, sock = self.request
            peer['dns'] += 1
            if len(packet) < 12 or len(packet) > 4096 or peer['dns'] > 256:
                peer['error'] = True
                return
            # Preserve the fixture question, return NXDOMAIN without recursion or
            # additional records; this responder never forwards DNS anywhere.
            response = packet[:2] + struct.pack('!HHHHH', 0x8183, 1, 0, 0, 0) + packet[12:]
            sock.sendto(response, self.client_address)

    class StreamServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True
    otlp = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Otlp)
    mta = StreamServer(('127.0.0.1', 0), Mta)
    dns = socketserver.UDPServer(('127.0.0.1', 0), Dns)
    for service in (otlp, mta, dns):
        threading.Thread(target=service.serve_forever, daemon=True).start()
    native = None
    checks = []
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('STALWART_', 'OTEL_')) and key not in {
               'CONFIG_PATH', 'API_TOKEN_ADMIN', 'INSERT_TEST_DATA',
               'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
               'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'}}
    env.update({'RUST_BACKTRACE': '0', 'RUST_MIN_STACK': '16777216', 'TOKIO_WORKER_THREADS': '2'})
    try:
        with tempfile.TemporaryDirectory(prefix='stalwart-native-acceptance-') as text:
            root = Path(text)
            root.chmod(0o700)
            seeded = subprocess.run([str(fixture_bin), str(root)], env=env,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=45)
            h.check(seeded.returncode == 0, 'Disposable native fixture initialization failed')
            recovery = json.loads(seeded.stdout)['recoveryAccountId']
            operator, password = 'smtp-acceptance-operator', secrets.token_urlsafe(32)
            http_port, smtp_port = h.port(), h.port()
            origin = f'http://127.0.0.1:{http_port}'
            env.update({'STALWART_RECOVERY_MODE': 'true', 'STALWART_RECOVERY_MODE_BIND': '127.0.0.1',
                        'STALWART_RECOVERY_MODE_PORT': str(http_port),
                        'STALWART_RECOVERY_ADMIN': operator + ':' + password,
                        'STALWART_HOSTNAME': 'mail.native.test', 'STALWART_PUBLIC_URL': origin})
            admin = h.Client(origin, h.basic(operator, password))
            with open(root / 'native.log', 'wb') as log:
                def launch(phase):
                    process = subprocess.Popen([str(server_bin), '--config', str(root / 'config.json')],
                                               env=env, stdin=subprocess.DEVNULL, stdout=log,
                                               stderr=subprocess.STDOUT, preexec_fn=h.child_limits)
                    try:
                        h.wait_ready(process, admin)
                    except BaseException as error:
                        h.stop(process)
                        if capture_dir is not None:
                            log.flush()
                            raw = (root / 'native.log').read_bytes()[-65536:]
                            for value in (password.encode(), base64.b64encode((operator + ':' + password).encode())):
                                raw = raw.replace(value, b'<synthetic-secret-redacted>')
                            with os.fdopen(os.open(capture_dir / 'startup-diagnostic.log', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                                stream.write(raw)
                        raise h.CheckFailure('Native startup failed during ' + phase) from error
                    return process
                try:
                    native = launch('recovery bootstrap')
                    status, _, account_info = admin.request('GET', '/api/account')
                    h.check(status == 200 and account_info.get('data', account_info).get('edition') == 'oss',
                            'Attribution acceptance requires an actual Community binary')
                    def create(kind, key, value):
                        return h.created(admin.jmap(recovery, 'x:' + kind + '/set',
                                                   {'create': {key: value}}), key)['id']
                    def setting(kind, value):
                        existing = admin.jmap(recovery, 'x:' + kind + '/get', {})['list']
                        h.check(len(existing) <= 1, 'Ambiguous disposable setting: ' + kind)
                        if existing:
                            identity = existing[0]['id']
                            result = admin.jmap(recovery, 'x:' + kind + '/set', {'update': {identity: value}})
                            h.check(identity in result.get('updated', {}), 'Cannot update fixture setting: ' + kind)
                            return identity
                        return create(kind, 'fixture', value)
                    domain = create('Domain', 'domain', {'name': 'native.test', 'enable': True,
                        'dkimManagement': {'@type': 'Manual'}, 'dnsManagement': {'@type': 'Manual'},
                        'certificateManagement': {'@type': 'Manual'}})
                    for name in ('accounts', 'other'):
                        create('Account', name, {'@type': 'User', 'name': name, 'domainId': domain,
                            'roles': {'@type': 'User'}, 'permissions': {'@type': 'Merge',
                            'enabledPermissions': {'authenticate': True, 'emailSend': True}}})
                    listeners = []
                    for name, protocol, port in [('smtp', 'smtp', smtp_port), ('http', 'http', http_port)]:
                        listeners.append(create('NetworkListener', name, {'name': 'attribution-' + name,
                            'protocol': protocol, 'bind': {f'127.0.0.1:{port}': True},
                            'useTls': False, 'implicitTls': False, 'maxConnections': 16}))
                    create('ClusterRole', 'role', {'name': 'smtp-attribution-fixture',
                        'listeners': {'@type': 'EnableSome', 'listenerIds': {key: True for key in listeners}},
                        'tasks': {'@type': 'EnableSome', 'taskTypes': {'outboundMta': True}}})
                    resolver_id = setting('DnsResolver', {'@type': 'Custom', 'servers': {'0': {'protocol': 'udp',
                        'address': '127.0.0.1', 'port': dns.server_address[1]}}, 'attempts': 1,
                        'timeout': 1000, 'maxConcurrentRequests': 2, 'tcpOnError': False})
                    route = create('MtaRoute', 'relay', {'@type': 'Relay', 'name': 'fixture-loopback',
                        'host': '127.0.0.1', 'port': mta.server_address[1], 'protocol': 'smtp',
                        'implicitTls': False, 'allowInvalidCerts': False, 'auth': {'@type': 'None'}})
                    tls = create('MtaTlsStrategy', 'tls', {'name': 'fixture-no-tls', 'dane': 'disable',
                        'mtaSts': 'disable', 'startTls': 'disable', 'allowInvalidCerts': False})
                    setting('MtaOutboundStrategy', {'route': {'else': "'fixture-loopback'"},
                        'tls': {'else': "'fixture-no-tls'"}})
                    setting('MtaStageAuth', {'saslMechanisms': {'else': '[plain, login]'},
                        'require': {'else': 'false'}, 'mustMatchSender': {'else': 'false'}})
                    setting('MtaStageRcpt', {'allowRelaying': {'else': 'true'}})
                    setting('MtaStageData', {'enableSpamFilter': {'else': 'false'},
                        'addMessageIdHeader': {'else': 'false'}, 'dkimSignDomain': {'else': 'false'},
                        'maxMessageSize': {'else': '131072'}})
                    selected = ['auth.success', 'queue.authenticated-message-queued', 'queue.message-queued',
                                'delivery.attempt-start', 'delivery.delivered', 'delivery.rcpt-to-rejected']
                    create('Tracer', 'otlp', {'@type': 'OtelHttp', 'url': f'http://127.0.0.1:{otlp.server_port}',
                        'enable': True, 'enableLogExporter': True, 'enableSpanExporter': False,
                        'throttle': 100, 'timeout': 2000, 'level': 'trace', 'eventsPolicy': 'include',
                        'events': {name: True for name in selected}})
                    # Re-read and verify fixed routing before enabling the only
                    # worker. No MX strategy, DNS forwarding or external endpoint.
                    value = admin.jmap(recovery, 'x:MtaRoute/get', {'ids': [route]})['list'][0]
                    h.check(value['host'] == '127.0.0.1' and value['port'] == mta.server_address[1],
                            'Fixture relay is not literal loopback')
                    resolver = admin.jmap(recovery, 'x:DnsResolver/get', {'ids': [resolver_id]})['list'][0]
                    h.check(resolver['@type'] == 'Custom' and len(resolver['servers']) == 1
                            and resolver['servers']['0']['address'] == '127.0.0.1', 'Fixture DNS can escape loopback')
                    h.stop(native)
                    native = None
                    env['STALWART_RECOVERY_MODE'] = 'false'
                    env['STALWART_ROLE'] = 'smtp-attribution-fixture'
                    native = launch('normal loopback control')
                    checks.append('normal-native-mode-explicit-loopback-listeners-relay-dns-and-worker-role')

                    def wait(predicate, label, seconds=15):
                        deadline = time.monotonic() + seconds
                        while time.monotonic() < deadline:
                            h.check(native.poll() is None and not peer['error'], 'Fixture server/peer failed')
                            with lock:
                                result = predicate(list(captured))
                            if result:
                                return result
                            time.sleep(0.1)
                        raise h.CheckFailure(label)
                    last_submission = [0.0]
                    def submit(label, user='accounts', sender='accounts@native.test', ids=None, body_id=False):
                        destination = label + '@remote.test'
                        identity = '<account-' + str(uuid.uuid4()) + '@native.test>'
                        headers = ('From: accounts@native.test\r\nTo: ' + destination
                                   + '\r\nSubject: Synthetic native attribution\r\n'
                                   + 'Date: Wed, 23 Dec 2026 12:00:00 +0000\r\n')
                        if ids is None:
                            ids = [identity]
                        for value in ids:
                            headers += 'Message-ID: ' + value + '\r\n'
                        raw = headers + '\r\nSynthetic local-only payload.\r\n'
                        if body_id:
                            raw += 'Message-ID: ' + identity + '\r\n'
                        # Preserve Community's default five-per-second source-IP
                        # throttle while exercising several local negative cases.
                        delay = 0.3 - (time.monotonic() - last_submission[0])
                        if delay > 0:
                            time.sleep(delay)
                        last_submission[0] = time.monotonic()
                        stage = 'connect'
                        try:
                            with smtplib.SMTP('127.0.0.1', smtp_port, timeout=10) as smtp:
                                stage = 'ehlo'
                                smtp.ehlo('fixture.native.test')
                                if user is not None:
                                    encoded = base64.b64encode(('\0' + user + '@native.test%' + operator
                                                               + '\0' + password).encode()).decode()
                                    stage = 'auth'
                                    code, _ = smtp.docmd('AUTH', 'PLAIN ' + encoded)
                                    h.check(code == 235, 'Synthetic native SMTP authentication failed')
                                stage = 'sendmail'
                                h.check(smtp.sendmail(sender, [destination], raw) == {}, 'Native SMTP submission refused')
                        except smtplib.SMTPException as error:
                            raise h.CheckFailure('Synthetic SMTP failed during ' + label
                                + '; stage=' + stage + '; native_exit=' + str(native.poll())) from error
                        row = wait(lambda rows: next((v for v in rows
                            if v['name'] in ('queue.authenticated-message-queued', 'queue.message-queued')
                            and destination in (v['attributes'].get('to') or [])), None),
                            'Durable native queue event was not exported')
                        return row, identity, destination
                    before, _, control_recipient = submit('control')
                    h.check(all(key not in before['attributes'] for key in ('id', 'accountId', 'details')),
                            'Disabled attribution emitted opt-in fields')
                    account = wait(lambda rows: next((v['attributes'].get('accountId') for v in rows
                        if v['name'] == 'auth.success' and v['attributes'].get('accountName') == 'accounts@native.test'), None),
                        'Native authenticated account ID was not exported')
                    h.check(isinstance(account, int) and 0 <= account < 4294967295, 'Invalid native numeric account')
                    control_delivery = wait(lambda rows: next((v for v in rows if v['name'] == 'delivery.delivered'
                        and v['attributes'].get('to') == control_recipient), None), 'Control synthetic250 not exported')
                    h.check(control_delivery['attributes'].get('queueId') == before['attributes'].get('queueId'),
                            'Native delivery event lacks queued-message identity correlation')
                    checks.append('disabled-attribution-control-and-real-native-authenticated-account-identity')
                    if args.prepare_only:
                        return {'prepared_only': True, 'checks': checks, 'native_attribution_tested': False,
                                'external_network': False}
                    h.stop(native)
                    native = None
                    policy = root / 'feedback-policy.json'
                    h.private_json(policy, {'version': 1, 'bindings': [{'account_id': account,
                        'envelope_from': 'accounts@native.test', 'sender_identity': 'a' * 64}]})
                    env['STALWART_COMMUNITY_DELIVERY_FEEDBACK_FILE'] = str(policy)
                    native = launch('normal opt-in attribution')
                    capture_active['value'] = True
                    valid, identity, valid_recipient = submit('valid-account')
                    h.check(valid['attributes'].get('id') == identity
                            and valid['attributes'].get('accountId') == account
                            and valid['attributes'].get('details') == 'a' * 64
                            and valid['attributes'].get('from') == 'accounts@native.test'
                            and isinstance(valid['attributes'].get('queueId'), int),
                            'Durable queue lost exact account/sender/generated-ID attribution')
                    outbound_id = '<outbox-' + str(uuid.uuid4()) + '@native.test>'
                    outgoing, _, outgoing_recipient = submit('valid-outbox', ids=[outbound_id])
                    h.check(outgoing['attributes'].get('id') == outbound_id, 'Outreach generated ID not attributed')
                    for destination in (valid_recipient, outgoing_recipient):
                        wait(lambda rows: any(v['name'] == 'delivery.delivered' and v['attributes'].get('to') == destination for v in rows), 'Valid synthetic250 not exported')
                    synthetic_cases.extend([{'message_id': identity, 'recipient': valid_recipient, 'outcome': 'accepted_by_remote'},
                                            {'message_id': outbound_id, 'recipient': outgoing_recipient, 'outcome': 'accepted_by_remote'}])
                    capture_active['value'] = False
                    checks.append('real-durable-queue-authenticated-account-envelope-from-generated-ids-and-identity')
                    invalid = [
                        ('anonymous', {'user': None}),
                        ('wrong-account', {'user': 'other'}),
                        ('wrong-sender', {'sender': 'alternate@native.test'}),
                        ('duplicate-id', {'ids': ['<account-' + str(uuid.uuid4()) + '@native.test>',
                                                 '<account-' + str(uuid.uuid4()) + '@native.test>']}),
                        ('body-only', {'ids': [], 'body_id': True}),
                        ('malformed-id', {'ids': ['<account-not-a-uuid@native.test>']}),
                        ('wrong-domain', {'ids': ['<account-' + str(uuid.uuid4()) + '@foreign.test>']}),
                    ]
                    for label, options in invalid:
                        row, _, invalid_recipient = submit(label, **options)
                        h.check(all(key not in row['attributes'] for key in ('id', 'accountId', 'details')),
                                'Unbound/ambiguous native submission gained attribution: ' + label)
                        wait(lambda rows: any(v['name'] == 'delivery.delivered' and v['attributes'].get('to') == invalid_recipient for v in rows), 'Invalid-attribution control did not finish local fake delivery')
                    checks.append('wrong-account-sender-duplicate-body-only-malformed-domain-and-unauthenticated-traffic-unattributed')
                    capture_active['value'] = True
                    hard_id = '<outbox-' + str(uuid.uuid4()) + '@native.test>'
                    hard, _, hard_recipient = submit('hard-recipient', ids=[hard_id])
                    temporary, temporary_id, temporary_recipient = submit('temp-recipient')
                    synthetic_cases.extend([{'message_id': hard_id, 'recipient': hard_recipient, 'outcome': 'hard_bounce'},
                                            {'message_id': temporary_id, 'recipient': temporary_recipient, 'outcome': 'temporary_failure'}])
                    wait(lambda rows: any(v['name'] == 'delivery.rcpt-to-rejected'
                        and v['attributes'].get('to') == hard_recipient
                        and v['attributes'].get('code') == 550 for v in rows), 'Synthetic550 not exported')
                    wait(lambda rows: any(v['name'] == 'delivery.rcpt-to-rejected'
                        and v['attributes'].get('to') == temporary_recipient
                        and v['attributes'].get('code') == 450 for v in rows), 'Synthetic450 not exported')
                    wait(lambda rows: any(v['name'] == 'delivery.delivered' for v in rows), 'Synthetic250 not exported')
                    h.check(peer['messages'] >= 1 and peer['hard'] >= 1 and peer['temporary'] >= 1,
                            'Native outbound worker did not use fixed fake MTA')
                    checks.append('actual-loopback-remote250-550-450-and-native-delivery-otlp')
                    if capture_dir is not None:
                        h.private_json(capture_dir / 'manifest.json', {'version': 1, 'synthetic_only': True,
                            'binding': {'account_id': account, 'envelope_from': 'accounts@native.test',
                                        'sender_identity': 'a' * 64}, 'cases': synthetic_cases, 'frames': frames})
                except BaseException:
                    if capture_dir is not None:
                        log.flush()
                        raw = (root / 'native.log').read_bytes()[-65536:]
                        for value in (password.encode(), base64.b64encode((operator + ':' + password).encode())):
                            raw = raw.replace(value, b'<synthetic-secret-redacted>')
                        h.private_json(capture_dir / 'failure-records.json', captured)
                        diagnostic = capture_dir / 'failure-diagnostic.log'
                        with os.fdopen(os.open(diagnostic, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                            stream.write(raw)
                    raise
                finally:
                    h.stop(native)
                    native = None
    finally:
        h.stop(native)
        for service in (otlp, mta, dns):
            service.shutdown()
            service.server_close()
    return {'version': 1, 'passed': len(checks), 'checks': checks,
            'server_sha256': hashlib.sha256(server_bin.read_bytes()).hexdigest(),
            'fixture_sha256': hashlib.sha256(fixture_bin.read_bytes()).hexdigest(),
            'otlp_requests': peer['requests'], 'otlp_records': len(captured),
            'synthetic_remote_messages': peer['messages'], 'loopback_dns_queries': peer['dns'],
            'source_files_changed': False, 'external_network': False, 'production_services': False,
            'scope': 'Actual native Community SMTP queue and OTLP; fake loopback MTA250/550/450 only; no live account or external SMTP/DNS/ACME.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True, type=Path)
    parser.add_argument('--fixture', required=True, type=Path)
    parser.add_argument('--helpers', type=Path, default=Path(__file__).resolve().parents[2] / 'native/validate-community-server.py')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--capture-dir', type=Path, help='New direct /tmp/stalwart-native-smtp-capture-* directory for synthetic OTLP frame replay')
    parser.add_argument('--prepare-only', action='store_true', help='Development setup control; never full acceptance evidence')
    args = parser.parse_args()
    try:
        result = run(args)
        result['harness_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        if args.output:
            args.output.write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2))
    except Exception as error:
        # Fixed test failures contain no server response body, credential or log.
        message = str(error) if error.__class__.__name__ == 'CheckFailure' else 'Native attribution fixture failure; private logs and credentials suppressed'
        location = traceback.extract_tb(error.__traceback__)[-1]
        print(json.dumps({'passed': False, 'error': message, 'exception_type': error.__class__.__name__,
                          'test_line': location.lineno, 'test_function': location.name}))
        raise SystemExit(1)
