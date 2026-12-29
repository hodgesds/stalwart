#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Real-CLI TLS/deadline/body boundaries against disposable local peers only."""
from __future__ import annotations
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    reader = 'synthetic-reader-abcdefghijklmnopqrstuvwxyz012345'
    mode = {'value': 'valid'}
    counts = {'http': 0, 'tls_connections': 0, 'tls_requests': 0, 'proxy': 0}
    groups = []

    class Peer(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *_):
            pass

        def do_GET(self):
            counts['http'] += 1
            assert self.path == '/v1/secret/data/business-a/mail?version=1'
            assert self.headers['X-Vault-Token'] == reader
            response = json.dumps({'data': {'data': {'smtp-password': 'synthetic-password'},
                                  'metadata': {'version': 1, 'destroyed': False, 'deletion_time': ''}}}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Connection', 'close')
            if mode['value'] == 'declared-large':
                self.send_header('Content-Length', '65537')
                self.end_headers()
                return
            if mode['value'] == 'stream-large':
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                try:
                    chunk = b' ' * 32768
                    for _ in range(3):
                        self.wfile.write(f'{len(chunk):x}\r\n'.encode() + chunk + b'\r\n')
                        self.wfile.flush()
                    self.wfile.write(b'0\r\n\r\n')
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            self.send_header('Content-Length', str(len(response)))
            self.end_headers()
            if mode['value'] == 'slow-body':
                self.wfile.flush()
                time.sleep(12)
            try:
                self.wfile.write(response)
            except (BrokenPipeError, ConnectionResetError):
                pass

    class TLSHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            counts['tls_requests'] += 1
            self.send_response(500)
            self.end_headers()

    class Proxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            counts['proxy'] += 1
            self.send_response(500)
            self.end_headers()

        do_CONNECT = do_GET
        do_POST = do_GET

    with tempfile.TemporaryDirectory(prefix='stalwart-secrets-network-', dir='/dev/shm') as folder:
        root = Path(folder)
        root.chmod(0o700)

        def private(name, value):
            path = root / name
            with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as out:
                out.write(value if isinstance(value, str) else json.dumps(value))
            return path

        certificate = root / 'certificate.pem'
        key = root / 'private-key.pem'
        subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(key), '-out', str(certificate), '-days', '1',
                        '-subj', '/CN=secrets.test', '-addext', 'subjectAltName=DNS:secrets.test'],
                       check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=20)
        key.chmod(0o600)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)

        class TLSServer(http.server.ThreadingHTTPServer):
            def get_request(self):
                connection, address = super().get_request()
                counts['tls_connections'] += 1
                connection.settimeout(4)
                try:
                    return context.wrap_socket(connection, server_side=True), address
                except Exception:
                    connection.close()
                    raise

        api = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Peer)
        proxy = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Proxy)
        tls = TLSServer(('127.0.0.1', 0), TLSHandler)
        for server in (api, proxy, tls):
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            readfile = private('reader', reader)
            config_value = {'version': 1, 'instance': 'business-a',
                            'origin': f'http://no-dns-required.invalid:{api.server_port}',
                            'allowed_ips': ['127.0.0.1'], 'api_prefix': '/v1/secret',
                            'secret_path': 'business-a/mail', 'secret_version': 1,
                            'read_token_file': str(readfile), 'write_token_file': None,
                            'allow_loopback_http': True}
            config = private('config.json', config_value)
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith(('SSL_CERT_', 'CURL_CA_', 'REQUESTS_CA_'))}
            for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
                env[name] = f'http://127.0.0.1:{proxy.server_port}'
            env['NO_PROXY'] = env['no_proxy'] = ''

            def run(command, target=None, ok=False):
                argv = [str(binary), command, '--config', str(config)]
                if target is not None:
                    argv += ['--target', str(target)]
                started = time.monotonic()
                result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=17)
                elapsed = time.monotonic() - started
                assert (result.returncode == 0) == ok, 'unexpected CLI result'
                assert len(result.stdout) + len(result.stderr) < 4096
                for secret in (reader.encode(), b'synthetic-password'):
                    assert secret not in result.stdout + result.stderr
                if not ok and target:
                    assert not target.exists(), 'failed request created a generation'
                return elapsed

            run('deliver', root / 'resolver', ok=True)
            assert counts['http'] == 1 and counts['proxy'] == 0
            groups.append('hostname-resolver-pinned-and-environment-proxy-bypassed')
            config_value['allow_loopback_http'] = False
            config.write_text(json.dumps(config_value))
            run('plan')
            assert counts['http'] == 1
            groups.append('unencrypted-http-default-denied-before-network')
            config_value['allow_loopback_http'] = True
            config_value['origin'] = f'https://secrets.test:{tls.server_port}'
            config.write_text(json.dumps(config_value))
            run('deliver', root / 'untrusted-tls')
            assert counts['tls_connections'] == 1 and counts['tls_requests'] == 0
            assert counts['proxy'] == 0
            groups.append('actual-self-signed-tls-rejected-before-secret-header')
            config_value['origin'] = f'http://no-dns-required.invalid:{api.server_port}'
            config.write_text(json.dumps(config_value))
            for mode_value in ('declared-large', 'stream-large'):
                mode['value'] = mode_value
                before = counts['http']
                run('deliver', root / mode_value)
                assert counts['http'] == before + 1
            groups.append('declared-and-streamed-response-cap-without-output-generation')
            mode['value'] = 'slow-body'
            before = counts['http']
            elapsed = run('deliver', root / 'slow-body')
            assert 8 <= elapsed < 15, 'HTTP deadline was not enforced'
            assert counts['http'] == before + 1 and counts['proxy'] == 0
            groups.append('total-request-deadline-includes-slow-response-body-without-retry')
        finally:
            for server in (api, proxy, tls):
                server.shutdown()
                server.server_close()
    evidence = {'version': 1, 'passed': len(groups), 'groups': groups,
                'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                'scope': 'actual CLI, synthetic local TLS/HTTP/proxy peers, no live manager, no production credentials',
                'untrusted_tls_http_requests': counts['tls_requests'], 'proxy_requests': counts['proxy'],
                'body_deadline_seconds_observed': round(elapsed, 2), 'cloud_access': False}
    args.output.write_text(json.dumps(evidence, indent=2) + '\n')
    print(json.dumps({'passed': len(groups), 'cloud_access': False}))


if __name__ == '__main__':
    main()
