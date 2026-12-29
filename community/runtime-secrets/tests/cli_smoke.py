#!/usr/bin/env python3
"""Disposable real-CLI acceptance. Synthetic secrets, loopback HTTP, no cloud access."""
import argparse, hashlib, http.server, json, os, pathlib, subprocess, tempfile, threading


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True, type=pathlib.Path)
    parser.add_argument('--output', required=True, type=pathlib.Path)
    args = parser.parse_args()
    counts = {'get': 0, 'post': 0, 'proxy': 0}
    mode = {'value': 'normal'}
    reader = 'synthetic-reader-abcdefghijklmnopqrstuvwxyz012345'
    writer = 'synthetic-writer-abcdefghijklmnopqrstuvwxyz012345'

    class Api(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            counts['get'] += 1
            assert self.path == '/api/test/v1/secret/data/business-a/smtp?version=1'
            assert self.headers['X-Vault-Token'] == reader
            if mode['value'] == 'redirect':
                self.send_response(302)
                self.send_header('Location', f'http://127.0.0.1:{proxy.server_port}/leak')
                self.end_headers()
                return
            value = {'data': {'data': {'smtp-password': 'synthetic-password'}, 'metadata': {
                'version': 2 if mode['value'] == 'wrong-version' else 1,
                'destroyed': False, 'deletion_time': ''}}}
            data = json.dumps(value).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            counts['post'] += 1
            assert self.path == '/api/test/v1/secret/data/business-a/smtp'
            assert self.headers['X-Vault-Token'] == writer
            value = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            assert value == {'options': {'cas': 0}, 'data': {'smtp-password': 'synthetic-password'}}
            data = json.dumps({'data': {'version': 1}}).encode()
            self.send_response(503 if mode['value'] == 'unavailable' else 200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    class Proxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            counts['proxy'] += 1
            self.send_response(500)
            self.end_headers()

        do_POST = do_GET

    api = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Api)
    proxy = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Proxy)
    for server in (api, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    groups = []
    try:
        with tempfile.TemporaryDirectory(prefix='stalwart-runtime-secrets-cli-', dir='/dev/shm') as folder:
            root = pathlib.Path(folder)

            def private(name, value):
                path = root / name
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, 'w') as output:
                    output.write(value if isinstance(value, str) else json.dumps(value))
                return path

            readfile = private('reader', reader)
            writefile = private('writer', writer)
            bundle = private('bundle.json', {'smtp-password': 'synthetic-password'})
            config = private('config.json', {
                'version': 1, 'instance': 'business-a',
                'origin': f'http://127.0.0.1:{api.server_port}', 'allowed_ips': ['127.0.0.1'],
                'api_prefix': '/api/test/v1/secret', 'secret_path': 'business-a/smtp',
                'secret_version': 1, 'read_token_file': str(readfile),
                'write_token_file': str(writefile), 'allow_loopback_http': True})
            env = dict(os.environ, HTTP_PROXY=f'http://127.0.0.1:{proxy.server_port}',
                       HTTPS_PROXY=f'http://127.0.0.1:{proxy.server_port}', ALL_PROXY=f'http://127.0.0.1:{proxy.server_port}')

            def run(command, *rest, ok=True):
                result = subprocess.run([str(args.binary.resolve()), command, '--config', str(config), *map(str, rest)],
                                        env=env, text=True, capture_output=True, timeout=20)
                assert (result.returncode == 0) == ok, (command, result.returncode, result.stderr)
                for secret in (reader, writer, 'synthetic-password'):
                    assert secret not in result.stdout + result.stderr
                return json.loads(result.stdout) if ok else None

            assert run('plan')['version'] == 1
            assert counts == {'get': 0, 'post': 0, 'proxy': 0}
            groups.append('plan-without-network')
            target = root / 'v1'
            assert run('deliver', '--target', target)['complete']
            assert (target / 'smtp-password').read_text() == 'synthetic-password'
            assert (target / 'smtp-password').stat().st_mode & 0o777 == 0o600
            run('deliver', '--target', target, ok=False)
            assert counts['get'] == 1
            groups.append('private-tmpfs-generation-and-no-overwrite')
            mode['value'] = 'wrong-version'
            run('deliver', '--target', root / 'wrong-version', ok=False)
            assert not (root / 'wrong-version').exists()
            groups.append('pinned-version-refusal')
            mode['value'] = 'redirect'
            run('deliver', '--target', root / 'redirect', ok=False)
            assert counts['proxy'] == 0
            groups.append('redirect-and-proxy-refusal')
            mode['value'] = 'normal'
            assert run('enroll', '--input', bundle, '--cas', '0')['enrolled_version'] == 1
            mode['value'] = 'unavailable'
            run('enroll', '--input', bundle, '--cas', '0', ok=False)
            assert counts['post'] == 2
            groups.append('cas-enrollment-without-implicit-retry')
            readfile.chmod(0o644)
            before = dict(counts)
            run('deliver', '--target', root / 'insecure', ok=False)
            assert counts == before
            groups.append('insecure-credential-refused-before-network')
    finally:
        api.shutdown()
        proxy.shutdown()
        api.server_close()
        proxy.server_close()
    evidence = {'version': 1, 'groups': groups, 'passed': len(groups),
                'binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                'scope': 'synthetic loopback API and real CLI, no live secret-manager account, systemd delivery or credential rotation'}
    args.output.write_text(json.dumps(evidence, indent=2) + '\n')
    print(json.dumps({'passed': len(groups), 'cloud_access': False}))


if __name__ == '__main__':
    main()
