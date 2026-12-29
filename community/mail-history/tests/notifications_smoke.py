#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Real binary, synthetic loopback only: opt-in, restart, retries, TLS and no proxy."""
import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import smoke


def wait(predicate, seconds=12):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.025)
    raise AssertionError("bounded local notification check timed out")


class Receiver:
    def __init__(self, codes=(204,), tls_context=None):
        self.requests = []
        self.codes = codes
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                assert 0 < length <= 4096
                body = json.loads(self.rfile.read(length))
                assert self.headers.get("Authorization") == "Bearer " + "88" * 32
                assert self.headers.get("Idempotency-Key") == body["event_id"]
                assert self.path == "/hook"
                assert "recipient" not in json.dumps(body)
                owner.requests.append(body)
                self.send_response(owner.codes[min(len(owner.requests) - 1, len(owner.codes) - 1)])
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        if tls_context:
            self.server.socket = tls_context.wrap_socket(self.server.socket, server_side=True)
        self.url = ("https" if tls_context else "http") + "://127.0.0.1:" + str(self.server.server_port) + "/hook"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class Service:
    def __init__(self, path, port, env):
        self.process = subprocess.Popen([str(smoke.BINARY), str(path)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.base = "http://127.0.0.1:" + str(port)

        def ready():
            assert self.process.poll() is None, "synthetic service exited during startup"
            try:
                return smoke.request(self.base, "GET", "/healthz")[0] == 204
            except (OSError, TimeoutError):
                return False

        wait(ready)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            assert self.process.wait(timeout=12) == 0


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def config(root, receiver, listen, enabled=True):
    token = root / "destination.token"
    if not token.exists():
        subprocess.run(["python3", str(smoke.ROOT / "deploy/create-notification-token.py"), str(token)], check=True, stdout=subprocess.DEVNULL)
        assert token.stat().st_mode & 0o077 == 0
        assert len(token.read_text().strip()) == 64
        # The fixture receiver and sender use only a deterministic synthetic token.
        token.write_text("88" * 32 + "\n")
    value = {
        "listen": "127.0.0.1:" + str(listen), "database": str(root / "history.sqlite"),
        "retention_days": 30, "max_rows": 100, "max_database_mib": 16, "hmac_key_hex": "55" * 32,
        "sources": [{"id": "synthetic-operations", "ingest_token": "11" * 32, "read_token": "22" * 32,
                     "acknowledgement_token": "66" * 32, "operations_token": "77" * 32,
                     "operations": {"expected_checks": [{"id": "backup", "kind": "backup"}], "stale_after_seconds": 300}}],
        "notifications": {"enabled": enabled, "destinations": [{"id": "receiver", "source": "synthetic-operations",
            "url": receiver.url, "allowed_ips": ["127.0.0.1"], "token_file": str(token),
            "allow_loopback_http_for_tests": receiver.url.startswith("http:"),
            "max_attempts": 2, "timeout_seconds": 1, "initial_backoff_seconds": 3, "max_backoff_seconds": 3}]}}
    path = root / "config.json"
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return path, value


def json_call(service, method, path, token="22", body=None):
    status, _, data = smoke.request(service.base, method, path, token * 32, json.dumps(body).encode() if body is not None else None)
    try:
        value = json.loads(data)
    except json.JSONDecodeError:
        value = None  # Axum's strict JSON extractor returns a plain-text rejection.
    return status, value


def report(service, sequence, state):
    status, result = json_call(service, "POST", "/v1/operations/observations", "77", {
        "version": 1, "sequence": sequence, "observed_at": int(time.time()),
        "checks": [{"id": "backup", "kind": "backup", "status": state, "code": "synthetic_check"}]})
    assert status == 200 and result["accepted"]


def notification_status(service):
    status, value = json_call(service, "GET", "/v1/history/notifications/status")
    assert status == 200
    return value["destinations"][0]


def main():
    assert smoke.BINARY.is_file(), "build the companion binary before this fixture"
    with tempfile.TemporaryDirectory(prefix="community-notification-smoke-") as directory, contextlib.ExitStack() as stack:
        root = Path(directory)
        receiver = Receiver((503, 204))
        proxy = Receiver()
        stack.callback(receiver.close)
        stack.callback(proxy.close)
        environment = dict(os.environ, HTTP_PROXY=proxy.url, HTTPS_PROXY=proxy.url, ALL_PROXY=proxy.url, NO_PROXY="", http_proxy=proxy.url, https_proxy=proxy.url, all_proxy=proxy.url, no_proxy="")
        listen = port()
        path, value = config(root, receiver, listen, enabled=False)
        service = Service(path, listen, environment)
        stack.callback(service.close)
        report(service, 1, "critical")
        assert notification_status(service)["pending"] == 0 and not receiver.requests
        service.close()

        value["notifications"]["enabled"] = True
        path.write_text(json.dumps(value))
        service = Service(path, listen, environment)
        stack.callback(service.close)
        report(service, 2, "critical")
        assert notification_status(service)["pending"] == 0 and not receiver.requests
        report(service, 3, "ok")
        wait(lambda: len(receiver.requests) == 1)
        wait(lambda: notification_status(service)["pending"] == 1)
        service.close()  # Restart with the persisted retry, before its 3s backoff.
        assert len(receiver.requests) == 1

        service = Service(path, listen, environment)
        stack.callback(service.close)
        wait(lambda: notification_status(service)["sent_total"] == 1)
        assert len(receiver.requests) == 2 and receiver.requests[0] == receiver.requests[1]
        assert receiver.requests[0]["event"] == "resolved"
        report(service, 4, "critical")
        wait(lambda: notification_status(service)["sent_total"] == 2)
        assert receiver.requests[-1]["event"] == "opened" and receiver.requests[-1]["alert"]["episode"] == 2
        assert not proxy.requests, "environment proxies must never receive notifications"

        status, page = json_call(service, "POST", "/v1/history/notifications/query", body={"limit": 1})
        assert status == 200 and len(page["notifications"]) == 1 and page["next_after_id"]
        assert receiver.url not in json.dumps(page) and str(root) not in json.dumps(page)
        assert json_call(service, "GET", "/v1/history/notifications/status", "77")[0] == 401
        assert json_call(service, "POST", "/v1/operations/observations", "22", {})[0] == 401
        assert json_call(service, "POST", "/v1/history/alerts/ack", "22", {})[0] == 401
        assert json_call(service, "POST", "/v1/history/notifications/query", body={"source": "other"})[0] == 422
        connection = http.client.HTTPConnection("127.0.0.1", listen, timeout=3)
        connection.putrequest("GET", "/v1/history/notifications/status")
        connection.putheader("Authorization", "Bearer " + "22" * 32)
        connection.putheader("Authorization", "Bearer " + "77" * 32)
        connection.endheaders()
        response = connection.getresponse()
        assert response.status == 401
        response.read(4096)
        connection.close()
        service.close()

        tls_root = root / "tls"
        tls_root.mkdir(mode=0o700)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1", "-keyout", str(tls_root / "key.pem"), "-out", str(tls_root / "cert.pem")], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(tls_root / "cert.pem", tls_root / "key.pem")
        untrusted = Receiver(tls_context=tls)
        stack.callback(untrusted.close)
        tls_listen = port()
        tls_path, tls_value = config(tls_root, untrusted, tls_listen)
        tls_value["notifications"]["destinations"][0]["max_attempts"] = 1
        tls_path.write_text(json.dumps(tls_value))
        service = Service(tls_path, tls_listen, environment)
        stack.callback(service.close)
        report(service, 1, "critical")
        wait(lambda: notification_status(service)["dead_total"] == 1)
        assert not untrusted.requests and not proxy.requests
        status, page = json_call(service, "POST", "/v1/history/notifications/query", body={})
        assert status == 200 and page["notifications"][0]["outcome"] == "transport_unknown"
        service.close()
    print("PASS: real binary opt-in/noise/restart/retry/scope/bounds/no-proxy/untrusted-TLS loopback checks")


if __name__ == "__main__":
    main()
