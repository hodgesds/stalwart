#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual operations CLI -> actual collector -> synthetic loopback webhook."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "mail-history/tests"))
import smoke
import notifications_smoke as fixtures


def private_json(path, value):
    path.write_text(json.dumps(value))
    path.chmod(0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--history-binary", type=Path, required=True)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    smoke.BINARY = args.history_binary.resolve(strict=True)
    checks = []
    with tempfile.TemporaryDirectory(prefix="operations-publisher-smoke-") as text, contextlib.ExitStack() as stack:
        root = Path(text)
        root.chmod(0o700)
        state = root / "state"
        state.mkdir(mode=0o700)
        receiver = fixtures.Receiver()
        proxy = fixtures.Receiver()
        stack.callback(receiver.close)
        stack.callback(proxy.close)
        env = dict(os.environ, HTTP_PROXY=proxy.url, HTTPS_PROXY=proxy.url, ALL_PROXY=proxy.url,
                   NO_PROXY="", http_proxy=proxy.url, https_proxy=proxy.url, all_proxy=proxy.url, no_proxy="")
        listen = fixtures.port()
        path, config = fixtures.config(root, receiver, listen)
        expected = [{"id": "listener.synthetic", "kind": "listener"}]
        config["sources"][0]["operations"]["expected_checks"] = expected
        config["sources"].append({"id": "other", "ingest_token": "33" * 32, "read_token": "44" * 32,
                                  "operations_token": "aa" * 32,
                                  "operations": {"expected_checks": expected}})
        private_json(path, config)
        service = fixtures.Service(path, listen, env)
        stack.callback(service.close)
        target_port = fixtures.port()
        token = root / "operations.token"
        token.write_text("77" * 32 + "\n")
        token.chmod(0o600)
        ops = {"version": 1, "instance": "synthetic-operations", "state_directory": str(state),
               "health": {"listeners": [{"id": "synthetic", "address": "127.0.0.1:" + str(target_port)}]},
               "publisher": {"origin": "http://127.0.0.1:" + str(listen), "allowed_ips": ["127.0.0.1"],
                             "allow_loopback_http": True, "token_file": str(token)}}
        ops_path = root / "operations.json"
        private_json(ops_path, ops)

        def run(command="monitor", *extra, expected=True):
            result = subprocess.run([str(binary), command, "--config", str(ops_path), *extra], env=env,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            assert len(result.stdout) < 32768 and len(result.stderr) < 32768
            assert (result.returncode == 0) == expected, (command, result.stderr.decode())
            return json.loads(result.stdout) if expected else None

        assert run()["sequence"] == 1
        fixtures.wait(lambda: len(receiver.requests) == 1)
        assert receiver.requests[0]["event"] == "opened"
        status, value = fixtures.json_call(service, "GET", "/v1/operations/status")
        assert status == 200 and value["sequence"] == 1 and value["checks"][0]["status"] == "critical"
        status, other = fixtures.json_call(service, "GET", "/v1/operations/status", "44")
        assert status == 200 and other["source"] == "other" and other["sequence"] == 0
        checks.append("actual-cli-report-collector-alert-webhook-and-source-scope")
        assert run()["sequence"] == 2
        assert len(receiver.requests) == 1
        service.close()
        service = fixtures.Service(path, listen, env)
        stack.callback(service.close)
        assert run()["sequence"] == 3
        assert len(receiver.requests) == 1
        checks.append("durable-publisher-and-collector-restart-without-duplicate-lifecycle")
        listener = socket.socket()
        stack.callback(listener.close)
        listener.bind(("127.0.0.1", target_port))
        listener.listen(8)
        assert run()["sequence"] == 4
        fixtures.wait(lambda: len(receiver.requests) == 2)
        assert receiver.requests[-1]["event"] == "resolved"
        assert not proxy.requests
        checks.append("healthy-resolution-and-environment-proxy-suppression")
        # A read credential cannot publish, and its failed request still burns
        # the local sequence. Restoring the operations role advances past it.
        token.write_text("22" * 32 + "\n")
        run(expected=False)
        token.write_text("77" * 32 + "\n")
        assert run()["sequence"] == 6
        checks.append("read-role-denial-and-burned-failed-request-sequence")
        run("sequence-floor", "--value", "100")
        run("sequence-floor", "--value", "99", expected=False)
        assert run()["sequence"] == 101
        checks.append("reviewed-restore-sequence-floor-never-decreases")
    report = {"passed": True, "checks": checks, "check_count": len(checks),
              "external_endpoints_used": False, "production_services_used": False}
    if args.evidence:
        args.evidence.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
