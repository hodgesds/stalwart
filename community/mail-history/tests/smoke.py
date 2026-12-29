#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run only a synthetic loopback smoke test; never send email or contact Stalwart."""
import json
from pathlib import Path
import signal
import socket
import struct
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/debug/stalwart-community-mail-history"


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def field(number, value):
    return varint(number * 8 + 2) + varint(len(value)) + value


def attribute(name, value):
    return field(6, field(1, name.encode()) + field(2, value))


def fixture():
    record = b"\x09" + struct.pack("<Q", int(time.time() - 1) * 1_000_000_000)
    record += field(12, b"delivery.delivered")
    record += attribute("queueId", varint(24) + varint(42))
    record += attribute("to", field(1, b"synthetic@example.invalid"))
    record += attribute("code", varint(24) + varint(250))
    record += field(5, field(1, b"NEVER STORE MESSAGE BODY"))
    return field(1, field(2, field(2, record)))


def request(base, method, path, token=None, body=None, content_type="application/json"):
    headers = {"Content-Type": content_type}
    if token:
        headers["Authorization"] = "Bearer " + token
    call = Request(base + path, data=body, headers=headers, method=method)
    try:
        with urlopen(call, timeout=3) as response:
            return response.status, response.headers, response.read()
    except HTTPError as error:
        return error.code, error.headers, error.read()


def start(config_path, port):
    process = subprocess.Popen([str(BINARY), str(config_path)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    base = "http://127.0.0.1:" + str(port)
    for _ in range(100):
        if process.poll() is not None:
            raise AssertionError("local smoke service exited before becoming healthy")
        try:
            if request(base, "GET", "/healthz")[0] == 204:
                return process, base
        except (URLError, TimeoutError):
            pass
        time.sleep(0.02)
    process.terminate()
    process.wait(timeout=10)
    raise AssertionError("local smoke service did not become healthy")


def stop(process):
    process.send_signal(signal.SIGTERM)
    assert process.wait(timeout=12) == 0
    process.stderr.close()


def main():
    if not BINARY.is_file():
        raise SystemExit("build the companion with cargo build --offline first")
    with tempfile.TemporaryDirectory(prefix="community-mail-history-smoke-") as directory:
        private = Path(directory)
        config_path = private / "config.json"
        subprocess.run(["python3", str(ROOT / "deploy/create-config.py"), str(config_path)], check=True, stdout=subprocess.DEVNULL)
        assert config_path.stat().st_mode & 0o077 == 0
        config = json.loads(config_path.read_text())
        config["database"] = str(private / "history.sqlite")
        config["alerts"]["enabled"] = True
        config["alerts"]["capacity_percent"] = 1
        config["max_rows"] = 100
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config["listen"] = "127.0.0.1:" + str(port)
        config_path.write_text(json.dumps(config))
        source = config["sources"][0]
        assert len({config["hmac_key_hex"],source["ingest_token"],source["read_token"],source["acknowledgement_token"]}) == 4
        process, base = start(config_path, port)
        try:
            assert request(base, "POST", "/v1/history/query", body=b"{}")[0] == 401
            wire = fixture()
            for _ in range(2):
                assert request(base, "POST", "/v1/logs", source["ingest_token"], wire, "application/x-protobuf")[0] == 200
            status, headers, response = request(base, "POST", "/v1/history/query", source["read_token"], b"{}")
            page = json.loads(response)
            assert status == 200 and headers["Cache-Control"] == "no-store"
            assert len(page["events"]) == 1 and page["events"][0]["smtp_code"] == 250
            for raw in [b"synthetic@", b"MESSAGE BODY", source["ingest_token"].encode(), source["read_token"].encode()]:
                assert raw not in response
            status, _, response = request(base, "GET", "/v1/history/status", source["read_token"])
            counters = json.loads(response)["ingestion"]
            assert status == 200 and counters["inserted"] == 1 and counters["duplicate"] == 1
            status, headers, response = request(base, "POST", "/v1/history/export", source["read_token"], b"{}")
            assert status == 200 and headers["Content-Type"] == "application/x-ndjson"
            assert len(response.splitlines()) == 1
            status, headers, response = request(base, "GET", "/")
            assert status == 200 and b"Mail operations" in response
            assert "script-src 'self'" in headers["Content-Security-Policy"]
            assert source["read_token"].encode() not in response
        finally:
            stop(process)
        process, base = start(config_path, port)
        try:
            status, _, response = request(base, "POST", "/v1/history/query", source["read_token"], b"{}")
            assert status == 200 and len(json.loads(response)["events"]) == 1
            # Startup maintenance evaluates existing durable source capacity.
            for _ in range(100):
                status, _, response = request(base, "POST", "/v1/history/dashboard", source["read_token"], b"{}")
                dashboard = json.loads(response)
                if status == 200 and dashboard["alerts"]["open"]:
                    break
                time.sleep(0.02)
            assert dashboard["summary"]["server_acceptance_observations"] == 1
            alert = dashboard["alerts"]["open"][0]
            operation = {"alert_id": alert["id"], "expected_revision": alert["revision"], "request_id": "ab" * 16}
            assert request(base, "POST", "/v1/history/alerts/ack", source["read_token"], json.dumps(operation).encode())[0] == 401
            assert request(base, "POST", "/v1/history/alerts/ack", source["ingest_token"], json.dumps(operation).encode())[0] == 401
            status, _, response = request(base, "POST", "/v1/history/alerts/ack", source["acknowledgement_token"], json.dumps(operation).encode())
            assert status == 200 and json.loads(response)["alert"]["acknowledged_at"] is not None
        finally:
            stop(process)
        process, base = start(config_path, port)
        try:
            status, _, response = request(base, "POST", "/v1/history/alerts/query", source["read_token"], b"{}")
            assert status == 200 and json.loads(response)["open"][0]["acknowledged_at"] is not None
        finally:
            stop(process)
        assert (private / "history.sqlite").stat().st_mode & 0o077 == 0
    print("Synthetic loopback binary/HTTP smoke passed: ingestion, auth, dedup, export, counters, dashboard, alert acknowledgement, SIGTERM and restart.")


if __name__ == "__main__":
    main()
