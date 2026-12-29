#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic real-HTTP/binary/restart smoke; no real Stalwart or mail traffic."""
import base64
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
users = {}
creates = 0
API_KEY = "API_" + base64.urlsafe_b64encode(b"synthetic service secret!!!!!"[:28]).decode().rstrip("=")


class Upstream(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        global creates
        assert self.path == "/jmap"
        assert self.headers["Authorization"] == "Bearer " + API_KEY
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, args, tag = body["methodCalls"][0]
        result = {"accountId": "admin1"}
        if method == "x:Domain/get":
            result["list"] = [{"id": "domain1", "name": "example.test"}]
        elif method == "x:Account/query":
            name, domain = args["filter"]["conditions"]
            ids = [key for key, value in users.items() if value["name"] == name["name"] and value["domainId"] == domain["domainId"]]
            result.update(ids=ids, total=len(ids))
        elif method == "x:Account/get":
            result["list"] = [users[key] for key in args["ids"] if key in users]
        elif method == "x:Account/set":
            assert "destroy" not in args
            if "create" in args:
                creates += 1
                key = "remote" + str(creates)
                value = args["create"]["managed"]
                value["id"] = key
                users[key] = value
                result["created"] = {"managed": {"id": key}}
            else:
                for key, value in args["update"].items():
                    for field, item in value.items():
                        if field.startswith("quotas/"):
                            users[key].setdefault("quotas", {})[field.split("/", 1)[1]] = item
                        else:
                            users[key][field] = item
                result["updated"] = {key: None for key in args["update"]}
        else:
            raise AssertionError("unexpected method")
        output = json.dumps({"methodResponses": [[method, result, tag]]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(output)))
        self.end_headers()
        self.wfile.write(output)


def call(base, token, path, method="GET", body=None, version=None):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/scim+json"}
    if version is not None:
        headers["If-Match"] = f'W/"{version}"'
    request = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(), headers=headers, method=method)
    try:
        response = urllib.request.urlopen(request, timeout=4)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        value = response.read()
        return response.status, response.headers, json.loads(value) if value else None


def main():
    with tempfile.TemporaryDirectory(prefix="provisioning-smoke-") as temp:
        directory = Path(temp)
        os.chmod(directory, 0o700)
        token_file = directory / "upstream-token"
        token_file.write_text(API_KEY)
        os.chmod(token_file, 0o600)
        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        worker = threading.Thread(target=upstream.serve_forever, daemon=True)
        worker.start()
        config_path = directory / "config.json"
        command = ["python3", str(ROOT / "deploy/create-config.py"), str(config_path), "--tenant", "smoke", "--endpoint", f"http://127.0.0.1:{upstream.server_port}/jmap", "--loopback-http", "--account-id", "admin1", "--domain-id", "domain1", "--email-domain", "example.test", "--database", str(directory / "journal.sqlite3"), "--admin-token-file", str(token_file)]
        generated = subprocess.run(command, text=True, capture_output=True, check=True)
        assert API_KEY not in generated.stdout
        assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
        assert subprocess.run(command, capture_output=True).returncode != 0
        config = json.loads(config_path.read_text())
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config["listen"] = f"127.0.0.1:{port}"
        config["tenants"][0]["account_quotas"] = {"maxDiskQuota": 1000000}
        config_path.write_text(json.dumps(config))
        base = f"http://127.0.0.1:{port}"
        token = config["tenants"][0]["scim_token"]
        binary = ROOT / "target/debug/stalwart-community-provisioning"
        log_path = directory / "service.log"

        def start():
            with log_path.open("ab") as log:
                process = subprocess.Popen([str(binary), str(config_path)], stdout=log, stderr=log)
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError("companion exited during startup")
                try:
                    if call(base, token, "/scim/v2/ServiceProviderConfig")[0] == 200:
                        return process
                except (OSError, urllib.error.URLError):
                    time.sleep(0.025)
            process.terminate()
            process.wait(timeout=5)
            raise AssertionError("companion did not start")

        def stop(process):
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=6) == 0

        process = start()
        try:
            value = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "externalId": "smoke-opaque", "userName": "smoke@example.test", "active": True}
            assert call(base, "invalid", "/scim/v2/Users")[0] == 401
            status, headers, resource = call(base, token, "/scim/v2/Users", "POST", value)
            assert status == 201 and headers["ETag"] == 'W/"1"'
            path = "/scim/v2/Users/" + resource["id"]
            assert call(base, token, "/scim/v2/Users", "POST", value)[0] == 200
            assert creates == 1
            assert users["remote1"]["quotas"] == {"maxDiskQuota": 1000000}
            stop(process)
            config["tenants"][0]["account_quotas"]["maxDiskQuota"] = 2000000
            config_path.write_text(json.dumps(config))
            process = start()
            # Startup's minute worker may reconcile before this explicit retry.
            assert call(base, token, "/scim/v2/_reconcile", "POST")[0] == 200
            current = call(base, token, path)[2]
            assert current["id"] == resource["id"] and current["meta"]["version"] == 'W/"2"'
            assert users["remote1"]["quotas"] == {"maxDiskQuota": 2000000}
            patch = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "path": "active", "value": False}]}
            result = call(base, token, path, "PATCH", patch, 2)
            assert result[0] == 200 and result[2]["active"] is False
            assert users["remote1"]["permissions"]["disabledPermissions"]["authenticate"] is True
            assert call(base, token, path, "DELETE", version=3)[0] == 204
            assert call(base, token, path)[0] == 404
            assert len(users) == 1
            assert users["remote1"]["quotas"] == {"maxDiskQuota": 2000000}
        finally:
            if process.poll() is None:
                stop(process)
            upstream.shutdown()
            upstream.server_close()
        logs = log_path.read_text()
        assert API_KEY not in logs and token not in logs and "smoke@example.test" not in logs
    print("PASS: private generator, real HTTP lifecycle, idempotent create, SIGTERM, restart persistence, quota policy reconciliation, auth and redacted logs")


if __name__ == "__main__":
    main()
