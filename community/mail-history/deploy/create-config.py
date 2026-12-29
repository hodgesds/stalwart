#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Create a private, local configuration. Never print generated keys or tokens."""
import json
from pathlib import Path
import secrets
import sys
from private_files import create_private

if len(sys.argv) != 2:
    raise SystemExit("usage: create-config.py OUTPUT.json")
config = json.loads(Path(__file__).with_name("config.example.json").read_text())
config["hmac_key_hex"] = secrets.token_hex(32)
for source in config["sources"]:
    source["ingest_token"] = secrets.token_hex(32)
    source["read_token"] = secrets.token_hex(32)
    source["acknowledgement_token"] = secrets.token_hex(32)
create_private(sys.argv[1], (json.dumps(config, indent=2) + "\n").encode())
print("Created private configuration; keep it outside version control.")
