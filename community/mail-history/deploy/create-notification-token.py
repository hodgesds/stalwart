#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Create one private outbound-only credential without printing its value."""
import secrets
import sys
from private_files import create_private

if len(sys.argv) != 2:
    raise SystemExit("usage: create-notification-token.py OUTPUT.token")
create_private(sys.argv[1], (secrets.token_hex(32) + "\n").encode())
print("Created private outbound credential; configure it separately at the receiver.")
