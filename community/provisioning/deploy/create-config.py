#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Create a private, single-instance provisioning config without printing tokens."""
import argparse
import base64
import getpass
import ipaddress
import json
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit
from private_files import create_private, read_private


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--account-id", required=True)
    parser.add_argument("--domain-id", required=True)
    parser.add_argument("--email-domain", required=True)
    parser.add_argument("--database", default="/var/lib/stalwart-provisioning/journal.sqlite3")
    parser.add_argument("--loopback-http", action="store_true")
    parser.add_argument("--admin-token-file", type=Path)
    args = parser.parse_args()
    for value in (args.tenant, args.account_id, args.domain_id):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
            raise ValueError("invalid tenant or server object ID")
    labels = args.email_domain.split(".")
    if not 3 <= len(args.email_domain) <= 253 or len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("email domain must be a lowercase ASCII DNS name")
    url = urlsplit(args.endpoint)
    ip = ipaddress.ip_address(url.hostname)
    if url.username or url.password or url.path != "/jmap" or url.query or url.fragment or not url.port:
        raise ValueError("endpoint must be an IP URL with explicit port and /jmap path")
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or getattr(ip, "ipv4_mapped", None) or str(ip) == "255.255.255.255":
        raise ValueError("endpoint IP is not allowed")
    if url.scheme != "https" and not (args.loopback_http and ip.is_loopback and url.scheme == "http"):
        raise ValueError("verified HTTPS is required; HTTP requires loopback and --loopback-http")
    upstream = read_private(args.admin_token_file, 512).decode("ascii").strip() if args.admin_token_file else getpass.getpass("Stalwart-issued API_ credential (hidden): ")
    if not re.fullmatch(r"API_[A-Za-z0-9_-]{38}", upstream) or len(base64.b64decode(upstream[4:] + "==", altchars=b"-_", validate=True)) != 28:
        raise ValueError("upstream requires a Stalwart-issued API_ credential")
    config = {
        "listen": "127.0.0.1:8889", "database": args.database,
        "allowed_upstream_ips": [str(ip)], "allow_loopback_http": args.loopback_http,
        "max_users_per_tenant": 10000, "requests_per_minute": 120,
        "global_requests_per_minute": 1200,
        "tenants": [{"id": args.tenant, "scim_token": secrets.token_urlsafe(48),
                     "endpoint": args.endpoint, "admin_bearer": upstream,
                     "account_id": args.account_id, "domain_id": args.domain_id,
                     "email_domain": args.email_domain}],
    }
    create_private(args.output, (json.dumps(config, indent=2) + "\n").encode())
    print("Created private provisioning configuration. Tokens were not printed.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, UnicodeError) as error:
        raise SystemExit(str(error)) from None
