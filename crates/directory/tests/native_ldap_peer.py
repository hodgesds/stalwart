#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic TLS LDAP peer for native Community functional tests only."""
import json
import pathlib
import socket
import ssl
import subprocess
import sys
import threading
import time

root = pathlib.Path(sys.argv[1])
name = sys.argv[2]
key, cert = root / (name + '.key'), root / (name + '.pem')
certificate_name = 'wrong.invalid' if name == 'wrong-cert' else 'localhost'
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=' + certificate_name, '-addext', 'subjectAltName=DNS:' + certificate_name, '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'keyUsage=critical,digitalSignature', '-addext', 'extendedKeyUsage=serverAuth', '-keyout', str(key), '-out', str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(('127.0.0.1', 0))
listener.listen(16)
lock = threading.Lock()
stats = {'connections': 0, 'searches': 0, 'user_binds': 0, 'service_binds': 0}
stats_path = root / (name + '.stats')
mode_path = root / (name + '.mode')


def count(kind):
    with lock:
        stats[kind] += 1
        temp = stats_path.with_suffix('.writing')
        temp.write_text(json.dumps(stats))
        temp.replace(stats_path)


def tlv(tag, value):
    length = bytes([len(value)]) if len(value) < 128 else b'\x82' + len(value).to_bytes(2, 'big')
    return bytes([tag]) + length + value


def exact(sock, length):
    result = b''
    while len(result) < length:
        piece = sock.recv(length - len(result))
        if not piece:
            raise EOFError()
        result += piece
    return result


def item(value, at=0):
    tag, length = value[at], value[at + 1]
    offset = at + 2
    if length & 128:
        size = length & 127
        length = int.from_bytes(value[offset:offset + size], 'big')
        offset += size
    return tag, value[offset:offset + length], offset + length


def message(identifier, operation, value):
    return tlv(0x30, tlv(2, identifier) + tlv(operation, value))


def result(identifier, operation, code=0):
    return message(identifier, operation, tlv(0x0a, bytes([code])) + tlv(4, b'') + tlv(4, b''))


def client(raw):
    try:
        sock = context.wrap_socket(raw, server_side=True)
        sock.settimeout(5)
        while True:
            assert exact(sock, 1) == b'\x30'
            length = exact(sock, 1)[0]
            if length & 128:
                length = int.from_bytes(exact(sock, length & 127), 'big')
            if length > 16384:
                return
            payload = exact(sock, length)
            _, identifier, end = item(payload)
            operation, value, _ = item(payload, end)
            mode = mode_path.read_text().strip()
            if mode == 'close':
                return
            if mode == 'stall':
                time.sleep(3)
                return
            if operation == 0x60:
                _, _, end = item(value)
                _, dn, end = item(value, end)
                _, secret, _ = item(value, end)
                service = dn == b'cn=service'
                count('service_binds' if service else 'user_binds')
                accepted = secret == (b'service-secret' if service else b'correct-test-secret')
                if mode == 'invalid' and not service:
                    accepted = False
                if mode == 'service-denied' and service:
                    accepted = False
                sock.sendall(result(identifier, 0x61, 0 if accepted else 49))
            elif operation == 0x63:
                count('searches')
                if mode not in ('missing', 'authority-denied'):
                    attributes = b''
                    for attribute, data in [(b'mail', b'ada@example.test'), (b'objectClass', b'person')]:
                        attributes += tlv(0x30, tlv(4, attribute) + tlv(0x31, tlv(4, data)))
                    sock.sendall(message(identifier, 0x64, tlv(4, b'uid=ada,dc=example,dc=test') + tlv(0x30, attributes)))
                sock.sendall(result(identifier, 0x65, 50 if mode == 'authority-denied' else 0))
            elif operation == 0x77:
                sock.sendall(result(identifier, 0x78))
            elif operation == 0x42:
                return
            else:
                raise AssertionError('unexpected LDAP operation')
    except (OSError, EOFError, ssl.SSLError):
        pass
    finally:
        raw.close()


stats_path.write_text(json.dumps(stats))
print(json.dumps({'endpoint': 'ldaps://localhost:' + str(listener.getsockname()[1]), 'certificate': cert.read_text()}), flush=True)
while True:
    raw, _ = listener.accept()
    count('connections')
    threading.Thread(target=client, args=(raw,), daemon=True).start()
