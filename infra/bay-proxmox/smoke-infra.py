#!/usr/bin/env python3
"""Exercise two disposable previews on an enrolled Bay infrastructure link."""

import argparse
import http.client
import json
from pathlib import Path
import secrets
import socket
import subprocess
import uuid


def call(path, record, action, error=False):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(90)
        conn.connect(str(path))
        conn.sendall((json.dumps(record | {'action': action}) + '\n').encode())
        with conn.makefile('rb') as response:
            result = json.loads(response.readline(8192))
    if not error and 'error' in result:
        raise RuntimeError(f"{action} {record['name']}: {result['error']}")
    if error and 'error' not in result:
        raise RuntimeError(f"{action} unexpectedly accepted {record['name']}")
    return result


def connect(path, record, token, service):
    conn = socket.socket(socket.AF_UNIX)
    conn.settimeout(10)
    try:
        conn.connect(str(path))
        conn.sendall(f"{record['instance']} {token} {service}\n".encode())
        if conn.recv(1) != b'+':
            raise PermissionError('Bay data socket refused the preview token')
        return conn
    except Exception:
        conn.close()
        raise


def redis(path, record, credentials, command):
    with connect(path, record, credentials['token'], 'redis') as conn, conn.makefile('rb') as response:
        command = [('AUTH', credentials['redis_password']), command]
        for words in command:
            req = f'*{len(words)}\r\n' + ''.join(f'${len(word)}\r\n{word}\r\n' for word in words)
            conn.sendall(req.encode())
            reply = response.readline()
            assert reply and not reply.startswith(b'-')
        return reply


def meili(path, record, credentials, index):
    with connect(path, record, credentials['token'], 'meilisearch') as conn:
        client = http.client.HTTPConnection('localhost:7700')
        client.sock = conn
        client.request('GET', '/indexes/' + index, headers={'Authorization': 'Bearer ' + credentials['meili_key']})
        with client.getresponse() as response:
            return response.status


def postgres(user, password, database, port):
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'PGPASSWORD': password, 'PGCONNECT_TIMEOUT': '3'}
    return subprocess.run(['psql', '-XAtq', '-h', '127.0.0.1', '-p', str(port), '-U', user, '-d', database, '-c', 'select current_database()'],
                          env=env, text=True, capture_output=True, timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--admin', type=Path, default=Path('/run/shuttle-bay-infra/admin/socket'))
    parser.add_argument('--data', type=Path, default=Path('/run/shuttle-bay-infra/data/socket'))
    parser.add_argument('--native-postgres', action='store_true', help='also test loopback HBA from the LXC itself')
    parser.add_argument('--postgres-port', type=int, default=5432, help='local PostgreSQL port for --native-postgres')
    args = parser.parse_args()
    if not 1 <= args.postgres_port <= 65535:
        parser.error('PostgreSQL port must be between 1 and 65535')
    records = [{'name': f'baytest_p_{label}_{secrets.token_hex(6)}', 'instance': str(uuid.uuid4()),
                'services': ['postgresql', 'redis', 'rabbitmq', 'meilisearch']} for label in ('one', 'two')]
    a, b = records
    try:
        first, second = [call(args.admin, record, 'ensure') for record in records]
        for record in records:
            call(args.admin, record, 'verify')
        call(args.admin, a | {'instance': b['instance']}, 'drop', error=True)
        print('Two branch leases are ready. Foreign ownership was refused.', flush=True)
        assert redis(args.data, a, first, ('SET', 'shared-key', 'a')) == b'+OK\r\n'
        assert redis(args.data, b, second, ('GET', 'shared-key')) == b'$-1\r\n'
        try:
            connect(args.data, b, first['token'], 'redis').close()
        except PermissionError:
            pass
        else:
            raise AssertionError('foreign preview data token was accepted')
        assert meili(args.data, a, first, first['meili_index']) == 200
        assert meili(args.data, a, first, second['meili_index']) == 403
        if args.native_postgres:
            own = postgres(a['name'], first['db_password'], a['name'], args.postgres_port)
            other = postgres(a['name'], first['db_password'], b['name'], args.postgres_port)
            assert own.returncode == 0 and own.stdout.strip() == a['name']
            assert other.returncode != 0 and 'pg_hba.conf rejects connection' in other.stderr
        print('Redis data, Meilisearch keys and data socket tokens are isolated.', flush=True)
        call(args.admin, a, 'drop')
        call(args.admin, a, 'drop')
        call(args.admin, a, 'absent')
        call(args.admin, b, 'verify')
        assert meili(args.data, b, second, second['meili_index']) == 200
        print('First removal is idempotent and keeps the second preview ready.', flush=True)
    finally:
        for record in records:
            call(args.admin, record, 'drop')
            call(args.admin, record, 'absent')
    print('Both preview namespaces are absent.', flush=True)


if __name__ == '__main__':
    main()
