#!/usr/bin/env python3
"""Manage branch-owned resources on a Shuttle Bay infrastructure host."""

import hmac
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

STATE = Path('/var/lib/shuttle-bay-infra')
RUNTIME = Path('/run/shuttle-bay-infra')
NAME = re.compile(r'[a-z][a-z0-9_]{0,62}')
PREVIEW = re.compile(r'[a-z][a-z0-9_]*_p_[a-z0-9_]+_[0-9a-f]{12}')
INSTANCE = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
DIGEST = re.compile(r'[a-f0-9]{64}')
KINDS = ('postgresql', 'redis', 'rabbitmq', 'meilisearch')
MEILI_ACTIONS = ['search', 'documents.*', 'indexes.*', 'tasks.get', 'settings.*', 'stats.get']
MUTATION = threading.Lock()
CONNECTIONS = threading.BoundedSemaphore(256)
POSTGRES_PORT = int(os.environ.get('BAY_POSTGRES_PORT', '5432'))
MAX_LEASES = int(os.environ.get('BAY_MAX_LEASES', '16'))
MEILI_KEY_FILE = os.environ.get('BAY_MEILI_KEY_FILE')


class Rejected(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Rejected(message)


def run(args, data=None, env=None):
    result = subprocess.run(args, input=data, capture_output=True, text=True, timeout=15, env=env)
    require(result.returncode == 0, f'{args[0]} operation failed')
    return result.stdout.strip()


def store(path, body):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as temp:
        temp.write(body)
        temp.flush()
        os.fsync(temp.fileno())
    os.replace(temp.name, path)
    sync_directory(path.parent)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return None


def psql(sql, name='postgres', password='', database=None):
    os_user = 'postgres' if name == 'postgres' else 'nobody'
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'PGPASSWORD': password, 'PGCONNECT_TIMEOUT': '3'}
    return run(['/usr/sbin/runuser', '-p', '-u', os_user, '--', 'psql', '-XAtq', '-v', 'ON_ERROR_STOP=1',
                '-h', '/run/postgresql', '-p', str(POSTGRES_PORT), '-U', name, '-d', database or name], sql, env)


def pg_role(name):
    return psql(f"SELECT oid || ':' || COALESCE(shobj_description(oid,'pg_authid'),'') FROM pg_roles WHERE rolname='{name}'")


def pg_db_owner(name):
    return psql(f"SELECT datdba FROM pg_database WHERE datname='{name}'")


def pg_check(record):
    name = record['name']
    role = pg_role(name)
    owner, _, marker = role.partition(':')
    require(marker == record['marker'] and pg_db_owner(name) == owner, 'PostgreSQL ownership unverified')
    target = psql('SELECT current_user || chr(58) || current_database()', name, record['db_password'])
    require(target == name + ':' + name, 'PostgreSQL tenant login failed')
    privilege = psql(f"SELECT NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) AND pg_has_role(oid,'shuttle_bay','member') FROM pg_roles WHERE rolname='{name}'")
    require(privilege == 't', 'PostgreSQL role has unexpected privileges')
    for protected in ['postgres', *record['protected']]:
        acl = psql(f"SELECT has_database_privilege('{name}',oid,'connect') FROM pg_database WHERE datname='{protected}'")
        require(acl == 'f', 'protected PostgreSQL database or CONNECT ACL unverified')
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'PGPASSWORD': record['db_password'], 'PGCONNECT_TIMEOUT': '3'}
        refusal = subprocess.run(['/usr/sbin/runuser', '-p', '-u', 'nobody', '--', 'psql', '-XAtq',
                                  '-h', '127.0.0.1', '-p', str(POSTGRES_PORT), '-U', name, '-d', protected, '-c', 'SELECT 1'],
                                 capture_output=True, text=True, timeout=5, env=env)
        require(refusal.returncode != 0 and ('pg_hba.conf rejects connection' in refusal.stderr or
                                             'permission denied for database' in refusal.stderr), 'protected PostgreSQL login was not explicitly denied')


def pg_seed(record):
    digest, name = record['seed'], record['name']
    if not digest:
        return
    marker = 'shuttle_bay_seed_' + digest[:16]
    password = record['db_password']
    if psql(f"SELECT to_regclass('public.{marker}') IS NOT NULL", name, password) == 't':
        return
    path = STATE / 'seeds' / (digest + '.dump')
    env = {'PATH': '/usr/bin:/bin', 'PGPASSWORD': password, 'PGCONNECT_TIMEOUT': '3'}
    with path.open('rb') as seed:
        require(hashlib.file_digest(seed, 'sha256').hexdigest() == digest, 'PostgreSQL seed digest mismatch')
        seed.seek(0)
        with subprocess.Popen(['/usr/sbin/runuser', '-p', '-u', 'nobody', '--', 'pg_restore', '--no-owner', '--no-acl', '--no-tablespaces', '--file=-'],
                              stdin=seed, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as restore:
            with subprocess.Popen(['/usr/sbin/runuser', '-p', '-u', 'nobody', '--', 'psql', '-Xq', '-v', 'ON_ERROR_STOP=1',
                                   '-h', '/run/postgresql', '-p', str(POSTGRES_PORT), '-U', name, '-d', name], env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as client:
                try:
                    with client.stdin as output:
                        output.write(b'BEGIN;\n')
                        shutil.copyfileobj(restore.stdout, output)
                        require(restore.wait() == 0, 'PostgreSQL seed archive could not be read')
                        output.write(f'\nCREATE TABLE public.{marker} (done boolean); COMMIT;\n'.encode())
                finally:
                    restore.stdout.close()
                require(client.wait() == 0, 'PostgreSQL seed transaction failed')


def pg_ensure(record):
    name, marker = record['name'], record['marker']
    role = pg_role(name)
    if not role:
        require(not pg_db_owner(name), 'foreign PostgreSQL database occupies the preview name')
        psql(f"BEGIN; CREATE ROLE {name} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 16 PASSWORD '{record['db_password']}' IN ROLE shuttle_bay; COMMENT ON ROLE {name} IS '{marker}'; COMMIT;")
        role = pg_role(name)
    owner, _, proof = role.partition(':')
    require(proof == marker, 'foreign PostgreSQL role occupies the preview name')
    current = pg_db_owner(name)
    if not current:
        psql(f"CREATE DATABASE {name} OWNER {name} TEMPLATE template0 ENCODING 'UTF8'")
    else:
        require(current == owner, 'foreign PostgreSQL database occupies the preview name')
    psql(f'REVOKE ALL ON DATABASE {name} FROM PUBLIC')
    pg_check(record)
    pg_seed(record)


def pg_drop(record):
    name = record['name']
    owner, _, proof = pg_role(name).partition(':')
    current = pg_db_owner(name)
    if owner or current:
        require(proof == record['marker'] and (not current or owner == current), 'keeping foreign PostgreSQL objects')
    if current:
        psql(f'DROP DATABASE {name} WITH (FORCE)')
    if owner:
        psql(f'DROP ROLE {name}')
    require(not pg_role(name) and not pg_db_owner(name), 'PostgreSQL absence unverified')


def rabbit(*args, data=None):
    return run(['rabbitmqctl', '-q', *args], data)


def rabbit_vhost(name):
    rows = json.loads(rabbit('list_vhosts', 'name', 'description', '--formatter', 'json'))
    return next((row for row in rows if row['name'] == name), None)


def rabbit_user(name):
    rows = json.loads(rabbit('list_users', '--formatter', 'json'))
    return next((row for row in rows if row['user'] == name), None)


def rabbit_check(record):
    name, user = record['name'], record['rabbit_user']
    require((rabbit_vhost(name) or {}).get('description') == record['marker'], 'RabbitMQ vhost ownership unverified')
    account = rabbit_user(user)
    require(account is not None and not account.get('tags'), 'RabbitMQ tenant account has unexpected privileges')
    rows = json.loads(rabbit('list_user_permissions', user, '--formatter', 'json'))
    require(rows == [{'vhost': name, 'configure': '.*', 'write': '.*', 'read': '.*'}], 'RabbitMQ tenant permissions differ from the preview vhost')


def rabbit_ensure(record):
    name, user = record['name'], record['rabbit_user']
    vhost = rabbit_vhost(name)
    if vhost is None:
        rabbit('add_vhost', name, '--description', record['marker'])
    else:
        require(vhost.get('description') == record['marker'], 'foreign RabbitMQ vhost occupies the preview name')
    if rabbit_user(user) is None:
        rabbit('add_user', user, data=record['rabbit_password'] + '\n')
    rabbit('set_permissions', '-p', name, user, '.*', '.*', '.*')
    rabbit('set_vhost_limits', '-p', name, '{"max-connections":64,"max-queues":128}')
    rabbit_check(record)


def rabbit_drop(record):
    name, user = record['name'], record['rabbit_user']
    vhost = rabbit_vhost(name)
    if vhost:
        require(vhost.get('description') == record['marker'], 'keeping foreign RabbitMQ vhost')
    if rabbit_user(user):
        rows = json.loads(rabbit('list_user_permissions', user, '--formatter', 'json'))
        require(all(row.get('vhost') == name for row in rows), 'keeping RabbitMQ account with foreign permissions')
        rabbit('delete_user', user)
    if vhost:
        rabbit('delete_vhost', name)
    require(rabbit_vhost(name) is None and rabbit_user(user) is None, 'RabbitMQ absence unverified')


def redis_conf(record):
    return STATE / 'redis' / (record['name'] + '.conf')


def redis_sock(name):
    return '/run/sb-redis-' + name + '/redis.sock'


def redis_config(record):
    return (f"port 0\nunixsocket {redis_sock(record['name'])}\nunixsocketperm 700\n"
            f"save \"\"\nappendonly no\nmaxmemory 64mb\nmaxmemory-policy noeviction\n"
            f"user default on >{record['redis_password']} ~* &* +@all -@admin -@dangerous\n")


def redis_check(record):
    require(redis_conf(record).read_text() == redis_config(record), 'Redis configuration ownership unverified')
    env = {'PATH': '/usr/bin:/bin', 'REDISCLI_AUTH': record['redis_password']}
    result = run(['redis-cli', '-s', redis_sock(record['name']), 'PING'], env=env)
    require(result == 'PONG', 'Redis tenant login failed')


def redis_ensure(record):
    path = redis_conf(record)
    if not path.exists():
        store(path, redis_config(record))
    require(path.read_text() == redis_config(record), 'foreign Redis configuration occupies the preview name')
    run(['systemctl', 'enable', '--now', 'shuttle-bay-redis@' + record['name'] + '.service'])
    for _ in range(25):
        if Path(redis_sock(record['name'])).is_socket():
            break
        time.sleep(0.1)
    redis_check(record)


def redis_drop(record):
    path = redis_conf(record)
    unit = 'shuttle-bay-redis@' + record['name'] + '.service'
    if path.exists():
        require(path.read_text() == redis_config(record), 'keeping foreign Redis configuration')
        run(['systemctl', 'disable', '--now', unit])
        path.unlink()
        sync_directory(path.parent)
    require(not Path(redis_sock(record['name'])).exists(), 'Redis socket absence unverified')


def meili_key():
    if not MEILI_KEY_FILE:
        return Path('/etc/shuttle-bay-infra/meilisearch.env').read_text().strip().split('=', 1)[1]
    with os.fdopen(os.open(MEILI_KEY_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
                'adopted Meilisearch credential must be a root-only regular file')
        key = source.read(1024).strip()
    require(re.fullmatch(r'[!-~]{1,512}', key), 'invalid adopted Meilisearch credential')
    return key


def meili(path, method='GET', value=None, allow_missing=False):
    master = meili_key()
    body = json.dumps(value).encode() if value is not None else None
    req = Request('http://127.0.0.1:7700' + path, data=body, method=method,
                  headers={'Authorization': 'Bearer ' + master, 'Content-Type': 'application/json'})
    try:
        with urlopen(req, timeout=4) as response:
            return json.load(response) if response.status != 204 else None
    except HTTPError as exc:
        if allow_missing and exc.code == 404:
            return None
        raise Rejected(f'Meilisearch API returned HTTP {exc.code}') from None


def meili_rows(path):
    offset = 0
    while True:
        page = meili(path + '?' + urlencode({'limit': 100, 'offset': offset}))
        yield from page['results']
        offset += len(page['results'])
        if offset >= page['total'] or not page['results']:
            return


def meili_wait(task):
    for _ in range(60):
        status = meili('/tasks/' + str(task['taskUid']))['status']
        if status == 'succeeded':
            return
        require(status not in ('failed', 'canceled'), 'Meilisearch task did not succeed')
        time.sleep(0.25)
    raise Rejected('Meilisearch task completion is unverified')


def meili_check(record):
    key = meili('/keys/' + record['meili_uid'], allow_missing=True)
    require(key is not None and key['description'] == record['marker'] and key['indexes'] == [meili_prefix(record['name']) + '*']
            and set(key['actions']) == set(MEILI_ACTIONS), 'Meilisearch key ownership or scope unverified')
    require(meili('/indexes/' + record['meili_index'], allow_missing=True) is not None, 'Meilisearch index is unavailable')
    return key['key']


def meili_ensure(record):
    path = '/keys/' + record['meili_uid']
    key = meili(path, allow_missing=True)
    indexes = [meili_prefix(record['name']) + '*']
    if key is None:
        meili('/keys', 'POST', {'uid': record['meili_uid'], 'description': record['marker'], 'indexes': indexes,
                                'actions': MEILI_ACTIONS, 'expiresAt': None})
    else:
        require(key['description'] == record['marker'] and key['indexes'] == indexes, 'foreign Meilisearch key occupies the preview identity')
    if meili('/indexes/' + record['meili_index'], allow_missing=True) is None:
        meili_wait(meili('/indexes', 'POST', {'uid': record['meili_index']}))
    return meili_check(record)


def meili_drop(record):
    path = '/keys/' + record['meili_uid']
    key = meili(path, allow_missing=True)
    prefix = meili_prefix(record['name'])
    if key is not None:
        require(key['description'] == record['marker'] and key['indexes'] == [prefix + '*'], 'keeping foreign Meilisearch key')
        meili(path, 'DELETE')
    for _ in range(60):
        if not meili_pending(prefix):
            break
        time.sleep(0.25)
    else:
        raise Rejected('Meilisearch preview still has pending tasks')
    indexes = [row['uid'] for row in meili_rows('/indexes') if row['uid'].startswith(prefix)]
    for index in indexes:
        meili_wait(meili('/indexes/' + index, 'DELETE'))
    require(meili(path, allow_missing=True) is None and not any(row['uid'].startswith(prefix) for row in meili_rows('/indexes')),
            'Meilisearch absence unverified')


def meili_pending(prefix):
    query = {'statuses': 'enqueued,processing', 'limit': 100}
    while True:
        page = meili('/tasks?' + urlencode(query))
        if any((task.get('indexUid') or '').startswith(prefix) for task in page['results']):
            return True
        cursor = page.get('next')
        if cursor is None:
            return False
        require(isinstance(cursor, int) and ('from' not in query or cursor < query['from']), 'Meilisearch task inventory is incomplete')
        query['from'] = cursor


BACKENDS = {'postgresql': (pg_ensure, pg_check, pg_drop), 'redis': (redis_ensure, redis_check, redis_drop),
            'rabbitmq': (rabbit_ensure, rabbit_check, rabbit_drop), 'meilisearch': (meili_ensure, meili_check, meili_drop)}


def meili_prefix(name):
    return 'sb_' + hashlib.sha256(name.encode()).hexdigest()[:32] + '_'


def check_absent(name, kinds):
    if 'postgresql' in kinds:
        require(not pg_role(name) and not pg_db_owner(name), 'unowned PostgreSQL resources remain')
    if 'rabbitmq' in kinds:
        require(rabbit_vhost(name) is None, 'unowned RabbitMQ vhost remains')
    if 'redis' in kinds:
        require(not redis_conf({'name': name}).exists() and not Path(redis_sock(name)).exists(), 'unowned Redis instance remains')
    if 'meilisearch' in kinds:
        require(not any(row['uid'].startswith(meili_prefix(name)) for row in meili_rows('/indexes')), 'unowned Meilisearch indexes remain')


def control(request):
    action, name, instance = (request[key] for key in ('action', 'name', 'instance'))
    kinds = request.get('services', [])
    protected, seed = request.get('protected', []), request.get('seed', '')
    require(NAME.fullmatch(name) and PREVIEW.fullmatch(name), 'invalid preview infrastructure name')
    require(action in ('ensure', 'verify', 'drop', 'absent') and (action == 'absent' or INSTANCE.fullmatch(instance)), 'invalid infrastructure action or identity')
    require(isinstance(kinds, list) and kinds == [k for k in KINDS if k in kinds] and kinds, 'invalid infrastructure services')
    require(all(NAME.fullmatch(value) and value != name for value in protected) and (not seed or DIGEST.fullmatch(seed)), 'invalid PostgreSQL policy')
    path = STATE / (name + '.json')
    with MUTATION:
        record = load(path)
        if action == 'absent' or action == 'drop' and record is None:
            require(record is None, 'preview infrastructure ownership record remains')
            check_absent(name, kinds)
            return {}
        if record is None:
            require(action == 'ensure', 'preview infrastructure ownership record is missing')
            require(sum(1 for _ in STATE.glob('*.json')) < MAX_LEASES, 'shared Bay infrastructure quota reached')
            check_absent(name, kinds)
            if seed:
                seed_file = STATE / 'seeds' / (seed + '.dump')
                require(seed_file.is_file() and not seed_file.is_symlink() and seed_file.stat().st_uid == 0 and not seed_file.stat().st_mode & 0o022,
                        'operator-owned PostgreSQL seed is unavailable on the LXC')
            record = {'name': name, 'instance': instance, 'kinds': kinds, 'protected': protected, 'seed': seed,
                      'marker': 'shuttle-bay:' + instance, 'phase': 'preparing', 'token': secrets.token_hex(32),
                      'db_password': secrets.token_hex(32), 'redis_password': secrets.token_hex(32),
                      'rabbit_user': 'sb_' + instance.replace('-', ''), 'rabbit_password': secrets.token_hex(32),
                      'meili_uid': instance, 'meili_index': meili_prefix(name) + 'listings'}
            store(path, json.dumps(record))
        require(record['instance'] == instance and record['kinds'] == kinds, 'infrastructure belongs to a different preview')
        if action == 'drop':
            record['phase'] = 'deleting'
            store(path, json.dumps(record))
            for kind in reversed(kinds):
                BACKENDS[kind][2](record)
            check_absent(name, kinds)
            path.unlink()
            sync_directory(STATE)
            return {}
        require(record['phase'] != 'deleting', 'preview infrastructure cleanup is pending')
        if action == 'verify':
            require(record['phase'] == 'ready', 'preview infrastructure is still preparing')
        if action == 'ensure':
            require(record['seed'] == seed and record['protected'] == protected, 'preview database policy changed')
        meili_key = ''
        for kind in kinds:
            index = 0 if action == 'ensure' and record['phase'] == 'preparing' else 1
            result = BACKENDS[kind][index](record)
            if kind == 'meilisearch':
                meili_key = result
        if action == 'verify':
            return {}
        record['phase'] = 'ready'
        store(path, json.dumps(record))
        return {key: record[key] for key in ('token', 'db_password', 'redis_password', 'rabbit_user', 'rabbit_password', 'meili_index')} | {'meili_key': meili_key}


class Admin(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            result = control(json.loads(self.rfile.readline(8192)))
        except Rejected as exc:
            result = {'error': str(exc)}
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            result = {'error': 'cannot establish infrastructure state'}
        self.wfile.write(json.dumps(result).encode() + b'\n')


class Data(socketserver.StreamRequestHandler):
    def handle(self):
        if not CONNECTIONS.acquire(blocking=False):
            return
        try:
            self.forward()
        except (OSError, ValueError, TypeError):
            pass
        finally:
            CONNECTIONS.release()

    def forward(self):
        self.request.settimeout(4)
        instance, token, service = self.rfile.readline(160).decode('ascii').split()
        if not INSTANCE.fullmatch(instance) or not DIGEST.fullmatch(token) or service not in KINDS:
            return
        record = next((r for path in STATE.glob('*.json') if (r := load(path)) is not None and r['instance'] == instance), None)
        if not record or record['phase'] != 'ready' or service not in record['kinds'] or not hmac.compare_digest(token, record['token']):
            return
        if service == 'redis':
            upstream = socket.socket(socket.AF_UNIX)
            upstream.settimeout(4)
            try:
                upstream.connect(redis_sock(record['name']))
            except BaseException:
                upstream.close()
                raise
        else:
            port = {'postgresql': POSTGRES_PORT, 'rabbitmq': 5672, 'meilisearch': 7700}[service]
            upstream = socket.create_connection(('127.0.0.1', port), timeout=4)
        with upstream:
            self.request.sendall(b'+')
            self.request.settimeout(None)
            upstream.settimeout(None)
            copy = threading.Thread(target=self.copy, args=(self.request, upstream), daemon=True)
            copy.start()
            self.copy(upstream, self.request)
            self.request.shutdown(socket.SHUT_RD)
            copy.join(timeout=1)

    @staticmethod
    def copy(source, destination):
        try:
            while data := source.recv(65536):
                destination.sendall(data)
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def check_backends():
    require(1 <= POSTGRES_PORT <= 65535 and 1 <= MAX_LEASES <= 16, 'invalid infrastructure port or lease limit')
    group = psql("SELECT NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) "
                 "AND NOT has_database_privilege(oid, 'postgres', 'CONNECT') FROM pg_roles WHERE rolname='shuttle_bay'")
    require(group == 't', 'preview PostgreSQL role or protected database ACL is unavailable')
    rabbit('list_vhosts', 'name', '--formatter', 'json')
    meili('/keys?limit=1')


def main():
    if sys.argv[1:] == ['--check']:
        check_backends()
        return
    require(not sys.argv[1:], 'unexpected infrastructure arguments')
    require(1 <= POSTGRES_PORT <= 65535 and 1 <= MAX_LEASES <= 16, 'invalid infrastructure port or lease limit')
    os.umask(0o077)
    for path in (STATE, STATE / 'redis', STATE / 'seeds', RUNTIME):
        path.mkdir(mode=0o700, exist_ok=True)
    servers = []
    for name, handler in [('admin', Admin), ('data', Data)]:
        path = RUNTIME / (name + '.sock')
        path.unlink(missing_ok=True)
        server = socketserver.ThreadingUnixStreamServer(str(path), handler)
        server.daemon_threads = True
        servers.append(server)
    threading.Thread(target=servers[1].serve_forever, daemon=True).start()
    servers[0].serve_forever()


if __name__ == '__main__':
    main()
