#!/bin/sh
set -eu

test "$(hostname -s)" = shuttle-bay-infra
test "$(id -u)" = 0
. /etc/os-release
test "$ID/$VERSION_CODENAME/$(dpkg --print-architecture)" = debian/trixie/amd64
export DEBIAN_FRONTEND=noninteractive

cat > /etc/ssh/sshd_config.d/20-shuttle-bay-infra.conf <<'EOF'
AddressFamily inet
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
sshd -t
systemctl disable --now ssh.socket
systemctl enable ssh.service
systemctl restart ssh.service

# Keep package defaults off the LAN while configuring the dedicated guest.
test ! -e /usr/sbin/policy-rc.d
(set -C; printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d)
chmod 755 /usr/sbin/policy-rc.d
trap 'rm -f /usr/sbin/policy-rc.d' EXIT
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates curl gpg python3

install -d -m755 /etc/apt/keyrings
curl -fsSLo /etc/apt/keyrings/shuttle-pgdg.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc
gpg --batch --show-keys --with-colons /etc/apt/keyrings/shuttle-pgdg.asc | grep -q '^fpr:::::::::B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8:'
curl -fsSLo /etc/apt/keyrings/shuttle-redis.asc https://packages.redis.io/gpg
curl -fsSLo /etc/apt/keyrings/shuttle-rabbitmq.asc https://keys.openpgp.org/vks/v1/by-fingerprint/0A9AF2115F4687BD29803A206B73A36E6026DFCA
gpg --batch --show-keys --with-colons /etc/apt/keyrings/shuttle-rabbitmq.asc | grep -q '^fpr:::::::::0A9AF2115F4687BD29803A206B73A36E6026DFCA:'
cat > /etc/apt/sources.list.d/shuttle-bay-infra.list <<'EOF'
deb [signed-by=/etc/apt/keyrings/shuttle-pgdg.asc] https://apt.postgresql.org/pub/repos/apt trixie-pgdg main
deb [signed-by=/etc/apt/keyrings/shuttle-redis.asc] https://packages.redis.io/deb trixie main
deb [signed-by=/etc/apt/keyrings/shuttle-rabbitmq.asc] https://deb1.rabbitmq.com/rabbitmq-erlang/debian/trixie trixie main
deb [signed-by=/etc/apt/keyrings/shuttle-rabbitmq.asc] https://deb1.rabbitmq.com/rabbitmq-server/debian/trixie trixie main
EOF
apt-get update -qq
major=$(pg_lsclusters --no-header 2>/dev/null | awk '$2=="main"{print $1}') || true
if [ -z "$major" ]; then
    major=$(apt-cache search '^postgresql-[0-9]+$' | sed -n 's/^postgresql-\([0-9][0-9]*\) .*/\1/p' | sort -n | tail -n 1)
fi
test -n "$major"
apt-get install -y --no-install-recommends "postgresql-$major" redis-server rabbitmq-server libsctp1
install -d -m755 /usr/local/libexec
install -d -m700 /etc/shuttle-bay-infra /var/lib/shuttle-bay-infra
install -d -m755 "/etc/postgresql/$major/main/conf.d"
cat > "/etc/postgresql/$major/main/conf.d/90-shuttle-bay.conf" <<EOF
listen_addresses = '127.0.0.1'
password_encryption = 'scram-sha-256'
shared_buffers = '128MB'
hba_file = '/etc/postgresql/$major/main/shuttle-bay-hba.conf'
EOF
cat > "/etc/postgresql/$major/main/shuttle-bay-hba.conf" <<'EOF'
local all postgres peer
local sameuser +shuttle_bay scram-sha-256
local all all reject
host sameuser +shuttle_bay 127.0.0.1/32 scram-sha-256
host all all 127.0.0.1/32 reject
EOF
cat > /etc/rabbitmq/rabbitmq.conf <<'EOF'
listeners.tcp.1 = 127.0.0.1:5672
distribution.listener.interface = 127.0.0.1
vm_memory_high_watermark.absolute = 768MiB
EOF
printf '%s\n' 'NODENAME=rabbit@localhost' 'ERL_EPMD_ADDRESS=127.0.0.1' > /etc/rabbitmq/rabbitmq-env.conf
install -d -m755 /etc/systemd/system/rabbitmq-server.service.d
cat > /etc/systemd/system/rabbitmq-server.service.d/90-shuttle-bay.conf <<'EOF'
[Service]
Environment=ERL_EPMD_ADDRESS=127.0.0.1
Environment=ERL_EPMD_PORT=4369
EOF

# GitHub provides a SHA-256 digest for every release asset.
python3 - <<'PY'
import hashlib
import json
import os
import tempfile
from urllib.request import urlopen

with urlopen('https://api.github.com/repos/meilisearch/meilisearch/releases/latest', timeout=15) as result:
    release = json.load(result)
asset = next(a for a in release['assets'] if a['name'] == 'meilisearch-linux-amd64')
assert asset['browser_download_url'].startswith('https://github.com/meilisearch/meilisearch/releases/download/')
with tempfile.NamedTemporaryFile(dir='/usr/local/libexec') as result:
    with urlopen(asset['browser_download_url'], timeout=90) as source:
        while chunk := source.read(1024 * 1024):
            result.write(chunk)
    result.flush()
    result.seek(0)
    assert 'sha256:' + hashlib.file_digest(result, 'sha256').hexdigest() == asset['digest']
    result.seek(0)
    fd = os.open('/usr/local/libexec/shuttle-meilisearch.new', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o755)
    with os.fdopen(fd, 'wb') as target:
        while chunk := result.read(1024 * 1024):
            target.write(chunk)
    os.replace('/usr/local/libexec/shuttle-meilisearch.new', '/usr/local/libexec/shuttle-meilisearch')
print('Meilisearch release ' + release['tag_name'])
PY
if ! id shuttle-bay-meili >/dev/null 2>&1; then
    useradd --system --shell /usr/sbin/nologin shuttle-bay-meili
fi
if [ ! -e /etc/shuttle-bay-infra/meilisearch.env ]; then
    (umask 077; python3 -c 'import secrets; print("MEILI_MASTER_KEY=" + secrets.token_hex(32))' > /etc/shuttle-bay-infra/meilisearch.env)
fi
cat > /etc/systemd/system/shuttle-bay-meili.service <<'EOF'
[Unit]
After=network.target

[Service]
User=shuttle-bay-meili
StateDirectory=shuttle-bay-meili
WorkingDirectory=/var/lib/shuttle-bay-meili
EnvironmentFile=/etc/shuttle-bay-infra/meilisearch.env
ExecStart=/usr/local/libexec/shuttle-meilisearch --env production --http-addr 127.0.0.1:7700 --max-indexing-memory 512MiB --max-indexing-threads 1 --no-analytics
NoNewPrivileges=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
rm /usr/sbin/policy-rc.d
trap - EXIT
systemctl daemon-reload
systemctl disable --now redis-server.service
# RabbitMQ starts its own loopback epmd. Disable the distribution's generic
# socket activation, which would otherwise request a wildcard listener.
systemctl mask --now epmd.socket epmd.service epmd@0.0.0.0.socket
systemctl enable --now postgresql rabbitmq-server shuttle-bay-meili
systemctl restart "postgresql@$major-main"
if rabbitmqctl -q list_users --formatter json | python3 -c 'import json,sys; sys.exit(not any(user["user"] == "guest" for user in json.load(sys.stdin)))'; then
    rabbitmqctl -q delete_user guest
fi
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d postgres <<'SQL'
SELECT 'CREATE ROLE shuttle_bay NOLOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='shuttle_bay')\gexec
REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;
SQL
systemctl is-active "postgresql@$major-main" rabbitmq-server shuttle-bay-meili
