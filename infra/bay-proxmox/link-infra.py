#!/usr/bin/env python3
"""Enroll the dedicated LXC's private socket uplink on a preview target."""

import argparse
import ipaddress
from pathlib import Path
import re
import shlex
import subprocess


def output(args):
    return subprocess.check_output(args, text=True, timeout=20).strip()


def run(args, script):
    subprocess.run(args, input=script, text=True, check=True, timeout=45)


def public_key(value):
    parts = value.split()
    if len(parts) < 2 or parts[0] != 'ssh-ed25519' or not re.fullmatch(r'[A-Za-z0-9+/=]+', parts[1]):
        raise ValueError('expected an Ed25519 public key')
    return ' '.join(parts[:2])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', help='preview target SSH alias with pinned host verification and sudo')
    parser.add_argument('lxc_ip', type=ipaddress.IPv4Address)
    parser.add_argument('--identity', type=Path, required=True)
    parser.add_argument('--known-hosts', type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*', args.target):
        parser.error('expected a configured preview target SSH alias')
    source = Path(__file__).parent
    ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=8']
    lxc = ssh + ['-o', 'IdentitiesOnly=yes', '-o', 'UserKnownHostsFile=' + str(args.known_hosts.resolve()),
                 '-i', str(args.identity.resolve()), 'root@' + str(args.lxc_ip)]
    remote = ssh + ['--', args.target]
    if output(lxc + ['hostname -s']) != 'shuttle-bay-infra':
        raise ValueError('unexpected infrastructure LXC identity')
    output(lxc + ['test -S /run/shuttle-bay-infra/admin.sock'])
    base = '/etc/shuttle-bay-infra/targets/' + args.target
    run(lxc + ['sh -se'], f'''umask 077
install -d -m700 /etc/shuttle-bay-infra/targets
if [ ! -e {base}.key ]; then
    ssh-keygen -q -t ed25519 -N '' -C shuttle-bay-infra-uplink -f {base}.key
fi
''')
    uplink = public_key(output(lxc + ['cat ' + base + '.key.pub']))
    config = dict(line.split(' ', 1) for line in output(['ssh', '-G', args.target]).splitlines() if ' ' in line)
    address, port = config['hostname'], int(config['port'])
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*', address) or not 1 <= port <= 65535:
        raise ValueError('invalid preview target address or port')
    host_key = public_key(output(remote + ['cat /etc/ssh/ssh_host_ed25519_key.pub']))
    run(remote + ['sudo -n sh -s -- ' + shlex.quote(uplink)], (source / 'enroll-infra-target.sh').read_text())
    client = f'''Host bay-target
    HostName {address}
    Port {port}
    User bayinfralink
    HostKeyAlias shuttle-bay-infra-target
    IdentityFile {base}.key
    UserKnownHostsFile {base}.known_hosts
    StrictHostKeyChecking yes
    IdentitiesOnly yes
    BatchMode yes
    ExitOnForwardFailure yes
    ServerAliveInterval 15
    ServerAliveCountMax 3
    RemoteForward /run/shuttle-bay-infra/admin/socket /run/shuttle-bay-infra/admin.sock
    RemoteForward /run/shuttle-bay-infra/data/socket /run/shuttle-bay-infra/data.sock
'''
    unit = (source / 'shuttle-bay-infra-uplink@.service').read_text()
    run(lxc + ['sh -se'], f'''umask 077
cat > {base}.conf <<'CLIENT'
{client}CLIENT
printf '%s\n' {shlex.quote('shuttle-bay-infra-target ' + host_key)} > {base}.known_hosts
cat > /etc/systemd/system/shuttle-bay-infra-uplink@.service <<'UNIT'
{unit}UNIT
chmod 0644 /etc/systemd/system/shuttle-bay-infra-uplink@.service
systemctl daemon-reload
systemctl enable shuttle-bay-infra-uplink@{args.target}
systemctl restart shuttle-bay-infra-uplink@{args.target}
''')
    proof = '''for try in 1 2 3 4 5; do
    if test -S /run/shuttle-bay-infra/admin/socket && test -S /run/shuttle-bay-infra/data/socket; then
        stat -c '%a %U %G %n' /run/shuttle-bay-infra/admin/socket /run/shuttle-bay-infra/data/socket
        exit 0
    fi
    sleep 1
done
exit 1
'''
    run(remote + ['sudo -n sh -s'], proof)


if __name__ == '__main__':
    main()
