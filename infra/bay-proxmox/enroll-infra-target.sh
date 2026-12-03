#!/bin/sh
set -eu

test "$(id -u)" = 0
test "$#" = 1
printf '%s\n' "$1" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/=]+$'
user=bayinfralink
group=bayinfra-relay
home=/var/lib/shuttle-bay-infra-uplink
fragment=/etc/ssh/sshd_config.d/93-shuttle-bay-infra.conf
account_comment='Shuttle Bay infrastructure link'
test -n "${SUDO_USER:-}"
operator="user=$SUDO_USER,host=localhost,addr=127.0.0.1"
existing_operator_policy=$(sshd -T -C "$operator")
candidate=$(mktemp "${fragment%/*}/.bay-infra.XXXXXXXX")
installed=no

finish() {
    status=$?
    if [ "$status" -ne 0 ] && [ "$installed" = yes ] && [ "$candidate" -ef "$fragment" ]; then
        rm "$fragment"
    fi
    rm "$candidate"
    exit "$status"
}
trap finish EXIT

cat > "$candidate" <<'EOF'
Match User bayinfralink
    AllowUsers bayinfralink
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    AuthenticationMethods publickey
    MaxSessions 0
    PasswordAuthentication no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    AllowTcpForwarding remote
    PermitListen none
    PermitOpen none
    GatewayPorts no
    AllowStreamLocalForwarding remote
    StreamLocalBindMask 0117
    StreamLocalBindUnlink yes
Match all
EOF

if [ -e "$fragment" ] || [ -L "$fragment" ]; then
    if [ ! -f "$fragment" ] || [ -L "$fragment" ] || ! cmp -s "$candidate" "$fragment"; then
        printf '%s\n' 'Existing Bay SSH fragment differs from the enrollment policy.' >&2
        exit 1
    fi
fi
account=$(getent passwd "$user" || :)
if [ -n "$account" ]; then
    test "$(printf '%s\n' "$account" | cut -d: -f6-7)" = "$home:/usr/sbin/nologin"
    test -f "$fragment" || test "$(printf '%s\n' "$account" | cut -d: -f5)" = "$account_comment"
else
    test ! -e "$home"
    test ! -e "$fragment"
    test ! -e /etc/ssh/authorized_keys/"$user"
fi
existing_group=$(getent group 65532 || :)
if [ -n "$existing_group" ]; then
    test "$(printf '%s\n' "$existing_group" | cut -d: -f1)" = "$group"
fi

if [ ! -e "$fragment" ]; then
    chmod 0644 "$candidate"
    ln -T "$candidate" "$fragment"
    installed=yes
fi
sshd -t
if [ "$(sshd -T -C "$operator")" != "$existing_operator_policy" ]; then
    printf '%s\n' 'Bay enrollment changed the effective policy for the operator. SSH was not reloaded.' >&2
    exit 1
fi
sshd -T -C user=bayinfralink,host=localhost,addr=127.0.0.1 | awk '
    /^maxsessions 0$/ { a=1 }
    /^allowtcpforwarding remote$/ { b=1 }
    /^allowstreamlocalforwarding remote$/ { c=1 }
    /^streamlocalbindunlink yes$/ { d=1 }
    /^permitlisten none$/ { e=1 }
    END { exit !(a && b && c && d && e) }
'
if [ -z "$account" ]; then
    useradd --system --create-home --home-dir "$home" --shell /usr/sbin/nologin --comment "$account_comment" "$user"
fi
if [ -z "$existing_group" ]; then
    groupadd --system --gid 65532 "$group"
fi
install -d -m755 /etc/ssh/authorized_keys
(umask 022; printf 'no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc %s\n' "$1" > /etc/ssh/authorized_keys/"$user")
cat > /etc/tmpfiles.d/shuttle-bay-infra.conf <<'EOF'
d /run/shuttle-bay-infra 0755 root root -
d /run/shuttle-bay-infra/admin 0700 bayinfralink root -
d /run/shuttle-bay-infra/data 2750 bayinfralink bayinfra-relay -
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/shuttle-bay-infra.conf
systemctl reload ssh
