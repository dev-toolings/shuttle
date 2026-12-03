#!/bin/sh
set -eu

if [ "$#" -ne 5 ] || { [ "$1" != --check ] && [ "$1" != --install ]; }; then
    printf 'Usage: %s --check|--install HOST POSTGRES_PORT MEILI_KEY_FILE MAX_LEASES\n' "$0" >&2
    exit 2
fi

test "$(id -u)" = 0
test "$(hostname -s)" = "$2"
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BAY_POSTGRES_PORT=$3
BAY_MEILI_KEY_FILE=$4
BAY_MAX_LEASES=$5
case "$BAY_POSTGRES_PORT" in ''|*[!0-9]*) exit 2 ;; esac
case "$BAY_MAX_LEASES" in ''|*[!0-9]*) exit 2 ;; esac
case "$BAY_MEILI_KEY_FILE" in
    *[!A-Za-z0-9._/-]*) exit 2 ;;
    /etc/*) test "$(realpath -e -- "$BAY_MEILI_KEY_FILE")" = "$BAY_MEILI_KEY_FILE" ;;
    *) exit 2 ;;
esac
export BAY_POSTGRES_PORT BAY_MEILI_KEY_FILE BAY_MAX_LEASES
command -v redis-server >/dev/null
command -v redis-cli >/dev/null
python3 "$base/bay-infra.py" --check
printf 'Bay backend checks passed on %s.\n' "$2"
if [ "$1" = --check ]; then
    exit 0
fi

install -d -m700 /etc/shuttle-bay-infra
config=/etc/shuttle-bay-infra/broker.env
candidate=$(mktemp /etc/shuttle-bay-infra/.broker.XXXXXXXX)
trap 'unlink "$candidate"' EXIT
printf 'BAY_POSTGRES_PORT=%s\nBAY_MEILI_KEY_FILE=%s\nBAY_MAX_LEASES=%s\n' \
    "$BAY_POSTGRES_PORT" "$BAY_MEILI_KEY_FILE" "$BAY_MAX_LEASES" > "$candidate"

if [ -e "$config" ] || [ -L "$config" ]; then
    test ! -L "$config"
    cmp -s "$candidate" "$config"
else
    test ! -e /usr/local/libexec/shuttle-bay-infra.py
    test ! -e /etc/systemd/system/shuttle-bay-infra.service
    ln -T "$candidate" "$config"
fi
if systemctl is-active --quiet shuttle-bay-infra.service; then
    cmp -s "$base/bay-infra.py" /usr/local/libexec/shuttle-bay-infra.py
    cmp -s "$base/shuttle-bay-infra.service" /etc/systemd/system/shuttle-bay-infra.service
    cmp -s "$base/shuttle-bay-redis@.service" /etc/systemd/system/shuttle-bay-redis@.service
else
    install -m755 "$base/bay-infra.py" /usr/local/libexec/shuttle-bay-infra.py
    install -m644 "$base/shuttle-bay-infra.service" "$base/shuttle-bay-redis@.service" /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now shuttle-bay-infra.service
fi

for probe in 1 2 3 4 5; do
    if test -S /run/shuttle-bay-infra/admin.sock && test -S /run/shuttle-bay-infra/data.sock; then
        exit 0
    fi
    sleep 1
done
printf '%s\n' 'Bay broker did not open its sockets.' >&2
exit 1
