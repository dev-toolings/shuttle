#!/usr/bin/env python3
"""Configure the dedicated Ubuntu Proxmox builder from a trusted controller."""
import ipaddress
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time


def output(args, data=None, timeout=60):
    return subprocess.check_output(args, input=data, text=True, timeout=timeout).strip()


def public_key(value):
    fields = value.split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519" or not re.fullmatch(r"[a-zA-Z0-9+/=]+", fields[1]):
        raise ValueError("expected an Ed25519 public key")
    return " ".join(fields[:2])


def configure(node, vmid, target, known_hosts):
    keys = Path(os.environ["SHUTTLE_BAY_WORKER_PUBLIC_KEY"])
    if keys.suffix != ".pub" or not keys.is_absolute():
        raise ValueError("use a dedicated workstation key pair with a .pub public key")
    pve = ["pvecli", "--node", node, "vm"]
    deadline = time.monotonic() + 150
    while True:
        try:
            ip = str(ipaddress.IPv4Address(output(pve + ["ip", vmid], timeout=10)))
            host_key = public_key(output(pve + ["agent", "exec", vmid, "--", "cat", "/etc/ssh/ssh_host_ed25519_key.pub"], timeout=10))
            break
        except (ValueError, subprocess.SubprocessError):
            if time.monotonic() >= deadline:
                raise RuntimeError("guest agent did not attest the builder IP and SSH host key")
            time.sleep(2)
    known_hosts.write_text(ip + " " + host_key + "\n")
    ssh = ["ssh", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6"]
    worker = ssh + ["-i", str(keys.with_suffix("")), "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile="+str(known_hosts), "bayops@"+ip]
    vps = ssh + ["--", target]
    # The target administrator owns the registry ACL and the restricted SSH
    # uplink account. An application or PVE template cannot create either.
    output(vps + ["sudo -n test -s /etc/ssh/sshd_config.d/92-shuttle-bay-uplink.conf"])
    hosts = output(vps + ["sudo -n -u baybuild sh -c 'p=/home/baybuild/.ssh/known_hosts; test ! -e \"$p\" || cat \"$p\"'"])
    registered = [line.split()[1:3] for line in hosts.splitlines() if line.split()[:1] == ["shuttle-bay-pve"]]
    if registered == [host_key.split()]:
        health = subprocess.run(worker + ["sudo -n docker exec buildx_buildkit_shuttle-bay-builder0 buildctl debug workers >/dev/null && systemctl is-active --quiet shuttle-bay-uplink && test \"$(stat -c %u /home/bayrpc)\" = 0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        remote = subprocess.run(vps + ["sudo -n -u baybuild -H timeout 12 docker buildx inspect preview-build --bootstrap >/dev/null"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=16)
        if health.returncode == remote.returncode == 0:
            return

    def get_key(endpoint, path, owner="root"):
        return public_key(output(endpoint + ["sudo -n -u "+owner+" cat "+shlex.quote(path)]))

    build = get_key(vps, "/home/baybuild/.ssh/shuttle-bay-build.pub", "baybuild")
    probe = get_key(vps, "/home/baybuild/.ssh/shuttle-bay-probe.pub", "baybuild")
    target_key = get_key(vps, "/etc/ssh/ssh_host_ed25519_key.pub")
    config = dict(line.split(" ", 1) for line in output(["ssh", "-G", target]).splitlines() if " " in line)
    address = config["hostname"]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", address) or not 1 <= int(config["port"]) <= 65535:
        raise ValueError("invalid SSH target address")
    settings = output(vps + ["sudo -n cat /etc/shuttle/bay/worker-probe-domain"])
    if not re.fullmatch(r"(?:[a-z0-9][a-z0-9-]*\.)+[a-z0-9-]+", settings):
        raise ValueError("target must declare a trusted worker probe domain")

    def render(script, **values):
        for name, value in values.items():
            script = script.replace("@"+name+"@", value)
        return script

    output(worker + ["sudo -n bash -se"], render(WORKER, BUILD=build, PROBE=probe, DOMAIN=re.escape(settings), TARGET=address, PORT=config["port"], TARGET_KEY=target_key), timeout=600)
    uplink = get_key(worker, "/etc/shuttle-bay-worker/uplink.pub")
    # Replace only the dedicated account's key. Its SSH policy and permissions
    # remain the responsibility of the enrolled target.
    output(vps + ["sudo -n bash -se"], render(REGISTER, UPLINK=uplink, HOST_KEY=host_key))
    output(worker + ["sudo -n systemctl daemon-reload && sudo -n systemctl enable shuttle-bay-uplink.service && sudo -n systemctl restart shuttle-bay-uplink.service"], timeout=30)
    for _ in range(12):
        if subprocess.run(vps + ["sudo -n -u baybuild -H timeout 8 docker buildx inspect preview-build --bootstrap >/dev/null"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError("the VPS could not reach the enrolled BuildKit worker")


WORKER = r"""set -eu
test "$(hostname -s)" = shuttle-bay-builder
cloud_init_rc=0
cloud-init status --wait >/dev/null || cloud_init_rc=$?
if [ "$cloud_init_rc" -ne 0 ]; then
    test "$cloud_init_rc" -eq 2
    # Proxmox-generated user-data can emit the legacy `user` warning.
    cloud_init_status=$(cloud-init status --format json) || test "$?" -eq 2
    printf '%s\n' "$cloud_init_status" | python3 -c '
import json, sys
state = json.load(sys.stdin)
warnings = state["recoverable_errors"]
legacy_user = "\x27user\x27 of type string is deprecated in "
if (
    state["status"] != "done" or state["errors"]
    or set(warnings) != {"DEPRECATED"}
    or not warnings["DEPRECATED"]
    or any(not item.startswith(legacy_user) for item in warnings["DEPRECATED"])
):
    sys.exit("cloud-init did not finish cleanly")
'
fi
if ! command -v docker >/dev/null; then
    . /etc/os-release
    test "$ID" = ubuntu
    install -d -m755 /etc/apt/keyrings
    curl -fsSLo /etc/apt/keyrings/docker.asc https://download.docker.com/linux/ubuntu/gpg
    fp=$(gpg --batch --show-keys --with-colons /etc/apt/keyrings/docker.asc 2>/dev/null | awk -F: '$1=="fpr"{print $10;exit}')
    test "$fp" = 9DC858229FC7DD38854AE2D88D81803C0EBFCD88
    chmod 644 /etc/apt/keyrings/docker.asc
    printf 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu %s stable\n' "$VERSION_CODENAME" > /etc/apt/sources.list.d/shuttle-bay-docker.list
    apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-buildx-plugin >/dev/null
fi
systemctl enable --now docker >/dev/null
if ! docker buildx inspect shuttle-bay-builder >/dev/null 2>&1; then
    docker buildx create --name shuttle-bay-builder --driver docker-container --driver-opt network=host >/dev/null
fi
docker buildx inspect shuttle-bay-builder --bootstrap >/dev/null
install -d -m700 /etc/shuttle-bay-worker
test -e /etc/shuttle-bay-worker/uplink || ssh-keygen -q -N '' -t ed25519 -C shuttle-bay-uplink -f /etc/shuttle-bay-worker/uplink
id bayrpc >/dev/null 2>&1 || useradd -m -s /bin/sh bayrpc
test ! -L /home/bayrpc && test ! -L /home/bayrpc/.ssh
chown root:root /home/bayrpc
chmod 755 /home/bayrpc
install -d -m755 -o root -g root /home/bayrpc/.ssh /usr/local/libexec
test ! -L /home/bayrpc/.ssh/authorized_keys
cat > /home/bayrpc/.ssh/authorized_keys <<'KEYS'
restrict,command="/usr/bin/sudo -n /usr/bin/docker exec -i buildx_buildkit_shuttle-bay-builder0 buildctl dial-stdio" @BUILD@
restrict,command="/usr/local/libexec/shuttle-bay-external-probe" @PROBE@
KEYS
chmod 644 /home/bayrpc/.ssh/authorized_keys
printf '%s\n' 'bayrpc ALL=(root) NOPASSWD: /usr/bin/docker exec -i buildx_buildkit_shuttle-bay-builder0 buildctl dial-stdio' > /etc/sudoers.d/shuttle-bay-rpc
chmod 440 /etc/sudoers.d/shuttle-bay-rpc
visudo -c -f /etc/sudoers.d/shuttle-bay-rpc >/dev/null
cat > /usr/local/libexec/shuttle-bay-external-probe <<'PROBE'
#!/usr/bin/python3
import os,re,shlex
a=shlex.split(os.environ.get("SSH_ORIGINAL_COMMAND",""))
expected=["curl","--silent","--show-error","--max-time","4","--output","/dev/null","--write-out","%{http_code} %{header_json}"]
if a[:-1]!=expected or not re.fullmatch(r"https://[a-z0-9-]+\.@DOMAIN@/[a-zA-Z0-9_/-]*\?shuttle_bay=[a-zA-Z0-9-]+",a[-1]):
    raise SystemExit(2)
os.execv("/usr/bin/curl",["curl","--noproxy","*",*a[1:]])
PROBE
chmod 755 /usr/local/libexec/shuttle-bay-external-probe
printf '%s\n' 'shuttle-bay-target @TARGET_KEY@' > /etc/shuttle-bay-worker/known_hosts
cat > /etc/systemd/system/shuttle-bay-uplink.service <<'UNIT'
[Unit]
Description=Private transport for the Shuttle Bay builder and external probe
After=network-online.target docker.service
Wants=network-online.target
[Service]
ExecStart=/usr/bin/ssh -F /dev/null -NT -p @PORT@ -i /etc/shuttle-bay-worker/uplink -o HostKeyAlias=shuttle-bay-target -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/shuttle-bay-worker/known_hosts -o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -R 127.0.0.1:23421:127.0.0.1:22 -L 127.0.0.1:5000:127.0.0.1:29500 bayuplink@@TARGET@
Restart=always
RestartSec=4
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
UNIT
"""
REGISTER = r"""set -eu
test -d /home/bayuplink/.ssh && test ! -L /home/bayuplink && test ! -L /home/bayuplink/.ssh
chown root:root /home/bayuplink
chmod 755 /home/bayuplink
test ! -L /home/bayuplink/.ssh/authorized_keys
test -d /home/baybuild/.ssh
printf '%s\n' 'restrict,port-forwarding,permitlisten="127.0.0.1:23421",permitopen="127.0.0.1:29500",command="/bin/false" @UPLINK@' > /home/bayuplink/.ssh/authorized_keys
chmod 644 /home/bayuplink/.ssh/authorized_keys
runuser -u baybuild -- python3 - <<'KNOWN'
import os
from pathlib import Path
import tempfile
path = Path("/home/baybuild/.ssh/known_hosts")
lines = path.read_text().splitlines() if path.exists() else []
lines = [line for line in lines if line.split()[:1] != ["shuttle-bay-pve"]]
with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
    out.write("\n".join([*lines, "shuttle-bay-pve @HOST_KEY@"])+"\n")
os.replace(out.name,path)
KNOWN
"""
if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="shuttle-bay-attest-") as tmp:
        configure(*sys.argv[1:], Path(tmp)/"known_hosts")
