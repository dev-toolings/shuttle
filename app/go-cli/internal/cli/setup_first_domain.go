package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/shell"
	shuttlessh "github.com/dev-toolings/shuttle/app/go-cli/internal/ssh"
	"github.com/spf13/cobra"
)

const firstDomainPath = "/.well-known/shuttle-edge-health"
const firstDomainCloudflareToken = "CLOUDFLARE_API_TOKEN"

func validateFirstDomainOptions(options setupOptions) error {
	if !options.adopt || options.cutoverEdge || options.unmanaged || options.allowReboot || options.lockOutFirstContactUser ||
		options.operatorUser != "" || options.operatorKeyPath != "" || len(options.retainUsers) != 0 || options.helperBinary != "" || options.publicKeyPath != "" {
		return errors.New("--first-domain requires --adopt and accepts only the config, SSH target, host fingerprint and dry-run or confirmation flags")
	}
	host := options.firstDomain
	if len(host) > 253 || !edgeHTTPSProbeHostPattern.MatchString(host) || net.ParseIP(host) != nil {
		return errors.New("--first-domain needs one lowercase DNS hostname without a wildcard, port or path")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > 63 {
			return errors.New("--first-domain DNS labels must be at most 63 bytes")
		}
	}
	if !options.dryRun && !options.yes {
		return errAdoptionNeedsConfirmation
	}
	return nil
}

func runSetupFirstDomain(cmd *cobra.Command, options setupOptions) error {
	if err := validateFirstDomainOptions(options); err != nil {
		return err
	}
	cfg, err := loadWithFlags(options.config)
	if err != nil {
		return err
	}
	if cfg.UsesCompose() {
		return errors.New("--first-domain requires a Shuttle Swarm edge")
	}
	caddy := cfg.Caddy
	if strings.ContainsAny(caddy.Email, "{}#\\\"`") || strings.ContainsFunc(caddy.Email, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return errors.New("--first-domain requires the incumbent Caddy email to be a single literal token")
	}
	image := caddyImage(caddy)
	_, digest, pinned := strings.Cut(image, "@")
	if !pinned || !infraDigestPattern.MatchString(digest) {
		return errors.New("--first-domain requires an explicit caddy.image pinned by SHA256 digest")
	}
	if len(caddy.Mounts) != 0 || len(caddy.Env) != 0 || len(caddy.SecretEnv) > 1 || (len(caddy.SecretEnv) == 1 && caddy.SecretEnv[firstDomainCloudflareToken] == "") {
		return errors.New("--first-domain supports only the shared volumes and the optional CLOUDFLARE_API_TOKEN Swarm secret mapping")
	}
	identity, err := validateSetupEndpoint(cfg, options)
	if err != nil {
		return err
	}
	client, err := shuttlessh.NewClientExactWithFingerprint(identity.host, identity.user, identity.port, options.expectedHostKey)
	if err != nil {
		return err
	}
	if err := proveAdoptionPrivilege(client, identity); err != nil {
		return err
	}
	runner := setupRunner{client: client, sudo: identity.user != "root"}
	host := options.firstDomain
	proof := firstDomainProofCommand(caddy, host)
	result := runner.run(proof + "prove_edge read\n")
	status := strings.TrimSpace(result.Stdout)
	if result.Code != 0 {
		return fmt.Errorf("first-domain preflight refused: %s", strings.TrimSpace(result.Stderr))
	}
	lookupCtx, cancelLookup := context.WithTimeout(cmd.Context(), 10*time.Second)
	defer cancelLookup()
	addresses, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("first-domain preflight needs %s to resolve from this workstation", host)
	}
	endpoint := "https://" + host + firstDomainPath
	if marker, commissioned := strings.CutPrefix(status, "commissioned:"); commissioned {
		probeCtx, cancelProbe := context.WithTimeout(cmd.Context(), 15*time.Second)
		defer cancelProbe()
		if err := waitForFirstDomainHTTPS(probeCtx, endpoint+"?generation="+marker, marker); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "First domain already verified at %s. Expected body: %s\n", endpoint, marker)
		return nil
	}
	version := status
	if version == "" || strings.Trim(version, "0123456789") != "" {
		return errors.New("first-domain preflight returned an invalid Swarm service version")
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Empty shared edge verified at service version %s. Commissioning %s using %s.\n", version, endpoint, image)
	if options.dryRun {
		fmt.Fprintln(cmd.OutOrStdout(), "Dry run completed. The HTTPS proof runs when applying with --yes.")
		return nil
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("create first-domain health marker: %w", err)
	}
	marker := "shuttle-edge-" + hex.EncodeToString(nonce[:])
	program := firstDomainApplyCommand(caddy, proof, host, marker, version)
	command := "sh -c " + shell.Escape(program)
	if runner.sudo {
		command = "sudo -n " + command
	}
	remote, err := client.StartManagedReady(command, marker+"-ready")
	if err != nil {
		return fmt.Errorf("start first-domain transaction: %w", err)
	}
	defer remote.Close()
	readyCtx, cancelReady := context.WithTimeout(cmd.Context(), 7*time.Minute)
	defer cancelReady()
	if err := remote.WaitReady(readyCtx); err != nil {
		return fmt.Errorf("first-domain transaction did not reach external verification: %w", err)
	}
	probeCtx, cancelProbe := context.WithTimeout(cmd.Context(), 100*time.Second)
	defer cancelProbe()
	probeErr := waitForFirstDomainHTTPS(probeCtx, endpoint+"?generation="+marker, marker)
	decision := "abort"
	if probeErr == nil {
		decision = marker
	}
	if err := remote.Write(decision + "\n"); err != nil {
		return errors.Join(probeErr, fmt.Errorf("first-domain confirmation channel failed: %w", err))
	}
	select {
	case result := <-remote.Done():
		if result.Code != 0 {
			return errors.Join(probeErr, fmt.Errorf("first-domain transaction failed: %s", strings.TrimSpace(result.Stderr)))
		}
		if probeErr != nil || !strings.Contains(result.Stdout, marker+"-committed\n") {
			return errors.Join(probeErr, errors.New("first-domain transaction returned without confirmed completion"))
		}
	case <-time.After(4 * time.Minute):
		return errors.Join(probeErr, errors.New("first-domain result could not be verified"))
	}
	fmt.Fprintf(cmd.OutOrStdout(), "First domain verified from this workstation at %s. Expected body: %s\n", endpoint, marker)
	return nil
}

func waitForFirstDomainHTTPS(ctx context.Context, endpoint, marker string) error {
	// Use the workstation's DNS and CA roots; bypass configured HTTP proxies
	// and refuse redirects so the named endpoint itself must return the marker.
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	for {
		if probeFirstDomainHTTPS(ctx, client, endpoint, marker) == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("external HTTPS did not return status 200 and the expected first-domain marker: %w", ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

func probeFirstDomainHTTPS(ctx context.Context, client *http.Client, endpoint, marker string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(marker)+1)))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(body) != marker {
		return errors.New("health status or body does not match the first-domain generation")
	}
	return nil
}

func firstDomainRoute(host, marker string, dnsChallenge bool) string {
	var tls string
	if dnsChallenge {
		tls = "    tls {\n        dns cloudflare {env.CLOUDFLARE_API_TOKEN}\n    }\n"
	}
	return fmt.Sprintf("%s {\n%s    import shuttle_security\n    header %s Cache-Control \"no-store\"\n    respond %s %q 200\n    respond 404\n}\n", host, tls, firstDomainPath, firstDomainPath, marker)
}

func firstDomainProofCommand(caddy config.Caddy, host string) string {
	data, external := caddyDataVolume(caddy)
	if !external {
		data = "shuttle-edge_" + data
	}
	return fmt.Sprintf("set -eu\nprove_edge() {\npython3 - \"$1\" %s %s %s %s %s %s <<'SHUTTLE_EMPTY_EDGE'\n%sSHUTTLE_EMPTY_EDGE\n}\n",
		shell.Escape(data), shell.Escape(caddyfileContent(caddy.Email)), shell.Escape(caddy.SecretEnv[firstDomainCloudflareToken]),
		shell.Escape(host), shell.Escape(firstDomainRoute(host, "SHUTTLE_HEALTH_MARKER", len(caddy.SecretEnv) != 0)), shell.Escape(caddyImage(caddy)), firstDomainProofSource)
}

func firstDomainApplyCommand(caddy config.Caddy, proof, host, marker, version string) string {
	image := caddyImage(caddy)
	stack := setupCaddyStack(image, caddy)
	stack = strings.Replace(stack, "  caddy:\n", "  caddy:\n    labels:\n      dev.shuttle.edge-generation: "+marker+"\n", 1)
	return proof + fmt.Sprintf("image=%s\nowner_restore_image=$image\nhost=%s\nmarker=%s\nhealth_path=%s\nold_version=%s\ndns_challenge=%t\nexpected_hardening=%s\n",
		shell.Escape(image), shell.Escape(host), shell.Escape(marker), shell.Escape(firstDomainPath), shell.Escape(version),
		len(caddy.SecretEnv) != 0, shell.Escape("10001:10001|"+image+`|true|["ALL"]|["CAP_NET_BIND_SERVICE"]`)) +
		firstDomainPrepareSource + caddyOwnerSnapshotSource + firstDomainTrapSource +
		fmt.Sprintf(`printf '%%s' %s > "$work/Caddyfile"
printf '%%s' %s > "$work/entrypoint"
printf '%%s' %s > "$work/volumes"
printf '%%s' %s > "$work/canonical-stack"
sed -e "s|/tmp/shuttle-Caddyfile|$work/Caddyfile|" -e "s|/tmp/shuttle-edge-entrypoint|$work/entrypoint|" "$work/canonical-stack" > "$work/stack"
printf '%%s' %s > "$work/route"
`, shell.Escape(caddyfileContent(caddy.Email)), shell.Escape(caddyEntrypointScript(caddy)),
			shell.Escape(caddyVolumePreparationWithOwnerSnapshot(caddy)), shell.Escape(stack),
			shell.Escape(firstDomainRoute(host, marker, len(caddy.SecretEnv) != 0))) + firstDomainApplySource
}

// Compare both the mounted file and the configuration actually running in Caddy.
// A loaded API route can differ from the files on disk.
const firstDomainProofSource = `import json
import pathlib
import re
import stat
import subprocess
import sys

mode, data_volume, default_caddyfile, secret, host, expected_route, candidate_image = sys.argv[1:]
service_name = "shuttle-edge_caddy"
routes = pathlib.Path("/opt/shuttle/caddy/conf.d")
config_dir = pathlib.Path("/etc/shuttle")

def check(condition, reason):
    if not condition:
        raise ValueError(reason)

def run(*args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True)
    return result.stdout

def docker(*args):
    return run("docker", *args)

def inspect(kind, name):
    return json.loads(docker(kind, "inspect", name))[0]

def managed_path(path, kind):
    info = path.lstat()
    check(kind(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
          "unexpected ownership, permissions or type for " + str(path))

def main():
    for path in (routes, routes.parent, routes.parent.parent, config_dir, config_dir / "setup.d"):
        managed_path(path, stat.S_ISDIR)
    for name in ("Caddyfile", "caddy-stack.yml", "setup.d/50-caddy-direct"):
        managed_path(config_dir / name, stat.S_ISREG)
    check((config_dir / "Caddyfile").read_text() == default_caddyfile, "the host Caddyfile differs from the Shuttle default")
    files = list(routes.iterdir())
    marker = ""
    route = routes / "10-shuttle-edge-health.caddy"
    if route in files and mode == "read":
        managed_path(route, stat.S_ISREG)
        body = route.read_text()
        matched = re.search(r"shuttle-edge-[0-9a-f]{32}", body)
        check(matched is not None, "the installed health route has no known generation")
        marker = matched[0]
        check(body == expected_route.replace("SHUTTLE_HEALTH_MARKER", marker), "the installed health route differs from the requested first domain")
        check("      dev.shuttle.edge-generation: " + marker in (config_dir / "caddy-stack.yml").read_text().splitlines(),
              "the health route has no committed stack generation")
        files.remove(route)
    if files:
        placeholder = routes / "00-empty.caddy"
        check(files == [placeholder], "the Caddy import directory contains route or custom files")
        managed_path(placeholder, stat.S_ISREG)
        check(placeholder.read_bytes() == b"# Shuttle application routes are written by the signed root helper.\n",
              "the Caddy import placeholder differs from the Shuttle default")

    swarm = json.loads(docker("info", "--format", "{{json .Swarm}}"))
    check(swarm["LocalNodeState"] == "active" and swarm["ControlAvailable"] is True and swarm["Nodes"] == 1,
          "expected one active Swarm manager")
    check(docker("service", "ls", "--format", "{{.Name}}").splitlines() == [service_name.encode()],
          "Swarm services other than the shared edge are present, or the edge is missing")
    service = inspect("service", service_name)
    spec = service["Spec"]
    check(spec["Labels"]["com.docker.stack.namespace"] == "shuttle-edge" and spec["Mode"]["Replicated"]["Replicas"] == 1,
          "expected one replica in the managed Shuttle edge stack")
    check((service.get("UpdateStatus") or {}).get("State", "") in ("", "completed", "rollback_completed"),
          "the managed edge has a Swarm update in progress")
    check(docker("service", "ls", "--format", "{{.Replicas}}").strip() == b"1/1", "the managed edge replica is not ready")
    ports = {(p["TargetPort"], p["PublishedPort"], p["Protocol"], p["PublishMode"]) for p in service["Endpoint"]["Ports"]}
    check(ports == {(80,80,"tcp","host"), (443,443,"tcp","host"), (443,443,"udp","host")},
          "the edge does not publish the Shuttle HTTP and HTTPS host ports")
    container_spec = spec["TaskTemplate"]["ContainerSpec"]
    check(not container_spec.get("Env"), "the edge has custom environment variables")
    secret_targets = [(item["File"]["Name"], item["SecretName"]) for item in container_spec.get("Secrets", [])]
    config_targets = {item["File"]["Name"]: item["ConfigName"] for item in (container_spec.get("Configs") or [])}
    check(config_targets.pop("/etc/caddy/Caddyfile", "").startswith("shuttle_caddyfile_"),
          "the incumbent has custom or missing Caddy configuration mounts")
    if marker and secret:
        check(secret_targets == [(secret, secret)] and list(config_targets) == ["/etc/caddy/shuttle-edge-entrypoint"] and
              config_targets["/etc/caddy/shuttle-edge-entrypoint"].startswith("shuttle_edge_entrypoint_"),
              "the first-domain DNS-01 secret or entrypoint differs from the requested configuration")
    else:
        check(not secret_targets and not config_targets, "the incumbent has custom secrets or configuration mounts")
    mounts = {(m["Type"], m.get("Source", ""), m["Target"], m.get("ReadOnly", False)) for m in container_spec["Mounts"]}
    config_volume = "shuttle-edge_shuttle_caddy_config"
    expected_mounts = {
        ("bind", str(routes), "/etc/caddy/conf.d", True),
        ("volume", data_volume, "/data", False),
        ("volume", config_volume, "/config", False),
    }
    check(mounts - {("tmpfs", "", "/tmp", False)} == expected_mounts,
          "the edge service does not declare the expected Caddy import, certificate and configuration storage")
    network = inspect("network", "caddy_network")
    check(network["Driver"] == "overlay" and [n["Target"] for n in spec["TaskTemplate"]["Networks"]] == [network["Id"]],
          "the incumbent is not using the shared Caddy overlay")
    for volume in (data_volume, config_volume):
        check(inspect("volume", volume)["Name"] == volume, "a retained Caddy volume is missing")
    if secret:
        check(inspect("secret", secret)["Spec"]["Name"] == secret, "the configured DNS-01 Swarm secret is missing")

    edge_containers = []
    for identifier in docker("ps", "-q").decode().splitlines():
        task = inspect("container", identifier)
        labels = task["Config"].get("Labels") or {}
        if labels.get("com.docker.swarm.service.name") == service_name and labels.get("com.docker.swarm.service.id") == service["ID"]:
            edge_containers.append(task)
        else:
            check(task["Name"] == "/shuttle-registry" and labels.get("dev.shuttle.owner") == "system" and
                  task["HostConfig"]["PortBindings"] == {"5000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "5000"}]},
                  "another running container prevents proving an empty edge")
    check(len(edge_containers) == 1, "expected exactly one running local edge task")
    container = edge_containers[0]
    check(container["State"]["Running"] and container["State"].get("Health", {}).get("Status") == "healthy",
          "the existing edge task is not healthy")
    targets = {m[2] for m in expected_mounts}
    live_mounts = {(m["Type"], m["Name"] if m["Type"] == "volume" else m["Source"], m["Destination"], not m["RW"])
                   for m in container["Mounts"] if m["Destination"] in targets}
    check(live_mounts == expected_mounts, "the running edge task uses different Caddy storage than the service spec")
    identifier = container["Id"]
    check(docker("exec", identifier, "cat", "/etc/caddy/Caddyfile").decode() == default_caddyfile,
          "the running Caddyfile differs from the Shuttle default")
    adapted = json.loads(docker("exec", identifier, "caddy", "adapt", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"))
    running = json.loads(docker("exec", identifier, "wget", "-qO-", "http://127.0.0.1:2019/config/"))
    check(adapted == running, "Caddy has active configuration beyond the verified Caddyfile")
    if marker:
        check(container_spec["Image"] == candidate_image and
              container["Config"]["Labels"].get("dev.shuttle.edge-generation") == marker,
              "the running edge does not match the commissioned image and generation")
        body = run("curl", "--noproxy", "*", "-fsS", "--max-time", "5", "--resolve", host + ":443:127.0.0.1",
                   "https://" + host + "/.well-known/shuttle-edge-health")
        check(body == marker.encode(), "the installed route does not return the expected origin HTTPS marker")
        print("commissioned:" + marker)
        return
    code = run("curl", "--noproxy", "*", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3", "http://127.0.0.1/")
    check(code == b"404", "the managed edge did not answer with the default HTTP 404")
    print(service["Version"]["Index"])

try:
    main()
except ValueError as exc:
    if type(exc) is ValueError:
        sys.exit("empty edge proof failed: " + str(exc))
    sys.exit("empty edge proof could not decode Docker or Caddy state")
except (KeyError, OSError, subprocess.SubprocessError, TypeError):
    sys.exit("empty edge proof could not verify the installed Shuttle, Docker or Caddy state")
`

const firstDomainPrepareSource = `umask 077
exec 8<>/run/shuttle-root.lock
flock -w 10 8 || { echo 'a Shuttle operation holds the host lock' >&2; exit 1; }
python3 - <<'SHUTTLE_IDLE'
import json
import pathlib
import sys

root = pathlib.Path("/var/lib/shuttle/operations")
if not root.is_dir():
    sys.exit("the Shuttle operation journal is missing")
for path in root.glob("*.json"):
    record = json.loads(path.read_text())
    if record.get("schema") != "shuttle.operation/v1" or not record.get("state"):
        sys.exit("cannot verify the Shuttle operation journal")
    if record["state"] in ("active", "recovery_required") or record.get("recovery_required"):
        sys.exit("a Shuttle operation is active or awaiting recovery")
SHUTTLE_IDLE
exec 7<>/run/shuttle-shared.lock
flock -w 10 7 || { echo 'a Shuttle operation holds the shared resources lock' >&2; exit 1; }
current_version=$(prove_edge empty)
[ "$current_version" = "$old_version" ] || { echo 'the shared edge changed after preflight' >&2; exit 1; }
old_service_spec=$(docker service inspect shuttle-edge_caddy --format '{{json .Spec}}')
work=$(mktemp -d /etc/shuttle/.first-domain.XXXXXX)
`

const firstDomainTrapSource = `route_path=/opt/shuttle/caddy/conf.d/10-shuttle-edge-health.caddy
route_installed=0
deploy_attempted=0
commit_confirmed=0
temporary_route=''
finish_first_domain() {
  result=$?
  trap '' HUP INT TERM
  set +e
  if [ "$commit_confirmed" -eq 1 ] && [ ! -e "$work/canonical-stack" ]; then edge_converged=1; fi
  if [ "$edge_converged" -ne 1 ]; then
    if [ "$route_installed" -eq 1 ] || { [ -n "$temporary_route" ] && [ "$temporary_route" -ef "$route_path" ]; }; then
      if ! rm -f -- "$route_path"; then
        echo 'CRITICAL: could not remove the first-domain route during rollback' >&2
        result=1
      fi
    fi
    [ -z "$temporary_route" ] || rm -f -- "$temporary_route"
    if [ -s "$owner_file" ] && restore_caddy_volume_owners; then ownership_restored=1; fi
    if [ "$deploy_attempted" -eq 1 ]; then
      current_spec=$(docker service inspect shuttle-edge_caddy --format '{{json .Spec}}' 2>/dev/null)
      status=$(docker service inspect shuttle-edge_caddy --format '{{if .UpdateStatus}}{{.UpdateStatus.State}}{{end}}' 2>/dev/null)
      if [ "$current_spec" != "$old_service_spec" ] && [ "$status" != rollback_started ]; then
        docker service rollback --detach shuttle-edge_caddy >/dev/null 2>&1
      fi
      deadline=$(($(date +%s) + 150))
      recovered=0
      while [ "$(date +%s)" -lt "$deadline" ]; do
        current_spec=$(docker service inspect shuttle-edge_caddy --format '{{json .Spec}}' 2>/dev/null)
        if [ "$current_spec" = "$old_service_spec" ] && prove_edge empty >/dev/null 2>&1; then
          recovered=1
          break
        fi
        sleep 1
      done
      if [ "$recovered" -eq 1 ]; then
        echo 'rollback restored the original shared edge and its HTTP 404' >&2
      else
        echo 'CRITICAL: first-domain rollback could not verify the original shared edge; inspect docker service ps shuttle-edge_caddy' >&2
        result=1
      fi
    fi
  fi
  finish_caddy_owner_record
  rm -rf -- "$work"
  exit "$result"
}
trap finish_first_domain EXIT
trap 'exit 1' HUP INT TERM
trap '' PIPE
`

const firstDomainApplySource = `if ! docker image inspect "$image" >/dev/null 2>&1; then
  timeout 110 docker pull "$image" >/dev/null
fi
if [ "$dns_challenge" = true ]; then
  modules=$(timeout 15 docker run --rm --network none --read-only --user 10001:10001 --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges=true --entrypoint /usr/bin/caddy "$image" list-modules)
  if ! printf '%s\n' "$modules" | grep -Fxq dns.providers.cloudflare; then
    echo 'the selected Caddy image does not include dns.providers.cloudflare' >&2
    exit 1
  fi
fi
current_version=$(prove_edge empty)
[ "$current_version" = "$old_version" ] || { echo 'the shared edge changed before staging' >&2; exit 1; }
sh "$work/volumes"
current_version=$(prove_edge empty)
[ "$current_version" = "$old_version" ] || { echo 'the shared edge changed before installing the first route' >&2; exit 1; }
temporary_route=$(mktemp /opt/shuttle/caddy/conf.d/.first-domain.XXXXXX)
install -m 0444 "$work/route" "$temporary_route"
ln -- "$temporary_route" "$route_path"
route_installed=1
rm -f -- "$temporary_route"
temporary_route=''
deploy_attempted=1
docker stack deploy --detach -c "$work/stack" shuttle-edge >/dev/null
deadline=$(($(date +%s) + 180))
ready=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  status=$(docker service inspect shuttle-edge_caddy --format '{{if .UpdateStatus}}{{.UpdateStatus.State}}{{end}}' 2>/dev/null)
  case "$status" in
    paused|rollback_started|rollback_completed|rollback_paused)
      echo "the first-domain Swarm update entered $status" >&2
      exit 1
      ;;
  esac
  running=$(docker ps -q --filter label=com.docker.swarm.service.name=shuttle-edge_caddy)
  if [ "$status" = completed ] && [ "$(printf '%s\n' "$running" | wc -l)" = 1 ] && [ -n "$running" ]; then
    hardening=$(docker inspect --format '{{.Config.User}}|{{.Config.Image}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.CapAdd}}' "$running" | sed 's/"NET_BIND_SERVICE"/"CAP_NET_BIND_SERVICE"/g')
    if [ "$hardening" = "$expected_hardening" ] &&
      [ "$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$running")" = healthy ] &&
      code=$(curl --noproxy '*' -sS -o "$work/origin-body" -w '%{http_code}' --max-time 5 --resolve "$host:443:127.0.0.1" "https://$host$health_path" 2>/dev/null) &&
      [ "$code" = 200 ] && printf '%s' "$marker" | cmp -s "$work/origin-body" -; then
      ready=1
      break
    fi
  fi
  sleep 1
done
[ "$ready" -eq 1 ] || { echo 'the new edge did not become healthy and serve its marker over trusted origin HTTPS' >&2; exit 1; }
printf '%s-ready\n' "$marker"
if ! timeout 115 sh -c 'IFS= read -r decision && [ "$decision" = "$1" ]' sh "$marker"; then
  echo 'trusted external HTTPS was not confirmed by the workstation' >&2
  exit 1
fi
commit_confirmed=1
mv -f -- "$work/canonical-stack" /etc/shuttle/caddy-stack.yml
edge_converged=1
printf '%s-committed\n' "$marker"
`
