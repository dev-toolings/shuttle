package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
)

func TestFirstDomainFlagsRequireExplicitHostnameAndPermission(t *testing.T) {
	options := setupOptions{adopt: true, dryRun: true, firstDomain: "health.example.test"}
	if err := validateFirstDomainOptions(options); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"", "*.example.test", "127.0.0.1", "localhost", "https://health.example.test",
		"health.example.test:443", "health.example.test/", strings.Repeat("a", 64) + ".test"} {
		options.firstDomain = host
		if err := validateFirstDomainOptions(options); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
	options.firstDomain = "health.example.test"
	options.cutoverEdge = true
	if err := validateFirstDomainOptions(options); err == nil {
		t.Fatal("commissioning accepted an incumbent cutover")
	}
	options.cutoverEdge, options.dryRun = false, false
	if err := validateFirstDomainOptions(options); err == nil {
		t.Fatal("commissioning accepted an unconfirmed mutation")
	}
}

func TestFirstDomainProbeRequiresTrustedHTTPSStatusAndExactGeneration(t *testing.T) {
	const marker = "shuttle-edge-unique"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cache-Control") != "no-cache" {
			t.Error("health probe omitted the cache bypass")
		}
		switch r.URL.Path {
		case "/wrong":
			fmt.Fprint(w, marker+"\n")
		case "/redirect":
			http.Redirect(w, r, "/good", http.StatusFound)
		case "/bad-status":
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, marker)
		default:
			fmt.Fprint(w, marker)
		}
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err := probeFirstDomainHTTPS(context.Background(), client, server.URL+"/good", marker); err != nil {
		t.Fatal(err)
	}
	if err := probeFirstDomainHTTPS(context.Background(), http.DefaultClient, server.URL+"/good", marker); err == nil {
		t.Error("accepted a TLS certificate missing from the client's trust store")
	}
	for _, path := range []string{"/wrong", "/redirect", "/bad-status"} {
		if err := probeFirstDomainHTTPS(context.Background(), client, server.URL+path, marker); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
}

func TestFirstDomainProgramGuardsBeforeWritingAndWaitsForExternalProof(t *testing.T) {
	const host = "health.example.test"
	const marker = "shuttle-edge-0123456789abcdef0123456789abcdef"
	caddy := config.Caddy{
		Image:     "registry.example.test/ops/caddy-cloudflare@sha256:" + strings.Repeat("d", 64),
		SecretEnv: map[string]string{firstDomainCloudflareToken: "dns_secret_reference"},
	}
	proof := firstDomainProofCommand(caddy, host)
	program := firstDomainApplyCommand(caddy, proof, host, marker, "42")
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(program)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("invalid commissioning shell: %v\n%s", err, out)
	}
	ordered := []string{
		"flock -w 10 8",
		"flock -w 10 7",
		"trap finish_first_domain EXIT",
		`sh "$work/volumes"`,
		"the shared edge changed before installing the first route",
		`ln -- "$temporary_route" "$route_path"`,
		`docker stack deploy --detach -c "$work/stack"`,
		"origin-body",
		`printf '%s-ready\n' "$marker"`,
		"trusted external HTTPS was not confirmed",
		`mv -f -- "$work/canonical-stack"`,
		`printf '%s-committed\n' "$marker"`,
	}
	rest := program
	for _, clause := range ordered {
		_, after, found := strings.Cut(rest, clause)
		if !found {
			t.Fatalf("missing or misplaced commissioning clause %q", clause)
		}
		rest = after
	}
	for _, clause := range []string{
		"--cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges=true --entrypoint /usr/bin/caddy",
		"dns cloudflare {env.CLOUDFLARE_API_TOKEN}",
		"/etc/caddy/shuttle-edge-entrypoint, validate",
		"dev.shuttle.edge-generation: " + marker,
		"rollback restored the original shared edge",
	} {
		if !strings.Contains(program, clause) {
			t.Errorf("missing %q", clause)
		}
	}
	if strings.Contains(program, "stack deploy --detach --prune") || strings.Contains(program, "--insecure") {
		t.Error("commissioning may neither prune unrelated services nor bypass TLS verification")
	}
}

func TestFirstDomainEmptyProofRefusesApplicationRoutesAndLiveOverrides(t *testing.T) {
	root := t.TempDir()
	opt := filepath.Join(root, "opt")
	etc := filepath.Join(root, "etc")
	routes := filepath.Join(opt, "caddy", "conf.d")
	cfg := config.Caddy{}
	for _, dir := range []string{routes, filepath.Join(etc, "setup.d")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, contents string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(name, []byte(contents), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(etc, "Caddyfile"), caddyfileContent(cfg.Email), 0o444)
	write(filepath.Join(etc, "caddy-stack.yml"), "", 0o644)
	write(filepath.Join(etc, "setup.d", "50-caddy-direct"), "", 0o644)
	write(filepath.Join(routes, "00-empty.caddy"), "# Shuttle application routes are written by the signed root helper.\n", 0o644)
	write(filepath.Join(root, "curl"), "#!/bin/sh\nprintf 404\n", 0o755)
	write(filepath.Join(root, "docker"), firstDomainDockerFixture, 0o755)
	proof := strings.NewReplacer(
		"/opt/shuttle", opt, "/etc/shuttle", etc,
		"st_uid == 0", "st_uid == "+strconv.Itoa(os.Geteuid()),
	).Replace(firstDomainProofCommand(cfg, "health.example.test"))
	run := func(portableFixture string) (string, error) {
		cmd := exec.Command("sh", "-c", proof+"prove_edge read\n")
		cmd.Env = append(os.Environ(), "PATH="+root+":"+os.Getenv("PATH"), "FIXTURE_ROOT="+root, "FIXTURE_SCENARIO="+portableFixture)
		output, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(output)), err
	}
	if output, err := run(""); err != nil || output != "42" {
		t.Fatalf("managed empty edge refused: %v, %s", err, output)
	}
	for scenario, rejection := range map[string]string{
		"active-service":   "Swarm services other than the shared edge",
		"loaded-override":  "active configuration beyond the verified Caddyfile",
		"different-volume": "the running edge task uses different Caddy storage",
	} {
		if output, err := run(scenario); err == nil || !strings.Contains(output, rejection) {
			t.Errorf("%s unexpectedly passed: %v, %s", scenario, err, output)
		}
	}
	for _, site := range []string{"*.example.test", ":443", "http://legacy.example.test"} {
		write(filepath.Join(routes, "50-extra.caddy"), site+" {\n respond 200\n}\n", 0o644)
		if output, err := run(""); err == nil || !strings.Contains(output, "Caddy import directory contains route or custom files") {
			t.Errorf("existing route %q unexpectedly passed: %v, %s", site, err, output)
		}
	}
}

const firstDomainDockerFixture = `#!/usr/bin/env python3
import json
import os
import pathlib
import sys
args = sys.argv[1:]
root = pathlib.Path(os.environ["FIXTURE_ROOT"])
scenario = os.environ["FIXTURE_SCENARIO"]
name = "shuttle-edge_caddy"
if args[0] == "info":
    result = {"LocalNodeState": "active", "ControlAvailable": True, "Nodes": 1}
elif args[:2] == ["service", "ls"]:
    if args[-1] == "{{.Replicas}}":
        print("1/1")
    elif scenario == "active-service":
        print(name + "\ndemo_web")
    else:
        print(name)
    sys.exit(0)
elif args[:2] == ["service", "inspect"]:
    ports = [dict(TargetPort=p, PublishedPort=p, PublishMode="host", Protocol=proto) for p, proto in [(80,"tcp"), (443,"tcp"), (443,"udp")]]
    mounts = [
        dict(Type="bind", Source=str(root / "opt/caddy/conf.d"), Target="/etc/caddy/conf.d", ReadOnly=True),
        dict(Type="volume", Source="shuttle-edge_shuttle_caddy_data", Target="/data"),
        dict(Type="volume", Source="shuttle-edge_shuttle_caddy_config", Target="/config"),
    ]
    spec = dict(Mounts=mounts, Configs=[dict(File=dict(Name="/etc/caddy/Caddyfile"), ConfigName="shuttle_caddyfile_default")])
    result = [dict(ID="edge-id", Version=dict(Index=42), Endpoint=dict(Ports=ports),
                   Spec=dict(Labels={"com.docker.stack.namespace":"shuttle-edge"}, Mode=dict(Replicated=dict(Replicas=1)),
                             TaskTemplate=dict(ContainerSpec=spec, Networks=[dict(Target="edge-net")])))]
elif args[:2] == ["network", "inspect"]:
    result = [dict(Id="edge-net", Driver="overlay")]
elif args[:2] == ["volume", "inspect"]:
    result = [dict(Name=args[-1])]
elif args[:2] == ["ps", "-q"]:
    print("task-id")
    sys.exit(0)
elif args[:2] == ["container", "inspect"]:
    labels = {"com.docker.swarm.service.name":name, "com.docker.swarm.service.id":"edge-id"}
    mounts = [
        dict(Type="bind", Source=str(root / "opt/caddy/conf.d"), Destination="/etc/caddy/conf.d", RW=False),
        dict(Type="volume", Name="wrong" if scenario == "different-volume" else "shuttle-edge_shuttle_caddy_data", Destination="/data", RW=True),
        dict(Type="volume", Name="shuttle-edge_shuttle_caddy_config", Destination="/config", RW=True),
    ]
    result = [dict(Id="task-id", Config=dict(Labels=labels), Mounts=mounts, State=dict(Running=True, Health=dict(Status="healthy")))]
elif args[:3] == ["exec", "task-id", "cat"]:
    sys.stdout.write((root / "etc/Caddyfile").read_text())
    sys.exit(0)
elif args[:3] in (["exec", "task-id", "caddy"], ["exec", "task-id", "wget"]):
    result = {"fixture": "default"}
    if args[2] == "wget" and scenario == "loaded-override":
        result["fixture"] = "different active route"
else:
    raise SystemExit(1)
print(json.dumps(result))
`
