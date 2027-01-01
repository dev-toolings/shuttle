package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/ssh"
)

func TestSwarmVolumeNamespacePreflight(t *testing.T) {
	for _, tc := range []struct{ title, service, volume, want string }{
		{"build", "build: .", "{external: true, name: legacy_data}", "volume legacy_data is outside application namespace"},
		{"image only", "image: registry.invalid/demo@sha256:" + strings.Repeat("a", 64), "{external: true}", "volume data is outside application namespace"},
		{"legacy", "build: .", "{external: {name: other_data}}", "volume other_data is outside application namespace"},
		{"reserved", "build: .", "{name: shuttle-edge_shuttle_caddy_data}", "reserved for the shared edge"},
		{"owned", "build: .", "{name: demo_data, external: true}", ""},
		{"implicit", "build: .", "{}", ""},
	} {
		t.Run(tc.title, func(t *testing.T) {
			dir := t.TempDir()
			base, overlay := filepath.Join(dir, "compose.yml"), filepath.Join(dir, "override.yml")
			for file, body := range map[string]string{
				base:    "services:\n  web:\n    " + tc.service + "\n    volumes: [data:/data]\nvolumes:\n  data: {}\n",
				overlay: "volumes:\n  data: " + tc.volume + "\n",
			} {
				if err := os.WriteFile(file, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &config.Config{App: "demo", Deploy: config.Deploy{ComposeFiles: []string{base, overlay}}}
			cfg.Secrets.Backend = config.SecretsBackendHost
			_, err := checkDeployInputs(cfg)
			if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("preflight error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestComposeDryRunBuildLocation(t *testing.T) {
	cfg := composeTestConfig(t)
	cfg.Secrets.Items = nil
	dir := t.TempDir()
	cfg.Deploy.EnvFile = filepath.Join(dir, "absent")
	cfg.Deploy.ComposeFiles = []string{filepath.Join(dir, "compose.yml")}
	for name, body := range map[string]string{
		"compose.yml": "services:\n  web:\n    build: " + dir + "\n    ports: [\"80:80\"]\n    healthcheck: {test: [CMD, true]}\n",
		"ssh-keygen":  "#!/bin/sh\necho 'host ED25519 " + (composeHost{cfg: cfg}).cfgHostKey() + "'\n",
		"git":         "#!/bin/sh\nif [ \"$1\" = rev-parse ]; then echo abc123; fi\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	oldConnector, oldRunner := composeHostConnector, composeRemoteRunner
	t.Cleanup(func() { composeHostConnector, composeRemoteRunner = oldConnector, oldRunner })
	composeRemoteRunner = func(_ *ssh.Client, _ string) ssh.Result { return ssh.Result{} }
	for _, tc := range []struct {
		title      string
		host, skip bool
		want       string
	}{
		{"auto remote", true, false, "build on the host"},
		{"auto local", false, false, "build on this machine"},
		{"remote reuse", true, true, "reuse images on the host"},
		{"local reuse", false, true, "reuse local images"},
	} {
		t.Run(tc.title, func(t *testing.T) {
			platform := localPlatform()
			if tc.host {
				if platform == "linux/amd64" {
					platform = "linux/arm64"
				} else {
					platform = "linux/amd64"
				}
			}
			composeHostConnector = func(c *config.Config) (composeHost, error) {
				return composeHost{cfg: c, home: dir, platform: platform, address: "example.test"}, nil
			}
			var err error
			out := captureStdout(t, func() { err = deployCompose(cfg, tc.skip, true, nil) })
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, "[dry-run] Would "+tc.want) || strings.Contains(out, "docker load  (streamed)") == tc.host || strings.Contains(out, "stream the images over SSH") == tc.host {
				t.Errorf("wrong build or transfer plan for %s", tc.title)
			}
		})
	}
}

func TestSwarmAvailabilityEvidence(t *testing.T) {
	for _, healthy := range []bool{false, true} {
		t.Run(map[bool]string{true: "continuous", false: "initial outage"}[healthy], func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 1 && !healthy {
					w.WriteHeader(http.StatusBadGateway)
				}
			}))
			defer server.Close()
			cfg := &config.Config{Deploy: config.Deploy{AvailabilityURL: server.URL, PromotionSLOSeconds: 30}}
			var probe *availabilityProbe
			if newAvailabilityProbe(server.URL, 250, false).CheckNow() == nil {
				probe = startAvailabilityProbe(server.URL, 250, false)
			}
			var err error
			var stdout string
			stderr := captureStderr(t, func() {
				stdout = captureStdout(t, func() { err = finishSwarmAvailability(cfg, config.PromotionModeLegacy, probe, nil) })
			})
			out := stderr + stdout
			if err != nil || requests.Load() < 2 || strings.Contains(out, "Zero-downtime verified") != healthy || strings.Contains(out, "continuity was not measured") == healthy {
				t.Fatalf("err=%v, output=%s", err, out)
			}
		})
	}
}
