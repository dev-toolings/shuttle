package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fleetBase = `{
  "version": 2,
  "app": "demo",
  "domain": "demo.example.com",
  "server": {"host": "203.0.113.10", "user": "deploy", "port": 22},
  "deploy": {"strategy": "swarm", "total_slo_seconds": 30, "retain": 2, "swarm": {"mode": "single-node"}},
  "services": {"web": {"port": 3000, "healthcheck": {"path": "/health"}}},
  "setup": {"slo_seconds": 600},
  "retention": {"registry_cache": "5GB", "postgres_backups": 7, "min_free_percent": 20},
  "readiness": {"preset": "node-api", "healthcheck_path": "/health"}
}`

func TestServiceSecretsNormalizeAndOptionalEnvFile(t *testing.T) {
	body := strings.Replace(fleetBase, `"services": {"web": {"port": 3000, "healthcheck": {"path": "/health"}}},`,
		`"services": {"web": {"port": 3000, "healthcheck": {"path": "/health"}, "secrets": ["SIGNING_KEY", "OPTIONAL_TOKEN"]}},
		 "secrets": {"backend": "host", "host": {"env_file": "/opt/demo/.env"}, "items": {
		   "SIGNING_KEY": {"expose": "env_file", "services": []},
		   "OPTIONAL_TOKEN": {"optional": true, "expose": "file", "services": []}
		 }},`, 1)
	cfg := loadFleet(t, body)
	if cfg.Secrets.Items["SIGNING_KEY"].Services[0] != "web" || !cfg.Secrets.Items["OPTIONAL_TOKEN"].Optional {
		t.Fatalf("binding = %#v", cfg.Secrets.Items)
	}
	if len(cfg.SecretAuditLines()) != 1 || !cfg.UsesEnvFileSecrets() || !cfg.UsesOptionalSecrets() {
		t.Fatalf("audit = %#v", cfg.SecretAuditLines())
	}
}

func TestCollidingAppNamesAreRefused(t *testing.T) {
	dir := t.TempDir()
	write := func(name, domain string) {
		body := strings.Replace(fleetBase, "demo.example.com", domain, 1)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("config.json", "demo.example.com")
	write("config.preview.json", "preview.example.com")
	if _, err := Load(filepath.Join(dir, "config.json"), ""); err == nil || !strings.Contains(err.Error(), "replaces the other stack") {
		t.Fatalf("expected a collision, got %v", err)
	}
}

func TestReadyPathAndPreDeploy(t *testing.T) {
	body := strings.Replace(fleetBase, `"healthcheck_path": "/health"`, `"healthcheck_path": "/health", "ready_path": "/ready"`, 1)
	body = strings.Replace(body, `"strategy": "swarm"`, `"strategy": "swarm", "pre_deploy": {"service": "web", "command": ["php", "bin/console", "doctrine:migrations:migrate", "--no-interaction"]}`, 1)
	cfg := loadFleet(t, body)
	if cfg.Readiness.ReadyPath != "/ready" || cfg.Deploy.PreDeploy == nil || cfg.Deploy.PreDeploy.TimeoutSeconds != 120 {
		t.Fatalf("ready=%q pre=%#v", cfg.Readiness.ReadyPath, cfg.Deploy.PreDeploy)
	}
}

func loadFleet(t *testing.T, body string) *Config {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
