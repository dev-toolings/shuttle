package config

import (
	"encoding/json"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBayPolicyJSONYAMLAndLegacyDev(t *testing.T) {
	raw := validConfig + `
bay:
  domain: example.test
  tls: tunnel
  max_previews: 2
  ttl: 3h
  cpu_millis: 300
  memory_mib: 192
  builder: isolated
  build_user: baybuild
  probe_ssh: external
  relay_image: relay@sha256:` + strings.Repeat("a", 64) + `
  identity_repo: project
  repositories: {project: /srv/project}
  profiles: {api: [api]}
  components:
    api: {repo: project, dockerfile: Dockerfile, port: 8080, health_path: /health, healthcheck: [probe], cpu_millis: 200, memory_mib: 128}
`
	var generic map[string]any
	if e := yaml.Unmarshal([]byte(raw), &generic); e != nil {
		t.Fatal(e)
	}
	j, e := json.Marshal(generic)
	if e != nil {
		t.Fatal(e)
	}
	for ext, body := range map[string]string{"yaml": raw, "json": string(j)} {
		f := filepath.Join(t.TempDir(), "config."+ext)
		os.WriteFile(f, []byte(body), 0600)
		c, e := Load(f, "")
		if e != nil || c.Bay == nil {
			t.Fatalf("%s load: %v", ext, e)
		}
		normalized, e := json.Marshal(c)
		if e != nil {
			t.Fatal(e)
		}
		os.WriteFile(f, normalized, 0600)
		if _, e = Load(f, ""); e != nil {
			t.Fatalf("round trip: %v", e)
		}
	}
	for _, bad := range []string{raw + "dev: {}\n", strings.Replace(raw, "cpu_millis: 300", "cpu_mills: 300", 1), strings.Replace(raw, "api: [api]", "api: [web]", 1)} {
		f := filepath.Join(t.TempDir(), "policy.yaml")
		os.WriteFile(f, []byte(bad), 0600)
		if _, e := Load(f, ""); e == nil {
			t.Fatal("accepted invalid Bay config")
		}
	}
}
