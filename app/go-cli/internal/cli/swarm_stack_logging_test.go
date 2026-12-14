package cli

import (
	"reflect"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"gopkg.in/yaml.v3"
)

// securedLogging renders a one-service stack through the Swarm path and
// returns the logging block the stack sends to Docker.
func securedLogging(t *testing.T, logging string) (any, error) {
	t.Helper()
	cf := parseComposeString(t, `
services:
  web:
    healthcheck: {test: ["CMD", "true"]}
`+logging)
	cfg := &config.Config{
		Version: 2, App: "demo", Domain: "demo.example.com",
		Deploy:   config.Deploy{PrimaryService: "web"},
		Services: map[string]config.Service{"web": {Port: 3000}},
	}
	images := map[string]string{"web": "registry.invalid/demo@sha256:" + strings.Repeat("a", 64)}
	generated, err := generateSwarmStackWithSecrets(cf, cfg, images, secretManifest{})
	if err != nil {
		t.Fatal(err)
	}
	secured, err := secureStack(generated, cfg, "3000")
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(secured), &root); err != nil {
		t.Fatal(err)
	}
	return generatedService(t, root, "web")["logging"], nil
}

// The stack's own logging block used to be replaced by 10m x 3: an API
// writing ~5 MB/h kept under 3 h of logs, and an incident of the day before
// could not be read.
func TestSwarmStackKeepsDeclaredLogRotation(t *testing.T) {
	got, err := securedLogging(t, `
    logging:
      driver: json-file
      options: {max-size: 100m, max-file: 10, compress: true}
`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"driver": "json-file", "options": map[string]any{"max-size": "100m", "max-file": "10", "compress": "true"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("logging = %#v, want %#v", got, want)
	}
}

func TestSwarmStackDefaultsLogRotation(t *testing.T) {
	got, err := securedLogging(t, "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"driver": "json-file", "options": map[string]any{"max-size": "10m", "max-file": "3"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("logging = %#v, want %#v", got, want)
	}
}

func TestSwarmStackRefusesUncappedLogging(t *testing.T) {
	for name, logging := range map[string]string{
		"other driver":  "    logging: {driver: syslog}\n",
		"other option":  "    logging: {options: {mode: non-blocking}}\n",
		"over 2g":       "    logging: {options: {max-size: 1g, max-file: 3}}\n",
		"unitless size": "    logging: {options: {max-size: \"100\"}}\n",
		"zero files":    "    logging: {options: {max-file: 0}}\n",
	} {
		if _, err := securedLogging(t, logging); err == nil || !strings.Contains(err.Error(), "logging") {
			t.Errorf("%s: want a logging error, got %v", name, err)
		}
	}
}
