package cli

import (
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
)

func TestPreDeployPassesServiceEnvironment(t *testing.T) {
	args, err := preDeployServiceCreateArgs(rootplan.PreDeployOperation{
		App:         "api-core",
		Image:       "127.0.0.1:5000/api-core@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Network:     "api-core_internal",
		Command:     []string{"php", "bin/console", "doctrine:migrations:migrate", "--no-interaction"},
		Environment: []string{"APP_ENV=prod", "CORE_STAGE=preprod"},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--env CORE_STAGE=preprod") || !strings.Contains(joined, "--env APP_ENV=prod") {
		t.Fatalf("environment was not passed: %s", joined)
	}
}

func TestPreDeployAttachesEveryServiceNetwork(t *testing.T) {
	args, err := preDeployServiceCreateArgs(rootplan.PreDeployOperation{
		App:      "api-core",
		Image:    "127.0.0.1:5000/api-core@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Network:  "caddy_network",
		Networks: []string{"caddy_network", "api-core_internal", "mercure-link"},
		Command:  []string{"php", "bin/console", "doctrine:migrations:migrate", "--no-interaction"},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"--network caddy_network", "--network api-core_internal", "--network mercure-link"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %s", want, joined)
		}
	}
}

// Compose also writes a service's networks as a map, which is the only way to
// give it aliases. That form used to fail the parse of the whole compose file.
func TestComposeServiceNetworksAcceptTheMapFormWithAliases(t *testing.T) {
	parsed := parseComposeString(t, "services:\n  redis:\n    image: redis\n    networks:\n      caddy_network:\n        aliases: [redis, cache]\n      default: {}\nnetworks:\n  caddy_network:\n    external: true\n    name: caddy_network\n")
	got := strings.Join(preDeployNetworks("shared", "redis", parsed), " ")
	if got != "caddy_network shared_default" {
		t.Fatalf("map-form networks resolved to %q", got)
	}
}

func TestPreDeployServiceCreateUsesAOneShotJob(t *testing.T) {
	args, err := preDeployServiceCreateArgs(rootplan.PreDeployOperation{
		App:     "api-core",
		Image:   "127.0.0.1:5000/api-core@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Network: "api-core_default",
		Command: []string{"php", "bin/console", "doctrine:migrations:migrate", "--no-interaction"},
		SecretSources: []string{
			"api-core_app_secret_v0123456789ab:APP_SECRET",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"service create", "--mode replicated-job", "--restart-condition none", "--network api-core_default", "--secret source=api-core_app_secret_v0123456789ab,target=APP_SECRET", "doctrine:migrations:migrate"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %s", want, joined)
		}
	}
	if strings.Contains(joined, " run ") {
		t.Fatalf("docker run cannot mount a swarm secret: %s", joined)
	}
}
