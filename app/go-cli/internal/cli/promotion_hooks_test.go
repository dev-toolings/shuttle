package cli

import (
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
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

// A pre-deploy on a service Shuttle does not build used to fail with "no pushed
// image digest" although the compose file pins its image.
func TestPreDeployUsesThePinnedImageOfAServiceThatIsNotBuilt(t *testing.T) {
	const pinned = "services:\n  redis:\n    image: redis:7-alpine@sha256:57e4255cc971b1c8d6f8a6ca283ac01bc3ecdd914273ef6bfaede87aaecd6541\n"
	cfg := &config.Config{App: "shared", Deploy: config.Deploy{PreDeploy: &config.PreDeploy{Service: "redis", Command: []string{"true"}}}}
	// No signing key: the hook stops at Sign, after the image was chosen.
	err := runPreDeployHook(cfg, nil, trustedHostIdentity{}, nil, "", map[string]string{}, secretManifest{}, parseComposeString(t, pinned))
	if err == nil || strings.Contains(err.Error(), "no pushed image digest") {
		t.Fatalf("the pinned compose image was not used: %v", err)
	}
	err = runPreDeployHook(cfg, nil, trustedHostIdentity{}, nil, "", map[string]string{}, secretManifest{}, parseComposeString(t, "services:\n  redis:\n    image: redis:7-alpine\n"))
	if err == nil || !strings.Contains(err.Error(), "no pushed image digest") {
		t.Fatalf("an image without a digest must still be refused, got %v", err)
	}
}

// The root helper builds a Caddy route from a dev.shuttle.domain deploy label
// alone; written in an internal application's compose file, it would publish
// the application its configuration declares unreachable.
func TestInternalStackRefusesARouteLabel(t *testing.T) {
	cfg := &config.Config{App: "shared", Expose: config.ExposeInternal}
	for _, labels := range []string{"{dev.shuttle.domain: shared.example.com}", "[\"dev.shuttle.domain=shared.example.com\"]"} {
		parsed := parseComposeString(t, "services:\n  rabbitmq:\n    image: rabbitmq\n    deploy:\n      labels: "+labels+"\n")
		if err := validateInternalStackHasNoRoute(parsed, cfg); err == nil || !strings.Contains(err.Error(), "dev.shuttle.domain") {
			t.Fatalf("labels %s were not refused: %v", labels, err)
		}
	}
	parsed := parseComposeString(t, "services:\n  rabbitmq:\n    image: rabbitmq\n    deploy:\n      labels: {team: infra}\n")
	if err := validateInternalStackHasNoRoute(parsed, cfg); err != nil {
		t.Fatalf("an unrelated label was refused: %v", err)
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
