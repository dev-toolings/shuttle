package cli

import (
	"os"
	"path/filepath"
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
	// production.redis replaces the compose service with the generated one:
	// its image is not the compose file's, so the hook must not run that one.
	cfg.Production.Redis = true
	err = runPreDeployHook(cfg, nil, trustedHostIdentity{}, nil, "", map[string]string{}, secretManifest{}, parseComposeString(t, pinned))
	if err == nil || !strings.Contains(err.Error(), "no pushed image digest") {
		t.Fatalf("the compose image of a generated service was used: %v", err)
	}
	rabbit := &config.Config{App: "shared", Production: config.ProductionConfig{RabbitMQ: true}, Deploy: config.Deploy{PreDeploy: &config.PreDeploy{Service: "rabbitmq", Command: []string{"true"}}}}
	err = runPreDeployHook(rabbit, nil, trustedHostIdentity{}, nil, "", map[string]string{}, secretManifest{}, parseComposeString(t, "services:\n  rabbitmq:\n    image: rabbitmq:4-management-alpine@sha256:0452ee3fd3b9a74160b251e693338616b464f22df4d4ba43304c101bebdca292\n"))
	if err == nil || !strings.Contains(err.Error(), "no pushed image digest") {
		t.Fatalf("the compose image of the generated RabbitMQ was used: %v", err)
	}
}

// The root helper builds a Caddy route from a dev.shuttle.domain deploy label
// alone; written in an internal application's compose file, it would publish
// the application its configuration declares unreachable. Checked through the
// preparation infra recreate runs, which shares checkDeployInputs with deploy.
func TestInternalStackRefusesARouteLabel(t *testing.T) {
	const service = "services:\n  web:\n    build: .\n    healthcheck:\n      test: [\"CMD\", \"true\"]\n    deploy:\n      labels: "
	for _, test := range []struct{ labels, want string }{
		{"{dev.shuttle.domain: shared.example.com}", "dev.shuttle.domain"},
		{"[\"dev.shuttle.domain=shared.example.com\"]", "dev.shuttle.domain"},
		{"{team: infra}", ""},
	} {
		project := infraProject{cfg: adoptionApplyConfig(t)}
		project.cfg.Expose = config.ExposeInternal
		project.cfg.Infrastructure.PublicKey = writeOperatorPublicKey(t)
		project.cfg.Setup.OperatorUser = "ops"
		project.cfg.Setup.OperatorPublicKey = writeOperatorPublicKey(t)
		compose := filepath.Join(t.TempDir(), "docker-compose.yml")
		project.cfg.Deploy.ComposeFiles = []string{compose}
		if err := os.WriteFile(compose, []byte(service+test.labels+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := prepareInfraRecreate(project)
		if test.want == "" && err != nil {
			t.Fatalf("labels %s were refused: %v", test.labels, err)
		}
		if test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Fatalf("labels %s were not refused: %v", test.labels, err)
		}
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
