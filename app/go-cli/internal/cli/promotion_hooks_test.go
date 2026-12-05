package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
)

// Compose uses a network map to give the service aliases. The client must
// accept this form before it can render and sign the stack.
func TestComposeServiceNetworksAcceptTheMapFormWithAliases(t *testing.T) {
	parsed := parseComposeString(t, "services:\n  redis:\n    image: redis\n    networks:\n      caddy_network:\n        aliases: [redis, cache]\n      default: {}\nnetworks:\n  caddy_network:\n    external: true\n    name: caddy_network\n")
	if got := strings.Join(parsed.Services["redis"].Networks, " "); got != "caddy_network default" {
		t.Fatalf("map-form network keys = %q", got)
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
