package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/ssh"
	"golang.org/x/crypto/ed25519"
)

func runReadyProbe(cfg *config.Config, client *ssh.Client, identity trustedHostIdentity, privateKey ed25519.PrivateKey, operationID string) error {
	path := strings.TrimSpace(cfg.Readiness.ReadyPath)
	if path == "" {
		return nil
	}
	service := cfg.PrimaryServiceName()
	port := cfg.Services[service].Port
	plan, err := rootplan.NewReadyProbeAction(cfg.App, service, port, path, identity.OperatorKeyFingerprint, identity.HostKeyFingerprint, time.Now(), 2*time.Minute)
	if err == nil {
		plan, err = bindOperationPlan(plan, operationID, "deploy", cfg.App)
	}
	if err == nil {
		plan, err = rootplan.Sign(plan, privateKey)
	}
	if err != nil {
		return err
	}
	envelope, err := encodeRootHelperEnvelope(plan, nil)
	if err != nil {
		return err
	}
	result := client.RunWithStdin("sudo -n /usr/local/libexec/shuttle-root apply", envelope)
	if result.Code != 0 {
		return fmt.Errorf("readiness probe %s failed: %s", path, strings.TrimSpace(result.Stderr))
	}
	return nil
}
