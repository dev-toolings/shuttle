package cli

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/ssh"
	"golang.org/x/crypto/ed25519"
)

// preDeployServiceName is the one-shot Swarm job that runs the hook. Docker
// service names stop at 63 characters; the app name already fits in 63, so the
// prefix has to come out of that budget.
func preDeployServiceName(app string) string {
	name := "spd-" + app
	if len(name) > 63 {
		return name[:63]
	}
	return name
}

// preDeployServiceCreateArgs is the docker service create invocation for one
// pre-deploy. docker run has no --secret; a replicated job does, and it can
// attach the network the stack already uses.
func preDeployServiceCreateArgs(hook rootplan.PreDeployOperation) ([]string, error) {
	networks := hook.Networks
	if len(networks) == 0 {
		networks = []string{hook.Network}
	}
	args := []string{
		"service", "create",
		"--name", preDeployServiceName(hook.App),
		"--mode", "replicated-job",
		"--restart-condition", "none",
		"--detach",
	}
	for _, network := range networks {
		args = append(args, "--network", network)
	}
	for _, variable := range hook.Environment {
		args = append(args, "--env", variable)
	}
	for _, source := range hook.SecretSources {
		name, target, ok := strings.Cut(source, ":")
		if !ok || name == "" || target == "" || strings.ContainsAny(name+target, " \r\n") {
			return nil, fmt.Errorf("pre-deploy secret %q is not source:target", source)
		}
		args = append(args, "--secret", "source="+name+",target="+target)
	}
	args = append(args, hook.Image)
	args = append(args, hook.Command...)
	return args, nil
}

func preDeployNetworks(app, service string, parsed *composeFile) []string {
	if parsed == nil {
		return []string{app + "_default"}
	}
	keys := parsed.Services[service].Networks
	if len(keys) == 0 {
		return []string{app + "_default"}
	}
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		names = append(names, swarmNetworkName(app, key, parsed.Networks[key]))
	}
	return names
}

func preDeployEnvironment(parsed *composeFile, service string) []string {
	if parsed == nil {
		return nil
	}
	raw := parsed.Services[service].Environment
	values := map[string]string{}
	switch env := raw.(type) {
	case map[string]any:
		for key, value := range env {
			text, ok := value.(string)
			if !ok || strings.ContainsAny(key+text, "\r\n") || !configSecretKey(key) {
				continue
			}
			values[key] = text
		}
	case map[string]string:
		for key, text := range env {
			if strings.ContainsAny(key+text, "\r\n") {
				continue
			}
			values[key] = text
		}
	default:
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, key+"="+values[key])
	}
	return lines
}

func configSecretKey(key string) bool {
	if key == "" {
		return false
	}
	for _, r := range key {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

func swarmNetworkName(app, key string, spec any) string {
	if fields, ok := spec.(map[string]any); ok {
		if name, ok := fields["name"].(string); ok && name != "" {
			return name
		}
	}
	return app + "_" + key
}

func runPreDeployHook(cfg *config.Config, client *ssh.Client, identity trustedHostIdentity, privateKey ed25519.PrivateKey, operationID string, images map[string]string, manifest secretManifest, parsed *composeFile) error {
	hook := cfg.Deploy.PreDeploy
	if hook == nil {
		return nil
	}
	image := strings.TrimSpace(images[hook.Service])
	// A service Shuttle does not build runs the image its compose file pins,
	// unless production.redis or production.rabbitmq replaces that service with
	// the generated one, whose image is not the compose file's.
	generated := hook.Service == "redis" && cfg.Production.Redis || hook.Service == "rabbitmq" && cfg.Production.RabbitMQ
	if image == "" && parsed != nil && !generated {
		image = strings.TrimSpace(parsed.Services[hook.Service].Image)
	}
	if !digestImage.MatchString(image) {
		return fmt.Errorf("deploy.pre_deploy.service %s has no pushed image digest", hook.Service)
	}
	var sources []string
	for _, key := range cfg.ApplicationSecretKeys() {
		item := cfg.Secrets.Items[key]
		mounted := false
		for _, service := range item.Services {
			if service == hook.Service {
				mounted = true
			}
		}
		if !mounted || item.ExposeMode() == "env_file" {
			continue
		}
		entry, ok := manifest.Secrets[key]
		if !ok {
			if item.Optional {
				continue
			}
			return fmt.Errorf("deploy.pre_deploy cannot mount secret %s", key)
		}
		sources = append(sources, entry.Name+":"+key)
	}
	for service, keys := range cfg.EnvFileBundles() {
		if service != hook.Service || len(keys) == 0 {
			continue
		}
		entry, ok := manifest.Secrets[envFileSecretKey(service)]
		if !ok {
			return fmt.Errorf("deploy.pre_deploy cannot mount the env file of %s", service)
		}
		sources = append(sources, entry.Name+":shuttle."+service+".env")
	}
	networks := preDeployNetworks(cfg.App, hook.Service, parsed)
	plan, err := rootplan.NewPreDeployAction(cfg.App, hook.Service, image, networks[0], hook.Command, hook.TimeoutSeconds, sources, identity.OperatorKeyFingerprint, identity.HostKeyFingerprint, time.Now(), 5*time.Minute)
	if err == nil {
		plan.PreDeploy.Networks = networks
		plan.PreDeploy.Environment = preDeployEnvironment(parsed, hook.Service)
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
		return fmt.Errorf("pre-deploy failed: %s", strings.TrimSpace(result.Stderr))
	}
	return nil
}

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
