package config

import (
	"fmt"
	"path/filepath"
	"strings"
)

// normalizeServiceSecrets copies services.<name>.secrets onto
// secrets.items.<KEY>.services. A key that is already bound to a different
// set of services is refused: two spellings of the same binding must not
// disagree.
func normalizeServiceSecrets(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	for _, name := range sortedServiceNames(cfg.Services) {
		service := cfg.Services[name]
		if len(service.Secrets) == 0 {
			continue
		}
		seen := map[string]bool{}
		for _, key := range service.Secrets {
			if !ValidSecretKey(key) {
				return fmt.Errorf("services.%s.secrets contains invalid key %q", name, key)
			}
			if seen[key] {
				return fmt.Errorf("services.%s.secrets lists %s more than once", name, key)
			}
			seen[key] = true
			item, ok := cfg.Secrets.Items[key]
			if !ok {
				return fmt.Errorf("services.%s.secrets names %s, which is not declared under secrets.items", name, key)
			}
			if len(item.Services) == 0 {
				item.Services = []string{name}
			} else if !stringSliceHas(item.Services, name) {
				return fmt.Errorf("services.%s.secrets names %s, but secrets.items.%s.services does not include %s", name, key, key, name)
			}
			cfg.Secrets.Items[key] = item
		}
	}
	return nil
}

func stringSliceHas(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func validateSecretModes(cfg *Config) error {
	for key, item := range cfg.Secrets.Items {
		if item.Optional && !cfg.UsesHostSecrets() {
			return fmt.Errorf("secret %s sets optional: true, which requires secrets.backend: host", key)
		}
		if item.ExposeMode() == "env_file" && !cfg.UsesHostSecrets() {
			return fmt.Errorf("secret %s uses expose: env_file, which requires secrets.backend: host", key)
		}
	}
	return nil
}

func validateReadyPath(cfg *Config) error {
	path := strings.TrimSpace(cfg.Readiness.ReadyPath)
	if path == "" {
		return nil
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \r\n?") {
		return fmt.Errorf("readiness.ready_path must be an absolute HTTP path, got %q", cfg.Readiness.ReadyPath)
	}
	return nil
}

func validatePreDeploy(cfg *Config) error {
	hook := cfg.Deploy.PreDeploy
	if hook == nil {
		return nil
	}
	if _, ok := cfg.Services[hook.Service]; !ok {
		return fmt.Errorf("deploy.pre_deploy.service %q is not a declared service", hook.Service)
	}
	if len(hook.Command) == 0 {
		return errorsNew("deploy.pre_deploy.command must name the program and its arguments")
	}
	for _, arg := range hook.Command {
		if strings.TrimSpace(arg) == "" || strings.ContainsAny(arg, "\r\n") {
			return errorsNew("deploy.pre_deploy.command contains an empty or multiline argument")
		}
	}
	if hook.TimeoutSeconds == 0 {
		hook.TimeoutSeconds = 120
		cfg.Deploy.PreDeploy = hook
	}
	if hook.TimeoutSeconds < 1 || hook.TimeoutSeconds > 600 {
		return fmt.Errorf("deploy.pre_deploy.timeout_seconds must be between 1 and 600, got %d", hook.TimeoutSeconds)
	}
	return nil
}

func errorsNew(message string) error { return fmt.Errorf("%s", message) }

// rejectCollidingApp refuses a directory where two Shuttle configs target the
// same host and the same app name with different domains. A preview deploy
// would otherwise replace the production stack.
func rejectCollidingApp(path string, cfg *Config) error {
	if cfg == nil || cfg.Server == nil || strings.TrimSpace(cfg.App) == "" {
		return nil
	}
	dir := filepath.Dir(path)
	matches, err := filepath.Glob(filepath.Join(dir, "config*.json"))
	if err != nil || len(matches) < 2 {
		return nil
	}
	self, err := filepath.Abs(path)
	if err != nil {
		return nil
	}
	host := strings.TrimSpace(cfg.Server.Host)
	domain := strings.TrimSpace(fmt.Sprint(cfg.Domain))
	for _, match := range matches {
		otherPath, err := filepath.Abs(match)
		if err != nil || otherPath == self {
			continue
		}
		other, err := loadFile(otherPath)
		if err != nil || other.Server == nil {
			continue
		}
		if other.App != cfg.App || strings.TrimSpace(other.Server.Host) != host {
			continue
		}
		otherDomain := strings.TrimSpace(fmt.Sprint(other.Domain))
		if otherDomain != domain {
			return fmt.Errorf("app %q on %s is also targeted by %s (domain %s); a second config that reuses the app name replaces the other stack, rename one of them", cfg.App, host, filepath.Base(match), otherDomain)
		}
	}
	return nil
}

// HostSecretOptionalKeys lists the optional application secrets, sorted.
func (cfg *Config) HostSecretOptionalKeys() []string {
	if cfg == nil {
		return nil
	}
	var keys []string
	for _, key := range cfg.ApplicationSecretKeys() {
		if cfg.Secrets.Items[key].Optional {
			keys = append(keys, key)
		}
	}
	return keys
}

// EnvFileBundles groups expose: env_file keys by the service that mounts them.
func (cfg *Config) EnvFileBundles() map[string][]string {
	bundles := map[string][]string{}
	if cfg == nil {
		return bundles
	}
	for _, key := range cfg.ApplicationSecretKeys() {
		item := cfg.Secrets.Items[key]
		if item.ExposeMode() != "env_file" {
			continue
		}
		for _, service := range item.Services {
			bundles[service] = append(bundles[service], key)
		}
	}
	return bundles
}

// SecretAuditLines is the dry-run matrix: one line per service, listing the
// secrets it will mount.
func (cfg *Config) SecretAuditLines() []string {
	if cfg == nil || len(cfg.Secrets.Items) == 0 {
		return nil
	}
	byService := map[string][]string{}
	for _, key := range cfg.ApplicationSecretKeys() {
		item := cfg.Secrets.Items[key]
		optional := ""
		if item.Optional {
			optional = " optional"
		}
		uid := "root"
		if id, _, declared := item.Owner(); declared {
			uid = fmt.Sprintf("uid=%d", id)
		}
		label := fmt.Sprintf("%s (%s, %s%s)", key, item.ExposeMode(), uid, optional)
		for _, service := range item.Services {
			byService[service] = append(byService[service], label)
		}
	}
	names := sortedServiceNames(cfg.Services)
	lines := make([]string, 0, len(names))
	for _, name := range names {
		mounted := byService[name]
		if len(mounted) == 0 {
			continue
		}
		lines = append(lines, fmt.Sprintf("service %s -> %s", name, strings.Join(mounted, ", ")))
	}
	return lines
}

// UsesEnvFileSecrets reports whether any secret is published as one env file
// per service.
func (cfg *Config) UsesEnvFileSecrets() bool {
	for _, item := range cfg.Secrets.Items {
		if item.ExposeMode() == "env_file" {
			return true
		}
	}
	return false
}

// UsesOptionalSecrets reports whether any secret may be absent on the host.
func (cfg *Config) UsesOptionalSecrets() bool {
	for _, item := range cfg.Secrets.Items {
		if item.Optional {
			return true
		}
	}
	return false
}

// NeedsSecretCeiling64 reports whether this configuration exceeds the previous
// 32-secret ceiling and therefore needs a helper that accepts 64.
func (cfg *Config) NeedsSecretCeiling64() bool {
	return cfg != nil && len(cfg.ApplicationSecretKeys()) > 32
}
