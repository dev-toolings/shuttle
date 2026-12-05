// Package bay defines the operator policy and identities shared by the client and host helper.
package bay

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/appname"
)

type Policy struct {
	SecretSource   string               `yaml:"secret_source,omitempty" json:"secret_source,omitempty"`
	Domain         string               `yaml:"domain" json:"domain"`
	DNSProvider    string               `yaml:"dns_provider,omitempty" json:"dns_provider,omitempty"`
	DNSCredential  string               `yaml:"dns_credential_env,omitempty" json:"dns_credential_env,omitempty"`
	TLS            string               `yaml:"tls" json:"tls"`
	MaxPreviews    int                  `yaml:"max_previews" json:"max_previews"`
	TTL            string               `yaml:"ttl" json:"ttl"`
	CPUm           int                  `yaml:"cpu_millis" json:"cpu_millis"`
	MemoryMiB      int                  `yaml:"memory_mib" json:"memory_mib"`
	ProbeSSH       string               `yaml:"probe_ssh" json:"probe_ssh"`
	Builder        string               `yaml:"builder" json:"builder"`
	BuildUser      string               `yaml:"build_user" json:"build_user"`
	RelayImage     string               `yaml:"relay_image" json:"relay_image"`
	Repositories   map[string]string    `yaml:"repositories" json:"repositories"`
	Remotes        map[string]string    `yaml:"gc_remotes,omitempty" json:"gc_remotes,omitempty"`
	IdentityRepo   string               `yaml:"identity_repo" json:"identity_repo"`
	Profiles       map[string][]string  `yaml:"profiles" json:"profiles"`
	Components     map[string]Component `yaml:"components" json:"components"`
	TestAPI        string               `yaml:"test_api,omitempty" json:"test_api,omitempty"`
	Database       *Database            `yaml:"database,omitempty" json:"database,omitempty"`
	Infrastructure *Infrastructure      `yaml:"infrastructure,omitempty" json:"infrastructure,omitempty"`
	Workers        map[string]Worker    `yaml:"workers,omitempty" json:"workers,omitempty"`
}

type Component struct {
	Repo                  string   `yaml:"repo" json:"repo"`
	Dockerfile            string   `yaml:"dockerfile" json:"dockerfile"`
	Port                  int      `yaml:"port" json:"port"`
	HealthPath            string   `yaml:"health_path" json:"health_path"`
	StoragePath           string   `yaml:"storage_path,omitempty" json:"storage_path,omitempty"`
	Healthcheck           []string `yaml:"healthcheck" json:"healthcheck"`
	CPUm                  int      `yaml:"cpu_millis" json:"cpu_millis"`
	MemoryMiB             int      `yaml:"memory_mib" json:"memory_mib"`
	APIBinding            string   `yaml:"api_binding,omitempty" json:"api_binding,omitempty"`
	APIBindingRuntimeOnly bool     `yaml:"api_binding_runtime_only,omitempty" json:"api_binding_runtime_only,omitempty"`
	SiteBinding           string   `yaml:"site_binding,omitempty" json:"site_binding,omitempty"`
	Secrets               []string `yaml:"secrets,omitempty" json:"secrets,omitempty"`
}

type Database struct {
	Protected  []string `yaml:"protected" json:"protected"`
	URLBinding string   `yaml:"url_binding" json:"url_binding"`
	Migrate    []string `yaml:"migrate,omitempty" json:"migrate,omitempty"`
	SeedSHA256 string   `yaml:"seed_sha256,omitempty" json:"seed_sha256,omitempty"`
}

// Infrastructure declares preview-private data services. Each one runs as a
// task of the preview stack, on its private overlay, and disappears with it.
type Infrastructure struct {
	RedisURL    string `yaml:"redis_url_binding,omitempty" json:"redis_url_binding,omitempty"`
	RedisImage  string `yaml:"redis_image,omitempty" json:"redis_image,omitempty"`
	RabbitURL   string `yaml:"rabbitmq_url_binding,omitempty" json:"rabbitmq_url_binding,omitempty"`
	RabbitQueue string `yaml:"rabbitmq_queue,omitempty" json:"rabbitmq_queue,omitempty"`
	RabbitImage string `yaml:"rabbitmq_image,omitempty" json:"rabbitmq_image,omitempty"`
	SearchURL   string `yaml:"meilisearch_url_binding,omitempty" json:"meilisearch_url_binding,omitempty"`
	SearchKey   string `yaml:"meilisearch_key_binding,omitempty" json:"meilisearch_key_binding,omitempty"`
	SearchImage string `yaml:"meilisearch_image,omitempty" json:"meilisearch_image,omitempty"`
}

type Worker struct {
	Command     []string `yaml:"command" json:"command"`
	Healthcheck []string `yaml:"healthcheck" json:"healthcheck"`
	CPUm        int      `yaml:"cpu_millis" json:"cpu_millis"`
	MemoryMiB   int      `yaml:"memory_mib" json:"memory_mib"`
}

func (i Infrastructure) Services() []string {
	var names []string
	if i.RedisURL != "" {
		names = append(names, "redis")
	}
	if i.RabbitURL != "" {
		names = append(names, "rabbitmq")
	}
	if i.SearchURL != "" {
		names = append(names, "meilisearch")
	}
	return names
}

// Image returns the pinned image of one preview data service.
func (i Infrastructure) Image(kind string) string {
	return map[string]string{"redis": i.RedisImage, "rabbitmq": i.RabbitImage, "meilisearch": i.SearchImage}[kind]
}

// InfraCPU and InfraMemory are the fixed task limits of each data service.
// The service configuration keeps its own memory below the task limit.
var InfraCPU = map[string]int{"redis": 100, "rabbitmq": 500, "meilisearch": 300}
var InfraMemory = map[string]int{"redis": 64, "rabbitmq": 320, "meilisearch": 512}

var name = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var projectName = regexp.MustCompile("^" + appname.Pattern + "$")
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var envKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,62}$`)
var dbName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
var image = regexp.MustCompile(`^[a-z0-9][a-z0-9.:/_-]*@sha256:[a-f0-9]{64}$`)
var digestHex = regexp.MustCompile(`^[a-f0-9]{64}$`)
var healthPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)

const RelayCPU = 50
const RelayMemory = 32

func ValidName(s string) bool { return name.MatchString(s) && !strings.HasSuffix(s, "-") }

// ValidProjectName checks the application name used in the Bay image repository.
func ValidProjectName(s string) bool { return projectName.MatchString(s) && !strings.HasSuffix(s, "-") }

func (p Policy) Validate(project string) error {
	if !ValidProjectName(project) || !ValidName(p.IdentityRepo) || p.Repositories[p.IdentityRepo] == "" {
		return errors.New("bay requires a valid project and identity_repo in repositories")
	}
	if p.SecretSource != "" && p.SecretSource != "project" && p.SecretSource != "branch" {
		return errors.New("bay.secret_source must be project or branch")
	}
	if p.TLS != "tunnel" && p.TLS != "dns01" {
		return errors.New("bay.tls must be tunnel or dns01")
	}
	if p.TLS == "dns01" && (!ValidName(p.DNSProvider) || !envKey.MatchString(p.DNSCredential)) {
		return errors.New("dns01 needs a Caddy DNS provider and edge credential environment name")
	}
	if p.TLS == "tunnel" && (p.DNSProvider != "" || p.DNSCredential != "") {
		return errors.New("tunnel does not take DNS-01 credentials")
	}
	if len(p.Domain) > 230 || !strings.Contains(p.Domain, ".") {
		return errors.New("invalid bay.domain")
	}
	for _, s := range strings.Split(p.Domain, ".") {
		if !dnsLabel.MatchString(s) {
			return errors.New("invalid bay.domain label")
		}
	}
	ttl, err := time.ParseDuration(p.TTL)
	if err != nil || ttl < time.Minute || p.MaxPreviews < 1 || p.MaxPreviews > 10000 {
		return errors.New("invalid bay TTL or max_previews")
	}
	if !ValidName(p.ProbeSSH) {
		return errors.New("bay.probe_ssh must name a configured external SSH probe")
	}
	if !ValidName(p.BuildUser) || p.BuildUser == "root" || !ValidName(p.Builder) || !image.MatchString(p.RelayImage) {
		return errors.New("bay requires an unprivileged build_user, builder and pinned relay_image")
	}
	for k, v := range p.Repositories {
		if !ValidName(k) || !filepath.IsAbs(v) || filepath.Clean(v) != v {
			return fmt.Errorf("invalid bay repository %q", k)
		}
	}
	for repo, u := range p.Remotes {
		v, e := url.Parse(u)
		if p.Repositories[repo] == "" || e != nil || v.Scheme != "https" || v.Host == "" || v.User != nil {
			return errors.New("gc_remotes must name a registered repository and an HTTPS URL")
		}
	}
	if len(p.Components) == 0 || len(p.Components) > 2 || p.CPUm <= 0 || p.MemoryMiB <= 0 || p.CPUm > 1000000 || p.MemoryMiB > 1<<30 {
		return errors.New("invalid bay components or resource budget")
	}
	for k, c := range p.Components {
		if (k != "api" && k != "web") || p.Repositories[c.Repo] == "" || !filepath.IsLocal(c.Dockerfile) || filepath.Clean(c.Dockerfile) != c.Dockerfile || c.Dockerfile == "." {
			return fmt.Errorf("invalid bay component %q or Dockerfile", k)
		}
		if c.Port < 1 || c.Port > 65535 || !healthPath.MatchString(c.HealthPath) || strings.Contains(c.HealthPath, "..") || len(c.Healthcheck) == 0 || c.CPUm < 1 || c.CPUm > p.CPUm || c.MemoryMiB < 1 || c.MemoryMiB > p.MemoryMiB {
			return fmt.Errorf("invalid bay component %s port, health or limits", k)
		}
		if c.StoragePath != "" && (!healthPath.MatchString(c.StoragePath) || filepath.Clean(c.StoragePath) != c.StoragePath || !(strings.HasPrefix(c.StoragePath, "/app/") || strings.HasPrefix(c.StoragePath, "/var/lib/") || strings.HasPrefix(c.StoragePath, "/srv/"))) {
			return fmt.Errorf("invalid private storage path on %s", k)
		}
		for _, key := range c.Secrets {
			if key == "" {
				return fmt.Errorf("%s has an empty secret name", k)
			}
		}
		keys := map[string]bool{}
		for _, key := range append(append([]string{}, c.Secrets...), c.APIBinding, c.SiteBinding) {
			if key == "" {
				continue
			}
			if !envKey.MatchString(key) || keys[key] {
				return fmt.Errorf("invalid or duplicate bay binding %s", key)
			}
			keys[key] = true
		}
		if k == "web" && c.APIBinding == "" {
			return errors.New("bay web component requires api_binding")
		}
		if c.APIBindingRuntimeOnly && k != "web" {
			return errors.New("api_binding_runtime_only applies only to the web component")
		}
	}
	if len(p.Profiles) == 0 {
		return errors.New("bay requires explicit profiles")
	}
	for profile := range p.Profiles {
		if _, e := p.Services(profile); e != nil {
			return e
		}
	}
	if p.TestAPI != "" {
		u, err := url.Parse(p.TestAPI)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return errors.New("bay.test_api must be an explicit HTTPS URL")
		}
	}
	if d := p.Database; d != nil {
		if _, ok := p.Components["api"]; !ok || len(d.Protected) == 0 || !envKey.MatchString(d.URLBinding) || d.SeedSHA256 != "" && !digestHex.MatchString(d.SeedSHA256) {
			return errors.New("invalid bay database policy")
		}
		for _, v := range d.Protected {
			if !dbName.MatchString(v) {
				return errors.New("invalid protected database name")
			}
		}
	}
	api, hasAPI := p.Components["api"]
	for name, worker := range p.Workers {
		if !hasAPI || !ValidName(name) || !strings.HasPrefix(name, "worker-") || len(worker.Command) == 0 || len(worker.Healthcheck) == 0 || worker.CPUm < 1 || worker.CPUm > p.CPUm || worker.MemoryMiB < 1 || worker.MemoryMiB > p.MemoryMiB {
			return fmt.Errorf("invalid Bay worker %s", name)
		}
	}
	if i := p.Infrastructure; i != nil {
		if !hasAPI || len(i.Services()) == 0 || i.RabbitQueue != "" && (i.RabbitURL == "" || !dbName.MatchString(i.RabbitQueue)) || (i.SearchURL == "") != (i.SearchKey == "") {
			return errors.New("invalid Bay preview infrastructure bindings")
		}
		for _, kind := range []string{"redis", "rabbitmq", "meilisearch"} {
			declared := slices.Contains(i.Services(), kind)
			if pinned := i.Image(kind); declared && !image.MatchString(pinned) || !declared && pinned != "" {
				return fmt.Errorf("Bay %s needs both its binding and an image pinned by digest", kind)
			}
		}
		keys := append(append([]string{}, api.Secrets...), api.APIBinding, api.SiteBinding)
		if p.Database != nil {
			keys = append(keys, p.Database.URLBinding)
		}
		for _, key := range []string{i.RedisURL, i.RabbitURL, i.SearchURL, i.SearchKey} {
			if key == "" {
				continue
			}
			if !envKey.MatchString(key) || slices.Contains(keys, key) {
				return fmt.Errorf("invalid or duplicate Bay infrastructure binding %s", key)
			}
			keys = append(keys, key)
		}
	}
	_, err = Names(project, p.IdentityRepo, "branch", p.Domain)
	return err
}

func (p Policy) Services(profile string) ([]string, error) {
	var selected []string
	switch profile {
	case "api":
		selected = []string{"api"}
	case "web":
		if p.TestAPI == "" {
			return nil, errors.New("web requires an explicit bay.test_api")
		}
		selected = []string{"web"}
	case "full":
		selected = []string{"api", "web"}
	default:
		return nil, errors.New("profile must be api, web or full")
	}
	if !slices.Equal(p.Profiles[profile], selected) {
		return nil, fmt.Errorf("profile %s must be enabled with components %v in dependency order", profile, selected)
	}
	cpu, mem := RelayCPU, RelayMemory
	for _, s := range selected {
		c, ok := p.Components[s]
		if !ok {
			return nil, fmt.Errorf("profile %s requires a declared %s component", profile, s)
		}
		cpu += c.CPUm
		mem += c.MemoryMiB
	}
	if slices.Contains(selected, "api") && p.Infrastructure != nil {
		for _, kind := range p.Infrastructure.Services() {
			cpu += InfraCPU[kind]
			mem += InfraMemory[kind]
		}
	}
	if slices.Contains(selected, "api") {
		for _, worker := range p.Workers {
			if worker.CPUm > p.CPUm-cpu || worker.MemoryMiB > p.MemoryMiB-mem {
				return nil, fmt.Errorf("profile %s exceeds its budget with workers", profile)
			}
			cpu += worker.CPUm
			mem += worker.MemoryMiB
		}
	}
	if cpu > p.CPUm || mem > p.MemoryMiB {
		return nil, fmt.Errorf("profile %s needs %d millicpus and %d MiB including the relay and data services", profile, cpu, mem)
	}
	return selected, nil
}

type Identity struct{ Key, Slug, Stack, Database, Host, APIHost string }

func Names(project, repo, branch, domain string) (Identity, error) {
	if !ValidProjectName(project) || !ValidName(repo) || branch == "" {
		return Identity{}, errors.New("invalid bay identity")
	}
	sum := sha256.Sum256([]byte(project + "\x00" + repo + "\x00refs/heads/" + branch))
	key := hex.EncodeToString(sum[:])
	// Reserve room for Docker's database password secret and the API hostname.
	limit := min(59, 64-len("_postgres_password_v1")-len(project)-3)
	if limit < 14 {
		return Identity{}, errors.New("bay project name leaves too little room for a collision-resistant preview name")
	}
	var b strings.Builder
	for _, r := range strings.ToLower(branch) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
		if b.Len() >= limit-13 {
			break
		}
	}
	stem := strings.Trim(b.String(), "-")
	if stem == "" {
		stem = "p"
	}
	slug := stem + "-" + key[:12]
	stack := project + "-p-" + slug
	// One label below the domain: a single-level wildcard certificate, such
	// as the free Cloudflare edge certificate, covers every preview host.
	host := slug + "-preview." + domain
	if len("api-"+host) > 253 {
		return Identity{}, errors.New("bay hostname exceeds DNS limits")
	}
	return Identity{key, slug, stack, appname.PostgresIdentifier(stack), host, "api-" + host}, nil
}
