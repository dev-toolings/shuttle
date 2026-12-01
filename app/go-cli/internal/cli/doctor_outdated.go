package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/images"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/version"
)

// `doctor --outdated` answers "what would a fresh resolution change?" without
// changing anything. Setup and deploy already re-resolve the infrastructure
// images, but nothing told the operator that a newer digest existed until a
// deploy happened to run, and the base images `init` pinned into a Dockerfile
// were never looked at again: a rebuilt `node:24-alpine` with a patched OpenSSL
// stayed out of production until someone edited the FROM line by hand.
//
// It is a diagnostic, like the CVE scan: an outdated image never fails the
// command. A lookup that could not run does, because an unanswered lookup is
// not evidence of being current.

const (
	outdatedCurrent    = "current"
	outdatedAvailable  = "outdated"
	outdatedUnknown    = "unknown"
	outdatedNotChecked = "not-checked"
)

type outdatedItem struct {
	Status    string `json:"status"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Source    string `json:"source"`
	Current   string `json:"current"`
	Available string `json:"available,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// outdatedBaseResolver is the registry client, behind its two real calls so a
// test fake has to honour the same contract: Resolve returns a full pinned
// reference, ResolveTag only a digest.
var outdatedBaseResolver interface {
	Resolve(ctx context.Context, image, major, suffix string) (string, error)
	ResolveTag(ctx context.Context, image, tag string) (string, error)
} = images.Resolver{}

// Same shape as the resolver's tag pattern, so the major and variant read
// here are the ones the resolver will filter on.
var outdatedSemverTag = regexp.MustCompile(`^v?([0-9]+)\.[0-9]+\.[0-9]+(.*)$`)

func runDoctorOutdated(cfg *config.Config, format string, audit func(*config.Config) (map[string]string, error), latest func() (string, error)) error {
	// Build arguments are expanded from the same .env as a deploy, or the
	// report would check a default the build never uses.
	loadDeployDotenv(cfg)
	items := collectOutdated(context.Background(), cfg, audit, latest)
	if format == "json" {
		body, err := json.MarshalIndent(struct {
			Items []outdatedItem `json:"items"`
		}{items}, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(body))
	} else {
		writer := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		for _, item := range items {
			line := item.Current
			if item.Available != "" && item.Status == outdatedAvailable {
				line += " -> " + item.Available
			}
			if item.Detail != "" {
				line += "  (" + item.Detail + ")"
			}
			fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", item.Status, item.Kind, item.Source, item.Name, line)
		}
		writer.Flush()
	}
	unknown := 0
	for _, item := range items {
		if item.Status == outdatedUnknown {
			unknown++
		}
	}
	if unknown > 0 {
		return fmt.Errorf("%d lookup(s) could not run; those lines are not evidence of being current", unknown)
	}
	return nil
}

func collectOutdated(ctx context.Context, cfg *config.Config, audit func(*config.Config) (map[string]string, error), latest func() (string, error)) []outdatedItem {
	items := []outdatedItem{outdatedShuttle(version.Version, latest)}
	// One Dockerfile built with different arguments can name different
	// images, so duplicates are dropped per resolved image, not per file.
	seen := map[string]bool{}
	for _, dockerfile := range outdatedDockerfiles(cfg.Build) {
		for _, item := range outdatedBaseImages(ctx, dockerfile) {
			key := item.Source + "\x00" + item.Name + "\x00" + item.Current
			if !seen[key] {
				seen[key] = true
				items = append(items, item)
			}
		}
	}
	return append(items, outdatedInfrastructure(ctx, cfg, audit)...)
}

func outdatedShuttle(current string, latest func() (string, error)) outdatedItem {
	item := outdatedItem{Kind: "cli", Name: "shuttle", Source: "local", Current: current}
	normalized := current
	if !strings.HasPrefix(normalized, "v") {
		normalized = "v" + normalized
	}
	if !validReleaseVersion(normalized) {
		item.Status, item.Detail = outdatedNotChecked, "not a release build"
		return item
	}
	available, err := latest()
	if err != nil {
		item.Status, item.Detail = outdatedUnknown, "latest release: "+err.Error()
		return item
	}
	item.Available = available
	newer, err := compareReleaseVersions(available, normalized)
	if err != nil {
		item.Status, item.Detail = outdatedUnknown, "latest release: "+err.Error()
		return item
	}
	item.Status = outdatedCurrent
	if newer > 0 {
		item.Status, item.Detail = outdatedAvailable, "run shuttle update"
	}
	return item
}

type outdatedDockerfile struct {
	path string
	args map[string]string
	// declared is false only for the top-level default, which config.Load
	// fills in even for an application that builds nothing.
	declared bool
}

// outdatedDockerfiles lists the Dockerfiles config.json declares, resolved the
// way the build resolves them, with the build arguments declared for them.
// Builds inferred from docker-compose.yml are not read: the report says which
// files it covered, never more.
func outdatedDockerfiles(build config.Build) []outdatedDockerfile {
	if len(build.Services) == 0 {
		path := resolveBuildDockerfile(buildSpec{Context: build.Context, Dockerfile: build.Dockerfile})
		return []outdatedDockerfile{{path, build.Args, build.Dockerfile != "Dockerfile"}}
	}
	names := make([]string, 0, len(build.Services))
	for name := range build.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	files := []outdatedDockerfile{}
	for _, name := range names {
		service := build.Services[name]
		spec := buildSpec{Context: service.Context, Dockerfile: service.Dockerfile}
		if spec.Context == "" {
			spec.Context = "."
		}
		if spec.Dockerfile == "" {
			spec.Dockerfile = "Dockerfile"
		}
		files = append(files, outdatedDockerfile{resolveBuildDockerfile(spec), service.Args, true})
	}
	return files
}

func outdatedBaseImages(ctx context.Context, dockerfile outdatedDockerfile) []outdatedItem {
	path := dockerfile.path
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !dockerfile.declared {
		return []outdatedItem{{Status: outdatedNotChecked, Kind: "base-image", Name: path, Source: path, Detail: "no Dockerfile at the default path"}}
	}
	if err != nil {
		return []outdatedItem{{Status: outdatedUnknown, Kind: "base-image", Name: path, Source: path, Detail: err.Error()}}
	}
	// The PHP presets name their runtime as `ARG SHUTTLE_PHP_RUNTIME=<pinned>`
	// then `FROM ${SHUTTLE_PHP_RUNTIME}`: without the ARGs, the report would
	// never see the main image of two presets out of nine. Docker expands a
	// FROM with the ARGs declared before the first FROM, in order, a build
	// argument replacing a declared default; a name it cannot expand makes the
	// image unknown rather than a guess.
	values := map[string]string{}
	unresolved := map[string]bool{}
	missing := false
	var expand func(text string) string
	expand = func(text string) string {
		// os.Expand closes `${` at the first `}`, so a nested `${A:+${B}}`
		// would be cut in the wrong place: it is unknown, never a guess.
		depth := 0
		for i := 0; i < len(text); i++ {
			switch {
			case text[i] == '$' && i+1 < len(text) && text[i+1] == '{':
				if depth > 0 {
					missing = true
					return ""
				}
				depth++
				i++
			case text[i] == '}' && depth > 0:
				depth--
			}
		}
		return os.Expand(text, func(name string) string {
			// os.Expand hands over `VAR:-word` whole. The operator is the one
			// right after the name, never one inside the word, and only the
			// word Docker selects is expanded. An empty value counts as unset.
			key := name
			for i, r := range name {
				if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
					key = name[:i]
					break
				}
			}
			form, word := name[len(key):], ""
			if len(form) >= 2 {
				form, word = form[:2], form[2:]
			}
			if key == "" || unresolved[key] || (form != "" && form != ":-" && form != ":+") {
				missing = true
				return ""
			}
			value := values[key]
			switch form {
			case ":-":
				if value == "" {
					return expand(word)
				}
			case ":+":
				if value == "" {
					return ""
				}
				return expand(word)
			default:
				// An empty value would silently glue the parts around it.
				if value == "" {
					missing = true
				}
			}
			return value
		})
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.EqualFold(fields[0], "FROM") {
			break
		}
		if len(fields) != 2 || !strings.EqualFold(fields[0], "ARG") {
			continue
		}
		name, value, hasDefault := strings.Cut(fields[1], "=")
		if arg, ok := dockerfile.args[name]; ok {
			values[name] = expandShellVar(arg)
		} else if hasDefault {
			missing = false
			values[name] = expand(strings.Trim(value, `"'`))
			unresolved[name] = missing
		}
	}
	items := []outdatedItem{}
	for _, written := range dockerfileBases(string(body)) {
		if strings.HasPrefix(written, "\\") {
			items = append(items, outdatedItem{Status: outdatedUnknown, Kind: "base-image", Name: written, Source: path, Detail: "a FROM split over several lines is not read"})
			continue
		}
		missing = false
		reference := expand(written)
		if missing || reference == "" {
			items = append(items, outdatedItem{Status: outdatedUnknown, Kind: "base-image", Name: written, Source: path, Current: reference, Detail: "a build argument in this FROM has no value Shuttle can read"})
			continue
		}
		items = append(items, outdatedBaseImage(ctx, path, reference))
	}
	return items
}

func outdatedBaseImage(ctx context.Context, path, reference string) outdatedItem {
	item := outdatedItem{Kind: "base-image", Name: reference, Source: path, Current: reference}
	named, digest, pinned := strings.Cut(reference, "@")
	if !pinned {
		item.Status, item.Detail = outdatedNotChecked, "not pinned by digest, so the running build cannot be named"
		return item
	}
	colon := strings.LastIndex(named, ":")
	if colon < 0 || colon < strings.LastIndex(named, "/") {
		item.Status, item.Detail = outdatedNotChecked, "no tag, so there is no release line to follow"
		return item
	}
	repo, tag := named[:colon], named[colon+1:]
	repo = strings.TrimPrefix(strings.TrimPrefix(repo, "docker.io/"), "library/")
	item.Name = repo
	if host, _, ok := strings.Cut(repo, "/"); ok && host != "ghcr.io" && strings.ContainsAny(host, ".:") {
		item.Status, item.Detail = outdatedNotChecked, "registry "+host+" is not supported (Docker Hub and ghcr.io are)"
		return item
	}
	// A semver tag stays on its major and variant, the rule `init` used to
	// pick it; any other tag (`2-alpine`) is re-read as is.
	var available string
	var err error
	if match := outdatedSemverTag.FindStringSubmatch(tag); match != nil {
		available, err = outdatedBaseResolver.Resolve(ctx, repo, match[1], match[2])
	} else {
		var latestDigest string
		latestDigest, err = outdatedBaseResolver.ResolveTag(ctx, repo, tag)
		available = repo + ":" + tag + "@" + latestDigest
	}
	if err != nil {
		item.Status, item.Detail = outdatedUnknown, err.Error()
		return item
	}
	item.Available = available
	item.Status = outdatedCurrent
	if _, availableDigest, _ := strings.Cut(available, "@"); availableDigest != digest {
		item.Status, item.Detail = outdatedAvailable, "update this FROM line in "+path+", then shuttle deploy"
	}
	return item
}

// outdatedInfrastructure compares the identities the signed audit reports
// with what the next convergence would install, using the deploy's own rules:
// the running major, a config.json override, an exact pin. Redis and RabbitMQ
// come from the signed stack retained on the VPS, which records what Shuttle
// deployed, not a check of each running task; Caddy and the registry are
// inspected on the host.
func outdatedInfrastructure(ctx context.Context, cfg *config.Config, audit func(*config.Config) (map[string]string, error)) []outdatedItem {
	if cfg.UsesCompose() {
		return []outdatedItem{{Status: outdatedNotChecked, Kind: "infrastructure", Name: "vps", Source: "vps", Detail: "deploy.strategy: compose has no signed audit to read the running images"}}
	}
	retained, err := audit(cfg)
	if err != nil {
		return []outdatedItem{{Status: outdatedUnknown, Kind: "infrastructure", Name: "vps", Source: "vps", Detail: err.Error()}}
	}
	overrides := map[string]string{"redis": cfg.Production.RedisImage, "rabbitmq": cfg.Production.RabbitMQImage, "caddy": cfg.Caddy.Image}
	// Setup always installs the edge and the registry, so their absence from
	// the audit means an identity it could not compare (a legacy digest-only
	// Caddy, an unofficial image), never "nothing to check".
	repos := []string{"caddy", "registry"}
	for _, repo := range []string{"rabbitmq", "redis"} {
		if retained[repo] != "" || (repo == "redis" && cfg.Production.Redis) || (repo == "rabbitmq" && cfg.Production.RabbitMQ) {
			repos = append(repos, repo)
		}
	}
	sort.Strings(repos)
	items := []outdatedItem{}
	for _, repo := range repos {
		running := retained[repo]
		item := outdatedItem{Kind: "infrastructure", Name: repo, Source: "vps", Current: running}
		if repo == "redis" || repo == "rabbitmq" {
			item.Source = "vps-signed-stack"
		}
		switch {
		case running == "" && item.Source == "vps":
			item.Status, item.Detail = outdatedUnknown, "the signed audit returned no comparable identity (legacy digest-only Caddy or unofficial image); shuttle setup --adopt converges it"
			items = append(items, item)
			continue
		case running == "":
			item.Status, item.Detail = outdatedNotChecked, "not in the deployed stack yet"
			items = append(items, item)
			continue
		case (repo == "redis" && !cfg.Production.Redis) || (repo == "rabbitmq" && !cfg.Production.RabbitMQ):
			// Still in the retained stack, but deploy no longer selects it.
			item.Status, item.Detail = outdatedNotChecked, "disabled in config.json, so no deploy converges it"
			items = append(items, item)
			continue
		}
		override := overrides[repo]
		exact := infrastructureOverrideIsExact(repo, override)
		available := override
		if !exact {
			available, err = outdatedInfrastructureTarget(ctx, repo, running, override)
			if err != nil {
				item.Status, item.Detail = outdatedUnknown, err.Error()
				items = append(items, item)
				continue
			}
		}
		item.Available = available
		_, runningDigest, _ := strings.Cut(running, "@")
		_, availableDigest, _ := strings.Cut(available, "@")
		item.Status = outdatedCurrent
		if exact {
			item.Detail = "pinned in config.json, never re-resolved"
		}
		if runningDigest != availableDigest {
			item.Status = outdatedAvailable
			if repo == "caddy" {
				item.Detail = "shuttle setup --adopt applies it (stop-first restart of the shared edge)"
			} else {
				item.Detail = "the next shuttle deploy applies it"
			}
		}
		items = append(items, item)
	}
	return items
}

// outdatedInfrastructureTarget is resolveInfrastructureImage without its
// fallback: when Docker Hub cannot be reached a deploy keeps the retained
// digest, but a report must say it does not know.
func outdatedInfrastructureTarget(ctx context.Context, repo, running, override string) (string, error) {
	tag, err := infrastructureTag(repo, running, override)
	if err != nil {
		return "", err
	}
	if old, err := officialTag(repo, running); err == nil && leadingMajor(tag) != leadingMajor(old) {
		return "", fmt.Errorf("config.json asks for %s %s while %s runs: a major change is a migration, deploy refuses it", repo, leadingMajor(tag), leadingMajor(old))
	}
	digest, err := infraResolverForRun.Resolve(ctx, repo, tag)
	if err != nil {
		return "", err
	}
	return resolvedInfrastructureReference(repo, tag, digest)
}
