package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/version"
)

func outdatedDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// fakeBaseResolver keeps the registry client's contract: Resolve returns a
// full pinned reference, ResolveTag only the digest.
type fakeBaseResolver struct {
	latest map[string]string
	tags   map[string]string
	calls  *[]string
}

func (f fakeBaseResolver) Resolve(_ context.Context, image, major, suffix string) (string, error) {
	*f.calls = append(*f.calls, "resolve "+image+" "+major+" "+suffix)
	if answer, ok := f.latest[image]; ok {
		return answer, nil
	}
	return "", errors.New("registry unreachable")
}

func (f fakeBaseResolver) ResolveTag(_ context.Context, image, tag string) (string, error) {
	*f.calls = append(*f.calls, "tag "+image+":"+tag)
	if digest, ok := f.tags[image+":"+tag]; ok {
		return digest, nil
	}
	return "", errors.New("registry unreachable")
}

func stubBaseResolver(t *testing.T, latest, tags map[string]string) *[]string {
	t.Helper()
	calls := &[]string{}
	previous := outdatedBaseResolver
	outdatedBaseResolver = fakeBaseResolver{latest, tags, calls}
	t.Cleanup(func() { outdatedBaseResolver = previous })
	return calls
}

func writeOutdatedDockerfile(t *testing.T, dir, name string, lines ...string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func outdatedSummary(items []outdatedItem) string {
	lines := []string{}
	for _, item := range items {
		lines = append(lines, item.Status+" "+item.Name)
	}
	return strings.Join(lines, "\n")
}

func silenceStdout(t *testing.T) {
	t.Helper()
	stdout := os.Stdout
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = devNull
	t.Cleanup(func() { os.Stdout = stdout; devNull.Close() })
}

func TestOutdatedBaseImagesFollowTheDockerfileReleaseLine(t *testing.T) {
	path := writeOutdatedDockerfile(t, t.TempDir(), "Dockerfile",
		"FROM node:24.11.1-alpine@"+outdatedDigest("a")+" AS deps",
		"FROM deps AS build",
		"FROM --platform=$BUILDPLATFORM ghcr.io/astral-sh/uv:0.9.2-python3.13-trixie-slim@"+outdatedDigest("b")+" AS uv",
		"FROM caddy:2-alpine@"+outdatedDigest("c"),
		"FROM node:24-alpine",
		"FROM registry.example.com/team/base:1.0.0@"+outdatedDigest("d"),
	)
	calls := stubBaseResolver(t, map[string]string{
		"node":                 "node:24.12.0-alpine@" + outdatedDigest("e"),
		"ghcr.io/astral-sh/uv": "ghcr.io/astral-sh/uv:0.9.2-python3.13-trixie-slim@" + outdatedDigest("b"),
	}, map[string]string{"caddy:2-alpine": outdatedDigest("c")})

	items := outdatedBaseImages(context.Background(), outdatedDockerfile{path: path, declared: true})

	want := "outdated node\ncurrent ghcr.io/astral-sh/uv\ncurrent caddy\nnot-checked node:24-alpine\nnot-checked registry.example.com/team/base"
	if got := outdatedSummary(items); got != want {
		t.Fatalf("items:\n%s\nwant:\n%s", got, want)
	}
	wantCalls := "resolve node 24 -alpine\nresolve ghcr.io/astral-sh/uv 0 -python3.13-trixie-slim\ntag caddy:2-alpine"
	if got := strings.Join(*calls, "\n"); got != wantCalls {
		t.Fatalf("lookups:\n%s\nwant:\n%s", got, wantCalls)
	}
	if items[0].Available != "node:24.12.0-alpine@"+outdatedDigest("e") || !strings.Contains(items[0].Detail, path) {
		t.Fatalf("outdated item does not name the new identity and the file: %+v", items[0])
	}
	if items[2].Available != "caddy:2-alpine@"+outdatedDigest("c") {
		t.Fatalf("a moving tag must be reported as a full reference: %+v", items[2])
	}
}

// The PHP presets pass their runtime through a global ARG; a build argument in
// config.json overrides that default, as it does in the build. A FROM whose
// argument has no readable value is a lookup that could not run.
func TestOutdatedBaseImagesReadTheRuntimeFromItsArg(t *testing.T) {
	path := writeOutdatedDockerfile(t, t.TempDir(), "Dockerfile",
		"# syntax=docker/dockerfile:1",
		"ARG SHUTTLE_PHP_RUNTIME=dunglas/frankenphp:1.9.1-php8.4@"+outdatedDigest("a"),
		"ARG NODE_RUNTIME=node:22.1.0-alpine@"+outdatedDigest("b"),
		"FROM ${SHUTTLE_PHP_RUNTIME} AS base",
		"FROM $NODE_RUNTIME AS assets",
		"FROM ${UNDECLARED}",
		"FROM ${EMPTY}",
	)
	stubBaseResolver(t, map[string]string{
		"dunglas/frankenphp": "dunglas/frankenphp:1.9.2-php8.4@" + outdatedDigest("c"),
		"node":               "node:24.12.0-alpine@" + outdatedDigest("d"),
	}, nil)

	items := outdatedBaseImages(context.Background(), outdatedDockerfile{path, map[string]string{"NODE_RUNTIME": "node:24.12.0-alpine@" + outdatedDigest("d"), "EMPTY": "${OUTDATED_TEST_UNSET}"}, true})

	want := "outdated dunglas/frankenphp\ncurrent node\nunknown ${UNDECLARED}\nunknown ${EMPTY}"
	if got := outdatedSummary(items); got != want {
		t.Fatalf("items:\n%s\nwant:\n%s", got, want)
	}
}

func TestOutdatedMissingDockerfileFailsOnlyWhenDeclared(t *testing.T) {
	dir := t.TempDir()
	if got := outdatedBaseImages(context.Background(), outdatedDockerfile{path: filepath.Join(dir, "Dockerfile")}); got[0].Status != outdatedNotChecked {
		t.Fatalf("the default path filled in by config.Load must not fail an app that builds nothing: %+v", got)
	}
	if got := outdatedBaseImages(context.Background(), outdatedDockerfile{path: filepath.Join(dir, "web.Dockerfile"), declared: true}); got[0].Status != outdatedUnknown {
		t.Fatalf("a declared Dockerfile that is missing is a lookup that could not run: %+v", got)
	}
}

// Two build services can share one Dockerfile with different arguments; each
// image they name is checked.
func TestOutdatedChecksEachImageOfASharedDockerfile(t *testing.T) {
	dir := t.TempDir()
	writeOutdatedDockerfile(t, dir, "Dockerfile", "ARG BASE", "FROM ${BASE}")
	stubBaseResolver(t, map[string]string{"node": "node:24.12.0-alpine@" + outdatedDigest("e"), "python": "python:3.14.1-slim@" + outdatedDigest("f")}, nil)
	cfg := &config.Config{Deploy: config.Deploy{Strategy: config.StrategyCompose}, Build: config.Build{Services: map[string]config.BuildService{
		"api":    {Context: dir, Args: map[string]string{"BASE": "python:3.14.0-slim@" + outdatedDigest("a")}},
		"web":    {Context: dir, Args: map[string]string{"BASE": "node:24.11.1-alpine@" + outdatedDigest("b")}},
		"worker": {Context: dir, Args: map[string]string{"BASE": "node:24.11.1-alpine@" + outdatedDigest("b")}},
	}}}

	items := collectOutdated(context.Background(), cfg, nil, nil)

	want := "not-checked shuttle\noutdated python\noutdated node\nnot-checked vps"
	if got := outdatedSummary(items); got != want {
		t.Fatalf("items:\n%s\nwant:\n%s", got, want)
	}
}

func TestDoctorOutdatedExpandsBuildArgsFromTheDeployEnvFile(t *testing.T) {
	dir := t.TempDir()
	writeOutdatedDockerfile(t, dir, "Dockerfile", "ARG BASE", "FROM ${BASE}")
	envFile := filepath.Join(dir, "build.env")
	if err := os.WriteFile(envFile, []byte("OUTDATED_TEST_BASE=node:24.11.1-alpine@"+outdatedDigest("b")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Unsetenv("OUTDATED_TEST_BASE") })
	calls := stubBaseResolver(t, map[string]string{"node": "node:24.11.1-alpine@" + outdatedDigest("b")}, nil)
	cfg := &config.Config{Deploy: config.Deploy{Strategy: config.StrategyCompose, EnvFile: envFile}, Build: config.Build{Services: map[string]config.BuildService{
		"web": {Context: dir, Args: map[string]string{"BASE": "${OUTDATED_TEST_BASE:-node:22.1.0-alpine@" + outdatedDigest("a") + "}"}},
	}}}
	silenceStdout(t)

	if err := runDoctorOutdated(cfg, "json", nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*calls, "\n"); got != "resolve node 24 -alpine" {
		t.Fatalf("the image named by the env file was not the one checked: %s", got)
	}
}

func TestOutdatedInfrastructureFollowsTheDeployRules(t *testing.T) {
	previous := infraResolverForRun
	infraResolverForRun = fakeInfraResolver{
		"caddy:2":             outdatedDigest("2"),
		"rabbitmq:4.1-alpine": outdatedDigest("4"),
	}
	t.Cleanup(func() { infraResolverForRun = previous })
	pinnedRedis := "redis:7.4.2-alpine@" + outdatedDigest("a")
	cfg := &config.Config{}
	cfg.Production.Redis, cfg.Production.RabbitMQ = true, true
	cfg.Production.RedisImage = pinnedRedis
	cfg.Production.RabbitMQImage = "rabbitmq:4.1-alpine"
	retained := map[string]string{
		"redis":    pinnedRedis,
		"caddy":    "caddy:2@" + outdatedDigest("b"),
		"rabbitmq": "rabbitmq:4.0.9-alpine@" + outdatedDigest("c"),
	}

	items := outdatedInfrastructure(context.Background(), cfg, func(*config.Config) (map[string]string, error) { return retained, nil })

	want := []struct{ name, status, detail, available string }{
		{"caddy", outdatedAvailable, "shuttle setup --adopt", "caddy:2@" + outdatedDigest("2")},
		// The override's tag is what deploy resolves, not the running one.
		{"rabbitmq", outdatedAvailable, "next shuttle deploy", "rabbitmq:4.1-alpine@" + outdatedDigest("4")},
		{"redis", outdatedCurrent, "pinned in config.json", pinnedRedis},
		// Setup always installs the registry: missing from the audit is unknown.
		{"registry", outdatedUnknown, "no comparable identity", ""},
	}
	if len(items) != len(want) {
		t.Fatalf("items = %+v", items)
	}
	for i, w := range want {
		item := items[i]
		if item.Name != w.name || item.Status != w.status || !strings.Contains(item.Detail, w.detail) || item.Available != w.available {
			t.Fatalf("item %d = %+v, want %+v", i, item, w)
		}
	}
}

func TestOutdatedInfrastructureNeverProposesAMajorChange(t *testing.T) {
	previous := infraResolverForRun
	t.Cleanup(func() { infraResolverForRun = previous })
	cfg := &config.Config{}
	cfg.Production.Redis = true
	cfg.Production.RedisImage = "redis:8-alpine"
	retained := map[string]string{"redis": "redis:7-alpine@" + outdatedDigest("a"), "caddy": "caddy:2@" + outdatedDigest("b"), "registry": "registry:3@" + outdatedDigest("c")}
	infraResolverForRun = fakeInfraResolver{"redis:8-alpine": outdatedDigest("1"), "caddy:2": outdatedDigest("b"), "registry:3": outdatedDigest("c")}

	items := outdatedInfrastructure(context.Background(), cfg, func(*config.Config) (map[string]string, error) { return retained, nil })

	if got := outdatedSummary(items); got != "current caddy\nunknown redis\ncurrent registry" {
		t.Fatalf("items:\n%s", got)
	}
	if !strings.Contains(items[1].Detail, "migration") {
		t.Fatalf("redis detail = %q", items[1].Detail)
	}
}

func TestOutdatedInfrastructureWithoutAuditIsNotACleanResult(t *testing.T) {
	items := outdatedInfrastructure(context.Background(), &config.Config{}, func(*config.Config) (map[string]string, error) {
		return nil, errors.New("helper unreachable")
	})
	if len(items) != 1 || items[0].Status != outdatedUnknown || !strings.Contains(items[0].Detail, "helper unreachable") {
		t.Fatalf("items = %+v", items)
	}
}

func TestOutdatedShuttleComparesReleaseBuildsOnly(t *testing.T) {
	latest := func(value string, err error) func() (string, error) {
		return func() (string, error) { return value, err }
	}
	cases := []struct {
		current string
		latest  func() (string, error)
		status  string
	}{
		{"dev", latest("v0.2.0", nil), outdatedNotChecked},
		{"0.1.0", latest("v0.2.0", nil), outdatedAvailable},
		{"v0.2.0", latest("v0.2.0", nil), outdatedCurrent},
		{"v0.3.0", latest("v0.2.0", nil), outdatedCurrent},
		{"v0.2.0", latest("", errors.New("offline")), outdatedUnknown},
	}
	for _, tc := range cases {
		if got := outdatedShuttle(tc.current, tc.latest); got.Status != tc.status {
			t.Fatalf("current %s: status %s, want %s (%+v)", tc.current, got.Status, tc.status, got)
		}
	}
}

func TestDoctorOutdatedFailsOnlyWhenALookupCouldNotRun(t *testing.T) {
	dir := t.TempDir()
	writeOutdatedDockerfile(t, dir, "Dockerfile", "FROM node:24.11.1-alpine@"+outdatedDigest("a"))
	previousVersion := version.Version
	version.Version = "dev"
	t.Cleanup(func() { version.Version = previousVersion })
	cfg := &config.Config{Deploy: config.Deploy{Strategy: config.StrategyCompose, EnvFile: filepath.Join(dir, "absent.env")}, Build: config.Build{Context: dir, Dockerfile: "Dockerfile"}}
	noAudit := func(*config.Config) (map[string]string, error) {
		t.Fatal("compose strategy must not run the signed audit")
		return nil, nil
	}
	silenceStdout(t)

	stubBaseResolver(t, map[string]string{"node": "node:24.12.0-alpine@" + outdatedDigest("e")}, nil)
	if err := runDoctorOutdated(cfg, "json", noAudit, nil); err != nil {
		t.Fatalf("an outdated image is a finding, not a failure: %v", err)
	}
	stubBaseResolver(t, nil, nil)
	if err := runDoctorOutdated(cfg, "console", noAudit, nil); err == nil || !strings.Contains(err.Error(), "not evidence of being current") {
		t.Fatalf("an unanswered lookup must fail the diagnostic, got %v", err)
	}
}

func TestDoctorOutdatedFlagIsRegistered(t *testing.T) {
	command := newDoctorCommand()
	if flag := command.Flags().Lookup("outdated"); flag == nil || flag.DefValue != "false" {
		t.Fatal("expected doctor --outdated flag, off by default")
	}
}

// Global ARGs expand in order, like Docker: an ARG built from another one and a
// FROM that only partly uses an ARG both name a real image. A FROM continued on
// the next line is not read, so it is unknown rather than skipped.
func TestOutdatedBaseImagesExpandArgsLikeDocker(t *testing.T) {
	path := writeOutdatedDockerfile(t, t.TempDir(), "Dockerfile",
		"ARG NODE_VERSION=24.11.1",
		"ARG NODE_IMAGE=node:${NODE_VERSION}-alpine@"+outdatedDigest("a"),
		"ARG PY_MINOR",
		"ARG EMPTY=",
		"FROM ${NODE_IMAGE} AS assets",
		"FROM python:3.${PY_MINOR}.0-slim@"+outdatedDigest("b"),
		"FROM python:3.${UNSET:-14}.0-slim@"+outdatedDigest("b"),
		"FROM python:3.${EMPTY}14.0-slim@"+outdatedDigest("b"),
		"FROM python:3.${UNSET:-$PY_MINOR}.0-slim@"+outdatedDigest("b"),
		"FROM ${EMPTY:+${PY_MINOR}}python:3.14.0-slim@"+outdatedDigest("b"),
		// Docker expands this to "", not to "14": the tag it names does not exist.
		"FROM python:3.${UNSET:+14:-14}.0-slim@"+outdatedDigest("b"),
		"FROM --platform=linux/amd64 \\",
		"    node:24.11.1-alpine@"+outdatedDigest("a"),
	)
	calls := stubBaseResolver(t, map[string]string{
		"node":   "node:24.11.1-alpine@" + outdatedDigest("a"),
		"python": "python:3.14.0-slim@" + outdatedDigest("b"),
	}, nil)

	items := outdatedBaseImages(context.Background(), outdatedDockerfile{path, map[string]string{"PY_MINOR": "14"}, true})

	want := "current node\ncurrent python\ncurrent python\nunknown python:3.${EMPTY}14.0-slim@" + outdatedDigest("b") + "\ncurrent python\nunknown ${EMPTY:+${PY_MINOR}}python:3.14.0-slim@" + outdatedDigest("b") + "\nunknown python\nunknown \\"
	if got := outdatedSummary(items); got != want {
		t.Fatalf("items:\n%s\nwant:\n%s", got, want)
	}
	// The resolver answers per image, so the exact expanded references are
	// checked here, not only the release line that was looked up.
	for i, want := range map[int]string{
		1: "python:3.14.0-slim@" + outdatedDigest("b"),
		2: "python:3.14.0-slim@" + outdatedDigest("b"),
		4: "python:3.14.0-slim@" + outdatedDigest("b"),
	} {
		if items[i].Current != want {
			t.Fatalf("item %d expanded to %q, want %q", i, items[i].Current, want)
		}
	}
	if got := strings.Join(*calls, "\n"); got != "resolve node 24 -alpine\nresolve python 3 -slim\nresolve python 3 -slim\nresolve python 3 -slim\ntag python:3..0-slim" {
		t.Fatalf("lookups:\n%s", got)
	}
}

// Redis still in the retained stack but disabled in config.json is not
// selected by the next deploy, so no deploy is promised for it.
func TestOutdatedInfrastructureSkipsServicesDeployNoLongerSelects(t *testing.T) {
	previous := infraResolverForRun
	infraResolverForRun = fakeInfraResolver{"redis:8-alpine": outdatedDigest("1"), "caddy:2": outdatedDigest("b"), "registry:3": outdatedDigest("c")}
	t.Cleanup(func() { infraResolverForRun = previous })
	retained := map[string]string{"redis": "redis:8-alpine@" + outdatedDigest("a"), "caddy": "caddy:2@" + outdatedDigest("b"), "registry": "registry:3@" + outdatedDigest("c")}

	items := outdatedInfrastructure(context.Background(), &config.Config{}, func(*config.Config) (map[string]string, error) { return retained, nil })

	if got := outdatedSummary(items); got != "current caddy\nnot-checked redis\ncurrent registry" {
		t.Fatalf("items:\n%s", got)
	}
	if !strings.Contains(items[1].Detail, "disabled in config.json") {
		t.Fatalf("redis detail = %q", items[1].Detail)
	}
}
