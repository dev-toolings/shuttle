package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain resolves the temporary directory before any test creates one.
//
// The host-side stores this package tests refuse a path with a symlinked
// ancestor, on purpose: on the VPS that is how a planted link would redirect a
// root-owned write. On macOS, /var is a symlink to /private/var and t.TempDir
// lives under it, so every store test failed on the safety check instead of on
// what it tested, and the macOS CI job stayed red. Resolving TMPDIR once keeps
// the check intact and gives the tests the path the store will accept.
func TestMain(m *testing.M) {
	if resolved, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
		_ = os.Setenv("TMPDIR", resolved)
	}
	// Tests never contact Docker Hub. Production keeps the real resolver, while
	// every package test gets fixed official digests unless it installs its own
	// resolver to exercise a specific failure or response.
	infraResolverForRun = fakeInfraResolver{
		"redis:7-alpine":    "sha256:" + strings.Repeat("9", 64),
		"redis:8-alpine":    "sha256:" + strings.Repeat("a", 64),
		"rabbitmq:4-alpine": "sha256:" + strings.Repeat("c", 64),
		"registry:3":        "sha256:" + strings.Repeat("e", 64),
		"caddy:2":           "sha256:" + strings.Repeat("1", 64),
	}
	// Commands run their background update check from the root PersistentPreRun;
	// in tests it would call the real release origin and race with later tests.
	updateCheckEnabled = false
	os.Exit(m.Run())
}
