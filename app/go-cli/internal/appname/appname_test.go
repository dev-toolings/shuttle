package appname

import (
	"regexp"
	"strings"
	"testing"
)

func TestPatternAcceptsUnderscoreAndKeepsTheOldHyphenNames(t *testing.T) {
	pattern := regexp.MustCompile("^" + Pattern + "$")
	for _, name := range []string{"front", "front_web", "api-core", "1demo", "2026-api"} {
		if !pattern.MatchString(name) {
			t.Fatalf("app %q must match", name)
		}
	}
	for _, name := range []string{"", "Front", strings.Repeat("a", 64), "_front"} {
		if pattern.MatchString(name) {
			t.Fatalf("app %q must not match", name)
		}
	}
}

func TestPostgresIdentifierKeepsHyphenNamesAndSeparatesUnderscores(t *testing.T) {
	cases := map[string]string{
		"shuttle-smoke": "shuttle_smoke",
		"2026-api":      "app_2026_api",
		"0026":          "app_0026",
		"api-core":      "api_core",
		"front-web":     "front_web",
		"front_web":     "front__web",
		"front":         "front",
	}
	for app, want := range cases {
		if got := PostgresIdentifier(app); got != want {
			t.Fatalf("PostgresIdentifier(%q) = %q, want %q", app, got, want)
		}
	}
	long := strings.Repeat("a", 63)
	if got := PostgresIdentifier(long); got != long {
		t.Fatalf("63-character name was truncated: %q", got)
	}
	digit := "1" + strings.Repeat("a", 62)
	want := "app_1" + strings.Repeat("a", 58)
	if got := PostgresIdentifier(digit); got != want {
		t.Fatalf("digit-leading name = %q, want %q", got, want)
	}
}
