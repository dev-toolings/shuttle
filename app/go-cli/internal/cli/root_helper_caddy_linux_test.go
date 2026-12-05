package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRootCaddyRejectedReloadRestoresFragments(t *testing.T) {
	const app = "demo-core"
	candidate, err := caddyRouteFragment(app, []byte(routeStack))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"50-demo-core.caddy", "demo-core.caddy", ""} {
		t.Run("previous="+file, func(t *testing.T) {
			dir := t.TempDir()
			current := filepath.Join(dir, "50-demo-core.caddy")
			legacy := filepath.Join(dir, "demo-core.caddy")
			const previous = "api.example.com {\n  respond old\n}\n"
			if file != "" {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(previous), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			assertFragment := func(path, want string) {
				t.Helper()
				got, err := os.ReadFile(path)
				if want == "" && !os.IsNotExist(err) || want != "" && (err != nil || string(got) != want) {
					t.Errorf("%s = %q, %v; want %q", filepath.Base(path), got, err, want)
				}
			}
			assertRestored := func() {
				t.Helper()
				for _, path := range []string{current, legacy} {
					want := ""
					if filepath.Base(path) == file {
						want = previous
					}
					assertFragment(path, want)
				}
			}
			rejected := errors.New("reload rejected")
			reloads := 0
			err := applyRootCaddyRouteShared(app, []byte(routeStack), dir, func() error {
				reloads++
				if reloads == 1 {
					assertFragment(current, candidate)
					assertFragment(legacy, "")
					return rejected
				}
				assertRestored()
				return nil
			})
			if !errors.Is(err, rejected) || reloads != 2 {
				t.Errorf("reloads = %d, error = %v; want rejected candidate and restored reload", reloads, err)
			}
			assertRestored()
		})
	}
}
