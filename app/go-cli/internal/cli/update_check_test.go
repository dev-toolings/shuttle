package cli

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Every command runs the root PersistentPreRun. Its background update check
// called the release origin and read version.Version from a goroutine that
// outlived the test, so a later test that set version.Version raced with it
// (macOS race job on main, bc1c1ee). Package tests must never start it.
func TestPackageTestsNeverStartTheBackgroundUpdateCheck(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer server.Close()
	allowInsecureUpdateForTests = true
	t.Cleanup(func() { allowInsecureUpdateForTests = false })
	t.Setenv("SHUTTLE_SITE_URL", server.URL)
	t.Setenv("HOME", t.TempDir())

	cmd := NewRootCommand()
	cmd.PersistentPreRun(cmd, nil)

	time.Sleep(300 * time.Millisecond)
	if got := hits.Load(); got != 0 {
		t.Fatalf("background update check called the release origin %d time(s) during package tests", got)
	}
}
