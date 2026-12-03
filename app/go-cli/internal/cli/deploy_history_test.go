package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordDeployHistoryWritesSummaryAndPrunesAfterSevenDays(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(configDir, "shuttle", "history", "shop")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	stale := filepath.Join(dir, "2026-01-01_00-00-00-deploy.log")
	recent := filepath.Join(dir, "2026-01-02_00-00-00-deploy.log")
	unrelated := filepath.Join(dir, "notes.txt")
	for path, age := range map[string]time.Duration{stale: 8 * 24 * time.Hour, recent: 6 * 24 * time.Hour, unrelated: 30 * 24 * time.Hour} {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}

	startedAt := now.Add(-90 * time.Second)
	recordDeployHistory("shop", "swarm", startedAt, now, deployStageDurations{Build: 40 * time.Second, Push: 10 * time.Second, Promotion: 30 * time.Second}, errors.New("promotion failed\nrollback submitted"))

	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("history older than seven days was kept: %v", err)
	}
	for _, kept := range []string{recent, unrelated} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("%s was removed: %v", kept, err)
		}
	}
	written := filepath.Join(dir, startedAt.Local().Format("2006-01-02_15-04-05")+deployHistorySuffix)
	info, err := os.Stat(written)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("history mode = %v, want 0600", info.Mode().Perm())
	}
	body, err := os.ReadFile(written)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"status: failed\n", "total: 1m30s\n", "build: 40s\n", "push: 10s\n", "promotion: 30s\n", "error: promotion failed\n"} {
		if !strings.Contains(string(body), line) {
			t.Fatalf("history lacks %q:\n%s", line, body)
		}
	}
	if strings.Contains(string(body), "rollback submitted") {
		t.Fatalf("history kept more than the first error line:\n%s", body)
	}
}
