package cli

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/backup"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/backuplifecycle"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
)

func backupInvocation(args ...string) (string, error) {
	var out bytes.Buffer
	root := NewRootCommand()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{"backup"}, args...))
	err := root.Execute()
	return out.String(), err
}

func TestBackupScheduleCreateRequiresExplicitDowntime(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	body := fmt.Sprintf(`{"version":2,"app":"demo","database":{"version":18},"domain":"demo.example.com","server":{"host":"203.0.113.7","user":"deploy"},"deploy":{"compose_files":["docker-compose.yml"]},"services":{"web":{"port":3000,"healthcheck":{"type":"http","path":"/health"}}},"setup":{"operator_user":"ops","operator_public_key":%q}}`, writeOperatorPublicKey(t))
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"schedule", "--units-dir", dir, "--at", "02:00", "--", "create", "--output", dir, "--recipient", id.Recipient().String(), "--config", cfg, "--bucket", "example", "--region", "auto", "--volume", "demo_data"}
	if _, err := backupInvocation(args...); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("missing authorization: %v", err)
	}
	args = append(args, "--yes")
	if _, err := backupInvocation(args...); err != nil {
		t.Fatal(err)
	}
	service, err := os.ReadFile(filepath.Join(dir, "shuttle-backup-demo-create.service"))
	if err != nil || !bytes.Contains(service, []byte(`"backup" "create"`)) || !bytes.Contains(service, []byte(`"--bucket" "example"`)) {
		t.Fatalf("invalid capture unit: %v", err)
	}
	if _, err := backupInvocation(args...); err == nil {
		t.Fatal("overwrote units")
	}
}

func TestBackupScheduleDrillTimer(t *testing.T) {
	dir := t.TempDir()
	args := []string{"schedule", "--units-dir", dir, "--weekday", "Sun", "--at", "03:45", "--", "drill", "--output", dir, "--app", "demo", "--identity", "/private/key", "--verify-key", "/private/check", "--target", "ops@recovery", "--host-key", "SHA256:" + strings.Repeat("a", 43), "--yes"}
	if _, err := backupInvocation(append(args, "--target", "ops@recovery\nOther=value")...); err == nil {
		t.Fatal("multiline unit accepted")
	}
	if _, err := backupInvocation(args...); err != nil {
		t.Fatal(err)
	}
	timer, err := os.ReadFile(filepath.Join(dir, "shuttle-backup-demo-drill.timer"))
	if err != nil || !bytes.Contains(timer, []byte("OnCalendar=Sun *-*-* 03:45:00")) || !bytes.Contains(timer, []byte("Persistent=false")) {
		t.Fatalf("invalid timer: %v", err)
	}
}

func TestBackupDrillAndStatusFromSignedArchive(t *testing.T) {
	dir := t.TempDir()
	private, public, identity := filepath.Join(dir, "private"), filepath.Join(dir, "public"), filepath.Join(dir, "age")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(rootplan.GenerateKeyPair(private, public))
	key, err := rootplan.ReadPrivateKey(private)
	check(err)
	id, err := age.GenerateX25519Identity()
	check(err)
	check(os.WriteFile(identity, []byte(id.String()), 0600))
	var encrypted bytes.Buffer
	w, err := age.Encrypt(&encrypted, id.Recipient())
	check(err)
	tw := tar.NewWriter(w)
	write := func(name string, body []byte) {
		check(tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(body)), Mode: 0600}))
		_, err := tw.Write(body)
		check(err)
	}
	data := []byte(`{"app":"demo"}`)
	write("config.json", data)
	m, err := json.Marshal(backup.Manifest{Schema: backup.Schema, App: "demo", Postgres: 17, Files: []backup.File{{Path: "config.json", Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}}})
	check(err)
	write("manifest.json", m)
	check(tw.Close())
	check(w.Close())
	pin := "SHA256:" + strings.Repeat("a", 43)
	makeArchive := func(stamp, at, cloud string) string {
		path := filepath.Join(dir, "demo-"+stamp+"-123.tar.age")
		receipt := backup.Receipt{Schema: backup.Schema, App: "demo", Host: "source", HostKey: pin, CreatedAt: at, Bytes: int64(encrypted.Len()), SHA256: fmt.Sprintf("%x", sha256.Sum256(encrypted.Bytes()))}
		check(receipt.Sign(key))
		raw, err := json.Marshal(receipt)
		check(err)
		check(os.WriteFile(path, encrypted.Bytes(), 0600))
		check(os.WriteFile(path+".receipt.json", raw, 0600))
		record := backupLifecycleStatus{Schema: backupLifecycleSchema, App: "demo", Host: "source", HostKey: pin, CreatedAt: at, UpdatedAt: at, AttemptID: "backup-1", State: backuplifecycle.StateComplete, Phase: backuplifecycle.PhaseComplete, SourceCapture: "complete", Encryption: "complete", Receipt: "complete", Cloud: cloud, ArchiveSHA256: receipt.SHA256}
		check(persistLocalLifecycle(path+".status.json", record))
		return path
	}
	first, second := "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"
	makeArchive("20260101T000000", first, backuplifecycle.CloudComplete)
	latest := makeArchive("20260102T000000", second, backuplifecycle.CloudNotConfigured)
	old := runBackupRestore
	t.Cleanup(func() { runBackupRestore = old })
	calls := 0
	runBackupRestore = func(host, user string, port int, hostKey, app string, archive io.Reader) (string, error) {
		calls++
		if host != "recovery" || app != "demo" {
			t.Fatal("wrong recovery destination")
		}
		if _, err := backup.VerifyArchive(archive); err != nil {
			t.Fatal(err)
		}
		return `{"app":"demo","status":"verified","tables_verified":3,"volumes":{"demo_data":"isolated"}}`, nil
	}
	common := []string{"--app", "demo", "--output", dir, "--verify-key", public}
	args := append([]string{"drill", "--identity", identity, "--target", "ops@recovery"}, common...)
	if _, err := backupInvocation(append(args, "--host-key", pin, "--yes")...); err == nil {
		t.Fatal("source accepted as recovery host")
	}
	args = append(args, "--host-key", "SHA256:"+strings.Repeat("b", 43))
	_, err = backupInvocation(append(args, "--dry-run")...)
	check(err)
	if calls != 0 {
		t.Fatal("dry run reached recovery host")
	}
	_, err = backupInvocation(append(args, "--yes")...)
	check(err)
	if calls != 1 {
		t.Fatal("restore did not run once")
	}
	status := append([]string{"status", "--json"}, common...)
	out, err := backupInvocation(status...)
	check(err)
	var s backupSummary
	check(json.Unmarshal([]byte(out), &s))
	if s.Local != second || s.Cloud != first || s.Drill == nil || s.Drill.Tables != 3 || s.Drill.Volumes != 1 || s.Drill.Capture != second {
		t.Fatalf("wrong evidence: %s", out)
	}
	check(os.WriteFile(latest, make([]byte, encrypted.Len()), 0600))
	if _, err := backupInvocation(status...); err == nil {
		t.Fatal("damaged archive accepted")
	}
	if _, err := backupInvocation(append(args, "--yes")...); err == nil || calls != 1 {
		t.Fatal("damaged archive restored")
	}
}
