package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	gossh "golang.org/x/crypto/ssh"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBayControllerRefusesConflictingProxmoxGuest(t *testing.T) {
	c := bayController{VMID: 600, Node: "pve"}
	for _, g := range []builderGuest{{600, "other", "pve", "qemu"}, {601, builderVMName, "pve", "qemu"}, {600, builderVMName, "other", "qemu"}, {600, builderVMName, "pve", "lxc"}} {
		if _, err := c.guestExists([]builderGuest{g}); err == nil {
			t.Fatalf("claimed foreign guest %+v", g)
		}
	}
}

func TestBayControllerCreatesBuilderOnceAndResumes(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
shift 2
echo "$*" >> calls
case "$1 $2" in
 "cluster resources") if test -f cloned; then echo '[{"vmid":600,"type":"qemu","name":"shuttle-bay-builder","node":"pve"}]'; else echo '[]'; fi ;;
 "vm clone") touch cloned ;;
 "vm show") if test -f started; then state=running; tags=shuttle-bay; else state=stopped; tags=""; fi
 printf '{"config":{"name":"shuttle-bay-builder","description":"Shuttle Bay dedicated image builder and external HTTPS probe","memory":"12288","cores":6,"cpu":"host","tags":"%s"},"status":{"status":"%s"}}' "$tags" "$state" ;;
 "vm set") test -f cloned ;;
 "vm start") touch started ;;
 *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "pvecli"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	c := bayController{dir: dir, VMID: 600, Template: 9530, Node: "pve", PublicKey: filepath.Join(dir, "worker.pub")}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.PublicKey, gossh.MarshalAuthorizedKey(key), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := c.ensureBuilder(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil {
		t.Fatal(err)
	}
	calls := string(b)
	if strings.Count(calls, "vm clone ") != 1 || strings.Count(calls, "vm start ") != 1 || !strings.Contains(calls, "--cores 6 --set sockets=1 --set cpu=host --memory 12288") {
		t.Fatalf("unexpected provisioning:\n%s", calls)
	}
}

func TestBayControllerLeavesTerraformOwnedBuilderLifecycleToTerraform(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
shift 2
case "$1 $2" in
 "cluster resources") if test -f present; then echo '[{"vmid":600,"type":"qemu","name":"shuttle-bay-builder","node":"pve"}]'; else echo '[]'; fi ;;
 "vm show") printf '{"config":{"name":"shuttle-bay-builder","description":"Shuttle Bay dedicated image builder and external HTTPS probe","memory":"12288","cores":6,"cpu":"host","tags":"shuttle-bay"},"status":{"status":"%s"}}' "$(cat present)" ;;
 *) touch mutation; exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "pvecli"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	controller := bayController{dir: dir, VMID: 600, Node: "pve", Terraform: true}
	for _, status := range []string{"absent", "stopped", "running"} {
		if status != "absent" {
			if err := os.WriteFile(filepath.Join(dir, "present"), []byte(status), 0600); err != nil {
				t.Fatal(err)
			}
		}
		err := controller.ensureBuilder(t.Context())
		if status == "running" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "apply its Terraform configuration") {
			t.Fatalf("%s builder: %v", status, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "mutation")); !os.IsNotExist(err) {
		t.Fatal("Bay tried to manage the Terraform VM")
	}
}

func TestBayControllerCacheUsesOnlyOwnedRunningBuilder(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
shift 2
case "$1 $2" in
 "cluster resources") echo '[{"vmid":600,"type":"qemu","name":"shuttle-bay-builder","node":"pve"}]' ;;
 "vm show") printf '{"config":{"name":"shuttle-bay-builder","description":"%s","memory":"12288","cores":6,"cpu":"host","tags":"shuttle-bay"},"status":{"status":"%s"}}' "$BAY_TEST_OWNER" "$BAY_TEST_STATUS" ;;
 "vm agent") printf '%s\n' "$*" ;;
 *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "pvecli"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("BAY_TEST_OWNER", builderVMOwner)
	t.Setenv("BAY_TEST_STATUS", "running")
	c := bayController{VMID: 600, Node: "pve", dir: dir}
	for _, action := range []struct {
		prune bool
		args  string
	}{{false, "du"}, {true, "prune --all"}} {
		body, err := c.cache(t.Context(), action.prune)
		want := "vm agent exec 600 --wait 2m -- /usr/bin/docker --host unix:///var/run/docker.sock exec buildx_buildkit_shuttle-bay-builder0 buildctl " + action.args
		if got := strings.TrimSpace(string(body)); err != nil || got != want {
			t.Fatalf("cache call = %q, %v; want %q", got, err, want)
		}
	}
	t.Setenv("BAY_TEST_STATUS", "stopped")
	if _, err := c.cache(t.Context(), true); err == nil {
		t.Fatal("accepted prune on a stopped builder")
	}
	t.Setenv("BAY_TEST_STATUS", "running")
	t.Setenv("BAY_TEST_OWNER", "Another workload")
	if _, err := c.cache(t.Context(), true); err == nil {
		t.Fatal("accepted prune on a foreign builder")
	}
}

func TestBayCachePruneRequiresConfirmation(t *testing.T) {
	cmd := newBayCommand()
	cmd.SetArgs([]string{"cache", "prune", "--project", "demo"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "requires --yes") {
		t.Fatalf("cache prune without confirmation: %v", err)
	}
}
