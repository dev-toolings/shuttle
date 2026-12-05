package release

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestReleaseTargetsDisableCGO(t *testing.T) {
	script, err := os.ReadFile("../../../../scripts/build-go.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, targets, ok := strings.Cut(string(script), "\nbuild() {\n")
	if !ok {
		t.Fatal("release build function is missing")
	}
	targets, _, ok = strings.Cut(targets, "\ncd \"$DIST\"")
	if !ok {
		t.Fatal("release target list is missing")
	}
	// Execute only the target list and its command wrapper with a fake Go command.
	shell := `go() { printf '%s/%s CGO_ENABLED=%s\n' "$GOOS" "$GOARCH" "$CGO_ENABLED"; }` + "\nbuild() {\n" + targets
	out, err := exec.Command("sh", "-ec", shell).CombinedOutput()
	if err != nil {
		t.Fatalf("release targets: %v\n%s", err, out)
	}
	want := "linux/amd64 CGO_ENABLED=0\nlinux/arm64 CGO_ENABLED=0\ndarwin/arm64 CGO_ENABLED=0\ndarwin/amd64 CGO_ENABLED=0\n"
	if string(out) != want {
		t.Fatalf("release target flags:\n%s\nwant:\n%s", out, want)
	}
}
