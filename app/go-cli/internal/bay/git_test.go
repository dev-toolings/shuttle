package bay

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBaySourcesAreTheResolvedTree(t *testing.T) {
	repo := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=fixture", "GIT_COMMITTER_NAME=fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid", "GIT_COMMITTER_EMAIL=fixture@example.invalid")
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("%v: %s", e, b)
		}
		return strings.TrimSpace(string(b))
	}
	run("init", "-b", "main")
	if _, _, e := Resolve(t.Context(), repo, "main", true); e == nil || !strings.Contains(e.Error(), "first commit") {
		t.Fatalf("unborn: %v", e)
	}
	write := func(name, value string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(repo, name), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("Dockerfile", "FROM scratch")
	write("file", "first")
	write(".gitignore", "ignored\n")
	run("add", ".")
	run("commit", "-qm", "fixture")
	oid := run("rev-parse", "HEAD")
	run("tag", "same")
	run("branch", "same")
	other := filepath.Join(t.TempDir(), "other")
	run("worktree", "add", other, "same")
	write("file", "uncommitted")
	write("ignored", "private")
	if _, _, e := Resolve(t.Context(), repo, "main", true); e == nil {
		t.Fatal("accepted dirty target")
	}
	got, exists, e := Resolve(t.Context(), repo, "same", true)
	if e != nil || !exists || got != oid {
		t.Fatalf("worktree resolution: %q %v", got, e)
	}
	run("add", "file")
	run("commit", "-qm", "second")
	var b bytes.Buffer
	if e = Archive(t.Context(), repo, oid, "Dockerfile", &b); e != nil {
		t.Fatal(e)
	}
	tr := tar.NewReader(&b)
	seen := map[string]string{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(tr)
		if e != nil {
			t.Fatal(e)
		}
		seen[h.Name] = string(data)
	}
	if len(seen) != 3 || seen["file"] != "first" {
		t.Fatalf("unexpected archive: %v", seen)
	}
	if _, ok, e := Resolve(context.Background(), repo, "missing", false); e != nil || ok {
		t.Fatalf("absence: %v %v", ok, e)
	}
	if _, _, e := Resolve(t.Context(), t.TempDir(), "missing", false); e == nil {
		t.Fatal("treated unavailable git as absence")
	}
}

func TestBayNamesAcceptDigitLeadingApplication(t *testing.T) {
	request := Request{Action: "ls", Project: "2026-api"}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	identity, err := Names(request.Project, "repo", "feature/example", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(identity.Stack, "2026-api-p-") || !strings.HasPrefix(identity.Database, "app_2026_api_p_") {
		t.Fatalf("unexpected preview names: %+v", identity)
	}
	request.Project = "2026-api-"
	if err := request.Validate(); err == nil {
		t.Fatal("accepted a trailing hyphen in a Bay image repository component")
	}
}

func TestBayNamesAndRefSyntax(t *testing.T) {
	seen := map[string]bool{}
	for _, b := range []string{"feature/a", "feature-a", "Feature/A", "é", "a" + strings.Repeat("b", 190)} {
		n, e := Names("demo", "repo", b, "example.test")
		if e != nil || seen[n.Stack] || len(n.Database) > 63 || len(n.Stack+"_postgres_password_v1") > 64 {
			t.Fatalf("%s: %#v %v", b, n, e)
		}
		seen[n.Stack] = true
		// A single-level wildcard certificate must cover both preview hosts.
		for _, host := range []string{n.Host, n.APIHost} {
			if label, rest, _ := strings.Cut(host, "."); rest != "example.test" || !strings.HasSuffix(label, "-preview") {
				t.Fatalf("%s: host %s is not one label below the domain", b, host)
			}
		}
	}
	for _, b := range []string{"foo..bar", "HEAD", "-b", "foo/.bar", "main@{1}", "a:b", "x.lock", "feat//a", "a\nb"} {
		if ValidBranch(b) {
			t.Fatalf("accepted %q", b)
		}
	}
}
