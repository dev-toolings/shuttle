package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
)

func releaseFixture(t *testing.T, rows []retainedRelease, status string, statusErr error) {
	t.Helper()
	old := releaseAudit
	t.Cleanup(func() { releaseAudit = old })
	body, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	releaseAudit = func(cfg *config.Config, mode, service string, lines int) (string, error) {
		if cfg.App != "demo" || service != "" || lines != 0 {
			t.Fatal("unexpected audit parameters")
		}
		switch mode {
		case "releases":
			return string(body), nil
		case "status":
			return status, statusErr
		default:
			t.Fatalf("unexpected action %s", mode)
			return "", nil
		}
	}
}

func releaseCommandOutput(t *testing.T, args ...string) string {
	t.Helper()
	root := NewRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{"releases", "--config", monitoringRecetteConfig(t)}, args...))
	if err := root.Execute(); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	return out.String()
}

func TestReleasesCommandWithSignedAuditFixture(t *testing.T) {
	a, b := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	rows := []retainedRelease{
		{ID: b, Slot: "current", Revision: "abc1234", Images: map[string]string{"demo_web": "repo@" + b, "demo_job": "jobs@" + a}},
		{ID: a, Slot: "previous", Images: map[string]string{"demo_web": "repo@" + a, "demo_old": "old@" + a}},
	}
	releaseFixture(t, rows, "demo_web\trepo@"+b+"\t1/1\ndemo_job\tjobs@"+a+"\t1/1\noperation=audit digest=x", nil)
	list := releaseCommandOutput(t)
	if !strings.Contains(list, "abc1234") || !strings.Contains(list, "match") || !strings.Contains(list, a) {
		t.Fatal(list)
	}
	var views []releaseView
	if err := json.Unmarshal([]byte(releaseCommandOutput(t, "list", "--json")), &views); err != nil || len(views) != 2 || views[0].Comparison != "match" || views[1].Comparison != "" {
		t.Fatalf("list: %+v %v", views, err)
	}
	detail := releaseCommandOutput(t, "show", b[7:19])
	if !strings.Contains(detail, "observed demo_web  repo@"+b) || !strings.Contains(detail, "retained demo_job") {
		t.Fatal(detail)
	}
	var changes []struct{ Service, Before, After string }
	if err := json.Unmarshal([]byte(releaseCommandOutput(t, "diff", a, b, "--json")), &changes); err != nil || len(changes) != 3 || changes[0].Service != "demo_job" || changes[0].Before != "" || changes[1].After != "" || changes[2].Before != "repo@"+a || changes[2].After != "repo@"+b {
		t.Fatalf("changes: %+v %v", changes, err)
	}
}

func TestReleasesObservedState(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	rows := []retainedRelease{{Slot: "current", ID: id, Images: map[string]string{"demo_web": "repo@" + id}}}
	for _, tc := range []struct {
		body, want string
		err        error
	}{
		{"", "unavailable", errors.New("SSH unavailable")},
		{"operation=audit", "unavailable", nil},
		{"demo_web\trepo@sha256:" + strings.Repeat("f", 64) + "\t1/1", "mismatch", nil},
	} {
		releaseFixture(t, rows, tc.body, tc.err)
		var view releaseView
		if err := json.Unmarshal([]byte(releaseCommandOutput(t, "show", id, "--json")), &view); err != nil || view.Comparison != tc.want {
			t.Fatalf("got %+v %v", view, err)
		}
	}
}

func TestReleasesRollbackSelection(t *testing.T) {
	cfg := &config.Config{App: "demo"}
	a, b := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	c := a[:19] + strings.Repeat("c", 52)
	images := map[string]string{"demo_web": "repo@" + a}
	rows := []retainedRelease{{ID: a, Slot: "current", Images: images}, {ID: b, Slot: "previous", Images: images}, {ID: c, Slot: "archived", Images: images}}
	releaseFixture(t, rows, "", nil)
	for id, want := range map[string]string{"": b, b[7:19]: b, c: c, c[7:20]: c} {
		got, err := selectRollbackRelease(cfg, id)
		if err != nil || got.ID != want {
			t.Fatalf("selector %q: %+v %v", id, got, err)
		}
	}
	for _, id := range []string{a, a[:19], b[7:18], strings.Repeat("d", 64), "../../invalid"} {
		if _, err := selectRollbackRelease(cfg, id); err == nil {
			t.Fatalf("accepted %q", id)
		}
	}
	releaseFixture(t, rows[:1], "", nil)
	if _, err := selectRollbackRelease(cfg, ""); err == nil {
		t.Fatal("missing previous release accepted")
	}
}

func TestReleasesRefuseComposeAndLegacyHelpers(t *testing.T) {
	old := releaseAudit
	t.Cleanup(func() { releaseAudit = old })
	releaseAudit = func(*config.Config, string, string, int) (string, error) {
		return "", errors.New("unsupported audit operation")
	}
	cfg := &config.Config{}
	if _, err := readReleases(cfg); err == nil || !strings.Contains(err.Error(), "helper update") {
		t.Fatal(err)
	}
	cfg.Deploy.Strategy = config.StrategyCompose
	if _, err := readReleases(cfg); err == nil || !strings.Contains(err.Error(), "managed Swarm") {
		t.Fatal(err)
	}
}
