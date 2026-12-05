//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
)

func TestBayFullOrdersAPIPublicationBeforeWebBuild(t *testing.T) {
	testBayFullPublicationOrder(t, false)
}

func TestBayFullBuildsRuntimeWebBeforeAPIIsPublic(t *testing.T) {
	testBayFullPublicationOrder(t, true)
}

func testBayFullPublicationOrder(t *testing.T, runtimeOnly bool) {
	t.Helper()
	h := testBay(t)
	oldObserved := bayObserved
	t.Cleanup(func() { bayObserved = oldObserved })
	bayObserved = func(context.Context, string, map[string]string) (bool, error) { return true, nil }
	oldVolumes := bayImageVolumes
	t.Cleanup(func() { bayImageVolumes = oldVolumes })
	bayImageVolumes = func(context.Context, string, string) (map[string]json.RawMessage, error) { return nil, nil }
	h.policy.Repositories["frontend"] = "/srv/front"
	web := h.policy.Components["web"]
	web.Repo = "frontend"
	web.APIBindingRuntimeOnly = runtimeOnly
	h.policy.Components["web"] = web
	h.policy.Remotes = map[string]string{"repo": "https://git.example.test/demo"}
	docker, wait, worker, manifest, probe := bayDocker, bayWaitStack, bayWorker, bayManifestAvailable, bayExternalProbe
	dir, hosts, reload, shared := bayCaddyDir, bayActiveHosts, bayReload, bayShared
	t.Cleanup(func() {
		bayDocker, bayWaitStack, bayWorker, bayManifestAvailable, bayExternalProbe = docker, wait, worker, manifest, probe
		bayCaddyDir, bayActiveHosts, bayReload, bayShared = dir, hosts, reload, shared
	})
	var events []string
	var active []string
	var webArgs map[string]string
	webStarted := make(chan struct{})
	bayCaddyDir = t.TempDir()
	bayShared = func(f func() error) error { return f() }
	bayActiveHosts = func(context.Context) ([]string, error) { return active, nil }
	bayReload = func(time.Duration) error {
		active = nil
		f, e := filepath.Glob(filepath.Join(bayCaddyDir, "*.caddy"))
		if e != nil {
			return e
		}
		for _, p := range f {
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			for _, a := range caddyFragmentSiteAddresses(string(b)) {
				active = append(active, bayClaimHost(a))
			}
		}
		return nil
	}
	bayDocker = func(ctx context.Context, in io.Reader, a ...string) (string, error) {
		switch {
		case a[0] == "node":
			return "node-id", nil
		case len(a) > 1 && a[1] == "inspect":
			return "", fmt.Errorf("no such %s: %s", a[0], a[len(a)-1])
		case len(a) > 1 && a[1] == "ls":
			return "", nil
		case a[0] == "stack" && a[1] == "deploy":
			return "", nil
		default:
			t.Fatalf("unexpected Docker call %v", a)
			return "", nil
		}
	}
	remoteOK := true
	remoteExists := true
	bayWorker = func(ctx context.Context, u string, w bayWork) (bayWorkResult, error) {
		switch w.Action {
		case "resolve":
			return bayWorkResult{Commit: bayHash(w.Repo + w.Branch), Exists: true}, nil
		case "remote":
			if !remoteOK {
				return bayWorkResult{}, errors.New("offline")
			}
			return bayWorkResult{Exists: remoteExists}, nil
		case "build":
			if runtimeOnly && w.Repo == "/srv/repo" {
				select {
				case <-webStarted:
				case <-time.After(time.Second):
					return bayWorkResult{}, errors.New("API build started without starting the web build")
				}
			}
			events = append(events, "build "+w.Repo)
			if w.Repo == "/srv/front" {
				webArgs = w.Args
				close(webStarted)
			}
			return bayWorkResult{Digest: "sha256:" + strings.Repeat("a", 64)}, nil
		default:
			t.Fatalf("unexpected worker action %s", w.Action)
			return bayWorkResult{}, nil
		}
	}
	bayWaitStack = func(app, path string, _ time.Time, _ time.Duration) error {
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		services, e := rootStackServices(app, b)
		if e != nil {
			return e
		}
		events = append(events, fmt.Sprintf("converged %d", len(services)))
		return nil
	}
	bayManifestAvailable = func(context.Context, string, string) (bool, error) { return true, nil }
	bayExternalProbe = func(ctx context.Context, ssh, user, generation, host, health string) error {
		if generation == "" || health != "/health" {
			t.Fatal("missing proof parameters")
		}
		for _, v := range active {
			if v == host {
				events = append(events, "https "+host)
				return nil
			}
		}
		return errors.New("unpublished")
	}
	req := bay.Request{Action: "up", Project: h.project, Branch: "feature", Profile: "full", Refs: map[string]string{"frontend": "web-feature"}}
	nonce, _ := coord.NewID()
	p, e := rootplan.NewBay(req, nonce, h.owner, h.owner, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	msg, e := h.mutate(t.Context(), p, req, nil)
	if e != nil {
		t.Fatal(e)
	}
	id, _ := bay.Names(h.project, "repo", req.Branch, h.policy.Domain)
	want := "build /srv/repo,converged 2,https " + id.APIHost + ",build /srv/front,converged 3,https " + id.Host
	wantAPI := "https://" + id.APIHost
	if runtimeOnly {
		want = "build /srv/front,build /srv/repo,converged 2,converged 3,https " + id.APIHost + ",https " + id.Host
		wantAPI = ""
	}
	if strings.Join(events, ",") != want || webArgs["API_ORIGIN"] != wantAPI || !strings.Contains(msg, id.Host) {
		t.Fatalf("events %v, binding %v, result %s", events, webArgs, msg)
	}
	r, e := h.read(h.recordPath(id.Key))
	if e != nil || r.Phase != "ready" || r.Refs["frontend"] != "web-feature" || len(r.Images) != 2 {
		t.Fatalf("incomplete on-host result: %v %v", r, e)
	}
	remoteOK = false
	if gone, e := h.expiredOrGone(t.Context(), r); gone || e == nil {
		t.Fatal("outage became branch deletion")
	}
	remoteOK = true
	remoteExists = false
	if gone, e := h.expiredOrGone(t.Context(), r); !gone || e != nil {
		t.Fatal("confirmed removal ignored")
	}
}

func TestBayTunnelSetupKeepsListenersOnOverlay(t *testing.T) {
	normal := setupCaddyStack("caddy", config.Caddy{})
	tunnel := setupCaddyStack("caddy", config.Caddy{TunnelOnly: true})
	if !strings.Contains(normal, "published: 443") || strings.Contains(tunnel, "published:") || !strings.Contains(tunnel, "networks: [caddy_network]") {
		t.Fatal("tunnel-only setup port contract changed")
	}
}

func TestBayRuntimeWebReusesAttestedImageAcrossAPIRevisions(t *testing.T) {
	h := testBay(t)
	web := h.policy.Components["web"]
	web.Repo = "frontend"
	web.APIBindingRuntimeOnly = true
	h.policy.Components["web"] = web
	h.policy.Repositories["frontend"] = "/srv/frontend"
	oldWorker, oldAvailable, oldShared := bayWorker, bayManifestAvailable, bayShared
	oldDocker, oldDelete := bayDocker, bayDeleteManifest
	t.Cleanup(func() {
		bayWorker, bayManifestAvailable, bayShared = oldWorker, oldAvailable, oldShared
		bayDocker, bayDeleteManifest = oldDocker, oldDelete
	})
	bayShared = func(f func() error) error { return f() }
	bayDocker = func(context.Context, io.Reader, ...string) (string, error) {
		return "", errors.New("shared image should remain on the node")
	}
	bayDeleteManifest = func(context.Context, string, string) error {
		return errors.New("shared manifest should remain in the registry")
	}
	builds := 0
	bayWorker = func(_ context.Context, _ string, w bayWork) (bayWorkResult, error) {
		builds++
		if _, ok := w.Args["API_ORIGIN"]; ok {
			t.Fatalf("runtime API binding passed to build: %v", w.Args)
		}
		return bayWorkResult{Digest: "sha256:" + strings.Repeat("a", 64)}, nil
	}
	bayManifestAvailable = func(context.Context, string, string) (bool, error) { return true, nil }
	admit := func(branch, api, web string) *bayRecord {
		t.Helper()
		id, err := bay.Names(h.project, "repo", branch, h.policy.Domain)
		if err != nil {
			t.Fatal(err)
		}
		r, err := h.admit(id, bay.Request{Branch: branch, Profile: "full"}, branch, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Commits = map[string]string{"repo": api, "frontend": web}
		r.Images["api"] = api
		return r
	}
	buildWeb := func(r *bayRecord) (string, bool, error) {
		build, err := h.prepareBuild(t.Context(), r, "web")
		if err != nil {
			return "", false, err
		}
		ref, err := h.build(t.Context(), build)
		if err != nil {
			return "", false, err
		}
		return ref, build.cached != "", h.recordBuild(t.Context(), r, "web", build, ref)
	}
	first, cached, err := buildWeb(admit("first", "api-1", "web-1"))
	if err != nil || cached {
		t.Fatalf("first build: cached=%v, error=%v", cached, err)
	}
	r := admit("second", "api-2", "web-1")
	second, cached, err := buildWeb(r)
	if err != nil || !cached || first != second || builds != 1 {
		t.Fatalf("backend change rebuilt web: %v %d %v", cached, builds, err)
	}
	r.Commits["frontend"] = "web-2"
	if _, cached, err := buildWeb(r); err != nil || cached || builds != 2 {
		t.Fatalf("frontend commit did not invalidate cache: %v %d %v", cached, builds, err)
	}
}
