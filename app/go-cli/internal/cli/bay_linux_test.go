//go:build linux

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"gopkg.in/yaml.v3"
)

func testBay(t *testing.T) bayHost {
	t.Helper()
	root := t.TempDir()
	key := "SHA256:" + strings.Repeat("A", 43)
	c := bay.Component{Repo: "repo", Dockerfile: "Dockerfile", Port: 8000, HealthPath: "/health", Healthcheck: []string{"probe"}, CPUm: 200, MemoryMiB: 64}
	web := c
	web.Port = 3000
	web.APIBinding = "API_ORIGIN"
	p := bay.Policy{Domain: "example.test", TLS: "tunnel", Repositories: map[string]string{"repo": "/srv/repo"}, IdentityRepo: "repo", ProbeSSH: "probe", Builder: "builder", BuildUser: "builder", RelayImage: "relay@sha256:" + strings.Repeat("a", 64), Components: map[string]bay.Component{"api": c, "web": web}, Profiles: map[string][]string{"api": {"api"}, "web": {"web"}, "full": {"api", "web"}}, MaxPreviews: 2, CPUm: 500, MemoryMiB: 200, TTL: "1h", TestAPI: "https://test.example.test"}
	if e := p.Validate("demo"); e != nil {
		t.Fatal(e)
	}
	collect := bayCollectRegistry
	t.Cleanup(func() { bayCollectRegistry = collect })
	bayCollectRegistry = func(string, string) error { return nil }
	return bayHost{root: root + "/state", project: "demo", owner: key, policy: p, policyHash: bayHash(p), now: time.Now, coordinator: coord.New(coord.Options{Root: root + "/ops", LockPath: root + "/coord.lock"})}
}
func TestBayManifestIsolatesBindingsAndBudgets(t *testing.T) {
	h := testBay(t)
	id, _ := bay.Names(h.project, "repo", "main", h.policy.Domain)
	r := &bayRecord{Identity: id, Profile: "full", Instance: "test-instance", Generation: "test-generation", Images: map[string]string{"web": h.policy.RelayImage, "api": h.policy.RelayImage}}
	services, e := h.policy.Services("full")
	if e != nil {
		t.Fatal(e)
	}
	b, e := h.manifest(r, services, map[string]map[string]string{"api": {"TOKEN": id.Stack + "_s_0123456789abcdef"}})
	if e != nil {
		t.Fatal(e)
	}
	var got struct {
		Services map[string]struct {
			Networks    []string
			Environment map[string]string
			Secrets     []map[string]string
			Ports       []any
		}
	}
	if e = yaml.Unmarshal(b, &got); e != nil {
		t.Fatal(e)
	}
	for _, k := range services {
		s := got.Services[k]
		if len(s.Ports) != 0 || len(s.Networks) != 1 || s.Networks[0] != "private" {
			t.Fatal("branch task escaped its network")
		}
	}
	if len(got.Services["web"].Secrets) != 0 || got.Services["api"].Environment["TOKEN_FILE"] != "/run/secrets/TOKEN" || got.Services["web"].Environment["API_ORIGIN"] != "http://api:8000" {
		t.Fatalf("incorrect bindings: %s", b)
	}
	if got.Services["relay"].Environment["BAY_API"] != "http://"+id.Stack+"_api:8000" {
		t.Fatal("unqualified edge target")
	}
	h.policy.CPUm = 449
	if _, e = h.policy.Services("full"); e == nil {
		t.Fatal("accepted aggregate CPU overflow")
	}
	h.policy.CPUm = 500
	h.policy.MemoryMiB = 159
	if _, e = h.policy.Services("full"); e == nil {
		t.Fatal("accepted aggregate memory overflow")
	}
	h.policy.TestAPI = ""
	if _, e = h.policy.Services("web"); e == nil {
		t.Fatal("accepted implicit test API")
	}
}

// A task replacement would close every database connection through the relay.
func TestBayFullKeepsRelayAcrossMigrationAPIAndWeb(t *testing.T) {
	h := testBay(t)
	h.policy.Database = &bay.Database{}
	id, err := bay.Names(h.project, "repo", "main", h.policy.Domain)
	if err != nil {
		t.Fatal(err)
	}
	r := &bayRecord{Identity: id, Profile: "full", Instance: "instance", Generation: "generation",
		Images: map[string]string{"api": h.policy.RelayImage, "web": h.policy.RelayImage}}
	var first map[string]any
	for _, active := range [][]string{nil, {"api"}, {"api", "web"}} {
		body, err := h.manifest(r, active, nil)
		if err != nil {
			t.Fatal(err)
		}
		var stack struct{ Services map[string]map[string]any }
		if err := yaml.Unmarshal(body, &stack); err != nil {
			t.Fatal(err)
		}
		relay := stack.Services["relay"]
		if relay == nil || len(stack.Services) != len(active)+1 {
			t.Fatalf("unexpected services in phase %v", active)
		}
		if first == nil {
			first = relay
		} else if !reflect.DeepEqual(first, relay) {
			t.Fatalf("adding %v changes the relay task specification", active)
		}
	}
	env := first["environment"].(map[string]any)
	if env["BAY_PRIMARY"] != "http://"+id.Stack+"_web:3000" || env["BAY_API"] != "http://"+id.Stack+"_api:8000" || env["BAY_DATABASE"] != id.Database {
		t.Fatalf("incorrect full profile relay bindings: %v", env)
	}
}

func TestBayConcurrentQuotaAndFixedTTL(t *testing.T) {
	h := testBay(t)
	var wg sync.WaitGroup
	oldShared := bayShared
	t.Cleanup(func() { bayShared = oldShared })
	bayShared = func(f func() error) error {
		return withRootSharedResourcesAt(filepath.Join(filepath.Dir(h.root), "admission.lock"), f)
	}
	results := make(chan error, 3)
	for _, branch := range []string{"a", "b", "c"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, _ := bay.Names(h.project, "repo", branch, h.policy.Domain)
			req := bay.Request{Branch: branch, Profile: "api"}
			n, _ := coord.NewID()
			_, e := h.admit(id, req, n, nil)
			results <- e
		}()
	}
	wg.Wait()
	close(results)
	wins := 0
	for e := range results {
		if e == nil {
			wins++
		} else if !strings.Contains(e.Error(), "quota") {
			t.Fatal(e)
		}
	}
	if wins != 2 {
		t.Fatalf("admitted %d", wins)
	}
	rows, e := h.all()
	if e != nil || len(rows) != 2 {
		t.Fatal(e)
	}
	r := rows[0]
	h.now = func() time.Time { return r.Created.Add(time.Minute) }
	again, e := h.admit(r.Identity, bay.Request{Branch: r.Branch, Profile: "api"}, "another", nil)
	if e != nil || again.Expires != r.Expires || again.Instance != r.Instance {
		t.Fatal("TTL or instance changed", e)
	}
}
func TestBayRejectedReloadRestoresServingFragment(t *testing.T) {
	current := "old"
	var observed []string
	e := applyBayFragment(current, "new", func(body string) error { current = body; return nil }, func() error {
		observed = append(observed, current)
		if current == "new" {
			return errors.New("reload rejected")
		}
		return nil
	})
	if e == nil || current != "old" || strings.Join(observed, ",") != "new,old" {
		t.Fatal("lost prior active config")
	}
}
func TestBayCleanupRetryAndGC(t *testing.T) {
	h := testBay(t)
	oldDir, oldHosts, oldReload, oldShared, oldDocker := bayCaddyDir, bayActiveHosts, bayReload, bayShared, bayDocker
	t.Cleanup(func() {
		bayCaddyDir, bayActiveHosts, bayReload, bayShared, bayDocker = oldDir, oldHosts, oldReload, oldShared, oldDocker
	})
	bayCaddyDir = t.TempDir()
	bayActiveHosts = func(context.Context) ([]string, error) { return nil, nil }
	bayReload = func(time.Duration) error { return nil }
	bayShared = func(f func() error) error { return f() }
	fail := true
	bayDocker = func(ctx context.Context, in io.Reader, args ...string) (string, error) {
		if fail && args[0] == "secret" && args[1] == "ls" {
			return "", errors.New("Docker unavailable")
		}
		return "", nil
	}
	id, _ := bay.Names(h.project, "repo", "feature", h.policy.Domain)
	req := bay.Request{Action: "down", Project: h.project, Branch: "feature"}
	r, e := h.admit(id, bay.Request{Profile: "api", Branch: req.Branch}, "instance", nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = h.down(t.Context(), r); e == nil {
		t.Fatal("reported success while inventory unavailable")
	}
	rows, e := h.all()
	if e != nil || len(rows) != 1 {
		t.Fatal("lost cleanup ledger", e)
	}
	_, pk, _ := ed25519.GenerateKey(rand.Reader)
	nonce, _ := coord.NewID()
	p, e := rootplan.NewBay(bay.Request{Action: "gc", Project: h.project}, nonce, h.owner, h.owner, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	p, e = rootplan.Sign(p, pk)
	if e != nil {
		t.Fatal(e)
	}
	fail = false
	if _, e = h.gc(t.Context(), p); e != nil {
		t.Fatal(e)
	}
	if _, e = h.read(h.recordPath(id.Key)); e != nil {
		t.Fatalf("collected unexpired local-only preview: %v", e)
	}
	h.now = func() time.Time { return r.Expires.Add(time.Second) }
	if _, e = h.gc(t.Context(), p); e != nil {
		t.Fatal(e)
	}
	if _, e = h.read(h.recordPath(id.Key)); !os.IsNotExist(e) {
		t.Fatal(fmt.Sprintf("ledger still present: %v", e))
	}
	nonce, _ = coord.NewID()
	p, e = rootplan.NewBay(req, nonce, h.owner, h.owner, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = h.mutate(t.Context(), p, req, nil); e != nil {
		t.Fatalf("repeated down: %v", e)
	}
}

func TestBayReleaseKeepsImagesAnotherPreviewDeploys(t *testing.T) {
	h := testBay(t)
	oldDocker, oldDelete, oldShared := bayDocker, bayDeleteManifest, bayShared
	t.Cleanup(func() { bayDocker, bayDeleteManifest, bayShared = oldDocker, oldDelete, oldShared })
	bayShared = func(f func() error) error { return f() }
	own, shared := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	api, web := bay.ImageRepository(h.project, "api"), bay.ImageRepository(h.project, "web")
	var removed, deleted []string
	bayDocker = func(_ context.Context, _ io.Reader, args ...string) (string, error) {
		removed = append(removed, strings.Join(args, " "))
		return "", nil
	}
	bayDeleteManifest = func(_ context.Context, repo, digest string) error {
		deleted = append(deleted, repo+"@"+digest)
		return nil
	}
	records := map[string]*bayRecord{}
	for branch, images := range map[string]map[string]string{"one": {"api": api + "@" + own, "web": web + "@" + shared}, "two": {"web": web + "@" + shared}} {
		id, _ := bay.Names(h.project, "repo", branch, h.policy.Domain)
		r, e := h.admit(id, bay.Request{Profile: "full", Branch: branch}, "instance-"+branch, nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Images = images
		if e = h.save(r, "ready"); e != nil {
			t.Fatal(e)
		}
		records[branch] = r
	}
	dir := filepath.Join(h.root, "attestations")
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for name, digest := range map[string]string{"own": own, "shared": shared} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(digest), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := h.releaseImages(t.Context(), records["one"], records["one"].Images); e != nil {
		t.Fatal(e)
	}
	if fmt.Sprint(removed) != "[image rm "+api+"@"+own+"]" || fmt.Sprint(deleted) != "["+api+"@"+own+"]" {
		t.Fatalf("removed %v and deleted %v", removed, deleted)
	}
	if _, e := os.Stat(filepath.Join(dir, "own")); !os.IsNotExist(e) {
		t.Fatal("kept the attestation of a deleted image")
	}
	if _, e := os.Stat(filepath.Join(dir, "shared")); e != nil {
		t.Fatal("dropped the attestation another preview still deploys")
	}
}

func TestBayDownReleasesImagesAcrossUpdates(t *testing.T) {
	h := testBay(t)
	docker, deleteManifest, volumes := bayDocker, bayDeleteManifest, bayImageVolumes
	wait, observed, worker, available, probe := bayWaitStack, bayObserved, bayWorker, bayManifestAvailable, bayExternalProbe
	dir, hosts, reload, shared := bayCaddyDir, bayActiveHosts, bayReload, bayShared
	t.Cleanup(func() {
		bayDocker, bayDeleteManifest, bayImageVolumes = docker, deleteManifest, volumes
		bayWaitStack, bayObserved, bayWorker, bayManifestAvailable, bayExternalProbe = wait, observed, worker, available, probe
		bayCaddyDir, bayActiveHosts, bayReload, bayShared = dir, hosts, reload, shared
	})
	bayCaddyDir = t.TempDir()
	bayShared = func(f func() error) error { return f() }
	bayReload = func(time.Duration) error { return nil }
	req := bay.Request{Action: "up", Project: h.project, Branch: "feature", Profile: "api"}
	id, err := bay.Names(h.project, "repo", req.Branch, h.policy.Domain)
	if err != nil {
		t.Fatal(err)
	}
	bayActiveHosts = func(context.Context) ([]string, error) {
		body, err := bayReadFragment(bayFragmentPath(&bayRecord{Identity: id}))
		return caddyFragmentSiteAddresses(body), err
	}
	bayWaitStack = func(string, string, time.Time, time.Duration) error { return nil }
	bayObserved = func(context.Context, string, map[string]string) (bool, error) { return true, nil }
	bayImageVolumes = func(context.Context, string, string) (map[string]json.RawMessage, error) { return nil, nil }
	bayExternalProbe = func(context.Context, string, string, string, string, string) error { return nil }

	repo := bay.ImageRepository(h.project, "api")
	local, manifests, tags := map[string]bool{}, map[string]bool{}, map[string]string{}
	bayDocker = func(_ context.Context, _ io.Reader, args ...string) (string, error) {
		switch {
		case args[0] == "node":
			return "node-id", nil
		case args[1] == "inspect":
			return "", fmt.Errorf("no such %s: %s", args[0], args[len(args)-1])
		case args[0] == "image" && args[1] == "rm":
			delete(local, args[2])
		}
		return "", nil
	}
	bayDeleteManifest = func(_ context.Context, repo, digest string) error {
		ref := repo + "@" + digest
		delete(manifests, ref)
		for tag, target := range tags {
			if target == ref {
				delete(tags, tag)
			}
		}
		return nil
	}
	bayManifestAvailable = func(_ context.Context, repo, digest string) (bool, error) {
		return manifests[repo+"@"+digest], nil
	}
	var revision string
	bayWorker = func(_ context.Context, _ string, work bayWork) (bayWorkResult, error) {
		switch work.Action {
		case "resolve":
			return bayWorkResult{Commit: strings.Repeat(revision, 40)}, nil
		case "build":
			digest := "sha256:" + strings.Repeat(revision, 64)
			ref := repo + "@" + digest
			local[ref], manifests[ref], tags[work.Tag] = true, true, ref
			return bayWorkResult{Digest: digest}, nil
		default:
			return bayWorkResult{}, fmt.Errorf("unexpected worker action %s", work.Action)
		}
	}
	for _, revision = range []string{"a", "b"} {
		if _, err := h.up(t.Context(), id, req, "operation-"+revision); err != nil {
			t.Fatal(err)
		}
		ref := repo + "@sha256:" + strings.Repeat(revision, 64)
		if !local[ref] || !manifests[ref] {
			t.Fatalf("revision %s did not retain its running image", revision)
		}
	}
	r, err := h.read(h.recordPath(id.Key))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.down(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	attestations, err := os.ReadDir(filepath.Join(h.root, "attestations"))
	if err != nil {
		t.Fatal(err)
	}
	if len(local)+len(manifests)+len(tags)+len(attestations) != 0 {
		t.Fatalf("down left local images %v, manifests %v, build tags %v and attestations %v", local, manifests, tags, attestations)
	}
}

func TestBayDrainIncludesExitedContainersBeforeRemovingVolumes(t *testing.T) {
	h := testBay(t)
	previous := bayDocker
	t.Cleanup(func() { bayDocker = previous })
	checks := 0
	bayDocker = func(_ context.Context, _ io.Reader, args ...string) (string, error) {
		if args[0] == "ps" {
			if args[1] != "-aq" {
				t.Fatalf("exited tasks excluded: %v", args)
			}
			checks++
			if checks == 1 {
				return "exited-task-with-mounted-volume", nil
			}
		}
		return "", nil
	}
	record := &bayRecord{Instance: "test", Identity: bay.Identity{Stack: "demo-p-one"}}
	if err := h.removeServices(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	if checks != 4 {
		t.Fatalf("expected both ownership filters until empty, got %d checks", checks)
	}
}
