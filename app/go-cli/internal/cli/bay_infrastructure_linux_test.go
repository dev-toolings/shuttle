//go:build linux

package cli

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"gopkg.in/yaml.v3"
)

func TestBayInfrastructureBindingsOnlyReachRelay(t *testing.T) {
	i := &bay.Infrastructure{PostgreSQL: true, RedisURL: "REDIS_URL", RabbitURL: "RABBIT_URL", RabbitQueue: "core_bulk", SearchURL: "SEARCH_URL", SearchKey: "SEARCH_KEY", SearchIndex: "SEARCH_INDEX"}
	name := "demo_p_branch_123456789abc"
	sum := sha256.Sum256([]byte(name))
	token := strings.Repeat("a", 64)
	r := bayInfraReply{Token: token, DB: token, Redis: token, Rabbit: token, RabbitUser: "sb_user", Meili: "meili-key", Index: fmt.Sprintf("sb_%x_listings", sum[:16])}
	bindings, db, err := bayInfraBindings(i, name, r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(db), "@relay:5432/"+name+"?sslmode=disable") || !strings.Contains(string(bindings["REDIS_URL"]), "@relay:6379") || !strings.Contains(string(bindings["RABBIT_URL"]), "@relay:5672/"+name+"/core_bulk") || string(bindings["SEARCH_URL"]) != "http://relay:7700" || string(bindings["SEARCH_INDEX"]) != r.Index {
		t.Fatal("infrastructure did not receive loopback relay bindings")
	}
	if _, ok := bindings[bayInfraTokenKey]; ok {
		t.Fatal("application received the infrastructure relay token")
	}
	r.Index = "other"
	if _, _, err := bayInfraBindings(i, name, r); err == nil {
		t.Fatal("accepted an index outside the preview scope")
	}
}

func TestBayInfrastructureRelayAndWorkerManifest(t *testing.T) {
	image := "example.test/api@sha256:" + strings.Repeat("a", 64)
	h := bayHost{policy: bay.Policy{
		RelayImage: image, Database: &bay.Database{}, Profiles: map[string][]string{"api": {"api"}},
		Components: map[string]bay.Component{"api": {Port: 8000, CPUm: 200, MemoryMiB: 200, Healthcheck: []string{"true"}}},
		Workers:    map[string]bay.Worker{"worker-index": {Command: []string{"jobs", "index"}, Healthcheck: []string{"true"}, CPUm: 50, MemoryMiB: 100}},
	}}
	r := &bayRecord{Identity: bay.Identity{Stack: "demo-p-preview", Database: "demo_p_preview"}, Profile: "api", Instance: "owner", InfraServices: []string{"postgresql", "redis"}, InfraRelaySecret: "scoped-token", Images: map[string]string{"api": image}}
	b, err := h.manifest(r, []string{"api"}, map[string]map[string]string{"api": {"REDIS_URL": "scoped-redis"}})
	if err != nil {
		t.Fatal(err)
	}
	var stack struct{ Services map[string]map[string]any }
	if err = yaml.Unmarshal(b, &stack); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"api", "worker-index"} {
		svc := stack.Services[name]
		if svc["image"] != image || fmt.Sprint(svc["networks"]) != "[private]" || !strings.Contains(fmt.Sprint(svc["secrets"]), "scoped-redis") || strings.Contains(fmt.Sprint(svc["secrets"]), "scoped-token") || strings.Contains(fmt.Sprint(svc["volumes"]), bayInfraRoot) {
			t.Fatalf("unexpected workload boundary on %s", name)
		}
	}
	relay := stack.Services["relay"]
	if !strings.Contains(fmt.Sprint(relay["volumes"]), bayInfraRoot+"/data") || strings.Contains(fmt.Sprint(relay["volumes"]), "postgresql") || strings.Contains(fmt.Sprint(relay["volumes"]), "/admin") || !strings.Contains(fmt.Sprint(relay["secrets"]), "scoped-token") {
		t.Fatal("relay did not get only the private data socket and its token")
	}
}
