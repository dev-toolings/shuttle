//go:build linux

package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"gopkg.in/yaml.v3"
)

func TestBayInfrastructureBindingsTargetPrivateServices(t *testing.T) {
	i := &bay.Infrastructure{RedisURL: "REDIS_URL", RabbitURL: "RABBIT_URL", RabbitQueue: "core_bulk", SearchURL: "SEARCH_URL", SearchKey: "SEARCH_KEY"}
	credential := []byte(strings.Repeat("a", 64))
	bindings := bayInfraBindings(i, credential)
	redis, rabbit := bayInfraPassword(credential, "redis"), bayInfraPassword(credential, "rabbitmq")
	if string(bindings["REDIS_URL"]) != "redis://:"+redis+"@redis:6379" || string(bindings["RABBIT_URL"]) != "amqp://bay:"+rabbit+"@rabbitmq:5672/preview/core_bulk" || string(bindings["SEARCH_URL"]) != "http://meilisearch:7700" || string(bindings["SEARCH_KEY"]) != bayInfraPassword(credential, "meilisearch") {
		t.Fatalf("unexpected bindings %q", bindings)
	}
	if redis == rabbit {
		t.Fatal("data services share one password")
	}
	for _, kind := range []string{"redis", "rabbitmq", "meilisearch"} {
		if _, body := bayInfraConfig(kind, credential); !strings.Contains(string(body), bayInfraPassword(credential, kind)) {
			t.Fatalf("%s configuration does not carry its password", kind)
		}
	}
}

func TestBayInfrastructureServicesStayOnThePrivateOverlay(t *testing.T) {
	image := "example.test/api@sha256:" + strings.Repeat("a", 64)
	data := func(name string) string { return "example.test/" + name + "@sha256:" + strings.Repeat("b", 64) }
	h := bayHost{policy: bay.Policy{
		RelayImage: image, Database: &bay.Database{}, Profiles: map[string][]string{"api": {"api"}},
		Components:     map[string]bay.Component{"api": {Port: 8000, CPUm: 200, MemoryMiB: 200, Healthcheck: []string{"true"}}},
		Workers:        map[string]bay.Worker{"worker-index": {Command: []string{"jobs", "index"}, Healthcheck: []string{"true"}, CPUm: 50, MemoryMiB: 100}},
		Infrastructure: &bay.Infrastructure{RedisURL: "REDIS_URL", RedisImage: data("redis"), RabbitURL: "RABBIT_URL", RabbitImage: data("rabbitmq"), SearchURL: "SEARCH_URL", SearchKey: "SEARCH_KEY", SearchImage: data("meilisearch")},
	}}
	r := &bayRecord{Identity: bay.Identity{Stack: "demo-p-preview", Database: "demo_p_preview"}, Profile: "api", Instance: "owner", InfraServices: []string{"redis", "rabbitmq", "meilisearch"}, Images: map[string]string{"api": image}}
	mounts := map[string]map[string]string{"api": {"REDIS_URL": "scoped-redis"}, "redis": {"redis.conf": "cfg-redis"}, "rabbitmq": {"rabbitmq.conf": "cfg-rabbitmq"}, "meilisearch": {"meilisearch.toml": "cfg-meilisearch"}}
	b, err := h.manifest(r, []string{"api"}, mounts)
	if err != nil {
		t.Fatal(err)
	}
	var stack struct {
		Services map[string]map[string]any
		Volumes  map[string]any
	}
	if err = yaml.Unmarshal(b, &stack); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ReplaceAll(string(b), "$$", ""), "$") {
		t.Fatal("stack carries a `$` that docker stack deploy would interpolate")
	}
	for _, kind := range r.InfraServices {
		svc := stack.Services[kind]
		if svc["image"] != data(kind) || fmt.Sprint(svc["networks"]) != "[private]" || !strings.Contains(fmt.Sprint(svc["secrets"]), "cfg-"+kind) || svc["healthcheck"] == nil {
			t.Fatalf("unexpected boundary on %s: %v", kind, svc)
		}
	}
	if _, ok := stack.Volumes["meilisearch_data"]; !ok {
		t.Fatal("search data has no preview-owned volume")
	}
	for _, name := range []string{"api", "worker-index"} {
		if svc := stack.Services[name]; !strings.Contains(fmt.Sprint(svc["secrets"]), "scoped-redis") || strings.Contains(fmt.Sprint(svc["secrets"]), "cfg-") {
			t.Fatalf("unexpected secrets on %s", name)
		}
	}
	if relay := stack.Services["relay"]; fmt.Sprint(relay["volumes"]) != "[/var/run/postgresql:/var/run/postgresql:ro]" || relay["secrets"] != nil {
		t.Fatal("relay gained more than the PostgreSQL socket")
	}
	delete(mounts, "rabbitmq")
	if _, err = h.manifest(r, []string{"api"}, mounts); err == nil {
		t.Fatal("rendered a data service without its configuration secret")
	}
}
