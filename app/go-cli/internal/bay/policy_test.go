package bay

import (
	"strings"
	"testing"
)

func TestBayPreviewInfrastructurePinsImagesAndCountsBudget(t *testing.T) {
	pinned := func(name string) string { return "example.test/" + name + "@sha256:" + strings.Repeat("a", 64) }
	policy := func(cpu, memory int, i *Infrastructure) Policy {
		return Policy{
			Domain: "example.test", TLS: "tunnel", MaxPreviews: 2, TTL: "3h", CPUm: cpu, MemoryMiB: memory,
			Builder: "isolated", BuildUser: "baybuild", ProbeSSH: "external", RelayImage: pinned("relay"),
			Repositories: map[string]string{"project": "/srv/project"}, IdentityRepo: "project",
			Profiles:       map[string][]string{"api": {"api"}},
			Components:     map[string]Component{"api": {Repo: "project", Dockerfile: "Dockerfile", Port: 8080, HealthPath: "/health", Healthcheck: []string{"probe"}, CPUm: 200, MemoryMiB: 128}},
			Infrastructure: i,
		}
	}
	full := &Infrastructure{RedisURL: "REDIS_URL", RedisImage: pinned("redis"), RabbitURL: "RABBIT_URL", RabbitImage: pinned("rabbitmq"), SearchURL: "SEARCH_URL", SearchKey: "SEARCH_KEY", SearchImage: pinned("meilisearch")}
	if err := policy(2000, 1200, full).Validate("demo"); err != nil {
		t.Fatalf("refused a pinned preview infrastructure: %v", err)
	}
	unpinned := *full
	unpinned.RabbitImage = "rabbitmq:4"
	if err := policy(2000, 1200, &unpinned).Validate("demo"); err == nil {
		t.Fatal("accepted a data service image without a digest")
	}
	orphan := *full
	orphan.RedisURL = ""
	if err := policy(2000, 1200, &orphan).Validate("demo"); err == nil {
		t.Fatal("accepted a data service image without its binding")
	}
	// 200 + 128 for the API and the relay's 50 + 32 leave too little for the data services.
	if err := policy(2000, 400, full).Validate("demo"); err == nil || !strings.Contains(err.Error(), "data services") {
		t.Fatalf("data services were left out of the budget: %v", err)
	}
}
