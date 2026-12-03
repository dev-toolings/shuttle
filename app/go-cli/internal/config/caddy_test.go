package config

import (
	"strings"
	"testing"
)

func TestValidateCaddyImagesAcceptsOfficialTagOrDigest(t *testing.T) {
	if err := validateCaddyImages(Caddy{Image: "caddy:2"}); err != nil {
		t.Fatalf("official Caddy tag rejected: %v", err)
	}
	if err := validateCaddyImages(Caddy{Image: "caddy@sha256:" + strings.Repeat("a", 64)}); err != nil {
		t.Fatalf("valid Caddy digest rejected: %v", err)
	}
}

func TestCustomCaddyImageRequiresImmutableReference(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	for _, image := range []string{"ghcr.io/operator/caddy" + digest, "registry.example:5000/edge/caddy:v2" + digest, "caddy:5000/edge/plugin" + digest} {
		if err := validateCaddyImages(Caddy{Image: image}); err != nil {
			t.Fatalf("%q: %v", image, err)
		}
	}
	for _, image := range []string{"ghcr.io/operator/caddy:latest", "host/../caddy" + digest, "host/caddy@sha256:123", "host/caddy" + digest + " "} {
		if err := validateCaddyImages(Caddy{Image: image}); err == nil {
			t.Errorf("accepted %q", image)
		}
	}
}
