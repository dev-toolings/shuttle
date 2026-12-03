package cli

import (
	"strings"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
)

const caddyImageDefault = "caddy:2"

func caddyImage(value config.Caddy) string {
	if configured := strings.TrimSpace(value.Image); configured != "" {
		if legacyDigestOnlyCaddy(configured) {
			return caddyImageDefault
		}
		return configured
	}
	return caddyImageDefault
}
