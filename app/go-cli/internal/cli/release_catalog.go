package cli

import "regexp"

var releaseDigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var cleanRevision = regexp.MustCompile(`^[a-f0-9]{4,64}$`)

const releaseRevisionLabel = "dev.shuttle.revision"

// retainedRelease is the public projection of a retained Swarm manifest.
// The audit never transports stack YAML, environment, commands or secrets.
type retainedRelease struct {
	ID         string            `json:"id"`   // sha256:<64 hex>
	Slot       string            `json:"slot"` // current, previous, archived
	Revision   string            `json:"revision,omitempty"`
	RecordedAt string            `json:"recorded_at"` // slot modification time in RFC3339
	Images     map[string]string `json:"images"`      // Swarm service name -> pinned reference
}
