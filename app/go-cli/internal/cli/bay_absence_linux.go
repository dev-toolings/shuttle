//go:build linux

package cli

import (
	"context"
	"fmt"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"strings"
)

// Listings here are observations, never deletion selectors. They also reveal
// objects whose labels no longer match the recorded owner or whose ledger was
// lost. A failed observation cannot settle cleanup.
func (h bayHost) verifyAbsent(ctx context.Context, id bay.Identity, probeDB bool) error {
	for _, kind := range []string{"service", "network", "volume", "secret", "config"} {
		names, e := bayDocker(ctx, nil, kind, "ls", "--format", "{{.Name}}")
		if e != nil {
			return e
		}
		for _, n := range strings.Fields(names) {
			if strings.HasPrefix(n, id.Stack+"_") {
				return fmt.Errorf("unresolved %s %s remains", kind, n)
			}
		}
	}
	tasks, e := bayDocker(ctx, nil, "ps", "-aq", "--filter", "label=com.docker.stack.namespace="+id.Stack)
	if e != nil || tasks != "" {
		return fmt.Errorf("task container absence unverified for %s", id.Stack)
	}
	if body, e := bayReadFragment(bayFragmentPath(&bayRecord{Identity: id})); e != nil || body != "" {
		return fmt.Errorf("route file absence unverified for %s", id.Stack)
	}
	hosts, e := bayActiveHosts(ctx)
	if e != nil {
		return e
	}
	for _, v := range hosts {
		if bayMatchesHost(bayClaimHost(v), id.Host) || bayMatchesHost(bayClaimHost(v), id.APIHost) {
			return fmt.Errorf("active route %s remains", v)
		}
	}
	if probeDB {
		for _, kind := range []string{"database", "role"} {
			if _, present, e := postgresObjectOIDContext(ctx, kind, id.Database); e != nil || present {
				return fmt.Errorf("PostgreSQL %s absence unverified for %s", kind, id.Database)
			}
		}
	}
	return nil
}
