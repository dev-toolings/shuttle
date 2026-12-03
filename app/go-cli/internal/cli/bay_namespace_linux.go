//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"os"
	"path/filepath"
	"strings"
)

// Generic root operations must not adopt a recorded preview when it happens
// to be between phases or has no running services. Ordinary application names
// outside the Bay naming pattern do not consult the Bay state tree.
func protectBayNamespace(p rootplan.Plan) error {
	app := p.OperationApp
	if p.Stack != nil {
		app = p.Stack.App
	}
	if p.Secrets != nil {
		app = p.Secrets.App
	}
	if p.HostSecrets != nil {
		app = p.HostSecrets.App
	}
	if p.Run != nil {
		app = p.Run.App
	}
	if p.Hashvault != nil {
		app = p.Hashvault.App
	}
	if !strings.Contains(app, "-p-") {
		return nil
	}
	entries, e := os.ReadDir(bayStateRoot)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, pr := range entries {
		if !pr.IsDir() || !strings.HasPrefix(app, pr.Name()+"-p-") {
			continue
		}
		dir := filepath.Join(bayStateRoot, pr.Name())
		rows, e := os.ReadDir(dir)
		if e != nil {
			return e
		}
		for _, row := range rows {
			if !strings.HasSuffix(row.Name(), ".json") {
				continue
			}
			b, e := os.ReadFile(filepath.Join(dir, row.Name()))
			if e != nil {
				return e
			}
			var r bayRecord
			if e = json.Unmarshal(b, &r); e != nil {
				return e
			}
			if r.Identity.Stack == app {
				return fmt.Errorf("%s is owned by shuttle bay; use the signed Bay command", app)
			}
		}
	}
	return nil
}
