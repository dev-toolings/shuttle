//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
)

func TestBayDatabaseRequiresPositiveAndExplicitNegativeProof(t *testing.T) {
	h := testBay(t)
	h.policy.Database = &bay.Database{Protected: []string{"production"}}
	original := baySQL
	t.Cleanup(func() { baySQL = original })
	for _, tc := range []struct {
		name, positive, acl string
		negative            error
		pass                bool
	}{
		{"both proven", "demo:demo", "f", errBayDBDenied, true},
		{"wrong database", "demo:production", "f", errBayDBDenied, false},
		{"PUBLIC CONNECT", "demo:demo", "t", errBayDBDenied, false},
		{"wrong password or outage", "demo:demo", "f", errors.New("connection failed"), false},
		{"production login succeeded", "demo:demo", "f", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baySQL = func(ctx context.Context, user, db, password, query string) (string, error) {
				if user == "postgres" {
					if !strings.Contains(query, "has_database_privilege") {
						t.Fatal("missing ACL check")
					}
					return tc.acl, nil
				}
				if db == "demo" {
					return tc.positive, nil
				}
				return "", tc.negative
			}
			if e := h.proveDatabase(t.Context(), "demo", "fixture"); (e == nil) != tc.pass {
				t.Fatalf("proof returned %v", e)
			}
		})
	}
}

func TestBayImageCannotAllocateUnownedVolumes(t *testing.T) {
	vols := map[string]json.RawMessage{"/tmp": nil, "/app/evidence": nil}
	if e := bayVerifyMounts(vols, "/app/evidence", false); e != nil {
		t.Fatal(e)
	}
	if e := bayVerifyMounts(vols, "", false); e == nil {
		t.Fatal("anonymous image volume allowed")
	}
	if e := bayVerifyMounts(vols, "/app/evidence", true); e == nil {
		t.Fatal("migration would allocate an anonymous volume")
	}
}

func TestBayCollisionNeverAdoptsTheOtherLedger(t *testing.T) {
	h := testBay(t)
	id, _ := bay.Names(h.project, "repo", "topic/a", h.policy.Domain)
	r, e := h.admitLocked(id, bay.Request{Branch: "topic/a", Profile: "api"}, "first", nil)
	if e != nil {
		t.Fatal(e)
	}
	other, _ := bay.Names(h.project, "repo", "topic-a", h.policy.Domain)
	other.Stack = id.Stack
	if _, e = h.admitLocked(other, bay.Request{Branch: "topic-a", Profile: "api"}, "second", nil); e == nil {
		t.Fatal("adopted colliding stack")
	}
	current, e := h.read(h.recordPath(id.Key))
	if e != nil || current.Instance != r.Instance {
		t.Fatal("original record changed")
	}
}
