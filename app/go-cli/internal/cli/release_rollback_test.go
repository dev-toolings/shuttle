package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/ssh"
)

func TestReleaseAutomaticRollbackUsesOnlyPrePromotionState(t *testing.T) {
	for _, tc := range []struct{ name, response, message string }{
		{"identical", `{"first_release":false,"unchanged":true}`, "unchanged"},
		{"first", `{"first_release":true}`, "first release"},
		{"legacy", `{"first_release":false}`, "helper update"},
		{"malformed", "bad response", "helper update"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := recoveryRollbackStack
			t.Cleanup(func() { recoveryRollbackStack = old })
			var called bool
			recoveryRollbackStack = func(*config.Config, *remoteOperation, string) error { called = true; return nil }
			op := &remoteOperation{kind: "deploy"}
			err := applySwarmPromotion(&config.Config{}, op, func() ssh.Result { return ssh.Result{Stdout: tc.response} }, func() error { return errors.New("HTTP 503") })
			if called || err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("rollback submitted=%v, result=%v", called, err)
			}
		})
	}
}
