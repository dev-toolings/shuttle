//go:build linux

package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/ssh"
)

func TestSwarmReadyProbeFailureRestoresPreviousRelease(t *testing.T) {
	now := time.Now()
	coordinator := newRecoveryCoordinator(t, &now)
	ctx := context.Background()
	cfg := &config.Config{App: "demo"}
	deployer := "SHA256:" + strings.Repeat("a", 43)
	host := "SHA256:" + strings.Repeat("b", 43)
	handle, err := coordinator.Reserve(ctx, coord.Request{
		ID: testStackOperationID, Kind: "deploy", App: cfg.App, Principal: deployer,
		OwnerKeyFingerprint: deployer, Host: host,
	})
	if err != nil {
		t.Fatal(err)
	}
	operation := &remoteOperation{id: handle.ID(), kind: "deploy", app: cfg.App}
	plan, err := rootplan.NewReadyProbeAction(cfg.App, "web", 8080, "/ready", deployer, host, now, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	plan, err = bindOperationPlan(plan, operation.id, operation.kind, operation.app)
	if err != nil {
		t.Fatal(err)
	}

	oldCoordinator, oldIdentity, oldGuard := rootOperationCoordinator, rootCoordinatedIdentityVerifier, rootCoordinatedMutationGuard
	oldProbe, oldRollback := rootReadyProbeTask, recoveryRollbackStack
	t.Cleanup(func() {
		rootOperationCoordinator, rootCoordinatedIdentityVerifier, rootCoordinatedMutationGuard = oldCoordinator, oldIdentity, oldGuard
		rootReadyProbeTask, recoveryRollbackStack = oldProbe, oldRollback
	})
	rootOperationCoordinator = func() *coord.Coordinator { return coordinator }
	rootCoordinatedIdentityVerifier = func(rootplan.Plan) error { return nil }
	rootCoordinatedMutationGuard = func(string) error { return nil }

	previous := "previous release"
	running := previous
	var actions []string
	probeErr := errors.New("/ready returned HTTP 503")
	rootReadyProbeTask = func(probe *rootplan.ReadyProbeOperation) error {
		actions = append(actions, "ready-probe")
		if probe.Path != "/ready" || running != "promoted release" {
			t.Fatalf("readiness probed %q on %q", probe.Path, running)
		}
		return probeErr
	}
	recoveryRollbackStack = func(rollbackCfg *config.Config, dryRun bool, parent *remoteOperation) error {
		if rollbackCfg != cfg || dryRun || parent != operation {
			t.Fatal("rollback must use the active deploy operation")
		}
		return handle.ExecutePhase(ctx, "stack-rollback", func(context.Context, coord.Record) error {
			actions = append(actions, "stack-rollback")
			running = previous
			return nil
		})
	}
	err = applySwarmPromotion(cfg, operation, func() ssh.Result {
		err := handle.ExecutePhase(ctx, "stack-apply", func(context.Context, coord.Record) error {
			actions = append(actions, "stack-apply")
			running = "promoted release"
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return ssh.Result{}
	}, func() error {
		return applyRootReadyProbe(plan)
	})
	if !errors.Is(err, probeErr) {
		t.Fatalf("deploy error = %v, want the original ready probe error", err)
	}
	if want := []string{"stack-apply", "ready-probe", "stack-rollback"}; !slices.Equal(actions, want) {
		t.Fatalf("phases = %v, want %v (deploy error: %v)", actions, want, err)
	}
	if running != previous || operation.promotion != "rolled-back" {
		t.Fatalf("release = %q, promotion = %q, deploy error: %v", running, operation.promotion, err)
	}
}
