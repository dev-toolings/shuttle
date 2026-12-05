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

func TestPreDeployUsesRenderedServicePolicy(t *testing.T) {
	const pinned = "127.0.0.1:5000/api-core@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const fixture = `version: "3.8"
services:
  web:
    image: ` + pinned + `
    environment:
      - CORE_STAGE=preprod
      - SHUTTLE_ENV_SECRETS=APP_SECRET
      - SHUTTLE_ENV_FILE=/run/secrets/shuttle.web.env
    user: "1001:1002"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    healthcheck: {test: [CMD, "true"]}
    deploy:
      resources:
        limits: {cpus: "0.5", memory: 128M}
    volumes:
      - {type: tmpfs, target: /tmp, tmpfs: {size: 67108864}}
    networks:
      default: {}
      edge: {aliases: [web]}
    secrets:
      - {source: app_secret, target: APP_SECRET, uid: "1001", gid: "1002", mode: 0400}
      - {source: env, target: shuttle.web.env, uid: "1001", gid: "1002", mode: 0400}
      - {source: api-core_postgres_password_v1, target: POSTGRES_PASSWORD, mode: 0400}
networks:
  edge: {external: true, name: caddy_network}
secrets:
  app_secret: {external: true, name: api-core_app_secret_v0123456789ab}
  env: {external: {name: api-core_env_v0123456789ab}}
  api-core_postgres_password_v1: {external: true}
`
	hook := rootplan.PreDeployOperation{
		Service: "web",
		Command: []string{"php", "bin/console", "doctrine:migrations:migrate", "--no-interaction"},
	}
	args, err := preDeployServiceCreateArgs("api-core", hook, []byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--env CORE_STAGE=preprod",
		"--env SHUTTLE_ENV_SECRETS=APP_SECRET",
		"--env SHUTTLE_ENV_FILE=/run/secrets/shuttle.web.env",
		"--secret source=api-core_app_secret_v0123456789ab,target=APP_SECRET,uid=1001,gid=1002,mode=0400",
		"--secret source=api-core_env_v0123456789ab,target=shuttle.web.env,uid=1001,gid=1002,mode=0400",
		"--secret source=api-core_postgres_password_v1,target=POSTGRES_PASSWORD,uid=0,gid=0,mode=0400",
		"--network api-core_default", "--network caddy_network",
		"--read-only", "--cap-drop ALL", "--user 1001:1002", "--limit-cpu 0.5", "--limit-memory 128M",
		"--mount type=tmpfs,target=/tmp,tmpfs-size=67108864",
		"--mode replicated-job", "--restart-condition none",
		pinned + " php bin/console doctrine:migrations:migrate --no-interaction",
	} {
		if !strings.Contains(strings.Join(args, " "), want) {
			t.Errorf("missing %q in %v", want, args)
		}
	}
}
