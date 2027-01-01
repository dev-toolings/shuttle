//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	recoveryRollbackStack = func(rollbackCfg *config.Config, parent *remoteOperation, target string) error {
		if rollbackCfg != cfg || target != rootplan.PayloadDigest([]byte(previous)) || parent != operation {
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
		return ssh.Result{Stdout: `{"rollback_base":"` + rootplan.PayloadDigest([]byte(previous)) + `"}`}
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

func TestStackApplyJournalsPreparationBeforeMigration(t *testing.T) {
	for _, scenario := range []string{"fresh release", "refuse invalid Docker schema", "retry after network and database preparation", "new deploy retries preparation", "hook failure preserves traffic", "new deploy retries failed hook", "refuse foreign network"} {
		t.Run(scenario, func(t *testing.T) {
			isolateRootStackPreflight(t)
			now := time.Now()
			coordinator := newRecoveryCoordinator(t, &now)
			request := coord.Request{
				ID: testRecoveryOpID, Kind: "deploy", App: "demo", Principal: testRecoveryOwner,
				OwnerKeyFingerprint: testRecoveryOwner, Host: testRecoveryHost,
			}
			handle, err := coordinator.Reserve(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			oldCoordinator, oldGuard, oldIdentity := rootOperationCoordinator, rootCoordinatedMutationGuard, rootCoordinatedIdentityVerifier
			oldRegistry, oldImage := rootStackRegistryImage, rootRegistryImage
			oldOwnership, oldJob, oldDeploy := rootPostgresOwnershipPreflight, rootPreDeployTask, rootStackDeployOutput
			oldCreate, oldPostgres, oldGateway := rootPrepareNetworkCreate, rootPreparePostgres, rootPreDeployDatabaseGateway
			oldConfigRun, oldPreparePhase := rootStackConfigRun, rootStackPreparePhase
			oldHistory, oldEffective, oldWait := swarmTaskHistoryValue, rootStackEffectiveFile, rootStackWait
			oldTraffic, oldSweep := rootStackPublishTraffic, rootStackSweep
			oldFirstRelease, oldMode := rootStackFirstRelease, rootStackPromotionMode
			t.Cleanup(func() {
				rootOperationCoordinator, rootCoordinatedMutationGuard, rootCoordinatedIdentityVerifier = oldCoordinator, oldGuard, oldIdentity
				rootStackRegistryImage, rootRegistryImage = oldRegistry, oldImage
				rootPostgresOwnershipPreflight, rootPreDeployTask, rootStackDeployOutput = oldOwnership, oldJob, oldDeploy
				rootPrepareNetworkCreate, rootPreparePostgres, rootPreDeployDatabaseGateway = oldCreate, oldPostgres, oldGateway
				rootStackConfigRun, rootStackPreparePhase = oldConfigRun, oldPreparePhase
				swarmTaskHistoryValue, rootStackEffectiveFile, rootStackWait = oldHistory, oldEffective, oldWait
				rootStackPublishTraffic, rootStackSweep = oldTraffic, oldSweep
				rootStackFirstRelease, rootStackPromotionMode = oldFirstRelease, oldMode
			})
			rootOperationCoordinator = func() *coord.Coordinator { return coordinator }
			rootCoordinatedMutationGuard = func(string) error { return nil }
			rootCoordinatedIdentityVerifier = func(rootplan.Plan) error { return nil }
			rootStackPhase = withCoordinatedRootPhase
			rootStackRegistryImage = func() (string, error) { return "registry:3@sha256:" + strings.Repeat("d", 64), nil }
			rootPostgresOwnershipPreflight = func(string, []byte) error { return nil }
			swarmTaskHistoryValue = func(time.Duration, string, ...string) (string, error) { return fmt.Sprint(swarmTaskHistoryLimit), nil }
			rootStackEffectiveFile = func(_, signedFile string) (string, error) { return signedFile, nil }
			rootStackSweep = func(string, func(func() error) error, func() error, func() error) error { return nil }

			payload := []byte(`services:
  web:
    image: demo@sha256:` + strings.Repeat("a", 64) + `
    read_only: true
    cap_drop: [ALL]
    healthcheck: {test: [CMD, "true"]}
    deploy:
      labels: {dev.shuttle.postgres: "true"}
      resources:
        limits: {cpus: "0.5", memory: 128M}
    networks: [default, edge]
    secrets:
      - {source: demo_postgres_password_v1, target: POSTGRES_PASSWORD, mode: 0400}
networks:
  default: {internal: true}
  edge: {external: true, name: caddy_network}
secrets:
  demo_postgres_password_v1: {external: true}
`)
			schemaRefused := scenario == "refuse invalid Docker schema"
			if schemaRefused {
				payload = []byte(strings.Replace(string(payload), "    read_only: true\n", "    group_add: ['123']\n    read_only: true\n", 1))
			}
			plan := rootplan.Plan{
				Action: "stack-apply", OperationID: request.ID, OperationKind: request.Kind, OperationApp: request.App,
				OperatorKeyFingerprint: request.OwnerKeyFingerprint, RequiredHostFingerprint: request.Host,
				ExpiresAt: now.Add(time.Minute).Format(time.RFC3339),
				Stack:     &rootplan.StackOperation{App: request.App, PayloadSHA256: rootplan.PayloadDigest(payload)},
				PreDeploy: &rootplan.PreDeployOperation{Service: "web", Command: []string{"migrate"}, TimeoutSeconds: 30},
			}
			const syntheticSecret = "synthetic-parser-output"
			var schemaFile string
			rootStackConfigRun = func(command *exec.Cmd) error {
				if len(command.Args) != 5 || !slices.Equal(command.Args[:4], []string{"/usr/bin/docker", "stack", "config", "-c"}) ||
					command.Stdout != nil || command.Stderr != nil {
					t.Fatal("schema validation must use Docker stack config and discard both output streams")
				}
				schemaFile = command.Args[4]
				body, err := os.ReadFile(schemaFile)
				if err != nil || rootplan.PayloadDigest(body) != plan.Stack.PayloadSHA256 {
					t.Fatal("Docker stack config did not receive the exact signed bytes")
				}
				if schemaRefused {
					return errors.New("services.web Additional property group_add is not allowed: " + syntheticSecret)
				}
				return nil
			}
			rootStackPreparePhase = func(plan rootplan.Plan, run func(context.Context) error) error {
				if schemaFile == "" {
					t.Fatal("preparation phase opened before Docker stack config")
				}
				if _, err := os.Stat(schemaFile); !os.IsNotExist(err) {
					t.Fatalf("Docker stack config left the temporary manifest behind: %v", err)
				}
				schemaFile = ""
				return oldPreparePhase(plan, run)
			}
			current := rootStackPreflightCurrentPath(plan.Stack.App)
			serving := []byte(strings.ReplaceAll(string(payload), strings.Repeat("a", 64), strings.Repeat("b", 64)))
			retryAfterHook := scenario == "new deploy retries failed hook"
			failHook := scenario == "hook failure preserves traffic" || retryAfterHook
			if failHook {
				if err := os.MkdirAll(filepath.Dir(current), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(current, serving, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			retryWithNewDeploy := scenario == "new deploy retries preparation"
			failDatabase := scenario == "retry after network and database preparation" || retryWithNewDeploy
			foreignNetwork := scenario == "refuse foreign network"
			networkReady, databaseReady := foreignNetwork, false
			creates := 0
			var actions []string
			rootStackObjectRead = func(_ context.Context, args ...string) (string, error) {
				name := args[len(args)-1]
				switch name {
				case "caddy_network":
					return `{"Name":"caddy_network","Scope":"swarm","Driver":"overlay"}`, nil
				case "demo_default":
					if networkReady {
						owner := "demo"
						if foreignNetwork {
							owner = "other"
						}
						return fmt.Sprintf(`{"Name":"demo_default","Scope":"swarm","Driver":"overlay","Labels":{"com.docker.stack.namespace":%q,"dev.shuttle.owner":%q}}`, owner, owner), nil
					}
				}
				return "", fmt.Errorf("No such %s: %s", args[0], name)
			}
			rootPrepareNetworkCreate = func(args ...string) error {
				creates++
				if !strings.Contains(strings.Join(args, " "), "--internal --label com.docker.stack.namespace=demo --label dev.shuttle.owner=demo demo_default") {
					t.Fatalf("network create missed the signed option or ownership: %v", args)
				}
				networkReady = true
				actions = append(actions, "network")
				return nil
			}
			setupErr := errors.New("post-provisioning error")
			rootPreparePostgres = func(app string, payload []byte) error {
				managed, err := stackDeclaresManagedDatabase(payload)
				if app != "demo" || !managed || err != nil || !networkReady {
					t.Fatalf("PostgreSQL preparation before network ownership: %s, %v, %v", app, managed, err)
				}
				actions = append(actions, "database")
				databaseReady = true
				if failDatabase {
					failDatabase = false
					return setupErr
				}
				return nil
			}
			rootPreDeployDatabaseGateway = func() (string, error) { return "172.20.0.1", nil }
			migrationErr := errors.New("migration failed")
			rootPreDeployTask = func(ctx context.Context, app string, _ rootplan.PreDeployOperation, args []string) error {
				actions = append(actions, "hook")
				record, err := coordinator.Get(ctx, request.ID)
				if err != nil {
					t.Fatal(err)
				}
				preparation := record.Phases[len(record.Phases)-2]
				if preparation.Name != "stack-prepare" || preparation.EndedAt == "" || preparation.Error != "" {
					t.Fatalf("migration started before preparation completed: %+v", record.Phases)
				}
				joined := strings.Join(args, " ")
				if app != "demo" || !networkReady || !databaseReady || !strings.Contains(joined, "--env POSTGRES_HOST=172.20.0.1") {
					t.Fatalf("migration cannot access managed PostgreSQL: %v", args)
				}
				if failHook {
					return coord.KnownOutcome(migrationErr)
				}
				return nil
			}
			rootStackDeployOutput = func(*exec.Cmd) ([]byte, error) {
				actions = append(actions, "deploy")
				if schemaRefused {
					return []byte("services.web Additional property group_add is not allowed"), errors.New("exit status 1")
				}
				return nil, nil
			}
			rootStackWait = func(string, string, time.Time, time.Duration) error {
				actions = append(actions, "converge")
				return nil
			}
			rootStackPublishTraffic = func(string, []byte, time.Duration) error {
				actions = append(actions, "traffic")
				return nil
			}

			if retryWithNewDeploy || retryAfterHook || schemaRefused {
				if err := handle.ExecutePhase(t.Context(), "writers-initialize", func(context.Context, coord.Record) error { return nil }); err != nil {
					t.Fatal(err)
				}
				if err := handle.ExecutePhase(t.Context(), "secrets-host", func(context.Context, coord.Record) error { return nil }); err != nil {
					t.Fatal(err)
				}
				oldClose, oldControl, oldProgress := remoteOperationCloseWriters, remoteOperationControl, remoteOperationProgress
				t.Cleanup(func() {
					remoteOperationCloseWriters, remoteOperationControl, remoteOperationProgress = oldClose, oldControl, oldProgress
				})
				remoteOperationCloseWriters = func(*remoteOperation) error { return nil }
				control := func(phase, action, result string) error {
					return coordinator.Control(t.Context(), coord.PhaseRequest{
						ID: request.ID, Kind: request.Kind, App: request.App, Principal: request.Principal,
						OwnerKeyFingerprint: request.OwnerKeyFingerprint, Host: request.Host, HostIdentity: request.Host,
						Name: phase, PlanExpiresAt: now.Add(time.Minute),
					}, action, result)
				}
				remoteOperationControl = func(_ *remoteOperation, action, result string) error {
					return control(action, strings.TrimPrefix(action, "operation-"), result)
				}
				remoteOperationProgress = func(_ *remoteOperation, phase, result string) error {
					return control(phase, "renew", result)
				}
				operation := &remoteOperation{id: request.ID, kind: request.Kind, app: request.App, secretsPhaseAttempted: true}
				cfg := &config.Config{Deploy: config.Deploy{PreDeploy: &config.PreDeploy{Service: "web"}}}
				err = applySwarmPromotion(cfg, operation, func() ssh.Result {
					stderr := captureStderr(t, func() { err = applyRootStack(plan, payload) })
					if schemaRefused {
						if err == nil || len(actions) != 0 {
							t.Fatalf("Docker schema refusal must precede preparation and migration: actions=%v error=%v", actions, err)
						}
						const want = "docker stack config could not validate the signed stack"
						if !strings.Contains(err.Error(), want) || !strings.Contains(stderr, rootKnownOutcomeMarker+want) ||
							strings.Contains(stderr, syntheticSecret) || strings.Contains(err.Error(), syntheticSecret) {
							t.Fatal("expected a sanitized known schema refusal")
						}
						return ssh.Result{Code: 1, Stderr: stderr + "\n" + err.Error()}
					}
					wantErr := setupErr
					if retryAfterHook {
						wantErr = migrationErr
					}
					if !errors.Is(err, wantErr) {
						t.Fatalf("failed deployment error = %v, want %v", err, wantErr)
					}
					return ssh.Result{Code: 1, Stderr: stderr + "\n" + err.Error()}
				}, func() error {
					t.Fatal("readiness ran after a preparation failure")
					return nil
				})
				operation.finish(&err)
				record, err := coordinator.Get(t.Context(), request.ID)
				if err != nil || record.State != "failed" || record.RecoveryRequired {
					t.Fatalf("preparation failure blocked a new deployment: state=%s recovery=%t error=%v", record.State, record.RecoveryRequired, err)
				}
				if schemaRefused {
					if _, err := os.Stat(current); !os.IsNotExist(err) || record.CurrentManifestSHA256 != "" {
						t.Fatalf("Docker schema refusal wrote a release manifest: %v", err)
					}
					return
				}
				request.ID = ""
				next, err := coordinator.Reserve(t.Context(), request)
				if err != nil {
					t.Fatal(err)
				}
				request.ID, plan.OperationID = next.ID(), next.ID()
				if retryAfterHook {
					body, readErr := os.ReadFile(current)
					if !slices.Equal(actions, []string{"network", "database", "hook"}) || readErr != nil || string(body) != string(serving) {
						t.Fatalf("failed migration updated traffic: actions=%v, manifest error=%v", actions, readErr)
					}
					failHook = false
				}
			}
			err = applyRootStack(plan, payload)
			switch {
			case foreignNetwork:
				if err == nil || !strings.Contains(err.Error(), "not owned by application demo") || creates != 0 || len(actions) != 0 {
					t.Fatalf("foreign network should block preparation: creates=%d actions=%v error=%v", creates, actions, err)
				}
				return
			case failHook:
				body, readErr := os.ReadFile(current)
				if !errors.Is(err, migrationErr) || !slices.Equal(actions, []string{"network", "database", "hook"}) || readErr != nil || string(body) != string(serving) {
					t.Fatalf("failed migration changed serving release: actions=%v, error=%v, manifest error=%v", actions, err, readErr)
				}
				return
			case errors.Is(err, setupErr):
				if !slices.Equal(actions, []string{"network", "database"}) {
					t.Fatalf("release ran before preparation succeeded: %v", actions)
				}
				err = applyRootStack(plan, payload)
			}
			want := []string{"network", "database", "hook", "deploy", "converge", "traffic"}
			if scenario == "retry after network and database preparation" || retryWithNewDeploy {
				want = []string{"network", "database", "database", "hook", "deploy", "converge", "traffic"}
			}
			if retryAfterHook {
				want = []string{"network", "database", "hook", "database", "hook", "deploy", "converge", "traffic"}
			}
			if err != nil || creates != 1 || !slices.Equal(actions, want) {
				t.Fatalf("migration and promotion order = %v, want %v; network creates=%d; error=%v", actions, want, creates, err)
			}
		})
	}
}
