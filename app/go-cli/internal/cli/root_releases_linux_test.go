//go:build linux

package cli

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/ssh"
)

// Exercise real manifest rotation, journal, helper, client and audit code.
// Substitute only host access and Docker/Caddy side effects.
func releaseHostFixture(t *testing.T) (string, *[]string) {
	t.Helper()
	isolateRootStackPreflight(t)
	oldRegistry, oldImage, oldHistory := rootStackRegistryImage, rootRegistryImage, swarmTaskHistoryValue
	oldDeploy, oldWait, oldTraffic := rootStackDeployOutput, rootStackWait, rootStackPublishTraffic
	oldSweep, oldShared, oldCert := rootStackSweep, rootRetainedStacksShared, rootEdgeCertificateReader
	oldFirst, oldMode, oldBase, oldSame := rootStackFirstRelease, rootStackPromotionMode, rootStackRollbackBase, rootStackUnchanged
	t.Cleanup(func() {
		rootStackRegistryImage, rootRegistryImage, swarmTaskHistoryValue = oldRegistry, oldImage, oldHistory
		rootStackDeployOutput, rootStackWait, rootStackPublishTraffic = oldDeploy, oldWait, oldTraffic
		rootStackSweep, rootRetainedStacksShared, rootEdgeCertificateReader = oldSweep, oldShared, oldCert
		rootStackFirstRelease, rootStackPromotionMode, rootStackRollbackBase, rootStackUnchanged = oldFirst, oldMode, oldBase, oldSame
	})
	rootStackRegistryImage = func() (string, error) { return "registry:3@sha256:" + strings.Repeat("d", 64), nil }
	swarmTaskHistoryValue = func(time.Duration, string, ...string) (string, error) { return fmt.Sprint(swarmTaskHistoryLimit), nil }
	rootEdgeCertificateReader = func() ([]*x509.Certificate, error) { return nil, errors.New("no test certificates") }
	rootStackSweep = func(string, func(func() error) error, func() error, func() error) error { return nil }
	rootRetainedStacksShared = func(fn func() error) error { return fn() }
	rootStackPhase = func(plan rootplan.Plan, run func(context.Context) error) error {
		now := time.Now()
		c := newRecoveryCoordinator(t, &now)
		h, err := c.Reserve(t.Context(), coord.Request{ID: testStackOperationID, Kind: plan.OperationKind, App: "demo", Principal: "operator", OwnerKeyFingerprint: testRecoveryOwner, Host: testRecoveryHost})
		if err != nil {
			t.Fatal(err)
		}
		return h.ExecutePhase(t.Context(), plan.Action, func(ctx context.Context, _ coord.Record) error { return run(ctx) })
	}
	var deployed []string
	rootStackDeployOutput = func(cmd *exec.Cmd) ([]byte, error) {
		data, err := os.ReadFile(cmd.Args[len(cmd.Args)-2])
		if err != nil {
			t.Fatal(err)
		}
		deployed = append(deployed, rootplan.PayloadDigest(data))
		return nil, nil
	}
	rootStackWait = func(string, string, time.Time, time.Duration) error { return nil }
	rootStackPublishTraffic = func(string, []byte, time.Duration) error { return nil }
	return filepath.Dir(rootStackPreflightCurrentPath("demo")), &deployed
}

func applyReleaseFixture(t *testing.T, letter string, n int) string {
	t.Helper()
	cfg := &config.Config{Version: 2, App: "demo", Domain: "demo.example.com", Deploy: config.Deploy{PrimaryService: "web"}}
	raw := "services:\n  web:\n    image: 127.0.0.1:5000/demo-web@sha256:" + strings.Repeat(letter, 64) + "\n    healthcheck: {test: [CMD, true]}\n    environment: {TEST: private-fixture-value}\n"
	stack, err := secureStackWithRevision(raw, cfg, "8080", strings.Repeat(letter, 7))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(stack)
	plan := rootStackPreflightPlan(t, body, time.Now())
	plan.Stack.RegistryImage = ""
	plan.Stack.Retain = n
	if err := applyRootStack(plan, body); err != nil {
		t.Fatal(err)
	}
	return rootplan.PayloadDigest(body)
}

func TestReleaseIdenticalPromotionThenHTTPFailure(t *testing.T) {
	root, calls := releaseHostFixture(t)
	a := applyReleaseFixture(t, "a", 2)
	b := applyReleaseFixture(t, "b", 2)
	applyReleaseFixture(t, "b", 2)
	if !rootStackUnchanged || rootStackRollbackBase != b {
		t.Fatal("helper lost the pre-apply slot")
	}
	response, _ := json.Marshal(stackPromoteResponse{Unchanged: rootStackUnchanged, RollbackBase: rootStackRollbackBase})
	op := &remoteOperation{kind: "deploy"}
	cfg := &config.Config{App: "demo"}
	if err := applySwarmPromotion(cfg, op, func() ssh.Result { return ssh.Result{Stdout: string(response)} }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	old := recoveryRollbackStack
	t.Cleanup(func() { recoveryRollbackStack = old })
	recoveryRollbackStack = func(*config.Config, *remoteOperation, string) error {
		t.Fatal("automatic rollback would select A")
		return nil
	}
	cfg.Deploy.AvailabilityURL = "https://demo.invalid/health"
	probe := newAvailabilityProbe(cfg.Deploy.AvailabilityURL, 250, false)
	probe.result = availabilityProbeResult{Samples: 2, Failures: 1, FirstFailure: "503 Service Unavailable"}
	close(probe.done)
	err := finishSwarmAvailability(cfg, config.PromotionModeLegacy, probe, op)
	if err == nil || !strings.Contains(err.Error(), "unchanged") || !strings.Contains(err.Error(), "503") {
		t.Fatalf("missing outage or unchanged diagnostic: %v", err)
	}
	_, current, err := readReleaseManifest(filepath.Join(root, "current.yml"))
	if err != nil || current != b || len(*calls) != 3 {
		t.Fatalf("expected B to remain active: %v %v", current, err)
	}
	_, previous, err := readReleaseManifest(filepath.Join(root, "previous.yml"))
	if err != nil || previous != a {
		t.Fatalf("manual rollback lost A: %v %v", previous, err)
	}
}

func TestReleaseArchivePreviewRollbackAndSweep(t *testing.T) {
	root, calls := releaseHostFixture(t)
	a := applyReleaseFixture(t, "a", 3)
	b := applyReleaseFixture(t, "b", 3)
	c := applyReleaseFixture(t, "c", 3)
	current, previous := filepath.Join(root, "current.yml"), filepath.Join(root, "previous.yml")
	keep, err := rootRegistryKeepDigests(filepath.Dir(root), current, previous)
	if err != nil || len(keep) != 3 || !keep["sha256:"+strings.Repeat("a", 64)] {
		t.Fatalf("lost archived image: %v %v", keep, err)
	}
	report, err := auditRetainedReleases(root, "demo")
	if err != nil || strings.Contains(report, "private-fixture-value") {
		t.Fatalf("unsafe release report: %v", err)
	}
	var rows []retainedRelease
	if err := json.Unmarshal([]byte(report), &rows); err != nil || len(rows) != 3 || rows[2].ID != a || rows[2].Revision != "aaaaaaa" {
		t.Fatalf("unexpected catalog: %v %v", rows, err)
	}
	releaseFixture(t, rows, "", nil)
	for _, tc := range []struct{ id, want string }{{"", b}, {a[7:19], a}} {
		cmd := NewRootCommand()
		args := []string{"rollback", "--config", monitoringRecetteConfig(t), "--dry-run"}
		if tc.id != "" {
			args = append(args, "--to", tc.id)
		}
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil || !strings.Contains(out.String(), tc.want) || !strings.Contains(out.String(), "demo_web") || len(*calls) != 3 {
			t.Fatalf("preview %s: %v %s", tc.id, err, out.String())
		}
	}
	plan := rootplan.Plan{Action: "stack-rollback", OperationKind: "deploy", Stack: &rootplan.StackOperation{App: "demo", TargetDigest: a}}
	if _, err := resolveRollbackManifest(root, plan); err == nil {
		t.Fatal("automatic rollback reached an older archive")
	}
	plan.OperationKind = "rollback"
	if err := applyRootStack(plan, nil); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 4 || (*calls)[3] != a {
		t.Fatalf("deployed %v", *calls)
	}
	report, err = auditRetainedReleases(root, "demo")
	if err != nil || json.Unmarshal([]byte(report), &rows) != nil || len(rows) != 3 || rows[0].ID != a || rows[1].ID != c || rows[2].ID != b {
		t.Fatalf("wrong post-rollback catalog: %v %v", rows, err)
	}
	applyReleaseFixture(t, "d", 2)
	keep, err = rootRegistryKeepDigests(filepath.Dir(root), current, previous)
	if err != nil || len(keep) != 2 || !keep["sha256:"+strings.Repeat("a", 64)] {
		t.Fatalf("wrong keep set: %v %v", keep, err)
	}
	plan.Stack.TargetDigest = b
	if _, err := resolveRollbackManifest(root, plan); err == nil {
		t.Fatal("evicted target accepted")
	}
}
