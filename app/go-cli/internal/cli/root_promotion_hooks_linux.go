//go:build linux

package cli

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
)

var rootReadyProbeTask = func(probe *rootplan.ReadyProbeOperation) error {
	filter := fmt.Sprintf("label=com.docker.swarm.service.name=%s_%s", probe.App, probe.Service)
	listed, err := exec.Command("/usr/bin/docker", "ps", "-q", "--filter", filter).Output()
	if err != nil {
		return fmt.Errorf("ready probe could not list %s_%s", probe.App, probe.Service)
	}
	id := strings.TrimSpace(string(listed))
	if index := strings.IndexByte(id, '\n'); index >= 0 {
		id = id[:index]
	}
	if id == "" {
		return fmt.Errorf("ready probe found no running task for %s_%s", probe.App, probe.Service)
	}
	// The overlay address is not routed on the host. Ask the task itself.
	deadline := time.Now().Add(30 * time.Second)
	var last error
	for {
		target := fmt.Sprintf("http://127.0.0.1:%d%s", probe.Port, probe.Path)
		host := probe.App + "_" + probe.Service
		command := exec.Command("/usr/bin/docker", "exec", id, "sh", "-c", "if command -v curl >/dev/null 2>&1; then curl -fsS -m 3 -o /dev/null -H \"Host: $2\" \"$1\"; else wget -q -O /dev/null -T 3 --header=\"Host: $2\" \"$1\"; fi", "sh", target, host)
		if err := command.Run(); err == nil {
			return nil
		} else {
			last = err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("ready probe %s on %s_%s failed: %v", probe.Path, probe.App, probe.Service, last)
		}
		time.Sleep(time.Second)
	}
}

func applyRootReadyProbe(plan rootplan.Plan) error {
	return withCoordinatedRootOperation(plan, false, func() error {
		if err := rootCoordinatedIdentityVerifier(plan); err != nil {
			return err
		}
		// The probe observes the promoted task. Its failure leaves the deploy
		// eligible for stack-rollback under the same reservation.
		return coord.KnownOutcome(rootReadyProbeTask(plan.ReadyProbe))
	})
}

func applyRootPreDeploy(plan rootplan.Plan) error {
	return withCoordinatedRootOperation(plan, false, func() error {
		if err := verifyRootOperationIdentity(plan); err != nil {
			return err
		}
		hook := plan.PreDeploy
		args, err := preDeployServiceCreateArgs(*hook)
		if err != nil {
			return err
		}
		name := preDeployServiceName(hook.App)
		// A previous hook that died after create and before rm would make the
		// next create fail on the name. Removing a finished job is the recovery.
		_ = exec.Command("/usr/bin/docker", "service", "rm", name).Run()
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(hook.TimeoutSeconds)*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "/usr/bin/docker", args...)
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		output, err := command.CombinedOutput()
		if err != nil {
			return fmt.Errorf("pre-deploy %s failed to start: %s", hook.Service, trimCommandOutput(output))
		}
		defer exec.Command("/usr/bin/docker", "service", "rm", name).Run()
		deadline := time.Now().Add(time.Duration(hook.TimeoutSeconds) * time.Second)
		for {
			state, err := exec.Command("/usr/bin/docker", "service", "ps", name, "--no-trunc", "--format", "{{.CurrentState}}").Output()
			text := strings.TrimSpace(string(state))
			if err == nil && (strings.Contains(text, "Complete") || strings.Contains(text, "Failed") || strings.Contains(text, "Rejected") || strings.Contains(text, "Shutdown")) {
				if strings.Contains(text, "Complete") && !strings.Contains(text, "Failed") {
					return nil
				}
				logs, _ := exec.Command("/usr/bin/docker", "service", "logs", name, "--tail", "20").CombinedOutput()
				return fmt.Errorf("pre-deploy %s ended %q: %s", hook.Service, text, trimCommandOutput(logs))
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				return fmt.Errorf("pre-deploy %s timed out after %ds", hook.Service, hook.TimeoutSeconds)
			}
			time.Sleep(time.Second)
		}
	})
}

func trimCommandOutput(output []byte) string {
	text := strings.TrimSpace(string(output))
	if len(text) > 400 {
		return text[:400]
	}
	return text
}
