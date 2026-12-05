//go:build linux

package cli

import (
	"context"
	"encoding/csv"
	"fmt"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"time"

	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"gopkg.in/yaml.v3"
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

// preDeployServiceName fits the job name into Docker's 63 character limit.
func preDeployServiceName(app string) string {
	name := "spd-" + app
	if len(name) > 63 {
		return name[:63]
	}
	return name
}

var rootPreDeployDatabaseGateway = dockerGatewayAddress
var rootPreDeployTask = runRootPreDeployJob

func runRootStackPreDeploy(ctx context.Context, plan rootplan.Plan, payload []byte) error {
	declared, err := stackDeclaresManagedDatabase(payload)
	if err != nil {
		return err
	}
	if declared {
		gateway, err := rootPreDeployDatabaseGateway()
		if err != nil {
			return err
		}
		payload, _, err = injectManagedDatabaseHost(payload, gateway)
		if err != nil {
			return err
		}
	}
	args, err := preDeployServiceCreateArgs(plan.Stack.App, *plan.PreDeploy, payload)
	if err != nil {
		return err
	}
	return rootPreDeployTask(ctx, preDeployServiceName(plan.Stack.App), *plan.PreDeploy, args)
}

// preDeployServiceCreateArgs uses the validated stack, including the managed
// database address injected by the helper. Network aliases stay with the
// application tasks so the job cannot receive their traffic.
func preDeployServiceCreateArgs(app string, hook rootplan.PreDeployOperation, payload []byte) ([]string, error) {
	if err := validateRootStack(payload); err != nil {
		return nil, err
	}
	var document map[string]any
	if err := yaml.Unmarshal(payload, &document); err != nil {
		return nil, err
	}
	services, _ := document["services"].(map[string]any)
	service, ok := services[hook.Service].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("pre-deploy service %s is absent from the stack", hook.Service)
	}
	networks, _ := document["networks"].(map[string]any)
	keys, err := stackServiceNetworkKeys(service["networks"])
	if err != nil {
		return nil, err
	}
	args := []string{
		"service", "create", "--name", preDeployServiceName(app),
		"--mode", "replicated-job", "--restart-condition", "none",
		"--detach", "--no-healthcheck", "--read-only",
	}
	if user, ok := service["user"].(string); ok && user != "" {
		args = append(args, "--user", user)
	}
	// The rendered Swarm stack relies on the daemon's no-new-privileges
	// default. Docker service create, like stack deploy, has no security-opt.
	caps, _ := service["cap_drop"].([]any)
	for _, cap := range caps {
		args = append(args, "--cap-drop", fmt.Sprint(cap))
	}
	deploy, _ := service["deploy"].(map[string]any)
	resources, _ := deploy["resources"].(map[string]any)
	limits, _ := resources["limits"].(map[string]any)
	args = append(args, "--limit-cpu", fmt.Sprint(limits["cpus"]), "--limit-memory", fmt.Sprint(limits["memory"]))
	for _, key := range keys {
		name, _ := stackNetworkObjectName(app, key, networks[key])
		if !namedVolume.MatchString(name) {
			return nil, fmt.Errorf("pre-deploy network %q has an invalid name", key)
		}
		args = append(args, "--network", name)
	}
	switch env := service["environment"].(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(env)) {
			if env[key] != nil {
				args = append(args, "--env", key+"="+fmt.Sprint(env[key]))
			}
		}
	case []any:
		for _, raw := range env {
			if entry, ok := raw.(string); ok && strings.Contains(entry, "=") {
				args = append(args, "--env", entry)
			}
		}
	}
	mounts, err := rootStackSecretMounts(app, payload)
	if err != nil {
		return nil, err
	}
	for _, secret := range mounts[hook.Service] {
		var spec strings.Builder
		writer := csv.NewWriter(&spec)
		if err := writer.Write([]string{"source=" + secret.Name, "target=" + secret.Target, "uid=" + secret.UID, "gid=" + secret.GID, fmt.Sprintf("mode=%04o", secret.Mode)}); err != nil {
			return nil, err
		}
		writer.Flush()
		args = append(args, "--secret", strings.TrimSuffix(spec.String(), "\n"))
	}
	volumes, _ := service["volumes"].([]any)
	for _, volume := range volumes {
		if isTmpfsMount(volume) {
			mount := volume.(map[string]any)
			options := mount["tmpfs"].(map[string]any)
			args = append(args, "--mount", fmt.Sprintf("type=tmpfs,target=%s,tmpfs-size=%v", mount["target"], options["size"]))
		}
	}
	args = append(args, service["image"].(string))
	return append(args, hook.Command...), nil
}

func stackServiceNetworkKeys(raw any) ([]string, error) {
	var keys []string
	switch networks := raw.(type) {
	case []any:
		for _, entry := range networks {
			key, ok := entry.(string)
			if !ok || key == "" {
				return nil, fmt.Errorf("invalid stack network reference")
			}
			keys = append(keys, key)
		}
	case map[string]any:
		keys = slices.Sorted(maps.Keys(networks))
	case nil:
	default:
		return nil, fmt.Errorf("invalid stack network references")
	}
	if len(keys) == 0 {
		return []string{"default"}, nil
	}
	return keys, nil
}

func stackNetworkObjectName(app, key string, raw any) (string, bool) {
	definition, _ := raw.(map[string]any)
	name, _ := definition["name"].(string)
	external, _ := definition["external"].(bool)
	if legacy, ok := definition["external"].(map[string]any); ok {
		external = true
		if name == "" {
			name, _ = legacy["name"].(string)
		}
	}
	if name == "" {
		name = app + "_" + key
		if external {
			name = key
		}
	}
	return name, external
}

func runRootPreDeployJob(parent context.Context, name string, hook rootplan.PreDeployOperation, args []string) error {
	// A previous hook that died after create and before rm would make the
	// next create fail on the name. Removing a finished job is the recovery.
	_ = exec.Command("/usr/bin/docker", "service", "rm", name).Run()
	ctx, cancel := context.WithTimeout(parent, time.Duration(hook.TimeoutSeconds)*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/bin/docker", args...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("pre-deploy %s failed to start: %s", hook.Service, trimCommandOutput(output))
	}
	defer exec.Command("/usr/bin/docker", "service", "rm", name).Run()
	for {
		state, err := exec.CommandContext(ctx, "/usr/bin/docker", "service", "ps", name, "--no-trunc", "--format", "{{.CurrentState}}").Output()
		text := strings.TrimSpace(string(state))
		if err == nil && (strings.Contains(text, "Complete") || strings.Contains(text, "Failed") || strings.Contains(text, "Rejected") || strings.Contains(text, "Shutdown")) {
			if strings.Contains(text, "Complete") && !strings.Contains(text, "Failed") {
				return nil
			}
			logs, _ := exec.Command("/usr/bin/docker", "service", "logs", name, "--tail", "20").CombinedOutput()
			return fmt.Errorf("pre-deploy %s ended %q: %s", hook.Service, text, trimCommandOutput(logs))
		}
		if ctx.Err() != nil {
			return fmt.Errorf("pre-deploy %s timed out after %ds", hook.Service, hook.TimeoutSeconds)
		}
		time.Sleep(time.Second)
	}
}

func trimCommandOutput(output []byte) string {
	text := strings.TrimSpace(string(output))
	if len(text) > 400 {
		return text[:400]
	}
	return text
}
