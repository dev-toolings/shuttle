//go:build linux

package cli

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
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
var rootStackConfigRun = (*exec.Cmd).Run

func validateRootDockerStack(payload []byte) error {
	file, err := os.CreateTemp("", ".shuttle-stack-config-*.yml")
	if err != nil {
		return fmt.Errorf("create private file for Docker stack validation: %w", err)
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(payload)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("write signed stack for Docker validation: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), rootStackPreflightBudget)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/bin/docker", "stack", "config", "-c", file.Name())
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	// Both streams go to the null device: even a parser error can quote a
	// value from the signed manifest.
	if err := rootStackConfigRun(command); err != nil {
		if ctx.Err() != nil {
			return errors.New("docker stack config timed out validating the signed stack")
		}
		return errors.New("docker stack config could not validate the signed stack. Check Docker CLI support and the Swarm stack schema")
	}
	return nil
}

func rootStackPreDeployArgs(plan rootplan.Plan, payload []byte) ([]string, error) {
	declared, err := stackDeclaresManagedDatabase(payload)
	if err != nil {
		return nil, err
	}
	if declared {
		gateway, err := rootPreDeployDatabaseGateway()
		if err != nil {
			return nil, err
		}
		payload, _, err = injectManagedDatabaseHost(payload, gateway)
		if err != nil {
			return nil, err
		}
	}
	return preDeployServiceCreateArgs(plan.Stack.App, *plan.PreDeploy, payload)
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
		"--detach", "--no-healthcheck", "--read-only", "--label", "dev.shuttle.pre-deploy=" + app,
	}
	if user := service["user"]; user != nil && user != "" {
		args = append(args, "--user", fmt.Sprint(user))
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
	environment := map[string]string{}
	switch env := service["environment"].(type) {
	case map[string]any:
		for key, value := range env {
			environment[key] = key
			if value != nil {
				environment[key] += "=" + fmt.Sprint(value)
			}
		}
	case []any:
		for _, raw := range env {
			if entry, ok := raw.(string); ok {
				key, _, _ := strings.Cut(entry, "=")
				environment[key] = entry
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(environment)) {
		args = append(args, "--env", environment[key])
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

var rootPrepareNetworkCreate = func(args ...string) error { return runFixed("/usr/bin/docker", args...) }
var rootPreparePostgres = ensureNativePostgres
var rootStackPreparePhase = func(plan rootplan.Plan, run func(context.Context) error) error {
	return withCoordinatedRootNamedPhase(plan, coord.StackPreparationPhase, nil, run)
}

func prepareRootHookStack(ctx context.Context, plan rootplan.Plan, payload []byte) error {
	app := plan.Stack.App
	if err := prepareRootStackNetworks(ctx, app, payload); err != nil {
		return fmt.Errorf("prepare application networks: %w", err)
	}
	if err := ensureInfrastructureSecrets(app, payload); err != nil {
		return fmt.Errorf("prepare infrastructure credentials: %w", err)
	}
	if err := rootPreparePostgres(app, payload); err != nil {
		return fmt.Errorf("prepare managed PostgreSQL: %w", err)
	}
	return nil
}

// prepareRootStackNetworks creates the networks Docker would create during
// stack deploy. Existing stack networks are reused; foreign names are refused.
func prepareRootStackNetworks(ctx context.Context, app string, payload []byte) error {
	var document map[string]any
	if err := yaml.Unmarshal(payload, &document); err != nil {
		return err
	}
	services, _ := document["services"].(map[string]any)
	networks, _ := document["networks"].(map[string]any)
	used := map[string]bool{}
	for _, raw := range services {
		service, _ := raw.(map[string]any)
		keys, err := stackServiceNetworkKeys(service["networks"])
		if err != nil {
			return err
		}
		for _, key := range keys {
			used[key] = true
		}
	}
	for _, key := range slices.Sorted(maps.Keys(used)) {
		raw, declared := networks[key]
		if !declared && key != "default" {
			return fmt.Errorf("stack uses undefined network %s", key)
		}
		name, external := stackNetworkObjectName(app, key, raw)
		if !namedVolume.MatchString(name) {
			return fmt.Errorf("stack network %q has an invalid name", key)
		}
		body, err := rootStackObjectRead(ctx, "network", "inspect", "--format", "{{json .}}", name)
		if err != nil && !external && dockerObjectAbsent("network", name, err.Error()) {
			definition, _ := raw.(map[string]any)
			args := rootStackNetworkCreateArgs(app, name, definition)
			if err := rootPrepareNetworkCreate(args...); err != nil {
				return fmt.Errorf("create network %s: %w", name, err)
			}
			body, err = rootStackObjectRead(ctx, "network", "inspect", "--format", "{{json .}}", name)
		}
		if err != nil {
			return fmt.Errorf("inspect network %s: %w", name, err)
		}
		var observed struct {
			Name, Scope, Driver string
			Labels              map[string]string
		}
		if err := json.Unmarshal([]byte(body), &observed); err != nil || observed.Name != name || observed.Scope != "swarm" || (observed.Driver != "overlay" && observed.Driver != "bridge") {
			return fmt.Errorf("network %s is not an overlay or bridge network in Swarm scope", name)
		}
		if !external {
			owner := observed.Labels[shuttleOwnerLabel]
			if observed.Labels["com.docker.stack.namespace"] != app || (owner != "" && owner != app) {
				return fmt.Errorf("network %s is not owned by application %s", name, app)
			}
		}
	}
	return nil
}

func rootStackNetworkCreateArgs(app, name string, definition map[string]any) []string {
	driver, _ := definition["driver"].(string)
	if driver == "" {
		driver = "overlay"
	}
	args := []string{"network", "create", "--scope", "swarm", "--driver", driver}
	for _, flag := range []string{"attachable", "internal"} {
		if definition[flag] == true {
			args = append(args, "--"+flag)
		}
	}
	driverOpts, _ := definition["driver_opts"].(map[string]any)
	for _, key := range slices.Sorted(maps.Keys(driverOpts)) {
		args = append(args, "--opt", key+"="+fmt.Sprint(driverOpts[key]))
	}
	ipam, _ := definition["ipam"].(map[string]any)
	if driver, ok := ipam["driver"].(string); ok && driver != "" {
		args = append(args, "--ipam-driver", driver)
	}
	subnets, _ := ipam["config"].([]any)
	for _, entry := range subnets {
		if fields, ok := entry.(map[string]any); ok {
			if subnet, ok := fields["subnet"].(string); ok && subnet != "" {
				args = append(args, "--subnet", subnet)
			}
		}
	}
	switch labels := definition["labels"].(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(labels)) {
			args = append(args, "--label", key+"="+fmt.Sprint(labels[key]))
		}
	case []any:
		for _, label := range labels {
			if text, ok := label.(string); ok {
				args = append(args, "--label", text)
			}
		}
	}
	return append(args, "--label", "com.docker.stack.namespace="+app, "--label", shuttleOwnerLabel+"="+app, name)
}

func runRootPreDeployJob(parent context.Context, app string, hook rootplan.PreDeployOperation, args []string) (err error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(hook.TimeoutSeconds)*time.Second)
	defer cancel()
	// Recover a job left after a helper exit, but never remove an unrelated
	// service that happens to have the same name.
	name := preDeployServiceName(app)
	if err := removeRootPreDeployJob(ctx, name, app); err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(parent), 15*time.Second)
		defer cancel()
		if cleanupErr := removeRootPreDeployJob(cleanup, name, app); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		} else if err != nil && ctx.Err() == nil {
			err = coord.KnownOutcome(err)
		}
	}()

	command := exec.CommandContext(ctx, "/usr/bin/docker", args...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	output, err := command.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("pre-deploy %s timed out after %ds", hook.Service, hook.TimeoutSeconds)
		}
		return fmt.Errorf("pre-deploy %s failed to start: %s", hook.Service, trimCommandOutput(output))
	}
	for ctx.Err() == nil {
		state, err := rootDockerRead(ctx, "service", "ps", name, "--no-trunc", "--format", "{{.CurrentState}}")
		if err == nil {
			text := strings.TrimSpace(state)
			switch status, _, _ := strings.Cut(text, " "); status {
			case "Complete":
				return nil
			case "Failed", "Rejected", "Shutdown":
				logs, _ := rootDockerRead(ctx, "service", "logs", "--tail", "20", name)
				return fmt.Errorf("pre-deploy %s ended %q: %s", hook.Service, text, trimCommandOutput([]byte(logs)))
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("pre-deploy %s timed out after %ds", hook.Service, hook.TimeoutSeconds)
}

func removeRootPreDeployJob(ctx context.Context, name, owner string) error {
	const format = `{{.ID}} {{index .Spec.Labels "dev.shuttle.pre-deploy"}}`
	body, err := rootDockerRead(ctx, "service", "inspect", "--format", format, name)
	if err != nil {
		if dockerObjectAbsent("service", name, err.Error()) {
			return nil
		}
		return fmt.Errorf("inspect pre-deploy job %s: %w", name, err)
	}
	id, found, _ := strings.Cut(strings.TrimSpace(body), " ")
	if found != owner || id == "" {
		return fmt.Errorf("pre-deploy job %s belongs to a different service", name)
	}
	command := exec.CommandContext(ctx, "/usr/bin/docker", "service", "rm", id)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if output, err := command.CombinedOutput(); err != nil && !dockerObjectAbsent("service", id, string(output)) {
		return fmt.Errorf("remove pre-deploy job %s: %s", name, trimCommandOutput(output))
	}
	return nil
}

func trimCommandOutput(output []byte) string {
	text := strings.TrimSpace(string(output))
	if len(text) > 400 {
		return text[:400]
	}
	return text
}
