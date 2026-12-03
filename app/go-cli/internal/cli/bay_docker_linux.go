//go:build linux

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"gopkg.in/yaml.v3"
)

var bayDocker = runBayDocker

func runBayDocker(ctx context.Context, input io.Reader, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", args...)
	cmd.Stdin = input
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.Output()
	if e != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], e, cleanRootRefusalReason(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

type bayObject struct{ Kind, ID, Name string }

func bayObjectLabels(kind string) string {
	if kind == "service" || kind == "secret" || kind == "config" {
		return ".Spec.Labels"
	}
	return ".Labels"
}
func bayInspect(ctx context.Context, kind, name string) (map[string]string, bool, error) {
	out, e := bayDocker(ctx, nil, kind, "inspect", "--format", "{{json "+bayObjectLabels(kind)+"}}", name)
	if e != nil {
		if dockerObjectAbsent(kind, name, e.Error()) {
			return nil, false, nil
		}
		return nil, false, e
	}
	var labels map[string]string
	e = json.Unmarshal([]byte(out), &labels)
	return labels, true, e
}

// Enumerate both labels. A stack namespace alone is never permission to delete.
func bayInventory(ctx context.Context, r *bayRecord) ([]bayObject, error) {
	var objects []bayObject
	for _, kind := range []string{"service", "network", "volume", "secret", "config"} {
		names := map[string]bool{}
		for _, filter := range []string{"com.docker.stack.namespace=" + r.Identity.Stack, bayOwner + "=" + r.Instance} {
			out, e := bayDocker(ctx, nil, kind, "ls", "--filter", "label="+filter, "--format", "{{.Name}}")
			if e != nil {
				return nil, e
			}
			for _, n := range strings.Fields(out) {
				names[n] = true
			}
		}
		for _, n := range slices.Sorted(maps.Keys(names)) {
			labels, exists, e := bayInspect(ctx, kind, n)
			if e != nil {
				return nil, e
			}
			if !exists {
				continue
			}
			if labels[bayOwner] != r.Instance || !strings.HasPrefix(n, r.Identity.Stack+"_") || labels["com.docker.stack.namespace"] != "" && labels["com.docker.stack.namespace"] != r.Identity.Stack {
				return nil, fmt.Errorf("foreign %s %s occupies preview namespace", kind, n)
			}
			id := n
			if kind != "volume" {
				field := ".ID"
				if kind == "network" {
					field = ".Id"
				}
				id, e = bayDocker(ctx, nil, kind, "inspect", "--format", "{{"+field+"}}", n)
				if e != nil {
					return nil, e
				}
			}
			objects = append(objects, bayObject{kind, id, n})
		}
	}
	return objects, nil
}
func (h bayHost) readBaySecrets(id bay.Identity, services []string) (map[string]map[string][]byte, error) {
	all := map[string]map[string][]byte{}
	root := filepath.Join(bayPolicyRoot, "secrets", h.project)
	if h.policy.SecretSource == "branch" {
		root = filepath.Join(root, id.Slug)
	}
	for _, svc := range services {
		values := map[string][]byte{}
		for _, k := range h.policy.Components[svc].Secrets {
			b, e := trustedBayFile(filepath.Join(root, k), true)
			if e != nil {
				return nil, e
			}
			values[k] = b
		}
		all[svc] = values
	}
	return all, nil
}

func (h bayHost) secretsFor(ctx context.Context, r *bayRecord, values map[string][]byte, dbURL []byte) (map[string]string, error) {
	bindings := map[string]string{}
	if dbURL != nil {
		k := h.policy.Database.URLBinding
		if _, ok := values[k]; ok {
			return nil, errors.New("database binding conflicts with application secret")
		}
		values[k] = dbURL
	}
	for _, k := range slices.Sorted(maps.Keys(values)) {
		v := values[k]
		suffix := bayHash([]string{r.Instance, k, string(v)})[:16]
		n := r.Identity.Stack + "_s_" + suffix
		labels, exists, e := bayInspect(ctx, "secret", n)
		if e != nil {
			return nil, e
		}
		if exists && labels[bayOwner] != r.Instance {
			return nil, fmt.Errorf("foreign secret %s", n)
		}
		if !exists {
			if _, e = bayDocker(ctx, bytes.NewReader(v), "secret", "create", "--label", bayOwner+"="+r.Instance, n, "-"); e != nil {
				return nil, e
			}
		}
		bindings[k] = n
		r.Secrets[n] = k
	}
	return bindings, nil
}
func bayService(image string, cpu, memory int, instance string) map[string]any {
	return map[string]any{"labels": map[string]string{bayOwner: instance}, "image": image, "read_only": true, "cap_drop": []string{"ALL"}, "networks": []string{"private"},
		"deploy": map[string]any{"replicas": 1, "labels": map[string]string{bayOwner: instance}, "resources": map[string]any{"limits": map[string]string{"cpus": fmt.Sprintf("%.3f", float64(cpu)/1000), "memory": fmt.Sprintf("%dM", memory)}}, "update_config": map[string]any{"order": "stop-first"}, "rollback_config": map[string]any{"order": "stop-first"}}}
}
func (h bayHost) manifest(r *bayRecord, active []string, secrets map[string]map[string]string) ([]byte, error) {
	labels := map[string]string{bayOwner: r.Instance}
	services := map[string]any{}
	defs := map[string]any{}
	volumes := map[string]any{}
	for _, name := range active {
		c := h.policy.Components[name]
		s := bayService(r.Images[name], c.CPUm, c.MemoryMiB, r.Instance)
		env := map[string]string{}
		if c.APIBinding != "" {
			env[c.APIBinding] = bay.RuntimeAPI(r.Profile, h.policy.Components["api"].Port)
		}
		if c.SiteBinding != "" {
			env[c.SiteBinding] = "https://" + r.Identity.Host
		}
		mounts := []map[string]string{}
		for _, k := range sortedKeys(secrets[name]) {
			n := secrets[name][k]
			defs[n] = map[string]any{"external": true}
			mounts = append(mounts, map[string]string{"source": n, "target": k})
			env[k+"_FILE"] = "/run/secrets/" + k
		}
		s["environment"] = env
		s["secrets"] = mounts
		s["healthcheck"] = map[string]any{"test": append([]string{"CMD"}, c.Healthcheck...), "interval": "5s", "timeout": "3s", "retries": 6}
		s["volumes"] = []any{map[string]any{"type": "tmpfs", "target": "/tmp", "tmpfs": map[string]any{"size": 16 << 20}}}
		if c.StoragePath != "" {
			vol := name + "_data"
			volumes[vol] = map[string]any{"driver": "local", "labels": labels}
			s["volumes"] = append(s["volumes"].([]any), map[string]any{"type": "volume", "source": vol, "target": c.StoragePath})
		}
		services[name] = s
	}
	if api, ok := services["api"].(map[string]any); ok {
		for name, worker := range h.policy.Workers {
			s := bayService(r.Images["api"], worker.CPUm, worker.MemoryMiB, r.Instance)
			for _, key := range []string{"environment", "secrets", "volumes"} {
				s[key] = api[key]
			}
			s["command"] = worker.Command
			s["healthcheck"] = map[string]any{"test": append([]string{"CMD"}, worker.Healthcheck...), "interval": "5s", "timeout": "3s", "retries": 6}
			services[name] = s
		}
	}
	for _, kind := range r.InfraServices {
		mount := secrets[kind]
		if len(mount) != 1 {
			return nil, fmt.Errorf("Bay %s configuration secret is missing", kind)
		}
		for _, n := range mount {
			defs[n] = map[string]any{"external": true}
			svc, vols := bayInfraService(kind, h.policy.Infrastructure.Image(kind), r.Instance, n, labels)
			services[kind] = svc
			maps.Copy(volumes, vols)
		}
	}
	// The trusted relay is rendered separately: its edge attachment and limited
	// native PostgreSQL socket mount are never available in a branch service.
	appOnly := map[string]any{"services": services, "secrets": defs, "volumes": volumes}
	if len(services) > 0 {
		b, e := yaml.Marshal(appOnly)
		if e != nil {
			return nil, e
		}
		if e = validateRootStack(b); e != nil {
			return nil, e
		}
	}
	relay := bayService(h.policy.RelayImage, bay.RelayCPU, bay.RelayMemory, r.Instance)
	relay["user"] = "65532:65532"
	relay["entrypoint"] = []string{"/shuttle-bay-relay"}
	relay["networks"] = []string{"private", "caddy_network"}
	env := map[string]string{"BAY_GENERATION": r.Generation}
	// The relay resolves upstream names on request. Keep its task identical
	// across stages so adding a service cannot interrupt PostgreSQL sessions.
	for _, k := range h.policy.Profiles[r.Profile] {
		dest := fmt.Sprintf("http://%s_%s:%d", r.Identity.Stack, k, h.policy.Components[k].Port)
		if k == "api" {
			env["BAY_API"] = dest
		}
		env["BAY_PRIMARY"] = dest
	}
	if r.Profile == "web" {
		env["BAY_TEST_API"] = h.policy.TestAPI
	}
	if h.policy.Database != nil && r.Profile != "web" {
		env["BAY_DATABASE"] = r.Identity.Database
		relay["volumes"] = []string{"/var/run/postgresql:/var/run/postgresql:ro"}
	}
	relay["environment"] = env
	services["relay"] = relay
	return yaml.Marshal(map[string]any{"version": "3.8", "volumes": volumes, "services": services, "networks": map[string]any{"private": map[string]any{"driver": "overlay", "internal": true, "attachable": false, "labels": labels}, "caddy_network": map[string]any{"external": true}}, "secrets": defs})
}
func (h bayHost) apply(ctx context.Context, r *bayRecord, active []string, mounts map[string]map[string]string) error {
	body, e := h.manifest(r, active, mounts)
	if e != nil {
		return e
	}
	if _, e = bayInventory(ctx, r); e != nil {
		return e
	}
	for _, s := range active {
		if h.policy.Components[s].StoragePath == "" {
			continue
		}
		n := r.Identity.Stack + "_" + s + "_data"
		l, exists, e := bayInspect(ctx, "volume", n)
		if e != nil {
			return e
		}
		if exists {
			if l[bayOwner] != r.Instance {
				return fmt.Errorf("foreign volume %s", n)
			}
			v, e := bayDocker(ctx, nil, "volume", "inspect", "--format", "{{.Driver}}:{{len .Options}}", n)
			if e != nil || v != "local:0" {
				return fmt.Errorf("unsafe volume %s", n)
			}
		}
	}
	for _, kind := range r.InfraServices {
		if kind != "meilisearch" {
			continue
		}
		n := r.Identity.Stack + "_" + kind + "_data"
		if l, exists, e := bayInspect(ctx, "volume", n); e != nil {
			return e
		} else if exists && l[bayOwner] != r.Instance {
			return fmt.Errorf("foreign volume %s", n)
		}
	}
	names := append(append(append([]string{}, active...), "relay"), r.InfraServices...)
	if slices.Contains(active, "api") {
		names = append(names, slices.Sorted(maps.Keys(h.policy.Workers))...)
	}
	for _, s := range names {
		n := r.Identity.Stack + "_" + s
		l, exists, e := bayInspect(ctx, "service", n)
		if e != nil {
			return e
		}
		if exists && l[bayOwner] != r.Instance {
			return fmt.Errorf("service %s belongs to another preview", n)
		}
	}
	l, exists, e := bayInspect(ctx, "network", r.Identity.Stack+"_private")
	if e != nil {
		return e
	}
	if exists && l[bayOwner] != r.Instance {
		return errors.New("private network name is occupied")
	}
	f, e := os.CreateTemp(h.root, ".stack-*.yml")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(body)
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	started := time.Now()
	if _, e = bayDocker(ctx, nil, "stack", "deploy", "--detach", "--resolve-image", "never", "-c", f.Name(), r.Identity.Stack); e != nil {
		return e
	}
	if e := bayWaitStack(r.Identity.Stack, f.Name(), started, bayTimeLeft(ctx, 100*time.Second)); e != nil {
		return e
	}
	images := map[string]string{"relay": h.policy.RelayImage}
	for _, kind := range r.InfraServices {
		images[kind] = h.policy.Infrastructure.Image(kind)
	}
	for _, k := range active {
		images[k] = r.Images[k]
	}
	if slices.Contains(active, "api") {
		for name := range h.policy.Workers {
			images[name] = r.Images["api"]
		}
	}
	ready, e := bayObserved(ctx, r.Identity.Stack, images)
	if e != nil {
		return e
	}
	if !ready {
		return errors.New("live preview task digests could not be verified")
	}
	return nil
}

var bayWaitStack = waitRootStack

func bayTimeLeft(ctx context.Context, max time.Duration) time.Duration {
	if d, ok := ctx.Deadline(); ok {
		return min(time.Until(d), max)
	}
	return max
}
func (h bayHost) logs(ctx context.Context, branch string) (string, error) {
	id, e := h.existingIdentity(branch)
	if e != nil {
		return "", e
	}
	r, e := h.read(h.recordPath(id.Key))
	if e != nil {
		return "", e
	}
	objects, e := bayInventory(ctx, r)
	if e != nil {
		return "", e
	}
	var lines []string
	for _, o := range objects {
		if o.Kind != "service" {
			continue
		}
		body, e := collectRootServiceTaskLogs(func(c context.Context) *exec.Cmd {
			return exec.CommandContext(c, "/usr/bin/docker", "service", "ps", "-q", o.ID)
		}, func(c context.Context, id string) *exec.Cmd {
			return exec.CommandContext(c, "/usr/bin/docker", "service", "logs", "--raw", "--tail", "100", id)
		})
		if e != nil {
			return "", e
		}
		lines = append(lines, o.Name+"\n"+body)
	}
	return strings.Join(lines, "\n"), nil
}
func (h bayHost) live(ctx context.Context, r *bayRecord) (bool, error) {
	expected := maps.Clone(r.Images)
	expected["relay"] = h.policy.RelayImage
	if image := expected["api"]; image != "" {
		for name := range h.policy.Workers {
			expected[name] = image
		}
	}
	for _, kind := range r.InfraServices {
		expected[kind] = h.policy.Infrastructure.Image(kind)
	}
	return bayObserved(ctx, r.Identity.Stack, expected)
}

var bayObserved = observeBayDigests

func observeBayDigests(ctx context.Context, stack string, expected map[string]string) (bool, error) {
	roster, e := rootServiceRosterNow(ctx, stack)
	if e != nil {
		return false, e
	}
	for k, ref := range expected {
		name := stack + "_" + k
		row, ok := roster[name]
		if !ok {
			return false, nil
		}
		tasks, e := rootServiceTasksNow(ctx, name)
		if e != nil {
			return false, e
		}
		v := evaluateRootServiceConvergence(rootStackService{Name: k, Service: name, Image: ref, Digest: rootImageDigest(ref), Replicas: 1}, row, true, tasks)
		if !v.Converged || v.TagFallback {
			return false, nil
		}
	}
	return true, nil
}
func (h bayHost) list(ctx context.Context) (string, error) {
	rows, e := h.all()
	if e != nil {
		return "", e
	}
	var b strings.Builder
	b.WriteString("BRANCH\tURL\tAGE\tSTATE\tCPU(m)\tRAM(MiB)")
	for _, r := range rows {
		phase := r.Phase
		o, e := bayInventory(ctx, r)
		if e != nil {
			phase = "unknown"
		} else if phase == "ready" {
			ok, err := h.live(ctx, r)
			if err != nil {
				phase = "unknown"
			} else if !ok || len(o) == 0 {
				phase = "partial"
			}
		}
		fmt.Fprintf(&b, "\n%s\thttps://%s\t%s\t%s\t%d\t%d", r.Branch, r.Identity.Host, h.now().Sub(r.Created).Round(time.Second), phase, r.CPUm, r.MemoryMiB)
	}
	return b.String(), nil
}
