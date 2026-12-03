//go:build linux

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	gossh "golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

const bayStateRoot = "/var/lib/shuttle/bay"
const bayOwner = "dev.shuttle.bay"

type bayRecord struct {
	Version                                                                                           int
	Project, Branch, IdentityRepo, Owner, Instance, Profile, Phase, Generation, Operation, PolicyHash string
	Identity                                                                                          bay.Identity
	Created, Updated, Expires                                                                         time.Time
	CPUm, MemoryMiB                                                                                   int
	Commits, Refs, Images, DBOIDs, Secrets                                                            map[string]string
	// PublishedRemote is set only after the configured upstream returned the exact ref.
	PublishedRemote              string
	LastRoute, PendingRoute      string
	Deleting, DBIntent, SeedDone bool
	Migration                    string
	InfraServices                []string `json:",omitempty"`
	InfraRelaySecret             string   `json:",omitempty"`
}
type bayHost struct {
	warm                             bool
	policy                           bay.Policy
	root, project, owner, policyHash string
	coordinator                      *coord.Coordinator
	now                              func() time.Time
}

func bayHash(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func trustedBayFile(path string, private bool) ([]byte, error) {
	for dir := filepath.Dir(path); dir != "/"; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return nil, fmt.Errorf("unsafe operator directory %s", dir)
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return nil, err
	}
	mask := os.FileMode(0022)
	if private {
		mask = 0077
	}
	if !i.Mode().IsRegular() || i.Size() > 1<<20 || i.Sys().(*syscall.Stat_t).Uid != 0 || i.Mode().Perm()&mask != 0 {
		return nil, fmt.Errorf("unsafe operator file %s", path)
	}
	return io.ReadAll(io.LimitReader(f, 1<<20))
}
func loadBayPolicy(project string) (bay.Policy, error) {
	var doc struct {
		App string     `yaml:"app"`
		Bay bay.Policy `yaml:"bay"`
	}
	var body []byte
	for _, ext := range []string{".yaml", ".json", ".yml"} {
		b, e := trustedBayFile(filepath.Join(bayPolicyRoot, project+ext), false)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return doc.Bay, e
		}
		if body != nil {
			return doc.Bay, errors.New("ambiguous Bay operator policy")
		}
		body = b
	}
	if body == nil {
		return doc.Bay, errors.New("Bay operator policy missing")
	}
	d := yaml.NewDecoder(bytes.NewReader(body))
	d.KnownFields(true)
	if e := d.Decode(&doc); e != nil {
		return doc.Bay, e
	}
	if d.Decode(new(any)) != io.EOF || doc.App != project {
		return doc.Bay, errors.New("invalid Bay policy document or project")
	}
	return doc.Bay, doc.Bay.Validate(project)
}
func runRootBay(ctx context.Context, plan rootplan.Plan, key ed25519.PublicKey) ([]byte, error) {
	req := plan.Bay.Request
	// Check the project trust directory before using the public key for authority.
	if _, e := trustedBayFile(filepath.Join(bayPolicyRoot, req.Project+".pub"), false); e != nil {
		return nil, e
	}
	pub, e := gossh.NewPublicKey(key)
	if e != nil {
		return nil, e
	}
	if gossh.FingerprintSHA256(pub) != plan.OperatorKeyFingerprint {
		return nil, errors.New("Bay owner differs from signer")
	}
	if e = verifyHostFingerprint(plan.RequiredHostFingerprint); e != nil {
		return nil, e
	}
	policy, e := loadBayPolicy(req.Project)
	if e != nil {
		return nil, e
	}
	h := bayHost{policy: policy, root: filepath.Join(bayStateRoot, req.Project), project: req.Project, owner: plan.OperatorKeyFingerprint, policyHash: bayHash(policy), coordinator: coord.NewDefault(), now: time.Now}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	var message string
	switch req.Action {
	case "ls":
		message, e = h.list(ctx)
	case "logs":
		message, e = h.logs(ctx, req.Branch)
	case "gc":
		message, e = h.gc(ctx, plan)
	default:
		message, e = h.mutate(ctx, plan, req, nil)
	}
	if e != nil {
		return nil, e
	}
	return json.Marshal(bayReply{Message: message, Warm: h.warm})
}
func (h bayHost) recordPath(key string) string { return filepath.Join(h.root, key+".json") }
func (h bayHost) read(file string) (*bayRecord, error) {
	b, e := os.ReadFile(file)
	if e != nil {
		return nil, e
	}
	var r bayRecord
	if e = json.Unmarshal(b, &r); e != nil {
		return nil, e
	}
	id, e := bay.Names(h.project, r.IdentityRepo, r.Branch, h.policy.Domain)
	if e != nil || r.Version != 1 || r.Project != h.project || !bay.ValidBranch(r.Branch) || r.Identity.Key != id.Key || r.Identity.Stack != id.Stack || r.Identity.Database != id.Database || r.Identity.Slug != id.Slug || !strings.HasPrefix(r.Identity.Host, id.Slug+".preview.") || r.Identity.APIHost != "api-"+r.Identity.Host || file != h.recordPath(id.Key) || r.Owner != h.owner {
		return nil, errors.New("Bay ledger identity or owner mismatch")
	}
	return &r, nil
}
func (h bayHost) all() ([]*bayRecord, error) {
	files, e := os.ReadDir(h.root)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var rows []*bayRecord
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		r, e := h.read(filepath.Join(h.root, f.Name()))
		if e != nil {
			return nil, e
		}
		rows = append(rows, r)
	}
	return rows, nil
}
func (h bayHost) save(r *bayRecord, phase string) error {
	r.Phase = phase
	r.Updated = h.now().UTC()
	b, e := json.Marshal(r)
	if e != nil {
		return e
	}
	return writeRootFile(h.recordPath(r.Identity.Key), b, 0600)
}
func (h bayHost) admit(id bay.Identity, req bay.Request, operation string, preflight func() error) (*bayRecord, error) {
	var r *bayRecord
	e := bayShared(func() error { var err error; r, err = h.admitLocked(id, req, operation, preflight); return err })
	return r, e
}

func (h bayHost) admitLocked(id bay.Identity, req bay.Request, operation string, preflight func() error) (*bayRecord, error) {
	if e := os.MkdirAll(h.root, 0700); e != nil {
		return nil, e
	}
	rows, e := h.all()
	if e != nil {
		return nil, e
	}
	for _, r := range rows {
		if r.Branch == req.Branch && r.IdentityRepo != h.policy.IdentityRepo {
			return nil, errors.New("branch preview already belongs to a different identity repository")
		}
		if r.Identity.Key == id.Key && r.Branch == req.Branch && r.IdentityRepo == h.policy.IdentityRepo {
			if r.Profile != req.Profile || r.PolicyHash != h.policyHash {
				return nil, errors.New("preview profile or policy changed; run bay down before recreating it")
			}
			if !h.now().Before(r.Expires) || r.Deleting {
				return nil, errors.New("preview expired or deletion is pending; run bay down")
			}
			return r, nil
		}
		if r.Identity.Stack == id.Stack || r.Identity.Host == id.Host || r.Identity.Database == id.Database {
			return nil, errors.New("Bay identity collision")
		}
	}
	if len(rows) >= h.policy.MaxPreviews {
		return nil, errors.New("Bay preview quota reached")
	}
	if preflight != nil {
		if err := preflight(); err != nil {
			return nil, err
		}
	}
	ttl, _ := time.ParseDuration(h.policy.TTL)
	now := h.now().UTC()
	r := &bayRecord{Version: 1, Project: h.project, Owner: h.owner, Branch: req.Branch, IdentityRepo: h.policy.IdentityRepo, Identity: id, Profile: req.Profile, Instance: operation, Created: now, Expires: now.Add(ttl), DBOIDs: map[string]string{}, Secrets: map[string]string{}, Images: map[string]string{}, PolicyHash: h.policyHash}
	if h.policy.Infrastructure != nil && req.Profile != "web" {
		r.InfraServices = h.policy.Infrastructure.Services()
	}
	return r, h.save(r, "reserved")
}
func (h bayHost) existingIdentity(branch string) (bay.Identity, error) {
	rows, e := h.all()
	if e != nil {
		return bay.Identity{}, e
	}
	for _, r := range rows {
		if r.Branch == branch {
			return r.Identity, nil
		}
	}
	return bay.Names(h.project, h.policy.IdentityRepo, branch, h.policy.Domain)
}

func (h *bayHost) mutate(ctx context.Context, plan rootplan.Plan, req bay.Request, expected *bayRecord) (string, error) {
	id, e := bay.Names(h.project, h.policy.IdentityRepo, req.Branch, h.policy.Domain)
	if e != nil {
		return "", e
	}
	op := plan.Bay.Nonce
	if expected == nil && req.Action == "down" {
		id, e = h.existingIdentity(req.Branch)
		if e != nil {
			return "", e
		}
	}
	if expected != nil {
		id = expected.Identity
		op = bayHash([]string{op, id.Key})[:32]
	}
	exp, _ := time.Parse(time.RFC3339, plan.ExpiresAt)
	var message string
	e = h.coordinator.RunBay(ctx, coord.Request{ID: op, Kind: "bay", App: id.Stack, Principal: "bay:" + h.project, Host: plan.RequiredHostFingerprint, OwnerKeyFingerprint: h.owner, PlanExpiresAt: exp}, req.Action, func(ctx context.Context) error {
		var err error
		if req.Action == "up" {
			message, err = h.up(ctx, id, req, op)
			return err
		}
		r, err := h.read(h.recordPath(id.Key))
		if os.IsNotExist(err) {
			if err := h.verifyAbsent(ctx, id, h.policy.Database != nil && (h.policy.Infrastructure == nil || !h.policy.Infrastructure.PostgreSQL)); err != nil {
				return err
			}
			if h.policy.Infrastructure != nil {
				_, err := h.infrastructure(ctx, "absent", &bayRecord{Identity: id, InfraServices: h.policy.Infrastructure.Services()})
				if err != nil {
					return err
				}
			}
			message = "No recorded preview for " + req.Branch
			return nil
		}
		if err != nil {
			return err
		}
		if expected != nil {
			if r.Instance != expected.Instance || r.Operation != expected.Operation {
				return nil
			}
			remove, e := h.expiredOrGone(ctx, r)
			if e != nil || !remove {
				return e
			}
		}
		message = "Removed " + r.Branch
		return h.down(ctx, r)
	})
	if e != nil {
		if r, readErr := h.read(h.recordPath(id.Key)); readErr == nil {
			e = fmt.Errorf("bay %s %s (phase %s): %w", req.Action, r.Branch, r.Phase, e)
		}
	}
	return message, e
}
func (h bayHost) expiredOrGone(ctx context.Context, r *bayRecord) (bool, error) {
	if !h.now().Before(r.Expires) {
		return true, nil
	}
	if r.PublishedRemote == "" || h.policy.Remotes[r.IdentityRepo] != r.PublishedRemote {
		return false, nil
	}
	result, e := h.worker(ctx, bayWork{Action: "remote", Remote: r.PublishedRemote, Branch: r.Branch})
	return !result.Exists && e == nil, e
}
func (h bayHost) gc(ctx context.Context, p rootplan.Plan) (string, error) {
	rows, e := h.all()
	if e != nil {
		return "", e
	}
	var lines []string
	var failures []error
	for _, r := range rows {
		eligible, e := h.expiredOrGone(ctx, r)
		if e == nil && eligible {
			var msg string
			msg, e = h.mutate(ctx, p, bay.Request{Action: "down", Branch: r.Branch}, r)
			if msg != "" {
				lines = append(lines, msg)
			}
		}
		if e != nil {
			failures = append(failures, fmt.Errorf("%s: %w", r.Branch, e))
		}
	}
	return strings.Join(lines, "\n"), errors.Join(failures...)
}

var bayWorker = runBayWorker

func (h bayHost) worker(ctx context.Context, w bayWork) (bayWorkResult, error) {
	return bayWorker(ctx, h.policy.BuildUser, w)
}
func runBayWorker(ctx context.Context, buildUser string, w bayWork) (bayWorkResult, error) {
	var result bayWorkResult
	b, e := json.Marshal(w)
	if e != nil {
		return result, e
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/runuser", "-u", buildUser, "--", bayHelper, "bay-worker")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdin = bytes.NewReader(b)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	prepareRootProcessGroup(cmd, rootSubprocessWaitDelay)
	out, e := cmd.Output()
	if e != nil {
		return result, fmt.Errorf("Bay %s failed: %s", w.Action, cleanRootRefusalReason(stderr.String()))
	}
	e = json.Unmarshal(out, &result)
	return result, e
}
