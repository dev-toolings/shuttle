//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
)

func (h bayHost) sources(ctx context.Context, req bay.Request, services []string) (map[string]string, map[string]string, error) {
	refs := map[string]string{h.policy.IdentityRepo: req.Branch}
	for _, svc := range services {
		repo := h.policy.Components[svc].Repo
		if repo == h.policy.IdentityRepo {
			continue
		}
		branch := req.Refs[repo]
		if branch == "" {
			return nil, nil, fmt.Errorf("supply --ref %s=branch for the second repository", repo)
		}
		refs[repo] = branch
	}
	for k, v := range req.Refs {
		if refs[k] != v {
			return nil, nil, fmt.Errorf("unbound repository ref %s", k)
		}
	}
	commits := map[string]string{}
	for _, repo := range sortedKeys(refs) {
		v, e := h.worker(ctx, bayWork{Action: "resolve", Repo: h.policy.Repositories[repo], Branch: refs[repo]})
		if e != nil {
			return nil, nil, e
		}
		commits[repo] = v.Commit
	}
	return refs, commits, nil
}

var bayManifestAvailable = checkBayImageDigest

func checkBayImageDigest(ctx context.Context, repo, digest string) (bool, error) {
	if !bayDigest.MatchString(digest) {
		return false, errors.New("invalid attested registry digest")
	}
	u := "http://127.0.0.1:5000/v2/" + strings.TrimPrefix(repo, "127.0.0.1:5000/") + "/manifests/" + digest
	req, e := http.NewRequestWithContext(ctx, "HEAD", u, nil)
	if e != nil {
		return false, e
	}
	req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json")
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return false, e
	}
	defer res.Body.Close()
	if res.StatusCode == 404 {
		return false, nil
	}
	if res.StatusCode != 200 || res.Header.Get("Docker-Content-Digest") != digest {
		return false, errors.New("registry failed to confirm the attested manifest identity")
	}
	return true, nil
}

var bayDeleteManifest = deleteBayManifest

// deleteBayManifest drops every tag that points at digest. Its blobs stay on
// disk until the registry garbage collector runs.
func deleteBayManifest(ctx context.Context, repo, digest string) error {
	if !bayDigest.MatchString(digest) {
		return errors.New("invalid Bay image digest")
	}
	u := "http://127.0.0.1:5000/v2/" + strings.TrimPrefix(repo, "127.0.0.1:5000/") + "/manifests/" + digest
	req, e := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if e != nil {
		return e
	}
	res, e := rootLoopbackRegistryClient(5 * time.Second).Do(req)
	if e != nil {
		return e
	}
	res.Body.Close()
	if res.StatusCode != http.StatusAccepted && res.StatusCode != http.StatusNotFound {
		return fmt.Errorf("registry refused to delete a %s image: HTTP %d", repo, res.StatusCode)
	}
	return nil
}

// releaseImages removes the preview's images that no other recorded preview of
// the project deploys: the node copy, the registry manifest and the build
// attestations that name it. A later up with the same inputs rebuilds.
func (h bayHost) releaseImages(ctx context.Context, r *bayRecord, images map[string]string) error {
	rows, e := h.all()
	if e != nil {
		return e
	}
	used := map[string]bool{}
	for _, o := range rows {
		if o.Identity.Key != r.Identity.Key {
			for _, ref := range o.Images {
				used[ref] = true
			}
		}
	}
	dir := filepath.Join(h.root, "attestations")
	attestations, e := os.ReadDir(dir)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	for k, ref := range images {
		if used[ref] {
			continue
		}
		if _, e = bayDocker(ctx, nil, "image", "rm", ref); e != nil && !dockerObjectAbsent("image", ref, e.Error()) {
			return e
		}
		digest := bay.ImageDigest(ref)
		if e = bayDeleteManifest(ctx, bay.ImageRepository(h.project, k), digest); e != nil {
			return e
		}
		for _, a := range attestations {
			f := filepath.Join(dir, a.Name())
			if b, _ := os.ReadFile(f); string(b) == digest {
				if e = os.Remove(f); e != nil && !os.IsNotExist(e) {
					return e
				}
			}
		}
	}
	return nil
}

type bayImageBuild struct {
	work                bayWork
	repo, cache, cached string
}

// prepareBuild claims a cached image or frees the previous one before a new
// build starts. The previous revision's services must already be stopped.
func (h bayHost) prepareBuild(ctx context.Context, r *bayRecord, k string) (bayImageBuild, error) {
	c := h.policy.Components[k]
	args := map[string]string{}
	if c.SiteBinding != "" {
		args[c.SiteBinding] = "https://" + r.Identity.Host
	}
	if c.APIBinding != "" && !c.APIBindingRuntimeOnly {
		if r.Profile == "full" {
			args[c.APIBinding] = "https://" + r.Identity.APIHost
		} else {
			args[c.APIBinding] = h.policy.TestAPI
		}
	}
	upstream := ""
	if k == "web" && r.Profile == "full" && !c.APIBindingRuntimeOnly {
		upstream = r.Images["api"]
	}
	identity := bayHash([]any{h.policyHash, k, c.Repo, r.Commits[c.Repo], args, upstream})
	if c.APIBindingRuntimeOnly {
		// The committed tree, Dockerfile, builder and explicit build args
		// identify this build. Runtime routes and the API revision do not.
		identity = bayHash([]any{"runtime-api-v1", c.Repo, h.policy.Repositories[c.Repo],
			r.Commits[c.Repo], c.Dockerfile, h.policy.BuildUser, h.policy.Builder, args})
	}
	repo := bay.ImageRepository(h.project, k)
	build := bayImageBuild{
		work: bayWork{Action: "build", Repo: h.policy.Repositories[c.Repo], Commit: r.Commits[c.Repo], Dockerfile: c.Dockerfile, Tag: repo + ":" + identity, Builder: h.policy.Builder, Args: args},
		repo: repo, cache: filepath.Join(h.root, "attestations", identity),
	}
	err := bayShared(func() error {
		if b, e := os.ReadFile(build.cache); e == nil {
			digest := string(b)
			ok, e := bayManifestAvailable(ctx, repo, digest)
			if e != nil {
				return e
			}
			if ok {
				build.cached = repo + "@" + digest
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		previous := r.Images[k]
		if previous == build.cached {
			return nil
		}
		if previous != "" {
			if e := h.releaseImages(ctx, r, map[string]string{k: previous}); e != nil {
				return e
			}
		}
		if build.cached == "" {
			delete(r.Images, k)
		} else {
			r.Images[k] = build.cached
		}
		return h.save(r, r.Phase)
	})
	return build, err
}

func (h bayHost) build(ctx context.Context, build bayImageBuild) (string, error) {
	if build.cached != "" {
		return build.cached, nil
	}
	res, e := h.worker(ctx, build.work)
	if e != nil {
		return "", e
	}
	if !bayDigest.MatchString(res.Digest) {
		return "", errors.New("builder returned no verified image digest")
	}
	return build.repo + "@" + res.Digest, nil
}

func (h bayHost) recordBuild(ctx context.Context, r *bayRecord, k string, build bayImageBuild, ref string) error {
	if build.cached != "" {
		return nil
	}
	return bayShared(func() error {
		// Persist ownership before volume checks or convergence can fail.
		r.Images[k] = ref
		if e := h.save(r, r.Phase); e != nil {
			return e
		}
		digest := bay.ImageDigest(ref)
		ok, e := bayManifestAvailable(ctx, build.repo, digest)
		if e != nil || !ok {
			return fmt.Errorf("builder digest is unavailable in Bay registry: %v", e)
		}
		if e := os.MkdirAll(filepath.Dir(build.cache), 0700); e != nil {
			return e
		}
		return writeRootFile(build.cache, []byte(digest), 0600)
	})
}

func (h *bayHost) up(ctx context.Context, id bay.Identity, req bay.Request, operation string) (_ string, err error) {
	started := h.now()
	services, e := h.policy.Services(req.Profile)
	if e != nil {
		return "", e
	}
	secretValues, e := h.readBaySecrets(id, services)
	if e != nil {
		return "", e
	}
	refs, commits, e := h.sources(ctx, req, services)
	if e != nil {
		return "", e
	}
	nodes, e := bayDocker(ctx, nil, "node", "ls", "-q")
	if e != nil || len(strings.Fields(nodes)) != 1 {
		return "", errors.New("Bay requires a healthy single-node Swarm manager")
	}
	withDB := h.policy.Database != nil && req.Profile != "web"
	if withDB {
		if e = h.databaseGuard(ctx); e != nil {
			return "", e
		}
	}
	r, e := h.admit(id, req, operation, func() error {
		if _, e := os.Lstat(filepath.Join(rootAppStateRoot, id.Stack)); e == nil || !os.IsNotExist(e) {
			return errors.New("retained application state already owns the preview namespace")
		}
		prior := &bayRecord{Identity: id, Instance: operation}
		hosts, e := bayActiveHosts(ctx)
		if e != nil {
			return e
		}
		for _, v := range hosts {
			if bayMatchesHost(bayClaimHost(v), id.Host) || bayMatchesHost(bayClaimHost(v), id.APIHost) {
				return fmt.Errorf("active ingress collision for %s", v)
			}
		}
		serviceNames := append(append([]string{}, services...), "relay", "migrate")
		if req.Profile != "web" {
			serviceNames = append(serviceNames, slices.Sorted(maps.Keys(h.policy.Workers))...)
		}
		for _, k := range serviceNames {
			if _, exists, e := bayInspect(ctx, "service", id.Stack+"_"+k); e != nil || exists {
				return fmt.Errorf("service name %s occupied or unreadable", k)
			}
		}
		if _, exists, e := bayInspect(ctx, "network", id.Stack+"_private"); e != nil || exists {
			return errors.New("private network occupied or unreadable")
		}
		for _, k := range services {
			if h.policy.Components[k].StoragePath != "" {
				if _, exists, e := bayInspect(ctx, "volume", id.Stack+"_"+k+"_data"); e != nil || exists {
					return fmt.Errorf("volume name occupied or unreadable for %s", k)
				}
			}
		}
		if err := bayCheckFragments(prior, bayCaddyDir); err != nil {
			return err
		}
		if disk, err := bayReadFragment(bayFragmentPath(prior)); err != nil || disk != "" {
			return errors.New("Bay fragment name occupied or unreadable")
		}
		objs, err := bayInventory(ctx, prior)
		if err != nil {
			return err
		}
		if len(objs) != 0 {
			return errors.New("Bay namespace already in use")
		}
		if withDB {
			roles, databases, err := postgresLedgerOwners(rootAppStateRoot)
			if err != nil {
				return err
			}
			if roles[id.Database] != "" || databases[id.Database] != "" {
				return fmt.Errorf("existing Shuttle application claims PostgreSQL name %s", id.Database)
			}
			for _, kind := range []string{"database", "role"} {
				_, yes, err := postgresObjectOIDContext(ctx, kind, id.Database)
				if err != nil || yes {
					return fmt.Errorf("PostgreSQL %s name occupied or unreadable", kind)
				}
			}
		}
		return nil
	})

	if e != nil {
		return "", e
	}
	oldGen := r.Generation
	generation := bayHash([]any{r.Instance, req.Profile, refs, commits, h.policyHash, secretValues})
	if oldGen == generation && r.Phase == "ready" {
		ok, err := h.live(ctx, r)
		if err != nil {
			return "", err
		}
		if ok {
			if withDB {
				for _, kind := range []string{"database", "role"} {
					oid, ok, err := postgresObjectOIDContext(ctx, kind, id.Database)
					if err != nil || !ok || oid != r.DBOIDs[kind] {
						return "", fmt.Errorf("recorded %s identity is unverified", kind)
					}
				}
				pw, e := os.ReadFile(h.passwordPath(r))
				if e != nil {
					return "", e
				}
				if e = h.proveDatabase(ctx, r.Identity.Database, string(pw)); e != nil {
					return "", e
				}
			}
			if err := h.save(r, "checking-https"); err != nil {
				return "", err
			}
			for _, k := range services {
				host := id.Host
				if k == "api" && r.Profile == "full" {
					host = id.APIHost
				}
				if err = h.probe(ctx, r, host, h.policy.Components[k].HealthPath); err != nil {
					return "", err
				}
			}
			h.warm = true
			r.Operation = operation
			if err = h.save(r, "ready"); err != nil {
				return "", err
			}
			return bayURLs(r), nil
		}
	}
	r.Operation = operation
	if remote := h.policy.Remotes[r.IdentityRepo]; remote != "" && r.PublishedRemote == "" {
		observation, e := h.worker(ctx, bayWork{Action: "remote", Remote: remote, Branch: r.Branch})
		if e == nil && observation.Exists {
			r.PublishedRemote = remote
		}
	}
	r.CPUm = bay.RelayCPU
	r.MemoryMiB = bay.RelayMemory
	for _, k := range services {
		r.CPUm += h.policy.Components[k].CPUm
		r.MemoryMiB += h.policy.Components[k].MemoryMiB
	}
	for _, kind := range r.InfraServices {
		r.CPUm += bay.InfraCPU[kind]
		r.MemoryMiB += bay.InfraMemory[kind]
	}
	if req.Profile != "web" {
		for _, worker := range h.policy.Workers {
			r.CPUm += worker.CPUm
			r.MemoryMiB += worker.MemoryMiB
		}
	}
	// An interrupted revision can also have tasks left using its recorded images.
	// Drain before replacing images or starting a new migration.
	if oldGen != "" {
		if e = h.route(ctx, r, ""); e != nil {
			return "", e
		}
		if e = h.removeServices(ctx, r); e != nil {
			return "", e
		}
	}
	r.Generation = generation
	r.Commits = commits
	r.Refs = refs
	if e = h.save(r, "preparing"); e != nil {
		return "", e
	}
	runtimeFull := req.Profile == "full" && h.policy.Components["web"].APIBindingRuntimeOnly
	type imageResult struct {
		ref string
		err error
	}
	var web bayImageBuild
	var webBuild <-chan imageResult
	if runtimeFull {
		web, e = h.prepareBuild(ctx, r, "web")
		if e != nil {
			return "", e
		}
		buildCtx, cancel := context.WithCancel(ctx)
		result := make(chan imageResult, 1)
		buildHost := *h
		go func() {
			ref, err := buildHost.build(buildCtx, web)
			result <- imageResult{ref, err}
		}()
		webBuild = result
		defer func() {
			cancel()
			if webBuild != nil {
				image := <-webBuild
				if image.err == nil {
					err = errors.Join(err, h.recordBuild(ctx, r, "web", web, image.ref))
				}
			}
		}()
	}
	var dbURL []byte
	if withDB {
		e = bayShared(func() error { var err error; dbURL, err = h.database(ctx, r); return err })
		if e != nil {
			return "", e
		}
	}
	infraMounts := map[string]map[string]string{}
	if len(r.InfraServices) != 0 {
		credential, err := h.infraCredential(r)
		if err != nil {
			return "", err
		}
		for key, value := range bayInfraBindings(h.policy.Infrastructure, credential) {
			secretValues["api"][key] = value
		}
		for _, kind := range r.InfraServices {
			name, body := bayInfraConfig(kind, credential)
			if infraMounts[kind], err = h.secretsFor(ctx, r, map[string][]byte{name: body}, nil); err != nil {
				return "", err
			}
		}
	}
	mounts := infraMounts
	warm := true
	for index, k := range services {
		if e = h.save(r, "image-"+k); e != nil {
			return "", e
		}
		var image imageResult
		var build bayImageBuild
		if k == "web" && webBuild != nil {
			build = web
			image = <-webBuild
			webBuild = nil
		} else {
			build, e = h.prepareBuild(ctx, r, k)
			if e != nil {
				return "", e
			}
			image.ref, image.err = h.build(ctx, build)
		}
		if image.err != nil {
			return "", image.err
		}
		ref := image.ref
		if e = h.recordBuild(ctx, r, k, build, ref); e != nil {
			return "", e
		}
		volumes, e := bayImageVolumes(ctx, bay.ImageRepository(h.project, k), bay.ImageDigest(ref))
		if e != nil {
			return "", e
		}
		if e = bayVerifyMounts(volumes, h.policy.Components[k].StoragePath, k == "api" && withDB && len(h.policy.Database.Migrate) > 0); e != nil {
			return "", e
		}
		warm = warm && build.cached != ""
		var db []byte
		if k == "api" {
			db = dbURL
		}
		mounts[k], e = h.secretsFor(ctx, r, secretValues[k], db)
		if e != nil {
			return "", e
		}
		if e = h.save(r, "converging-"+k); e != nil {
			return "", e
		}
		if k == "api" && withDB && len(h.policy.Database.Migrate) > 0 && r.Migration != ref {
			if e = h.apply(ctx, r, nil, mounts); e != nil {
				return "", e
			}
			if e = h.migrate(ctx, r, mounts[k], ref); e != nil {
				return "", e
			}
		}
		if e = h.apply(ctx, r, services[:index+1], mounts); e != nil {
			return "", e
		}
		if k == "api" && r.Profile == "full" && !runtimeFull {
			if e = h.route(ctx, r, h.fragment(r, true)); e != nil {
				return "", e
			}
			if e = h.probe(ctx, r, id.APIHost, h.policy.Components[k].HealthPath); e != nil {
				return "", e
			}
		}
	}
	if e = h.route(ctx, r, h.fragment(r, false)); e != nil {
		return "", e
	}
	if e = h.save(r, "checking-https"); e != nil {
		return "", e
	}
	if runtimeFull {
		if e = h.probe(ctx, r, id.APIHost, h.policy.Components["api"].HealthPath); e != nil {
			return "", e
		}
	}
	if e = h.probe(ctx, r, id.Host, h.policy.Components[services[len(services)-1]].HealthPath); e != nil {
		return "", e
	}
	if e = h.save(r, "ready"); e != nil {
		return "", e
	}
	h.warm = warm
	if warm && h.now().Sub(started) >= 180*time.Second {
		return "", errors.New("preview served but missed the 180-second ready-image SLO")
	}
	return bayURLs(r), nil
}
func bayURLs(r *bayRecord) string {
	msg := "https://" + r.Identity.Host
	if r.Profile == "full" {
		msg += "\nhttps://" + r.Identity.APIHost
	}
	return msg
}
func (h bayHost) migrate(ctx context.Context, r *bayRecord, mounts map[string]string, image string) error {
	c := h.policy.Components["api"]
	n := r.Identity.Stack + "_migrate"
	labels, exists, e := bayInspect(ctx, "service", n)
	if e != nil {
		return e
	}
	if exists && (labels[bayOwner] != r.Instance || labels["dev.shuttle.bay.migration"] != image) {
		return errors.New("unexpected migration service owner or image")
	}
	if !exists {
		args := []string{"service", "create", "--detach", "--name", n, "--mode", "replicated-job", "--restart-condition", "none", "--container-label", bayOwner + "=" + r.Instance, "--label", bayOwner + "=" + r.Instance, "--label", "dev.shuttle.bay.migration=" + image, "--network", r.Identity.Stack + "_private", "--read-only", "--cap-drop", "ALL", "--limit-cpu", fmt.Sprintf("%.3f", float64(c.CPUm)/1000), "--limit-memory", fmt.Sprintf("%dM", c.MemoryMiB), "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=16777216"}
		for _, k := range sortedKeys(mounts) {
			args = append(args, "--secret", "source="+mounts[k]+",target="+k, "--env", k+"_FILE=/run/secrets/"+k)
		}
		args = append(args, image)
		args = append(args, h.policy.Database.Migrate...)
		if _, e = bayDocker(ctx, nil, args...); e != nil {
			return e
		}
	}
	for {
		out, e := bayDocker(ctx, nil, "service", "ps", "--format", "{{.CurrentState}}", n)
		if e != nil {
			return e
		}
		if strings.HasPrefix(out, "Complete ") {
			break
		}
		if strings.HasPrefix(out, "Failed ") || strings.HasPrefix(out, "Rejected ") {
			return errors.New("preview migration failed; inspect bay logs and run bay down or publish the corrected revision")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(350 * time.Millisecond):
		}
	}
	r.Migration = image
	if e = h.save(r, "migrated"); e != nil {
		return e
	}
	_, e = bayDocker(ctx, nil, "service", "rm", n)
	return e
}
func (h bayHost) removeServices(ctx context.Context, r *bayRecord) error {
	objects, e := bayInventory(ctx, r)
	if e != nil {
		return e
	}
	for _, o := range objects {
		if o.Kind == "service" {
			if _, e = bayDocker(ctx, nil, "service", "rm", o.ID); e != nil {
				return e
			}
		}
	}
	// Exited Swarm tasks can still hold named volumes until Docker removes
	// their containers. Service removal returns before this drain completes.
	for {
		tasks, e := bayDocker(ctx, nil, "ps", "-aq", "--filter", "label=com.docker.stack.namespace="+r.Identity.Stack)
		if e != nil {
			return e
		}
		owned, e := bayDocker(ctx, nil, "ps", "-aq", "--filter", "label="+bayOwner+"="+r.Instance)
		if e != nil {
			return e
		}
		if tasks == "" && owned == "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}
func (h bayHost) down(ctx context.Context, r *bayRecord) error {
	r.Deleting = true
	if e := h.save(r, r.Phase); e != nil {
		return e
	}
	if e := h.route(ctx, r, ""); e != nil {
		return e
	}
	if e := h.save(r, "deleting"); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if e := h.removeServices(ctx, r); e != nil {
		return e
	}
	objects, e := bayInventory(ctx, r)
	if e != nil {
		return e
	}
	for _, o := range objects {
		if o.Kind == "service" {
			return errors.New("service removal has not converged")
		}
		if _, e = bayDocker(ctx, nil, o.Kind, "rm", o.ID); e != nil {
			return e
		}
	}
	if e = bayShared(func() error { return h.dropDB(ctx, r) }); e != nil {
		return e
	}
	if e = h.dropInfraCredential(r); e != nil {
		return e
	}
	if objects, e = bayInventory(ctx, r); e != nil || len(objects) != 0 {
		return errors.New("cannot establish Bay resource absence")
	}
	for n := range r.Secrets {
		if _, exists, e := bayInspect(ctx, "secret", n); e != nil || exists {
			return fmt.Errorf("secret %s absence unverified", n)
		}
	}
	if disk, e := bayReadFragment(bayFragmentPath(r)); e != nil || disk != "" {
		return errors.New("route fragment absence unverified")
	}
	return bayShared(func() error {
		if e := h.verifyAbsent(ctx, r.Identity, r.DBIntent); e != nil {
			return e
		}
		if e := h.releaseImages(ctx, r, r.Images); e != nil {
			return e
		}
		if e := os.Remove(h.recordPath(r.Identity.Key)); e != nil {
			return e
		}
		return syncRootRecoveryDir(h.root)
	})
}
