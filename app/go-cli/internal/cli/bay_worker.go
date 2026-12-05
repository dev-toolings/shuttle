package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"github.com/spf13/cobra"
)

type bayWork struct {
	Action, Repo, Branch, Remote, Commit, Dockerfile, Tag, Builder string
	Args                                                           map[string]string
}
type bayWorkResult struct {
	Commit, Digest string
	Exists         bool
}

func NewBayWorkerCommand() *cobra.Command {
	return &cobra.Command{Use: "bay-worker", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if os.Geteuid() == 0 {
			return errors.New("Bay builds and Git access require an unprivileged user")
		}
		if conn, e := net.DialTimeout("unix", "/var/run/docker.sock", time.Second); e == nil {
			conn.Close()
			return errors.New("Bay build user can reach the host Docker socket; configure an isolated builder account")
		}
		var w bayWork
		dec := json.NewDecoder(io.LimitReader(cmd.InOrStdin(), 1<<16))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&w); err != nil {
			return err
		}
		result, err := w.run(cmd.Context())
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
}

func (w bayWork) run(ctx context.Context) (bayWorkResult, error) {
	var r bayWorkResult
	switch w.Action {
	case "resolve":
		var err error
		r.Commit, r.Exists, err = bay.Resolve(ctx, w.Repo, w.Branch, true)
		if err == nil && !r.Exists {
			err = fmt.Errorf("branch %q does not exist in %s", w.Branch, w.Repo)
		}
		return r, err
	case "remote":
		if !bay.ValidBranch(w.Branch) || w.Remote == "" {
			return r, errors.New("invalid canonical remote or branch")
		}
		cmd := exec.CommandContext(ctx, "git", "-c", "protocol.ext.allow=never", "ls-remote", "--exit-code", "--heads", "--", w.Remote, "refs/heads/"+w.Branch)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.Output()
		var e *exec.ExitError
		if errors.As(err, &e) && e.ExitCode() == 2 {
			return r, nil
		}
		if err != nil {
			return r, fmt.Errorf("Git authority unavailable for %s", w.Branch)
		}
		fields := strings.Fields(string(out))
		if len(fields) != 2 || fields[1] != "refs/heads/"+w.Branch {
			return r, errors.New("ambiguous response from Git authority")
		}
		r.Exists = true
		return r, nil
	case "build":
		dockerfile, e := bay.CommittedDockerfile(ctx, w.Repo, w.Commit, w.Dockerfile)
		if e != nil {
			return r, e
		}
		bases := dockerfileBases(dockerfile)
		if len(bases) == 0 {
			return r, errors.New("Bay requires a Dockerfile with a pinned FROM or scratch")
		}
		for _, base := range bases {
			if base != "scratch" && !digestImage.MatchString(base) {
				return r, fmt.Errorf("pin Dockerfile FROM %q by digest before building a preview", base)
			}
		}
		temp, err := os.MkdirTemp("", "shuttle-bay-build-")
		if err != nil {
			return r, err
		}
		defer os.RemoveAll(temp)
		metadata := filepath.Join(temp, "result.json")
		args, err := w.buildArgs(metadata)
		if err != nil {
			return r, err
		}
		cmd := exec.CommandContext(ctx, "docker", args...)
		cmd.Dir = temp
		pr, pw := io.Pipe()
		cmd.Stdin = pr
		// Build logs can contain arbitrary branch data. Only the build exit and
		// the trusted exporter metadata cross the privilege boundary.
		done := make(chan error, 1)
		go func() {
			err := bay.Archive(ctx, w.Repo, w.Commit, w.Dockerfile, pw)
			pw.CloseWithError(err)
			done <- err
		}()
		err = cmd.Run()
		pr.Close()
		archiveErr := <-done
		if err != nil || archiveErr != nil {
			return r, errors.Join(err, archiveErr)
		}
		body, err := os.ReadFile(metadata)
		if err != nil {
			return r, err
		}
		var m struct {
			Digest string `json:"containerimage.digest"`
		}
		if err = json.Unmarshal(body, &m); err != nil {
			return r, err
		}
		if !bayDigest.MatchString(m.Digest) {
			return r, errors.New("builder returned no verified image digest")
		}
		r.Digest = m.Digest
		return r, nil
	default:
		return r, errors.New("unknown Bay worker operation")
	}
}

func (w bayWork) buildArgs(metadata string) ([]string, error) {
	_, path, _ := strings.Cut(w.Tag, "/bay/")
	project, componentTag, _ := strings.Cut(path, "/")
	component, tag, _ := strings.Cut(componentTag, ":")
	repository := bay.ImageRepository(project, component)
	if !bay.ValidProjectName(project) || (component != "api" && component != "web") || !bayDigest.MatchString("sha256:"+tag) || w.Tag != repository+":"+tag {
		return nil, errors.New("Bay build requires an image tag in its project and component repository")
	}
	// Each publish retains its content identity. The separate cache tag keeps
	// the latest final-stage layer cache available after a builder prune.
	cacheRef := repository + ":buildcache"
	args := []string{"buildx", "build", "--builder", w.Builder, "--platform", "linux/" + runtime.GOARCH,
		"--file", w.Dockerfile, "--push", "--metadata-file", metadata, "--tag", w.Tag,
		"--cache-from", "type=registry,ref=" + cacheRef,
		"--cache-to", "type=registry,ref=" + cacheRef + ",mode=min,image-manifest=true,oci-mediatypes=true"}
	for _, k := range sortedKeys(w.Args) {
		args = append(args, "--build-arg", k+"="+w.Args[k])
	}
	return append(args, "-"), nil
}
