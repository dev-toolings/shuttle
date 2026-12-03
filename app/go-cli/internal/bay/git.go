package bay

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var objectID = regexp.MustCompile(`^([a-f0-9]{40}|[a-f0-9]{64})$`)

func ValidBranch(branch string) bool {
	if branch == "" || len(branch) > 250 || strings.HasPrefix(branch, "-") || strings.HasSuffix(branch, ".") || strings.ContainsAny(branch, " ~^:?*[\\\x7f") || strings.Contains(branch, "..") || strings.Contains(branch, "@{") || branch == "@" || branch == "HEAD" {
		return false
	}
	for _, r := range branch {
		if r < 0x20 {
			return false
		}
	}
	for _, part := range strings.Split(branch, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func git(ctx context.Context, repo string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "-c", "safe.directory=" + repo, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-C", repo}, args...)...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0"}, "HOME="+os.Getenv("HOME"))
	return cmd
}

// Resolve consults the configured repository's local heads, shared by all its
// linked worktrees. A missing ref and a failed Git query are different outcomes.
func Resolve(ctx context.Context, repo, branch string, requireClean bool) (string, bool, error) {
	if !ValidBranch(branch) {
		return "", false, fmt.Errorf("invalid literal Git branch %q", branch)
	}
	ref := "refs/heads/" + branch
	out, err := git(ctx, repo, "show-ref", "--verify", "--quiet", ref).Output()
	if err != nil {
		var e *exec.ExitError
		if errors.As(err, &e) && e.ExitCode() == 1 {
			all, err := git(ctx, repo, "for-each-ref", "--count=1", "--format=%(refname)", "refs/heads").Output()
			if err != nil {
				return "", false, fmt.Errorf("cannot inspect Git heads: %w", err)
			}
			if len(bytes.TrimSpace(all)) == 0 {
				return "", false, errors.New("repository has no committed branch; create its first commit")
			}
			return "", false, nil
		}
		return "", false, fmt.Errorf("Git unavailable for configured repository: %w", err)
	}
	out, err = git(ctx, repo, "rev-parse", "--verify", ref+"^{commit}").Output()
	oid := strings.TrimSpace(string(out))
	if err != nil || !objectID.MatchString(oid) {
		return "", false, errors.New("branch moved or its commit could not be resolved")
	}
	if !requireClean {
		return oid, true, nil
	}
	out, err = git(ctx, repo, "worktree", "list", "--porcelain", "-z").Output()
	if err != nil {
		return "", false, fmt.Errorf("cannot inspect worktrees: %w", err)
	}
	var dir string
	for _, field := range strings.Split(string(out), "\x00") {
		if strings.HasPrefix(field, "worktree ") {
			dir = strings.TrimPrefix(field, "worktree ")
		}
		if field == "branch "+ref {
			status, err := git(ctx, dir, "status", "--porcelain=v1", "--untracked-files=normal").Output()
			if err != nil {
				return "", false, fmt.Errorf("cannot inspect worktree %q: %w", dir, err)
			}
			if len(status) > 0 {
				return "", false, fmt.Errorf("worktree %q is dirty; commit or remove the pending changes before bay up", dir)
			}
		}
	}
	return oid, true, nil
}

func CommittedDockerfile(ctx context.Context, repo, commit, file string) (string, error) {
	if !objectID.MatchString(commit) || !filepath.IsLocal(file) {
		return "", errors.New("invalid Bay Dockerfile identity")
	}
	spec := commit + ":" + file
	size, e := git(ctx, repo, "cat-file", "-s", spec).Output()
	if e != nil {
		return "", e
	}
	n, e := strconv.ParseInt(strings.TrimSpace(string(size)), 10, 64)
	if e != nil || n < 1 || n > 1<<20 {
		return "", errors.New("invalid committed Dockerfile size")
	}
	b, e := git(ctx, repo, "cat-file", "blob", spec).Output()
	return string(b), e
}

// Archive streams raw committed blobs. Worktree files, Git filters, attributes,
// smudge programs and locally ignored files never contribute bytes to a build.
func Archive(ctx context.Context, repo, oid, dockerfile string, dst io.Writer) error {
	if !objectID.MatchString(oid) {
		return errors.New("invalid commit ID")
	}
	tree, err := git(ctx, repo, "ls-tree", "-rz", "--full-tree", oid).Output()
	if err != nil {
		return fmt.Errorf("read committed tree: %w", err)
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := git(child, repo, "cat-file", "--batch")
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() { in.Close(); cancel(); cmd.Wait() }()
	r := bufio.NewReader(out)
	tw := tar.NewWriter(dst)
	found := false
	for _, item := range bytes.Split(tree, []byte{0}) {
		if len(item) == 0 {
			continue
		}
		header, name, ok := strings.Cut(string(item), "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 3 || fields[1] != "blob" || !objectID.MatchString(fields[2]) || path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../") {
			return errors.New("unsupported Git entry (including submodules) in build tree")
		}
		if _, err = fmt.Fprintln(in, fields[2]); err != nil {
			return err
		}
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		meta := strings.Fields(line)
		if len(meta) != 3 || meta[0] != fields[2] || meta[1] != "blob" {
			return errors.New("Git returned an unexpected object")
		}
		size, err := strconv.ParseInt(meta[2], 10, 64)
		if err != nil || size < 0 {
			return errors.New("invalid Git object size")
		}
		h := tar.Header{Name: name, Mode: 0644, Size: size, Typeflag: tar.TypeReg}
		switch fields[0] {
		case "100755":
			h.Mode = 0755
		case "100644":
		case "120000":
			if size > 4096 {
				return errors.New("oversized Git symlink")
			}
			v := make([]byte, size)
			if _, err = io.ReadFull(r, v); err != nil {
				return err
			}
			h.Linkname = string(v)
			target := path.Clean(path.Join(path.Dir(name), h.Linkname))
			if path.IsAbs(h.Linkname) || target == ".." || strings.HasPrefix(target, "../") {
				return fmt.Errorf("symlink %q escapes the committed tree", name)
			}
			h.Typeflag = tar.TypeSymlink
			h.Size = 0
		default:
			return fmt.Errorf("unsupported Git mode %s", fields[0])
		}
		if name == dockerfile && h.Typeflag == tar.TypeReg {
			found = true
		}
		if err = tw.WriteHeader(&h); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			prefix, err := r.Peek(int(min(size, 128)))
			if err != nil {
				return err
			}
			if bytes.HasPrefix(prefix, []byte("version https://git-lfs.github.com/spec/v1\n")) {
				return fmt.Errorf("LFS object %q is not materialized", name)
			}
			if _, err = io.CopyN(tw, r, size); err != nil {
				return err
			}
		}
		if end, err := r.ReadByte(); err != nil || end != '\n' {
			return errors.New("truncated Git object")
		}
	}
	if !found {
		return fmt.Errorf("Dockerfile %q is missing from commit %s", dockerfile, oid)
	}
	return tw.Close()
}
