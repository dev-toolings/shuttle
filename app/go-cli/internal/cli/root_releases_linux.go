//go:build linux

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"gopkg.in/yaml.v3"
)

var archivedManifestName = regexp.MustCompile(`^release-([a-f0-9]{64})\.yml$`)

// Newest displaced release first. Current and previous retain their original
// names and recovery semantics. Only helper-owned release names are eligible.
func archivedStackPaths(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var paths []string
	times := map[string]time.Time{}
	for _, entry := range entries {
		if !archivedManifestName.MatchString(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("invalid retained release file")
		}
		path := filepath.Join(root, entry.Name())
		paths = append(paths, path)
		times[path] = info.ModTime()
	}
	sort.SliceStable(paths, func(i, j int) bool { return times[paths[i]].After(times[paths[j]]) })
	return paths, nil
}

func retainedStackPaths(root string) ([]string, error) {
	archives, err := archivedStackPaths(root)
	if err != nil {
		return nil, err
	}
	return append([]string{filepath.Join(root, "current.yml"), filepath.Join(root, "previous.yml")}, archives...), nil
}

// Use the same bounded, no-follow reader as the operation baseline. A
// displaced release is identified by its complete manifest, including changes
// to configuration that do not change any image.
func readReleaseManifest(path string) ([]byte, string, error) {
	body, artifact, err := readRootOperationBaselineSource(path)
	if err != nil || !artifact.Present {
		return nil, "", err
	}
	if parts := archivedManifestName.FindStringSubmatch(filepath.Base(path)); parts != nil && artifact.FullSHA256 != "sha256:"+parts[1] {
		return nil, "", errors.New("retained release does not match its digest")
	}
	return body, artifact.FullSHA256, nil
}

func archiveDisplacedRelease(previous string) error {
	body, id, err := readReleaseManifest(previous)
	if err != nil || id == "" {
		return err
	}
	name := "release-" + strings.TrimPrefix(id, "sha256:") + ".yml"
	return writeRootFile(filepath.Join(filepath.Dir(previous), name), body, 0600)
}

// Eviction is deferred until the incoming stack has converged. The most
// recent two slots have priority over any identical older manifest.
func trimArchivedReleases(root string, retain int) error {
	paths, err := archivedStackPaths(root)
	if err != nil || len(paths) == 0 {
		return err
	}
	seen := map[string]bool{}
	for _, slot := range []string{"current.yml", "previous.yml"} {
		_, id, err := readReleaseManifest(filepath.Join(root, slot))
		if err != nil {
			return err
		}
		if id != "" {
			seen[id] = true
		}
	}
	for _, path := range paths {
		_, id, err := readReleaseManifest(path)
		if err != nil {
			return err
		}
		if !seen[id] && len(seen) < retain {
			seen[id] = true
			continue
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return syncRootFileDirectory(root)
}

func auditRetainedReleases(root, app string) (string, error) {
	paths, err := retainedStackPaths(root)
	if err != nil {
		return "", err
	}
	rows := []retainedRelease{}
	seen := map[string]bool{}
	for i, path := range paths {
		body, id, err := readReleaseManifest(path)
		if err != nil {
			return "", err
		}
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		info, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		services, err := rootStackServices(app, body)
		if err != nil {
			return "", err
		}
		row := retainedRelease{Slot: "archived", ID: id, RecordedAt: info.ModTime().UTC().Format(time.RFC3339), Images: map[string]string{}}
		if i < 2 {
			row.Slot = strings.TrimSuffix(filepath.Base(path), ".yml")
		}
		for _, service := range services {
			row.Images[service.Service] = service.Image
		}
		var doc map[string]any
		if err := yaml.Unmarshal(body, &doc); err != nil {
			return "", err
		}
		_, labels, _ := serviceWithLabel(doc, releaseRevisionLabel)
		if revision, ok := labels[releaseRevisionLabel].(string); ok && cleanRevision.MatchString(revision) {
			row.Revision = revision
		}
		rows = append(rows, row)
	}
	report, err := json.Marshal(rows)
	return string(report), err
}

// Automatic rollback is bound to the exact pre-apply slot. Only an explicit
// manual selection can cross that slot to a historical release.
func resolveRollbackManifest(root string, plan rootplan.Plan) (string, error) {
	previous := filepath.Join(root, "previous.yml")
	target := plan.Stack.TargetDigest
	if target == "" && plan.OperationKind == "deploy" {
		return "", errors.New("automatic rollback requires the pre-deploy digest, update the Shuttle client")
	}
	_, id, err := readReleaseManifest(previous)
	if err != nil {
		return "", err
	}
	if id == "" {
		return "", errors.New("no retained previous stack is available")
	}
	if target == "" || target == id {
		return previous, nil
	}
	if plan.OperationKind != "rollback" || !releaseDigestPattern.MatchString(target) {
		return "", errors.New("rollback target no longer matches the retained previous release")
	}
	path := filepath.Join(root, "release-"+strings.TrimPrefix(target, "sha256:")+".yml")
	body, id, err := readReleaseManifest(path)
	if err != nil {
		return "", err
	}
	if id != target {
		return "", fmt.Errorf("release %s is no longer retained", target)
	}
	if err := validateRetainedRootStack(body); err != nil {
		return "", err
	}
	return path, nil
}
