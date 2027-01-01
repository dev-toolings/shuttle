package cli

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/config"
	"github.com/spf13/cobra"
)

var releaseAudit = runSignedStackAudit
var releaseSelector = regexp.MustCompile(`^(?:sha256:)?[0-9a-f]{12,64}$`)

func readReleases(cfg *config.Config) ([]retainedRelease, error) {
	if cfg.UsesCompose() {
		return nil, errors.New("release history requires a managed Swarm deployment")
	}
	body, err := releaseAudit(cfg, "releases", "", 0)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported audit operation") {
			return nil, fmt.Errorf("installed helper lacks release history, run `shuttle helper update --dry-run`: %w", err)
		}
		return nil, err
	}
	var rows []retainedRelease
	if err := decodeSingleJSON([]byte(body), &rows); err != nil {
		return nil, fmt.Errorf("decode retained releases: %w", err)
	}
	for _, r := range rows {
		if !releaseDigestPattern.MatchString(r.ID) || len(r.Images) == 0 || (r.Slot != "current" && r.Slot != "previous" && r.Slot != "archived") {
			return nil, errors.New("invalid retained release report")
		}
	}
	return rows, nil
}

func findRelease(rows []retainedRelease, id string) (retainedRelease, error) {
	if !releaseSelector.MatchString(id) {
		return retainedRelease{}, errors.New("use a release digest or at least 12 lowercase hex digits")
	}
	var found retainedRelease
	for _, r := range rows {
		if strings.HasPrefix(r.ID, "sha256:"+strings.TrimPrefix(id, "sha256:")) {
			if found.ID != "" {
				return retainedRelease{}, errors.New("ambiguous release prefix, supply the full digest")
			}
			found = r
		}
	}
	if found.ID == "" {
		return found, fmt.Errorf("release %s is not retained", id)
	}
	return found, nil
}

func selectRollbackRelease(cfg *config.Config, selector string) (retainedRelease, error) {
	rows, err := readReleases(cfg)
	if err != nil {
		return retainedRelease{}, err
	}
	if selector == "" {
		for _, r := range rows {
			if r.Slot == "previous" {
				selector = r.ID
				break
			}
		}
		if selector == "" {
			return retainedRelease{}, errors.New("no retained previous stack is available")
		}
	}
	target, err := findRelease(rows, selector)
	if err != nil {
		return retainedRelease{}, err
	}
	if target.Slot == "current" {
		return retainedRelease{}, errors.New("selected release is already current")
	}
	return target, nil
}

type releaseView struct {
	retainedRelease
	Comparison string            `json:"service_images,omitempty"`
	Observed   map[string]string `json:"observed_images,omitempty"`
}

func viewRelease(cfg *config.Config, r retainedRelease) releaseView {
	v := releaseView{retainedRelease: r}
	if r.Slot != "current" {
		return v
	}
	v.Comparison = "unavailable"
	body, err := releaseAudit(cfg, "status", "", 0)
	if err != nil {
		return v
	}
	v.Observed = parseStackServiceImages(body)
	if len(v.Observed) == 0 {
		return v
	}
	v.Comparison = "match"
	if len(v.Observed) != len(r.Images) {
		v.Comparison = "mismatch"
		return v
	}
	for service, image := range r.Images {
		matched, tagOnly := rootImageMatch(image, v.Observed[service])
		if !matched {
			v.Comparison = "mismatch"
			break
		}
		if tagOnly {
			v.Comparison = "match (includes tag comparison)"
		}
	}
	return v
}

func newReleasesCommand() *cobra.Command {
	var flags configFlags
	var asJSON bool
	run := func(cmd *cobra.Command, args []string) error {
		cfg, err := loadWithFlags(flags)
		if err != nil {
			return err
		}
		rows, err := readReleases(cfg)
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		if len(args) > 0 {
			left, err := findRelease(rows, args[0])
			if err != nil {
				return err
			}
			if len(args) == 2 {
				right, err := findRelease(rows, args[1])
				if err != nil {
					return err
				}
				return printReleaseDiff(out, left, right, asJSON)
			}
			rows = []retainedRelease{left}
		}
		views := make([]releaseView, 0, len(rows))
		for _, r := range rows {
			views = append(views, viewRelease(cfg, r))
		}
		if asJSON {
			if len(args) == 1 {
				return writeOperationJSON(out, views[0])
			}
			return writeOperationJSON(out, views)
		}
		if len(views) == 0 {
			fmt.Fprintln(out, "No retained releases")
			return nil
		}
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SLOT\tRELEASE\tREVISION\tRECORDED\tSWARM SERVICE IMAGES")
		for _, v := range views {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", v.Slot, v.ID, v.Revision, v.RecordedAt, v.Comparison)
		}
		if err := w.Flush(); err != nil {
			return err
		}
		if len(args) == 1 {
			for _, name := range slices.Sorted(maps.Keys(views[0].Images)) {
				fmt.Fprintf(out, "retained %s  %s\n", name, views[0].Images[name])
			}
			for _, name := range slices.Sorted(maps.Keys(views[0].Observed)) {
				fmt.Fprintf(out, "observed %s  %s\n", name, views[0].Observed[name])
			}
		}
		return nil
	}
	cmd := &cobra.Command{Use: "releases", Short: "List retained Swarm releases", Args: cobra.NoArgs, RunE: run}
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "print machine-readable release data")
	cmd.PersistentFlags().StringVar(&flags.path, "config", "", "path to config.json (legacy shuttle.yml is accepted)")
	cmd.PersistentFlags().StringVarP(&flags.env, "env", "e", "", "environment overlay")
	cmd.AddCommand(
		&cobra.Command{Use: "list", Short: cmd.Short, Args: cobra.NoArgs, RunE: run},
		&cobra.Command{Use: "show <id>", Short: "Show retained service images", Args: cobra.ExactArgs(1), RunE: run},
		&cobra.Command{Use: "diff <from> <to>", Short: "Compare retained service images", Args: cobra.ExactArgs(2), RunE: run})
	return cmd
}

func printReleaseDiff(out io.Writer, left, right retainedRelease, asJSON bool) error {
	type change struct {
		Service string `json:"service"`
		Before  string `json:"before,omitempty"`
		After   string `json:"after,omitempty"`
	}
	names := maps.Clone(left.Images)
	maps.Copy(names, right.Images)
	changes := []change{}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if left.Images[name] != right.Images[name] {
			changes = append(changes, change{name, left.Images[name], right.Images[name]})
		}
	}
	if asJSON {
		return writeOperationJSON(out, changes)
	}
	if len(changes) == 0 {
		fmt.Fprintln(out, "No service image changes")
	}
	for _, c := range changes {
		fmt.Fprintf(out, "%s: %s -> %s\n", c.Service, c.Before, c.After)
	}
	return nil
}
