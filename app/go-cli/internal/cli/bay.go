package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"github.com/spf13/cobra"
	gossh "golang.org/x/crypto/ssh"
)

var bayDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

const bayPolicyRoot = "/etc/shuttle/bay"
const bayHelper = "/usr/local/libexec/shuttle-root"

func newBayCommand() *cobra.Command {
	var project, profile string
	var refs map[string]string
	root := &cobra.Command{Use: "bay", Short: "Manage branch previews on this development host"}
	root.PersistentFlags().StringVar(&project, "project", "", "operator project name (defaults to SHUTTLE_BAY_PROJECT or the sole configured project)")
	for _, name := range []string{"up", "ls", "logs", "down", "gc"} {
		use := name
		args := cobra.NoArgs
		if name == "up" || name == "logs" || name == "down" {
			use += " <branch>"
			args = cobra.ExactArgs(1)
		}
		cmd := &cobra.Command{Use: use, Args: args, RunE: func(cmd *cobra.Command, args []string) error {
			started := time.Now()
			parent, err := bayProject(project)
			if err != nil {
				return err
			}
			req := bay.Request{Project: parent, Action: cmd.Name()}
			if len(args) > 0 {
				req.Branch = args[0]
			}
			if req.Action == "up" {
				req.Profile = profile
				req.Refs = refs
			}
			if err := req.Validate(); err != nil {
				return err
			}
			controller, err := readBayController(parent)
			if err != nil {
				return err
			}
			if controller != nil {
				return controller.run(cmd, req)
			}
			nonce, err := coord.NewID()
			if err != nil {
				return err
			}
			configDir, err := os.UserConfigDir()
			if err != nil {
				return err
			}
			key, err := rootplan.ReadPrivateKey(filepath.Join(configDir, "shuttle", "bay", parent+".pem"))
			if err != nil {
				return fmt.Errorf("read Bay project signing key: %w", err)
			}
			pub, err := gossh.NewPublicKey(key.Public().(ed25519.PublicKey))
			if err != nil {
				return err
			}
			hostBytes, err := os.ReadFile("/etc/ssh/ssh_host_ed25519_key.pub")
			if err != nil {
				return fmt.Errorf("run bay on the configured Linux development host: %w", err)
			}
			host, _, _, _, err := gossh.ParseAuthorizedKey(hostBytes)
			if err != nil {
				return err
			}
			plan, err := rootplan.NewBay(req, nonce, gossh.FingerprintSHA256(pub), gossh.FingerprintSHA256(host), time.Now())
			if err != nil {
				return err
			}
			plan, err = rootplan.Sign(plan, key)
			if err != nil {
				return err
			}
			envelope, err := encodeRootHelperEnvelope(plan, nil)
			if err != nil {
				return err
			}
			run := exec.CommandContext(cmd.Context(), "sudo", "-n", bayHelper, "apply")
			run.Stdin = bytes.NewReader(envelope)
			run.Stderr = cmd.ErrOrStderr()
			body, err := run.Output()
			if err != nil {
				return fmt.Errorf("signed bay %s failed: %w", req.Action, err)
			}
			var result bayReply
			if err = json.Unmarshal(body, &result); err != nil {
				return fmt.Errorf("decode Bay helper result: %w", err)
			}
			if req.Action == "up" {
				elapsed := time.Since(started)
				if result.Warm && elapsed >= 180*time.Second {
					return fmt.Errorf("preview available but ready-image SLO missed: %s", elapsed)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s (%s)\n", result.Message, elapsed.Round(time.Millisecond))
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), result.Message)
			}
			return nil
		}}
		if name == "up" {
			cmd.Flags().StringVar(&profile, "profile", "", "api, web or full")
			cmd.MarkFlagRequired("profile")
			cmd.Flags().StringToStringVar(&refs, "ref", nil, "explicit repo=branch for another repository")
		}
		root.AddCommand(cmd)
	}
	root.AddCommand(newBayCacheCommand(&project))
	return root
}

func newBayCacheCommand(project *string) *cobra.Command {
	cache := &cobra.Command{Use: "cache", Short: "Inspect or clear the shared Proxmox BuildKit cache"}
	var yes bool
	for _, name := range []string{"status", "prune"} {
		cmd := &cobra.Command{Use: name, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			prune := cmd.Name() == "prune"
			if prune && !yes {
				return errors.New("Bay cache prune requires --yes and affects every project on the selected builder")
			}
			parent, err := bayProject(*project)
			if err != nil {
				return err
			}
			controller, err := readBayController(parent)
			if err != nil {
				return err
			}
			if controller == nil {
				return errors.New("Bay cache requires a configured Proxmox workstation controller")
			}
			body, err := controller.cache(cmd.Context(), prune)
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(body)
			return err
		}}
		if name == "prune" {
			cmd.Short = "Clear unused build cache on the selected builder"
			cmd.Flags().BoolVar(&yes, "yes", false, "confirm pruning the shared Bay builder")
		} else {
			cmd.Short = "Show local cache usage on the selected builder"
		}
		cache.AddCommand(cmd)
	}
	return cache
}

type bayReply struct {
	Warm    bool   `json:"warm,omitempty"`
	Message string `json:"message"`
}

func bayProject(project string) (string, error) {
	if project == "" {
		project = os.Getenv("SHUTTLE_BAY_PROJECT")
	}
	if project == "" {
		entries, err := os.ReadDir(bayPolicyRoot)
		if err != nil {
			return "", err
		}
		for _, e := range entries {
			ext := filepath.Ext(e.Name())
			if ext != ".json" && ext != ".yaml" && ext != ".yml" {
				continue
			}
			if project != "" {
				return "", errors.New("select a Bay project with --project")
			}
			project = strings.TrimSuffix(e.Name(), ext)
		}
	}
	if !bay.ValidProjectName(project) {
		return "", errors.New("configure a Bay project under /etc/shuttle/bay and select it with --project")
	}
	return project, nil
}
