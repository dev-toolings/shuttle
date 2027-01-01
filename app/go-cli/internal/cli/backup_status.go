package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/appname"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/backup"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/backuplifecycle"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
	"github.com/spf13/cobra"
)

type backupSummary struct {
	App     string        `json:"app"`
	Local   string        `json:"last_local_capture"`
	Cloud   string        `json:"last_cloud_readback"`
	Drill   *drillSummary `json:"last_successful_drill"`
	archive string
	receipt backup.Receipt
}

var backupAppName = regexp.MustCompile("^" + appname.Pattern + "$")

func addBackupInventoryFlags(cmd *cobra.Command, app, output *string) {
	cmd.Flags().StringVar(app, "app", "", "application name")
	cmd.Flags().StringVar(output, "output", "", "operator directory with application archives and receipts")
}

// Rank only committed archives by signed capture time, never by mtime.
// The cloud date is historical evidence from this workstation's lifecycle
// record. It is not a live check of the bucket.
func backupInventory(dir, app string, key ed25519.PublicKey) (backupSummary, error) {
	s := backupSummary{App: app}
	if !backupAppName.MatchString(app) || dir == "" {
		return s, errors.New("a valid --app and --output are required")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return s, err
	}
	var local, cloud time.Time
	pattern := regexp.MustCompile("^" + app + "-[0-9]{8}T[0-9]{6}-[0-9]+[.]tar[.]age[.]receipt[.]json$")
	for _, entry := range entries {
		if !pattern.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if !entry.Type().IsRegular() {
			return s, errors.New("expected a regular backup receipt")
		}
		r, err := backup.ReadReceipt(path, key)
		if err != nil {
			return s, err
		}
		if r.App != app {
			return s, errors.New("backup receipt belongs to a different application")
		}
		archive := strings.TrimSuffix(path, ".receipt.json")
		info, err := os.Lstat(archive)
		if err != nil {
			return s, err
		}
		if !info.Mode().IsRegular() || info.Size() != r.Bytes {
			return s, errors.New("backup file missing or size differs from receipt")
		}
		at, _ := time.Parse(time.RFC3339, r.CreatedAt)
		if at.After(local) {
			s.archive, s.receipt, s.Local, local = archive, r, r.CreatedAt, at
		}
		body, err := os.ReadFile(archive + ".status.json")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return s, err
		}
		record, err := backuplifecycle.Decode(body)
		if err != nil {
			return s, err
		}
		if record.App != app || record.ArchiveSHA256 != r.SHA256 || record.HostKey != r.HostKey || record.Host != r.Host {
			return s, errors.New("backup lifecycle does not match signed receipt")
		}
		updated, _ := time.Parse(time.RFC3339Nano, record.UpdatedAt)
		if record.Cloud == backuplifecycle.CloudComplete && updated.After(cloud) {
			s.Cloud, cloud = record.UpdatedAt, updated
		}
	}
	return s, nil
}

func newBackupStatusCommand() *cobra.Command {
	var app, dir, verify string
	var asJSON bool
	cmd := &cobra.Command{Use: "status", Short: "Check the latest local archive and show recorded cloud and drill evidence", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		key, err := rootplan.ReadTrustedKey(verify)
		if err != nil {
			return err
		}
		s, err := backupInventory(dir, app, key)
		if err != nil {
			return err
		}
		if s.archive != "" {
			file, err := os.Open(s.archive)
			if err != nil {
				return err
			}
			defer file.Close()
			if err = backup.VerifyCiphertext(file, s.receipt); err != nil {
				return err
			}
		}
		s.Drill, err = readDrillReport(dir, app)
		if err != nil {
			return err
		}
		if asJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(s)
		}
		display := func(value string) string {
			if value == "" {
				return "no record"
			}
			return value
		}
		drill := "no record"
		if d := s.Drill; d != nil {
			drill = fmt.Sprintf("%s (capture %s, %d tables, %d volumes, %d ms)", d.Completed, d.Capture, d.Tables, d.Volumes, d.DurationMS)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Application: %s\nLocal capture (ciphertext checked): %s\nCloud read-back (recorded): %s\nLast successful drill: %s\n", app, display(s.Local), display(s.Cloud), drill)
		return err
	}}
	addBackupInventoryFlags(cmd, &app, &dir)
	cmd.Flags().StringVar(&verify, "verify-key", "", "independently retained verification key PEM")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable evidence")
	return cmd
}
