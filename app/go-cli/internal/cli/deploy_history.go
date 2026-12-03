package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/output"
)

// Each real `shuttle deploy` leaves one small summary file on the operator's
// workstation, so deploy durations can be compared after the terminal is gone.
// Files older than the retention window are removed on the next deploy of the
// same application; nothing else ever reads or prunes them.
const (
	deployHistoryRetention = 7 * 24 * time.Hour
	deployHistorySuffix    = "-deploy.log"
)

// recordDeployHistory prunes and writes the history of one finished deploy. It
// only warns: a deploy never fails because its history could not be written.
func recordDeployHistory(app, strategy string, startedAt, finishedAt time.Time, stages deployStageDurations, deployErr error) {
	configDir, err := os.UserConfigDir()
	if err == nil {
		dir := filepath.Join(configDir, "shuttle", "history", app)
		if err = pruneDeployHistory(dir, finishedAt); err == nil {
			err = writeDeployHistory(dir, app, strategy, startedAt, finishedAt, stages, deployErr)
		}
	}
	if err != nil {
		output.Attn("Deploy history not recorded: %v", err)
	}
}

func pruneDeployHistory(dir string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), deployHistorySuffix) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if now.Sub(info.ModTime()) > deployHistoryRetention {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func writeDeployHistory(dir, app, strategy string, startedAt, finishedAt time.Time, stages deployStageDurations, deployErr error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var body strings.Builder
	status := "success"
	if deployErr != nil {
		status = "failed"
	}
	fmt.Fprintf(&body, "app: %s\nstrategy: %s\nstatus: %s\n", app, strategy, status)
	fmt.Fprintf(&body, "started: %s\nfinished: %s\n", startedAt.Format(time.RFC3339), finishedAt.Format(time.RFC3339))
	fmt.Fprintf(&body, "total: %s\n", formatDeployDuration(finishedAt.Sub(startedAt)))
	for _, stage := range []struct {
		name     string
		duration time.Duration
	}{{"build", stages.Build}, {"push", stages.Push}, {"promotion", stages.Promotion}} {
		if stage.duration > 0 {
			fmt.Fprintf(&body, "%s: %s\n", stage.name, formatDeployDuration(stage.duration))
		}
	}
	if deployErr != nil {
		message, _, _ := strings.Cut(deployErr.Error(), "\n")
		fmt.Fprintf(&body, "error: %s\n", message)
	}
	name := startedAt.Local().Format("2006-01-02_15-04-05") + deployHistorySuffix
	file, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.WriteString(body.String()); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
