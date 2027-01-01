package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/backup"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/backuplifecycle"
)

type drillSummary struct {
	App           string `json:"app"`
	Completed     string `json:"completed_at"`
	Capture       string `json:"capture_at"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Tables        int    `json:"tables_verified"`
	Volumes       int    `json:"volumes_verified"`
	DurationMS    int64  `json:"duration_ms"`
}

func saveDrillReport(dir string, receipt backup.Receipt, report string, started time.Time) error {
	var result struct {
		Status  string            `json:"status"`
		App     string            `json:"app"`
		Tables  *int              `json:"tables_verified"`
		Volumes map[string]string `json:"volumes"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return err
	}
	if result.Status != "verified" || result.App != receipt.App || result.Tables == nil || *result.Tables < 0 || result.Volumes == nil {
		return errors.New("isolated restore did not return a matching verification report")
	}
	d := drillSummary{App: receipt.App, Completed: time.Now().UTC().Format(time.RFC3339Nano), Capture: receipt.CreatedAt, ArchiveSHA256: receipt.SHA256, Tables: *result.Tables, Volumes: len(result.Volumes), DurationMS: time.Since(started).Milliseconds()}
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return backuplifecycle.WriteStatusFile(filepath.Join(dir, receipt.App+".drill.json"), body)
}

func readDrillReport(dir, app string) (*drillSummary, error) {
	body, err := os.ReadFile(filepath.Join(dir, app+".drill.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var d drillSummary
	if err = json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	_, completedErr := time.Parse(time.RFC3339Nano, d.Completed)
	_, captureErr := time.Parse(time.RFC3339, d.Capture)
	if d.App != app || completedErr != nil || captureErr != nil || len(d.ArchiveSHA256) != 64 || d.Tables < 0 || d.Volumes < 0 || d.DurationMS < 0 {
		return nil, errors.New("invalid drill summary")
	}
	return &d, nil
}
