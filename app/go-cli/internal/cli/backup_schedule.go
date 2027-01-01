package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"filippo.io/age"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/backup"
	"github.com/spf13/cobra"
)

// Use the actual command's flags to validate the scheduled invocation without
// running it. Only explicit maintenance windows may start a capture.
func checkBackupJob(args []string) (string, error) {
	var job *cobra.Command
	switch args[0] {
	case "create":
		job = newBackupCreateCommand()
	case "drill":
		job = newBackupVerifyCommand("drill")
	default:
		return "", errors.New("schedule requires create or drill after --")
	}
	flags := job.Flags()
	if err := flags.Parse(args[1:]); err != nil {
		return "", err
	}
	yes, _ := flags.GetBool("yes")
	dry, _ := flags.GetBool("dry-run")
	if flags.NArg() != 0 || !yes || dry {
		return "", errors.New("scheduled jobs require --yes authorizing recurring downtime for create or isolated resources for drill, without --dry-run or positional arguments")
	}
	value := func(name string) string { s, _ := flags.GetString(name); return s }
	if !filepath.IsAbs(value("output")) {
		return "", errors.New("schedule requires an absolute --output directory")
	}
	if args[0] == "drill" {
		if !backupAppName.MatchString(value("app")) || !filepath.IsAbs(value("identity")) || !filepath.IsAbs(value("verify-key")) || value("host-key") == "" || value("target") == "" {
			return "", errors.New("drill requires --app, --target, --host-key and absolute --identity and --verify-key paths")
		}
		return value("app"), nil
	}
	if !filepath.IsAbs(value("config")) {
		return "", errors.New("schedule requires an absolute --config path")
	}
	if _, err := age.ParseX25519Recipient(value("recipient")); err != nil {
		return "", errors.New("provide a valid public age recipient")
	}
	cloud := backup.CloudOptions{Bucket: value("bucket"), Region: value("region"), Endpoint: value("endpoint"), Prefix: value("prefix")}
	if err := cloud.Validate(); err != nil {
		return "", err
	}
	cfg, err := loadWithFlags(configFlags{path: value("config"), env: value("env")})
	if err != nil {
		return "", err
	}
	if !cfg.Database.Managed() || cfg.Deploy.Strategy != "swarm" || cfg.Setup.OperatorUser == "" {
		return "", errors.New("schedule requires native PostgreSQL, Swarm and setup.operator_user")
	}
	return cfg.App, nil
}

func newBackupScheduleCommand() *cobra.Command {
	var at, weekday, dir string
	cmd := &cobra.Command{Use: "schedule --at HH:MM --units-dir DIR -- create|drill [job flags]", Short: "Write inactive systemd user units for an operator workstation", Args: cobra.MinimumNArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		if cmd.ArgsLenAtDash() != 0 || !filepath.IsAbs(dir) {
			return errors.New("provide an absolute --units-dir and separate the job with --")
		}
		if !regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`).MatchString(at) {
			return errors.New("--at must be HH:MM in local time")
		}
		calendar := "*-*-* " + at + ":00"
		if weekday != "" {
			if !regexp.MustCompile(`^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$`).MatchString(weekday) {
				return errors.New("--weekday must be Mon, Tue, Wed, Thu, Fri, Sat or Sun")
			}
			calendar = weekday + " " + calendar
		}
		app, err := checkBackupJob(args)
		if err != nil {
			return err
		}
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		var line []string
		for _, arg := range append([]string{executable, "backup"}, args...) {
			// A literal argv only. No shell, systemd specifiers or environment expansion.
			if arg == ";" || strings.ContainsAny(arg, "\r\n\t\\\"%$") {
				return errors.New("a scheduled argument contains an unsupported systemd character")
			}
			line = append(line, "\""+arg+"\"")
		}
		base := "shuttle-backup-" + app + "-" + args[0]
		service := "[Unit]\nDescription=Shuttle backup " + args[0] + " for " + app + "\n[Service]\nType=oneshot\nUMask=0077\nExecStart=" + strings.Join(line, " ") + "\n"
		timer := "[Unit]\nDescription=Schedule " + base + "\n[Timer]\nOnCalendar=" + calendar + "\nAccuracySec=1s\nPersistent=false\n[Install]\nWantedBy=timers.target\n"
		if err = os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		prefix := filepath.Join(dir, base)
		if err = writeBackupExclusive(prefix+".service", []byte(service)); err != nil {
			return err
		}
		if err = writeBackupExclusive(prefix+".timer", []byte(timer)); err != nil {
			return errors.Join(err, os.Remove(prefix+".service"))
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s.service and %s.timer. Review before enabling on the operator host. No units enabled.\n", prefix, prefix)
		return err
	}}
	cmd.Flags().StringVar(&at, "at", "", "start time HH:MM on the operator workstation")
	cmd.Flags().StringVar(&weekday, "weekday", "", "optional weekday Mon to Sun (default daily)")
	cmd.Flags().StringVar(&dir, "units-dir", "", "absolute destination for the two systemd user units")
	return cmd
}
