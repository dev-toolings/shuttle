package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresSetupPreservesHBAAndRefusesConflictingRules(t *testing.T) {
	_, body, found := strings.Cut(setupPostgresCommand(18), "\ngateway=$(docker network inspect")
	if !found {
		t.Fatal("missing PostgreSQL gateway lookup")
	}
	body, _, found = strings.Cut("gateway=$(docker network inspect"+body, "\nsystemctl enable --now postgresql")
	if !found {
		t.Fatal("missing PostgreSQL service boundary")
	}
	program := `set -eu
conf=$1 hba=$2
docker() {
  case "$*" in
    *Gateway*) printf '%s\n' 172.18.0.1 ;;
    *Subnet*) printf '%s\n' 172.18.0.0/16 ;;
  esac
}
` + body
	const confBefore = "port = 5432\n#password_encryption = 'md5'\n#listen_addresses = 'localhost'\n"
	const header = "# Existing tenant policy\r\n\n"
	const tenantHBA = "local\tall\tpostgres\tpeer\n" +
		"hostssl accounts erin 172.18.0.12/32 scram-sha-256 # keep this comment\n" +
		"host all all ::1/128 scram-sha-256\n" +
		"host accounts blocked all reject\n"
	const managedHBA = "# BEGIN SHUTTLE MANAGED POSTGRESQL ACCESS\n" +
		"local all postgres peer\n" +
		"host all all 127.0.0.1/32 scram-sha-256\n" +
		"host all all 172.18.0.0/16 scram-sha-256\n" +
		"# END SHUTTLE MANAGED POSTGRESQL ACCESS\n"
	const catchAll = "host all all all reject\n"
	for _, tc := range []struct {
		name     string
		existing string
		want     string
		refusal  string
	}{
		{"targeted reject stays first for accounts and blocked", header + tenantHBA, header + tenantHBA + managedHBA, ""},
		{"replace the block in place", header + tenantHBA + strings.Replace(managedHBA, "172.18.0.0/16", "172.19.0.0/16", 1) + catchAll, header + tenantHBA + managedHBA + catchAll, ""},
		{"catch-all reject before a new block", header + catchAll, "", ":3: HBA rule shadows Shuttle"},
		{"catch-all reject before an existing block", header + catchAll + managedHBA, "", ":3: HBA rule shadows Shuttle"},
		{"overlapping reject", header + "hostssl all all 172.18.5.0/24 reject\n", "", ":3: HBA rule shadows Shuttle"},
		{"loopback netmask reject", header + "host all all 127.0.0.0 255.0.0.0 reject\n", "", ":3: HBA rule shadows Shuttle"},
		{"reject outside managed networks", "host all all 172.19.0.0/16 reject\n", "host all all 172.19.0.0/16 reject\n" + managedHBA, ""},
		{"no trailing newline", strings.TrimSuffix(header+tenantHBA, "\n"), header + tenantHBA + managedHBA, ""},
		{"weaker authentication", tenantHBA + "host all all 172.18.0.0/16 trust\n", "", ":5: HBA rule shadows Shuttle"},
		{"outside private subnets", tenantHBA + "host all all 0.0.0.0/0 scram-sha-256\n", "", "outside Shuttle's private networks"},
		{"unverified include", tenantHBA + "include_dir conf.d\n", "", "cannot verify"},
		{"unterminated block", tenantHBA + "# BEGIN SHUTTLE MANAGED POSTGRESQL ACCESS\n", "", "unterminated Shuttle managed HBA block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			conf, hba := filepath.Join(dir, "postgresql.conf"), filepath.Join(dir, "pg_hba.conf")
			for path, content := range map[string]string{conf: confBefore, hba: tc.existing} {
				if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			read := func(path string) string {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return string(data)
			}
			run := func() ([]byte, error) {
				return exec.Command("sh", "-c", program, "setup-postgres", conf, hba).CombinedOutput()
			}
			if tc.refusal != "" {
				if out, err := run(); err == nil || !strings.Contains(string(out), tc.refusal) || !strings.Contains(string(out), hba+":") {
					t.Fatalf("expected refusal %q, got %v: %s", tc.refusal, err, out)
				}
				if read(hba) != tc.existing || read(conf) != confBefore {
					t.Fatal("setup changed PostgreSQL configuration after refusing the existing rules")
				}
				return
			}
			for range 2 {
				if out, err := run(); err != nil {
					t.Fatalf("configure PostgreSQL: %v: %s", err, out)
				}
				if got := read(hba); got != tc.want {
					t.Fatalf("unexpected HBA rule order:\ngot:\n%s\nwant:\n%s", got, tc.want)
				}
			}
			info, err := os.Stat(hba)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o640 {
				t.Fatalf("expected unchanged HBA mode 0640, got %04o", info.Mode().Perm())
			}
		})
	}
}
