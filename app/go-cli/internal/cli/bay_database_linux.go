//go:build linux

package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// Native PostgreSQL is reached through the same Unix socket as the trusted
// relay. Passwords and statements that carry one are never put on argv.
var baySQL = runBaySQL

func runBaySQL(ctx context.Context, user, db, password, sql string) (string, error) {
	osUser := "nobody"
	if user == "postgres" {
		osUser = "postgres"
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/runuser", "--preserve-environment", "-u", osUser, "--", "/usr/bin/psql", "-X", "-Atq", "-v", "ON_ERROR_STOP=1", "-h", "/var/run/postgresql", "-U", user, "-d", db)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "PGCONNECT_TIMEOUT=3", "PGPASSWORD=" + password}
	cmd.Stdin = strings.NewReader(sql)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	prepareRootProcessGroup(cmd, rootSubprocessWaitDelay)
	out, e := cmd.Output()
	if e != nil {
		msg := stderr.String()
		if strings.Contains(msg, "pg_hba.conf rejects connection") || strings.Contains(msg, "permission denied for database") {
			return "", errBayDBDenied
		}
		return "", fmt.Errorf("PostgreSQL operation on %s with role %s failed (%v)", db, user, e)
	}
	return strings.TrimSpace(string(out)), nil
}

var errBayDBDenied = errors.New("PostgreSQL explicitly denied the connection")

func (h bayHost) proveDatabase(ctx context.Context, role, password string) error {
	out, e := baySQL(ctx, role, role, password, "SELECT current_user || ':' || current_database()")
	if e != nil || out != role+":"+role {
		return fmt.Errorf("Bay positive PostgreSQL login failed for %s", role)
	}
	for _, db := range h.policy.Database.Protected {
		acl, e := baySQL(ctx, "postgres", "postgres", "", "SELECT has_database_privilege('"+role+"','"+db+"','CONNECT')")
		if e != nil || acl != "f" {
			return fmt.Errorf("effective CONNECT privilege on protected database %s is not denied to %s", db, role)
		}
		if _, e := baySQL(ctx, role, db, password, "SELECT 1"); !errors.Is(e, errBayDBDenied) {
			return fmt.Errorf("no proven connection refusal on protected database %s", db)
		}
	}
	return nil
}
func (h bayHost) databaseGuard(ctx context.Context) error {
	// Permit only an exact ordered local group policy ahead of any general
	// rule. Ignore the postgres peer rule, which cannot match a Bay login.
	const guard = `WITH rules AS (
 SELECT database, user_name, auth_method, row_number() over(order by rule_number) AS pos
 FROM pg_hba_file_rules WHERE type='local' AND user_name <> ARRAY['postgres']::text[])
 SELECT NOT EXISTS(SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL)
 AND EXISTS(SELECT FROM rules WHERE pos=1 AND database=ARRAY['sameuser'] AND user_name=ARRAY['+shuttle_bay'] AND auth_method='scram-sha-256')
 AND EXISTS(SELECT FROM rules WHERE pos=2 AND database=ARRAY['all'] AND user_name=ARRAY['+shuttle_bay'] AND auth_method='reject')
 AND EXISTS(SELECT FROM pg_roles WHERE rolname='shuttle_bay' AND NOT(rolsuper OR rolcanlogin OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member='shuttle_bay'::regrole)
 AND pg_has_role('shuttle_bay_probe','shuttle_bay','MEMBER')`
	out, e := baySQL(ctx, "postgres", "postgres", "", guard)
	if e != nil || out != "t" {
		return errors.New("native PostgreSQL Bay group and its ordered local sameuser SCRAM/reject rules are required")
	}
	b, e := trustedBayFile(filepath.Join(bayPolicyRoot, "probe.password"), true)
	if e != nil {
		return e
	}
	return h.proveDatabase(ctx, "shuttle_bay_probe", strings.TrimSpace(string(b)))
}
func (h bayHost) passwordPath(r *bayRecord) string {
	return filepath.Join(h.root, r.Identity.Key+".password")
}
func (h bayHost) database(ctx context.Context, r *bayRecord) ([]byte, error) {
	n := r.Identity.Database
	roles, databases, err := postgresLedgerOwners(rootAppStateRoot)
	if err != nil {
		return nil, err
	}
	if roles[n] != "" || databases[n] != "" {
		return nil, fmt.Errorf("existing Shuttle application claims PostgreSQL name %s", n)
	}
	if !r.DBIntent {
		for _, kind := range []string{"database", "role"} {
			_, exists, e := postgresObjectOIDContext(ctx, kind, n)
			if e != nil {
				return nil, e
			}
			if exists {
				return nil, fmt.Errorf("foreign PostgreSQL %s %s exists", kind, n)
			}
		}
		r.DBIntent = true
		if e := h.save(r, "database"); e != nil {
			return nil, e
		}
	}
	f := h.passwordPath(r)
	pw, e := os.ReadFile(f)
	if os.IsNotExist(e) {
		var raw [32]byte
		if _, e = rand.Read(raw[:]); e != nil {
			return nil, e
		}
		pw = []byte(hex.EncodeToString(raw[:]))
		e = writeRootFile(f, pw, 0600)
	}
	if e != nil {
		return nil, e
	}
	if len(pw) != 64 {
		return nil, errors.New("invalid Bay credential")
	}
	if _, e = hex.DecodeString(string(pw)); e != nil {
		return nil, errors.New("invalid Bay credential")
	}
	marker := "shuttle-bay:" + r.Instance
	role, exists, e := postgresObjectOIDContext(ctx, "role", n)
	if e != nil {
		return nil, e
	}
	if !exists {
		if r.DBOIDs["role"] != "" {
			return nil, errors.New("recorded preview role disappeared")
		}
		q := "BEGIN; CREATE ROLE " + n + " LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '" + string(pw) + "' IN ROLE shuttle_bay; COMMENT ON ROLE " + n + " IS '" + marker + "'; COMMIT;"
		if _, e = baySQL(ctx, "postgres", "postgres", "", q); e != nil {
			return nil, e
		}
		role, exists, e = postgresObjectOIDContext(ctx, "role", n)
		if e != nil || !exists {
			return nil, errors.New("cannot verify created PostgreSQL role")
		}
	}
	desc, e := baySQL(ctx, "postgres", "postgres", "", "SELECT shobj_description(oid,'pg_authid') FROM pg_roles WHERE rolname='"+n+"' AND NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) AND pg_has_role(oid,'shuttle_bay','MEMBER')")
	if e != nil || desc != marker || r.DBOIDs["role"] != "" && r.DBOIDs["role"] != role {
		return nil, errors.New("PostgreSQL role ownership mismatch")
	}
	r.DBOIDs["role"] = role
	if e = h.save(r, "database"); e != nil {
		return nil, e
	}
	db, exists, e := postgresObjectOIDContext(ctx, "database", n)
	if e != nil {
		return nil, e
	}
	if !exists {
		if r.DBOIDs["database"] != "" {
			return nil, errors.New("recorded preview database disappeared")
		}
		if _, e = baySQL(ctx, "postgres", "postgres", "", "CREATE DATABASE "+n+" OWNER "+n+" TEMPLATE template0"); e != nil {
			return nil, e
		}
		db, exists, e = postgresObjectOIDContext(ctx, "database", n)
		if e != nil || !exists {
			return nil, errors.New("cannot verify created PostgreSQL database")
		}
	}
	owner, e := baySQL(ctx, "postgres", "postgres", "", "SELECT datdba FROM pg_database WHERE datname='"+n+"'")
	if e != nil || owner != role || r.DBOIDs["database"] != "" && r.DBOIDs["database"] != db {
		return nil, errors.New("PostgreSQL database ownership mismatch")
	}
	r.DBOIDs["database"] = db
	if e = h.save(r, "database"); e != nil {
		return nil, e
	}
	if _, e = baySQL(ctx, "postgres", "postgres", "", "REVOKE ALL ON DATABASE "+n+" FROM PUBLIC"); e != nil {
		return nil, e
	}
	if e = h.proveDatabase(ctx, n, string(pw)); e != nil {
		return nil, e
	}
	if seed := h.policy.Database.SeedSHA256; seed != "" && !r.SeedDone {
		if e = h.seed(ctx, r, string(pw), seed); e != nil {
			return nil, e
		}
		r.SeedDone = true
		if e = h.save(r, "database"); e != nil {
			return nil, e
		}
	}
	dsn := url.URL{Scheme: "postgresql", Host: "relay:5432", User: url.UserPassword(n, string(pw)), Path: "/" + n, RawQuery: "sslmode=disable"}
	return []byte(dsn.String()), nil
}
func (h bayHost) seed(ctx context.Context, r *bayRecord, pw, digest string) error {
	n := r.Identity.Database
	marker := "shuttle_bay_seed_" + digest[:16]
	seen, e := baySQL(ctx, n, n, pw, "SELECT to_regclass('public."+marker+"') IS NOT NULL")
	if e != nil {
		return e
	}
	if seen == "t" {
		return nil
	}
	f, e := os.OpenFile(filepath.Join(bayPolicyRoot, "seeds", digest+".dump"), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0022 != 0 || i.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("seed must be an operator-owned regular file")
	}
	hash := sha256.New()
	if _, e = io.Copy(hash, f); e != nil {
		return e
	}
	if hex.EncodeToString(hash.Sum(nil)) != digest {
		return errors.New("anonymized seed digest mismatch")
	}
	if _, e = f.Seek(0, 0); e != nil {
		return e
	}
	// Use one transaction for data and confirmation. A failed pg_restore cannot
	// accidentally commit a truncated stream: COMMIT is appended only on success.
	restore := exec.CommandContext(ctx, "/usr/sbin/runuser", "-u", "nobody", "--", "/usr/bin/pg_restore", "--no-owner", "--no-acl", "--no-tablespaces", "--file=-")
	restore.Stdin = f
	client := exec.CommandContext(ctx, "/usr/sbin/runuser", "--preserve-environment", "-u", "nobody", "--", "/usr/bin/psql", "-Xq", "-v", "ON_ERROR_STOP=1", "-h", "/var/run/postgresql", "-U", n, "-d", n)
	client.Env = []string{"PATH=/usr/bin:/bin", "PGPASSWORD=" + pw}
	pipe, e := client.StdinPipe()
	if e != nil {
		return e
	}
	if e = client.Start(); e != nil {
		return e
	}
	restore.Stdout = pipe
	_, e = io.WriteString(pipe, "BEGIN;\n")
	if e == nil {
		e = restore.Run()
	}
	if e == nil {
		_, e = io.WriteString(pipe, "\nCREATE TABLE public."+marker+" (done boolean); COMMIT;\n")
	}
	pipe.Close()
	return errors.Join(e, client.Wait())
}
func (h bayHost) dropDB(ctx context.Context, r *bayRecord) error {
	if !r.DBIntent {
		return nil
	}
	n := r.Identity.Database
	for _, kind := range []string{"database", "role"} {
		oid, exists, e := postgresObjectOIDContext(ctx, kind, n)
		if e != nil {
			return e
		}
		if !exists {
			continue
		}
		if expected := r.DBOIDs[kind]; expected != "" && expected != oid {
			return fmt.Errorf("keeping replaced PostgreSQL %s %s", kind, n)
		}
		// Also closes the crash window between creation and persisting its OID.
		var proof string
		if kind == "role" {
			proof, e = baySQL(ctx, "postgres", "postgres", "", "SELECT shobj_description(oid,'pg_authid') FROM pg_roles WHERE rolname='"+n+"'")
		} else {
			proof, e = baySQL(ctx, "postgres", "postgres", "", "SELECT shobj_description(datdba,'pg_authid') FROM pg_database WHERE datname='"+n+"'")
		}
		if e != nil || proof != "shuttle-bay:"+r.Instance {
			return fmt.Errorf("cannot prove ownership of PostgreSQL %s %s", kind, n)
		}
		if _, e = baySQL(ctx, "postgres", "postgres", "", "DROP "+strings.ToUpper(kind)+" "+n); e != nil {
			return e
		}
		if _, yes, e := postgresObjectOIDContext(ctx, kind, n); e != nil || yes {
			return fmt.Errorf("cannot prove absence of PostgreSQL %s %s", kind, n)
		}
	}
	if e := os.Remove(h.passwordPath(r)); e != nil && !os.IsNotExist(e) {
		return e
	}
	return syncRootRecoveryDir(h.root)
}
