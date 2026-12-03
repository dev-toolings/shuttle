//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	coord "github.com/dev-toolings/shuttle/app/go-cli/internal/operations"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var bayCaddyDir = "/opt/shuttle/caddy/conf.d"

func bayFragmentPath(r *bayRecord) string {
	return filepath.Join(bayCaddyDir, "60-bay-"+r.Identity.Stack+".caddy")
}
func (h bayHost) fragment(r *bayRecord, apiOnly bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# shuttle-bay %s %s\n", r.Identity.Key, r.Instance)
	site := func(host string, port int) {
		if h.policy.TLS == "tunnel" {
			fmt.Fprintf(&b, "http://%s:8180 {\n", host)
		} else {
			fmt.Fprintf(&b, "https://%s {\n  tls {\n    dns %s {env.%s}\n  }\n", host, h.policy.DNSProvider, h.policy.DNSCredential)
		}
		fmt.Fprintf(&b, "  reverse_proxy %s_relay:%d\n}\n", r.Identity.Stack, port)
	}
	if r.Profile == "full" {
		site(r.Identity.APIHost, 8081)
	}
	if !apiOnly || r.Profile != "full" {
		site(r.Identity.Host, 8080)
	}
	return b.String()
}

func bayClaimHost(address string) string {
	if !strings.Contains(address, "://") {
		address = "http://" + address
	}
	u, e := url.Parse(address)
	if e != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}
func bayMatchesHost(matcher, host string) bool {
	if strings.HasPrefix(matcher, "*.") {
		return strings.HasSuffix(host, matcher[1:]) && strings.Count(matcher, ".") == strings.Count(host, ".")
	}
	return matcher == host
}
func bayReadFragment(file string) (string, error) {
	b, e := os.ReadFile(file)
	if os.IsNotExist(e) {
		return "", nil
	}
	return string(b), e
}
func bayWriteFragment(file, body string) error {
	if body == "" {
		return removeDestroyRouteAndSync(file)
	}
	return writeRootFile(file, []byte(body), 0644)
}
func bayCheckFragments(r *bayRecord, dir string) error {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, f := range entries {
		if !strings.HasSuffix(f.Name(), ".caddy") || f.Name() == filepath.Base(bayFragmentPath(r)) {
			continue
		}
		data, e := os.ReadFile(filepath.Join(dir, f.Name()))
		if e != nil {
			return e
		}
		for _, addr := range caddyFragmentSiteAddresses(string(data)) {
			m := bayClaimHost(addr)
			if bayMatchesHost(m, r.Identity.Host) || bayMatchesHost(m, r.Identity.APIHost) {
				return fmt.Errorf("Bay hostname already claimed by %s", f.Name())
			}
		}
	}
	return nil
}

var bayActiveHosts = readBayActiveHosts
var bayReload = reloadSharedCaddy
var bayShared = withRootSharedResources

func readBayActiveHosts(ctx context.Context) ([]string, error) {
	id, e := bayDocker(ctx, nil, "ps", "--filter", "label=com.docker.swarm.service.name=shuttle-edge_caddy", "--format", "{{.ID}}")
	if e != nil {
		return nil, e
	}
	if len(strings.Fields(id)) != 1 {
		return nil, errors.New("cannot identify the active Caddy instance")
	}
	out, e := bayDocker(ctx, nil, "exec", id, "wget", "-qO-", "http://127.0.0.1:2019/config/apps/http/servers")
	if e != nil {
		return nil, e
	}
	var servers map[string]json.RawMessage
	if e = json.Unmarshal([]byte(out), &servers); e != nil || len(servers) == 0 {
		return nil, errors.New("cannot verify active Caddy servers")
	}
	return caddyEffectiveSiteHosts([]byte(out))
}

// applyBayFragment leaves the candidate out of the import tree after a
// rejected reload. The ledger contains both versions until recovery confirms
// the active edge accepted the old or the new configuration.
func applyBayFragment(before, after string, write func(string) error, reload func() error) error {
	if e := write(after); e != nil {
		// A rename can succeed before a directory fsync fails.
		return errors.Join(e, write(before))
	}
	if e := reload(); e != nil {
		restoreErr := write(before)
		if restoreErr == nil {
			restoreErr = reload()
		}
		return errors.Join(e, restoreErr)
	}
	return nil
}
func (h bayHost) route(ctx context.Context, r *bayRecord, desired string) error {
	return bayShared(func() error {
		f := bayFragmentPath(r)
		disk, e := bayReadFragment(f)
		if e != nil {
			return e
		}
		if disk != r.LastRoute && disk != r.PendingRoute {
			return errors.New("Caddy fragment has a different owner or generation")
		}
		reload := func() error { return bayReload(bayTimeLeft(ctx, 15*time.Second)) }
		write := func(s string) error { return bayWriteFragment(f, s) }
		if r.PendingRoute != "" || r.Phase == "route-withdrawal" {
			if e = write(r.LastRoute); e != nil {
				return e
			}
			if e = reload(); e != nil {
				return e
			}
			r.PendingRoute = ""
			if e = h.save(r, "route-reconciled"); e != nil {
				return e
			}
		}
		if e = bayCheckFragments(r, bayCaddyDir); e != nil {
			return e
		}
		hosts, e := bayActiveHosts(ctx)
		if e != nil {
			return e
		}
		for _, v := range hosts {
			for _, host := range []string{r.Identity.Host, r.Identity.APIHost} {
				if bayMatchesHost(bayClaimHost(v), host) && !strings.Contains(r.LastRoute, "://"+host+" ") && !strings.Contains(r.LastRoute, "://"+host+":") {
					return fmt.Errorf("active Caddy config already claims %s", host)
				}
			}
		}
		phase := "publishing"
		if desired == "" {
			phase = "route-withdrawal"
		}
		r.PendingRoute = desired
		if e = h.save(r, phase); e != nil {
			return e
		}
		if e = applyBayFragment(r.LastRoute, desired, write, reload); e != nil {
			return fmt.Errorf("Bay Caddy reload: %w", e)
		}
		hosts, e = bayActiveHosts(ctx)
		if e != nil {
			return e
		}
		for _, host := range []string{r.Identity.Host, r.Identity.APIHost} {
			want := strings.Contains(desired, "://"+host+" ") || strings.Contains(desired, "://"+host+":")
			got := false
			for _, v := range hosts {
				if bayMatchesHost(bayClaimHost(v), host) {
					got = true
				}
			}
			if got != want {
				return fmt.Errorf("active Caddy route for %s does not match intended state", host)
			}
		}
		r.LastRoute = desired
		r.PendingRoute = ""
		return h.save(r, "route-confirmed")
	})
}

var bayExternalProbe = probeBayHTTPS

func (h bayHost) probe(ctx context.Context, r *bayRecord, host, health string) error {
	return bayExternalProbe(ctx, h.policy.ProbeSSH, h.policy.BuildUser, r.Generation, host, health)
}
func probeBayHTTPS(ctx context.Context, probeSSH, buildUser, generation, host, health string) error {
	// A separate operator-managed SSH vantage uses public DNS, certificate
	// verification and SNI. Only the exact origin is accepted, without redirects.
	ctx, cancel := context.WithTimeout(ctx, bayTimeLeft(ctx, 25*time.Second))
	defer cancel()
	for {
		nonce, e := coord.NewID()
		if e != nil {
			return e
		}
		probe, stop := context.WithTimeout(ctx, 6*time.Second)
		cmd := exec.CommandContext(probe, "/usr/sbin/runuser", "-u", buildUser, "--", "/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=3", "--", probeSSH, "curl", "--silent", "--show-error", "--max-time", "4", "--output", "/dev/null", "--write-out", "'%{http_code} %{header_json}'", "https://"+host+health+"?shuttle_bay="+nonce)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		prepareRootProcessGroup(cmd, rootSubprocessWaitDelay)
		out, e := cmd.Output()
		stop()
		code, headers, ok := strings.Cut(string(out), " ")
		var m map[string][]string
		if e == nil && ok && len(code) == 3 && code[0] == '2' && json.Unmarshal([]byte(headers), &m) == nil && len(m["x-shuttle-bay"]) == 1 && m["x-shuttle-bay"][0] == generation {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("external HTTPS identity or health unverified for %s", host)
		case <-time.After(500 * time.Millisecond):
		}
	}
}
