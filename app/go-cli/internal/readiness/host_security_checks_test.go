package readiness

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/execx"
)

func TestRebootRequiredFailsClosed(t *testing.T) {
	adapter := scriptedAdapter{respond: func(string) execx.Result { return execx.Result{ExitCode: 0, Stdout: "required"} }}
	if got := checkRebootRequired(adapter); got.Status != Failed || got.Severity != High {
		t.Fatalf("expected pending reboot failure, got %+v", got)
	}
}

func TestFail2banPortMatchesEffectiveSSH(t *testing.T) {
	adapter := scriptedAdapter{respond: func(command string) execx.Result {
		if strings.Contains(command, "sshd -T") {
			return execx.Result{ExitCode: 0, Stdout: "port 2222\n"}
		}
		return execx.Result{ExitCode: 0, Stdout: "2222\n"}
	}}
	if got := checkFail2banSSHDPort(adapter, AccessConfig{SSHPort: 2222}); got.Status != Passed {
		t.Fatalf("expected aligned port, got %+v", got)
	}
}

func TestFail2banPortRejectsMismatch(t *testing.T) {
	adapter := scriptedAdapter{respond: func(command string) execx.Result {
		if strings.Contains(command, "sshd -T") {
			return execx.Result{ExitCode: 0, Stdout: "port 2222\n"}
		}
		return execx.Result{ExitCode: 0, Stdout: "22\n"}
	}}
	if got := checkFail2banSSHDPort(adapter, AccessConfig{SSHPort: 2222}); got.Status != Failed {
		t.Fatalf("expected mismatched jail failure, got %+v", got)
	}
}

func TestRecentFailedSSHLoginsNeverTurnsUnreadableLogsIntoZero(t *testing.T) {
	adapter := scriptedAdapter{respond: func(string) execx.Result { return execx.Result{ExitCode: 2} }}
	if got := checkRecentFailedSSHLogins(adapter); got.Status != Skipped {
		t.Fatalf("expected unavailable journal to skip, got %+v", got)
	}
}

func TestRecentFailedSSHLoginsEnforcesThreshold(t *testing.T) {
	adapter := scriptedAdapter{respond: func(string) execx.Result { return execx.Result{ExitCode: 0, Stdout: "20\n"} }}
	if got := checkRecentFailedSSHLogins(adapter); got.Status != Failed {
		t.Fatalf("expected threshold failure, got %+v", got)
	}
}

func TestFailedSystemdUnitsReportsNames(t *testing.T) {
	adapter := scriptedAdapter{respond: func(string) execx.Result {
		return execx.Result{ExitCode: 0, Stdout: "broken.service loaded failed failed Broken\n"}
	}}
	got := checkFailedSystemdUnits(adapter)
	if got.Status != Failed || !strings.Contains(got.Summary, "1 systemd") {
		t.Fatalf("expected failed unit finding, got %+v", got)
	}
}

func TestUnexpectedSUIDSGIDRejectsUnmanagedPath(t *testing.T) {
	adapter := scriptedAdapter{respond: func(string) execx.Result { return execx.Result{ExitCode: 0, Stdout: "/usr/local/bin/suspicious\n"} }}
	if got := checkUnexpectedSUIDSGID(adapter); got.Status != Failed {
		t.Fatalf("expected unmanaged SUID finding, got %+v", got)
	}
}

func TestLinkLocalNameResolutionRejectsEffectiveLLMNR(t *testing.T) {
	adapter := scriptedAdapter{respond: func(string) execx.Result {
		return execx.Result{ExitCode: 0, Stdout: "Global\n Protocols: +LLMNR -mDNS\nLink 2\n Current Scopes: DNS LLMNR/IPv4\n"}
	}}
	if got := checkResolvedLinkLocalProtocols(adapter); got.Status != Failed {
		t.Fatalf("expected active LLMNR to fail, got %+v", got)
	}
}

func TestLinkLocalNameResolutionPassesWhenDisabledEverywhere(t *testing.T) {
	adapter := scriptedAdapter{respond: func(string) execx.Result {
		return execx.Result{ExitCode: 0, Stdout: "Global\n Protocols: -LLMNR -mDNS\nLink 2\n Current Scopes: DNS\n Protocols: +DefaultRoute -LLMNR -mDNS\n"}
	}}
	if got := checkResolvedLinkLocalProtocols(adapter); got.Status != Passed {
		t.Fatalf("expected disabled link-local protocols to pass, got %+v", got)
	}
}

func TestLoopbackRegistryRequiresContainerHealthAndBinding(t *testing.T) {
	good := scriptedAdapter{respond: func(string) execx.Result {
		return execx.Result{ExitCode: 0, Stdout: "running healthy always 127.0.0.1:5000\n"}
	}}
	if got := checkLoopbackRegistry(good); got.Status != Passed {
		t.Fatalf("expected healthy loopback registry to pass: %+v", got)
	}
	missing := scriptedAdapter{respond: func(string) execx.Result { return execx.Result{ExitCode: 1} }}
	if got := checkLoopbackRegistry(missing); got.Status != Failed {
		t.Fatalf("expected missing registry to fail: %+v", got)
	}
	public := scriptedAdapter{respond: func(string) execx.Result {
		return execx.Result{ExitCode: 0, Stdout: "running healthy always 0.0.0.0:5000\n"}
	}}
	if got := checkLoopbackRegistry(public); got.Status != Failed {
		t.Fatalf("expected public registry binding to fail: %+v", got)
	}
}

// sshdDriftAdapter reproduces the state a provider "reset SSH" leaves behind:
// the signed drop-in is still on disk, but the rewritten sshd_config never
// includes it, so sshd reports the vendor defaults instead.
func sshdDriftAdapter(effective string, includesDropInDir bool) scriptedAdapter {
	return scriptedAdapter{respond: func(cmd string) execx.Result {
		switch {
		case strings.Contains(cmd, shuttleSSHDDropIn):
			return execx.Result{ExitCode: 0}
		case strings.Contains(cmd, "Include"):
			if includesDropInDir {
				return execx.Result{ExitCode: 0}
			}
			return execx.Result{ExitCode: 1}
		default:
			return execx.Result{ExitCode: 0, Stdout: effective}
		}
	}}
}

func TestSSHBaselineDropInEffectiveFailsWhenIgnored(t *testing.T) {
	res := checkSSHBaselineDropInEffective(sshdDriftAdapter("permitrootlogin yes\npasswordauthentication yes\npubkeyauthentication yes\n", false))
	if res.Status != Failed {
		t.Fatalf("an ignored baseline drop-in must fail: %+v", res)
	}
	ignored := fmt.Sprint(res.Evidence["ignoredDirectives"])
	if !strings.Contains(ignored, "permitrootlogin") || !strings.Contains(ignored, "passwordauthentication") {
		t.Fatalf("the failure must name every ignored directive, got %s", ignored)
	}
	if res.Evidence["mainConfigIncludesDropInDir"] != false {
		t.Fatalf("the evidence must report the missing include: %+v", res.Evidence)
	}
}

func TestSSHBaselineDropInEffectivePassesWhenApplied(t *testing.T) {
	res := checkSSHBaselineDropInEffective(sshdDriftAdapter("permitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\n", true))
	if res.Status != Passed {
		t.Fatalf("an applied baseline drop-in must pass: %+v", res)
	}
}

func TestSSHBaselineDropInEffectiveSkippedWithoutDropIn(t *testing.T) {
	adapter := scriptedAdapter{respond: func(cmd string) execx.Result {
		if strings.Contains(cmd, shuttleSSHDDropIn) {
			return execx.Result{ExitCode: 1}
		}
		return execx.Result{ExitCode: 0}
	}}
	if res := checkSSHBaselineDropInEffective(adapter); res.Status != Skipped {
		t.Fatalf("a host without the baseline drop-in must be skipped, not judged: %+v", res)
	}
}

// The incident this guards against: the edge listened on 80/443 and reset every
// connection, while every configuration-level reverse-proxy check stayed green.
func TestSharedEdgeServesFailsWhenListeningButNotServing(t *testing.T) {
	adapter := scriptedAdapter{respond: func(cmd string) execx.Result {
		if strings.Contains(cmd, "docker ps") {
			return execx.Result{ExitCode: 0}
		}
		return execx.Result{ExitCode: 0, Stdout: "000"}
	}}
	res := checkSharedEdgeServes(adapter)
	if res.Status != Failed || res.Severity != High {
		t.Fatalf("a resetting edge must fail at High severity: %+v", res)
	}
}

// A bare edge with no application route answers 404. That is a serving edge.
func TestSharedEdgeServesAcceptsAnyHTTPStatus(t *testing.T) {
	for _, code := range []string{"200", "404", "502"} {
		adapter := scriptedAdapter{respond: func(cmd string) execx.Result {
			if strings.Contains(cmd, "docker ps") {
				return execx.Result{ExitCode: 0}
			}
			return execx.Result{ExitCode: 0, Stdout: code}
		}}
		if res := checkSharedEdgeServes(adapter); res.Status != Passed {
			t.Fatalf("status %s proves the edge served a request: %+v", code, res)
		}
	}
}

func TestSharedEdgeServesSkippedWithoutEdgeContainer(t *testing.T) {
	adapter := scriptedAdapter{respond: func(string) execx.Result { return execx.Result{ExitCode: 1} }}
	if res := checkSharedEdgeServes(adapter); res.Status != Skipped {
		t.Fatalf("a host without the shared edge must be skipped: %+v", res)
	}
}

func TestDockerGatewayMTUMustFitTheDefaultRoute(t *testing.T) {
	for name, tc := range map[string]struct {
		stdout string
		want   Status
	}{
		"aligned on a 1460 link": {"ens4 1460 1460\n", Passed},
		"default bridge on 1500": {"eth0 1500 1500\n", Passed},
		"default bridge on 1450": {"eth0 1450 1500\n", Failed},
		"no swarm yet":           {"eth0 1450 absent\n", Skipped},
		"malformed":              {"eth0\n", Skipped},
	} {
		t.Run(name, func(t *testing.T) {
			adapter := scriptedAdapter{respond: func(string) execx.Result { return execx.Result{ExitCode: 0, Stdout: tc.stdout} }}
			if got := checkDockerGatewayMTU(adapter); got.Status != tc.want {
				t.Fatalf("want %s, got %+v", tc.want, got)
			}
		})
	}
}

func TestSudoLoggingUsesClassicSudoDefaults(t *testing.T) {
	const header = "defaults_type,binding,name,operator,value\n"
	const classic = "Sudo version 1.9.17p2\nSudoers policy plugin version 1.9.17p2\n"
	const plainTools = "/usr/sbin/visudo\n/usr/bin/cvtsudoers\n"
	const wsTools = "/usr/sbin/visudo.ws\n/usr/bin/cvtsudoers.ws\n"

	for _, tc := range []struct {
		name      string
		version   execx.Result
		tools     execx.Result
		visudo    execx.Result
		converter execx.Result
		probes    int
		want      Status
		summary   string
	}{
		{name: "classic defaults", converter: execx.Result{Stdout: header + "defaults,,env_reset,=,true\n"}, probes: 4, want: Passed, summary: "Classic sudo event logging is configured"},
		{name: "global destinations disabled", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,logfile,=,false\n"}, probes: 4, want: Failed},
		{name: "scoped disable", converter: execx.Result{Stdout: header + "user,deploy,syslog,=,false\n"}, probes: 4, want: Skipped, summary: `user binding "deploy"`},
		{name: "scoped enable", converter: execx.Result{Stdout: header + "command,\"/bin/echo, /bin/true\",log_servers,+=,log.example.test\n"}, probes: 4, want: Skipped, summary: `command binding "/bin/echo, /bin/true"`},
		{name: "sudo-rs", version: execx.Result{Stdout: "sudo-rs 0.2.9\n"}, probes: 1, want: Skipped, summary: "sudo-rs or unknown sudo implementation: logging is not configured through classic Defaults"},
		{name: "unknown first line", version: execx.Result{Stdout: "unknown sudo\n" + classic}, probes: 1, want: Skipped},
		{name: "sudo version stderr", version: execx.Result{Stdout: classic, Stderr: "\n"}, probes: 1, want: Skipped, summary: "sudo -V"},
		{name: "missing converter", tools: execx.Result{ExitCode: 127, Stdout: "/usr/sbin/visudo\n"}, probes: 2, want: Skipped},
		{name: "ws binaries", tools: execx.Result{Stdout: wsTools}, converter: execx.Result{Stdout: header}, probes: 4, want: Passed},
		{name: "visudo rejects policy", visudo: execx.Result{ExitCode: 1}, probes: 3, want: Skipped, summary: "visudo -c"},
		{name: "visudo warns with exit zero", visudo: execx.Result{Stdout: "/etc/sudoers: parsed OK\n", Stderr: "Warning: unused User_Alias\n"}, probes: 3, want: Skipped, summary: "visudo -c"},
		{name: "converter stderr", converter: execx.Result{Stdout: header, Stderr: "\n"}, probes: 4, want: Skipped},
		{name: "converter failure", converter: execx.Result{ExitCode: 1, Stdout: header}, probes: 4, want: Skipped},
		{name: "converter timeout", converter: execx.Result{ExitCode: 124}, probes: 4, want: Skipped},
		{name: "incorrect CSV header", converter: execx.Result{Stdout: "type,binding,name,operator,value\n"}, probes: 4, want: Skipped, summary: "malformed Defaults CSV"},
		{name: "truncated CSV row", converter: execx.Result{Stdout: header + "defaults,,syslog,=\n"}, probes: 4, want: Skipped},
		// cvtsudoers emits only the global !syslog when the next physical line
		// continues a #1000 user rule and looks like a Defaults directive.
		{name: "numeric user continuation", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\n"}, probes: 4, want: Failed},
		{name: "last global value wins", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,syslog,=,auth\n"}, probes: 4, want: Passed},
		{name: "local logfile", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,logfile,=,/var/log/sudo.log\n"}, probes: 4, want: Passed},
		{name: "remote destination only", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,log_servers,=,log.example.test\n"}, probes: 4, want: Skipped, summary: "remote destination"},
		{name: "all remote destinations removed", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,log_servers,=,a\ndefaults,,log_servers,-=,a\n"}, probes: 4, want: Failed},
		{name: "appended remote destination remains", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,log_servers,=,a b\ndefaults,,log_servers,+=,c\ndefaults,,log_servers,-=,a b\n"}, probes: 4, want: Skipped, summary: "remote destination"},
		{name: "append preserves original remote destination", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,log_servers,=,a\ndefaults,,log_servers,+=,b\ndefaults,,log_servers,-=,b\n"}, probes: 4, want: Skipped, summary: "remote destination"},
		{name: "remote destinations replaced", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,log_servers,+=,a\ndefaults,,log_servers,=,b\ndefaults,,log_servers,-=,b\n"}, probes: 4, want: Failed},
		{name: "allowed events disabled", converter: execx.Result{Stdout: header + "defaults,,log_allowed,=,false\n"}, probes: 4, want: Failed, summary: "log_allowed"},
		{name: "denied events disabled with logfile", converter: execx.Result{Stdout: header + "defaults,,log_denied,=,false\ndefaults,,logfile,=,/var/log/sudo.log\n"}, probes: 4, want: Failed, summary: "log_denied"},
		{name: "success priority disabled", converter: execx.Result{Stdout: header + "defaults,,syslog_goodpri,=,none\n"}, probes: 4, want: Failed, summary: "syslog_goodpri"},
		{name: "success priority disabled with logfile", converter: execx.Result{Stdout: header + "defaults,,syslog_goodpri,=,none\ndefaults,,logfile,=,/var/log/sudo.log\n"}, probes: 4, want: Passed},
		{name: "denial priority disabled", converter: execx.Result{Stdout: header + "defaults,,syslog_badpri,=,false\n"}, probes: 4, want: Failed, summary: "syslog_badpri"},
		{name: "denial priority disabled with logfile", converter: execx.Result{Stdout: header + "defaults,,syslog_badpri,=,false\ndefaults,,logfile,=,/var/log/sudo.log\n"}, probes: 4, want: Passed},
		{name: "successful events have only a remote destination", converter: execx.Result{Stdout: header + "defaults,,syslog_goodpri,=,none\ndefaults,,log_servers,=,a\n"}, probes: 4, want: Skipped, summary: "remote destination"},
		{name: "allowed events disabled with remote destination", converter: execx.Result{Stdout: header + "defaults,,syslog,=,false\ndefaults,,log_servers,=,a\ndefaults,,log_allowed,=,false\n"}, probes: 4, want: Failed, summary: "log_allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			version, toolPaths := tc.version, tc.tools
			if version == (execx.Result{}) {
				version.Stdout = classic
			}
			if toolPaths == (execx.Result{}) {
				toolPaths.Stdout = plainTools
			}
			visudo, converter := "/usr/sbin/visudo", "/usr/bin/cvtsudoers"
			if toolPaths.Stdout == wsTools {
				visudo, converter = visudo+".ws", converter+".ws"
			}
			commands := []string{
				"LC_ALL=C /usr/bin/sudo -V",
				"for tool in /usr/sbin/visudo /usr/bin/cvtsudoers; do",
				"LC_ALL=C exec " + visudo + " -c",
				"LC_ALL=C exec " + converter + " -c /dev/null -i sudoers -f csv -d all -s aliases,privileges /etc/sudoers",
			}
			responses := []execx.Result{version, toolPaths, tc.visudo, tc.converter}
			probes := 0
			adapter := scriptedAdapter{respond: func(command string) execx.Result {
				if probes >= tc.probes {
					t.Fatalf("unexpected probe: %s", command)
				}
				if firstLine, _, _ := strings.Cut(command, "\n"); firstLine != commands[probes] {
					t.Fatalf("probe %d: want %q, got %q", probes+1, commands[probes], command)
				}
				response := responses[probes]
				probes++
				return response
			}}
			got := evaluateCheck(adapter, checkSudoLogging)
			if probes != tc.probes || got.Status != tc.want || got.Severity != Medium ||
				!strings.Contains(got.Summary, tc.summary) ||
				(tc.want == Skipped && got.SkipReason != EvidenceUnavailable) {
				t.Fatalf("want %d probes and %s at Medium with %q, got %d probes and %+v", tc.probes, tc.want, tc.summary, probes, got)
			}
		})
	}
}
