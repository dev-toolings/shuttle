# `doctor` check catalog

`shuttle doctor` audits the VPS through a short signed Ed25519 plan. The
`deploy` user never gets access to the Docker socket. Every check runs on the
VPS through a signed plan, without any external infrastructure token.

`doctor --strict` fails as soon as an active check fails or lacks evidence.

## Active checks

| Category | Verified contract |
| --- | --- |
| System | Ubuntu 24.04 or Debian 13, disk, memory, CPU load, clock, updates, required reboot, failed units, AppArmor, Fail2ban and LLMNR/mDNS disabled |
| SSH | root closed, key authentication, passwords and keyboard-interactive disabled, `AllowUsers deploy` plus the operator account declared explicitly or preserved by an adoption, signed drop-in actually in effect, effective port and Fail2ban jail aligned |
| Privileges | `deploy` outside the `sudo`/`docker` groups, with a single NOPASSWD rule limited to `shuttle-root apply`; this targeted check does not turn the optional, explicitly root-equivalent operator account into a `deploy` anomaly |
| Docker | active service, healthy persistent registry on loopback, healthchecks, restart policy, no mounted socket and bounded containers |
| Firewall | UFW deny-by-default, `DOCKER-USER` policy, unpublished databases and only SSH/HTTP/HTTPS allowed |
| Caddy/TLS | valid configuration, admin API not public, certificate, HSTS and health endpoint |
| PostgreSQL | active native service, private listener, SCRAM and a recent local backup |
| Redis | private and healthy service when enabled |
| Detection | aggregated recent SSH failures, failed systemd units, SUID/SGID files not managed by a package and sudo logging left enabled |

## Check identifiers

These identifiers come from `app/go-cli/internal/readiness`. They are the values
`readiness.ignore` expects in `config.json`. Depending on the profile and the
configuration, a check can be skipped or not applicable.

| Family | Identifiers |
| --- | --- |
| `access` | `access.deploy_user_docker_group` `access.deploy_user_exists` `access.deploy_user_nopasswd` `access.deploy_user_ssh_files` |
| `adminer` | `adminer.ip_restriction_missing` |
| `caddy` | `caddy.admin_exposed` `caddy.invalid_config` `caddy.no_security_headers` `caddy.not_installed` |
| `compose` | `compose.bind_mount_sensitive_paths` `compose.env_file_missing` `compose.latest_tag_used` `compose.missing_prod_file` `compose.no_resource_limits` |
| `db` | `db.no_backup_detected` |
| `dns` | `dns.domain_not_pointing_to_server` |
| `docker` | `docker.containers_running_as_root` `docker.containers_without_healthcheck` `docker.containers_without_restart_policy` `docker.gateway_mtu` `docker.loopback_registry` `docker.no_new_privileges` `docker.not_installed` `docker.service_not_enabled` `docker.sock_exposed` |
| `filesystem` | `filesystem.unmanaged_suid_sgid` |
| `firewall` | `firewall.database_port_public` `firewall.docker_public_tcp_ports` `firewall.docker_published_sensitive_ports` `firewall.docker_user_policy` `firewall.ssh_private_interface_only` `firewall.ufw_inactive` `firewall.unexpected_public_tcp_ports` |
| `monitoring` | `monitoring.no_health_endpoint` |
| `network` | `network.link_local_name_resolution` |
| `runtime` | `runtime.database_bind_hba` `runtime.node_npm_versions` `runtime.php_fpm_service` `runtime.php_fpm_socket` `runtime.php_opcache` `runtime.postgresql_service` `runtime.redis_service` |
| `secrets` | `secrets.env_in_git` `secrets.env_world_readable` `secrets.weak_file_permissions` |
| `security` | `security.failed_ssh_logins_recent` `security.sudo_logging_disabled` |
| `ssh` | `ssh.allowed_users` `ssh.baseline_drop_in_effective` `ssh.configuration_valid` `ssh.keyboard_interactive_enabled` `ssh.password_auth_enabled` `ssh.port_matches_config` `ssh.root_login_enabled` |
| `system` | `system.apparmor_inactive` `system.apt_cache_stale` `system.cpu_load_high` `system.disk_space_low` `system.fail2ban_inactive` `system.fail2ban_sshd_jail_inactive` `system.fail2ban_sshd_port` `system.failed_units` `system.memory_low` `system.os_supported` `system.other_updates_pending` `system.reboot_required` `system.security_updates_pending` `system.swap_missing` `system.time_sync_inactive` `system.unattended_security_policy` `system.unattended_upgrades_inactive` `system.updates_pending` |
| `tls` | `tls.cert_missing` `tls.hsts_missing` |

`security.sudo_logging_disabled` detects classic sudo and uses `visudo -c`
and the `Defaults` CSV from `cvtsudoers` to check the event logging
configuration. The last global value wins for scalar settings. The check
applies `=`, `+=`, and `-=` to the `log_servers` list in policy order.
Each event class (successful or denied) needs an enabled syslog priority or
a configured log file. The `log_allowed` and `log_denied` settings can disable
their event class across all destinations. A logging setting in scoped
`Defaults` leaves the check unverified and names the binding.
The check also skips sudo-rs, unknown implementations, unavailable tools,
probe failures or stderr from `sudo -V`, `visudo -c`, or `cvtsudoers`,
malformed CSV, and remote-only logging. Include problems reported by the tools
leave the check unverified. Missing include directories or omitted files can go
undetected when the tools emit no diagnostic. A pass confirms the configuration
for successful and denied events. Delivery to syslog or a log file is outside
the check's scope.

Local backups do not protect against losing the whole VPS.

The `shuttle debug` views do not bypass this contract: they go through signed
read-only operations, limited to the application's resources, with bounded
output; `debug inspect` returns only its allow-list of non-sensitive fields.
Arbitrary Docker commands stay reserved to the root-equivalent operator
account, when one was configured explicitly.

See also [configuration](configuration.md) and [operations](operations.md).

## Tools the checks need on the target

The DNS check runs `dig` on the target, and `setup` does not install it. Install
`dnsutils` on Debian or Ubuntu, otherwise `doctor --strict` fails that check for
lack of evidence.

## References

- [nuver-labs/vps-audit](https://github.com/nuver-labs/vps-audit): a bash audit
  script used as a comparison point on 2026-12-05. `system.cpu_load_high` and
  `security.sudo_logging_disabled` come from that comparison. Its password
  policy, running service count, default SSH port, CrowdSec and firewalld
  checks were left out: Shuttle forbids SSH passwords and manages UFW and
  Fail2ban itself.
