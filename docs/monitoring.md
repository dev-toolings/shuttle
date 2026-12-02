# Continuous monitoring

Monitoring is opt-in. A configuration without `monitoring.enabled: true` does
not install a timer and does not claim that the VPS was checked.

## Configuration

The following example enables a local cycle every minute. Timeouts and stale
deadlines are in seconds. The stale deadline must be at least the interval and
is bounded to seven days.

The default `monitoring.security.expected_ssh_users` is `deploy` plus
`setup.operator_user` when configured. An explicit list replaces that default.
This is the minimal monitoring block when the root secret file already exists:

```yaml
monitoring:
  enabled: true
  notifications:
    webhook_secret_file: /etc/shuttle/monitoring-webhook
```

```yaml
monitoring:
  enabled: true
  interval_seconds: 60
  timeout_seconds: 10
  stale_after_seconds: 300
  disk:
    data:
      path: /var/lib/shuttle
      min_free_percent: 20
      min_free_inodes_percent: 20
    images_registry:
      path: /var/lib/docker
      min_free_percent: 20
      min_free_inodes_percent: 20
    cache:
      path: /var/cache
      min_free_percent: 20
      min_free_inodes_percent: 20
    backups:
      path: /var/backups/shuttle-postgres
      min_free_percent: 20
      min_free_inodes_percent: 20
  backup:
    expected: true
    path: /var/backups/shuttle-postgres
    max_age_seconds: 86400
    cloud_enabled: false
    cloud_required: false
  tls:
    url: https://app.example.com/health
    min_days: 14
  security:
    require_ssh_key_only: true
    require_ufw: true
    require_docker_user: true
    require_fail2ban: true
  notifications:
    webhook_env: SHUTTLE_MONITOR_WEBHOOK
    retries: 3
    retry_delay_seconds: 2
    debounce_seconds: 30
```

The default local checks inspect application replicas, Docker, Caddy, the
loopback registry, native PostgreSQL, and configured Redis and RabbitMQ. An
unconfigured Redis or RabbitMQ is `not_applicable`. Compose applications are
not covered by Swarm inventory: `services.application` (and Redis/RabbitMQ
derived from that inventory) is `not_applicable` with reason `unmanaged`.
Disk checks measure both blocks and inodes for the four independent paths.
Registry storage is the mount whose destination is `/var/lib/registry`; if
that destination cannot be observed the registry-storage check is
`unavailable`, not omitted. Inventory commands run inside each check timeout.
They never run a purge.

Security checks read effective `sshd -T`, `ufw status`, the `DOCKER-USER`
iptables chain, and `fail2ban-client status`. They never add firewall rules or
ban an address. The Docker check does not replace the image security scanner.
Missing or failed CVE evidence is not converted into a healthy result.

Notification credentials are not configuration values. A configured channel
must resolve to an HTTPS URL on the VPS before installation writes or enables
the timer. The recommended option is a root-owned 0600 file with
`notifications.webhook_secret_file`; it contains only the HTTPS webhook URL.
For `notifications.webhook_env`, install checks the systemd manager environment
and the service passes that variable through with `PassEnvironment`. Neither
value is written to the report, incident state, or delivery failure log.
If install cannot resolve the channel, put the URL in the root secret file or
configure the variable in the systemd manager environment, then rerun install.

The webhook body carries every notification field (`id`, `kind`, `app`,
`check_id`, `episode_id`, `state`, `summary`) plus `content` and `text`, one
readable line, so a Discord, Slack or Mattermost incoming webhook URL works
as is.

## CLI and systemd

The monitoring commands are available through the `monitoring` alias of the
status command:

```sh
shuttle monitoring status --format text
shuttle monitoring run --format json
shuttle monitoring install --yes
shuttle monitoring remove --yes
shuttle monitoring maintenance start --duration 2h --yes
shuttle monitoring maintenance clear --yes
```

Use `--dry-run` with installation, removal, and maintenance before applying the
change. A `shuttle helper update` does not rewrite installed units: after
updating the helper, run `shuttle monitoring install --yes` again to pick up
sandbox changes (repeating it is safe). The service runs with
`ProtectSystem=strict` and can write only its state directory, the failure
log directory, `/run/shuttle-root.lock` and `/run/ufw.lock`. Installation writes one root-owned configuration and one service and
timer pair per application. The timer is enabled only after the signed
configuration has been validated. Removal disables the exact timer and removes
only that application's units and configuration. Repeating either operation is
safe.

`monitoring run` returns exit code 1 for degraded, unavailable, or stale
checks. JSON reports use schema `shuttle.monitoring/v1` and include the check
scope, check time, freshness deadline, and one of `healthy`, `degraded`,
`unavailable`, or `not_applicable`.

## Incident and recovery behavior

The root helper stores incident state below the configured `state_dir`, using a
temporary file, `fsync`, atomic rename, and directory `fsync`. A failed webhook
delivery leaves the event pending and appends a metadata-only record to
`delivery-failures.jsonl`. Retries are bounded to five attempts per cycle.
If the channel becomes unavailable after installation, the oneshot still exits
with failure and status reports `notifications.delivery` as unavailable.

Failures are debounced before an incident is emitted. A recovery is deduplicated
and cannot be delivered before its incident, including after a reboot or a
webhook outage. A declared maintenance window keeps collecting checks and
updates the history, but suppresses expected notification delivery only until
its bounded deadline. An unreadable or invalid maintenance file is unknown: it
never counts as cleared, notifications stay suppressed, and the collected
report is still persisted.

The optional `operations_state_dir` is read-only. A shared operation record with
`recovery_required: true` becomes a degraded monitoring check. Monitoring does
not acquire, clear, or otherwise control the operation state.

## Independent external probe

Local monitoring deliberately reports the external probe as
`not_applicable`. It never uses a request from the VPS as proof that a different
network can reach the VPS.

On an independent machine, schedule:

```sh
shuttle monitoring external --config /etc/shuttle/config.json --format json
```

Set `monitoring.external.url` to the public HTTPS health URL. Set either
`monitoring.external.webhook_env` or
`monitoring.external.webhook_secret_file` for the independent notification
channel. Keep `monitoring.external.state_dir` on that machine, below
`/var/lib/shuttle/monitoring-external`, so its incident and recovery history has an
independent scheduler and durable state. The URL must be HTTPS.

For an app named `demo`, a minimal monitoring block in `config.json` is:

```json
"monitoring": {
  "enabled": true,
  "external": {
    "url": "https://app.example.com/health",
    "webhook_env": "SHUTTLE_EXTERNAL_WEBHOOK"
  }
}
```

Set `SHUTTLE_EXTERNAL_WEBHOOK` in the probe service environment. Before running
the probe as the non-root account `probe`, create its default state directory:

```sh
sudo install -d -o probe -m 0700 /var/lib/shuttle/monitoring-external/demo
```

Replace `probe` and `demo` with the service account and configured app name.
The default state path includes the app name. The final directory must be owned
by the service account and private. Its parent directories must be owned by
root or the service account and not writable by group or others.

For a minimal systemd installation on the probe host, create a service that
runs the command as a non-root account and a timer with the same interval as
the local policy. The probe only needs outbound HTTPS and write access to its
own state directory. It does not need Docker, PostgreSQL, SSH credentials, or
the VPS configuration secrets.

## Backup freshness

An expected backup is degraded when no artifact is present, when the newest
artifact is older than `max_age_seconds`, or when an encrypted archive lacks a
committed receipt. The lifecycle stages it reads (capture, encryption,
receipt publication and optional cloud read-back) are described in
[backup-monitoring.md](backup-monitoring.md).

The existing native PostgreSQL backup timer remains native and is not replaced
by this monitor. PostgreSQL is never run in Docker.

## What the collectors check

The collectors run read-only checks against the state retained by the root
helper and the live host. A result is `healthy` only when the required evidence
was collected and matched the expected configuration. Malformed, empty,
missing, timed out or unsupported evidence is `unavailable`. An observed
configuration or health mismatch is `degraded`. A dependency that is absent
from the expected configuration is `not_applicable`.

Application expectations come from the root-owned
`/var/lib/shuttle/apps/<app>/current.yml`. The file is parsed with the existing
YAML parser and read with a bounded adapter. Every expected service must appear
in the live service roster. The collector compares desired and running
replicas, the task state, the exact retained image, and container health when a
healthcheck is declared. An explicit `replicas: 0` is the only case where
`0/0` is healthy. Redis and RabbitMQ are not applicable only when their service
is absent from this expected inventory.

PostgreSQL is always treated as a native host service. The configured major and
cluster name are matched against `pg_lsclusters --no-header`, whose columns are
`version cluster port status owner datadir logfile`. The collector then checks
the reported port with `pg_isready` and uses the `datadir` column as the
PostgreSQL filesystem target; it never starts a PostgreSQL container or changes
a cluster version.

The shared edge service is exactly `shuttle-edge_caddy` and must report restart
condition `any`, converged tasks and healthy containers. The registry must be
running and healthy, use restart policy `always`, and expose exactly
`127.0.0.1:5000`. Docker port bindings and host listener evidence are both
checked, so an extra public IPv4, IPv6 or host listener fails the check.

Security requirements activate their corresponding collectors. The collectors
reuse readiness semantics for Docker-USER, UFW, private SSH rules, effective
SSH ports and Fail2ban. Installed configuration materializes expected `ops` and
`deploy` accounts, the SSH listen address and the allowed public TCP ports from
trusted project settings and the host group. Explicit monitoring settings
override those defaults. Each required account is probed with one
comma-separated `sshd -T -C` context (`user`, and `laddr`/`lport` when known).
The collector does not invent a loopback peer (`host=localhost,addr=127.0.0.1`)
and does not append `laddr`/`lport` as extra positional arguments. Missing
client peer identity is reported as not observed. A deploy context cannot
certify a different operator context. Public SSH operator access is preserved
and no collector inserts firewall rules, removes bans or changes host services.

UFW evidence must be verbose and complete: `Status: active` plus an explicit
`Default: deny (incoming), allow (outgoing), deny (routed)` line. Active without
`Default`, or a permissive `allow (routed)` third field, is not a safe policy.
Expected public TCP ports come from the access baseline (HTTPS and SSH unless
SSH is private-interface only). Custom `allowed_tcp_ports` are preserved.

Application task health compares more than the live service spec. Each Running
task is inspected (JSON `Spec.ContainerSpec.Image`) and must carry the retained
manifest digest. A service spec that already matches a new digest while an old
task still runs is degraded. Missing image identity is unavailable, not healthy.

Disk paths are observed filesystems, not labels. `disk.data` keeps the
application data path and adds the native PostgreSQL data directory from the
matching `pg_lsclusters --no-header` row when that directory is on a separate
mount. `disk.images_registry` uses `DockerRootDir` when the images path is
the default. Registry storage is selected only by destination
`/var/lib/registry`; a preceding config bind is ignored. Failed or missing
mount inspection emits `disk.images_registry.volume` as `unavailable` instead
of dropping the target. Those inventory commands run inside `runCheck` so a
stalled `pg_lsclusters` or Docker inspect cannot outlive the check timeout.
BuildKit laptop and remote cache are outside VPS scope: `disk.cache` is
`not_applicable` with not-observed evidence, never healthy because
`/var/cache` has free space. Custom explicit disk paths and thresholds are
preserved. An unknown path is unavailable.

## Runtime guarantees

The monitoring cycle has one deadline derived from `timeout_seconds` and
`interval_seconds`. It is capped at two minutes. Collection receives four
fifths of that budget. Installed local and external entry points pass this
same context through collection and incident processing. A timed out collector
becomes `unavailable`, and the dated partial report remains available to the
caller.

Collector reads are separate from Shuttle-owned runtime files. The default
collector reader opens an ordinary host path with `O_NOFOLLOW|O_NONBLOCK`,
accepts a regular file at its existing mode and owner, reads a bounded body,
and never creates, chmods or repairs the parent directory or the file. Private
`0700` directories and `0600` files apply only to paths Shuttle owns and
writes: incident state, its lock, the delivery log, maintenance, the episode
archive, and approved root secret files.

Runtime ancestors must be owned by root or the process EUID. Group or world
writable ancestors are rejected even when owned by root or the EUID. Trusted
root or EUID ancestors that are not group or world writable, including `0755`
intermediates, are accepted. Only the Shuttle-owned runtime directory itself
must be EUID-owned mode `0700`. The only writable-ancestor exception is a
descriptor-verified root-owned sticky temporary directory. That exception does
not apply to its descendants, and it does not accept an arbitrary sticky
`01777` directory. The next components after that sticky root must still be
EUID or root owned and not group or world writable. Foreign-owned directories
are rejected, including a replaceable `0755` parent. Operations stay on opened
`os.OpenRoot` descriptors for the whole lock, read, write, rename and sync
sequence, so an ancestor swap cannot redirect another process onto the held
lock identity. FIFO, socket and device paths fail promptly for state, lock,
secret, maintenance and log files.

Incident processing for a canonical `incidents.json` path admits at most one
in-process transaction. The worker owns begin, open, flock, load, transitions,
authorized notifications, persistence and `session.Close`. The caller waits for
a buffered result or its context. A timeout returns an independent copy of the
collected report and a typed `transaction_timeout` or
`persistence_unconfirmed` error. It does not unlock or close the worker
descriptors. The worker keeps the flock until I/O and cleanup finish, starts
no new notifications after cancel, and persists already delivered
acknowledgements. Durability is unconfirmed when a rename may have succeeded.
This bound is in-process: it does not promise a goroutine survives CLI exit.

Incident state is protected by an application-specific `incidents.json.lock`.
The lock covers the complete read, state transition, notification delivery, and
state save sequence. It waits for at most 30 seconds. Each successful
notification acknowledgement is saved before the next event is attempted, so
an interruption can replay only the event whose acknowledgement was not saved.
Every incident and recovery event carries its episode ID. The notification ID
is stable for the application, check, event kind, and episode ID. Receivers must
deduplicate by that ID because the crash window between acknowledgement and
persistence is intentionally at-least-once.

A failure must remain debounced across cycles. A healthy observation records a
recovery candidate but does not discard it before the positive debounce ends.
An incident is persisted and delivered before its recovery. A maintenance
window suppresses expected delivery while retaining the candidate, and clearing
or expiring the window allows the pending incident and recovery to proceed.
After a recovery is acknowledged, later healthy cycles preserve the completed
transition and do not enqueue it again. Starting a new failure episode retains
unacknowledged events for the old episode and creates an independent episode
identity. An acknowledgement for one episode cannot update another episode.

Active incident state stays readable. Status shares `schema`, `updated_at`,
`incidents`, `pending`, `maintenance_until` and `last_report`. Fully
acknowledged recovered historical episodes are appended to
`incidents-archive.jsonl` in the same private directory, idempotently by
`check_id` and `episode_id`, then removed from the active `episodes` map.
The archive is a readable JSONL file of the shared status fields `check_id`,
`episode_id`, `state`, `first_seen`, `last_seen`, `incident_sent` and
`recovery_sent`. Duplicate archive records are not rewritten. Unacknowledged
events and the current per-check incident stay in `incidents.json`. A save
that would exceed the 1 MiB reader limit, including the trailing newline,
fails before commit. There is no destructive purge.

Runtime state and delivery failure paths are absolute, private paths. Existing
symlinks, unsafe ancestors, reserved state names, and writable foreign
ancestors are rejected. State, maintenance and secret reads are bounded and
reject FIFOs, sockets, devices and directories after descriptor metadata is
checked. Failure logs contain only event metadata and a generic delivery
error. URLs, credentials, command output, and raw configuration errors are not
written to reports or logs.
