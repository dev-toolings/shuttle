# Shuttle: active changes

## Deployment evidence, release selection and recovery drills

- Swarm checks application volume names before building. Compose previews
  show where images are built or reused and when transfers are necessary.
  An outage at the start of a promotion no longer leads to a claim of
  continuous availability after the public endpoint comes back.
- A failed client check after an identical Swarm deployment preserves the
  current release and the previous manual target. Changed releases bind
  automatic rollback to the pre-deployment manifest digest. Update both
  helper and CLI for automatic rollback.
- `shuttle releases` lists and compares retained Swarm manifests.
  `rollback --dry-run` identifies the target and `--to` selects a release.
  Managed Swarm can retain 2 to 10 releases including the current one.
  The default remains two.
- `backup schedule` generates inactive user timers for optional off-host
  captures and isolated `backup drill` runs. `backup status` distinguishes
  local verification, recorded cloud read-back and the last successful drill.
- Bay includes opt-in GitHub workflow examples for trusted pull requests.

## Edge error logs drop keys held in a path

- The edge's default logger also deletes keys from the logged address (a
  segment with six capitals or more, or an unbroken run of 32 letters, digits
  or percent escapes), and the response headers. A calendar feed address holds
  its key in the path, so a failed call wrote it to Docker logs. Lower case
  slugs and UUIDs stay readable. The Caddyfile config name changes, so the next
  `setup` replaces the edge's config, which restarts the edge (stop-first, a
  few seconds without 80/443).

## A service keeps its declared log rotation

- A compose service may declare `logging: {driver: json-file, options:
  {max-size, max-file, compress}}`; Shuttle used to replace it with 10m x 3 in
  every stack. The rotation stays capped: max-size times max-file at most
  2 GiB per service, and any other driver or option fails the deploy. Without a
  declaration, the 10m x 3 default is unchanged. An API writing about 5 MB/h
  kept under 3 hours of logs, so an incident of the day before could not be
  read.

## Go 1.27.5

- The CLI builds with Go 1.27.5, which fixes GO-2026-7038, GO-2026-7049,
  GO-2026-7051 and GO-2026-7052 (encoding/json, net/http and its HTTP/2
  server) reached by Shuttle in Go 1.27.4.

## Edge error logs drop visitor data

- The shared Caddy edge's default logger filters every entry: request headers,
  `client_ip`, `remote_ip` and the query string are deleted. A `reverse_proxy`
  warning used to carry the visitor IP, the full Referer, CDN geolocation
  headers and the User-Agent into Docker logs, which rotate by size and so
  have no time bound. Site `log` blocks (access logs) are unchanged. The
  Caddyfile config name changes, so the next `setup` replaces the edge's
  config, which restarts the edge (stop-first, a few seconds without 80/443).

## Audit fixes: secrets, PostgreSQL, deploy hooks and rollback

- Breaking: native PostgreSQL hosts need `database.backup.recipient`, an age
  X25519 public key. The backup timer now writes `*.sql.gz.age` archives
  through the installed helper and removes the former plaintext `*.sql.gz`
  dumps after the first durable encrypted one. `setup` and `infra recreate`
  refuse a native PostgreSQL host without it. See [backups](docs/backups.md).
- Breaking: a pre-deploy hook is derived by the helper from the signed rendered
  stack (environment, secrets, credentials, limits and security options), after
  a journaled step that creates the application networks and the managed
  database. A first release with a migration hook now succeeds, and a retry
  resumes. Update the CLI and the root helper together: a deploy with a hook
  refuses an older helper before reserving anything.
- With a pre-deploy hook, the helper validates the signed stack with
  `docker stack config` before preparing resources or running the hook, so a
  stack Docker would reject never runs its migration.
- PostgreSQL role passwords go to `psql` through stdin, never through process
  arguments. `setup` keeps the other rules of `pg_hba.conf` and manages one
  block: it appends a new block at the end of the file or replaces the existing
  one in place. It refuses, without changing anything, an
  earlier rule that would shadow Shuttle's access.
- A failed post-deploy ready probe restores the previous release. A rejected
  Caddy reload restores the previous route fragment.
- Existing-stack upgrades wait until running tasks use the manifest digests
  (Swarm jobs included, with their retries) and honor `timeout_seconds` when
  every image is reused.
- The build-context secret check reads the ignore file of the Dockerfile
  actually built. Application stacks can no longer mount the shared Caddy
  certificate volumes. Concurrent secret-store writes no longer lose an update.
- Application names that start with a digit are accepted everywhere;
  PostgreSQL identifiers for them start with `app_`.
- Releases cross-compile every target without CGO.
- Bay releases a preview's superseded image on update, after draining its
  services, unless another preview still deploys it.

## Doctor checks the CPU load and sudo logging

- `shuttle doctor` adds `system.cpu_load_high`, which fails when the 15-minute
  load average reaches one per core, and `security.sudo_logging_disabled`,
  which reads the policy through sudo's own `cvtsudoers` and fails when global
  Defaults leave sudo events with no local destination. It reports Skipped
  under sudo-rs, on any diagnostic, or when scoped Defaults touch logging. Both come from a
  comparison with [nuver-labs/vps-audit](https://github.com/nuver-labs/vps-audit),
  now listed in the [check catalog](docs/check-catalog.md).

## Deploy history

- `shuttle deploy` writes one summary per real deploy to
  `~/.config/shuttle/history/<app>/YYYY-MM-DD_HH-MM-SS-deploy.log` with its
  status and measured durations, and removes that application's summaries
  older than seven days.

## Branch previews on a single development host

- Name preview hosts `<branch>-<key>-preview.<domain>` and
  `api-<branch>-<key>-preview.<domain>`, one label below the policy domain,
  so a single-level wildcard certificate such as Cloudflare's free edge
  certificate covers them behind a tunnel. Remove every preview with `shuttle bay down`
  before upgrading: a recorded preview with the former name stops Bay.

- Run each preview's Redis, RabbitMQ and Meilisearch as tasks of its own
  stack, on its private overlay, with images pinned by digest and a fixed
  budget per service. The database stays on the host's native PostgreSQL.
  This replaces the shared Proxmox LXC broker, its adoption mode and its SSH
  link: one development VM now holds a whole preview, and `down` removes it.

- Delete a preview's images on `down` and `gc` unless another preview of the
  project deploys them, then reclaim their registry blobs when no other
  operation runs. The disk now grows with live previews only, and an `up`
  of removed inputs rebuilds from the layer cache.

- Keep the latest reusable Bay layers per component in the VPS registry. Add
  `shuttle bay cache status` and `shuttle bay cache prune --yes` for the shared
  Proxmox builder.

- Added default Terraform configuration for the shared Proxmox builder and runtime-only API bindings for parallel full-preview builds and independent frontend image reuse.

- Keep the Bay relay task stable across migration, API and web deployment so a frontend rollout preserves the API database connection.

- Bay down and GC wait for exited Swarm task containers to release preview volumes before removing them.

- Added first-use Proxmox VM provisioning and reuse from a trusted workstation controller for Bay builds and HTTPS probes.

- Setup now preserves an explicitly digest-pinned custom Caddy image, including a DNS-01 provider, across image resolution and rendering.

- Added `shuttle bay up`, `ls`, `logs`, `down` and `gc` with operator-defined
  component bindings, a dedicated signed helper action, preview ownership
  records, private Swarm networks and native PostgreSQL isolation checks.
- Added private tunnel origins, DNS-01 routing, external HTTPS identity
  verification and the bundled `shuttle-bay` workflow. See [Bay](docs/bay.md).

## First HTTPS domain on an empty shared edge

- `setup --adopt --first-domain HOST` can commission an operator-owned health
  endpoint after the last application is retired. Shuttle proves the edge is
  empty, preserves its storage, and verifies a fresh HTTPS response at the
  origin and from the workstation. If verification fails it rolls back.
- The dedicated health route supports Cloudflare DNS-01 through an existing
  Swarm secret. Caddy health checks load the same secret mapping as the server.

## Documentation cleanup

- `docs/release-security.md` is merged into `docs/releasing.md`, which now
  describes the release as the scripts run it: signed on the maintainer
  workstation by `scripts/release-publish-local.sh`, with no CI release job.
- `docs/monitoring-collectors.md` and `docs/monitoring-runtime.md` are merged
  into `docs/monitoring.md`, without the repeated rules.
- `docs/helper-migration-integration.md`, an internal work note whose open items
  are done, is removed.
- `setup` installs PostgreSQL 18 when it finds no cluster; the configuration
  guide said 16. Internal process notes, dated source reviews and real-looking
  sample values are removed from the guides.
- Every Markdown file is in English.

## README in English, with a logo

- The README is now in English, in GitHub format, with the Shuttle logo
  (`docs/assets/shuttle-logo.svg`), CI, security audit, release and license
  badges. It adds a section on stacks with nothing to build, the `gofmt`
  check, `make install` and a link to the release guide; the rest of its
  content is translated unchanged.

## A stack with nothing to build can be deployed (DEV-DEPL-65)

- A stack made only of published images, for example Redis and RabbitMQ,
  deploys under `deploy.strategy: swarm` when every service pins its image by
  digest. The deploy starts no builder, opens no registry tunnel and pushes
  nothing. A service without a digest is still refused, by name.
- The primary service of an `expose: internal` application may use
  `update_order: stop-first`. Nothing is published behind Caddy, and a single
  RabbitMQ or Redis on one volume must never run beside its replacement. The
  published service of a public application is still refused.
- A service's `networks` may be written as a map, with `aliases`. That form
  made the compose file fail to load.
- A compose service named `redis` or `rabbitmq` is checked before any
  operation: the account that owns its data volume and the
  `<app>_<service>_data` volume. Only the helper refused it, after the
  operation was reserved, which left `recovery_required`, or after the guest
  was destroyed for `infra recreate`.
- An `expose: internal` application refuses a `dev.shuttle.domain` label
  written in its compose file: it would publish the application behind Caddy.
- `deploy.pre_deploy` on a service that is not built uses the image its
  compose file pins by digest, unless `production.redis` or
  `production.rabbitmq` replaces that service.

## The public export left out Shuttle's entry point

- The export adds every tracked file that passed its filter. The Git rule that
  ignores the local binary now targets its exact path.

## Signed publishing from the public repository

- The publish command checks the public tag, signs on the publishing
  workstation and compares the draft's files before it goes live.
- The private key stays in the local signing file. Clients keep verifying
  releases with the same public key.

## Go imports and the acceptance tools still used the old name

- The Go module now matches its path in the public repository,
  `github.com/dev-toolings/shuttle/app/go-cli`. The release scripts and the
  local install inject the version information at that same path.
- The publishing CI uses the `SHUTTLE_RELEASE_*` variables. VPS trials use
  `SHUTTLE_E2E_*` and new evidence carries the
  `shuttle-vps-e2e/v2` schema.
- The signed `latest.json` format stays compatible with the `shuttle update`
  versions and installers already published.

## The doctor console report still showed the old name

- Cause: the console report title was hard-coded.
- Fix: `shuttle doctor` shows "Shuttle Doctor Report".
- Compatibility: this change only touches the console output title.

## The /ready probe called the overlay IP from the host (27-11-2026)

- Cause: after the preprod promotion, the probe opened `http://10.0.5.125:8000/api/v1/ready` from the host. That overlay address is not routed, the call timed out, and the operation went into recovery while `https://backend-preprod.example.com/api/v1/ready` already answered `{"status":"ready"}`.
- Fix: the probe runs `docker exec` in the task and calls `127.0.0.1` with `Host: <stack>_<service>`.
- Compatibility: this version's helper is required as soon as a `readiness.ready_path` is declared.

## The pre-deploy did not see the service environment (27-11-2026)

- Cause: the one-shot job received the secrets and the networks, not the compose variables. `doctrine:migrations:migrate` stopped on `CORE_STAGE is empty` before any promotion. Preprod stayed on the previous image.
- Fix: `deploy.pre_deploy` copies the service's non-secret environment (`--env`). Secrets stay mounted files.
- Compatibility: without `deploy.pre_deploy`, nothing changes. The helper must be this version to apply the variables.

## The pre-deploy did not join the service networks (27-11-2026)

- Cause: the one-shot container was attached to `<app>_default`. Real stacks name their networks (`caddy_network`, `internal`, ...) and do not use that one, so a migration could not reach the database.
- Fix: `deploy.pre_deploy` attaches every network the service declares. An external network keeps its `name`, the others become `<app>_<key>`.
- Compatibility: a configuration without `deploy.pre_deploy` does not change. The helper must be this version's to apply several `--network`.

## Secrets, the promotion probe and the pre-deploy were limited to 32 keys and an already promoted container (27-11-2026)

- Cause: a host deploy carried only 32 secrets, a key missing from the VPS file failed the whole promotion, `services.<name>.replicas` was ignored in favor of the compose file, and nothing probed `/ready` or ran a migration on the new image before `docker stack deploy`. An internal application could not declare `deploy.availability_url`.
- Fix: the ceiling goes to 64 (`host-secrets-64`). `optional: true` no longer fails when the key is missing or empty, and does not mount it. `services.<name>.secrets` is normalized to `secrets.items`. `expose: env_file` publishes a single file `/run/secrets/shuttle.<service>.env` (`SHUTTLE_ENV_FILE`). `deploy --dry-run` shows the service → secrets matrix. `readiness.ready_path` is probed on the VPS after convergence, for `public` as for `internal`, and a non-2xx fails the promotion. `deploy.pre_deploy` runs the command on the new digest before the stack deploy. `services.<name>.replicas` is applied and a mismatch with the compose file is refused. Two `config*.json` in the same directory that reuse the same `app` on the same host with a different domain are refused.
- Compatibility: a configuration that uses none of these fields deploys as before. The new actions require an up-to-date helper (`shuttle helper update`). The published service stays at 1 replica.

## The PHP Dockerfiles installed vendor/ with a floating Composer (26-11-2026)

- Cause: `shuttle init` pinned every preset base image by digest, except `composer/composer:2-bin` in the Laravel and Symfony Dockerfiles (`internal/templates/docker.go`). The Composer that installs the production `vendor/` therefore changed without a trace from one build to the next. `doctor --outdated` could not compare it either.
- Fix: `init` resolves this image like the others, on the latest stable version of major 2 in the `-bin` variant, and writes `composer/composer:<version>-bin@sha256:<digest>`. `--image composer/composer:<tag>@sha256:<digest>` gives an explicit identity.
- Measured: Docker Hub publishes the `2.x.y-bin` line (latest on 26-11-2026: `2.11.3-bin`).
- Compatibility: only Dockerfiles generated from now on change. Under `deploy.strategy: compose`, the build of these presets keeps `--pull`, because their runtime is still named by `FROM ${SHUTTLE_PHP_RUNTIME}`, which the pinned base detection does not expand. An existing Dockerfile stays as it is; `init --force` regenerates it with the pinned image. An unreachable image fails the generation and names it, as for the other bases.

## Nothing reported that a base or infrastructure image had a newer version (26-11-2026)

- Cause: `setup` and `deploy` re-resolve the infrastructure (Redis, RabbitMQ, Caddy, registry) only when they run. The base images that `init` pins in the Dockerfile are never read again: a `node:24-alpine` image rebuilt with a security fix stayed out of production as long as nobody edited the `FROM` line by hand. No command said what a new resolution would change.
- Fix: `shuttle doctor --outdated` (`--format json` for a script) compares, without changing anything, Shuttle with its latest published release, each `FROM` of the Dockerfiles declared in `config.json` with the latest version of its line (same major, same variant), and the infrastructure read by the signed VPS audit with the current digest of its tag. Each line gives the command that applies the update. A `FROM ${SHUTTLE_PHP_RUNTIME}` is read through its global `ARG` or `build.args`: without that, the main image of the Laravel and Symfony presets stayed invisible. A line behind does not fail the command, like the CVE scan. A lookup that could not run fails it, because no answer is no proof of being up to date.
- Measured: on a Laravel project generated by `init`, FrankenPHP 1.14.0 is read through its `ARG` and comes out `current`. On the `tmp/apps/laravel-demo` fixture, `oven/bun:1.2.20-alpine` comes out `outdated`, 1.4.5 being available on Docker Hub.
- Compatibility: new option, off by default. `doctor`, `setup` and `deploy` do not change. No major change is proposed, and a digest written in `config.json` stays as it is.

## shuttle init wrote three files for Symfony that the image never used (24-11-2026)

- Cause: `shuttle init` created `docker/Caddyfile`, `docker/conf.d/10-app.ini` and `docker/conf.d/20-app.prod.ini` for the Symfony preset. No step of the generated Dockerfile copies them: the image starts with FrankenPHP's `/etc/frankenphp/Caddyfile` and writes `99-shuttle-production.ini` itself. Editing them changed nothing in production, which sent someone looking for a header in the wrong place.
- Fix: `shuttle init` no longer writes them, and `SymfonyCaddyfile`, `SymfonyBaseIni` and `SymfonyProdIni` are removed.
- Compatibility: no image changes, these files never went into it. Those already present in a project stay in place and can be deleted. `docker/opcache.ini`, written for Laravel, is in the same case and is not handled here.

## A Symfony image with AssetMapper contained no compiled asset (24-11-2026)

- Cause: in production, AssetMapper no longer serves assets through PHP and expects a compiled `public/assets`. The `symfonyAssetParts` comment said the builder ran `asset-map:compile` when `importmap.php` exists, but no step of the generated Dockerfile did. An AssetMapper project had to commit its compiled files, otherwise its scripts and stylesheets answered 404.
- Fix: the `builder` stage runs `bin/console importmap:install` then `bin/console asset-map:compile` when `importmap.php` is present, after the `cache:warmup` whose container they use and before `var/cache` is moved. `importmap:install` comes first because `assets/vendor` is not committed.
- Measured: on a fresh `symfony/skeleton` + `webapp` project, with the `shuttle init` Dockerfile and FrankenPHP 1.14.0, the build succeeds and prints "Compiled 12 assets", "Manifest written to public/assets/manifest.json". The container, run read-only, with no capabilities and as uid 33, serves `/assets/app-TNXHCQF.js` with 200.
- Compatibility: without `importmap.php` the build is identical. With it, the build downloads the importmap packages and fails if the compilation fails, instead of shipping an image without assets. An already initialized project must regenerate its `Dockerfile`.

## PHP images downloaded every Composer package again and left no asset in the browser cache (24-11-2026)

- Cause: the `deps` stage of the generated Dockerfiles ran `composer install` with no download cache (with `--no-cache` for Symfony, since the first commit), while Bun and uv have a BuildKit cache mount. Every change to `composer.lock` therefore downloaded every package again. On the response side, no `Cache-Control` was set on static files: the browser revalidated every script and stylesheet on every visit. The `docker/Caddyfile` that `shuttle init` writes for Symfony is copied by no stage; the image starts with FrankenPHP's `/etc/frankenphp/Caddyfile` (read in `dunglas/frankenphp:1.13.4-php8.4`).
- Fix: `composer install` uses `--mount=type=cache,target=/tmp/composer-cache,sharing=locked` with `COMPOSER_CACHE_DIR`. The `prod` stage of Laravel and Symfony writes `/etc/frankenphp/shuttle-static-cache.caddy` and plugs it in through `CADDY_SERVER_EXTRA_DIRECTIVES`, the variable that Caddyfile expands in its site block. The `Cache-Control: public, max-age=31536000, immutable` header is sent only when three conditions hold: a `/assets/*` (AssetMapper) or `/build/assets/*` (Vite) path, the compiler manifest present, and a file name ending in a hash. A one-year "immutable" cannot be taken back by a deploy, hence these three guards.
- Measured: in a `dunglas/frankenphp:1.13.4-php8.4` container with the fragment, `/assets/app-BsdTrfr.js` and `/build/assets/app-BRBmoGS9.js` get the header; `/assets/plain.css`, `/assets/manifest.json`, `/build/assets/logo.svg`, `/build/app.js` and the PHP page do not; without a manifest, no file gets it. On a real `symfony/skeleton` + `webapp` project, after a `composer.lock` change, the `composer install` step goes from 96 downloads to 0 (4.7 s to 2.1 s on a fast link), and the built image sends the header on its two hashed scripts, not on its three JSON files.
- Compatibility: `vendor/` and its layer digest do not change; the mount does not go into the image. A throwaway builder loses the mount with it, as before. Encore assets keep the previous behavior, since their hashing depends on the project. A project that sets `CADDY_SERVER_EXTRA_DIRECTIVES` itself replaces the image's value. An already initialized project must regenerate its `Dockerfile` to benefit.

## Binaries built with Go 1.27.3 shipped vulnerability GO-2026-6859 (16-11-2026)

- Cause: the `go1.27.3` toolchain carries GO-2026-6859 in `net/http` (HTTP/1 server crash, race on `MaxBytesReader` headers), fixed in `go1.27.4`. `govulncheck` finds it reachable through the HTTP client paths: webhooks (`internal/monitoring/alerts.go`), S3 backup export (`internal/backup/cloud.go`) and `shuttle update` (`internal/cli/update.go`), with 34 traces. It went unnoticed because GitHub Actions jobs have not started since about 8 November 2026 (account billing), while only the local release gate (`scripts/release.sh`) runs `govulncheck`.
- Fix: `app/go-cli/go.mod` declares `toolchain go1.27.4`. `scripts/ci-local.sh` reads that version to pick the Go image, and the workflows use `stable`.
- Compatibility: no configuration, protocol or behavior change.

## The dry-run plan accepted 35 secrets that the helper refuses above 32 (08-11-2026)

- Cause: `config.json` validation counted application secrets by always removing the three infrastructure keys (`REDIS_PASSWORD`, `RABBITMQ_PASSWORD`, `POSTGRES_PASSWORD`), even when they were not declared. A configuration with 35 `host` secrets (one application) loaded and passed `deploy --dry-run`, then the helper refused it in the middle of the deploy (`host secrets operation must name between 1 and 32 keys`), with an operation to recover.
- Fix: the ceiling counts exactly the keys the operation carries (`ApplicationSecretKeys`), like the helper. A configuration above 32 is refused at load time, with the number of secrets.
- Compatibility: ceiling and signed protocol unchanged. Only configurations the helper already refused are now refused earlier.

## Doctor failed without explaining the missing readiness path (07-11-2026)

- Cause: for a public application without a `readiness` block, the audit plan refused the empty path with an obscure error.
- Fix: doctor names the `readiness.healthcheck_path` key to add and gives a `config.json` example before building the plan.
- Compatibility: internal applications, helper validation and the signed protocol stay unchanged.

## The image scan stopped at the first image with CVEs (07-11-2026)

- Cause: `doctor --scan-images` returned at the first flagged image. The first real scan produced a report for Caddy and never reached the registry, although both were announced.
- Fix: every selected image is scanned, then the findings are reported together.
- Compatibility: the scan stays optional and blocks nothing. A scan error still stops the command with no healthy result.

## An IPv6-only name failed doctor --strict (07-11-2026)

- Cause: the DNS check read only the A record. On an IPv6-only host, with a valid Let's Encrypt certificate, `doctor --strict` exited 1 at 95 out of 100.
- Fix: without an A record, the check reads the AAAA record and compares it with the host's global addresses. It passes if the address is the host's and fails otherwise.
- Compatibility: a name with an A record keeps the same check. A name with neither A nor AAAA fails as before.

## The Compose lock did not work on every version of mv (07-11-2026, DEV-DEPL-111)

- Cause: publishing through mv depended on coreutils options and behavior, which differ on macOS and recent Linux versions.
- Fix: the full metadata is written to a temporary file, then published through an atomic hard link. A failure tells an existing lock from a publishing error by the presence of the file, without parsing the ln message.
- Compatibility: old directory-style locks need a manual inspection. No trial on a real host was run.

## Neutral examples for publishing the sources (07-11-2026)

The examples and diagnostic stories use documentation names and addresses, to keep the technical details without exposing private environments.

## The adoption plan no longer proves PostgreSQL access from containers (07-11-2026, DEV-DEPL-115)

- Fix: the plan shows a possible HBA rule and states that only a first deploy with a PostgreSQL healthcheck can verify that access. A healthcheck that does not test the database is not that proof.

## The adoption probe wrongly inferred the loaded HBA rules (07-11-2026, DEV-DEPL-115)

- Fix: adoption no longer infers PostgreSQL access from the HBA files; it only checks that the server listens on the Docker gateway.

## An interruption could empty the retention policy during adoption (07-11-2026, DEV-DEPL-115)

- Fix: after checking the file, adoption writes the new policy in the same directory, then renames it; an interruption before the rename keeps the previous policy.

## A valid Shuttle retention could not be changed during adoption (07-11-2026, DEV-DEPL-115)

- Fix: retention files in the valid Shuttle format are updated to the requested value between 1 and 7; foreign files and links stay refused. The plan shows the old and the new value.

## A SCRAM HBA rule covering all addresses was refused (07-11-2026, DEV-DEPL-115)

- Fix: the HBA address all covers the Docker network without a mask; samehost and samenet stay refused if their scope cannot be proven.

## Included HBA files escaped the last-load check (07-11-2026, DEV-DEPL-115)

- Fix: adoption refuses includes, because the date of the main file does not prove that of the included files; a manual check is still needed.

## HBA includes could distort the order proof (07-11-2026, DEV-DEPL-115)

- Fix: the probe refuses included HBA files, whose line numbers cannot be compared with those of the main file. Versions without a file column stay supported.

## The adoption plan left out steps it ran (07-11-2026, DEV-DEPL-115)

- Fix: the plan names helper-safety and the administrator step when it is planned, and does not list the requested cutover among the remaining or not attempted steps.

## The plan did not name Swarm services published through ingress (07-11-2026, DEV-DEPL-116)

- Fix: the probe reads the ports each service publishes, and the cutover refusal names the service that holds 80 or 443, in ingress or host mode.

## A Swarm cutover refusal returned a successful dry run (07-11-2026, DEV-DEPL-116)

- Fix: the dry run returns the cutover or reconvergence refusal before declaring the precheck verified.

## A foreign retention policy could be overwritten (07-11-2026, DEV-DEPL-115)

- Fix: the probe and the write refuse a retention file that differs from the requested value, or a symbolic link; an identical file is kept without being rewritten.

## An adoption interrupted after Swarm could not resume (07-11-2026, DEV-DEPL-115)

- Fix: a host already claimed without a Docker checkpoint can create the missing overlay network as a named step; a foreign network keeps its refusal.

## A stopped registry could pass adoption convergence (07-11-2026, DEV-DEPL-115)

- Fix: the standalone step checks the container's ownership, starts a stopped Shuttle registry and waits for its health and the loopback answer before going on.

## The HBA proof could accept a shadowed or unloaded rule (07-11-2026, DEV-DEPL-115)

- Fix: the first HBA rule that applies to each managed database and owner must allow SCRAM on the Docker subnet. The probe also refuses an HBA file newer than the last PostgreSQL load.

## The edge cutover accepted a foreign Swarm task (07-11-2026, DEV-DEPL-116)

- Cause: stopping a Swarm task container lets the service replace it and take ports 80/443 back; the restore targets only the old container. The test reproduces, on 46255a6, a plan that accepts that task.
- Fix: the survey keeps each container's service name and refuses the requested cutover before the steps, in dry run as in execution. The operator must remove or scale down the service, then run setup again.
- Compatibility: ordinary containers and runs without --cutover-edge keep their behavior. No signed protocol or stored format changes. No trial on a real host was run.

## The adoption plan did not match the steps it ran (07-11-2026, DEV-DEPL-115)

- Cause: the presence of Docker, Swarm and PostgreSQL was enough for the probe to announce a skipped step, but only the checkpoint markers decided whether it ran.
- Fix: satisfied 20-docker and 30-postgres steps no longer run their body. The registry, the backup script and timer, and the systemd drop-in are named separately. The probe refuses missing network or PostgreSQL prerequisites and foreign backup files; PostgreSQL does not restart during this installation.
- Compatibility: the initial setup keeps its commands. No signed protocol or stored format changes. No trial on a real host was run.

## The CVE diagnostic could scan an image other than the VPS one (07-11-2026, DEV-DEPL-97)

- Cause: the diagnostic picked local tags before reading the VPS and ignored the resolved RabbitMQ selection. The report could therefore cover another image.
- Fix: the existing signed audit provides the selected references with their digest. Each image with no identity available uses the local selection and shows its scope; the report keeps the reference, the digest and their origin. A scan error is not a healthy result.
- Compatibility: no change to the signed protocol. Scans stay optional and block neither installation nor deployment. No trial on a real host was run.

## The installer could replace a newer version (07-11-2026)

- Cause: a valid manifest could name a release older than the installed binary, with no version check.
- Fix: the installer refuses a downgrade unless `SHUTTLE_INSTALL_ALLOW_DOWNGRADE=1`. An unreadable or development installed version does not block the installation.
- Compatibility: the signature and checksum checks stay mandatory, with no manifest change.

## A public channel for updates and installation (07-11-2026, DEV-DEPL-10, DEV-DEPL-9)

- Cause: the download site closed, and the signed release manifest holds assets rather than the old site's URLs.
- Fix: the CLI uses the planned public repository and verifies the existing manifest; an installer verifies the signature and the checksum before installing, and an export prepares the public sources.
- Compatibility: the signed format and the SHUTTLE_SITE_URL override stay unchanged. The public repository and its first release are still to be created.

## External objects could bypass the stack checks (07-11-2026, DEV-DEPL-110, DEV-DEPL-98)

- Cause: volume and secret declarations were checked without inspecting the existing Docker objects. An external volume could mount a host path or belong to another application.
- Fix: before applying, the helper checks the names and inspects volumes and secrets with the typed Docker commands. It refuses foreign volumes, non-local drivers and mount options. The edge volumes and the adopted certificate volume stay usable. New Redis and RabbitMQ secrets carry the owner label.
- Compatibility: historical secrets in the application's namespace stay accepted without a label; secrets outside that namespace must carry the application label. Manifests kept for rollback and resume keep the checks of their original application. The signed protocol and stored formats do not change. No Docker or real host trial was run.

## An interruption could make a Compose lock unreadable (07-11-2026, DEV-DEPL-111)

- Cause: an interruption between creating the lock and writing it kept the resume command from reading its holder.
- Fix: the metadata is written to a temporary directory, then published through an atomic rename that does not replace an existing lock.
- Compatibility: resuming stays manual and the signed protocol does not change. No trial on a real host was run.

## A local Compose build refusal kept the lock (07-11-2026, DEV-DEPL-111)

- Cause: any build error on the server was treated as an unknown SSH result, even before Docker started.
- Fix: local refusals and build failures whose exit code BuildKit reports release the lock; a transport failure, or one with no proof of completion, keeps it.
- Compatibility: Swarm builds and the signed protocol do not change. No trial on a real host was run.

## Two Compose deploys could delete a release being prepared (07-11-2026, DEV-DEPL-111)

- Cause: promotions share a Docker project, and retention deleted the directories that are neither current nor previous, including the concurrent preparation.
- Fix: deploy, rollback and destroy take a per-project lock before mutating anything. The lock stays in place if a remote operation has an unknown result or the client is interrupted; removing it by hand requires reading its holder and confirming its identifier. Retention checks the holder and keeps newer preparations.
- Compatibility: no signed protocol changes. A manual resume requires checking the Compose processes on the server; no trial on a real host was run.

## Template and BuildKit images stayed frozen in the CLI (07-11-2026, DEV-DEPL-96)

- Cause: versions and digests were compiled into the templates and the builder identity, whose comparison also refused an older existing builder.
- Fix: generation resolves the stable versions within the templates' major and writes their digests; `--image` accepts an explicit identity with a digest. A missing builder gets the latest stable BuildKit version, whose identity is shown. An existing builder keeps its image until it is removed and recreated.
- Compatibility: without `--force`, an existing Dockerfile stays unchanged. No configuration format or signed protocol changes. No registry or real host was queried during these tests.

## Closing the writers after a reboot reported a failure although recovery was required (07-11-2026, DEV-DEPL-117)

- Cause: after the writers were closed, abort could record recovery_required for an expired lease or boot, then return an error, shown as an unresolved close.
- Fix: after an abort error, the CLI reads the signed status again and confirms that recovery is required for the same operation before declaring the writers closed. It keeps the abort error on stderr and reminds that the signed recovery is still needed. A failed close, or an active or unreadable status, keeps a non-zero exit code.
- Compatibility: no change to the signed protocol, the journal or the JSON shape. No trial on a real host was run.

## Recovery confused the removed registry with its same-name volume (07-11-2026, DEV-DEPL-108)

- Cause: after the SIGKILL that followed docker rm in the VM test provided, docker inspect returned the shuttle-registry volume instead of seeing that the container was missing. The fake Docker hid that collision by returning No such object; once fixed, it reproduces on 2bacbe4 the refusal "registry does not mount the journaled data volume".
- Fix: every read of the registry by name specifies container inspect, for the recovery observation, its health wait and the post-reboot checks. The test simulates the volume returned by the generic inspection and No such container for the typed inspection; it also checks the type of the health probe after recreation.
- Compatibility: no signed format, journal or network parameter changes. The volume and its proof are kept. Inspections of tasks and containers by ID stay unchanged; no new Docker or real host trial is claimed here.

## Resuming the writers requires this release's CLI when the journal carries the registry proof (07-11-2026, DEV-DEPL-108)

- Cause: operations writers uses an administrator Python reader embedded in the CLI, which returns the full record in a record/writers snapshot. After an interrupted deploy carrying registry_replacement, the old CLI's strict decoder refuses the nested field before observing or closing the writers, for --dry-run as for --yes. Projecting the helper's answers does not change that already distributed reader.
- Fix: the procedure now requires this release's CLI, which introduces the DEV-DEPL-108 proof, or a later version for these two commands. Update the CLI running the recovery, then read --dry-run again before confirming; updating only the VPS helper is not enough. The test freezes the historical shape of the nested snapshot, shows that it is refused with the proof, and checks that the current reader keeps the proof and the inventory.
- Compatibility: no behavior, protocol or journal is changed in this documentation follow-up. The old reader still accepts snapshots without that proof; status and control answers stay projected. The durable proof must stay in the journal. No SSH or real host trial was run.

## The private registry proof made answers unreadable for an old CLI (07-11-2026, DEV-DEPL-108)

- Cause: the registry_replacement field added to the journal was also serialized in the control and status answers. The strict decoder of the c762f5f CLI refused that unknown field, even after the end of a deploy already recorded as successful. The test reproduces the four refusals on renewal, active status, finish and finished status.
- Fix: both outputs project a copy of the record without the private proof. The test uses the historical strict shape, compares every public field and reads the journal again to check that the durable proof stays intact.
- Compatibility: no change to the signed protocol, the journal format or the downgrade rules. An old helper still refuses the private field when it reads the journal directly; the c762f5f candidate probe meets that refusal when it checks the kept writer inventories. Control and status answers stay compatible with the old CLI. No binary replacement or real host trial was run.

## A registry removed during its replacement blocked any recovery (07-11-2026, DEV-DEPL-108)

- Cause: an interruption between rm and create removed the container from which recovery drew its identity. The volume stayed, but the only repair available was docker start. The test reproduces a refusal even with the right volume and the expected local image.
- Fix: before any registry mutation, the helper journals the digest taken from the signed request and a fingerprint of the existing volume's stable metadata. The confirmed recovery recreates the missing registry only if the volume matches and the local image carries the expected digest. It checks these proofs again before acting, keeps the loopback parameters and the existing hardening, then checks health. The tests cover the journal and confirmed recovery cycle, the volume replaced before or after confirmation, the wrong digest, the unavailable daemon, the refusal of a public binding and the journal write failure before any destruction.
- Compatibility: the registry_replacement field is optional and omitted when absent; the journal version and the signed protocol do not change. Old journals stay readable and keep refusing a recreation without proof. No volume is created on purpose or deleted, and the recovery downloads no image. The proof covers the volume's identity, not the integrity of each blob. No Docker or real host trial is claimed.

## Two deploys could replace the shared registry at the same time (07-11-2026, DEV-DEPL-107)

- Cause: registry convergence ran pull, stop, rm and create with no exclusion between applications. Two concurrent calls reproduce two replacements of the same digest; an active push does not take the shared resources lock.
- Fix: inspection and replacement take that lock, then replacement requires a lone operation under the journal lock. The second call therefore reads the current digest again. When another operation is present, convergence is deferred without stopping the registry; the diagnostic shows the signed target and the observed digest, kept for the following commands. The tests reproduce the double replacement and check that the deploy goes on after the deferral, without changing the signed manifest.
- Compatibility: the signed protocol and the journals stay unchanged. The requested digest stays a convergence target, not a replacement attestation; the application manifest does not contain the registry service. The next lone deploy can apply the deferred update. No Docker or real host was used for these checks.

## The deploy disk threshold blocked a rollback (07-11-2026, DEV-DEPL-109)

- Cause: the helper's shared check required 20% free space even to bring the kept release back. The test on base c762f5f reproduces the refusal at 19%, before anything is submitted to Docker.
- Fix: rollback keeps a 1% reserve for the writes of the journal, the manifests and the run metadata, without reserving a new release's margin. The tests reach the simulated Docker submission at 19% and 1%, refuse at 0.99%, and check that both deploy checks still refuse at 19%.
- Compatibility: deploy keeps its 20% threshold, its prechecks and its defaults. The helper picks the reserve from the existing signed action; no protocol, stored format or flag changes. The check still covers the root, without measuring a separate Docker partition. No real host trial is claimed.

## A downgraded helper could resume a destroy with old rules (05-11-2026, DEV-DEPL-102)

- Cause: journals carrying the deletion consent kept schema v1, and the candidate probe checked the interface without comparing versions. A false consent omitted from the JSON could stay readable by an old helper. Deterministic refusals forced a global recovery, temporary files blocked the replacement forever, and setup bypassed the journal check.
- Fix: new writes use v2, which historical journal readers refuse; the helper compares its version with the real candidate's. The signed `--allow-downgrade` flag allows an explicit downgrade, but any remaining destroy journal blocks it under lock. Confirmed version refusals close the reservation as failed without recovery; uncertain probes stay blocking. Setup also refuses to replace a helper with a pending journal, from a dedicated first step, before sending any file, mutating the host or taking over in adoption mode. Only `.shuttle-root-<digits>` temporary files, regular, owned by root and strictly 0600, are ignored without change. The tests run the real command up to the signed plan and the privileged refusal path; they check the false consent without the flag, the true one with the flag, that the reservation and recovery are kept if an intent stays pending, then the next reservation after a safe refusal. Targeted mutations protect these connections, the admission cleanup and the first setup check.
- Compatibility: v1 stays readable without adding a consent, then becomes v2 on the next write. `dev` and `git describe` builds stay installable without a pending journal; an installed development helper also blocks a release candidate while that journal exists. An old helper already installed and v1 journals not yet rewritten are not protected retroactively; versions older than the journal reader also need the downgrade check. The procedure is in `docs/operations-recovery.md`. No VM trial or real host change is claimed.

## A destroy blocked the helper update scan (05-11-2026, DEV-DEPL-101)

- Cause: the scan refused the private `destroy-cleanup` directory kept after a destroy, as well as the journal temporary files left by an interruption.
- Fix: the scan recognizes that directory and the temporary files of the journal and the writer store, checking their type, owner and permissions; unknown entries stay refused. The precheck comes before the mutation phase and closes a reservation with no phase as failed, without recovery; the client also requests that refusal when needed. The tests cover the scan, the refusal and the administrator procedure on fixtures.
- Compatibility: the old installed helper runs the first scan, so a fixed release is not enough on a host already blocked. The procedure in `docs/operations-recovery.md` refuses any remaining destroy journal and removes only the empty directory, under lock, before the signed recovery and then the update. No journal or data is deleted; a phase already started keeps its proofs and recovery requirements. No VM validation is claimed.

## A dump failure during resume kept the names of already deleted databases in the ledger (05-11-2026, DEV-DEPL-70)

- Cause: after a partial deletion, the keep path erased the proof of the
  completed objects from the journal without removing their ownership from the
  ledger. A database recreated outside Shuttle under the same name could
  therefore be deleted by a later, explicitly authorized destroy.
- Fix: confirmed deletions are removed from the ledger before the journal is
  converted into kept objects, even if the dump failure could not be recorded.
  A ledger write or sync failure keeps the journal and its proof; the resume
  rewrites the ledger durably. The permanent tests cover the three failure
  paths, the new same-name database and the mutations that skip the removal or
  remove a pending object.
- Compatibility: pending objects, explicitly kept objects and objects foreign
  to the plan stay in the ledger with their credentials. No name without a
  deletion proof is removed and no consent is added. VM trials and the helper
  update are still to be done.

## The destroy resume could call a helper without safeguards and lose the proof of a drop (05-11-2026, DEV-DEPL-70)

- Cause: the resume did not check the helper contract and treated a PostgreSQL
  exit 1 as a certain refusal. Later dump generations did not check the space
  again; their fixed timeout could exhaust the watchdog. A failure after a
  partial deletion reported already deleted databases as kept, hid stderr and
  left an empty directory without a ledger.
- Fix: every destroy resume plan and apply requires `destroy-safe-options`,
  pointing to `shuttle helper update`. After exit 1, the OID is read again:
  confirmed absence, certain refusal or kept intent. Each generation checks the
  space and estimates its timeout from the size, within the watchdog's
  remaining time with a reserve for cleanup. An insufficient budget keeps the
  data. The report names only the objects still pending, explains the failure
  and keeps pg_dump's cleaned diagnostic. A state without a ledger is removed
  entirely. The tests also cover deleting the next database after a certain
  refusal.
- Compatibility: no consent is added to an old journal; resumes of other
  operations keep their usual path. Existing archives are kept. VM trials and
  the helper rollout are still to be done; no real host connection was used
  for these tests.

## The destroy resume reused a dump older than an interrupted intent (05-11-2026, DEV-DEPL-70)

- Cause: a drop intent persisted before the command started allowed an archive
  to be reused despite newer writes. A refused drop also left its intent
  blocking the following databases.
- Fix: each resume uses a new dump generation and keeps the old archives. The
  OID check still protects recreated objects. A completed native refusal
  clears its intent before the next database; a timeout, signal or unknown
  result keeps the intent for the resume. The test of a refusal followed by a
  reload failure checks that the resume keeps the ledger and the credentials of
  the kept objects, and detects the P2 mutation.
- Compatibility: no extra consent is inferred; missing databases are ignored
  and old archives are neither overwritten nor reused. Certain failures keep
  the normal retry.

## Destroy blocked the retry after a refused drop (05-11-2026, DEV-DEPL-70)

- Cause: a PostgreSQL refusal after a successful dump left the host in
  mandatory recovery despite the advice to run destroy again. The resume also
  reused an older dump with no drop attempt, and the inventory lines exhausted
  the 32-action limit with 11 databases and 11 roles.
- Fix: objects that were not deleted stay in the ledger with their
  credentials; the cleanup ends with a known error that allows a normal retry.
  A resume takes a new dump under another name, except for the database named
  by a drop intent already journaled, protected by its OID. The full inventory
  is separated from the single cleanup action and stays tied to the
  confirmation. The failure report keeps a timeout for its PostgreSQL reads.
  The tests use the helper's real stderr and the actual closing of the
  writers; refusals with no known proof are tested.
- Compatibility: previous archives are kept, errors other than a known refusal
  stay subject to recovery, and no drop consent is added. VM checks and trials
  must use the updated helper.

## The destroy simulation failed on missing optional volumes (05-11-2026, DEV-DEPL-70)

- Cause: the real VM test of an application without Redis or RabbitMQ hit the
  Docker message `volume managed-app_redis_data not found` on stderr. The
  stdout reader kept only `exit status 1`, which kept discovery from
  recognizing a missing volume or secret.
- Fix: subprocess reads keep stderr in the error, without mixing it with the
  parsed stdout. The test runs a real local process that reproduces the Docker
  streams and covers missing volumes, missing secrets, warnings and real daemon
  errors.
- Compatibility: the actual destroy and resume discovery already kept stderr;
  their behavior is unchanged. An error other than a missing object stays
  blocking, and the subprocess exit code is kept.

## Destroy could still delete databases without consent or a dump (05-11-2026, DEV-DEPL-70)

- Cause: deletion limited to the ledger had already shipped, but a plain
  `destroy --yes` still deleted its databases and roles without a prior backup.
  The first fix kept the ledger but blocked its resume, took the dump before
  draining and dated the plan before the reservation wait.
- Fix: databases, roles, credentials and the ledger are kept by default.
  Consent and simulation travel in the signed plan, dated after the
  reservation. Before any mutation, the space check requires the size of the
  databases plus a 10% reserve. Native dumps under the `postgres` uid follow
  the draining and come before the drops; only verified archives are published
  through a rename. A failure keeps every PostgreSQL object, finishes the rest
  of the destroy and closes the operation with an error and the retry command.
  The same signed plan cannot replay that known failure. A journaled dump start
  without confirmed success also forces keeping, even if the disk then prevents
  recording the failure.
  The resume no longer treats a kept ledger as unfinished cleanup; without a
  journal, it releases the reservation without touching the active
  application. Its preview and its report name the objects and the dump paths.
- Compatibility: the client refuses helpers without the required contract.
  Incomplete ledgers and journals without consent infer no ownership from the
  name. A role is kept as soon as a database is kept, even if that database
  only uses it to connect. Final archives are not purged automatically.
  Compose refuses both new options. The fleet ledgers, the VM scenarios and the
  helper downgrade policy are still to be checked; no automatic adoption is
  added.

## Redis 8 without REDIS_VERSION blocked updates and recovery (05-11-2026, DEV-DEPL-100)

- Cause: both readers required `REDIS_VERSION` in the image environment, while Redis 8 no longer declares it.
- Fix: when that variable is missing, the helper reads the version proven by `redis-server --version` in the exact image, with no network, a read-only file system, no capabilities, an unprivileged user and a bounded timeout. An unrecognized answer is refused and names the image; the tag never provides the version.
- Compatibility: existing variables keep priority, the major and downgrade checks stay unchanged, and recovery downloads no image. RabbitMQ keeps its metadata requirement, for lack of a verified binary probe. The real VM acceptance run is still to be done.

## Swarm announced no-new-privileges without applying it (05-11-2026, DEV-DEPL-76)

- Cause: `docker stack deploy` ignores `security_opt`. The helper only checked that it was present in the YAML and gave a false assurance of protection.
- Fix: new Docker installations set the daemon's `no-new-privileges` default before its first start. `doctor --strict` checks the running daemon's setting, and the helper no longer presents the ignored YAML key as a guarantee. No second service deploy is added.
- Compatibility: existing hosts and configuration files stay unchanged, with no implicit Docker restart. Enabling it on them requires maintenance and recreating the tasks, Caddy included. The doctor check covers new containers, not earlier tasks. Images that depend on setuid or file capabilities must be tested. The service's `NoNewPrivileges` field can stay false with this mechanism; the expected VM proof is `NoNewPrivs: 1` on the task processes. Compose and the explicit protections of the helper containers stay unchanged.

## A refused rollback overwrote the current release's manifest (05-11-2026, DEV-DEPL-91)

- Cause: the shared handling of `docker stack deploy` failures copied `previous.yml` over `current.yml`, even after a rollback that had not changed that file.
- Fix: only a `stack-apply` operation restores the `current.yml` content captured before it was written, after a Docker refusal or a non-convergence. An identical redeploy no longer takes back the old release from `previous.yml`; the emergency rollback also uses the captured content in an independent temporary file, even if restoring `current.yml` fails. That error stays attached to the failure returned to the client. If the temporary file cannot be prepared, `previous.yml` serves as a fallback only when its bytes match the captured content exactly. The rollback test now also checks that the current release stays intact after that failure.
- Compatibility: restoring a failed deploy and the behavior of a successful rollback stay unchanged; the test needs no access to a real Docker.


## A stuck candidate helper held the root lock forever (05-11-2026, DEV-DEPL-51)

- Cause: both probes waited for the candidate and its outputs with no limit; a child could keep the descriptors open after the candidate ended.
- Fix: a shared 30-second limit covers the retries and the collection on the path `helper update` actually calls; the unused migration probe is removed. The group is stopped before reaping the leader, without walking the host's processes. A detached descendant that keeps the output, or an unconfirmed stop, is reported for manual recovery.
- Compatibility: a migration intent stays intact after a forced stop: its identity does not prove the absence of a later partial mutation. The refusal tells a timeout from a signal, reads the intent before mentioning it and points to the administrator procedure in `docs/operations-recovery.md`; `--dry-run` no longer claims to inspect the host. A finalization failure no longer claims that the binary was replaced. With a missing or already finished intent, once the leader is reaped and the outputs closed, the failure before the rename clears only its own reservation and allows the signed recovery; any intent is kept. These observations do not rule out a silent detached descendant. After an administrator check, the procedure also covers a reservation with no intent or with an already finished intent, kept intact, only if the installed helper differs from the candidate. No protocol change; VM validation is still to be done.

## A Swarm secret declared as environment could be missing with no explanation (05-11-2026, DEV-DEPL-74)

- Cause: `expose: env` mounted a file and set `SHUTTLE_ENV_SECRETS`, but only the PHP presets' entrypoint exported its value. The documentation promised that export for any image.
- Fix: the local Swarm precheck warns before any host access, names the secrets and services involved, and explains how to keep or provide the entrypoint, or read the file with `expose: file`. The documentation describes this real contract. The shared validation stays silent for Compose, where `env_file` provides the variables directly with no export entrypoint.
- Compatibility: no entrypoint is injected and no secret is placed in the stack environment. An image whose behavior cannot be proven stays allowed, including with `--skip-build`. The PHP presets work unchanged and get the same contract reminder.

## The explicit rollback could downgrade Redis and RabbitMQ (05-11-2026, DEV-DEPL-91)

- Cause: `stack-rollback` deployed `previous.yml` directly, without the data
  protection already applied to the emergency rollback.
- Fix: both paths reuse the same decision on the live image before deploying.
  The rollback keeps Redis and RabbitMQ when needed and refuses if their live
  image cannot be established. The test inspects the manifest actually passed
  to the deploy, without contacting Docker.
- Compatibility: the kept files are not changed by this decision and keep the
  checks of their time; no new admission policy blocks an old stack. VM
  validation is still to be done.

## A successful command could be replayed before closing (05-11-2026, DEV-DEPL-92)

- Cause: after a lost SSH answer, the coordinator accepted a new `run` phase
  despite a success already journaled in the same open operation.
- Fix: under the mutation lock, any repeat of a successful `run` is refused
  explicitly before running, even after a client phase. The test reproduces two
  runs before the fix, with both locks.
- Compatibility: closing the success stays possible; refusals of terminal
  operations and known failures are kept, with no protocol change.

## Redeploying the same Compose commit overwrote the fallback release (05-11-2026, DEV-DEPL-93)

- Cause: the SHA served both as the image tag and as the release directory; preparation reused that directory, then the resume stopped the project when `current` carried the failed version.
- Fix: each attempt adds a timestamp to the release directory, whose exclusive creation refuses any existing directory before the manifest or secrets are written. The resume restarts the intact release that `current` points to without moving that link. The failed attempt can no longer carry its name; the resume path that claimed to handle that situation was removed. The tests explicitly detect a missing `down` on the first deploy and an attempt name identical to the source. Each manifest uses immutable attempt references: an unchanged image keeps the reference already running to avoid a recreation, while a changed image gets a new tag. New tags are created on the host from the image IDs without duplicating layers; retention deletes old tags and keeps the source aliases `--skip-build` needs. Rotation compares the source and keeps the rollback target when the same commit is redeployed (W, X, X keeps W).
- Compatibility: source aliases stay available for `--skip-build` and Swarm stays unchanged; Compose services now use the attempt tags. An old mutable source reference is replaced by an attempt tag at the cost of a single recreation per service. If the running images cannot be read, the CLI says so and uses the new tags. A failed first deploy with no healthy release still runs `down`; `deploy.auto_rollback: false` keeps its explicit behavior.

## The remote Compose build ignored the SSH port (05-11-2026, DEV-DEPL-95)

- Cause: the preflight used the configured port, but the Docker transport and the OpenSSH key lookup used only the host name.
- Fix: the Docker URI and the `ssh-keygen -lF` lookup name the same configured port, with the brackets IPv6 and `known_hosts` need.
- Compatibility: port 22 keeps the usual form for DNS names and IPv4; IPv6 URIs are delimited correctly.

## A signed stack could reach the host through its top-level sections (05-11-2026, DEV-DEPL-89, DEV-DEPL-90)

- Cause: the helper checked each service's mounts, but never the top-level
  sections passed to `docker stack deploy`, which runs as root. A local volume
  with `driver_opts` brought back a bind mount, and a `file` secret could make
  it read a host file. Code audit of 04-11-2026: no exploitation found, and a
  valid signed request was required.
- Fix: a stack entering the host is refused if it carries `driver_opts`, a
  volume driver other than `local`, a network driver other than `overlay` or
  `bridge`, an `env_file`, a top-level `configs` entry or a non-`external`
  secret. Nearly all top-level sections of a compose file go through the
  renderer unchanged: the client therefore applies the same check before the
  build, `--dry-run` included. `infra recreate` goes further before destroying
  the guest: it runs every local deploy check, renders the stack with fake
  digests and applies the helper policy to it, because a refusal after the
  destruction leaves no kept stack. `.env` serves only this check and does not
  join the `pvecli` environment. A local secret store therefore asks for its
  passphrase twice.
- Compatibility: a stack without these forms is unchanged, and `env_file` stays
  allowed in the compose file; the renderer removes it. A compose file with an
  NFS volume, a plugin or macvlan driver, a `file` secret or a `configs` entry
  is refused on the next deploy. Stacks already kept on the host are not judged
  again: rollback and resume stay possible, with the checks of their time. On
  the helper side, the check applies only after `shuttle helper update`.
- Still to do: a volume `name:`, or an `external` volume, secret or network,
  can still target an existing object of another application.

## `shuttle update` asked for a token nobody can get anymore (05-11-2026)

- Cause: the site that issued the download token was retired on 14-09-2026, but `shuttle update` still refused to go on without it, even with a public `SHUTTLE_SITE_URL` origin. The `shuttle license` command and its `internal/license` package also stayed in the binary although no feature depended on them (`Require` was called nowhere) and no release embedded a key.
- Fix: `shuttle update` presents no identifier anymore; the manifest signature stays the only check. `--token`, `SHUTTLE_DOWNLOAD_TOKEN` and `~/.shuttle/download-token` are gone. `shuttle license` and `internal/license` are removed: the public interface goes down to seventeen commands.
- Compatibility: a script that passes `--token` fails on an unknown flag. A manifest without a download URL is refused under that name, no longer as a rejected token. Signature verification, sha256, key revocation and `--recover` are unchanged.
- Still to do (DEV-DEPL-10): `shuttle update` still does not work on our releases. The published `latest.json` carries `assets`, the CLI expects `sha256` and `urls`, and nothing in the repository produces the `urls`. Measured during review: `malformed release manifest`. The gap existed before this removal. Until then, `make install` and `gh release download` remain the paths.

## Shorter Swarm promotion and a separate PHP vendor layer (01-11-2026, DEV-DEPL-83, DEV-DEPL-85)

- Cause: convergence got 55% of the SLO whatever the release (web, 90 s SLO: 49.5 s, failure on 01-11 while the task was healthy); `update_config` hard-coded `monitor: 10s` and `parallelism: 1`; `stack-reclaim` ran before the build; the generated PHP Dockerfiles copied vendor with the code (117 MB layer per release, measured on Core).
- Fix: a two-mode Swarm budget, picked by the helper before `docker stack deploy` (historical shares and a 120 s floor for a first release or a domain without a valid certificate; otherwise Caddy reload, origin proof and availability capped at 10 s, convergence up to 410 s); `deploy.update_monitor_seconds` (5 s by default) and `update_parallelism` per service; reclaim during a local build without push, push after the disk check; `deps` and `app-tree` stages in the Laravel and Symfony Dockerfiles. Compose unchanged.
- Still to do before release: e2e on a throwaway VM (rollback, vendor layer cached after a code release, measuring the wait of about 9 s after convergence).

## Re-convergence could break the edge certificates after a rollback (30-10-2026)

- Cause: `setup --adopt` reassigned the Caddy volumes to `10001:10001` before
  the Swarm update. On production-host, on 30-10-2026, the historical edge runs
  as root with `cap_drop: [ALL]` (read-only check): after a rollback, that root
  without `DAC_OVERRIDE` could no longer have read its mode 0600 certificates,
  and HTTPS for every app on the host would have gone down.
- Fix: before the ownership change, re-convergence records the owner of every
  path of the managed volumes (not only the root) in a private temporary file,
  and refuses to go on if the record is unreadable. The restore gives each path
  back its exact owner (whole lines are read: a name ending in a space stays
  intact); a path gone since the record is skipped without stopping the
  restore; a file created during the attempt takes the root's owner. After the
  return to the previous spec, it restores these owners before the HTTP and
  HTTPS checks, as soon as the failure is seen, without waiting for the end of
  the Swarm rollback (the old edge cannot start before). The safety net is
  armed before the first ownership change: any exit without a converged edge
  (precheck, deploy refused with an unchanged spec) also restores the owners.
  On an explicit rollback, the owners come back before the request, run with
  `docker service rollback --detach` so as not to wait for a task that cannot
  start. Volumes already at `10001:10001` are skipped.
- Proof: a real round trip on a Docker volume with the `caddy:2` image (root
  10001, subdirectory 1234:5678, root key 0600 in a path with a space): owners
  restored identically. Test of the generated script with a fake Docker, which
  checks the restore order before the HTTP check, that nothing is restored
  after a successful update, and that volumes already at `10001:10001` are
  skipped; validated with `sh -n`.
- Rollback recovery budget raised from 60 to 150 s: the e2e saw Swarm start the
  rollback task exactly 60 s after its creation in 2 automatic rollbacks out of
  6 (allocator restart), which reported a CRITICAL about 10 s before the edge
  came back.
- The re-convergence SSH timeout goes from 2 to 10 minutes: it covers the wait
  for the update (120 s), the recovery (150 s), the pull, the record and the
  probes; otherwise a slow rollback was cut before its report.
- E2E (throwaway VM 246, edge set up like production-host): without the fix
  (v0.0.62), edge stuck in `rollback_paused` 0/1 and `permission denied` on the
  certificates; with rc4, back to root, volumes and subpaths restored
  identically, same certificate (same serial number), then a successful
  adoption at `10001:10001`.
- Compatibility: the behavior of a fresh `setup` stays unchanged; only the
  re-convergence rollbacks in adoption restore the owners.

## The Go tests did not use the 16 cores (30-10-2026)

- Cause: `go test ./...` took about 98 s, of which 97.9 s in `internal/cli`
  for 1,067 top-level tests without `t.Parallel`. Three tests alone added up to
  59.9 s.
- Fix: `scripts/go-test-sharded.sh` compiles each package once, spreads its
  tests across concurrent processes and uses the previous durations to balance
  the next runs. The number of results is checked against the list before
  declaring success.
- Proof: on 30-10-2026, on the workstation (16 cores), `go test ./...` takes
  98 s and `scripts/go-test-sharded.sh -j 8` 32.9 s for 1,097 tests (3
  packages), with the same count. The remaining floor is the slowest test
  (30 s).
- Defect fixed at integration: `-test.run` passed the regex as a separate
  argument, which tests that read `os.Args` took for a command; the regex is
  now passed as a single `-test.run=...` token.
- Compatibility: `make test` and the tests stay unchanged; `make test-fast`
  adds the new parallel run.

## Docker 29 could block destroy and recovery (30-10-2026)

- Cause: the e2e on VM 246 with Docker 29.9.2 showed that inspecting missing
  volumes, secrets, services and networks returned "<type> <name> not found".
  The helper only recognized the old "no such <type>" message. A destroy
  without Redis, RabbitMQ or a database then failed into `recovery_required`,
  blocked the host's deploys and also kept `shuttle operations recover` from
  finishing.
- Fix: a shared predicate recognizes both Docker formats and checks the object
  type to rule out other "not found" errors.
- Proof: targeted tests for the Docker 29 and historical messages, unrelated
  errors and the ban on direct text comparisons.
- Compatibility: the old messages stay recognized and no other deletion or
  recovery step changes.

## Destroy refused every Swarm stack because of the stop duration format (30-10-2026)

- Cause: the helper read `StopGracePeriod` with the raw Docker template, which
  renders a Go duration (`10s`), while its parser accepts only nanoseconds.
  `docker stack deploy` sets 10s on every service: the e2e of 30-10-2026
  (Docker 29.9.2, throwaway VM) saw `invalid Docker stop grace period "10s"`,
  a destroy in `recovery_required` and the whole host blocked.
- Fix: the helper requests `{{json ...StopGracePeriod}}` (nanoseconds, `null`
  if absent), and `null` means the 10 s default.
- Proof: parser tests (nanoseconds, `null`, refusal of `10s` and of an unknown
  token); `{{json}}` output checked on the VM: `10000000000`.
- Compatibility: active after `shuttle helper update`.

## setup --adopt failed on a Caddy script left in /tmp (30-10-2026)

- Cause: `setup` drops `/tmp/shuttle-caddy-volumes.sh` as root 0600. The
  adoption claim cleaned the other staging files but not this one: in a sticky
  `/tmp`, the adoption's sudo user could not replace it (`mv: cannot move ...
  Operation not permitted`, e2e of 30-10-2026 on a throwaway VM), and the edge
  re-convergence stopped.
- Fix: the file is added to the cleanup, and a contract test requires every
  fixed `/tmp/shuttle-*` path that setup or adoption sends to be listed there.
- Proof: `TestAdoptionClaimRemovesEveryStagedUpload`.
- Compatibility: no action required.

## The host sweep never deleted an image pulled by Swarm (30-10-2026)

- Cause: with the containerd image store (Docker 29), Swarm names a pulled
  image `busybox:1.36@sha256:...`. `docker image ls` shows the tag, but
  `docker image rm busybox:1.36` answers "No such image": the DEV-DEPL-68 sweep
  therefore kept every replaced third-party image, noting it only in the helper
  log.
- Fix: when the tag alone does not resolve, the sweep tries the digest-qualified
  names recorded at plan time, still without `--force`; an "image in use"
  refusal tries nothing else.
- Proof: e2e on a throwaway VM (Docker 29.9.2) that reproduced the defect, test
  `TestRemoveRootHostImageRefFallsBackToPinnedDigestName`.
- Compatibility: no protected image enters the plan; only the name used to
  delete it changes.

## Destroy could block operations on the whole host (30-10-2026)

- Cause: after `docker service rm`, Swarm could still keep a stopped task
  container that referenced a volume. The helper checked only running
  containers, imposed a fixed 30-second timeout, then failed on a temporarily
  "in use" volume. The parser did not strictly enforce the nanosecond stop
  duration contract. A stop in the middle of a `dropdb` could also leave the
  name pending after the actual deletion, then target a recreated database.
  PostgreSQL child processes could outlive the deadline, a resume could
  rediscover a volume created after its snapshot, and PostgreSQL deletion
  failures could be followed by the journal's deletion. Finally, recovery did
  not see the credentials still to clean after the state or the route was
  deleted. The global `destroy` operation then went into `recovery_required`
  and blocked the host (demo-prod, 30-10-2026 00:07 UTC).
- Fix: wait until every container of the stack is gone, remove only the old
  tasks carrying the Swarm label, and check the ownership labels before each
  volume deletion. The stop duration Docker provides sets the bound to the
  largest `stop_grace_period` plus 30 seconds, capped at five minutes; the
  discovery, removal, PostgreSQL and Caddy reload commands respect the
  journaled deadline. PostgreSQL runs in a process group; cancellation kills
  the group and `WaitDelay` bounds the draining of the pipes. Before each
  PostgreSQL deletion, the journal keeps the type, the name and the OID. A
  resume settles an absent object without deleting it a second time, and keeps,
  with a report, any object recreated with another OID. After preparation, the
  resume handles only the volumes still listed in the journal. A failure leaves
  the objects pending and forbids deleting the journal until every list and
  step is finished. The route is finished only after the Caddy directory is
  synced. Recovery finishes the signed destroy, even if the visible resources
  are already gone, or releases with no action an operation whose journal is
  missing and whose remainder is empty. The confirmed plan proof ties the
  inventory and the journal to the approval.
- Volume resume: a journaled name whose volume is already gone (Docker deleted
  it just before the interruption) or that now belongs to another app is
  settled in the journal. Before, it stayed pending and blocked the destroy
  from closing forever.
- Kept PostgreSQL role: a role whose deletion fails because a kept database
  depends on it is recorded as kept in the journal, leaves the pending list
  with its deletion intent, and keeps its credentials. The resume can finish
  instead of repeating "PostgreSQL removal remains pending".
- Proof: the targeted tests cover the discovery deadline, draining and its
  limits, the volumes owned by the application, keeping a volume labeled for
  another application, resuming only journaled volumes, ending a stuck task
  with a descendant, reconciling an interrupted drop by OID, keeping the
  journal while objects are pending, syncing the Caddy directory, resuming with
  or without remaining resources, closing the writers, the capability refusal
  and every operation type the CLI reserves. The operator e2e on a throwaway VM
  is still pending.
- Compatibility: the fix is active after `shuttle helper update`. Until then,
  the CLI refuses `shuttle destroy` on that host and points to the helper
  update. The other operations and the global nature of `destroy` stay
  unchanged.

## A failed first release could block the application for good (30-10-2026)

- Cause: after a secrets phase, a preflight refusal could leave a `deploy`
  operation in `recovery_required` with no manifest or service. For a first
  release, the state of the services alone did not tell a release that never
  converged from one that converged and then degraded after a late failure.
  The global stack deletion could also destroy stack secrets, and removing a
  Caddy route without syncing its directory could make it come back after a
  crash (errortrack, 30-10-2026).
- Fix: a proof of closed writers and a baseline with no release allow a release
  with no action if no manifest or service exists. The helper writes `pending`
  before the Docker apply and replaces it with `converged` only after it
  succeeds. A confirmed deletion of the labeled services and networks requires
  a readable journal, tied to the manifest, that says `pending` or
  `not-converged`. A converged release, or an old journal without a marker,
  follows recovery by reapplying. An unreadable deletion journal blocks
  mutations. Volumes, every secret and the databases are kept. After a route is
  removed, recovery syncs the Caddy directory before reloading Caddy and
  clearing the resume flag. Both deletions keep their proof until the fsync
  succeeds.
- Proof: the tests `TestRecoveryFirstReleaseRefusedAfterSecretsPhaseIsReleased`,
  `TestRecoveryFirstReleaseWithServicesButNoManifestStaysUnresolved`,
  `TestRecoveryFirstReleaseThatNeverConvergedIsRemovedNotReplayed`,
  `TestRecoveryFirstReleasePendingAfterDockerRejectionIsRemoved`,
  `TestRecoveryFirstReleasePendingAfterHelperInterruptionIsRemoved`,
  `TestRecoveryFirstReleaseThatConvergedThenDegradedIsReapplied`,
  `TestRecoveryFirstReleaseInternalApplicationDoesNotTouchCaddy`,
  `TestRecoveryFirstReleaseDirectorySyncFailureIsRetriedAfterRestart`,
  `TestRecoveryFirstReleaseCaddyDirectorySyncFailureIsRetried`,
  `TestRecoveryFirstReleaseThatConvergedIsKept`,
  `TestRecoveryFirstReleaseUnreadableOperationJournalIsRefused`,
  `TestRecoveryFirstReleaseUnreadableRemovalJournalIsRefused`,
  `TestRecoveryFirstReleaseRemovalRefusesAChangedCurrent`,
  `TestRecoveryFirstReleaseIgnoresAnUnknownCurrent` and
  `TestRecoveryReapplyDoesNotForceUnconvergedServices` cover these paths.
- Compatibility: the helper-side change reaches the host only after
  `shuttle helper update`, a command usable during `recovery_required`.

## A redirect could divert the registry's privileged deletion (30-10-2026)

- Cause: the root helper's HTTP clients followed the loopback registry's
  redirects. A 307 answer could pass a DELETE on to another target, then have
  its 202 answer counted as a successful deletion.
- Fix: every HTTP client of the root registry uses a shared constructor that
  refuses redirects. 3xx answers fail the read or the deletion, and the
  deletion error keeps the HTTP code.
- Proof: the `TestRootRegistryRedirect*` tests check the redirects of the
  DELETE, the catalog, the HEAD and the health check with `httptest` servers on
  loopback. `TestRootRegistryHTTPClientsRefuseRedirects` protects the shared
  constructor against the return of ad hoc clients.
- Compatibility: after a cleanup error, the successful promotion keeps its
  deferred cleanup behavior. The fix is active when
  `/usr/local/libexec/shuttle-root` matches this version, after
  `shuttle helper update`.

## Deploys and remote operations negotiate their coordinated outcomes (30-10-2026)

- Cause: `shuttle deploy` and `shuttle run` reserved an operation before
  checking that the helper could handle the infrastructure image audit and
  refuse a finished operation without mutation. With an old helper, the failure
  ended in `recovery_required` without naming the update needed.
- Fix: negotiate `infra-images-audit` and `operation-refusal` before any
  reservation. A test guard requires every action and audit mode of the root
  plan to declare a capability or belong to the coordinated v0.0.20 base.
- Proof: targeted tests check the deploy/run capabilities, the message for a
  v0.0.47 helper, the current helper's compatibility and the coverage of the
  actions and audit modes.
- Compatibility: every host whose helper is v0.0.60 or older must run
  `shuttle helper update` once before `shuttle deploy` or `shuttle run`, even
  if its helper already accepts the audit and the refusal. That command stays
  usable if an operation is already `recovery_required`. Rollback, backups,
  destroy and secret sync are not affected by this requirement.

## Resume commands lost the target's configuration (30-10-2026)

- Cause: resume errors were built far from the Cobra commands and kept neither
  the `--config` path nor the invocation's `-e` override. In a repository with
  several targets, the copied command could therefore read another
  configuration.
- Fix: record once, in the root `PersistentPreRun`, only the config and env
  flags that were explicitly set, then add them to every resume command. Values
  that need shell protection are escaped.
- Proof: the targeted tests cover the forms with and without flags, shell
  escaping, run errors and the refusal of an automatic resume.
- Compatibility: without `--config` or `-e`, the messages keep their current
  text. The printed commands always use `-e`, whatever form the invocation
  used.

## Command incidents hid their cause (30-10-2026)

- Cause: the monitoring commands kept the process error, but their fixed
  summaries dropped it. For UFW in production, the incident only said the
  posture could not be inspected, while stderr reported a read-only file system
  on `/run/ufw.lock`.
- Fix: add to the summary and to the `command_error` evidence a bounded,
  cleaned excerpt of the command error, with secrets redacted. States and
  healthy paths stay identical.
- Proof: the tests cover the UFW case, the stderr extraction, cleaning and
  redaction, as well as Docker, the registry, PostgreSQL, sshd and fail2ban.
- Compatibility: readiness-based checks stay without details; handling them is
  a separate follow-up.

## A reservation stayed stuck after its SSH answer was lost (30-10-2026)

- Cause: the CLI created a new ID for each attempt. If the helper had written
  the reservation before an SSH cut, the CLI gave up without knowing its ID.
  The active reservation blocked incompatible operations for its 35-minute
  lease, then required a recovery.
- Fix: the CLI reuses a single ID and sends the signed plan again up to three
  times when the remote command may have started without returning a status.
  If the result stays unknown, the error gives the ID and the control and
  recovery commands. The helper recognizes, under lock, a finished
  `writers-initialize` phase and treats it as successful with no new phase and
  no new baseline observation.
- Proof: the targeted tests cover the lost answer, reusing the ID after a
  temporary refusal, final refusals, the recovery hint and the single
  initialization of the writers.
- Compatibility: the CLI part works with any helper. With an old helper, a lost
  answer can replay the initialization, which the writer store makes idempotent
  for the same baseline. On error, the CLI names the ID and the recovery
  command. Avoiding the duplicated phase and observation is active once
  `/usr/local/libexec/shuttle-root` is replaced by this version. No capability
  check is added.

## Stopped Swarm history kept manifests of deleted versions (30-10-2026)

- Cause: stopped history containers kept their host image from being deleted
  and also kept their manifest in the registry.
- Fix: the registry manifest of an old version referenced only by a stopped
  Swarm history container is now deleted, while its image stays on the host.
  Among the active state snapshots, only the failure of the first one stops the
  repository. A read-back failure is tied to its tag, then the next one tries a
  new snapshot. Steps with a recorded result are not counted as not attempted.
  A HEAD error blocks only the unreadable tag, unless the protection depends on
  a kept or active alias. A failed host image inventory is reported only once
  at the repository level, even with no old tag, and lets the independent
  registry evaluation go on. HTTP 405 suspends the following registry deletions
  of the repository. The summary also counts repository errors and steps not
  attempted.
- Proof: the targeted tests check the separation of active and stopped
  references, the resume after two snapshot failures, counting only steps not
  attempted, isolating a HEAD error, reporting a failed host inventory with no
  old tag, and the registry going on.
- Compatibility: only the plan's exact repositories stay eligible, and
  manifests used by a service, a task or an active container are kept. A host
  image referenced by a stopped history container stays on the host.

## The pre-deploy only reclaimed images published by Shuttle (30-10-2026)

- Cause: the disk refusal measured the whole root file system, but the cleanup
  before deploy only saw the local registry's images and those of the Shuttle
  infrastructure. Old images of the other Swarm services and their stopped task
  containers stayed on disk.
- Fix: the pre-deploy removes stopped task containers only if a newer task of
  the same service and the same replicated slot runs on this host. For a global
  service, that newer task must run on the same node. If the slot or the task
  order is unreadable, the container stays intact. The pass then removes truly
  dangling images and old references of repositories used by a current Swarm
  service, older than 24 hours and with no container, rollback reference or
  service reference.
  Digest-only references also follow their repository's eligibility. Each
  deletion is shown to the operator.
- Protection: no image used by a container, a kept stack or a current or
  previous Swarm spec is deleted. The host pass leaves the local registry's
  images to the release pass. A previous spec protects its rollback images
  without making its old repository eligible. Images younger than 24 hours and
  repositories no current service uses stay intact. Reading an empty kept
  infrastructure set is valid for the host pass when the Swarm references
  provide the protection; the infrastructure-only sweep still refuses it. The
  commands never use `--force` and touch neither volumes, nor networks, nor the
  build cache.
- Proof: regression tests for the change from repository A to B, the unused
  digest-only repository and the host pass with a real reader and an empty kept
  set. The container tests cover different or unreadable slots and an older
  active task.
- Compatibility: this pass is enabled on a host after `shuttle helper update`.
  Cleanup errors stay warnings and do not block the deploy. Other unused
  repositories will be handled by the `doctor --disk` slice after explicit
  consent.

## Adoption fixes the inherited shared Caddy (30-10-2026)

- Cause: `setup --adopt` treated the existing Caddy service as already
  converged, even when its container ran as root with a writable file system
  and an old image. Moreover, the check required `NoNewPrivileges` after
  `docker stack deploy`, while Docker's Swarm conversion does not set that
  field. TLS recovery on the IP address could also fail although a domain was
  back, and the inventory read only a fixed fragments directory. An update
  could be reported successful without checking HTTP on port 80, a
  `docker stack deploy` error could exit without examining the service, and
  the live HTTPS check came after writes on the host.
- Fix: the plan compares the user, the read-only file system, the
  capabilities, the image and the sources of the `/data` and `/config` volumes.
  Unexpected sources are refused before any mutation. `NoNewPrivileges` is
  removed from drift detection and from the post-update checks, because this
  Swarm path cannot apply it. The domains are derived from the effective Caddy
  configuration, including imports expanded by `caddy adapt`. Before any write
  on the host, an HTTPS domain must answer, and the domains that pass that
  check form the reference kept for the whole adoption. After the host steps,
  each must still answer before the edge is replaced; a loss leads to a refusal
  with no replacement.
  A deploy error inspects the service: if its spec did not change, the error is
  returned without rollback; if the spec changed or cannot be read, recovery is
  started.
  After the replacement, HTTP on 80 and HTTPS on 443 for each domain of that
  initial reference must succeed within a bounded time. Any failure goes
  through the rollback, reported as restored only after the same traffic
  checks; otherwise the recovery failure is explicit.
- Proof: targeted tests of the shell program with simulated Docker and curl
  answers. They cover two initially healthy domains, one of which stops
  answering after the host steps, working HTTPS with HTTP 80 failing, a
  non-zero deploy after the service changed, a non-zero deploy without change,
  the HTTPS refusal before writing, recovering ports and domains, refusing an
  undeclared certificate volume, drift limited to capabilities and the later
  checks of every hardening property.
- Compatibility: existing hosts are fixed with
  `shuttle setup --adopt --dry-run`, then `shuttle setup --adopt --yes`.
  `caddy.data_volume` must match the existing certificate volume if its name is
  not the default one. The command also refuses a drift if the effective
  configuration provides no verifiable domain or if no domain answers before
  the host changes. The later check covers the user, the image, the read-only
  file system and the capabilities; `NoNewPrivileges` stays out of reach of
  this Swarm path. During the few seconds of the stop-first update, the edge is
  unavailable on ports 80/443.

## Swarm services stayed stopped after a reboot (30-10-2026)

- Cause: `on-failure` did not restart a task stopped cleanly by SIGTERM during
  the host shutdown. The three-attempt limit could also be reached before
  native PostgreSQL or Redis was ready at boot.
- Fix: application services and the enabled Redis and RabbitMQ services now
  use `condition: any`, a 5 s delay and `max_attempts: 0`. Job tasks keep
  `on-failure`.
- Proof: the `TestSwarmRestartPolicy` test checks the application services,
  Redis, RabbitMQ and the job exception.
- Compatibility: this policy reaches an existing host at the next deploy of
  each application. Before that, after a reboot, restart an application stuck
  at 0/1 with
  `sudo -n docker service update --force <app>_<service>`.

## Destroy deleted a PostgreSQL database Shuttle had not created (30-10-2026)

- Cause: `shuttle destroy` always added the PostgreSQL name derived from the
  application to the databases and roles to delete. For `demo-agent`, this
  deleted `demo_agent`, a production database created by Ansible. Objects
  created by Shuttle before the ledger did not prove either that the name
  belonged to the application.
- Fix: only objects in the application's ledger can be deleted. An existing
  derived object that is not listed is kept and reported, and credentials
  claimed by another application stay intact. A kept role also keeps its Docker
  Secret and its password file. A deletion failure stays listed so that a
  second `shuttle destroy` can retry. Managed deploys also refuse to change an
  existing derived role or database with no ledger entry, without automatic
  adoption.
- Credentials of roles whose deletion can be retried stay available until the
  next `shuttle destroy`, including for the derived role.
- The `stack-apply` preflight refuses an unlisted derived role or database
  before creating any infrastructure volume or Secret.
- Pre-run backups and the backup cycle also require the `destroy-ledger-only`
  capability for an application with a managed database.
- Proof: the targeted tests cover the existence probes, the provisioning
  decision, retryable deletions, keeping secrets, the durable cleanup order and
  the refusal of an old helper.
- Compatibility: the fix is active when `/usr/local/libexec/shuttle-root`
  matches this version, installed by `shuttle setup`, `shuttle setup --adopt`
  or `shuttle helper update`. Before that, the CLI refuses `destroy` and deploys
  with a managed database on that host. An object created by Shuttle before the
  ledger must be added by hand to `/var/lib/shuttle/apps/<app>/postgres.json`
  before the next deploy.

## The `postgres_backups` value was validated but had no effect (30-10-2026)

- Cause: validation required 7, but the backup script always deleted archives
  beyond 7 without reading that setting.
- Fix: accept 1 to 7, with 7 by default, then write each application's value to
  a private root file. The script keeps the largest number declared on the host
  and ignores malformed files with a message. The migration replaces the two
  known distributed scripts and still refuses a locally modified policy. Script
  and value are applied on every `shuttle setup`, outside the run-once steps: a
  host already installed (marker `31-postgres-backup` present) gets them at the
  next setup, and a change to `postgres_backups` takes effect the same way.
- Proof: the targeted tests cover the configuration bounds, retention run on
  fake archives and the migration of the distributed policies.
- Compatibility: omitting it or setting 0 keeps the historical default of 7;
  `min_free_percent` stays fixed at 20.

## Declared tmpfs sizes were replaced by 64 MiB (29-10-2026)

- Cause: the secure normalization removed each path's options, then set every
  mount to 64 MiB, including `/tmp:size=256M`. Chromium could fill that volume
  with its shared memory files and stall its CDP calls with no container OOM.
- Fix: keep `size` in bytes or binary units, refuse invalid values and
  contradictory declarations. The limit stays the existing helper's: 512 MiB.
  No change to the remote helper is needed.
- Proof: the full normalization test reproduces the replacement before the fix
  and then keeps 256/128 MiB and the 64 MiB default. Invalid sizes are refused.
  `make test` and `make ci` pass (tests, race, vulnerability analysis, shell
  contracts, Linux vet and macOS target). The independent review gives GO with
  no P0/P1/P2. Residual P3: the 512 MiB ceiling stays declared separately in
  the client and in the existing helper.
- Compatibility: without an explicit size, mounts keep the 64 MiB default. The
  file system stays read-only, with the same path and privilege limits.

## Index by version (v0.0.40 to v0.0.59)

Each entry below is listed under the first published release that contains it,
computed from git. Tags v0.0.43 to v0.0.46 and v0.0.57 have no GitHub Release:
their content is listed under the next published release.

- **v0.0.59**, 28-10-2026
  - Releases are published from the maintainer's machine until November
  - The adoption dry run reported the local registry as a port to open
  - Setup with --adopt ignored SSH keys declared under Match
  - setup --adopt refused the Caddy edge of earlier generations
  - Doctor reported a private database as public because of reject rules
- **v0.0.58**, 28-10-2026
  - Release v0.0.57 did not compile for macOS
  - The registry and RabbitMQ failed right after a healthy deploy
  - Setup could fail in the middle of SSH hardening, or on an apt lock
  - Stale infra digests polluted setup and deploy, and the first deploy reported a false lag
  - `doctor --strict` refused internal applications and Ubuntu hosts did not follow the announced policy
  - Running setup again on a Shuttle VPS gave an opaque SSH refusal and a false cutover
  - Installing monitoring enabled a missing webhook and left out the SSH operator
  - Creating a backup failed on a correctly configured host
  - The first deploy on a new host announced a deferred cleanup
  - Monitoring alerted during a deploy, and its Discord alerts were unreadable
- **v0.0.57**, 28-10-2026, no GitHub Release: content shipped by the next one
- **v0.0.56**, 28-10-2026
  - Old Redis, RabbitMQ and Caddy images piled up on the node
  - A slow deploy did not say why
- **v0.0.55**, 28-10-2026
  - The loopback registry sweep could delete another application's manifests
- **v0.0.54**, 28-10-2026
  - A code-only deploy spent 70 seconds reloading an already published image
- **v0.0.53**, 27-10-2026
  - The monitoring security.ufw check was always `unavailable` under the timer
- **v0.0.52**, 27-10-2026
  - The node image sweep freed almost nothing
  - Monitoring alerts failed silently on a Discord or Slack webhook
- **v0.0.51**, 27-10-2026
  - A failed deploy after an emergency rollback showed three misleading errors and never the recovery command
  - A failed helper update hid the real cause behind a generic message
- **v0.0.50**, 27-10-2026
  - Setup killed an orphan sshd without saying so when it succeeded
  - The emergency rollback of a failed deploy could downgrade Redis or RabbitMQ
  - The helper did not sync the directory after replacing current.yml or previous.yml
  - setup failed on a fresh Ubuntu 24.04 when an orphan sshd held port 22
- **v0.0.49**, 27-10-2026
  - Recovery left current.yml pinning an old Redis image
  - A failure before promotion blocked deploys for good
  - RabbitMQ never started with the generated password secret
- **v0.0.48**, 27-10-2026
  - Recovery could downgrade Redis on its persistent data
  - A failed run could block every operation of its application
  - A PostgreSQL migration could start without a recent backup
  - `shuttle init` could not generate an internal application
  - Infrastructure pins became stale again
  - `shuttle init` still generated Caddy 2.10.2
- **v0.0.47**, 24-10-2026
  - A kept Redis could receive no security fix
  - A cancelled env-only or secret-only deploy could be reported as successful
  - CI jobs were skipped from a feature branch
  - Deploys can prepare their secrets with Hashvault
  - `shuttle logs` reads each task separately
  - A deploy cancelled by the availability probe can be recovered
- **v0.0.46**, 22-10-2026, no GitHub Release: content shipped by the next one
- **v0.0.45**, 19-10-2026, no GitHub Release: content shipped by the next one
- **v0.0.44**, 19-10-2026, no GitHub Release: content shipped by the next one
- **v0.0.43**, 19-10-2026, no GitHub Release: content shipped by the next one
- **v0.0.42**, 19-10-2026
  - Large log volumes ended in an opaque SSH timeout
- **v0.0.41**, 19-10-2026
  - A relative dockerfile is read from its build context
  - make install no longer keeps shuttle.previous
  - existing-stack: faster deploy with no needless outage
  - Old existing-stack releases filled the disk
  - Updating an existing stack without replacing its architecture
- **v0.0.40**, 15-10-2026
  - A PWA behind `basic_auth` no longer asks for the password in a loop
- **next release**
  - CI and release are back on GitHub runners

## Releases are published from the maintainer's machine until November

On 28-10-2026, GitHub refused to start the v0.0.59 release job (`recent account
payments have failed or your spending limit needs to be increased`), and the
self-hosted runners had been retired the same day: the tag was pushed, but no
binary was published. `scripts/release-publish-local.sh <tag>` does here what
the workflow does after its gate: a signed build of the four targets, checks of
the checksums, the version and the `latest.json` signature, then the GitHub
Release. It refuses a dirty tree, an unpushed tag, an existing release or a
signing key outside mode 0600. `release-verify` also reads the `assets` table
that `build-go.sh` writes into `latest.json`: until then it rejected every
published manifest. v0.0.59 was published this way. The binaries and their
verification are identical to the workflow's; the script goes away when the
hosted minutes come back.

## CI and release are back on GitHub runners

The VPS self-hosted runner is retired. The `CI_RUNNER` variable no longer
exists: CI and release run on `ubuntu-latest` again, and the macOS job is back
in the matrix. The workarounds specific to that runner (ripgrep without sudo,
`gh` downloaded when missing, `sudo -n` in the ci-local shim) are removed.

## The adoption dry run reported the local registry as a port to open

On 28-10-2026, `shuttle setup --adopt --dry-run` on production-host listed port
5000 among those `40-runtime` would close. That port was the Shuttle registry's,
published as `127.0.0.1:5000->5000/tcp`; the advice to add it to
`access.allowed_public_tcp_ports` would have opened the registry in UFW. The
survey lost the bind address and kept only the port. It now reports the
address with the port and ignores IPv4 and IPv6 loopback binds, while
non-loopback binds stay reported. Old `published-port=<n>` lines stay accepted
for compatibility.

## Setup with --adopt ignored SSH keys declared under Match

On 28-10-2026, `setup --adopt --target ops@198.51.100.30` failed with
`ssh: unable to authenticate, attempted methods [none publickey]`, while
`ssh -G ops@198.51.100.30` selected `~/.ssh/id_ed25519_demo_ops`. The parser
kept the state of the previous `Host` block and ignored `Match`, so the key and
`IdentitiesOnly yes` were not applied. The `all`, `host`, `originalhost` and
`user` criteria are now evaluated together. An unknown criterion closes the
block so that a key from that block is not used by another host. `Host` blocks,
the first value obtained and the accumulation of `IdentityFile` keep their
existing behavior.

## setup --adopt refused the Caddy edge of earlier generations

On 28-10-2026, `setup --adopt --yes` on production-host prod stopped on
`setup found caddy running as "caddy@sha256:504a44d7...", which is not an
official image pinned by digest`. Generations before v0.0.58 deployed the
shared edge in that digest-only form, the same one `init` wrote in the configs
and that resolution already treated as unset. It is the official image by
digest: it simply carries no major, so the default major (Caddy 2, the only
one) applies, to the setup probe as to reading the kept images at deploy time.
Redis and RabbitMQ in that form stay refused: their running major protects
their data.

## Doctor reported a private database as public because of reject rules

On 28-10-2026, `doctor --strict` on demo marked `runtime.database_bind_hba` as
failed while PostgreSQL listened only on 127.0.0.1 and the Docker bridge, with
scram-sha-256. The only rules reported were the standard closing rules
`host 0.0.0.0/0 reject`, `host ::/0 reject` and `local reject`: the check
treated any rule other than peer or scram as permissive, including those that
refuse the connection. A reject rule can never open access, so it is ignored.
A public scram-sha-256 rule and a line in error stay violations.

## Release v0.0.57 did not compile for macOS

The v0.0.57 release workflow failed on the darwin cross-compilation:
`internal/cli/root_helper.go:345: undefined: rootStackFirstRelease`. The
variable was declared only in a `_linux.go` file but read by shared code, and a
shared test called a Linux-only function. Pull request CI has compiled only
for Linux since the macOS job was paused (DEV-DEPL-38), so nothing caught it
before the tag. The variable now lives in the shared file, the test moved to
`_linux_test.go`, and CI now vets every release target (darwin amd64 and
arm64, linux arm64). No v0.0.57 binary was published; v0.0.58 is the first
release of the batch.

## The registry and RabbitMQ failed right after a healthy deploy

On 28-10-2026, the VM acceptance run on Ubuntu 24.04 and Debian 13 showed that
the collector reported the registry restarted before its `healthy` state and
its HTTP answer on `127.0.0.1:5000/v2/`. `doctor --strict` then failed, and
passed a few seconds later. The helper now waits for both proofs for at most
30 s and reports a restart failure if they do not arrive.

On the first deploy, the cold pull left RabbitMQ in `Starting` after the
planned 16.5 s convergence wait. Since the total SLO is not evaluated for a
first release, the helper gives its convergence a 120 s floor. The SSH ceiling
covers that wait, the other waits and the margin; later releases keep exactly
their planned wait. No field of the signed plan changes.

## Setup could fail in the middle of SSH hardening, or on an apt lock

In the e2e of 28-10-2026 (fresh Debian 13 VM), setup failed with
`post-hardening signed audit failed: dial tcp 198.51.100.32:22: connect:
connection refused; CRITICAL: automatic SSH root rollback failed`, while the
host was correctly hardened: sshd had taken a SIGHUP in the very second setup
sent the audit (DEV-DEPL-64, cause finally proven by the sshd journal). The
connection that follows the hardening, the audit and the rollback now retry,
for at most 30 s, only on `connect: connection refused`: a refused connection
proves nothing ran, so the signed envelope was not consumed. Any other error
stays immediate.

On a fresh Ubuntu 24.04, setup cut SSH in 5 tries out of 7 (cause measured on
28-10-2026): at first boot, needrestart restarts ssh.service during
cloud-init's apt updates. When setup then stopped `ssh.socket`, the unit went
inactive but systemd kept its `MainPID`, which still pointed to that sshd,
still bound to port 22. The orphan listener cleanup spared the `MainPID`, the
restart could not bind the port, systemd deleted `/run/sshd` and the host
refused every connection. The conversion now stops `ssh.service` explicitly,
and spares the `MainPID` only if the unit is really active. On failure, it
frees the port, recreates `/run/sshd`, gives the port back to `ssh.socket` and
checks that a systemd listener is listening before saying so. It also waits for
cloud-init to finish. Setup started during cloud-init also failed on
`E: Could not get lock /var/lib/dpkg/lock-frontend`. It now waits for cloud-init
to finish, and a `50shuttle-dpkg-lock` drop-in makes every apt call wait for
the dpkg lock (600 s) instead of failing. Finally, a refused setup no longer
prints the whole options help after the error, which drowned the `--adopt`
command to copy.

## Stale infra digests polluted setup and deploy, and the first deploy reported a false lag

After a few days, the Caddy, Redis, RabbitMQ and registry digests embedded in
v0.0.56 were already behind or impossible to verify. Setup and deploy then
printed WARNING lines, and installed the old digest anyway. The CLI now
resolves the official tags on Docker Hub before generating the signed stack.
Redis and RabbitMQ keep their kept major; a next major is reported as
information and requires an explicit migration. The stack keeps the exact
digest for rollback and recovery. An existing host keeps its current digest if
Docker Hub is unreachable; a new host gets an explicit error. Old
configurations that contain only a Caddy digest are migrated silently to the
major tag. Registry references in plans are validated on the stack-apply path
and right before they are used. Setup and deploy refuse version downgrades and
implicit major changes, then converge the Shuttle container while keeping its
named volume after checking its mount and its security options. Recovery reads
RepoDigests from the inspection of the image the container identifies. Setup
treats a host as new only after confirming that no stack, registry or kept
manifests exist on the host; otherwise the audit of the kept images must
succeed. Explicitly configured tags stay exact.

The first deploy can exceed the total SLO during the cold pull: the v0.0.56
promotion measured 33.46 s for a 30 s budget, 19.05 s of it for the promotion.
The helper now reports `first_release` and the CLI shows the time without
evaluating that SLO for the first release. Later deploys keep the existing
measurement and signal. Answers from old helpers stay compatible.

## `doctor --strict` refused internal applications and Ubuntu hosts did not follow the announced policy

On 28-10-2026, a VM acceptance run with v0.0.56 showed two refusals on a
freshly prepared host: the readiness audit required a public domain for an
`expose: internal` application, and the update check still found the general
APT origin provided by Ubuntu 24.04. The audit now accepts an empty domain
only with an empty health path; the helper checks the labels of the deployed
services, refuses any inconsistent publication, then marks TLS, HSTS, DNS and
public health as not applicable with explicit evidence. Non-empty domains keep
their existing validation.

Setup now writes, outside the `10-base` checkpoint, a security-only Shuttle
drop-in suited to Ubuntu 24.04 or Debian 13, with automatic reboot disabled.
The comparison before replacement makes convergence repeatable and lets
`shuttle setup --adopt` fix an already prepared host. `doctor` keeps a strict
check and names that command to fix a missing policy; the files the
distribution provides stay intact. The other audit operations and the
`20auto-upgrades` file stay compatible.

## Running setup again on a Shuttle VPS gave an opaque SSH refusal and a false cutover

On 28-10-2026, on the e2e VM with v0.0.56, running `shuttle setup` again with
the same arguments failed on the root SSH handshake: setup had already closed
that access, but the preflight printed a raw error. If the trusted local
identity confirms that Shuttle configured this host and root authentication
fails, the refusal now clearly states the deliberate closure and prints the
`shuttle setup --adopt` command with the operator target, the host and the key
options required. There is no retry and no opening of root SSH.

The adoption plan classified an application's Swarm tasks as foreign, because
it read only the owner label of the service containers. It now recognizes the
stack namespace when the application's Shuttle state directory exists under
`/var/lib/shuttle/apps`. Stacks without that directory stay in the list of
foreign containers. If a `shuttle-edge` Caddy task already serves 80 and 443,
adoption plans no port transfer. A host whose steps are all satisfied, with no
deferred work or pending reboot, is reported as already converged, with no
remaining section. Flag names and the root SSH closure stay compatible.

## Installing monitoring enabled a missing webhook and left out the SSH operator

On 28-10-2026, a v0.0.56 installation on a VM prepared by `setup
--operator-user ops` reported `security.ssh [degraded]`: the operator existed
on the host but only as a flag, not in the config, and the default expected
list read only the config. It now adds the accounts setup recorded in the
host identity, which reflects what the host really has; the accounts declared
in the config (including `retained_users`) stay. An explicit
`monitoring.security.expected_ssh_users` list keeps priority.

The same acceptance run accepted `notifications.webhook_env` while the
variable did not exist in the VPS systemd environment. The timer then started
a failing service on every cycle. The root helper now checks, before any write
or activation, that the root secret file exists and contains an HTTPS URL, or
that the variable is present in the systemd manager's environment. The unit
passes that variable with `PassEnvironment`. On failure, the message explains
how to configure the secret file or the variable, then run
`shuttle monitoring install --yes` again, without printing the URL.

If the secret disappears after installation, the cycle keeps failing and the
systemd service stays failed, because notification is unavailable. The report
also persists `notifications.delivery` as unavailable so that
`monitoring status` shows the incident.

## Creating a backup failed on a correctly configured host

All 12 attempts out of 12 on the e2e VM of 28-10-2026 failed. The strict
pattern rejected UUIDs whose first hexadecimal character was a digit, that is
10 of the 16 possible values. The others reached the capture, then the helper
rejected the encryption publication: capture and encryption were published
under the same phase. The local failure status then marked encryption as
finished, although the helper journal had never admitted it; the operations
stayed `recovery_required`.

Attempts now carry the fixed `backup-` prefix, and encryption has its own phase
before the receipt. That keeps the strict pattern and gives the helper a
distinct transition to validate before the receipt or a later failure. The
JSON schema, its field names and the v0.0.56 journal phases stay compatible.

## The first deploy on a new host announced a deferred cleanup

In the e2e of 28-10-2026 (fresh Ubuntu 24.04 VM, v0.0.56), the first deploy
printed `image store reclaim deferred to the next sweep: no retained release
digest could be read`. The sweep that precedes the promotion ran while no
stack was kept on the host yet: there was nothing to free, but the empty set
was treated as a failed read. When no `current.yml` or `previous.yml` file
exists, for the app or for any other, the helper now logs
`image store: nothing to sweep yet` and reports nothing. Kept files that exist
but yield no digest still stop the sweep, as before.

## Monitoring alerted during a deploy, and its Discord alerts were unreadable

On 28-10-2026 at 10:42, during an api redeploy on the demo prod, the critical
channel received `[shuttle] api services.application degraded:
Service task health does not match the retained expected replicas`, then a
recovery a minute later. A single sample, taken at 10:41:52 in the middle of
the rollout, had seen a new `api_worker-high` task still starting. Three
defects combined.

The debounce (30 s) was measured between the first failing sample and the
next healthy sample. With a 60 s interval, that gap is always 60 s: any
isolated sample became an incident. The debounce now compares the failure
duration actually observed, from the first to the last failing sample (the
previous `last_seen`, since an active incident means the sample before was
failing). Two failing samples that span the debounce are needed to alert. The
state file keeps its v1 format: going back to the old binary reads it without
error.

A task Swarm is starting (`preparing`, `starting`...), with no error, was
counted as unhealthy, as was a container in its healthcheck start period
(`starting`). Both are convergence, not a failure: Swarm and Docker fail them
themselves if they do not complete. A failed task stays degraded, and a
service with no running task does too, with the summary `Service tasks are
still starting`.

An episode reused the identifier of the healthy record created hours earlier
(`episode_id` of 27-10 at 22:28 for a failure on 28-10 at 10:41). It now
starts at the first failing sample.

Discord alerts are embeds: a plain title (`api: application service
degraded`), a color that carries only the state (amber degraded, red
unavailable or critical, green recovery), the measured finding, the app, the
check, the start of the episode in relative time, and for a recovery its
duration (`Healthy again after 1m12s.`). The `content` field stays empty so as
not to repeat the title. Slack and Mattermost read the same sentence in
`text`, and the notification's JSON fields stay identical, plus `created_at`.

Finally, the security probes ran `sudo -n true` even as root. In the
monitoring unit (`NoNewPrivileges`), sudo cannot run: each run logged 3 to 4
`unable to open /etc/sudoers : Operation not permitted`, then the failure of
the mail sudo sends to root (exim `Permission denied`). As root, the probes no
longer call sudo, and reading the deploy account's sudo policy (`sudo -l -U`)
is skipped silently under `NoNewPrivileges`; the checks' results do not
change, they already went through the direct path.

## Old Redis, RabbitMQ and Caddy images piled up on the node

On 27-10-2026, on the demo prod, `exited` containers of `shared_rabbitmq`,
`shared_redis` and the shared Caddy, 4 days to 4 weeks old, still held the
rabbitmq 3, 4.0 and 4.1 images and old caddy images. Dockerd keeps the image
as long as a stopped task container exists, and the helper sweep
(DEV-DEPL-54) deliberately left the infrastructure aside: each version bump
therefore left its image on disk, until the 20% free space guard refused a
deploy (DEV-DEPL-55).

A separate pass, next to the existing sweep, which stays unchanged, removes
without `--force` the stopped task containers of `<app>_redis`,
`<app>_rabbitmq` and `shuttle-edge_caddy`, then the redis, rabbitmq and caddy
images nothing holds anymore. Always kept: the image of any container that is
not stopped, every digest of the `current.yml` and `previous.yml` of all
applications and of `/etc/shuttle/caddy-stack.yml`, and the `Spec` and
`PreviousSpec` images of each Swarm service, so that `docker service rollback`
stays possible. A failed read or malformed data (a service with no image, an
unreadable line) cancels the pass instead of being ignored: an image cannot be
proven useless without being read. With concurrent promotions, the image pass
runs only under the single-operation fence, so that a deploy pulling an
infrastructure image does not lose it. The helper log carries a line
`infra images: N kept, N stopped infrastructure task containers removed, N
images removed, N still held by a container`.

Setup now copies `/etc/shuttle/caddy-stack.yml` before the volumes script and
the pull, so that file exists as soon as the Caddy image is on the node.
Effective at the first deploy after `shuttle helper update` to v0.0.56;
volumes are never touched.

## A slow deploy did not say why

On 27-10-2026, a demo-agent deploy took 7m57 instead of 6m40: the floating
base image `python:3.12-slim-bookworm` had moved upstream, and the whole
6.8 GB image had been rebuilt, including a 3.36 GB Playwright layer. The output
gave only durations, and the missed SLO message advised raising
`deploy.total_slo_seconds` "if this is normal", which pushes toward hiding the
cause; the node's layers had to be compared by hand (DEV-DEPL-53, part B).

Local Swarm and Compose builds now read the BuildKit progress (streaming
analysis, without keeping the transcript; an unknown line has no effect, and a
display error never changes the build result). A `Build detail:` line follows
each `Timing build.<service>`: cached steps, the slowest step (including a
cached step that spends a long time extracting its parent layers, like
`COPY models/` at 14.1 s), and `stage <name> rebuilt from its base: base image
changed or build cache was cold` when the first instruction after a stage's
FROM (step 2/n) ran (`(full rebuild)` if nothing is cached); Shuttle names the
stage and does not claim to know which of the two causes. The FROM alone proves
nothing: on a warm build, BuildKit shows `FROM ... DONE 0.0s` while everything
else is cached. Neither does a COPY or ADD rerun at step 2: a changed context
is enough. With BuildKit's direct push, the push time BuildKit measures
(`pushing layers`, `pushing manifest`) appears separately (`registry push 41.5s
of it`), in the detail line as in the SLO cause, so that a slow upload is not
mistaken for a slow build. A failed build also shows its detail line. The line
carries the service name (`Build detail.<service>:`), to stay readable when
several builds run in parallel. A missed promotion SLO names the promotion; a
missed total SLO under Swarm names the dominant step (build, push, promotion,
or "setup and other steps" for untracked time) and the build cause; under
Compose, it names no step for lack of measurement. Captured builds force
`--progress=plain`, replacing any other format. No message suggests raising the
budget anymore.

Visible effect: buildx output goes through a pipe, so buildx shows its progress
as plain text instead of the animated view, even in an interactive terminal;
that is also what makes the analysis reliable. The remote build over SSH and
`deploy existing-stack` are unchanged. Splitting the promotion into pull and
start requires a helper protocol field (DEV-DEPL-60).

## The loopback registry sweep could delete another application's manifests

Found on 27-10-2026 by the review of the image sweep (DEV-DEPL-54): after a
promotion, the helper picked the application's repositories by the `app-`
prefix of the catalog, so an `api` application also swept `api`'s
repositories, and it read the set of digests to keep only once, while
promotions of different applications run in parallel. A manifest another
application had just pushed and kept could be deleted (DEV-DEPL-57).

A repository's ownership now comes from the application's own kept files
(`current.yml`, `previous.yml`): a repository another application also keeps is
shared, logged and left to both. Each deletion pass (replaced manifests, then
build cache eviction) runs alone on the host when concurrent operations are
possible, and reads the set to keep and the ownership again inside that
window; an empty or failed read defers the deletion and the GC to the next
sweep. Eviction never deletes a digest a kept stack references. Repository,
tag and digest names are validated before building a URL. A corrupt kept file
of another application stops the sweep; a missing file (first deploy) is
ignored.

Accepted trade-off: a repository the application no longer keeps (removed
service) is no longer swept, a leak rather than a wrongful deletion
(DEV-DEPL-63). Effective on a node after `shuttle helper update`.

## A code-only deploy spent 70 seconds reloading an already published image

On 27-10-2026, on the demo prod, a demo-agent deploy with no layer change took
1m12, 57 s of it in the build although all 16 steps were cached: 17.5 s to
bring the cache layers back through the SSH tunnel, 53.9 s to export the
6.8 GB image as OCI and import it into the local Docker, then a `docker push`
that answered `Layer already exists` for every layer (DEV-DEPL-53, part A).

The local Swarm build now publishes directly from BuildKit (`--push
--metadata-file`) instead of `--load` then `docker push`. The previous manifest
is preserved first, as on the remote build path. The `containerimage.digest`
BuildKit pushed is compared with the digest the registry announces (HEAD): a
difference, or a missing digest, fails the deploy before the promotion, and the
stack can promote only that verified digest (a tag rewritten between the two
reads is refused). Tags never loaded locally are no longer cleaned up.
Measured on the same prod: 14.8 s in total (build 5 s, push 10 ms, promotion
4.3 s), same digest, release identity verified. With a real code change (one
changed layer): 47.3 s instead of 72 s.

Compose mode and `deploy existing-stack` keep `--load`; the remote build over
SSH already pushed directly. `--skip-build` pushes an already built image as
before.

## The monitoring security.ufw check was always `unavailable` under the timer

On 27-10-2026 on the demo prod, with api monitoring enabled, the security.ufw
check was healthy through `shuttle monitoring run` but `unavailable` (`UFW
posture could not be inspected`) on every timer cycle, and an incident went
out. The monitoring systemd unit runs with `ProtectSystem=strict` and opened
for writing only its state directory and `/run/shuttle-root.lock`; but
`ufw status` opens `/run/ufw.lock` for writing: `Read-only file system`
(DEV-DEPL-58). The helper path, which is not sandboxed, hid the defect.

The unit now also opens `-/run/ufw.lock` (the `-` keeps the unit startable on a
host without ufw), and the tmpfiles entry creates that lock after a reboot,
before the sandbox is built, like Shuttle's own; installation also applies the
rule right away (`systemd-tmpfiles --create`), otherwise a host installed after
boot stayed `unavailable` until the next reboot, since the `-` silences the
missing file. A test checks that every lock a check writes is opened for
writing and created by tmpfiles. Nothing else is opened. On an already equipped
host: after `shuttle helper update`, running `shuttle monitoring install --yes`
again rewrites the unit.

## The node image sweep freed almost nothing

On 27-10-2026 on the demo prod (198.51.100.10), the helper log said at every
sweep `12-13 superseded images found, 0-1 removed, 12-13 still held by a
container`, always the same digests. The Swarm history limit was indeed 2, but
each slot kept three stopped containers, and some belonged to tasks Swarm had
already forgotten (orphans, for example `demo-agent_agent.1.pty4ai00...` for
release afba2df1). 38 stopped containers out of 56; the three old demo-agent
releases alone held 6.78 GB. The sweep rightly refused to force an image held
by a container, and nothing in Shuttle deleted those containers
(DEV-DEPL-54).

Both sweeps (before the deploy and after the promotion) now first delete the
stopped Swarm task containers that hold a replaced release, then the images. A
container is deleted only if it is `exited` or `dead`, carries the Swarm task
label and runs a loopback registry image that no `current.yml` or
`previous.yml` keeps; never with `--force`. The previous release stays on the
node for a fast rollback; a running container, one started by hand or one of
the shared infrastructure is never touched. The set to keep is read again just
before each deletion pass, and a rollback's file swap happens under the same
lock as the sweeps, so that a concurrent promotion or rollback of another
application does not lose its release. Container inspection is bounded to
60 s per sweep. No timer: releases only arrive through deploys, and each one
sweeps before and after. The refusal threshold at 20% free space is a single
constant for the CLI and the helper.

Effective on a node after `shuttle helper update` to v0.0.52, at the next
deploy. The shared infrastructure (RabbitMQ, Redis, Caddy...) stays outside
this sweep; a separate pass has covered it since v0.0.56 (DEV-DEPL-55, above).

## Monitoring alerts failed silently on a Discord or Slack webhook

On 27-10-2026, while preparing disk monitoring for the demo prod, the webhook
body turned out to be the notification's raw JSON (`id`, `kind`, `app`,
`check_id`, `episode_id`, `state`, `summary`). Discord refuses a message with
no `content` and Slack expects `text`: every alert would have failed, with the
delivery failure log as the only trace (DEV-DEPL-56).

The body keeps all those fields for a generic receiver and adds `content` and
`text`, a readable line: `[shuttle] <app> <check> <state>: <summary>`, cut at
1900 characters on a character boundary (Discord caps at 2000). A receiver that
read the existing fields only sees two more keys.

## A failed deploy after an emergency rollback showed three misleading errors and never the recovery command

On 27-10-2026, on a throwaway VM, a deploy whose promotion Swarm cancelled
triggered the helper's emergency rollback, which closed the operation as
`recovery_required` (intended: `operations recover` then records the kept
infra). The CLI nevertheless kept driving it and showed, after the real error,
`operation-renew failed` twice then `operation-abort failed: operation is not
active for this phase`, plus the whole `shuttle deploy` usage, without ever
naming `shuttle operations recover` (DEV-DEPL-47). Same silence after a failed
`helper update`: the `helper-update` operation stayed `recovery_required` and
every following deploy was refused with no instruction.

The helper now answers `operation requires recovery` to a control on an
operation already `recovery_required`, instead of the generic message it keeps
for finished operations. The CLI recognizes that answer, and the old one
(helpers up to v0.0.50) after a signed state read bounded to 15 seconds, stops
sending controls, and adds a single line after the real error. It depends on
the operation type: deploy and the like get `recover <id> --dry-run` then
`--yes --plan-digest`; `helper-update` only `--dry-run` (its reservation proof
survives the probe failure, so `--yes` would be refused); reboot gets
`operations reboot --resume`; destroy and restore point to
`operations status`. If the state cannot be read, the line says so (`may
require recovery`). The same line follows a successful `operation-abort`, which
itself puts the operation in `recovery_required`, and a deploy blocked by an
unrecovered operation. Closing the writers still happens first, otherwise the
named recovery would be refused. `deploy`, `deploy existing-stack` and
`helper update` no longer print the usage on a run error, and the error is no
longer printed twice (cobra then `main`).

No state transition changes: `recovery_required` stays closed, and abort,
refuse and finish still refuse it. The lines do not carry `--config`/`-e` yet
(DEV-DEPL-50).

## A failed helper update hid the real cause behind a generic message

On 27-10-2026, on a throwaway VM, `shuttle helper update` failed with
`replacement binary does not expose the shuttle-root interface`. Run by hand,
the candidate gave the real cause: `/usr/local/libexec/shuttle-root exceeds the
33554432 byte limit`. The installed helper probes the candidate with
`shuttle-root --help` before replacing it, and threw away the error along with
the probe output (DEV-DEPL-48).

Both probes (direct update and migration proof) now go through a single
capture, bounded to 64 KiB, and the error carries an excerpt of the output:
valid UTF-8, with no control or format character (Unicode category C, like the
rest of the helper log), merged spaces, at most 240 bytes cut on a character
boundary. The candidate's output stays untrusted data: it reaches the
operator's terminal and the log, hence that cleaning. A candidate that would
print its marker only after 64 KiB is refused; a real shuttle-root prints it on
the first line.

Nothing changes in what is checked before the probe, or in the probe then
replace order. The detail appears only once the helper is installed at v0.0.51
or later: updating from an older helper keeps the old message. No timeout on
the probe for now (DEV-DEPL-51).

## Setup killed an orphan sshd without saying so when it succeeded

On 27-10-2026, on a throwaway Ubuntu 24.04 VM, setup found an orphan sshd
listener on port 22, stopped it (PID 11025) then converged. The line
`stopping orphan sshd listener PID 11025` existed only on the script's stderr,
and setup printed that stderr only on failure: the only run that had killed a
process on the host left no trace of it on screen.

Setup now copies those lines, and only those, to its output
(`  -> stopping orphan sshd listener PID ...`). The rest of a successful run's
stderr is systemctl chatter (`Removed ...`, `Created symlink ...`) and stays
hidden. The script and its conditions are unchanged; a host with no orphan
prints exactly the same output as before.

## The emergency rollback of a failed deploy could downgrade Redis or RabbitMQ

On 27-10-2026, on a throwaway VM, `previous.yml` pinned `redis:8.10.1-alpine`
while the service had been updated by hand to 8.10.3. A deploy whose web
server dies at startup failed at promotion; the helper's emergency rollback
redeployed `previous.yml` as is, and `docker service inspect` then showed
8.10.1 running and 8.10.3 as previous: Redis had been downgraded on its
persistent data (DEV-DEPL-46). `operations recover` already kept a newer live
image since v0.0.48; this path reapplied the `previous.yml` images without
looking at what was running. Only production-host was exposed in production,
until its next successful deploy.

Before the rollback, the helper now reads the running image of each Redis and
RabbitMQ in the rollback file, with the `operations recover` decision (shared
function, recovery verdicts and messages unchanged). The `previous.yml` image
is applied only if both are official, pinned by digest, of the same major, and
the kept one is strictly newer. In every other case (live equal or newer,
different major, unofficial image, unreadable version), the running image is
kept in a temporary 0600 manifest in the state directory, deleted after the
attempt, and the reason goes to the `shuttle-root` log. A major change is
therefore never applied silently. The emergency path cannot refuse like
recovery does: the release is already failing and nobody is there to decide.
Leaving a stateful service on what it runs is the only choice that cannot harm
its data.

When the protection cannot be established (`previous.yml` unreadable or
outside the validated form, live image unreadable or impossible to write,
manifest impossible to build), the rollback is skipped and logs
`emergency rollback SKIPPED`: the failing release keeps serving, and
`shuttle operations recover` or a redeploy stays the explicit path. That takes
longer than an automatic rollback, but a data downgrade cannot be undone.

`previous.yml` and `current.yml` are not rewritten: the journal digests stay
valid. When every running image equals those of the rollback file, or without
Redis or RabbitMQ, the rollback is exactly the one from before: same file, same
docker command. `shuttle rollback` and `operations recover` keep their
behavior.

## The helper did not sync the directory after replacing current.yml or previous.yml

`writeRootFile` writes `current.yml` and `previous.yml` through a synced
temporary file then a rename, without ever syncing the parent directory. The
file's `Sync` makes its content durable, not the rename: that is a directory
change, which reaches the disk only at the next flush of its metadata. The
deploy journals the `current.yml` digest before writing it; after a power cut
in that window, the file could go back to its old content while the journal
already named the new one. Found by reading the code (DEV-DEPL-45);
`replaceRootHelper` and the rewrite done by recovery already synced their
directory, this path was the last one.

`writeRootFile` now syncs the directory after the rename, and a failure is
returned to the caller with an error saying the file is already replaced. The
review showed that this new error could cut in half the swap of `current.yml`
and `previous.yml` in a `shuttle rollback`: both files would have carried the
rollback target and the cancelled release would have vanished. The swap
therefore always finishes its second write after a sync failure of the first,
then returns both errors. The deploy, for its part, stops before
`docker stack deploy`, in the state a crash at the same point leaves and that
recovery already knows how to handle.

Nothing changes for formats, modes or paths; only a failed directory `fsync`,
ignored until now, becomes a visible error.

## setup failed on a fresh Ubuntu 24.04 when an orphan sshd held port 22

On 27-10-2026, two setups out of two on fresh Ubuntu 24.04 stopped at the
conversion from `ssh.socket` to `ssh.service` (DEV-DEPL-44): "Job for
ssh.service failed because the control process exited with error code". The
journal said "Found left-over process 8655 (sshd) in control group", then
"Bind to port 22 on 0.0.0.0 failed: Address already in use". The package
upgrade of the base step had restarted an `sshd -D` listener with PPID 1 in the
`ssh.service` cgroup without it being the MainPID. Ubuntu ships the unit with
`KillMode=process`: neither the stop nor the restart kills it, and the new
sshd could not listen. The host stayed half converted, and a second setup
repaired nothing, since `ssh.socket` was already disabled. The manual
workaround, `kill 8655; systemctl start ssh.service`, kept the session open:
sessions are children of the listener and outlive it.

After `disable --now ssh.socket`, setup now reads the PIDs listening on TCP 22
and the `ssh.service` MainPID, and sends SIGTERM only to a listener proven to be
an orphan, read from `/proc`: PPID 1, comm `sshd`, cgroup exactly
`0::/system.slice/ssh.service`, an sshd listener command line. The identity is
read again just before the signal, start time included, so that a reused PID is
never targeted. Any other process on port 22 (another daemon, an sshd of
another unit, a session) stops setup with its PID and what was read, without
being killed: a mistake would cut the only transport to the host. Neither
`systemctl kill` nor `pkill sshd`. After the restart, setup requires every
port 22 listener to be the new MainPID. The conversion also runs when
`ssh.service` is inactive, so that an interrupted setup repairs itself on the
next run. The first version read `ps`, whose aligned and truncated columns
would have refused the real orphan: the review caught it, `/proc` truncates
nothing.

With no orphan, the commands and their order stay identical: only reads are
added. A host already on an active `ssh.service` is not touched. The window
between the last read and the signal stays open (no pidfd in POSIX sh); it is
documented and accepted.

## Recovery left current.yml pinning an old Redis image

On 26-10-2026, on production-host, `current.yml` pinned Redis 7.4.5 while
`demo_redis` already ran Redis 7.4.11. Since v0.0.48, recovery kept that
official image, pinned by digest, of the same major and at least as recent. It
changed only the `.recovery-*` copy; the kept file still had 7.4.5, which let
another path or a future rollback request an older image again.

For a `deploy` record, when `current.yml` is the kept manifest, recovery now
ties the kept Redis and RabbitMQ references to the plan, records the full
digest of the new `current.yml` in a separate journal field, then replaces only
the bytes of the `image` values and syncs the directory. The original digest of
the failed deploy stays intact. If the process stops between the journal and
the rename, the same step is replayed; after the rename, the tied digest
allows exactly that file. Unofficial images, images without a digest, of a
different major or older stay refused. Any other change to `current.yml`
without an exact digest already allowed stays unknown and refused. If the
manifest comes from the base archive, recovery keeps the existing behavior and
does not copy it into the slot.

The change adds a strictly decoded journal field. An old helper cannot read
that field: downgrading it after this version is not supported. An old CLI
cannot read a new helper's status: update the CLI to this version or later
before `operations status` or recovery against an updated helper. Old records
without that field stay readable, and `rollback` records keep their current
behavior. The new `current.yml` protects a rollback only after the next deploy
has rotated it into `previous.yml`, because rollback applies that slot.

A concurrent update through `docker service update` between the last inspect
and the manifest write remains a residual window, accepted by operator decision
of 27-10-2026.

## A failure before promotion blocked deploys for good

On 27-10-2026, a first VM deploy of `e2e48b` failed during the build on a
Docker Hub 429 answer. The build had not touched the application, but the
operation stayed `recovery_required` and the next deploy was blocked. A
`RUN false` in the image of an application already running also left `e2e48c`
in `recovery_required`. Finally, a first installation with an old pinned
official Redis image was refused for lack of a kept image, then the renew and
abort controls failed because the `stack-apply` phase had already been opened.

The cause was twofold: the client aborted on any error, even before the
promotion, and the helper opened the phase before its deterministic refusals.
The client does not prove that no mutation happened: its transport can drop
after the promotion was sent while its local field still says `not-started`.
The coordinator now accepts a deploy's refusal only if its journal proves a
finished writers initialization, then possibly the single finished
`stack-reclaim`, with no secret publication phase or other mutation phase.
That reclaim can delete obsolete images and settle the Swarm history, but
changes no service or stack. The helper's deterministic checks run before the
phase is opened, and the signed refusal carries only the helper's bounded
reason or the fixed text `client failed before promotion`. Recovery of an old
abort uses the same journal proof, keeps the writers closing proof and runs no
action on the host if no mutation phase exists.

A successful deploy keeps the same journal and the same output. Failures after
an attempted promotion with no refusal marker, incomplete cleanups and secret
publication phases stay recoverable as before. The refusal rule of
`shuttle run` stays unchanged.

## RabbitMQ never started with the generated password secret

On 27-10-2026, an e2e VM deploy with `rabbitmq:4.3.5-alpine` failed:
`stack e2e48 did not converge within 16.5s`, with `e2e48_rabbitmq: 0 of 1 task
wanted running` and a task in `Failed: task: non-zero exit (1)`. The logs said
that `RABBITMQ_DEFAULT_PASS_FILE` was deprecated and that the image refused
deprecated environment variables. Its official entry script also lists
`RABBITMQ_DEFAULT_USER_FILE` as deprecated and exits with code 1 before
starting the broker.

The service now reads the existing Docker Secret, validates its raw value, then
writes `default_user` and `default_pass` into a temporary RabbitMQ file on the
`/tmp` tmpfs. The broker loads that file at startup. This path follows what the
image asks for and avoids the `RABBITMQ_DEFAULT_USER` and
`RABBITMQ_DEFAULT_PASS` variables, which the RabbitMQ documentation reserves
for development and continuous integration.

The secret name `<app>_rabbitmq_password_v1` and its content stay unchanged;
applications that mount `RABBITMQ_PASSWORD` keep reading the same value. Since
no host could ever start the Shuttle-managed RabbitMQ, there is no existing
data to migrate.

The first VM deploy of this script was itself refused by the helper (`stack
payload is empty, oversized, or contains unresolved variables`): the script
used `${#password}` and `${source_file##*/}`, and the helper refuses any `${`
in the stack. The script now uses only forms without braces, and a test now
passes every generated Redis and RabbitMQ stack through the helper's
validator. On a VM, with `rabbitmq:4.4.0-alpine`, the service converges,
`shuttle` authenticates, `guest/guest` is refused and no password appears in
the container environment.

## Recovery could downgrade Redis on its persistent data

On 26-10-2026, on the production-host VPS with helper v0.0.47, a deploy failed
at the build, before any host change, then left the operation in
`recovery_required`. The plan reapplied the `current.yml` of 22-10, which pinned
Redis 7.4.5, on `demo_redis`, already moved to Redis 7.4.11. That replaced the
running image on top of newer data. AOF and the same major let the service
restart, but a downgrade could break the data on disk.

For `deploy` records only, recovery inspects each Redis or RabbitMQ service
declared in the kept manifest. If the running and kept images are official,
pinned by digest and present locally, and if their versions read from
`Config.Env` share the same major, recovery keeps the running image when its
version is equal or higher. That choice is tied to the plan and validated again
just before `stack deploy`. The plan text shows only the versions; the full
references are tied by the proof. The dry run never contacts a registry and
pulls nothing.

A major change in either direction, an unofficial image or one without a
digest, a service inspection other than absence, or a missing or unreadable
local version blocks the reapply and requires manual intervention. A kept image
of the same major newer than the live service is reapplied normally. If that
kept image was deleted from the daemon, that case now blocks with the message
asking the administrator to pull it before running recovery again. Missing
services keep the previous behavior. The kept manifest is never rewritten;
`current.yml` and `previous.yml` stay identical during recovery.

A concurrent update through `docker service update` after the last inspect and
before `docker stack deploy` remains a residual window, accepted by operator
decision of 26-10-2026. Closing it requires a host lock outside this change.
The second step, which will tie any rewrite of the kept manifests to the
coordinator, is deferred to DEV-DEPL-41 after DEV-DEPL-40 is merged. `rollback`
records keep their current behavior and can still downgrade Redis or RabbitMQ;
that operator decision of 26-10-2026 is also tracked in DEV-DEPL-41.

## A failed run could block every operation of its application

Measured on a VM on 2026-10-26: `shuttle run fail`, whose command was
`node -e process.exit(3)`, printed `operation fail failed: exit status 3`, then
`operation-abort failed: operation is not active for this phase`. The status
stayed `recovery_required`, `shuttle deploy` was blocked, and the recovery dry
run observed a healthy state and then stayed without proof to release the
markers. An exit code alone does not prove that the command process ended:
Docker also returns codes for its own errors or a lost connection. The helper
therefore compares the ExecIDs before and after `docker exec`; only a qualified
code with no new exec still present, or the container's disappearance, gives a
known result. After the writers are closed, the client then refuses the run
explicitly: the journal goes to `failed` and the application is usable again.

For an unknown outcome, the helper journals the service and the container
before the exec. `operations recover` keeps the writers, registry, manifests
and PostgreSQL checks. If the journaled container is still running, it
replaces the service's tasks, then proves that this container is stopped and
the replicas are healthy before releasing the operation. An already stopped or
missing container can be released after the same checks. No data is restored
automatically; restoring from an archive stays an explicit decision.

The helper budget stays ten minutes: a longer command is killed and is
recovered with `shuttle operations recover`; long jobs must run in a service of
the stack. The signed plan does not change. The CLI and the helper must be
updated together, because an old CLI can refuse to decode the new `known` and
`run_target` fields. The output of a successful run stays unchanged; its
journal only gains the target reconciliation needs.

## A PostgreSQL migration could start without a recent backup

`shuttle run migrate` ran the migration directly: the most recent backup was
the daily timer's (`pg_dumpall`, up to 24 hours old), and `rollback` never
restores PostgreSQL. A migration that destroyed data therefore had no recent
safety net.

A declared operation can now carry `backup_before: true`. Before the
`docker exec`, the helper takes a `pg_dump -Fc` of each database of the
application, reads it back with `pg_restore --list`, then publishes it as 0600
in `/var/backups/shuttle-postgres/pre-run/<app>/` (five generations, separate
from the seven daily archives). The list of databases comes from the host
(derived database, ledger and signed label `dev.shuttle.databases`), never from
the CLI: the ledger alone missed an adopted database. The dump is refused if it
would leave less than 10% of the disk free, if another dump or the daily dump
is running, or if it exceeds five minutes; pg_dump runs as the `postgres`
identity in its own process group, killed as a whole at the deadline, because
`runuser` does not pass SIGKILL on.

A refused dump no longer blocks the application. That preflight runs before the
mutation phase, and the refusal ends with the new `operation-refuse` action
(state `failed`, without `recovery_required`), which the coordinator accepts
only for a `run` whose only phases are finished `writers-initialize` phases and
whose writers are closed. Without it, the client sent `operation-abort`, and
`shuttle operations recover` cannot resume a `run` (DEV-DEPL-40).

`shuttle run` also kept the default two-minute SSH transport timeout: beyond
that, the CLI reported a failure and aborted the operation while the helper
went on as root. The timeout is now derived from the helper budgets (19
minutes), and the signed plan is valid for 15 minutes, the protocol ceiling.

Compatibility: an operation without `backup_before` produces the same label and
plan bytes as before. A deploy that declares the option requires the helper's
`pre-run-backup` capability; `shuttle run <op> --skip-backup` skips the dump
explicitly, and that choice is recorded in the signed plan.

## `shuttle init` could not generate an internal application

`shuttle init` always added a domain, a Caddy route and an availability URL.
The `expose: internal` configuration refuses them, so applications with no
public route required a manual edit. `init` now accepts `--expose internal`,
generates the primary service and leaves those fields out. Without that option,
or with `--expose public`, the configuration keeps the same values and format
as before.

## Infrastructure pins became stale again

`shuttle setup` reported that the Redis, RabbitMQ, Caddy and registry pins no
longer matched the stable channels: Redis had moved past 8.10.1, RabbitMQ had
moved to 4.4.0 and the Caddy and registry indexes had been rebuilt. The manual
refresh now starts from the index digests exposed by the same Buildx command as
the installation check, reads the versions the images declare and validates the
four channels before writing anything. A major change or a downgrade stops the
refresh; RabbitMQ 4.4 requires a node already upgraded from an old minor to
enable all its feature flags with `rabbitmqctl enable_feature_flag all` before
the next deploy, otherwise it can refuse to start on 4.4. Images already kept
on existing hosts do not change, and the helper keeps accepting a newer version
within the same major.

## `shuttle init` still generated Caddy 2.10.2

The pin refresh to Caddy 2.11.7 had only touched the `setup` default. The
configuration generator still wrote its own digest, that of Caddy 2.10.2
(CVE-2026-27585 and CVE-2026-27589, fixed in 2.11.1), and every project created
since carried that pin in `caddy.image`.

The generator now reuses the `setup` default, which moves to the 22-10-2026
rebuild of Caddy 2.11.7 (certificate store without the emSign ECC Root CA - G3
root, CVE-2026-113470).

## A kept Redis could receive no security fix

An application kept on Redis 7.4.5 through `production.redis_image` could not
move to 7.4.11, which fixes CVE-2026-25243 and CVE-2026-81934. The root helper
accepted only the release pin (Redis 8.10.1 since v0.0.41) or the exact image
already running: the Demo-app deploy failed on "redis infrastructure image does
not match the pinned runtime", then, with the release pin, on "redis major
change 7 -> 8 requires an explicit data migration". Only the vulnerable image
was left.

The helper now accepts a newer version of the kept image within the same
major: an official `redis` (or `rabbitmq`) image pinned by digest, whose
version declared by the image itself (`REDIS_VERSION`, `RABBITMQ_VERSION`, read
after the pull) has the same major as the running one and is not lower. The
tag is not trusted: a reference tagged 7.4 whose digest is Redis 8 is refused
like any major change. A major change, a downgrade, a pre-release, another
registry or a reference without a digest stay refused; a first installation
still takes the release pin. Configurations that keep the kept image or the
release pin deploy exactly as before.

The release workflow now follows `CI_RUNNER` like CI, so that a tag still
produces signed files when GitHub's hosted runners are unavailable.

## A cancelled env-only or secret-only deploy could be reported as successful

A failed env-only or secret-only deploy was reported as successful while Swarm
was restoring it, because the old and the new release carried the same image.
On Docker 29.9.2, the measurement showed 13 seconds in `updating`, 1 in
`rollback_started` with two wanted tasks, then 4 seconds with the old task alone
and `rollback_started`, before 27 seconds in `rollback_completed`.

Convergence now reads UpdateStatus from the start of the deploy and refuses a
release as soon as the rollback is reported. It does not wait for `completed`,
which would add Swarm's 10 monitoring seconds to every promotion and make small
SLOs overrun. Identical redeploys, image changes and stale statuses stay
compatible.

## CI jobs were skipped from a feature branch

From a branch other than `main` or `develop`, the workflow filters skipped all
three jobs: `ci-local` nevertheless reported a pipeline passed in 581 ms. When
the jobs were forced, the default `golang:1.23` image failed because the module
requires Go 1.27. Tag 1.27.2 then failed on GO-2026-6809, fixed by the module's
1.27.3 toolchain.

The script now forces the jobs and derives the Ubuntu and macOS images from the
toolchain (or from the Go directive when it is absent). A summary with no `ci/`
job run is a failure. Extra options are still passed after the defaults and can
still override them.

## Deploys can prepare their secrets with Hashvault

A `stack deploy` reapplies the compose file's references and cancels those
added outside a deploy. The `secrets.backend: hashvault` backend has the Swarm
objects prepared before the promotion, by the signed helper on the manager.
Only the manifest and its references travel: no value comes back to the
workstation.

The stack keeps the versions, file targets and owners declared in
`hashvault.json`, replaces the matching old mounts and keeps the descriptor for
rollback. After convergence, the helper confirms the observed release in the
vault. An exported descriptor allows redeploying while the vault is sealed; a
deferred confirmation is resumed with `shuttle secrets sync`, after a new
health check.

The confirmation waits until each service has its replicas Running on the
applied image, and each of those tasks mounts exactly the secrets of the signed
stack (object, target, owner, mode). It has 45 s during the promotion, counted
within the SSH session timeout, and 3 min 30 in `shuttle secrets sync`. A
rotation or a rollback often keeps the same images: the convergence wait then
passed on the old tasks, and the vault would have recorded a publication no
container was reading yet. The signed manifest is the one committed at `HEAD`;
an untracked or modified `hashvault.json` is refused before the build.

A `shuttle secrets sync` that cannot confirm yet (vault sealed or unreachable,
tasks still being replaced) says so and exits with an error, but finishes its
operation cleanly: it no longer leaves a `recovery_required` lock that then
blocked every deploy, rollback or sync of the application. A release with no
Hashvault preparation is reported as such, never as confirmed. A real failure
(unreadable stack, failed convergence, broken enrollment) stays a failure, and
`shuttle operations recover` releases it by observing only, since a sync
touches neither the stack, nor the registry, nor the edge.

Existing backends keep their behavior and configuration format. The machine
key stays on the manager, in a private root configuration. The new contract is
covered by configuration, signature, mount and permission tests; see
`docs/hashvault.md` for enrollment and limits.

## A deploy cancelled by the availability probe can be recovered

When the availability probe fails, the deploy restores the previous release:
`current.yml` becomes the old release again and the manifest the operation
wrote and journaled moves to `previous.yml`. Recovery recognized that
operation-specific manifest only in the `current` slot, and therefore refused
everything (`unknown retained previous artifact is not authorized`): the
application stayed stuck in `recovery_required`, and no later deploy could
reserve the operation (demo-core preprod, 19-10-2026).

The exact digest journaled by the operation is now recognized in both slots.
It is never selected: recovery always converges on the release the rollback
restored.

## `shuttle logs` reads each task separately

The cause of the hang is confirmed on the production host (Docker 29.7.2,
19-10-2026): `docker service logs <service>` writes all its lines and then never
closes the stream as soon as the service has several tasks in its history, even
with `--tail 100`. The same call aimed at one task (`docker service logs
<task-id>`) returns immediately, and so does `docker logs`.

The helper lists the tasks (`docker service ps --quiet`), then reads each one
with `--tail`, from oldest to newest, under a 3 MiB ceiling (below the 4 MiB of
the SSH transport, against 1 MiB before) and the same 15-second timeout. The
output keeps the previous semantics (one tail per task, current task last). An
unexpected task identifier is refused before any read. The helper installed on
a host must be updated (`shuttle helper update`) to benefit.

## Large log volumes ended in an opaque SSH timeout

On a service with two tasks in its history, `shuttle logs --lines 100` returned
401 lines in one second, but 300 requested lines ended at the 120-second SSH
timeout. The helper collected the Docker output with no size limit or timeout
of its own. The code does not confirm a pipe deadlock: both streams are already
drained, including beyond the SSH-side ceiling.

Collection is now bounded to 1 MiB in total: going over stops Docker and asks
explicitly to reduce `--lines`, without returning partial logs. A 15-second
diagnostic timeout reports a stuck Docker collection before the transport
timeout. That timeout bounds the symptom; it neither proves nor fixes the cause
of a hang inside Docker on the observed host. Local tests cover both streams
beyond the pipe capacity and a producer that does not stop after going over.
No access to the production host.

`--lines` is validated before reading the configuration, between 1 and 1000,
with a clear error and without printing the full help. The default of 100 and
Docker's per-stream semantics for each task stay unchanged; the size ceiling
applies to every environment using the signed helper.

## A relative dockerfile is read from its build context

Compose reads a relative `dockerfile` from the service's `context`, while
`docker build -f` reads it from the current directory. A monorepo app with
`context: ../..` and `dockerfile: apps/web/Dockerfile` therefore failed with
`resolve : lstat apps` before any build. The path is now resolved against the
context, as Compose does. A path that exists only relative to the current
directory stays accepted, for existing configurations.

## make install no longer keeps shuttle.previous

A single version of `shuttle` is installed: `make install` replaces the binary
on the PATH and deletes the `shuttle.previous` left by earlier versions of the
script. A kept generation drifts from the sources and ends up run by mistake.
To go back, run `make install` again from the previous commit.

## existing-stack: faster deploy with no needless outage

On Ploydok staging, a deploy took 11 min 40, 6 min 50 of it cleaning up old
releases (about 2,300 SSH + sudo commands), and cut traffic for 9 s every time
because the Caddy image changed even without any modification.

- The cleanup reads the host's Docker state once, then reads it again only just
  before each manifest deletion, and resolves the images in a single call. The
  same protections apply.
- The `shuttle-<app>-existing` builder is kept between two runs: unchanged
  layers come from the cache. The cache is capped by `retention.build_cache`
  (20GB by default) and two runs of the same app no longer run in parallel on
  the workstation.
- An image identical to the running one (layers, configuration, platform) is no
  longer transferred: its digest is kept and Swarm does not restart the
  service.

## Old existing-stack releases filled the disk

The `shuttle deploy existing-stack` mode created a new tag on every run,
without removing previous releases. On Ploydok staging, 26 releases left
28.29 GB of images (19.49 GB reclaimable) and 5.426 GB in the registry; the
root partition reached 100%.

After the apply command succeeds and every digest is verified,
`retention.keep_releases` keeps one release by default (minimum 1). Older tags
of the built repositories only are removed from the host's Docker and their
manifests deleted from the registry. References of active services, tasks and
containers stay protected, even old ones. Rollback belongs to apply and
finishes before this cleanup; raising the retention keeps a history for a later
rollback. No global prune runs.

Cleanup failures and the registry's refusal to delete are warnings, and do not
fail the verified deploy. The space freed and the usage before and after are
shown. Blob collection stays an offline operation of the platform-managed
registry. Existing configurations use the default value with no new required
key. See `docs/existing-stack.md`.

## Updating an existing stack without replacing its architecture

Ploydok already uses a single-node Swarm with its own agent, registry, mounts
and update protocol. Shuttle's managed mode refuses those mounts; Compose mode
would have created another architecture.

`shuttle deploy existing-stack` builds and transfers the images to a pinned SSH
host, verifies their identity, publishes them in the loopback registry already
present and hands a manifest by digest to the declared update command. The
platform stays responsible for backups, migrations, health checks and
rollbacks. The local images and the builder of this run are cleaned up. The
signed helper, PostgreSQL installations and existing deploy commands do not
change. See `docs/existing-stack.md`.

## A PWA behind `basic_auth` no longer asks for the password in a loop

On 2026-10-15, the HDV preprod (Next.js PWA behind `caddy.basic_auth`) asked
for the password endlessly. With the right credentials, pages answered 200, but
two requests always left without credentials: the manifest
(`/manifest.webmanifest`, which the browser loads without credentials) and the
service worker precache (`fetch("/offline", { credentials: "omit" })` then the
`/_next/static/*` assets). Caddy answered them `401` with a
`WWW-Authenticate: Basic` challenge, and Safari shows a new prompt for each.

- `caddy.basic_auth.public_paths` lists the paths served without the gate. The
  helper writes a named matcher in the gate itself
  (`@shuttle_gated not path ...` then `basic_auth @shuttle_gated`), so that a
  host route that imports the gate gets the same exemptions.
- Paths are validated twice (CLI and helper) with the narrow matcher of path
  routes; `/` and `/*` are refused, as are a list with no users, a `..`
  traversal or a duplicate. At most 16 paths.
- A config that declares the list requires the
  `caddy-basic-auth-public-paths` helper capability: an older helper would
  ignore the label and keep everything behind the gate, which is safe but
  leaves the loop.
- Without `public_paths`, the rendered block is identical to before.

## Recovery is no longer refused on a host with several PostgreSQL clusters

On 2026-10-15, an HDV preprod deploy failed at the build and the operation
stayed `recovery_required`. Recovery (helper v0.0.38) refused with
`missing recovery proof: configured native PostgreSQL version and cluster are
not present on the host`, while `pg_lsclusters` showed `18/main` and
`18/preprod` online. The writers baseline records every cluster as
comma-separated lists (`18,18` and `main,preprod`), but `observePostgres` glued
those raw lists into a single path, `/etc/postgresql/18,18/main,preprod`, which
never exists. Any host with two clusters could therefore no longer be
recovered, and every deploy of the target stayed blocked behind the operation.

- `observePostgres` reads both lists pair by pair and requires each recorded
  cluster to still be present; lists of different lengths or an empty element
  stay refused as not configured.
- The baseline now sorts the (version, cluster) pairs together instead of
  sorting each list on its own, which could pair a major 16 with the cluster of
  an 18. An old baseline stays readable: with equal majors, pairing by index is
  exact, and a wrong pairing can only fail closed.
- A host with a single cluster produces the same baseline and the same path as
  before.

## An operation awaiting recovery no longer blocks `helper update`, and a registry installed by an earlier Shuttle no longer blocks recovery

On 2026-10-15, a preprod deploy refused by the memory guard stayed
`recovery_required`. The VM's root helper was at v0.0.20: its recovery checked
the Caddy route with `caddy config`, a command that does not exist (fixed long
ago in the sources). Every recovery failed, and `shuttle helper update` was
refused because that same deploy was waiting for recovery: the `helper-update`
reservation is global and `operations.conflict` blocked it on any
`recovery_required` record, then the helper migration (journal and writers
inventory) refused in turn. Only a binary copied by hand onto the host broke
the loop.

- A `helper-update` reservation still waits for a live operation (active
  lease), but no longer for a `recovery_required` one: that one has no runner
  anymore, and replacing the helper is precisely the remedy when the helper is
  what cannot recover. The migration admits such a record if it is consistent
  (`state` and `recovery_required` agree); its writers must still be closed
  (otherwise `shuttle operations writers <id>` first), the old helper's
  processes are still drained before the end, and the record stays
  `recovery_required` for the new helper. Other global operations (backup,
  reboot...) still wait for recovery.
- The recovery then run with a v0.0.37 helper failed on `missing recovery
  proof: registry image identity is unsafe`: the registry ran
  `registry:3.1.1`, set up by an earlier Shuttle, and only the current pin
  3.1.2 was admitted. Neither `setup` nor a deploy recreates an existing
  registry to change pins, and only a deploy released by that recovery could
  have moved it forward. The previous pins are now listed
  (`rootRegistryPreviousImages`, exact digests) and recovery accepts a container
  that carries one if it has the `dev.shuttle.owner=system` label; the loopback
  binding, `restart: always` and health are still required. Recovery restores
  what exists, it does not upgrade the registry. No other recovery check
  compares the host with a compiled pin.

Both fixes act from the installed helper: a host whose helper is older than
this version stays under the old rules until its first update.

## A memory guard that warns no longer writes "deployment refused"

With `--memory-budget=warn` (Swarm) and under the Compose strategy, the alert
reused the refusal text: `⚠ deployment refused: the rolling update needs 2.25
GiB ... continuing because --memory-budget=warn`, in a deploy that went on and
succeeded (Demo-app, 2026-10-15). The alert now opens with `Memory budget
exceeded` followed by the same figures; only the `strict` refusal keeps
`deployment refused`.

## `deploy --memory-budget=warn`, and the memory guard no longer counts stop-first services

On 2026-10-15, `shuttle deploy` of Demo-app refused before any build:
`the rolling update needs 2.25 GiB of free memory (agents-api 512 MiB,
agents-worker 512 MiB, api 512 MiB, redis 256 MiB, web 512 MiB), host has
1.09 GiB available of 2.97 GiB`. The four application services then used about
420 MiB in total. The guard adds up ceilings, not resident sizes: on a 3 GiB
host it requires 75% of the RAM free.

- The Swarm guard no longer counts `update_order: stop-first` services: their
  old task stops before the new one starts, there are never two copies.
  Compose keeps the full list, as a ceiling the host must hold.
- `shuttle deploy --memory-budget=warn` reports going over the overlap ceiling
  and deploys anyway. `strict` stays the default. An unreadable configuration
  or an unreadable `/proc/meminfo` stay errors in both modes: `warn` accepts a
  visible overcommitment, not a guard that measured nothing.
- No serialization of services: `docker stack deploy` does not offer it, and
  orchestrating it in the root helper would complicate prune, partial failures
  and rollback. No automatic threshold either: the choice stays the operator's.

## The edge no longer publishes `Via: 1.1 Caddy`

Caddy's `reverse_proxy` adds `Via: 1.1 Caddy` to every proxied response:
reported on 2026-10-12 in example.com's network tab, the header advertises the
proxy and the protocol in front of the application without serving any client.
The `shuttle_security` snippet removes it (`header -Via`). Caddy defers a
removal, so it also removes the header added after the upstream response;
checked with caddy v2.11.7, the other headers unchanged. The route proof in
`origin.go` does not read `Via`.

## Caddy and registry pins refreshed: caddy v2.11.7, registry 3.1.2

The digests embedded for the Caddy edge and the local loopback registry were no
longer those of `caddy:latest` and `registry:latest`: the production edge update
of 2026-10-12 reported it with two `WARNING`s. The pins move to
`caddy@sha256:f2a1290d...` (v2.11.7, the version on which the new
`shuttle_security` header behavior was checked) and to
`registry:3.1.2@sha256:ddf75434...`. Same major in both cases. The Redis and
RabbitMQ pins do not change here: upgrading a data service requires its own
check.

## A pinned infrastructure image newer than `latest` warns instead of refusing

`setup` and `deploy` refused to install Caddy, Redis, RabbitMQ or the registry
as soon as the digest pinned in the binary was no longer that of the stable tag
on Docker Hub. On 2026-10-12, that refusal blocked an urgent update of the
production edge: the digest read back was still an official, signed release;
only Docker Hub had published something newer. Operator decision: it is an
alert, not a barrier. The command prints a `WARNING` that names the channel and
the installed pin, and goes on with the pin read back. A stable tag that cannot
be resolved is handled the same way. Refreshing the pins stays a release task.

## `setup --adopt --cutover-edge` updates the Shuttle edge already in place

On a host whose 80/443 are held by the Shuttle edge itself, the adoption survey
reports the `shuttle-edge_caddy` container and, next to it, the `docker-proxy`
processes that publish its ports. The container was indeed ignored (redeploying
it is the idempotent path), but `docker-proxy` was read as a foreign listener
that could not be restored, and `--cutover-edge` refused. Seen on 2026-10-12 on
the demo production, that refusal kept the new `shuttle_security` snippet from
being applied.

A `docker-proxy` on a port a container also publishes now counts as that
container's publication. A lone `docker-proxy`, with no container published on
its port, stays refused as before.

## A pending reboot no longer stops `setup --adopt`; it is reported

`shuttle setup --adopt --yes` refused to start as soon as the host carried
`/var/run/reboot-required`. On the demo production, the marker came from a
kernel update by unattended-upgrades five weeks earlier, and on 2026-10-12 the
refusal blocked a simple update of the Caddy edge. The guard protected nothing:
an adoption never reboots without `--allow-reboot`, and each stage is
protected by its checkpoint.

Operator decision: a pending reboot is an alert, not a barrier. The command
prints a `WARNING` that names the host and the flag, then goes on without
rebooting. `--allow-reboot` keeps exactly its meaning: let the run take the
reboot. The plan's `pending reboot` line now says "warning only".

## The edge no longer replaces the security headers the application sends

The `shuttle_security` snippet set `X-Content-Type-Options`,
`Referrer-Policy` and `X-Frame-Options` unconditionally. Caddy therefore
overwrote the application's value: measured on 2026-10-12 on example.com, pro
and bo, which send `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`
on their token-carrying routes, the visitor received `SAMEORIGIN` and
`strict-origin-when-cross-origin`. An application could not protect itself more
than the edge.

These three headers become defaults (`header ?Field`): they are written only if
the application does not send them. HSTS stays set unconditionally; it is a
property of the domain. Each default has its own `header` directive: in a
single block, Caddy groups the `?` fields into a single condition, true only if
none exists, so an application that sent `X-Frame-Options` also lost the
default `nosniff` (reproduced with caddy v2.11.7). An application that sends
nothing keeps exactly the previous protection, and the route proof in
`origin.go` still sees these headers. The Caddyfile content changes, and so
does the name of its Swarm config: the next `shuttle setup` updates the edge.

## Binaries are built with Go 1.27.2, without the flaws of the 1.27.0 stdlib

The `scripts/release.sh` gate refused the release on 2026-10-10: `govulncheck`
found nine vulnerabilities called by our code in the Go 1.27.0 stdlib
(net/http, http2, crypto/tls, net/textproto, os), all fixed in 1.27.2. The
workflows pinned `go-version: '1.27.0'`, so CI would have published vulnerable
binaries. They now take the latest stable Go (`go-version: stable`), and
`go.mod` declares `toolchain go1.27.2` so that `release.sh` and `make install`
on a workstation still on 1.27.0 download the fixed toolchain instead of
failing. The language stays `go 1.27`.

## A failed deploy that promoted nothing no longer blocks the next deploy

Every `shuttle deploy` failure ends its reservation with `operation-abort`,
therefore in `recovery_required`, even when it dies in the local image build
before any promotion. The next deploy of the same application was then refused
outright with `operation ... requires recovery for deploy (target
demo-console, ...); waited 0s`. Measured in the 198.51.100.31 journal: about
ten demo-console deploys `recovered` between 2026-10-06 and 2026-10-10, each
time by the same manual gesture (`operations recover --dry-run`, reading "tasks
match retained current digests", then `--yes --plan-digest`) for a plan that
had nothing to do (`completed: none`).

The deploy now performs that gesture itself, and only that one: when the
reservation is refused by an unrecovered deploy of the SAME application, it
asks the helper for the plan and applies it only if the observation is `safe`,
with no missing proof or unresolved item, and no derived action
(`observed.actions` empty). The apply is tied to the observed digest, which the
helper observes again under its lock before closing the record. Another
application, a `helper-update`, a VPS operation or a plan that would touch the
host stay with the operator: the deploy stops and names the command
`shuttle operations recover <id> --dry-run`. Nothing changes on the helper
side; updating the CLI is enough.

## A build runner's supervisor no longer stops on a half-read heartbeat

`main` CI failed on 2026-10-08 on
`TestRunnerSupervisorCleansItsLeaseAfterControlDisconnect` (`exit status
124`), while the same commit passed on `develop` and on macOS. The supervisor
wrote the heartbeat in place (`printf ... > heartbeat`), and its watch loop
reads that file every second from another process. `>` empties the file before
writing: a read that fell between the two saw an empty value and ended the
supervisor with `exit 124`, as if the client had gone silent. On a runner, that
stops a build in progress. Measured under `dash`: 20 empty reads out of 3848
with in-place writes, 0 out of 4852 with a rename.

The heartbeat is now written to `heartbeat.next` then renamed, which is atomic
within a directory. Nothing changes in configuration or protocol; the fix lives
in the command the CLI sends to the runner, so updating the CLI is enough.

## An operator note in the journal no longer blocks `shuttle helper update`

Measured on 2026-10-08 on the demo-console host (198.51.100.31): every signed
`shuttle helper update` failed before any replacement with
`read operation writer proof: json: unknown field "note"`, and left a
`helper-update` reservation in `recovery_required` that blocked the host. Three
attempts in September had already ended closed by hand. The cause was a deploy
record closed by hand on 2026-09-15, with a `note` field added to an event. The
coordinator reads that file without trouble, but the update's precheck reads
the whole journal again in strict mode and refused it, whatever the installed
helper version (reproduced with v0.0.27).

`Event.note` is now declared. Shuttle never writes it: the field exists so that
strict readers accept an operator annotation, like `note` on the writers state
since September. Any other unknown field stays refused. Replayed on the host's
45 real records: all pass. A host whose installed helper already carries the
defect cannot update through the signed path: it needs a single root
installation of the new binary, then `shuttle helper update` works again.

## A failed registry sweep after promotion no longer blocks the application

Measured on 2026-10-08 on `web` (operation `3231ee16`): `stack-apply` had
converged, the route was loaded, `web_web` ran 1/1 on the `current.yml` image.
Then a single `DELETE` of a stale manifest in the local registry got
`connection reset by peer`. The phase failed like any other failure, the
operation went `recovery_required`, and every following `shuttle deploy` was
refused at once. `operations recover` could not close it either: its plan
wanted to redeploy the previous release, then refused with `unknown retained
current artifact is not authorized`, because the `current.yml` the operation
wrote was not in its baseline. `api` had already been closed by hand on
2026-10-05 for the same reason; `web` too.

Two fixes, one per cause.

The sweep that follows a promotion (registry manifests, collector, cache cap,
local images) is housekeeping: each pass recomputes its plan from the kept
stacks and deletes the same leftovers. Its failure therefore ends the phase
with a warning (`warning` in the journal phase, `shuttle-root warning:` shown
by the CLI) instead of failing it, like the collector deferral when another
operation is active. The line is drawn in `sweepAfterRootPromotion`: the only
failure that still requires recovery is a registry the collector stopped
without being able to prove it came back, because every later pull would fail.
Swarm convergence is not part of it: it is proven before the sweep, and a stack
that does not converge fails its phase as before.

The sweep that precedes a deploy (`stack-reclaim`, under the deploy's
operation) follows the same rule: an image the daemon refuses to remove, a list
that is too slow or a shared lock held too long ends the phase with a warning,
because it leaves the host as it found it. The CLI shows it, and only the
identity and the checks before the sweep still fail.

`stack-apply` now journals the full digest of the `current.yml` it is about to
write (`current_manifest_sha256`), before the file, and does not write it if the
journal fails. Recovery of a `deploy` accepts a `current.yml` whose digest is
exactly the one this operation journaled, selects it as the target, compares
the running tasks with its digests and redeploys it only if they differ. A
`current.yml` that is not journaled, or journaled with another digest, stays
unknown and refused: the fail-closed rule does not change.

Compatibility: both fields are optional (`omitempty`), old records read and
recover as before, and an old helper ignores the new fields. Both fixes live in
the helper: they apply on a VPS only after `shuttle helper update`, to be run
outside any active operation. The signed protocol does not change.

## A failed build cache cleanup on the workstation no longer blocks later deploys

After a verified promotion, the client runs `docker buildx prune` on the
operator's machine. That command touches nothing on the VPS. When it failed
(Docker daemon restarted, builder already deleted), `shuttle deploy` marked the
cleanup as failed and ended the operation with an abort: the host's operations
journal went into `recovery_required`, and every following deploy of the
application was refused with "requires recovery for deploy" until someone
edited `/var/lib/shuttle/operations` by hand.

A local cache that does not empty says nothing about the release, which is
already promoted and verified. The failure becomes a warning that gives the
command to reclaim the space (`docker buildx prune --builder shuttle-<app>`),
and the deploy ends successfully. Compose mode, which does not use the
journal, follows the same rule. Writer failures (registry tunnel, remote
builder, closing the writes) keep their behavior: those can still touch the
host, so they still abort the operation. Nothing changes in the configuration.

## A Next.js build no longer uploads, on every deploy, a cache nobody reads again

The Swarm build exports its cache to the VPS registry with `mode=max`, so that
a compiled dependency stage stays restorable after the local cache is evicted.
On a Next.js Dockerfile, the intermediate stage starts with `COPY . .` then
`next build`: it changes on every commit, and its export (`node_modules`,
`.next`) is never read again. Measured on web: 114 s of export per deploy, 86 s
of it compressing that stage and 28 s sending it through the tunnel, for a
4 min 13 build.

`deploy.build_cache_mode` picks the mode of that export: `max` (the default,
including when the field is absent) or `min`, which exports only the final
image's layers. With `min` on the same project, the export drops to 3 s and the
full deploy goes from 5 min 10 to 2 min 06 (with a compilation cache kept on
the Dockerfile side). The image layers still leave with the export, so the push
that follows stays instant.

Nothing changes for a configuration that does not name the field: it loads
identically and still exports with `mode=max`. A value other than `max` or
`min` is refused at validation.

## A VPS whose network is below 1500 MTU no longer loses containers' large packets

Docker creates `docker_gwbridge` at 1500. On Google Cloud (1460), a VXLAN cloud
(1450) or a VM inside Kubernetes (1400), the default route interface does not
carry a 1500 frame. Swarm tasks and host-mode ports (the edge's 80/443) leave
through that bridge: the TCP handshake goes through, then every full segment is
lost. Caddy's ACME order hangs and an application's outgoing calls time out,
with nothing in the logs. FrankenDeploy hit the same failure on `docker0`
(yoanbernabeu/frankendeploy#112).

`20-docker` reads the MTU of the default route interface and, if it is below
1500, creates `docker_gwbridge` at that MTU before `swarm init`, with the
options Docker documents. An existing bridge belongs to an active Swarm and
recreating it requires leaving the Swarm: setup does not touch it, and the new
`doctor` check `docker.gateway_mtu` reports the gap with the steps to follow.
At 1500 or more, or if the MTU is unreadable, nothing is created. The
`20-docker` golden therefore changes its text, not its behavior on a 1500
network.

## A secret ignored by Git no longer enters an image through the build context

`.gitignore` and `.dockerignore` are two lists. A `.env.local`, a key or an SQL
dump hidden from Git still goes to BuildKit if `.dockerignore` does not name
it, and a `COPY . .` burns it into a layer pushed to the VPS registry and kept
for every rollback. With a remote builder, the context also crosses SSH.
FrankenDeploy fixed the same leak by sending only what Git tracks
(yoanbernabeu/frankendeploy#115).

Shuttle keeps the context as Docker defines it, because generated assets and
vendored files legitimately live there, and refuses the one case nobody ever
wants: a file ignored by Git, whose name says secret (`.env*` except templates,
`*.pem`, `*.key`, `*.p12`, `*.pfx`, SSH keys, `*.sql`, `*.dump`), that
`.dockerignore` lets through. The refusal names the files and the fix. Files
tracked by Git (an explicit choice, already audited by `doctor`),
`node_modules` and `vendor`, and a context outside Git are not affected. The
`.dockerignore` generated by `init` already excludes `.env` and `.env.*`: a
project initialized by Shuttle is not blocked.

## init declares APP_SECRET for Symfony like APP_KEY for Laravel

Symfony starts without `APP_SECRET`, which is worse than a refusal: CSRF,
signed URLs, remember-me and login throttling fail later, at the first request
that needs it. Laravel already had its `APP_KEY` declared by `init`. Symfony
had nothing, so the deploy could not refuse a secret the configuration did not
ask for.

`init --preset symfony` now declares `APP_SECRET`, on the host backend, exposed
as an environment variable, like Laravel, and the summary says to create it in
the VPS file. The existing resolution then refuses a deploy where it is
missing. Existing configurations do not change.

## Each tag publishes its signed binaries in a GitHub Release

Since the site was retired, a tag only produced a workflow artifact, which
expires and is hard to retrieve. The workflow now attaches the same files
(binaries, `checksums.txt`, signed `latest.json`) to a GitHub Release on the
tag, retrievable with `gh release download`. The repository is private: it is
not a public channel, and `shuttle update` still has no default origin
(SHU-13). A Homebrew tap or an install script, like FrankenDeploy's, requires
binaries anyone can download, which remains a product decision.

## A workstation that reboots no longer blocks an application's deploys

A `client_origin` writer is closed by a pidfd fence on the machine and in the
boot that started it. If the workstation reboots before the CLI has closed its
operation (lid closed, crash, power cut), `operations writers` refused:
`client origin machine or boot changed; refusing local PID fencing`. The
operation stayed `recovery_required` with no way out, and `conflict()` refused
any new reservation for the application. Measured on 2026-10-05 on `api`: a
deploy of 03-10 had finished `stack-apply` and converged, the workstation
rebooted, and every following `make deploy` was refused.

The end of a boot is a stronger proof than a fence: no process of a previous
boot can exist. The same machine-id with a different boot therefore produces a
receipt with no observed member (`EndedBootLocalReceipt`), without probing or
signaling any PID, since those numbers now point to other processes. The proof
hash is the one a pidfd fence would have produced on an already dead group: the
VPS helper verifies it without an update. Another machine stays refused.

The residual noted here on 2026-10-05 (`operations recover` of a `deploy`
interrupted after `stack-apply` stuck on `unknown retained current artifact is
not authorized`) is fixed above, in the entry "A failed registry sweep after
promotion no longer blocks the application".

## Shuttle moves to Apache-2.0

The CLI, the helper and the templates are Apache-2.0, installable with no
condition. The distribution site has been retired since 2026-09-14.
ADR: `docs/adr/0001-apache-2.0.md`.

## Production .env files must no longer pass through the workstation

Copying a production `.env` to a laptop so that Shuttle sends it back to the
VPS it came from is a move with no destination, and one more copy it can leak
from (disk, agent, zip, CI log). The `secrets.backend: host` backend already
existed. It was not the path `init` wrote, and no agent had instructions to
stick to it.

`shuttle init` now writes that backend as soon as a generated configuration
declares an application secret (Laravel `APP_KEY`), with
`secrets.host.env_file` set to `/opt/<app>/.env` on the server. Redis and
RabbitMQ stay generated on the host. A project with no application secret
(Hono plus Redis only) keeps `backend: swarm`, because the host backend
requires at least one application key. `.env.example` describes the schema and
says not to copy it locally for a deploy. `.gitignore` ignores `.env` and
`.env.*`.

The `shuttle-host-env` skill is embedded in the binary. `shuttle --install
skills` and `shuttle skills install` copy it into every local harness (Claude,
Grok, Cursor, Codex, OpenCode, Agents), at user level (every project on the
workstation) and at project level (colleagues). `init` already installs it in
the generated checkout. Running the install again after an update refreshes
the text.

Nothing changes for an existing configuration that names no backend: `Load`
keeps defaulting to `swarm`. `shuttle secrets set` stays the path for that
store.

## The sales site and its distribution are retired

On 14-09-2026, `releases.example.com` still served a web image of 15-08 that
stripped `key_id` and `signature` from the public manifest: `shuttle update`
therefore refused every signed release. GitHub Actions no longer started any
job, for lack of payment, and upgrading the site required seven migrations on
the production database, a new secret injected by the shared Caddy and a
decision about sales. The site is retired rather than half maintained.

Removed: `web/`, `deploy/`, the deploy, backup, restore and Stripe scripts with
their contracts, the `web` and `web-image` CI jobs, the Bun audit and the
upload of releases to the VPS. On the server, the service, its database, its
secrets, its images and the releases directory were erased.

The release workflow still runs the Go gate, builds and signs the binaries,
and keeps them as a workflow artifact instead of sending them to a directory
that no longer exists.

The CLI no longer has a default release origin. Keeping the retired site's
address made every command's update check call a dead host, and
`shuttle update` failed on a network error that did not show the real cause.
Without `SHUTTLE_SITE_URL`, the background check makes no call at all, and
`shuttle update` stops with "no release distribution channel is configured".
With `SHUTTLE_SITE_URL`, the signed behavior pinned to the origin is unchanged,
and `shuttle update --recover` still works with no origin.

## Two applications on the same VPS could not deploy at the same time

On 14-09-2026, `make deploy` of `api` failed within seconds:
`operation ... is active for deploy (target web, age 49s); waited 0s`. Nothing
was broken. `web` had been deploying on the same node for 49 seconds, and a
deploy was a global VPS operation, reserved before the build and refused with
no wait. Worse, `api`'s premigrate had already migrated the database: the
schema was ahead of the code until the manual rerun.

Deploy, rollback and run are now application operations. They exclude a global
operation and another mutation of the same application, nothing else. Backup,
restore, registry GC, cache-prune, helper update, reboot and destroy stay
global. An application's phase holds `/run/shuttle-root.app-<app>.lock` during
its Docker work and takes `/run/shuttle-root.lock` only to write its journal:
that lock, held during the whole `docker stack deploy`, is what would have
queued the promotions again even with a relaxed conflict rule.

What applications share stays serialized on `/run/shuttle-shared.lock`: writing
the Caddy fragment and reloading the edge, the registry and image store sweeps.
Registry GC runs only if its operation is alone on the host: it stops the
registry and deletes every blob no manifest references, which includes the
layers another application is pushing. Otherwise it is deferred and logged,
without failing; stale manifests are already deleted and the next lone
promotion reclaims their blobs. A resume is refused while another operation is
alive, because it restarts the registry.

On the client side, a conflict with a live operation is waited on for up to ten
minutes instead of failing; a conflict with a `recovery_required` operation
fails at once, with a distinct message (`requires recovery for`), since only a
resume can lift it.

Compatibility: a journal written by an old helper carries `scope: global` on
its deploys. It stays readable, and a legacy deploy still alive keeps excluding
everyone. The change takes effect only after `shuttle helper update` on each
VPS, to be done outside any active operation.

## The macOS binary no longer compiled since the operations journal

`make install` on a Mac failed with `undefined: jsonState`, then
`undefined: reserveRootOperation`, and the same darwin compilation in the
release workflow would have broken. Both functions existed only in
`//go:build linux` files, while code compiled everywhere called them. CI runs
`go vet` and `go test` only under Linux, so nothing reported it. `jsonState`
moves to `store.go`, with no build tag, because both implementations of
`writeStateAt` use it. `reserveRootOperation` gets, under macOS, the same stub
as the root helper's other actions, which refuses with "shuttle-root is
supported only on Linux". Behavior under Linux does not change: `go vet ./...`
passes for darwin and for `GOOS=linux`.

## A failing VPS was only visible by running doctor again by hand

Nothing watched the VPS between two commands: a stopped service, a full disk, a
stale backup or a certificate close to expiry stayed silent.
`monitoring.enabled` now installs one systemd timer per application
(`shuttle monitoring install|remove`, idempotent) that checks the Swarm
services, Docker, Caddy, the loopback registry, native PostgreSQL, Redis and
RabbitMQ only if they are configured, space and inodes for data, images, cache
and backups, backup freshness, TLS and drift in SSH, UFW, DOCKER-USER and
fail2ban, read-only. Dated `shuttle.monitoring/v1` reports tell healthy,
degraded, unavailable and not applicable apart; an expired or timed-out check
is never healthy.

Incidents and recoveries go through an explicit HTTPS channel, with debounce,
deduplication, bounded retries and a delivery failure log. The acceptance run
cut the channel during an application failure: the incident stayed pending,
then was delivered when the channel came back, and the recovery only once. The
`shuttle monitoring external` probe, run from VM 232, detected the same failure
independently of the VPS. A declared maintenance is bounded to seven days and
does not delete the history; an unreadable window is never treated as lifted.
No check purges or changes a network rule: the 203 security files checked
stayed identical. Monitoring is opt-in; a configuration without the key changes
nothing.

The acceptance run also fixed two false diagnostics. A webhook secret file
under `/etc/shuttle`, although documented, was refused because its parent
directory was held to the rule for private state directories: the channel
appeared unavailable with no explanation. And a VPS saw its public 22/tcp,
80/tcp and 443/tcp rules reported as unexpected on every cycle, while doctor
did not report them: the installed configuration carried neither the SSH port
nor the project's `access.allowed_public_tcp_ports`, and the runtime has only
that copy. It now carries them, and an explicit value under
`monitoring.security` keeps priority.

## Two commands could mutate the same VPS and a resume left no trace

A deploy, a rollback, a backup, a registry cleanup, a helper update or a reboot
could overlap, and a failure in the middle left only the lock free. Each
operation is now reserved in a persistent journal `/var/lib/shuttle/operations`
with an identifier, phases, result and resume actions, with no secret. During
an active deploy, the acceptance run started a deploy of another application, a
helper update, a reboot and a rollback: all were refused, naming the active
operation, its target and its age. Registry GC ran during that deploy and the
following rollback found the previous digest.

An interrupted operation stays `recovery_required` even with the lock free.
`shuttle operations writers` then `shuttle operations recover` show the
observed state and the actions as a simulation, and apply only with the exact
digest; a stale digest is refused. The acceptance run resumed a real deploy
this way, blocked by an image held by a stopped container, and revealed four
defects fixed here: the writers reader program refused every identifier, the
SSH builder supervisor wrote its receipts as 0664 under umask 0002, cleanup
failed on a still referenced image instead of keeping it, and the helper
migration refused every modern journal because of the `revision` field, which
blocked every signed update. The next update revealed two more dead ends: the
migration refused the `baselines` directory every coordinated deploy creates,
and a `helper-update` reservation that failed before any replacement could no
longer be resumed, blocking every global operation. The migration now accepts
that private directory, and the resume recognizes an update that never replaced
the helper. One last defect still made any update impossible after a
coordinated deploy: the candidate binary, started by the installed helper to
probe itself, read the journal again with no writers inventory reader. As soon
as a closed inventory existed, it refused in its `init` and the installed helper
only reported "replacement binary does not expose the shuttle-root interface".
The manual reproduction passed because it did not start the candidate from the
staging directory, the only case where that probe is active. The candidate and
a migration resume now read the inventories like the parent helper. A helper
installed before these fixes cannot receive them on its own: on the acceptance
VPS, recorded root corrections marked the failed reservations `failed`, then
the fixed helper was installed once outside the signed flow. It then resumed
the last blocked reservation through a signed plan, and a signed update with
three writers inventories present succeeded.

## Dedicated SSH builder with a persistent cache and daemon shutdown

`build.runner: "ssh"` allows building on a separate build VM or LXC without
moving the VPS loopback registry. The SSH identity is verified, the tunnel
starts from the builder and deployed images stay identified by digest. Local
mode stays the default when the key is absent.

The acceptance run on PVE VM 232 revealed two real transport gaps and a daemon
that survived the loss of the client. The wrapper now accepts the OpenSSH
arguments Docker emits, the supervisor keeps its control input and it stops the
identified containers of its run. After a SIGKILL of the client during a build,
the daemon stops within 15 seconds; the cache volume is kept. The SIGINT check
also revealed that a second call to Close could return before the cleanup
started by the signal handler finished. Concurrent calls now wait for the same
close result; SIGINT and SIGTERM were checked with the daemon stopped, the
tunnel closed and the cache kept. Wrong keys, fingerprints and targets, as well
as a busy tunnel port, are refused with no fallback to the local workstation.

Changes since `v0.0.1`, newest first. Moved into the release notes when a tag
is cut.

## Current official releases were blocked by mandatory vulnerability scans

Setup and deployment required Trivy and refused the latest official images when
their embedded dependencies had HIGH findings. A missing scanner or scanner
outage also prevented delivery. The operator withdrew that mandatory gate on
2026-09-13: installation now checks current stable versions and exact digests,
without requesting vulnerability evidence or exceptions.

`doctor --scan-images` remains an optional diagnostic with dated reports and
honest failure results. Existing image pins, native PostgreSQL, rollback
retention and the refusal of implicit stateful major migrations are preserved.

## Every Swarm deploy was refused for an edge image it never installs

After the CVE gate shipped, an application with neither Redis nor RabbitMQ could
no longer deploy: `shuttle deploy` stopped on "image security verification
requires Trivy on PATH" before building anything. The deploy scanned the shared
Caddy image unconditionally, yet only `setup` and `setup --adopt` install or
replace the edge. With Trivy present the outcome would not have changed, since
the pinned official Caddy image still carried high findings on 2026-09-13, so
every release of every application was blocked on a component it left alone.

The gate now scans exactly the infrastructure images the running command
installs. Setup and adoption still scan the edge and the registry. A Swarm
deploy scans its Redis and RabbitMQ images when it enables them, and requires
no scanner when it selects nothing. Missing or failed evidence for a selected
image still refuses the operation, and `doctor --scan-images` still covers the
edge.

## Application data had no encrypted, independently verifiable recovery path

The local PostgreSQL backup timer protected against some operator mistakes, but
its files disappeared with the VPS. The existing offsite scripts belonged to
the commercial SQLite site and could not recover a Shuttle application.

`backup create` now quiesces the application's services, captures native
PostgreSQL databases, role definitions, declared volumes, deployed images and
recovery configuration, then restores service health before committing an
age-encrypted archive and an Ed25519-signed receipt. S3 and Cloudflare R2 export
are optional. Uploads are read back and hashed before their receipt is published;
fetching verifies an independent public key before downloading archive data.

`backup restore` verifies the entire archive before contacting its target. It
creates a separate native PostgreSQL cluster, nonlogin Unix owner, private Unix
socket, fresh volumes and recovery image tags. It compares table counts, image
IDs, file hashes and numeric permissions. The real VPS drill caught directory
ownership loss that kept Redis from entering its restored data directory, and
Debian PID-file handling for a cluster owned by a separate Unix account. Both
are corrected. No production database or volume is overwritten; public traffic
cutover remains an explicit operator operation after the isolated restore.

## New infrastructure selections must be stable, current and checked for CVEs

Project instructions now require native PostgreSQL under systemd, never Docker.
New configurations select stable PostgreSQL 18, with 16 and 17 still supported
for declared clusters and restores. The default changes no existing data files.
Redis 8.10.1-alpine, RabbitMQ 4.3.5-alpine and Caddy 2.11.4 are selected by pinned
digests, and stable-tag resolution detects a stale shipped infrastructure pin.

Setup, adoption and Swarm deployment now require Trivy evidence for selected
infrastructure images before their installation or promotion. The database must
be at most 24 hours old; missing evidence and high/critical findings refuse the
operation. `doctor --scan-images` runs that check without changing the VPS.
The official latest images examined on 2026-09-13 still have high CVEs, so these
new selections are not approved for installation. Existing VPS images were not
upgraded during this work. The helper also refuses an implicit Redis or RabbitMQ
major change against an existing data volume.

## A rebuilt Swarm image could report success while serving the previous code

On a fresh Debian 13 VPS, a first deployment served `v1-cold`. Changing the
test application's release file to `v2-warm` rebuilt a different image, but
the next deployment still served `v1-cold` despite a successful release
identity check. The application lived in a Git-ignored directory: Git still
reported a clean parent commit, so both builds received the same tag. The
push skipped any tag already present in the registry, and the identity check
then compared the running service to that old registry digest.

The push now publishes an available local image even when the registry tag
already exists. Docker deduplicates unchanged layers; tag existence alone
cannot establish content equality, including when a base image changes under
the same source commit. A registry-only retry still works when local cleanup
has removed the image, and the separate mode=max build cache remains intact.
Before replacing a tag, Shuttle preserves its previous manifest under a
digest-derived tag. Otherwise the registry's untagged-manifest cleanup could
delete a retained rollback image: the VPS cache masked that loss during the
first rollback test, but a direct registry request returned 404. Normal
retention removes the preserved manifest once neither retained stack uses
it. The regression test reproduces the skipped push, verifies preservation
before replacement, refuses a replacement when preservation fails, and
keeps registry-only retries working.

## A deploy that changed nothing restarted every service anyway

Under `deploy.strategy: compose`, a deploy of the Demo pre-production with no
code change and a warm build cache rebuilt three images to the exact IDs
already running, and `compose up` still stopped and recreated every service
using them: the API and its minute of start-up, the CRM poller, the backup
sidecar. Only `redis`, on a digest-pinned third-party image, could have been
left alone. Measured on 2026-09-12: 10 s to stop the old containers, 59 s for
the API to come back healthy, of a 1 min 37 promotion, for a release that was
byte for byte the one before it.

The cause is the immutable tag. Compose recreates a container when the hash of
its service configuration changes, and the image reference is part of that
hash. Every deploy renders `image: shuttle/demo-api:<version>` with a new
version, so every built service is a configuration change even when the
daemon reports the same image ID under both tags. Same ID, different string,
restart.

Now, once the images are built or loaded and their IDs read from the host, the
deploy reads what the project runs (per container, the image ID, the
reference it was created from, and the ID that reference resolves to today),
and a built service whose new tag is the image it already runs is rendered
with the reference it already runs. The service hash is then the one Compose
has, and the container is not touched; the retention keeps that reference
alive because the new release file names it, and the new tag of an unchanged
image is untagged by the same retention at the end of the run. A service whose
image did change gets its new tag and is recreated as before. Every ID in the
comparison is the host's own reading from the one daemon, so a reference
removed or re-pointed since the container started is never written into a
release, and only a reference in the repository this run built for is
eligible: a container started under the project by hand is not Shuttle's to
name. If the report cannot be read, the deploy says so and renders the new
tags as it always did: a recreation too many, never a reference the daemon
did not confirm.

What stays: the release identity check still compares the running containers
to the IDs this run loaded, and the tag per release is still what a changed
image carries. A release directory may now name a tag of an earlier release
for an unchanged service; `shuttle status` shows the reference the container
was actually created from, which is that one. Rollback is unchanged: the
previous release file names the references it ran, and they are retained.

## A host nobody may change had no way to be deployed to at all

Every `shuttle deploy` ended in the root helper, and the root helper was only
ever installed by `setup`. That is the product: a host Shuttle hardened,
deploying signed stacks as the least-privilege account it created. It left one
case with no answer. The Demo pre-production is a shared host, in service, on
which the team's only acceptable change is the name of the user allowed to
deploy: no `setup`, no `sudo` rule, not even a temporary one. The first
`setup` attempt on it, in September 2026, is what taught the team that.
Reaching that host meant `scripts/deploy.sh` and nothing Shuttle offered.

`deploy.strategy: compose` is that answer, and it is a strategy rather than an
option of the swarm one because it gives up what the swarm one is for. Shuttle
builds the images on the workstation with the same buildx pipeline, streams
them to the host with `docker save` over SSH into `docker load`, renders a
compose project, uploads it under the account's home and runs `docker compose
up -d --wait` as that account. The host key comes from `server.host_key` in
`config.json` (an out-of-band fingerprint, versioned with the configuration,
recorded on first contact and refused if it later changes), because no `setup`
is there to record one.

What it keeps is deliberate: the immutable tag per image and its identity
proven by image ID after the load and again on the running containers; the
per-service hardening, now factored into one function both renderers call so
the two cannot drift; the origin proof and availability probe; `current` and
`previous` on the host for rollback; the measured budgets that never gate. What
it gives up is written in the documentation in as many words: nothing
privileged enforces the hardening, `compose up` recreates services in place so
the probe reports the gap rather than rolling back, no Docker Secrets, no
shared edge. Every configuration key that would promise one of those (the
managed Redis and PostgreSQL, the edge routes and gates, secret owners, the
setup accounts) is refused under this strategy, naming the key and the reason.

Three things were found while writing it and fixed for this path. Compose
interpolation was left to the host: a `${VAR:-x}` in a compose environment
reached the daemon and was resolved against the deploy account's environment,
and a `${VAR:?}` guard resolved to an empty string. The rendered project is
now interpolated here, after `deploy.env_file` is loaded, a `:?` with an unset
variable stops the deploy naming it, and every literal dollar is escaped so a
password containing one arrives intact. A compose project name shared with a
stack somebody runs by hand would have let `--remove-orphans` delete that
stack; the project defaults to `shuttle-<app>` and the preflight refuses a name
whose project runs from files Shuttle did not write. And a two-minute SSH
deadline would have cut a five-hundred-megabyte image stream mid-transfer; the
stream's deadline is sized from the bytes to move.

The first real run found the fourth thing. The laptop is Apple silicon and the
host is x86; the images built on the laptop were arm64, would have loaded on
the host without a word and failed at exec on the first start, and building
them for amd64 under emulation is not an option either, since Bun crashes
under it. Every build now targets the host's architecture, and
`deploy.compose.build` decides where it runs: locally with a stream when the
architectures match, or on the host's own daemon through the docker CLI's SSH
transport when they do not, with Shuttle still driving the arguments, tags and
labels and the host only lending its CPU. That transport trusts OpenSSH's
known_hosts, so it is used only once that file is seen to hold the fingerprint
`server.host_key` pins.

The first successful run then found the fifth: the retention loop that removes
old release directories globbed `*/`, which matches a symlink to a directory,
and removed the `current` link it had just written while reporting success.
Links are excluded from that loop, and the loop is now executed for real in a
test, on a release root with three releases and two links.

Two smaller costs went with the measurements of that first run. The free-disk
and memory budgets each opened an SSH session of their own, on top of the
preflight's; over a VPN every session is a handshake, and a deploy made a
dozen in a row. Both figures now travel in the preflight report. And `--pull`
re-resolved every base image on every build; a Dockerfile whose bases are all
pinned by digest cannot receive anything from it, so it is skipped there and
kept everywhere an unpinned tag may have moved.

The owner's rule for this strategy is that nothing built for a deploy survives
it on the workstation. The image tags are removed when the command ends,
success or failure; `prune_build_cache: all` also removes the BuildKit builder
and the volume it keeps, which is the trade the documentation names: nothing
left behind, and a cold build next time.

Nothing changes for `deploy.strategy: swarm`: the loaded configuration is
marshalled byte for byte as before, and the Swarm stack is rendered by the
same code through the shared hardening function.

## `--adopt` refused every host Shuttle had not installed, and Swarm refused `live-restore`

Adoption exists to converge a host a previous Shuttle generation set up, and it
proves that by looking for `/opt/shuttle/<app>/state.json` before it does
anything. Nothing in this generation writes that file. So a host in service
that Shuttle never touched (a Compose stack somebody deploys by hand, with its
own accounts, its own firewall and its own `daemon.json`) could only be taken
through a fresh `setup`, which means first contact as `root`, a parked stack,
`dist-upgrade` and an unconditional reboot. On a Scaleway instance that path is
worse than fragile: the provider rewrites root's `authorized_keys` from its
metadata on every update of its agent, and the key that let the first stage in
is gone when the next one connects. That is how the first attempt on the Demo
pre-production ended on 2026-09-11, with the host rebuilt by hand.

`--adopt --unmanaged` takes such a host. The flag is explicit rather than the
gate being lifted, because "adopt" has meant "what Shuttle already installed"
since it existed, and the marker is how it tells a Shuttle host from an
unrelated machine. The survey now reports the marker's state instead of exiting
on it, and refuses only when the marker is absent, this generation has not
claimed the host either, and the flag was not given, so an interrupted claim
resumes without the flag, and the refusal text for the default case has not
moved a character.

The plan is written from what the survey found, never from the flag. It says
whether this run converges a Shuttle host, resumes a claim, or claims a host
that never was; and on that last kind it says what claiming changes, before
`--yes`, because three of those changes were discovered the hard way:

- `docker swarm init` refuses a daemon running with `live-restore`, and the
  Demo host runs with it. 20-docker now turns it off on an adopted host: the
  value is flipped in `daemon.json` with `jq` so every other key survives (log
  rotation lives there), the previous file is saved beside it, a file that is
  not JSON is refused rather than rewritten, dockerd is reloaded rather than
  restarted so no container stops, and `LiveRestoreEnabled` is asserted false
  before `swarm init` and again after. The plan states the consequence: from
  then on a dockerd restart or the deferred reboot restarts every container.
  `swarm init` also names its `--advertise-addr` on an adopted host, taken from
  the default-route interface, because an instance with a private-network NIC
  carries two global addresses and `swarm init` refuses to choose. The fresh
  stage is byte-identical, and now has the golden file the other stages had.
- 40-runtime resets the firewall to SSH and the declared public ports. A host
  in service publishes more (an API on 8001, a second front-end port, a
  database), and every one of them stopped answering with no warning. The
  survey lists what containers publish today, and the plan names the ports
  that will close and the key that keeps them.
- `--cutover-edge` stops the container on 80/443 and leaves its restart policy
  alone. Stopped is not gone: under `restart: always` the next dockerd restart
  (likelier now that live-restore is off) starts it again and races the edge
  for the ports. The cutover reads the policy, sets it to `no` after the stop,
  and puts the surveyed value back on the restore branch, so a failed cutover
  leaves the container exactly as it found it. The plan and the completion
  report both name the policy and the two commands that revert.

Two more lines in the plan cost nothing and would each have been an afternoon:
30-postgres installs a PostgreSQL server whether or not the application uses
one, and until the first `shuttle deploy` the edge serves no site on the ports
it just took. The deferred-work line about migrating the adopted database is
now printed only when there is an adopted database, which on a host Shuttle
never installed there is not. And the refusal for a first-contact account
without passwordless sudo (the first thing an operator meets on such a host)
now prints the sudoers line to write instead of naming the concept.

Nothing changes for an adoption without the flag, and nothing for a fresh
setup.

## `setup` locked out everyone on the host it was not told about

The signed SSH baseline names exactly who may log in, and it named `deploy`,
the declared operator, and under adoption the account the run arrived on. That
is the right list for a VPS one person owns. On a host other people log in to
(a shared pre-production, a server colleagues still deploy to through another
path), every other account lost SSH the moment the baseline committed, and
nothing in the plan said so: the dry run listed the accounts it would keep and
was silent about the ones it would not. The first `shuttle setup` on such a
host on 2026-09-10 ended with the host rebuilt by hand.

`setup.retained_users` and the repeatable `--retain-user` flag name the
accounts that must survive. A retained account is signed into `AllowUsers` and
nothing else happens to it: Shuttle creates none, installs no key, writes no
sudo rule and leaves group memberships alone. A `docker` or `sudo` membership
it holds is root-equivalent access today and stays so; that is the operator's
decision, and the plan and the final report say it in as many words instead
of hiding it. An account meant to be *changed* (given the managed sudo rule,
its groups reduced) is the operator, and an account cannot be both.

Retaining an account that could not log in afterwards would be the same
lockout with a plan claiming the opposite, so a read-only preflight refuses,
before anything is changed, an account that does not exist, is a system
account, has no login shell, or has no `authorized_keys` holding a key
`ssh-keygen` can read: the baseline closes password logins, so a key is the
only way in. Every refusal names the account and the reason.

What is proven afterwards is the directive, not the login: the post-hardening
audit already checks that `sshd` enforces the signed list, and no private key
of a retained account is held on the machine running `setup`, so unlike the
operator no session is opened as them. Under adoption they join the signed
list beside the administrators whose login is proven, and never enter those
proofs. `root` and `deploy` cannot be retained, neither can the operator, the
whole list fits the root helper's existing bound of 8 accounts, and retaining
the first-contact account while asking `--lock-out-first-contact-user` to
remove it is refused as the contradiction it is.

A configuration that names nobody produces the baseline, the plan and the
report it always produced, byte for byte.

## `make install`: running the build you just made

`scripts/release.sh` deliberately does not touch an installed binary, and
`shuttle update` is the user path: it downloads a signed release. Between
the two there was nothing, so running a freshly built CLI meant retyping a
`go build` with four `-ldflags` by hand. Getting one wrong is not loud: the
binary works, and only fails months later, on an update it can no longer verify.

`make install` builds for the current platform and replaces the binary on PATH,
retaining one generation as `shuttle.previous` so a bad install does not need a
rebuild to undo. It embeds the release verification keyring exactly as a release
build does, reading it from the GitHub Actions variables rather than keeping a
copy that could drift. Those keys are public; the signing key stays in CI. With
no authenticated `gh` the build still succeeds and says plainly that the result
will refuse `shuttle update`.

Developer tooling only. Nothing that ships to a customer changes.

## An environment overlay no longer blanks the base it layers onto

`shuttle deploy -e preprod` reads `config.preprod.json` over `config.json`. It
merged the two as decoded `Config` structs, and a Go struct cannot tell "absent"
from "zero": every field the overlay did not restate was marshalled as its zero
value and overwrote a perfectly good one. Sixty-one fields carry no `omitempty`,
so sixty-one values were destroyed by an overlay that never mentioned them.

The lucky case failed loudly. An overlay declaring a domain and a host (which
is the whole point of an overlay) reset `version` to 0 and the deploy stopped
on "unsupported configuration version 0: Shuttle requires version: 2", naming a
field the operator had written correctly. The unlucky cases had no such guard:
`app`, `deploy.retain`, `secrets.backend` and every `services.<name>.port` were
blanked in silence, and the operator would have read the consequences off a
deployed stack.

Merging the parsed documents instead of the decoded structs makes an overlay
mean what it looks like it means: only the keys it contains are replaced, at any
depth. `server: {host: ...}` now replaces the host and leaves `user` and `port`
where they were. Both files are still validated on their own first, so an
unknown field in an overlay is still an error and still names its own file, and
a named environment with no file beside the base is still not an error.

This is the mechanism's first working release. Anyone who had tried it and
concluded that `-e` was unusable was right.

## `secrets.backend: host`: credentials a workstation never holds

Every declared application secret had exactly one source: the encrypted local
store. That is the right default for an application deployed from the machine
that created it, and the wrong one for a server whose credentials already exist
and are meant to stay where they are. Adopting Shuttle for such a deployment
meant copying forty-odd live credentials onto a laptop so that Shuttle could
send them back to the machine they came from: a movement with no destination,
and one more place they can leak from.

`deploy.env_push` looked like the answer and was not. It is declared, it is
validated, and nothing reads it: no code path has ever uploaded or preserved an
environment file on the host. A `env_file` named in a compose file is read by
`os.ReadFile` on the workstation and materialised into the signed stack, so the
values were on the laptop and in `docker service inspect` either way.

`secrets.backend` now accepts `host` alongside `swarm`, with
`secrets.host.env_file` naming an absolute path **on the VPS**. The root helper
opens that file itself, takes only the keys the configuration declares, and
publishes them as Docker Secrets. Nothing travels: the CLI never sees a value,
the plan carries coordinates rather than material, and the stack receives object
names as it always has. What is mounted under `/run/secrets` is identical to
what the local store produces, so `expose: file` and `expose: env` behave the
same and no application code changes.

The mechanism is the one the managed Redis and PostgreSQL credentials have
always used (generated on the host, published by the helper, referenced by
name), generalised to secrets the operator owns rather than ones Shuttle
generates.

Versioning is what made this more than a file read. A Docker Secret is
immutable, so a changed value has to arrive under a new name, and the client
has to know that name before it can write the stack that mounts it. The local
store versions an entry with a random identifier it keeps beside the value; a
plain environment file has nowhere to keep one, and any identifier Shuttle
wrote next to it would fall out of step with the first edit nobody told Shuttle
about. The host backend hashes the value instead and returns a twelve-character
fragment, so editing the file *is* the rotation signal, and Swarm rolls the
service. A truncated digest is not a value: it changes when the value changes
and discloses nothing about what it is.

Reading a path the caller names is a power the helper did not have, so it is
bounded. `secrets-host` is the only action that accepts those coordinates, on
the same central guard that keeps secret material on exactly one action. The
path must be absolute and traversal-free, checked in the wire contract and
again by the helper. The file is opened with `O_NOFOLLOW`, must be regular, must
not be world-writable (a credential is worth what the weakest account able to
rewrite it is worth) and is bounded at 1 MiB. Only the declared keys are
extracted; a real `.env` holds far more than an application's secrets, and
taking it wholesale would publish as a credential every line anybody ever added
to it. A key that is present but blank counts as missing, because an empty
credential produces a container that starts, authenticates against nothing and
fails later.

The helper advertises `secrets-host`, and a configuration using the backend
requires it during the capability negotiation that already runs before the first
build. An older helper therefore refuses at the desk. The alternative would have
been a stack mounting objects nobody created, and services waiting for them
until the promotion budget ran out without ever saying why.

Missing keys are named. A deploy whose server does not set a declared secret
stops with the list of keys and the path to fix, rather than at convergence.

Two smaller corrections travel with it. An unknown `secrets.backend` now names
both accepted values instead of only the supported one, the half of the answer
the operator already had. And `shuttle secrets --file` no longer defaults to the
literal `.shuttle/secrets.enc`: it falls back to `secrets.file`, then to that
path. A project that had moved its store was read at the declared path by every
deploy and at the default path by every `shuttle secrets`, so `list` showed an
empty store for secrets that were there and `set` wrote a second one the deploy
never opened.

Nothing changes for `secrets.backend: swarm`, which remains the default when
`secrets.items` is declared and no backend is named.

## Two critical Next.js advisories closed, and the audit gate is green again

The daily Security Audit had been red since 09-09-2026. `bun audit` reported
five findings against the committed lockfile: two critical unauthenticated
remote code execution advisories in `next` below 15.5.24 (GHSA-p293-qw3h-jr36,
GHSA-2xp9-vwfh-vxw4), the libheif vulnerabilities reachable through `sharp`
below 0.35.4 (GHSA-rgj7-g3m4-5g8c), and the `js-yaml` merge-key denial of
service (GHSA-2883-xcg3-v3hh) under both `gray-matter` and `cosmiconfig`.

The floors move to `next` 15.5.25 and, in the overrides that already steer this
transitive, `sharp` 0.35.4. `js-yaml` needed neither: the declared ranges
already admit the fixed 3.15.2 and 4.3.2, and only the lockfile was stale.

Refreshing that lockfile is not surgical. Bun accepts nested overrides and
scoped resolutions without applying them, and removing a single entry by hand
makes it print `warn: Ignoring lockfile` and re-resolve everything. So the whole
tree moves to the latest version each declared range already allowed.

That carries `better-auth` from 1.6.26 to 1.7.3, which added a required
provisioning-origin argument to `internalAdapter.createUser`. `provisionBuyer`
declares `{ method: "admin" }`: a buyer row is created server-side from a paid
checkout, not from a sign-in flow, and the buyer authenticates later through the
email OTP plugin.

## Three readiness checks that failed on correct hosts

**`runtime.redis_service` never found a stack Redis.** `docker service ls
--filter name=` matches a service name by PREFIX, so `name=_redis` matched
nothing at all: Swarm names the service `<stack>_redis`. Measured on demo
(08-09-2026), `docker service ls` listed `demo_redis` and
`demo-preprod_redis` while the filtered form returned an empty set, and the
check reported "No application Redis Swarm service could be inspected" on a
host running two. The names are now listed and matched on the suffix.


**`ssh.allowed_users` broke as soon as an operator account existed.** `sshd -T`
prints one line per value of a repeatable directive, so the `AllowUsers deploy
ops` that setup itself signs comes back as two `allowusers` lines. The parser
kept the last one, so the check compared `[ops]` against `[deploy ops]` and
failed High on every host using `--operator-user`, for a configuration
Shuttle had just written. Repeated directives are now joined.

**`filesystem.unmanaged_suid_sgid` reported a distribution binary.** Under
usrmerge `/bin` is a symlink to `/usr/bin`, and a package may register either
spelling: `fuse3` owns `/bin/fusermount3`, `find` walks `/usr/bin/fusermount3`,
and `dpkg-query -S` on that path finds nothing. Measured on Ubuntu 24.04:
`dpkg -V fuse3` clean, the check reporting one unmanaged privileged executable.
The check now tries the alternate spelling before reporting.

## A fresh setup no longer fails its own deploy-user readiness check

`setup` creates the deployment account with `useradd --create-home` and then
sets `.ssh` to 0700 and `authorized_keys` to 0600, but never the home itself,
which keeps the distribution default (0750 on Ubuntu). `access.deploy_user_ssh_files`
requires 0700 on all three, so every freshly set up host reported a High
finding caused by the setup that had just run. Measured on a v0.0.6 host:
`homeMode: 750`. The home is now installed at 0700 in both the fresh and the
operator paths.

## `--skip-build` says what it needs instead of failing as `docker push`

The flag reuses an image the workstation already built: it is the retry path
for a deploy whose build succeeded and whose push or promotion did not. Used to
re-publish an unchanged stack, no build ran, the daemon held no such tag, and
the run died on:

```text
push 127.0.0.1:35979/demo-api:618304a: exit status 1
```

Nothing in that line names the flag, the image, or what to do. The push now
checks the local daemon first and refuses with the reason and the way out.

## The helper bootstrap no longer points at a door shuttle closed itself

A helper older than capability negotiation cannot replace itself, and the error
said to "bootstrap this release once with root access". But `shuttle setup`
writes `PermitRootLogin no`: the binary cannot be scp'd as root. Measured on a
v0.0.4 helper, the host stayed undeployable until someone found the provider
console by themselves.

The three messages now carry the route that works: copy the binary to the
deployment account, which is reachable, then install it from the provider
console as root. `signed-helper-update` (v0.0.6) makes this a one-time step for
hosts that have it; the ones that do not are exactly the ones reading this
error.

## `services.<name>.update_order`: one service may step aside before its replacement starts

Shuttle generated `order: start-first` for every service, unconditionally
(`swarm_stack.go`). That is what buys zero downtime on a single node, and it is
the right default. It is also fatal to one kind of service: a task holding an
**exclusive lock on a mounted volume**. Its replacement starts while it still
owns the file, cannot take the lock, and exits; Swarm then rolls the entire
stack back, and the release fails on a service nobody was changing.

Measured on `api` (demo, 04-09-2026), a Mercure hub on a BoltDB file:

```text
provision http.handlers.mercure.bolt: "": invalid transport: timeout
```

The outgoing task was still logging health checks 25 seconds after its
replacement had started. The stack file already carried the invariant in a
comment ("Bolt transport, single writer. Never two replicas, never
start-first") and had no way to express it, since Shuttle generates the whole
`deploy:` block and replaces the file's.

`services.<name>.update_order` accepts `start-first` or `stop-first`. Unset means
`start-first`, so every existing configuration produces the same stack as before.
The same order is applied to `rollback_config`: reversing it during a rollback
would recreate the overlap at the worst possible moment.

**The published service may not opt out.** It is the one behind Caddy, and
stop-first there is not a slower rolling update: it is a window with nothing
answering. The configuration is refused at validation rather than discovered
mid-promotion.

This is an exception for lock-holding services, not a general knob.
