# Shuttle: project rules

## Component versions and security

These rules apply to new installations, generated configurations, default images
and updates of Shuttle's dependencies.

- PostgreSQL is always installed natively on the host and managed by systemd.
  Never propose or install PostgreSQL in Docker, not even for a restore recipe.
  Its configuration must fit production: private access, SCRAM, restricted
  rights, backups and a verified start order.
- PostgreSQL has no branch officially called LTS. For a new installation, use the
  latest supported stable major and its latest minor patch, from the signed
  official repository. Check the support policy before updating the default.
  Reference checked on 2026-09-13: 18.6. Exclude beta and RC versions.
- Never turn a configuration update into an implicit major migration of an
  existing database. Keep backups compatible and restore their source major; a
  major migration is prepared and tested.
- Docker Engine, Redis, RabbitMQ, Caddy, the registry and the other containerized
  components must use their latest official stable version, resolved at every
  setup and deploy. Resolve the version, then keep the exact digest in the
  deployment. A mutable `latest` tag alone never identifies the image that runs.
- CVE scans are optional diagnostics. They block no installation, update or
  deployment, and need no operator exception. When a scan is requested, keep its
  dated report and its image identity. A missing or failed scan is not a healthy
  result. This decision of 2026-09-13 replaces the former mandatory scan and CVE
  refusal.
- Keep the images needed for rollback. Do not change the major of an existing
  stateful service without checking the compatibility of its data.

References:
- https://www.postgresql.org/support/versioning/
- https://docs.docker.com/scout/quickstart/

## Backups

Cloud export is optional. Without cloud, keep an encrypted archive in the chosen
directory. The supported cloud destinations are AWS S3 and Cloudflare R2.
Credentials come from the environment or the SDK credentials mechanism, never
from config.json, logs or the Git repository. A test restore must use isolated
resources and must not replace production databases, volumes, accounts or
services.

## Working in this repository

Preserve changes already present in the working tree. To run the CLI built from
these sources, use `make install`, never `shuttle update`. Write every Markdown
file in English. With every user-facing change, update CHANGELOG.md (at the top)
and README.md, and run the matching tests. From app/go-cli, run `gofmt -l .`,
`go vet ./...` and `go test ./...`.
