# Stable versions and optional vulnerability diagnostics

PostgreSQL runs natively under systemd. New configurations use the latest
supported stable PostgreSQL major. Existing clusters keep their declared major
until an explicit, tested migration.

Setup and deploy resolve official Docker Hub infrastructure tags over HTTPS.
Redis and RabbitMQ track their retained major using `<major>-alpine` tags. Caddy
and the loopback registry track their configured major tags. A fresh host uses
Redis 8, RabbitMQ 4, Caddy 2 and registry 3. The CLI records each resolved
reference as `<repository>:<tag>@sha256:<digest>` in the signed stack. That
identity is used by rollback, recovery and image cleanup. Major changes to a
stateful service require an explicit, tested migration.

Docker Engine comes from its signed official package repository. Infrastructure
resolution uses no Docker CLI and does not require Buildx. If Docker Hub cannot
be reached, a retained host keeps its running infrastructure digest and reports
that fallback. A fresh host fails with the resolution error.

`setup`, `setup --adopt` and `deploy` do not require Trivy or CVE reports. Scanner
availability and vulnerability findings do not block these commands. An
operator can request a separate diagnostic:

```sh
shuttle doctor --config config.json --scan-images
```

Only this optional flag requires Trivy. It uses the existing signed audit to select
retained infrastructure digests from the VPS without changing it. A retained
application stack is evidence of the deployed selection, not a check of each
running task. If the audit fails or an identity is missing, that image uses the
local selection and the output says `local-selection`. Each report includes
`ShuttleScan` with its reference, scanned repository digest, scope and VPS
provenance. Reports and scanner/database metadata are saved under
`.shuttle/security/`; a report without a repository digest is not accepted. A failed scan, database older than 24 hours,
mismatched image identity, or HIGH/CRITICAL finding returns a diagnostic error.
That result does not authorize or refuse a later installation or deployment.

The diagnostic covers infrastructure images, not all custom application
packages or the host operating system. The ordinary doctor checks host posture
and pending security updates independently.

## Newer releases

Setup and deploy pick up a newer infrastructure digest only when they run, and
the base images `init` pinned into a Dockerfile are never resolved again. To see
what a fresh resolution would change, without changing anything:

```sh
shuttle doctor --config config.json --outdated
shuttle doctor --config config.json --outdated --format json
```

Each line has a status: `current`, `outdated`, `not-checked` (nothing can be
compared, with the reason) or `unknown` (the lookup could not run). It covers:

- Shuttle itself, against the latest published release. A development build is
  `not-checked`; `shuttle update` applies a newer release.
- Every `FROM` of the Dockerfiles declared in `config.json` (`build.dockerfile`,
  or each `build.services` entry), including a `FROM ${NAME}` whose value comes
  from a global `ARG` or a `build.args` entry, expanded with the deploy's `.env`
  (`deploy.env_file`). A semver tag stays on its major and variant
  (`node:24.11.1-alpine` follows `24.x.y-alpine`); any other tag is re-read as
  is. An image without a digest, or outside Docker Hub and ghcr.io, is
  `not-checked`. A missing Dockerfile is `unknown`, except a top-level
  `build.dockerfile` named `Dockerfile` (the default, which an application that
  builds nothing also gets): that one is `not-checked`. A `FROM` argument with
  no value, or an empty one, is `unknown`, and so is a `FROM` continued on the
  next line, which is not read. Global `ARG`s expand in order, like in Docker,
  including `${NAME:-default}` and `${NAME:+value}`. Builds inferred from `docker-compose.yml` are not read.
- The infrastructure, through the signed audit: Caddy and the registry as
  inspected on the host, Redis and RabbitMQ as recorded in the signed stack
  retained on the VPS (what Shuttle deployed, not a check of each running task).
  Each is compared with what the next convergence would install under the same
  rules as a deploy: the running major, a tag override from `config.json`, and
  an image pinned there by digest, which is used as written and never
  re-resolved. A major change is never proposed. The next `shuttle deploy`
  applies Redis, RabbitMQ and the registry, and `shuttle setup --adopt` applies
  Caddy. Caddy or the registry missing from the audit is `unknown`; Redis or RabbitMQ
  disabled in `config.json` is `not-checked`, since no deploy converges it. Under
  `deploy.strategy: compose` this part is `not-checked`.

An outdated line never fails the command. An `unknown` line does, because an
unanswered lookup is not evidence of being current. `--outdated` and
`--scan-images` run separately.
