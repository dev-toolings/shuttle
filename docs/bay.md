# Branch previews on a development host

Run the CLI next to the development worktrees on a Linux VM or VPS. A persistent
agent session can call the same commands as a terminal. The configured local
Swarm manager runs the tasks after the session disconnects.

```sh
shuttle bay up feature/search --project demo --profile api
shuttle bay up feature/layout --project demo --profile web
shuttle bay up feature/checkout --project demo --profile full
shuttle bay ls --project demo
shuttle bay logs feature/checkout --project demo
shuttle bay down feature/checkout --project demo
shuttle bay gc --project demo
```

A profile is fixed for the lifetime of a preview. Remove it before switching
profiles on the same identity. API owns its service and optional native
database. Web owns its service and uses the declared HTTPS test API. Full owns
both services and the database. All profiles own a private overlay, an ingress
relay and their exact Caddy fragment. A configured storage path gets its own
named volume. All application tasks have one replica and stop-first updates.
The aggregate ceiling includes the relay and any migration replacing the API
task. Native PostgreSQL and the build machine have separate host budgets.

## Proxmox workstation controller

On the operator workstation, `shuttle bay up` can create or reuse one full
Proxmox VM named `shuttle-bay-builder` for builds and the external HTTPS
probe. The application and database run on the SSH target. The controller
uses the current authenticated `pvecli` context. Keep that context on the
workstation. Register the target SSH alias with its verified host key first.

The [default Terraform configuration](../infra/bay-proxmox/main.tf) creates
this builder from an Ubuntu cloud-init template with the QEMU guest agent,
Docker and Buildx installed. It creates a full clone with six host-model CPU
cores, 12 GiB of RAM, a 4 GiB balloon floor and a 32 GiB disk by default.
Keep its state outside the guest. The registry, attested images, signing
keys and previews live on the deployment target.

Set the provider endpoint and token through `PROXMOX_VE_ENDPOINT` and
`PROXMOX_VE_API_TOKEN`, or let `pvecli iac` supply the Terraform variables.
Trust the Proxmox CA on the controller. With a free VMID, run:

```sh
terraform -chdir=infra/bay-proxmox init
terraform -chdir=infra/bay-proxmox plan -out=builder.tfplan \
  -var node_name=pve -var template_vm_id=9530 \
  -var "ssh_public_key=$(cat ~/.ssh/worker-admin.pub)"
terraform -chdir=infra/bay-proxmox apply builder.tfplan
```

Set `"terraform": true` in the controller JSON and omit `template` for a
Terraform-owned builder. Use the same node, VMID and public key for both.
Bay verifies the builder identity and waits for the configured bootstrap to
check BuildKit and the connection. Terraform handles creation and startup.
If the VMID already belongs to an existing builder, import it into the
dedicated Terraform state and review the plan before applying. Keep the
existing controller configuration until that migration is complete.

Inspect or clear the dedicated VM's BuildKit cache from the configured
workstation:

```sh
shuttle bay cache status --project demo
shuttle bay cache prune --project demo --yes
```

Prune removes unused cache, including internal and frontend records, across
all projects on that builder. Use it between builds so subsequent build stages
can still benefit from any local cache. The controller checks that the VM is
owned and running before requesting maintenance through the guest agent.

Place a user-owned JSON file at
`$XDG_CONFIG_HOME/shuttle/bay/controllers/<project>.json` on Linux. Use the
user configuration directory on other platforms. For example:

```json
{
  "target": "preview-vps",
  "node": "pve",
  "template": 9530,
  "vmid": 600,
  "public_key": "/absolute/path/to/worker-admin.pub",
  "bootstrap": "/absolute/path/to/ensure-worker-ready"
}
```

In direct `pvecli` mode, select a cloud-init QEMU template and reserve a
VMID for this shared worker. First use clones the template and configures one socket, six host-model CPU
cores, 12 GiB of RAM (4 GiB balloon floor), DHCP and the operator's public
key. Subsequent calls reuse the VM. Another guest occupying the name or ID
stops provisioning. The controller never replaces a running guest to
correct drift. `bootstrap` is an optional idempotent site program invoked
with node, VMID and target alias. It must prepare and verify BuildKit and the
probe connection when the template does not already provide them. Provision
the target registry path and permissions as described below. Keep PVE
credentials and all bootstrap programs outside the application repository.

The [Ubuntu worker bootstrap](../scripts/bay-proxmox-bootstrap.py) is an
example for a private Proxmox network. Install it outside the application
checkout and point `bootstrap` at that copy. The template needs cloud-init
and the QEMU guest agent. The controller attests the guest's SSH host key
through Proxmox. Use an SSH key pair with adjacent private and `.pub` files.
The CLI passes the public key path as `SHUTTLE_BAY_WORKER_PUBLIC_KEY`.

This bootstrap expects a one-time operator enrollment on the preview target.
The `baybuild` account owns separate SSH keys named `shuttle-bay-build` and
`shuttle-bay-probe` in its `.ssh` directory. Its remote Buildx builder
`preview-build` uses `ssh://bay-builder`. Both SSH aliases, `bay-builder`
and `external-probe`, use the corresponding key, strict host checking,
host-key alias `shuttle-bay-pve`, user `bayrpc` and loopback port 23421.
The operator declares the permitted probe DNS suffix in
`/etc/shuttle/bay/worker-probe-domain`. Enroll a dedicated `bayuplink`
SSH forwarding account using `92-shuttle-bay-uplink.conf`, with no
sessions, agent or Unix socket forwarding. Allow only the reverse listener
on `127.0.0.1:23421` and the registry proxy destination
`127.0.0.1:29500`. The latter must restrict writes to the approved Bay
image repositories. The worker's registry listener uses loopback port
5000. The worker may send HTTPS probes only to the configured preview
suffix. SSH private keys stay on the machine that uses them.

Use `--project` or `SHUTTLE_BAY_PROJECT` on the workstation. Read and cleanup
commands go directly to the target without provisioning. With no controller
file, the CLI runs next to the development worktrees on the target as usual.

## Host preparation

The operator selects a single-node Swarm, the installed Shuttle helper, a
local registry at `127.0.0.1:5000` and the existing shared Caddy edge.
Install the Linux CLI/helper built from this version. Permit the existing
stdin-only sudo command `/usr/local/libexec/shuttle-root apply` for the
preview operator. Bay verifies the local SSH host identity and a separate
Ed25519 signing key for each project. Keep the general root-operation signing
key out of the preview account.

Place the public key in `/etc/shuttle/bay/demo.pub` (root-owned, mode 0444).
The CLI expects the matching PKCS#8 private PEM, mode 0600, at
`$XDG_CONFIG_HOME/shuttle/bay/demo.pem` (normally under `~/.config`).
Use a new Ed25519 key pair, for example generated with `openssl genpkey
-algorithm Ed25519` and `openssl pkey -pubout`. Reserve the project policy
directory and all its ancestors for root. The developer can select the policy
with `--project`, `SHUTTLE_BAY_PROJECT` or the sole configured project.

Provide a dedicated unprivileged build account with read access to the
registered Git repositories and their linked worktrees. Give it a configured
Buildx remote builder on an isolated BuildKit host and a route for that
builder to push the preview image namespace to the target registry. A
loopback registry address on the builder requires a loopback forward to the
development host. The build account must have no access to the host Docker
socket, production registry writes, general signing keys or application secrets.
Configure a distinct external SSH probe alias for this account, with a pinned
host key and curl supporting `%{header_json}`. The probe must reach public
DNS and TLS from outside the development machine.

The relay image contains the static Linux Shuttle binary for the target
architecture and the OS CA bundle. For a local Linux build, run
`CGO_ENABLED=0 make install PREFIX=/tmp/shuttle-bay-relay-build`. Use
[the relay Dockerfile](../app/go-cli/bay-relay.Dockerfile) with a small build
context containing those two files named `shuttle` and `ca-certificates.crt`.
Push the relay to a registry reachable by Swarm and put the verified digest
in the policy. Only this fixed relay joins `caddy_network`. Workload services
stay on their own internal overlay. Caddy's local admin API and `wget` in the
edge container are needed to verify active host matchers after a reload.

## Operator policy

Put this document in `/etc/shuttle/bay/demo.yaml` or its JSON equivalent in
`demo.json`. Replace the example addresses, digest, ports and health command
with values for the target. An optional `bay` block is also recognized in a
Shuttle project configuration. Authority to execute comes from the operator
copy in `/etc/shuttle/bay`.

```yaml
app: demo
bay:
  domain: example.net
  tls: tunnel
  max_previews: 3
  ttl: 24h
  secret_source: project
  cpu_millis: 1000
  memory_mib: 768
  builder: preview-build
  build_user: baybuild
  probe_ssh: external-probe
  relay_image: registry.example.net/shuttle/relay@sha256:<verified-digest>
  repositories:
    app: /srv/worktrees/demo
  identity_repo: app
  test_api: https://api-test.example.net
  profiles:
    api: [api]
    web: [web]
    full: [api, web]
  components:
    api:
      repo: app
      dockerfile: apps/server/Dockerfile
      port: 4310
      health_path: /health
      healthcheck: ["/app/healthcheck"]
      cpu_millis: 400
      memory_mib: 256
      storage_path: /app/evidence
      secrets: [SESSION_SECRET]
    web:
      repo: app
      dockerfile: apps/web/Dockerfile
      port: 3000
      health_path: /health
      healthcheck: ["/app/healthcheck"]
      cpu_millis: 400
      memory_mib: 384
      api_binding: API_ORIGIN
      site_binding: NEXT_PUBLIC_SITE_URL
  database:
    protected: [production_db]
    url_binding: DATABASE_URL
    migrate: ["/app/migrate"]
```

Put each named preview secret in its own root-owned mode-0600 file under
`/etc/shuttle/bay/secrets/demo/`. Select `secret_source: branch` to read from a further per-slug subdirectory. Workloads get a Swarm secret and
`<KEY>_FILE=/run/secrets/<KEY>`. The database binding uses the same convention.
The application image must support file-backed secrets. The image must listen
on its container interface and include the configured health command. Declare
persistent storage in the policy. Supply test mail, external integrations and
sample accounts appropriate to the preview.

For a separate frontend repository, register its path under `repositories`,
point `components.web.repo` at that key, and supply e.g.
`--ref frontend=feat/cart-page`. The positional branch belongs to
`identity_repo`. The helper resolves exact local heads and the build worker
streams only committed Git blobs. Commit changes in the intended worktree
before publishing. Git submodules, unresolved LFS pointers and links outside
the tree are refused. Use digest-pinned base images (or `FROM scratch`) and commit dependency locks in the project.
The helper retains the verified builder digest for each commit, component,
policy and build binding. A web build with an API dependency receives the
reachable HTTPS URL after API convergence; runtime uses the private
dependency. The URL of a shared test API must be explicitly configured.

For applications that inject their backend address only at runtime, set
`api_binding_runtime_only: true` on `components.web`, next to `api_binding`.
The Dockerfile and any prerendering must work without the API. In `full`,
Shuttle starts the web build while it prepares and brings up the API, then
publishes both routes and verifies both endpoints. The web image can be
reused with a different backend commit or hostname if its own Git commit
and build inputs stay the same. In a monorepo the Git commit still covers
the whole checkout, so a backend-only commit creates a new cache key. Site
bindings declared as build arguments still affect the image.

Each new build updates `:buildcache` in that project's API or web repository on
the VPS registry. It contains reusable final-stage layers for subsequent builds,
including after a worker cache prune or a VM replacement. The finished images
and their attestations stay in the registry and on the target, respectively.
Bay deploys a verified image digest and uses that digest to skip rebuilding
when the recorded inputs match. The cache tag can move independently.

## Shared preview dependencies on Proxmox

Run a dedicated unprivileged Debian 13 LXC named `shuttle-bay-infra`.
It can serve multiple development targets and projects. The builder VM
continues to build images and probe HTTPS. Deploy application tasks on their
selected Swarm target. Keep the LXC on a private management network.

Run [bootstrap-infra.sh](../infra/bay-proxmox/bootstrap-infra.sh) as root in
the new guest. Install `bay-infra.py` to `/usr/local/libexec/shuttle-bay-infra.py`
and the two service units `shuttle-bay-infra.service` and
`shuttle-bay-redis@.service` to `/etc/systemd/system/`. Enable the broker with
`systemctl daemon-reload` and `systemctl enable --now shuttle-bay-infra`.
Each enrolled target gets a dedicated key generated inside the LXC. Give the
controller the LXC's verified SSH host key and the target's pinned SSH alias.

```sh
python3 infra/bay-proxmox/link-infra.py build-target 192.0.2.21 \
  --identity ~/.ssh/bay-infra-admin --known-hosts ~/.ssh/bay-infra-known-hosts
```

The link uses reverse Unix sockets over the target's existing SSH entry point.
Only the target's helper can request leases on the management socket. Only the
trusted relay mounts the data socket. Its access token is a Swarm secret.
Publish a relay image built from this version before enabling infrastructure.
PostgreSQL, RabbitMQ and Meilisearch listen on the LXC loopback. Private Redis
instances use Unix sockets and each receives a 64 MiB keyspace limit.

Choose the dependencies in the root-owned project policy. For example,
add this to an API or full project policy and adjust its total task budget:

```yaml
  database:
    url_binding: DATABASE_URL
    migrate: ["/app/migrate"]
  infrastructure:
    postgresql: true
    redis_url_binding: REDIS_URL
    rabbitmq_url_binding: MESSENGER_BULK_DSN
    rabbitmq_queue: core_bulk
    meilisearch_url_binding: MEILISEARCH_URL
    meilisearch_key_binding: MEILISEARCH_API_KEY
    meilisearch_index_binding: MEILISEARCH_INDEX
  workers:
    worker-index:
      command: ["/app/worker", "index"]
      healthcheck: ["/app/worker-health"]
      cpu_millis: 150
      memory_mib: 192
```

Each binding is a file-backed runtime secret. Configure the API and worker
to read the specified Meilisearch index rather than a fixed environment index.
Optional workers share the API image digest and its preview-owned mounts.
The application task budget includes workers and the relay. The shared LXC
has a separate memory budget and caps the number of infrastructure leases.
An optional PostgreSQL seed belongs in the root-owned
`/var/lib/shuttle-bay-infra/seeds/<sha256>.dump` on the LXC. Set
`database.seed_sha256` to its digest. With a local PostgreSQL policy the seed
remains on the Swarm host as described below.

`up` reserves the named resources before deploying tasks. `down` and `gc`
verify that the endpoints and ownership record are gone before clearing the
preview ledger. A missing socket or an unverified cleanup leaves a retryable
state. The operator can verify two disposable leases on an enrolled target
with `sudo python3 infra/bay-proxmox/smoke-infra.py`.

### Adopt an existing service LXC

Use the adoption script on a host that already serves other consumers. The
new-host bootstrap changes listeners, PostgreSQL authentication and service
configuration and is intended for a dedicated guest.

Prepare a PostgreSQL cluster on the LXC for preview roles. A separate native
cluster bound to loopback can use port 55432 alongside an existing cluster on
5432. Its local socket must be under `/run/postgresql`. Set up the
`shuttle_bay` NOLOGIN group, same-user SCRAM rules and explicit rejection of
that group's connections to other databases. Verify the effective CONNECT ACL
for every protected database on the selected cluster. In a shared cluster,
plan any change to existing PUBLIC grants with its owners before adoption.

The existing RabbitMQ and Meilisearch services must accept local connections
on 5672 and 7700. The broker uses local RabbitMQ administration and a
root-owned mode-0600 file under `/etc` containing the Meilisearch administrative
key on a single line. Redis remains a private Unix-socket instance per
preview. The Redis server and client binaries must already be installed.

```sh
sudo sh infra/bay-proxmox/adopt-infra.sh --check infra-host 55432 /etc/shuttle-bay-infra/meili.key 3
sudo sh infra/bay-proxmox/adopt-infra.sh --install infra-host 55432 /etc/shuttle-bay-infra/meili.key 3
```

The script checks the backends and installs the Bay broker and private Redis
unit. The last argument bounds the number of leases on the host. Enroll the
Swarm target with `link-infra.py`. Use the live smoke test to prove isolation
and removal on the adopted host before switching projects to it. For the
local PostgreSQL checks on the LXC, pass `--native-postgres --postgres-port
55432` and select the broker's local sockets with `--admin` and `--data`.
Verify the existing applications from their normal network path before and
after the trial.

## HTTPS

In tunnel mode configure a persistent operator-owned cloudflared connector on
the Caddy overlay. Route `*.preview.example.net` to
`http://shuttle-edge_caddy:8180`, preserving Host, with a final deny rule.
Provision the proxied wildcard CNAME to the tunnel and a Cloudflare edge
certificate covering that exact wildcard. A certificate for `*.example.net`
alone does not cover this depth. Restrict access at the edge as required and
authorize the external probe and builder for preview access. On a dedicated
private development host set `caddy.tunnel_only: true` in Shuttle's setup
configuration to omit host port publications. Use the existing private
administration path. Bay does not provision a hypervisor, modify SSH policy
or remove production listeners.

For DNS-01 set `tls: dns01`, `dns_provider: cloudflare` and
`dns_credential_env: CLOUDFLARE_API_TOKEN` (or the matching single-token
provider). Caddy needs that provider module in its installed image and the
credential supplied by the operator through Caddy's secret environment.
Point wildcard DNS to the existing public HTTPS ingress. Browser traffic
uses the existing TCP 443 listener. Prepare certificate coverage for the
ready-image timing test. The wildcard, ACME data, DNS token and tunnel are
operator resources and survive preview removal.

## Native PostgreSQL

Use PostgreSQL with `pg_hba_file_rules.rule_number`, SCRAM credentials and
a Unix socket under `/var/run/postgresql` on port 5432. The relay accepts a
startup packet only for the exact preview database and role and forwards it
to this socket. The generated DSN uses SCRAM through the private overlay
with `sslmode=disable`. Keep PostgreSQL private on the host.

Before enabling a database profile, the administrator must:

1. Create a NOLOGIN, unprivileged group `shuttle_bay`. Create an unprivileged
   SCRAM login and same-name empty test database `shuttle_bay_probe`, with
   the login a member of that group. Store its password in the root-only
   `/etc/shuttle/bay/probe.password` file.
2. Keep the local postgres peer rule, then put the following two local rules
   before any general rule, reload PostgreSQL and verify positive probe login.

   ```text
   local sameuser +shuttle_bay scram-sha-256
   local all      +shuttle_bay reject
   ```

3. Grant required application roles access before removing `CONNECT` from
   `PUBLIC` on every protected production database. Prevent Bay logins over
   other reachable paths, including broad TCP rules. Each protected database
   must exist: admission requires both a negative effective CONNECT privilege
   and a real, explicitly denied login with otherwise valid credentials.
   Missing evidence stops publication. The helper does not edit production ACLs.

An empty database is the default. To seed, the operator supplies an already
anonymized custom-format dump at `/etc/shuttle/bay/seeds/<sha256>.dump` and
declares `database.seed_sha256`. The helper checks the digest and restores
under the preview login and unprivileged OS user. Data and completion marker
commit together. Migrations should be transactional and restartable.
Database previews are disposable: down removes their verified DB and role.

## Observation and recovery

The VPS ledger in `/var/lib/shuttle/bay/<project>` is authoritative. The
first admission fixes expiry. Concurrent creation counts incomplete and
deleting previews against the quota. Repeating up for a ready revision
rechecks the serving tasks and public endpoint. A missed ready-image SLO
is reported even if the preview subsequently serves. Measure on the target
from CLI invocation through the successful external request; cold builds
and first certificate issuance must be recorded separately.

Use logs and ls after an interruption. Repeat up or down for that branch.
An unknown inventory, refused reload or ownership conflict leaves the ledger
available for recovery. Never manually remove the ledger to free a slot.
GC uses host time for expiry. An optional `gc_remotes` map records canonical
HTTPS Git authorities by repository key. Only a branch previously witnessed
on its configured remote can be removed for remote disappearance. An
unavailable remote is reported and an independently expired preview can
still be collected. Registry attestations, images, shared provider objects
and source worktrees are retained. Install the optional agent workflow with
`shuttle skills install --scope user`.
