# Shuttle documentation

The product entry point is the [README](../README.md). Product decisions are
recorded in [`adr/`](adr/).

## Configure and deploy

| Document | Topic |
| --- | --- |
| [configuration.md](configuration.md) | `config.json` reference |
| [build-runners.md](build-runners.md) | Local builds or builds on a remote runner |
| [existing-stack.md](existing-stack.md) | Upgrading a Swarm stack owned by the platform |
| [hashvault.md](hashvault.md) | Hashvault secrets backend |
| [image-security.md](image-security.md) | Stable versions and optional vulnerability diagnostics |

## Operate

| Document | Topic |
| --- | --- |
| [operations.md](operations.md) | Durable operations, recovery and execution boundaries |
| [check-catalog.md](check-catalog.md) | `shuttle doctor` checks |
| [backups.md](backups.md) | Application backups and isolated restore |
| [backup-monitoring.md](backup-monitoring.md) | Backup lifecycle tracking |
| [monitoring.md](monitoring.md) | Continuous monitoring, collectors and runtime guarantees |

## Internal contracts

| Document | Topic |
| --- | --- |
| [operations-recovery.md](operations-recovery.md) | Recovery reconciler inside `shuttle-root` |

## Release

| Document | Topic |
| --- | --- |
| [releasing.md](releasing.md) | Release procedure, release trust and update recovery |
