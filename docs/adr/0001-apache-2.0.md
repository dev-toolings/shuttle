# ADR 0001: all of Shuttle is Apache-2.0

Date: 2026-11-05
Status: accepted

## Context

The distribution site was retired on 2026-09-14. Since then, no feature has
been gated on anything, and the code that prepared a commercial offer was not
wired to anything. The priority is to ship a stable, working product.

## Decision

The CLI, the helper, the templates, local and remote backup, alerts and the
operations documentation are Apache-2.0. Apache-2.0 rather than MIT for its
explicit patent grant.

One binary, with no edition and no usage condition. `shuttle update` presents
no identifier: the release signature is what counts.

## Out of scope

The GitHub origin of `shuttle update`.

## Invariants kept

PostgreSQL stays native under systemd; no PostgreSQL in Docker in production.
The `deploy` account stays outside sudo and docker. The root helper is signed,
and plans carry no shell. Images are pinned by digest.
