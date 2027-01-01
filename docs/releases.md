# Inspect retained Swarm releases

Use these commands from a project managed by Shuttle on a single Swarm VPS.
The signed helper reads the retained stack manifests on the host. Compose
and externally managed stacks use their own release mechanisms. If the
installed helper lacks release history, inspect `shuttle helper update --dry-run`
before updating it.

```sh
shuttle releases
shuttle releases list --json
shuttle releases show <id>
shuttle releases diff <older-id> <newer-id> --json
shuttle rollback --dry-run
shuttle rollback --to <id> --dry-run
```

Replace each ID with the full manifest digest from the list or a unique
prefix of at least 12 lowercase hex digits. The `sha256:` prefix is optional.
The manifest digest identifies the entire release, including configuration.
Service images have their own digests. A Git revision, when known, describes
a local build from a clean checkout. Image-only and skipped builds do not
establish that link.

## Read the evidence

- `current` is the manifest in the current slot. `previous` is the default
  manual rollback target. Older retained manifests appear as `archived`.
- `recorded_at` is the modification time of the retained file. Slot rotation
  can change that time. The list excludes attempts without a retained manifest.
- For the current slot, a separate status audit compares the retained image
  references with Swarm service specifications. A tag comparison is labelled
  when Swarm omits a digest. A failed or empty status read yields
  `unavailable`. These readings establish neither application health nor
  traffic routing. A concurrent deployment can change state between reads.
- `show` includes the service images. `diff` compares image references
  by service and includes added and removed services. A configuration-only
  change can have distinct release IDs and an empty image diff. The catalog
  excludes environment values, secrets and raw stack files.

Use `--json` on any releases command. Listing yields an array, showing one
release yields an object, and the diff yields an array of service changes
with `before` and `after` references where applicable.

## Choose a rollback target

Set `deploy.retain` to a number from 2 through 10 for managed Swarm.
The default of 2 keeps the current and previous releases. Additional
releases consume storage on the host.

Review the preview, check database compatibility, then run
`shuttle rollback --to <id> --yes` with the exact ID you reviewed.
An ambiguous prefix, a missing release or the current release is refused.
Rollback does not reverse database migrations or persistent writes.
