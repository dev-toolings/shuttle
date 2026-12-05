# Releasing

Maintainer runbook for cutting and publishing a signed `shuttle` release, and
the trust model the updater relies on.

## Cut a release

```bash
sh scripts/release.sh patch     # v0.0.1 -> v0.0.2
sh scripts/release.sh minor     # v0.0.1 -> v0.1.0
sh scripts/release.sh major     # v0.0.1 -> v1.0.0
sh scripts/release.sh v0.2.3    # explicit version
```

`make release patch` runs the same script. It refuses a dirty working tree, then:

1. runs `gofmt`, `go vet ./...`, `go test ./...` and `govulncheck`, and aborts
   on failure;
2. runs `git diff --check`;
3. creates an annotated tag for the new version.

It builds nothing and leaves the installed `shuttle` alone (`make install` does
that). Nothing is published until you push the reviewed `main` commit and the
tag:

```bash
git push origin main && git push origin <tag>
```

## Publish the signed release

Publishing happens on the signing workstation, from a checkout of
`dev-toolings/shuttle` at the exact tag:

```sh
git switch --detach vX.Y.Z
sh scripts/release-publish-local.sh vX.Y.Z
```

The script:

1. checks that `HEAD` is the commit of the public tag;
2. reads the public trust configuration from the repository variables
   `SHUTTLE_RELEASE_KEY_ID`, `SHUTTLE_RELEASE_PUBLIC_KEY`,
   `SHUTTLE_RELEASE_TRUSTED_KEYS` and `SHUTTLE_RELEASE_REVOKED_KEY_IDS`;
3. reads the private key from the local signing file
   (`~/.config/shuttle/release-signing-<key-id>.key`, or
   `SHUTTLE_RELEASE_SIGNING_KEY_FILE`), which must be mode 0600 or 0400;
4. builds and signs every asset with `scripts/build-go.sh` in signed mode
   (`SHUTTLE_RELEASE_REQUIRE_SIGNATURE=1`, which refuses a dirty tree), then
   verifies `latest.json` with `release-verify`;
5. creates a draft release, reads every asset back from GitHub and publishes
   the release only when their bytes match.

The private key stays outside the repository; verify the public key through an
independent trusted channel. Builds without a trusted keyring cannot verify
updates.

## Local builds

`make build` (`scripts/build-go.sh`) cross-compiles every target into `dist/`
without tagging anything. The CLI targets use `CGO_ENABLED=0`, so a Linux or
macOS workstation can build the full matrix without a C cross-compiler. It
takes the version from `SHUTTLE_VERSION`, falls back to
`git describe --tags --always --dirty`, and finally to `dev`. Use it to test the
build matrix before a real release.

## Manifest signature

`latest.json` is signed outside the VPS with Ed25519. Its canonical bytes are
`deployshuttle-release-manifest-v1`, then the version, key id and every asset
checksum sorted by asset name. Download URLs are not part of the signed bytes;
the updater accepts them only after signature verification and only from the
release origin.

The keyring is validated before building: ids and keys are unique, and it
contains the active signing key with its matching public key. Missing or invalid
material fails the release before upload. The keyring, key id and revocation
list are embedded in each released CLI with linker flags; the private key never
is.

## Key rotation

Rotation is a two-release bridge:

1. publish a client that embeds both `old=...` and `new=...`, while manifests
   are still signed by `old`;
2. sign the next manifest with `new`;
3. a following client can embed only `new=...` and set
   `SHUTTLE_RELEASE_REVOKED_KEY_IDS=old`. A revoked id is rejected even if it
   appears in a keyring.

Clients older than the bridge cannot be reconfigured remotely: keep the old
signer until the bridge client is widely deployed, and follow the incident
process if the old key is compromised.

## Update recovery

The updater bounds the manifest and download sizes, uses a 30-second HTTP
timeout, requires HTTPS and the release host, and downloads and hashes before
running anything. It writes and fsyncs an `O_EXCL` sibling temporary
executable, creates a hard-link recovery artifact at `<binary>.recovery`, fsyncs
the directory, then atomically replaces `<binary>` with the staged file. The
recovery artifact is removed once the published directory is durable, and the
directory is fsynced again.

If a failure happens before that cleanup, the command returns an error and keeps
the recovery artifact. Do not retry over it: run `shuttle update --recover`,
which atomically restores `<binary>.recovery` and fsyncs the directory, then
investigate the reported filesystem error. A recovery artifact already present
also blocks a new update.

One post-cleanup case differs: when removing `<binary>.recovery` succeeds but
the following directory fsync fails, the new binary is already published and
durable while the recovery artifact is gone. The updater exits successfully with
an explicit warning that `shuttle update --recover` is unavailable. Repeating
the cleanup is idempotent. This gives one-file crash recovery, not an atomic
transaction across download, filesystem and network operations.

## Current limitations

- No SBOM or SLSA provenance is published: releases make no supply-chain
  attestation claim.
- No generated third-party license notice bundle ships with releases.
- Repository settings such as tag protection cannot be proven by code; they are
  the maintainer's responsibility.
