#!/bin/sh
set -eu
umask 077

TAG="${1:?usage: release-publish-local.sh vX.Y.Z}"
REPO=dev-toolings/shuttle
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! printf '%s\n' "$TAG" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
  echo 'release version must be vMAJOR.MINOR.PATCH' >&2
  exit 1
fi
[ -z "$(git status --porcelain --untracked-files=all)" ] || { echo 'working tree is not clean' >&2; exit 1; }
ref="refs/tags/$TAG"
assert_public_tag() {
  refs=$(git ls-remote --exit-code "https://github.com/$REPO.git" "$ref" "$ref^{}")
  tag_commit=$(printf '%s\n' "$refs" | awk -v ref="$ref" '
    $2 == ref { tag = $1 }
    $2 == ref "^{}" { commit = $1 }
    END { print commit ? commit : tag }
  ')
  [ "$(git rev-parse HEAD)" = "$tag_commit" ] || { echo 'HEAD is not the public tag commit' >&2; exit 1; }
}
assert_public_tag

vars=$(gh variable list --repo "$REPO" --json name,value)
SHUTTLE_RELEASE_KEY_ID=$(printf '%s\n' "$vars" | jq -er '.[] | select(.name=="SHUTTLE_RELEASE_KEY_ID") | .value')
SHUTTLE_RELEASE_PUBLIC_KEY=$(printf '%s\n' "$vars" | jq -er '.[] | select(.name=="SHUTTLE_RELEASE_PUBLIC_KEY") | .value')
SHUTTLE_RELEASE_TRUSTED_KEYS=$(printf '%s\n' "$vars" | jq -er '.[] | select(.name=="SHUTTLE_RELEASE_TRUSTED_KEYS") | .value')
SHUTTLE_RELEASE_REVOKED_KEY_IDS=$(printf '%s\n' "$vars" | jq -r '.[] | select(.name=="SHUTTLE_RELEASE_REVOKED_KEY_IDS") | .value')
export SHUTTLE_RELEASE_KEY_ID SHUTTLE_RELEASE_PUBLIC_KEY SHUTTLE_RELEASE_TRUSTED_KEYS SHUTTLE_RELEASE_REVOKED_KEY_IDS
case "$SHUTTLE_RELEASE_KEY_ID" in
  ''|*[!A-Za-z0-9._-]*) echo 'invalid public release key ID' >&2; exit 1 ;;
esac
KEY_FILE="${SHUTTLE_RELEASE_SIGNING_KEY_FILE:-$HOME/.config/shuttle/release-signing-$SHUTTLE_RELEASE_KEY_ID.key}"
[ -f "$KEY_FILE" ] || { echo 'local signing key is missing' >&2; exit 1; }
case "$(stat -c %a "$KEY_FILE" 2>/dev/null || stat -f %Lp "$KEY_FILE")" in
  600|400) ;;
  *) echo 'local signing key must be mode 0600 or 0400' >&2; exit 1 ;;
esac

releases=$(gh release list --repo "$REPO" --limit 1000 --json tagName,isDraft)
existing=$(printf '%s\n' "$releases" | jq -r --arg tag "$TAG" '.[] | select(.tagName==$tag) | .isDraft')
[ "$existing" != false ] || { echo "GitHub Release $TAG is already published" >&2; exit 1; }

SHUTTLE_RELEASE_SIGNING_KEY_FILE="$KEY_FILE" \
SHUTTLE_VERSION="$TAG" SHUTTLE_RELEASE_REQUIRE_SIGNATURE=1 \
  sh scripts/build-go.sh

if command -v sha256sum >/dev/null 2>&1; then
  (cd dist && sha256sum -c checksums.txt)
else
  (cd dist && shasum -a 256 -c checksums.txt)
fi
(cd app/go-cli && go run ./cmd/release-verify "$ROOT/dist/latest.json")
sh -n dist/install.sh
case "$(uname -s):$(uname -m)" in
  Linux:x86_64) native=shuttle-linux-x64 ;;
  Linux:aarch64|Linux:arm64) native=shuttle-linux-arm64 ;;
  Darwin:x86_64) native=shuttle-darwin-x64 ;;
  Darwin:arm64) native=shuttle-darwin-arm64 ;;
  *) echo 'unsupported release workstation' >&2; exit 1 ;;
esac
[ "$(dist/"$native" --version)" = "shuttle version $TAG" ] || { echo 'unexpected binary version' >&2; exit 1; }

set -- dist/checksums.txt dist/latest.json dist/install.sh \
  dist/shuttle-linux-x64 dist/shuttle-linux-arm64 dist/shuttle-darwin-x64 dist/shuttle-darwin-arm64
if [ "$existing" != true ]; then
  gh release create "$TAG" --repo "$REPO" --verify-tag --draft --title "$TAG" --generate-notes
fi

download=$(mktemp -d)
trap 'rm -rf "$download"' EXIT
for asset do printf '%s\n' "${asset##*/}"; done | LC_ALL=C sort > "$download/expected"
draft=$(gh release view "$TAG" --repo "$REPO" --json isDraft,assets)
printf '%s\n' "$draft" | jq -e '.isDraft and all(.assets[]; .state == "uploaded")' >/dev/null
printf '%s\n' "$draft" | jq -r '.assets[].name' | LC_ALL=C sort > "$download/present"
if [ -n "$(LC_ALL=C comm -13 "$download/expected" "$download/present")" ]; then
  echo 'draft contains unexpected assets' >&2
  exit 1
fi
for asset do
  if ! grep -Fxq "${asset##*/}" "$download/present"; then
    gh release upload "$TAG" --repo "$REPO" "$asset"
  fi
done
mkdir "$download/assets"
gh release download "$TAG" --repo "$REPO" --dir "$download/assets"
find "$download/assets" -type f -exec basename {} \; | LC_ALL=C sort > "$download/downloaded"
cmp "$download/expected" "$download/downloaded"
for asset do cmp "$asset" "$download/assets/${asset##*/}"; done
assert_public_tag
gh release edit "$TAG" --repo "$REPO" --draft=false --latest
