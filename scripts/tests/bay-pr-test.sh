#!/usr/bin/env bash
# Exercise real local Git refs with fake GitHub and Bay executables.
set -euo pipefail
script=$(cd "$(dirname "$0")"/.. && pwd)/bay-pr.py
tmp=$(mktemp -d)
trap 'rm -r -- "${tmp:?}"' EXIT
export HOME=$tmp PATH="$tmp:$PATH" GIT_CONFIG_NOSYSTEM=1
export GITHUB_EVENT_NAME=pull_request GITHUB_EVENT_PATH=$tmp/event GITHUB_STEP_SUMMARY=$tmp/summary
export GITHUB_REPOSITORY=sample/demo GH_TOKEN=fixture
git init -q -b main "$tmp/source"
git -C "$tmp/source" -c user.name=fixture -c user.email=fixture@example.invalid commit -qm first --allow-empty
first=$(git -C "$tmp/source" rev-parse HEAD)
git clone -q "$tmp/source" "$tmp/bay"
git -C "$tmp/source" -c user.name=fixture -c user.email=fixture@example.invalid commit -qm second --allow-empty
second=$(git -C "$tmp/source" rev-parse HEAD)
cat > "$tmp/gh" <<'EOF'
#!/bin/sh
[ "$*" = "api repos/sample/demo/pulls/42" ] && [ -n "$GH_TOKEN" ] || exit 1
cat "$HOME/response"
EOF
cat > "$tmp/shuttle" <<'EOF'
#!/bin/sh
set -eu
[ -z "${GH_TOKEN:-}" ]
echo "$*" >> "$HOME/calls"
if [ -e "$HOME/fail" ]; then echo unfiltered-diagnostic >&2; exit 1; fi
case "$*" in
  'bay up shuttle-pr-42 --project demo --profile full')
    git -C "$HOME/bay" rev-parse refs/heads/shuttle-pr-42 > "$HOME/active"
    printf 'https://web.example.net\nhttps://api.example.net (3s)\n' ;;
  'bay down shuttle-pr-42 --project demo') : > "$HOME/active" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$tmp/gh" "$tmp/shuttle"
event() {
    printf '{"number":42,"action":"%s","pull_request":{"head":{"repo":{"full_name":"%s"}}}}' "$1" "${4:-sample/demo}" > "$tmp/event"
    printf '{"state":"%s","author_association":"MEMBER","head":{"repo":{"full_name":"sample/demo"},"sha":"%s"}}' "$2" "$3" > "$tmp/response"
    : > "$tmp/summary"
    python3 -I "$script" demo "$tmp/bay" full
}
event opened open "$first"
test "$(cat "$tmp/active")" = "$first"
grep -q 'https://web.example.net' "$tmp/summary"
grep -q 'https://api.example.net' "$tmp/summary"
event synchronize open "$second"
test "$(cat "$tmp/active")" = "$second"
event closed open "$second" # delayed close after reopen
test "$(cat "$tmp/active")" = "$second"
touch "$tmp/fail"
if event closed closed "$second"; then exit 1; fi
grep -q 'failed during shuttle' "$tmp/summary"
if grep -q unfiltered "$tmp/summary"; then exit 1; fi
test "$(git -C "$tmp/bay" rev-parse refs/heads/shuttle-pr-42)" = "$second"
rm "$tmp/fail"
event closed closed "$second"
test ! -s "$tmp/active"
test -z "$(git -C "$tmp/bay" branch --list shuttle-pr-42)"
event closed closed "$second" # idempotent cleanup
event reopened open "$first"
test "$(cat "$tmp/active")" = "$first"
count=$(wc -l < "$tmp/calls")
if event opened open "$first" fork/demo; then exit 1; fi
if event synchronize open 'not-a-commit'; then exit 1; fi
test "$(wc -l < "$tmp/calls")" = "$count"
test "$(git -C "$tmp/bay" rev-parse HEAD)" = "$first"
echo 'Bay PR lifecycle, stale events, failure, cleanup, forks and invalid commit: PASS'
