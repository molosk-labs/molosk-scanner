#!/usr/bin/env bash
# Computes the next version (SemVer) from the Conventional Commits since the last vX.Y.Z tag
# and writes the release notes.
#   feat → minor · fix, perf, revert → patch · "!" or BREAKING CHANGE → major
#   (while the version is 0.x, a breaking change bumps the minor) · other types release nothing
set -euo pipefail
notes="${1:-release-notes.md}"
H='(\([^)]+\))?'

last=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null || true)
if [ -z "$last" ]; then
  next="0.1.0"; bump="initial"; range="HEAD"
else
  range="$last..HEAD"
  log=$(git log --no-merges --format='%s%n%b' "$range")
  IFS=. read -r M m p <<<"${last#v}"
  if   grep -Eq "^[a-z]+${H}!:|^BREAKING[ -]CHANGE:" <<<"$log"; then bump=major
  elif grep -Eq "^feat${H}:" <<<"$log"; then bump=minor
  elif grep -Eq "^(fix|perf|revert)${H}:" <<<"$log"; then bump=patch
  else bump=none; fi
  case "$bump" in
    major) if [ "$M" = 0 ]; then m=$((m+1)); p=0; else M=$((M+1)); m=0; p=0; fi ;;
    minor) m=$((m+1)); p=0 ;;
    patch) p=$((p+1)) ;;
  esac
  next="$M.$m.$p"
fi

section() { # $1 = heading, $2 = type regex
  local lines
  lines=$(git log --no-merges --format='%s (%h)' "$range" | grep -E "^($2)${H}!?:" | sed -E "s/^($2)${H}!?: */- /" || true)
  [ -z "$lines" ] || printf '### %s\n\n%s\n\n' "$1" "$lines"
}
{
  if [ "$bump" = "initial" ]; then
    echo "First version published by the pipeline."
  else
    brk=$(git log --no-merges --format='%s (%h)' "$range" | grep -E "^[a-z]+${H}!:" | sed 's/^/- /' || true)
    [ -z "$brk" ] || printf '### ⚠ Breaking changes\n\n%s\n\n' "$brk"
    section "Features" "feat"
    section "Fixes" "fix|revert"
    section "Performance" "perf"
    section "Maintenance" "refactor|docs|test|build|ci|chore|style"
    echo "Compare: \`$last...v$next\`"
  fi
} > "$notes"

released=true; [ "$bump" = "none" ] && released=false
IFS=. read -r M m p <<<"$next"
echo "last tag: ${last:-none} · bump: $bump · next version: $next · release: $released"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  { echo "version=$next"; echo "minor=$M.$m"; echo "released=$released"; } >> "$GITHUB_OUTPUT"
fi
