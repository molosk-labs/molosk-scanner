#!/usr/bin/env bash
# Validates commit messages against Conventional Commits (https://www.conventionalcommits.org).
#   commit-lint.sh --file <file>             used by the commit-msg hook
#   commit-lint.sh --range <base> <head>     used on pull requests
#   commit-lint.sh --push <before> <after>   used on pushes to main
set -euo pipefail

TYPES='feat|fix|perf|refactor|docs|test|build|ci|chore|style|revert'
RE="^(${TYPES})(\([a-z0-9._/-]+\))?!?: [^ ].*$"

check() { # $1 = subject, $2 = label
  local s="$1"
  case "$s" in "Merge "*|"Revert \""*) return 0 ;; esac
  if ! [[ "$s" =~ $RE ]]; then
    echo "✗ $2: \"$s\""
    echo "  expected: <type>(optional scope): description   — types: ${TYPES//|/, }"
    echo "  examples: \"feat: per-user queue in the dashboard\"  \"fix(api): reject expired tokens\"  \"feat!: change the ingest contract\""
    return 1
  fi
  if [ "${#s}" -gt 100 ]; then echo "✗ $2: subject has ${#s} characters (maximum 100)"; return 1; fi
}

case "${1:-}" in
  --file)
    check "$(grep -v '^#' "$2" | head -n 1)" "message" ;;
  --range|--push)
    base="$2"; head="$3"
    if [ "$1" = "--push" ] && { [[ "$base" =~ ^0+$ ]] || ! git cat-file -e "$base^{commit}" 2>/dev/null; }; then
      range="$head~1..$head"; git cat-file -e "$head~1^{commit}" 2>/dev/null || range="$head"
    else
      range="$base..$head"
    fi
    fail=0
    while IFS=$'\t' read -r h s; do
      [ -n "$h" ] || continue
      check "$s" "$h" || fail=1
    done < <(git log --no-merges --format='%h%x09%s' "$range")
    [ "$fail" = 0 ] && echo "✓ commit messages follow the convention" || exit 1 ;;
  *) echo "usage: $0 --file <file> | --range <base> <head> | --push <before> <after>"; exit 2 ;;
esac
