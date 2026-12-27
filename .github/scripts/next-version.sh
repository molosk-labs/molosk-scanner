#!/usr/bin/env bash
# Calcula a próxima versão (SemVer) pelos Conventional Commits desde a última tag vX.Y.Z
# e escreve as notas da versão.
#   feat → minor · fix, perf, revert → patch · "!" ou BREAKING CHANGE → major
#   (enquanto a versão for 0.x, uma quebra sobe o minor) · demais tipos não geram versão
set -euo pipefail
notes="${1:-release-notes.md}"
H='(\([^)]+\))?'

last=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null || true)
if [ -z "$last" ]; then
  next="0.1.0"; bump="inicial"; range="HEAD"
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

section() { # $1 = título, $2 = regex do tipo
  local lines
  lines=$(git log --no-merges --format='%s (%h)' "$range" | grep -E "^($2)${H}!?:" | sed -E "s/^($2)${H}!?: */- /" || true)
  [ -z "$lines" ] || printf '### %s\n\n%s\n\n' "$1" "$lines"
}
{
  if [ "$bump" = "inicial" ]; then
    echo "Primeira versão publicada pela pipeline."
  else
    brk=$(git log --no-merges --format='%s (%h)' "$range" | grep -E "^[a-z]+${H}!:" | sed 's/^/- /' || true)
    [ -z "$brk" ] || printf '### ⚠ Mudanças que quebram compatibilidade\n\n%s\n\n' "$brk"
    section "Novidades" "feat"
    section "Correções" "fix|revert"
    section "Desempenho" "perf"
    section "Manutenção" "refactor|docs|test|build|ci|chore|style"
    echo "Comparação: \`$last...v$next\`"
  fi
} > "$notes"

released=true; [ "$bump" = "none" ] && released=false
IFS=. read -r M m p <<<"$next"
echo "última tag: ${last:-nenhuma} · mudança: $bump · próxima versão: $next · publicar: $released"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  { echo "version=$next"; echo "minor=$M.$m"; echo "released=$released"; } >> "$GITHUB_OUTPUT"
fi
