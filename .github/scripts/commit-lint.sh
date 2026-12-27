#!/usr/bin/env bash
# Valida mensagens no padrão Conventional Commits (https://www.conventionalcommits.org).
#   commit-lint.sh --file <arquivo>          usado pelo hook commit-msg
#   commit-lint.sh --range <base> <head>     usado em pull requests
#   commit-lint.sh --push <antes> <depois>   usado em push para a main
set -euo pipefail

TYPES='feat|fix|perf|refactor|docs|test|build|ci|chore|style|revert'
RE="^(${TYPES})(\([a-z0-9._/-]+\))?!?: [^ ].*$"

check() { # $1 = assunto, $2 = identificação
  local s="$1"
  case "$s" in "Merge "*|"Revert \""*) return 0 ;; esac
  if ! [[ "$s" =~ $RE ]]; then
    echo "✗ $2: \"$s\""
    echo "  esperado: <tipo>(escopo opcional): descrição   — tipos: ${TYPES//|/, }"
    echo "  exemplos: \"feat: fila por usuário no painel\"  \"fix(api): valida o token expirado\"  \"feat!: muda o contrato do ingest\""
    return 1
  fi
  if [ "${#s}" -gt 100 ]; then echo "✗ $2: assunto com ${#s} caracteres (máximo 100)"; return 1; fi
}

case "${1:-}" in
  --file)
    check "$(grep -v '^#' "$2" | head -n 1)" "mensagem" ;;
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
    [ "$fail" = 0 ] && echo "✓ mensagens de commit no padrão" || exit 1 ;;
  *) echo "uso: $0 --file <arquivo> | --range <base> <head> | --push <antes> <depois>"; exit 2 ;;
esac
