#!/bin/sh
# Instalador do Molosk Scanner para Linux e macOS.
#
#   curl -fsSL https://app.molosk.com/install.sh | sh
#
# O que faz: descobre o sistema e a arquitetura, lê o manifest.json do endereço
# de download, baixa o arquivo da sua plataforma, confere o SHA-256 e põe o
# binário `molosk` numa pasta do PATH. Não usa sudo e não mexe em arquivos de
# configuração do shell.
#
# Variáveis:
#   MOLOSK_DOWNLOAD_URL  endereço com manifest.json e os arquivos
#                        (padrão: https://app.molosk.com/download)
#   MOLOSK_INSTALL_DIR   pasta de destino (padrão: /usr/local/bin se der para
#                        gravar nela, senão ~/.local/bin)
#   MOLOSK_LANG          idioma das mensagens: pt-BR, en ou es
set -eu

BASE="${MOLOSK_DOWNLOAD_URL:-https://app.molosk.com/download}"
BASE="${BASE%/}"

case "$(printf '%s' "${MOLOSK_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-pt}}}}" | tr 'A-Z' 'a-z')" in
  en*) L=en ;;
  es*) L=es ;;
  pt*) L=pt ;;
  *) L=en ;;
esac

# say <pt> <en> <es>
say() {
  case "$L" in
    en) printf 'molosk: %s\n' "$2" ;;
    es) printf 'molosk: %s\n' "$3" ;;
    *) printf 'molosk: %s\n' "$1" ;;
  esac
}
die() {
  say "$@" >&2
  exit 1
}
has() { command -v "$1" > /dev/null 2>&1; }

# --- plataforma ---
os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) die "sistema sem suporte neste instalador: $os. No Windows, use o install.ps1." \
         "this installer does not support $os. On Windows, use install.ps1." \
         "este instalador no admite $os. En Windows, use install.ps1." ;;
esac
case "$arch" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) die "arquitetura sem binário pronto: $arch. Compile com cargo (veja o README)." \
         "no ready binary for $arch. Build it with cargo (see the README)." \
         "no hay binario listo para $arch. Compile con cargo (vea el README)." ;;
esac
platform="$os-$arch"

# --- ferramentas ---
if has curl; then
  fetch() { curl -fsSL --proto '=https,http' --retry 2 -o "$2" "$1"; }
elif has wget; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "preciso do curl ou do wget para baixar." "curl or wget is required to download." "se necesita curl o wget para descargar."
fi
if has sha256sum; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif has shasum; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
elif has openssl; then
  sha256() { openssl dgst -sha256 "$1" | sed 's/^.*= *//'; }
else
  die "preciso do sha256sum, do shasum ou do openssl para conferir o download." \
      "sha256sum, shasum or openssl is required to verify the download." \
      "se necesita sha256sum, shasum u openssl para verificar la descarga."
fi
has tar || die "preciso do tar para abrir o arquivo." "tar is required to unpack the archive." "se necesita tar para abrir el archivo."

tmp="$(mktemp -d 2> /dev/null || mktemp -d -t molosk)"
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- manifest ---
fetch "$BASE/manifest.json" "$tmp/manifest.json" ||
  die "não consegui baixar $BASE/manifest.json" "could not download $BASE/manifest.json" "no se pudo descargar $BASE/manifest.json"
flat="$(tr -d '\n\r' < "$tmp/manifest.json")"
field() { printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"; }
version="$(field "$(printf '%s' "$flat" | sed 's/"files"[[:space:]]*:.*//')" version)"
entry="$(printf '%s' "$flat" | sed -n "s/.*\"$platform\"[[:space:]]*:[[:space:]]*{\([^}]*\)}.*/\1/p")"
if [ -z "$entry" ]; then
  die "ainda não há binário publicado para $platform. Alternativas: compilar com cargo (README do scanner) ou usar a imagem Docker." \
      "no binary has been published for $platform yet. Alternatives: build with cargo (scanner README) or use the Docker image." \
      "todavía no hay binario publicado para $platform. Alternativas: compilar con cargo (README del scanner) o usar la imagen Docker."
fi
file="$(field "$entry" file)"
want="$(field "$entry" sha256 | tr 'A-F' 'a-f')"
case "$file" in
  '' | */* | *..* | -*) die "manifest inválido: nome de arquivo estranho." "invalid manifest: unexpected file name." "manifest inválido: nombre de archivo extraño." ;;
esac
if [ "${#want}" -ne 64 ] || [ -n "$(printf '%s' "$want" | tr -d '0-9a-f')" ]; then
  die "manifest inválido: sem SHA-256 para $file." "invalid manifest: no SHA-256 for $file." "manifest inválido: sin SHA-256 para $file."
fi

# --- download e conferência ---
say "baixando o Molosk Scanner ${version:+v$version }para $platform..." \
    "downloading Molosk Scanner ${version:+v$version }for $platform..." \
    "descargando Molosk Scanner ${version:+v$version }para $platform..."
fetch "$BASE/$file" "$tmp/$file" || die "não consegui baixar $BASE/$file" "could not download $BASE/$file" "no se pudo descargar $BASE/$file"
got="$(sha256 "$tmp/$file" | tr 'A-F' 'a-f')"
if [ "$got" != "$want" ]; then
  die "o SHA-256 não confere: esperado $want, veio $got. Nada foi instalado." \
      "SHA-256 mismatch: expected $want, got $got. Nothing was installed." \
      "el SHA-256 no coincide: esperado $want, recibido $got. No se instaló nada."
fi

mkdir "$tmp/unpacked"
tar -xzf "$tmp/$file" -C "$tmp/unpacked"
bin="$(find "$tmp/unpacked" -type f -name molosk | head -n 1)"
[ -n "$bin" ] || die "o arquivo baixado não tem o binário molosk." "the downloaded archive has no molosk binary." "el archivo descargado no tiene el binario molosk."

# --- instalação ---
if [ -n "${MOLOSK_INSTALL_DIR:-}" ]; then
  dir="$MOLOSK_INSTALL_DIR"
elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
  dir=/usr/local/bin
else
  dir="${HOME:?}/.local/bin"
fi
mkdir -p "$dir" 2> /dev/null || true
if [ ! -d "$dir" ] || [ ! -w "$dir" ]; then
  die "não posso gravar em $dir. Escolha outra pasta com MOLOSK_INSTALL_DIR (este instalador não usa sudo)." \
      "cannot write to $dir. Pick another folder with MOLOSK_INSTALL_DIR (this installer does not use sudo)." \
      "no se puede escribir en $dir. Elija otra carpeta con MOLOSK_INSTALL_DIR (este instalador no usa sudo)."
fi
cp "$bin" "$dir/molosk.tmp.$$"
chmod 755 "$dir/molosk.tmp.$$"
mv -f "$dir/molosk.tmp.$$" "$dir/molosk"

say "instalado em $dir/molosk ($("$dir/molosk" --version 2> /dev/null || echo "molosk ${version:-}"))" \
    "installed at $dir/molosk ($("$dir/molosk" --version 2> /dev/null || echo "molosk ${version:-}"))" \
    "instalado en $dir/molosk ($("$dir/molosk" --version 2> /dev/null || echo "molosk ${version:-}"))"
case ":$PATH:" in
  *":$dir:"*) ;;
  *)
    say "a pasta $dir não está no PATH. Acrescente ao seu shell:  export PATH=\"$dir:\$PATH\"" \
        "$dir is not in your PATH. Add to your shell:  export PATH=\"$dir:\$PATH\"" \
        "la carpeta $dir no está en el PATH. Agregue a su shell:  export PATH=\"$dir:\$PATH\""
    ;;
esac
