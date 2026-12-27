#!/bin/sh
# Molosk Scanner installer for Linux and macOS.
#
#   curl -fsSL https://app.molosk.com/install.sh | sh
#
# What it does: detects the system and the architecture, reads manifest.json
# from the download address, downloads the archive for your platform, checks
# its SHA-256 and puts the `molosk` binary in a folder on the PATH. It does not
# use sudo and does not touch shell configuration files.
#
# The download only travels over https://, redirects included. Plain http:// is
# accepted only when MOLOSK_DOWNLOAD_URL points to this machine (localhost,
# 127.0.0.1 or [::1]), which is how the installer is tested.
#
# Variables:
#   MOLOSK_DOWNLOAD_URL  address with manifest.json and the archives, https://
#                        (default: https://app.molosk.com/download)
#   MOLOSK_INSTALL_DIR   destination folder (default: /usr/local/bin when it is
#                        writable, otherwise ~/.local/bin)
#   MOLOSK_LANG          language of the messages: en (default), pt-BR or es
set -eu

# Everything is inside main(), called on the last line: if the download of this
# script is cut short (`curl ... | sh`), the shell finds an unfinished function
# and runs nothing, instead of running half of the installer.
main() {
  case "$(printf '%s' "${MOLOSK_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-en}}}}" | tr 'A-Z' 'a-z')" in
    pt*) L=pt ;;
    es*) L=es ;;
    *) L=en ;;
  esac

  # say <en> <pt> <es>
  say() {
    case "$L" in
      pt) printf 'molosk: %s\n' "$2" ;;
      es) printf 'molosk: %s\n' "$3" ;;
      *) printf 'molosk: %s\n' "$1" ;;
    esac
  }
  die() {
    say "$@" >&2
    exit 1
  }
  has() { command -v "$1" > /dev/null 2>&1; }

  # --- download address ---
  BASE="${MOLOSK_DOWNLOAD_URL:-https://app.molosk.com/download}"
  BASE="${BASE%/}"
  loopback=0
  case "$BASE" in
    *@* | *[[:space:]]*)
      die "invalid download address: $BASE" "endereço de download inválido: $BASE" "dirección de descarga no válida: $BASE" ;;
    https://?*) ;;
    http://localhost | http://localhost[:/]* | http://127.0.0.1 | http://127.0.0.1[:/]* | 'http://[::1]' | 'http://[::1]'[:/]*) loopback=1 ;;
    *)
      die "the download address must use https:// ($BASE). Plain http:// is accepted only for localhost." \
          "o endereço de download precisa usar https:// ($BASE). O http:// só é aceito para localhost." \
          "la dirección de descarga debe usar https:// ($BASE). http:// solo se acepta para localhost." ;;
  esac

  # --- platform ---
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    *) die "this installer does not support $os. On Windows, use install.ps1." \
           "sistema sem suporte neste instalador: $os. No Windows, use o install.ps1." \
           "este instalador no admite $os. En Windows, use install.ps1." ;;
  esac
  case "$arch" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "no ready binary for $arch. Build it with cargo (see the README)." \
           "arquitetura sem binário pronto: $arch. Compile com cargo (veja o README)." \
           "no hay binario listo para $arch. Compile con cargo (vea el README)." ;;
  esac
  platform="$os-$arch"

  # --- tools ---
  # https only, redirects included. A local address ($loopback = 1) may be http itself,
  # but a redirect must still lead to https.
  if has curl; then
    if [ "$loopback" = 1 ]; then
      fetch() { curl -fsSL --proto '=http,https' --proto-redir '=https' --retry 2 -o "$2" "$1"; }
    else
      fetch() { curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 -o "$2" "$1"; }
    fi
  elif has wget; then
    # wget cannot limit the protocol of a redirect: the response headers are kept (-S)
    # and the download is thrown away if any redirect pointed to something other than https
    fetch() {
      wget -q -S -O "$2" "$1" 2> "$tmp/headers" || return 1
      if grep -i '^[[:space:]]*location:' "$tmp/headers" | grep -iv '^[[:space:]]*location:[[:space:]]*https://' | grep -i '^[[:space:]]*location:[[:space:]]*[a-z][a-z0-9+.-]*:' > /dev/null; then
        rm -f "$2"
        return 1
      fi
    }
  else
    die "curl or wget is required to download." "preciso do curl ou do wget para baixar." "se necesita curl o wget para descargar."
  fi
  if has sha256sum; then
    sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
  elif has shasum; then
    sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
  elif has openssl; then
    sha256() { openssl dgst -sha256 "$1" | sed 's/^.*= *//'; }
  else
    die "sha256sum, shasum or openssl is required to verify the download." \
        "preciso do sha256sum, do shasum ou do openssl para conferir o download." \
        "se necesita sha256sum, shasum u openssl para verificar la descarga."
  fi
  has tar || die "tar is required to unpack the archive." "preciso do tar para abrir o arquivo." "se necesita tar para abrir el archivo."

  tmp="$(mktemp -d 2> /dev/null || mktemp -d -t molosk)"
  trap 'rm -rf "$tmp"' EXIT INT TERM

  # --- manifest ---
  fetch "$BASE/manifest.json" "$tmp/manifest.json" ||
    die "could not download $BASE/manifest.json" "não consegui baixar $BASE/manifest.json" "no se pudo descargar $BASE/manifest.json"
  flat="$(tr -d '\n\r' < "$tmp/manifest.json")"
  field() { printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"; }
  version="$(field "$(printf '%s' "$flat" | sed 's/"files"[[:space:]]*:.*//')" version)"
  entry="$(printf '%s' "$flat" | sed -n "s/.*\"$platform\"[[:space:]]*:[[:space:]]*{\([^}]*\)}.*/\1/p")"
  if [ -z "$entry" ]; then
    die "no binary has been published for $platform yet. Alternatives: build with cargo (scanner README) or use the Docker image." \
        "ainda não há binário publicado para $platform. Alternativas: compilar com cargo (README do scanner) ou usar a imagem Docker." \
        "todavía no hay binario publicado para $platform. Alternativas: compilar con cargo (README del scanner) o usar la imagen Docker."
  fi
  file="$(field "$entry" file)"
  want="$(field "$entry" sha256 | tr 'A-F' 'a-f')"
  case "$file" in
    '' | */* | *..* | -*) die "invalid manifest: unexpected file name." "manifest inválido: nome de arquivo estranho." "manifest inválido: nombre de archivo extraño." ;;
  esac
  if [ "${#want}" -ne 64 ] || [ -n "$(printf '%s' "$want" | tr -d '0-9a-f')" ]; then
    die "invalid manifest: no SHA-256 for $file." "manifest inválido: sem SHA-256 para $file." "manifest inválido: sin SHA-256 para $file."
  fi

  # --- download and verification ---
  say "downloading Molosk Scanner ${version:+v$version }for $platform..." \
      "baixando o Molosk Scanner ${version:+v$version }para $platform..." \
      "descargando Molosk Scanner ${version:+v$version }para $platform..."
  fetch "$BASE/$file" "$tmp/$file" || die "could not download $BASE/$file" "não consegui baixar $BASE/$file" "no se pudo descargar $BASE/$file"
  got="$(sha256 "$tmp/$file" | tr 'A-F' 'a-f')"
  if [ "$got" != "$want" ]; then
    die "SHA-256 mismatch: expected $want, got $got. Nothing was installed." \
        "o SHA-256 não confere: esperado $want, veio $got. Nada foi instalado." \
        "el SHA-256 no coincide: esperado $want, recibido $got. No se instaló nada."
  fi

  mkdir "$tmp/unpacked"
  tar -xzf "$tmp/$file" -C "$tmp/unpacked"
  bin="$(find "$tmp/unpacked" -type f -name molosk | head -n 1)"
  [ -n "$bin" ] || die "the downloaded archive has no molosk binary." "o arquivo baixado não tem o binário molosk." "el archivo descargado no tiene el binario molosk."

  # --- install ---
  if [ -n "${MOLOSK_INSTALL_DIR:-}" ]; then
    dir="$MOLOSK_INSTALL_DIR"
  elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
    dir=/usr/local/bin
  else
    dir="${HOME:?}/.local/bin"
  fi
  mkdir -p "$dir" 2> /dev/null || true
  if [ ! -d "$dir" ] || [ ! -w "$dir" ]; then
    die "cannot write to $dir. Pick another folder with MOLOSK_INSTALL_DIR (this installer does not use sudo)." \
        "não posso gravar em $dir. Escolha outra pasta com MOLOSK_INSTALL_DIR (este instalador não usa sudo)." \
        "no se puede escribir en $dir. Elija otra carpeta con MOLOSK_INSTALL_DIR (este instalador no usa sudo)."
  fi
  cp "$bin" "$dir/molosk.tmp.$$"
  chmod 755 "$dir/molosk.tmp.$$"
  mv -f "$dir/molosk.tmp.$$" "$dir/molosk"

  say "installed at $dir/molosk ($("$dir/molosk" --version 2> /dev/null || echo "molosk ${version:-}"))" \
      "instalado em $dir/molosk ($("$dir/molosk" --version 2> /dev/null || echo "molosk ${version:-}"))" \
      "instalado en $dir/molosk ($("$dir/molosk" --version 2> /dev/null || echo "molosk ${version:-}"))"
  case ":$PATH:" in
    *":$dir:"*) ;;
    *)
      say "$dir is not in your PATH. Add to your shell:  export PATH=\"$dir:\$PATH\"" \
          "a pasta $dir não está no PATH. Acrescente ao seu shell:  export PATH=\"$dir:\$PATH\"" \
          "la carpeta $dir no está en el PATH. Agregue a su shell:  export PATH=\"$dir:\$PATH\""
      ;;
  esac
}

main "$@"
