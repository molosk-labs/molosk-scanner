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
#   MOLOSK_LANG          language of the messages: en (default), pt-BR, es, de,
#                        fr or zh-CN
set -eu

# Everything is inside main(), called on the last line: if the download of this
# script is cut short (`curl ... | sh`), the shell finds an unfinished function
# and runs nothing, instead of running half of the installer.
main() {
  # English unless MOLOSK_LANG asks for another language, like the scanner itself
  case "$(printf '%s' "${MOLOSK_LANG:-en}" | tr 'A-Z' 'a-z')" in
    pt*) L=2 ;;
    es*) L=3 ;;
    de*) L=4 ;;
    fr*) L=5 ;;
    zh*) L=6 ;;
    *) L=1 ;;
  esac

  # say <en> <pt> <es> <de> <fr> <zh>
  say() {
    shift "$((L - 1))"
    printf 'molosk: %s\n' "$1"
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
      die "invalid download address: $BASE" \
          "endereço de download inválido: $BASE" \
          "dirección de descarga no válida: $BASE" \
          "ungültige Download-Adresse: $BASE" \
          "adresse de téléchargement non valide : $BASE" \
          "下载地址无效: $BASE" ;;
    https://?*) ;;
    http://localhost | http://localhost[:/]* | http://127.0.0.1 | http://127.0.0.1[:/]* | 'http://[::1]' | 'http://[::1]'[:/]*) loopback=1 ;;
    *)
      die "the download address must use https:// ($BASE). Plain http:// is accepted only for localhost." \
          "o endereço de download precisa usar https:// ($BASE). O http:// só é aceito para localhost." \
          "la dirección de descarga debe usar https:// ($BASE). http:// solo se acepta para localhost." \
          "die Download-Adresse muss https:// verwenden ($BASE). Unverschlüsseltes http:// wird nur für localhost akzeptiert." \
          "l'adresse de téléchargement doit utiliser https:// ($BASE). Le http:// non chiffré n'est accepté que pour localhost." \
          "下载地址必须使用 https:// ($BASE) 。仅 localhost 允许使用未加密的 http://。" ;;
  esac

  # --- platform ---
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    *) die "this installer does not support $os. On Windows, use install.ps1." \
        "sistema sem suporte neste instalador: $os. No Windows, use o install.ps1." \
        "este instalador no admite $os. En Windows, use install.ps1." \
        "dieses Installationsskript unterstützt $os nicht. Verwenden Sie unter Windows install.ps1." \
        "ce programme d'installation ne prend pas en charge $os. Sous Windows, utilisez install.ps1." \
        "此安装程序不支持 $os 。在 Windows 上请使用 install.ps1。" ;;
  esac
  case "$arch" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "no ready binary for $arch. Build it with cargo (see the README)." \
        "arquitetura sem binário pronto: $arch. Compile com cargo (veja o README)." \
        "no hay binario listo para $arch. Compile con cargo (vea el README)." \
        "keine fertige Binärdatei für $arch. Bauen Sie sie mit cargo (siehe README)." \
        "aucun binaire prêt pour $arch. Compilez-le avec cargo (voir le README)." \
        "没有适用于 $arch 的预编译程序。请使用 cargo 构建（参见 README）。" ;;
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
    die "curl or wget is required to download." \
        "preciso do curl ou do wget para baixar." \
        "se necesita curl o wget para descargar." \
        "zum Herunterladen wird curl oder wget benötigt." \
        "curl ou wget est nécessaire pour le téléchargement." \
        "下载需要 curl 或 wget。"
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
        "se necesita sha256sum, shasum u openssl para verificar la descarga." \
        "zum Prüfen des Downloads wird sha256sum, shasum oder openssl benötigt." \
        "sha256sum, shasum ou openssl est nécessaire pour vérifier le téléchargement." \
        "校验下载内容需要 sha256sum、shasum 或 openssl。"
  fi
  has tar || die "tar is required to unpack the archive." \
      "preciso do tar para abrir o arquivo." \
      "se necesita tar para abrir el archivo." \
      "zum Entpacken des Archivs wird tar benötigt." \
      "tar est nécessaire pour décompresser l'archive." \
      "解压归档文件需要 tar。"

  tmp="$(mktemp -d 2> /dev/null || mktemp -d -t molosk)"
  trap 'rm -rf "$tmp"' EXIT INT TERM

  # --- manifest ---
  fetch "$BASE/manifest.json" "$tmp/manifest.json" ||
    die "could not download $BASE/manifest.json" \
        "não consegui baixar $BASE/manifest.json" \
        "no se pudo descargar $BASE/manifest.json" \
        "$BASE/manifest.json konnte nicht heruntergeladen werden" \
        "impossible de télécharger $BASE/manifest.json" \
        "无法下载 $BASE/manifest.json"
  flat="$(tr -d '\n\r' < "$tmp/manifest.json")"
  field() { printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"; }
  version="$(field "$(printf '%s' "$flat" | sed 's/"files"[[:space:]]*:.*//')" version)"
  entry="$(printf '%s' "$flat" | sed -n "s/.*\"$platform\"[[:space:]]*:[[:space:]]*{\([^}]*\)}.*/\1/p")"
  if [ -z "$entry" ]; then
    die "no binary has been published for $platform yet. Alternatives: build with cargo (scanner README) or use the Docker image." \
        "ainda não há binário publicado para $platform. Alternativas: compilar com cargo (README do scanner) ou usar a imagem Docker." \
        "todavía no hay binario publicado para $platform. Alternativas: compilar con cargo (README del scanner) o usar la imagen Docker." \
        "für $platform wurde noch keine Binärdatei veröffentlicht. Alternativen: mit cargo bauen (README des Scanners) oder das Docker-Image verwenden." \
        "aucun binaire n'a encore été publié pour $platform. Solutions possibles : compiler avec cargo (README du scanner) ou utiliser l'image Docker." \
        "尚未发布适用于 $platform 的程序。替代方案：使用 cargo 构建（参见扫描器 README），或使用 Docker 镜像。"
  fi
  file="$(field "$entry" file)"
  want="$(field "$entry" sha256 | tr 'A-F' 'a-f')"
  case "$file" in
    '' | */* | *..* | -*) die "invalid manifest: unexpected file name." \
        "manifest inválido: nome de arquivo estranho." \
        "manifest inválido: nombre de archivo extraño." \
        "ungültiges Manifest: unerwarteter Dateiname." \
        "manifeste non valide : nom de fichier inattendu." \
        "清单无效：文件名不符合预期。" ;;
  esac
  if [ "${#want}" -ne 64 ] || [ -n "$(printf '%s' "$want" | tr -d '0-9a-f')" ]; then
    die "invalid manifest: no SHA-256 for $file." \
        "manifest inválido: sem SHA-256 para $file." \
        "manifest inválido: sin SHA-256 para $file." \
        "ungültiges Manifest: kein SHA-256 für $file." \
        "manifeste non valide : aucun SHA-256 pour $file." \
        "清单无效：缺少以下文件的 SHA-256: $file 。"
  fi

  # --- download and verification ---
  say "downloading Molosk Scanner ${version:+v$version }for $platform..." \
      "baixando o Molosk Scanner ${version:+v$version }para $platform..." \
      "descargando Molosk Scanner ${version:+v$version }para $platform..." \
      "Molosk Scanner ${version:+v$version }für $platform wird heruntergeladen..." \
      "téléchargement de Molosk Scanner ${version:+v$version }pour $platform..." \
      "正在下载 Molosk Scanner ${version:+v$version }适用平台 $platform ..."
  fetch "$BASE/$file" "$tmp/$file" ||
    die "could not download $BASE/$file" \
        "não consegui baixar $BASE/$file" \
        "no se pudo descargar $BASE/$file" \
        "$BASE/$file konnte nicht heruntergeladen werden" \
        "impossible de télécharger $BASE/$file" \
        "无法下载 $BASE/$file"
  got="$(sha256 "$tmp/$file" | tr 'A-F' 'a-f')"
  if [ "$got" != "$want" ]; then
    die "SHA-256 mismatch: expected $want, got $got. Nothing was installed." \
        "o SHA-256 não confere: esperado $want, veio $got. Nada foi instalado." \
        "el SHA-256 no coincide: esperado $want, recibido $got. No se instaló nada." \
        "SHA-256 stimmt nicht überein: erwartet $want, erhalten $got. Es wurde nichts installiert." \
        "SHA-256 non concordant : attendu $want, obtenu $got. Rien n'a été installé." \
        "SHA-256 不匹配：应为 $want ，实际为 $got 。未安装任何内容。"
  fi

  mkdir "$tmp/unpacked"
  tar -xzf "$tmp/$file" -C "$tmp/unpacked"
  bin="$(find "$tmp/unpacked" -type f -name molosk | head -n 1)"
  [ -n "$bin" ] ||
    die "the downloaded archive has no molosk binary." \
        "o arquivo baixado não tem o binário molosk." \
        "el archivo descargado no tiene el binario molosk." \
        "das heruntergeladene Archiv enthält keine molosk-Binärdatei." \
        "l'archive téléchargée ne contient pas de binaire molosk." \
        "下载的归档文件中没有 molosk 程序。"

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
        "no se puede escribir en $dir. Elija otra carpeta con MOLOSK_INSTALL_DIR (este instalador no usa sudo)." \
        "in $dir kann nicht geschrieben werden. Wählen Sie mit MOLOSK_INSTALL_DIR einen anderen Ordner (dieses Installationsskript verwendet kein sudo)." \
        "impossible d'écrire dans $dir. Choisissez un autre dossier avec MOLOSK_INSTALL_DIR (ce programme d'installation n'utilise pas sudo)." \
        "无法写入 $dir 。请用 MOLOSK_INSTALL_DIR 指定其他文件夹（此安装程序不使用 sudo）。"
  fi
  cp "$bin" "$dir/molosk.tmp.$$"
  chmod 755 "$dir/molosk.tmp.$$"
  mv -f "$dir/molosk.tmp.$$" "$dir/molosk"

  shown="$("$dir/molosk" --version 2> /dev/null || echo "molosk ${version:-}")"
  say "installed at $dir/molosk ($shown)" \
      "instalado em $dir/molosk ($shown)" \
      "instalado en $dir/molosk ($shown)" \
      "installiert unter $dir/molosk ($shown)" \
      "installé dans $dir/molosk ($shown)" \
      "已安装到 $dir/molosk ($shown)"
  case ":$PATH:" in
    *":$dir:"*) ;;
    *)
      say "$dir is not in your PATH. Add to your shell:  export PATH=\"$dir:\$PATH\"" \
          "a pasta $dir não está no PATH. Acrescente ao seu shell:  export PATH=\"$dir:\$PATH\"" \
          "la carpeta $dir no está en el PATH. Agregue a su shell:  export PATH=\"$dir:\$PATH\"" \
          "$dir ist nicht in Ihrem PATH. Ergänzen Sie in Ihrer Shell:  export PATH=\"$dir:\$PATH\"" \
          "$dir n'est pas dans votre PATH. Ajoutez à votre shell :  export PATH=\"$dir:\$PATH\"" \
          "$dir 不在 PATH 中。请在 shell 配置中添加：  export PATH=\"$dir:\$PATH\""
      ;;
  esac
}

main "$@"
