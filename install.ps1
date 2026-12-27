# Molosk Scanner installer for Windows.
#
#   irm https://app.molosk.com/install.ps1 | iex
#
# What it does: reads manifest.json from the download address, downloads the
# Windows archive, checks its SHA-256, puts molosk.exe in
# %LOCALAPPDATA%\Molosk\bin and adds that folder to the user PATH. It does not
# ask for administrator rights.
#
# The download only travels over https://, redirects included. Plain http:// is
# accepted only when the download address points to this machine (localhost,
# 127.0.0.1 or [::1]), which is how the installer is tested.
#
# Parameters (when running the file) or environment variables (with irm | iex):
#   -DownloadUrl / MOLOSK_DOWNLOAD_URL  address with manifest.json and the archives, https://
#   -InstallDir  / MOLOSK_INSTALL_DIR   destination folder
#   -NoPath      / MOLOSK_NO_PATH=1     leaves the user PATH untouched
#   MOLOSK_LANG                         language of the messages: en (default), pt-BR, es, de, fr or zh-CN
[CmdletBinding()]
param(
    [string]$DownloadUrl = $env:MOLOSK_DOWNLOAD_URL,
    [string]$InstallDir = $env:MOLOSK_INSTALL_DIR,
    [switch]$NoPath
)

# everything runs in its own block: with `irm | iex`, the preferences below do not leak into the caller's session
& {
param([string]$DownloadUrl, [string]$InstallDir, [bool]$NoPath)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 2

if (-not $DownloadUrl) { $DownloadUrl = 'https://app.molosk.com/download' }
$DownloadUrl = $DownloadUrl.TrimEnd('/')
if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Molosk\bin' }
if ($env:MOLOSK_NO_PATH -eq '1') { $NoPath = $true }

# English unless MOLOSK_LANG asks for another language, like the scanner itself
$lang = if ("$env:MOLOSK_LANG" -match '^(pt|es|de|fr|zh)') { $Matches[1].ToLowerInvariant() } else { 'en' }
# This file is UTF-8 without a BOM (with a BOM, `irm | iex` cannot read the param block). Windows PowerShell 5.1,
# when running the file saved on disk, reads it as ANSI and garbles the accents: in that case the messages come out in English.
if ('ã'.Length -ne 1) { $lang = 'en' }
function Pick([string]$en, [string]$pt, [string]$es, [string]$de, [string]$fr, [string]$zh) {
    switch ($lang) { 'pt' { $pt } 'es' { $es } 'de' { $de } 'fr' { $fr } 'zh' { $zh } default { $en } }
}
function Say([string]$en, [string]$pt, [string]$es, [string]$de, [string]$fr, [string]$zh) {
    Write-Host "molosk: $(Pick $en $pt $es $de $fr $zh)"
}
function Fail([string]$en, [string]$pt, [string]$es, [string]$de, [string]$fr, [string]$zh) {
    throw "molosk: $(Pick $en $pt $es $de $fr $zh)"
}

# https only; http:// only for this machine
function Test-Loopback([Uri]$uri) {
    $uri.Scheme -eq 'http' -and @('localhost', '127.0.0.1', '[::1]', '::1') -contains $uri.Host
}
$base = $null
if (-not [Uri]::TryCreate($DownloadUrl, [UriKind]::Absolute, [ref]$base) -or $base.UserInfo -or -not ($base.Scheme -eq 'https' -or (Test-Loopback $base))) {
    Fail "the download address must use https:// ($DownloadUrl). Plain http:// is accepted only for localhost." "o endereço de download precisa usar https:// ($DownloadUrl). O http:// só é aceito para localhost." "la dirección de descarga debe usar https:// ($DownloadUrl). http:// solo se acepta para localhost." "die Download-Adresse muss https:// verwenden ($DownloadUrl). Unverschlüsseltes http:// wird nur für localhost akzeptiert." "l'adresse de téléchargement doit utiliser https:// ($DownloadUrl). Le http:// non chiffré n'est accepté que pour localhost." "下载地址必须使用 https:// ($DownloadUrl) 。仅 localhost 允许使用未加密的 http://。"
}

# Downloads $url to $path. Redirects are followed here, one by one, so that each of
# them can be checked: a redirect to anything other than https:// is refused.
function Get-File([string]$url, [string]$path) {
    $uri = [Uri]$url
    for ($hop = 0; $hop -le 5; $hop++) {
        $request = [Net.WebRequest]::Create($uri)
        $request.AllowAutoRedirect = $false
        $request.UserAgent = 'molosk-install'
        $request.Timeout = 60000
        $response = $request.GetResponse()
        try {
            $status = [int]$response.StatusCode
            if ($status -ge 300 -and $status -lt 400) {
                $next = [Uri]::new($uri, [string]$response.Headers['Location'])
                if ($next.Scheme -ne 'https') {
                    throw (Pick "redirect to $($next.Scheme):// refused" "redirecionamento para $($next.Scheme):// recusado" "redirección a $($next.Scheme):// rechazada" "Weiterleitung nach $($next.Scheme):// abgelehnt" "redirection vers $($next.Scheme):// refusée" "已拒绝重定向到 $($next.Scheme):// 地址")
                }
                $uri = $next
                continue
            }
            if ($status -ne 200) { throw "HTTP $status" }
            $in = $response.GetResponseStream()
            $out = [IO.File]::Create($path)
            try { $in.CopyTo($out) } finally { $out.Dispose() }
            return
        } finally {
            $response.Close()
        }
    }
    throw (Pick 'too many redirects' 'redirecionamentos demais' 'demasiadas redirecciones' 'zu viele Weiterleitungen' 'trop de redirections' '重定向次数过多')
}

# Windows PowerShell 5.1 may come without TLS 1.2 enabled
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

# the binary is x86_64; on Windows on ARM64 it runs through the system emulation
$platform = 'windows-x86_64'
if (-not [Environment]::Is64BitOperatingSystem) {
    Fail 'there is no binary for 32-bit Windows.' 'não há binário para Windows de 32 bits.' 'no hay binario para Windows de 32 bits.' 'für 32-Bit-Windows gibt es keine Binärdatei.' 'il n''existe pas de binaire pour Windows 32 bits.' '没有适用于 32 位 Windows 的程序。'
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("molosk-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    try {
        $manifestFile = Join-Path $tmp 'manifest.json'
        Get-File "$DownloadUrl/manifest.json" $manifestFile
        $manifest = [IO.File]::ReadAllText($manifestFile, [Text.Encoding]::UTF8) | ConvertFrom-Json
    } catch {
        Fail "could not download $DownloadUrl/manifest.json ($($_.Exception.Message))" "não consegui baixar $DownloadUrl/manifest.json ($($_.Exception.Message))" "no se pudo descargar $DownloadUrl/manifest.json ($($_.Exception.Message))" "$DownloadUrl/manifest.json konnte nicht heruntergeladen werden ($($_.Exception.Message))" "impossible de télécharger $DownloadUrl/manifest.json ($($_.Exception.Message))" "无法下载 $DownloadUrl/manifest.json ($($_.Exception.Message))"
    }
    $entry = $null
    if ($manifest.PSObject.Properties['files'] -and $manifest.files.PSObject.Properties[$platform]) { $entry = $manifest.files.$platform }
    if (-not $entry) {
        Fail "no binary has been published for $platform yet. Alternatives: build with cargo (scanner README) or use the Docker image." "ainda não há binário publicado para $platform. Alternativas: compilar com cargo (README do scanner) ou usar a imagem Docker." "todavía no hay binario publicado para $platform. Alternativas: compilar con cargo (README del scanner) o usar la imagen Docker." "für $platform wurde noch keine Binärdatei veröffentlicht. Alternativen: mit cargo bauen (README des Scanners) oder das Docker-Image verwenden." "aucun binaire n'a encore été publié pour $platform. Solutions possibles : compiler avec cargo (README du scanner) ou utiliser l'image Docker." "尚未发布适用于 $platform 的程序。替代方案：使用 cargo 构建（参见扫描器 README），或使用 Docker 镜像。"
    }
    $file = [string]$entry.file
    $want = ([string]$entry.sha256).ToLowerInvariant()
    if ($file -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*\.zip$' -or $file.Contains('..')) {
        Fail 'invalid manifest: unexpected file name.' 'manifest inválido: nome de arquivo estranho.' 'manifest inválido: nombre de archivo extraño.' 'ungültiges Manifest: unerwarteter Dateiname.' 'manifeste non valide : nom de fichier inattendu.' '清单无效：文件名不符合预期。'
    }
    if ($want -notmatch '^[0-9a-f]{64}$') {
        Fail "invalid manifest: no SHA-256 for $file." "manifest inválido: sem SHA-256 para $file." "manifest inválido: sin SHA-256 para $file." "ungültiges Manifest: kein SHA-256 für $file." "manifeste non valide : aucun SHA-256 pour $file." "清单无效：缺少以下文件的 SHA-256: $file 。"
    }

    $version = [string]$manifest.version
    Say "downloading Molosk Scanner v$version for $platform..." "baixando o Molosk Scanner v$version para $platform..." "descargando Molosk Scanner v$version para $platform..." "Molosk Scanner v$version für $platform wird heruntergeladen..." "téléchargement de Molosk Scanner v$version pour $platform..." "正在下载适用于 $platform 的 Molosk Scanner v$version ..."
    $archive = Join-Path $tmp $file
    try {
        Get-File "$DownloadUrl/$file" $archive
    } catch {
        Fail "could not download $DownloadUrl/$file ($($_.Exception.Message))" "não consegui baixar $DownloadUrl/$file ($($_.Exception.Message))" "no se pudo descargar $DownloadUrl/$file ($($_.Exception.Message))" "$DownloadUrl/$file konnte nicht heruntergeladen werden ($($_.Exception.Message))" "impossible de télécharger $DownloadUrl/$file ($($_.Exception.Message))" "无法下载 $DownloadUrl/$file ($($_.Exception.Message))"
    }
    $got = (Get-FileHash -Algorithm SHA256 -Path $archive).Hash.ToLowerInvariant()
    if ($got -ne $want) {
        Fail "SHA-256 mismatch: expected $want, got $got. Nothing was installed." "o SHA-256 não confere: esperado $want, veio $got. Nada foi instalado." "el SHA-256 no coincide: esperado $want, recibido $got. No se instaló nada." "SHA-256 stimmt nicht überein: erwartet $want, erhalten $got. Es wurde nichts installiert." "SHA-256 non concordant : attendu $want, obtenu $got. Rien n'a été installé." "SHA-256 不匹配：应为 $want ，实际为 $got 。未安装任何内容。"
    }

    $unpacked = Join-Path $tmp 'unpacked'
    Expand-Archive -Path $archive -DestinationPath $unpacked -Force
    $exe = Get-ChildItem -Path $unpacked -Recurse -Filter 'molosk.exe' | Select-Object -First 1
    if (-not $exe) {
        Fail 'the downloaded archive has no molosk.exe.' 'o arquivo baixado não tem o molosk.exe.' 'el archivo descargado no tiene molosk.exe.' 'das heruntergeladene Archiv enthält keine molosk.exe.' 'l''archive téléchargée ne contient pas molosk.exe.' '下载的归档文件中没有 molosk.exe。'
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $target = Join-Path $InstallDir 'molosk.exe'
    Copy-Item -Path $exe.FullName -Destination $target -Force
    $shown = try { (& $target --version) 2>$null } catch { "molosk $version" }
    Say "installed at $target ($shown)" "instalado em $target ($shown)" "instalado en $target ($shown)" "installiert unter $target ($shown)" "installé dans $target ($shown)" "已安装到 $target ($shown)"

    $full = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
    $inPath = { param($value) @($value -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ieq $full) }).Count -gt 0 }
    if ($NoPath) {
        Say "PATH was not changed. Run it with the full path or add $full to PATH." "o PATH não foi alterado. Rode com o caminho completo ou acrescente $full ao PATH." "el PATH no se modificó. Ejecute con la ruta completa o agregue $full al PATH." "PATH wurde nicht geändert. Starten Sie das Programm mit dem vollständigen Pfad oder fügen Sie $full zum PATH hinzu." "le PATH n'a pas été modifié. Lancez-le avec son chemin complet ou ajoutez $full au PATH." "未修改 PATH。请使用完整路径运行，或将 $full 添加到 PATH。"
    } else {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        if (-not (& $inPath $userPath)) {
            $newPath = if ($userPath) { $userPath.TrimEnd(';') + ';' + $full } else { $full }
            [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
            Say "$full was added to the user PATH. Open a new terminal to use the molosk command." "a pasta $full entrou no PATH do usuário. Abra um terminal novo para usar o comando molosk." "la carpeta $full se agregó al PATH del usuario. Abra una terminal nueva para usar el comando molosk." "$full wurde zum PATH des Benutzers hinzugefügt. Öffnen Sie ein neues Terminal, um den Befehl molosk zu verwenden." "$full a été ajouté au PATH de l'utilisateur. Ouvrez un nouveau terminal pour utiliser la commande molosk." "$full 已添加到用户 PATH。请打开新终端以使用 molosk 命令。"
        }
        if (-not (& $inPath $env:Path)) { $env:Path = $env:Path.TrimEnd(';') + ';' + $full }
    }
} finally {
    Remove-Item -Recurse -Force -Path $tmp -ErrorAction SilentlyContinue
}
} $DownloadUrl $InstallDir $NoPath.IsPresent
