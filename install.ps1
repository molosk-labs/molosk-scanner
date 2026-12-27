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
#   MOLOSK_LANG                         language of the messages: en (default), pt-BR or es;
#                                       without it, the Windows display language decides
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

$lang = if ($env:MOLOSK_LANG) { $env:MOLOSK_LANG } else { (Get-UICulture).Name }
$lang = switch -Regex ($lang) { '^pt' { 'pt'; break } '^es' { 'es'; break } default { 'en' } }
# This file is UTF-8 without a BOM (with a BOM, `irm | iex` cannot read the param block). Windows PowerShell 5.1,
# when running the file saved on disk, reads it as ANSI and garbles the accents: in that case the messages come out in English.
if ('ã'.Length -ne 1) { $lang = 'en' }
function Pick([string]$en, [string]$pt, [string]$es) {
    switch ($lang) { 'pt' { $pt } 'es' { $es } default { $en } }
}
function Say([string]$en, [string]$pt, [string]$es) {
    Write-Host "molosk: $(Pick $en $pt $es)"
}
function Fail([string]$en, [string]$pt, [string]$es) {
    throw "molosk: $(Pick $en $pt $es)"
}

# https only; http:// only for this machine
function Test-Loopback([Uri]$uri) {
    $uri.Scheme -eq 'http' -and @('localhost', '127.0.0.1', '[::1]', '::1') -contains $uri.Host
}
$base = $null
if (-not [Uri]::TryCreate($DownloadUrl, [UriKind]::Absolute, [ref]$base) -or $base.UserInfo -or -not ($base.Scheme -eq 'https' -or (Test-Loopback $base))) {
    Fail "the download address must use https:// ($DownloadUrl). Plain http:// is accepted only for localhost." "o endereço de download precisa usar https:// ($DownloadUrl). O http:// só é aceito para localhost." "la dirección de descarga debe usar https:// ($DownloadUrl). http:// solo se acepta para localhost."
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
                    throw (Pick "redirect to $($next.Scheme):// refused" "redirecionamento para $($next.Scheme):// recusado" "redirección a $($next.Scheme):// rechazada")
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
    throw (Pick 'too many redirects' 'redirecionamentos demais' 'demasiadas redirecciones')
}

# Windows PowerShell 5.1 may come without TLS 1.2 enabled
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

# the binary is x86_64; on Windows on ARM64 it runs through the system emulation
$platform = 'windows-x86_64'
if (-not [Environment]::Is64BitOperatingSystem) {
    Fail 'there is no binary for 32-bit Windows.' 'não há binário para Windows de 32 bits.' 'no hay binario para Windows de 32 bits.'
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("molosk-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    try {
        $manifestFile = Join-Path $tmp 'manifest.json'
        Get-File "$DownloadUrl/manifest.json" $manifestFile
        $manifest = [IO.File]::ReadAllText($manifestFile, [Text.Encoding]::UTF8) | ConvertFrom-Json
    } catch {
        Fail "could not download $DownloadUrl/manifest.json ($($_.Exception.Message))" "não consegui baixar $DownloadUrl/manifest.json ($($_.Exception.Message))" "no se pudo descargar $DownloadUrl/manifest.json ($($_.Exception.Message))"
    }
    $entry = $null
    if ($manifest.PSObject.Properties['files'] -and $manifest.files.PSObject.Properties[$platform]) { $entry = $manifest.files.$platform }
    if (-not $entry) {
        Fail "no binary has been published for $platform yet. Alternatives: build with cargo (scanner README) or use the Docker image." "ainda não há binário publicado para $platform. Alternativas: compilar com cargo (README do scanner) ou usar a imagem Docker." "todavía no hay binario publicado para $platform. Alternativas: compilar con cargo (README del scanner) o usar la imagen Docker."
    }
    $file = [string]$entry.file
    $want = ([string]$entry.sha256).ToLowerInvariant()
    if ($file -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*\.zip$' -or $file.Contains('..')) {
        Fail 'invalid manifest: unexpected file name.' 'manifest inválido: nome de arquivo estranho.' 'manifest inválido: nombre de archivo extraño.'
    }
    if ($want -notmatch '^[0-9a-f]{64}$') {
        Fail "invalid manifest: no SHA-256 for $file." "manifest inválido: sem SHA-256 para $file." "manifest inválido: sin SHA-256 para $file."
    }

    $version = [string]$manifest.version
    Say "downloading Molosk Scanner v$version for $platform..." "baixando o Molosk Scanner v$version para $platform..." "descargando Molosk Scanner v$version para $platform..."
    $archive = Join-Path $tmp $file
    try {
        Get-File "$DownloadUrl/$file" $archive
    } catch {
        Fail "could not download $DownloadUrl/$file ($($_.Exception.Message))" "não consegui baixar $DownloadUrl/$file ($($_.Exception.Message))" "no se pudo descargar $DownloadUrl/$file ($($_.Exception.Message))"
    }
    $got = (Get-FileHash -Algorithm SHA256 -Path $archive).Hash.ToLowerInvariant()
    if ($got -ne $want) {
        Fail "SHA-256 mismatch: expected $want, got $got. Nothing was installed." "o SHA-256 não confere: esperado $want, veio $got. Nada foi instalado." "el SHA-256 no coincide: esperado $want, recibido $got. No se instaló nada."
    }

    $unpacked = Join-Path $tmp 'unpacked'
    Expand-Archive -Path $archive -DestinationPath $unpacked -Force
    $exe = Get-ChildItem -Path $unpacked -Recurse -Filter 'molosk.exe' | Select-Object -First 1
    if (-not $exe) {
        Fail 'the downloaded archive has no molosk.exe.' 'o arquivo baixado não tem o molosk.exe.' 'el archivo descargado no tiene molosk.exe.'
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $target = Join-Path $InstallDir 'molosk.exe'
    Copy-Item -Path $exe.FullName -Destination $target -Force
    $shown = try { (& $target --version) 2>$null } catch { "molosk $version" }
    Say "installed at $target ($shown)" "instalado em $target ($shown)" "instalado en $target ($shown)"

    $full = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
    $inPath = { param($value) @($value -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ieq $full) }).Count -gt 0 }
    if ($NoPath) {
        Say "PATH was not changed. Run it with the full path or add $full to PATH." "o PATH não foi alterado. Rode com o caminho completo ou acrescente $full ao PATH." "el PATH no se modificó. Ejecute con la ruta completa o agregue $full al PATH."
    } else {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        if (-not (& $inPath $userPath)) {
            $newPath = if ($userPath) { $userPath.TrimEnd(';') + ';' + $full } else { $full }
            [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
            Say "$full was added to the user PATH. Open a new terminal to use the molosk command." "a pasta $full entrou no PATH do usuário. Abra um terminal novo para usar o comando molosk." "la carpeta $full se agregó al PATH del usuario. Abra una terminal nueva para usar el comando molosk."
        }
        if (-not (& $inPath $env:Path)) { $env:Path = $env:Path.TrimEnd(';') + ';' + $full }
    }
} finally {
    Remove-Item -Recurse -Force -Path $tmp -ErrorAction SilentlyContinue
}
} $DownloadUrl $InstallDir $NoPath.IsPresent
