# Instalador do Molosk Scanner para Windows.
#
#   irm https://app.molosk.com/install.ps1 | iex
#
# O que faz: lê o manifest.json do endereço de download, baixa o arquivo do
# Windows, confere o SHA-256, põe o molosk.exe em %LOCALAPPDATA%\Molosk\bin e
# acrescenta essa pasta ao PATH do usuário. Não pede administrador.
#
# Parâmetros (ao rodar o arquivo) ou variáveis de ambiente (ao usar irm | iex):
#   -DownloadUrl / MOLOSK_DOWNLOAD_URL  endereço com manifest.json e os arquivos
#   -InstallDir  / MOLOSK_INSTALL_DIR   pasta de destino
#   -NoPath      / MOLOSK_NO_PATH=1     não mexe no PATH do usuário
[CmdletBinding()]
param(
    [string]$DownloadUrl = $env:MOLOSK_DOWNLOAD_URL,
    [string]$InstallDir = $env:MOLOSK_INSTALL_DIR,
    [switch]$NoPath
)

# tudo roda num bloco próprio: com `irm | iex`, as preferências abaixo não ficam na sessão de quem chamou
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
# Este arquivo é UTF-8 sem BOM (com BOM, o `irm | iex` não consegue ler o bloco param). O Windows PowerShell 5.1,
# ao rodar o arquivo salvo em disco, lê como ANSI e embaralha os acentos: nesse caso as mensagens saem em inglês.
if ('ã'.Length -ne 1) { $lang = 'en' }
function Say([string]$pt, [string]$en, [string]$es) {
    $text = switch ($lang) { 'pt' { $pt } 'es' { $es } default { $en } }
    Write-Host "molosk: $text"
}
function Fail([string]$pt, [string]$en, [string]$es) {
    $text = switch ($lang) { 'pt' { $pt } 'es' { $es } default { $en } }
    throw "molosk: $text"
}

# o Windows PowerShell 5.1 pode vir sem TLS 1.2 ligado
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

# o binário é x86_64; no Windows em ARM64 ele roda pela emulação do sistema
$platform = 'windows-x86_64'
if (-not [Environment]::Is64BitOperatingSystem) {
    Fail 'não há binário para Windows de 32 bits.' 'there is no binary for 32-bit Windows.' 'no hay binario para Windows de 32 bits.'
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("molosk-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    try {
        $manifest = (Invoke-WebRequest -UseBasicParsing -Uri "$DownloadUrl/manifest.json").Content | ConvertFrom-Json
    } catch {
        Fail "não consegui baixar $DownloadUrl/manifest.json ($($_.Exception.Message))" "could not download $DownloadUrl/manifest.json ($($_.Exception.Message))" "no se pudo descargar $DownloadUrl/manifest.json ($($_.Exception.Message))"
    }
    $entry = $null
    if ($manifest.PSObject.Properties['files'] -and $manifest.files.PSObject.Properties[$platform]) { $entry = $manifest.files.$platform }
    if (-not $entry) {
        Fail "ainda não há binário publicado para $platform. Alternativas: compilar com cargo (README do scanner) ou usar a imagem Docker." "no binary has been published for $platform yet. Alternatives: build with cargo (scanner README) or use the Docker image." "todavía no hay binario publicado para $platform. Alternativas: compilar con cargo (README del scanner) o usar la imagen Docker."
    }
    $file = [string]$entry.file
    $want = ([string]$entry.sha256).ToLowerInvariant()
    if ($file -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*\.zip$' -or $file.Contains('..')) {
        Fail 'manifest inválido: nome de arquivo estranho.' 'invalid manifest: unexpected file name.' 'manifest inválido: nombre de archivo extraño.'
    }
    if ($want -notmatch '^[0-9a-f]{64}$') {
        Fail "manifest inválido: sem SHA-256 para $file." "invalid manifest: no SHA-256 for $file." "manifest inválido: sin SHA-256 para $file."
    }

    $version = [string]$manifest.version
    Say "baixando o Molosk Scanner v$version para $platform..." "downloading Molosk Scanner v$version for $platform..." "descargando Molosk Scanner v$version para $platform..."
    $archive = Join-Path $tmp $file
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$DownloadUrl/$file" -OutFile $archive
    } catch {
        Fail "não consegui baixar $DownloadUrl/$file ($($_.Exception.Message))" "could not download $DownloadUrl/$file ($($_.Exception.Message))" "no se pudo descargar $DownloadUrl/$file ($($_.Exception.Message))"
    }
    $got = (Get-FileHash -Algorithm SHA256 -Path $archive).Hash.ToLowerInvariant()
    if ($got -ne $want) {
        Fail "o SHA-256 não confere: esperado $want, veio $got. Nada foi instalado." "SHA-256 mismatch: expected $want, got $got. Nothing was installed." "el SHA-256 no coincide: esperado $want, recibido $got. No se instaló nada."
    }

    $unpacked = Join-Path $tmp 'unpacked'
    Expand-Archive -Path $archive -DestinationPath $unpacked -Force
    $exe = Get-ChildItem -Path $unpacked -Recurse -Filter 'molosk.exe' | Select-Object -First 1
    if (-not $exe) {
        Fail 'o arquivo baixado não tem o molosk.exe.' 'the downloaded archive has no molosk.exe.' 'el archivo descargado no tiene molosk.exe.'
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $target = Join-Path $InstallDir 'molosk.exe'
    Copy-Item -Path $exe.FullName -Destination $target -Force
    $shown = try { (& $target --version) 2>$null } catch { "molosk $version" }
    Say "instalado em $target ($shown)" "installed at $target ($shown)" "instalado en $target ($shown)"

    $full = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
    $inPath = { param($value) @($value -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ieq $full) }).Count -gt 0 }
    if ($NoPath) {
        Say "o PATH não foi alterado. Rode com o caminho completo ou acrescente $full ao PATH." "PATH was not changed. Run it with the full path or add $full to PATH." "el PATH no se modificó. Ejecute con la ruta completa o agregue $full al PATH."
    } else {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        if (-not (& $inPath $userPath)) {
            $newPath = if ($userPath) { $userPath.TrimEnd(';') + ';' + $full } else { $full }
            [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
            Say "a pasta $full entrou no PATH do usuário. Abra um terminal novo para usar o comando molosk." "$full was added to the user PATH. Open a new terminal to use the molosk command." "la carpeta $full se agregó al PATH del usuario. Abra una terminal nueva para usar el comando molosk."
        }
        if (-not (& $inPath $env:Path)) { $env:Path = $env:Path.TrimEnd(';') + ';' + $full }
    }
} finally {
    Remove-Item -Recurse -Force -Path $tmp -ErrorAction SilentlyContinue
}
} $DownloadUrl $InstallDir $NoPath.IsPresent
