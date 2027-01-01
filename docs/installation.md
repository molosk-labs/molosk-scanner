[← README](../README.md)

# Installation

## One-line installers

Linux (x86_64 and ARM64):

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

Both scripts ([`install.sh`](../install.sh) and [`install.ps1`](../install.ps1)) read `manifest.json` from the download address, download the archive for the platform, **check its SHA-256**, and only then install. Neither asks for `sudo` or administrator rights. If the hash does not match, or no binary has been published for the platform, the script stops with a message and installs nothing. The download only travels over `https://`, redirects included: a redirect to anything else is refused, and so is a download address that is not `https://` (plain `http://` is accepted only for `localhost`, which is how the installers are tested). `install.sh` is a single function called on its last line, so a download of the script that is cut short runs nothing.

| Platform | Prebuilt binary |
| --- | --- |
| Linux x86_64 | Yes, static (musl) |
| Linux ARM64 | Yes, static (musl) |
| Windows x86_64 | Yes |
| macOS (Intel and Apple Silicon) | Not published yet. Use Docker or build from source. |

| | `install.sh` | `install.ps1` |
| --- | --- | --- |
| Default destination | `/usr/local/bin` when it is writable (container, CI as root); otherwise `~/.local/bin` | `%LOCALAPPDATA%\Molosk\bin` |
| Change the destination | `MOLOSK_INSTALL_DIR` | `-InstallDir` or `MOLOSK_INSTALL_DIR` |
| PATH | Left untouched; warns when the folder is not on the PATH | Adds the folder to the user PATH (`-NoPath` or `MOLOSK_NO_PATH=1` to leave it untouched) |
| Change the source (`https://`) | `MOLOSK_DOWNLOAD_URL` | `-DownloadUrl` or `MOLOSK_DOWNLOAD_URL` |
| Message language | English, or the one in `MOLOSK_LANG` | English, or the one in `MOLOSK_LANG` |
| Requires | `curl` or `wget`; `sha256sum`, `shasum`, or `openssl`; `tar` | Windows PowerShell 5.1 or PowerShell 7 |

## Docker

### Prerequisites

- Docker Desktop or Docker Engine with Docker Compose
- Git
- Nothing else: the image is public at `ghcr.io/molosk-labs/molosk-scanner`, no sign-in required. It starts at version 0.7.1.

No ports are opened: the scanner is a one-shot command, not a service.

### Windows PowerShell

```powershell
git clone https://github.com/molosk-labs/molosk-scanner.git
Set-Location molosk-scanner

$env:MOLOSK_SCAN_PATH = 'C:\path\to\your\project'

docker compose -f compose.yaml -f compose.ghcr.yaml config
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

### Linux and macOS

```bash
git clone https://github.com/molosk-labs/molosk-scanner.git
cd molosk-scanner

export MOLOSK_SCAN_PATH=/path/to/your/project

docker compose -f compose.yaml -f compose.ghcr.yaml config
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

This pulls the prebuilt image, published for `linux/amd64` and `linux/arm64`, and scans the folder in `MOLOSK_SCAN_PATH`. Without that variable, it scans the checkout itself.

To pin a released version, set `MOLOSK_IMAGE_TAG` before running Compose. `MOLOSK_IMAGE` changes the image repository:

```powershell
$env:MOLOSK_IMAGE_TAG = '0.7.1'
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

To build the image from the checked-out source instead, use:

```bash
docker compose build
docker compose run --rm scanner
```

Anything after the service name replaces the default `scan .` command:

```bash
docker compose run --rm scanner scan . --offline --fail-on critical
docker compose run --rm scanner rules
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `MOLOSK_SCAN_PATH` | `.` | Host folder mounted at `/src` and scanned. |
| `MOLOSK_MOUNT_MODE` | `ro` | Set to `rw` to let the scanner write reports, banners, or the README block into the folder. |
| `MOLOSK_USER` | `10001:10001` | User the container runs as. With `rw` on Linux, use your own `uid:gid`. |
| `MOLOSK_IMAGE`, `MOLOSK_IMAGE_TAG` | `ghcr.io/molosk-labs/molosk-scanner`, `latest` | Published image used with `compose.ghcr.yaml`. |
| `MOLOSK_LOCAL_IMAGE`, `MOLOSK_VERSION` | `molosk-scanner`, `dev` | Name and tag of the locally built image. `MOLOSK_VERSION` is also written into the binary. |
| `MOLOSK_LANG` | `en` | Output language: `en`, `pt-BR`, `es`, `de`, `fr`, or `zh-CN`. |
| `MOLOSK_SERVER`, `MOLOSK_TOKEN` | unset | Dashboard address and token. Only used with `--upload`. |

The container runs as a non-root user, with a read-only root filesystem, no added capabilities, and the scanned folder mounted read-only unless you change it.

> [!NOTE]
> Inside the container the scanned folder is always `/src`, so the default project name is `src`. Set the name with `--project my-app` or with `project = "my-app"` in `molosk.toml`.

### Without Compose

```bash
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner:0.7.1 scan . --project my-app
```

- To let the scanner write into the mounted folder on Linux, add `--user "$(id -u):$(id -g)"`.
- To upload metrics to the dashboard, add `-e MOLOSK_SERVER -e MOLOSK_TOKEN` and `--upload`. With no value on the command line, Docker passes the variables from your environment.

## Build from source

Stable Rust 1.85 or newer is all you need. No OpenSSL and no C compiler.

```sh
git clone https://github.com/molosk-labs/molosk-scanner.git
cd molosk-scanner
cargo build --release
# the binary is target/release/molosk (molosk.exe on Windows)
```

For a static Linux binary:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Network calls use `rustls`, with a cryptography provider chosen at build time:

| Feature | What it is | When to use it |
| --- | --- | --- |
| `tls-rustcrypto` (default) | Pure Rust (RustCrypto). Builds for any target without a C compiler. | Simple builds and cross-compilation. |
| `tls-ring` | The `ring` provider, the most widely used and audited in the ecosystem. Needs a C compiler. | When company policy requires an audited provider. |

```sh
cargo build --release --no-default-features --features tls-ring
```

The RustCrypto provider for `rustls` has not been independently audited yet. The network is only used to query OSV and, with `--upload`, to talk to your dashboard. With `--offline` no network code runs.

## The download address

`MOLOSK_DOWNLOAD_URL` (default `https://app.molosk.com/download`) is a folder with `manifest.json` and the archives, published by the dashboard. Manifest format (`molosk.download/1`):

```json
{
  "schema": "molosk.download/1",
  "version": "0.7.1",
  "files": {
    "linux-x86_64": { "file": "molosk-v0.7.1-x86_64-unknown-linux-musl.tar.gz", "sha256": "…", "size": 3141592 },
    "windows-x86_64": { "file": "molosk-v0.7.1-x86_64-pc-windows-gnu.zip", "sha256": "…", "size": 2718281 }
  },
  "docker": { "image": "ghcr.io/molosk-labs/molosk-scanner", "tag": "0.7.1", "published": true }
}
```

Keys of `files`: `linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64`, `windows-x86_64`. A platform with no entry is a platform with no published binary. The `.tar.gz` and `.zip` archives hold a folder with `molosk` (or `molosk.exe`), the README, and the license. The sizes and hashes above are placeholders.

`install.ps1` is UTF-8 **without a BOM**: with a BOM, `irm | iex` cannot read the `param` block. Whoever serves the file must send `Content-Type: text/plain; charset=utf-8`. Run as a file saved on disk in Windows PowerShell 5.1, which reads BOM-less files as ANSI, it prints its messages in English instead of garbled accents.
