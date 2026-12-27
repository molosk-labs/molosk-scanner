[← README](../README.md)

# Configuration

## `molosk.toml`

`molosk init` creates the commented file in the project. Fields:

```toml
server = "https://molosk.example.com"      # dashboard this project reports to: a check, not a destination (see below)
project = "my-project"                      # name on the dashboard; default: the folder name
lang = "en"                                 # output language: en (default), pt-BR, es, de, fr or zh-CN

exclude = ["legacy/**", "**/*.generated.cs"]

# internal libraries: never looked up outside the machine. Accepts * and ?.
# optional stack prefix: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = ["@my-company/*", "nuget:MyCompany.*"]

[gate]
fail_on = "critical"       # blocker, critical, major or minor
fail_on_rating = "D"       # A to E
```

Command-line options take priority over the file. The file does not accept a token.

## Dashboard access

The token and the address it is sent to are chosen only by whoever runs the command. The scanned project may be somebody else's repository, so its `molosk.toml` **cannot redirect a token**:

| Token comes from | Address given by `--server` or `MOLOSK_SERVER` | No address given |
| --- | --- | --- |
| `--token` or `MOLOSK_TOKEN` | Sent to that address. | Sent to the address of `molosk login`, when there is one; otherwise to `https://app.molosk.com`. |
| `molosk login` (stored) | Sent only if it is the address of that login; otherwise refused. | Sent to the address of that login. |

- Precedence: flag, then environment variable, then what `molosk login` stored, then the default. `molosk.toml` is not in the list.
- The `server` key of `molosk.toml` is a check: when no address is given by flag or environment and the file names a different dashboard than the one above, the upload is **refused** (exit code 2) before anything is sent, with a message saying how to authorize it: `molosk login --server URL`, or `--server URL`/`MOLOSK_SERVER` together with a token for that server.
- `https://` only. `http://` is accepted just for the machine itself (`localhost`, `127.0.0.1`, `[::1]`), in `scan` and in `login`; addresses with a user (`user@host`), a query, or a fragment are refused.
- A request that carries the token never follows a redirect: the answer is reported as an error naming the new address.
- In CI, set both `MOLOSK_SERVER` and `MOLOSK_TOKEN`, as the generated workflows do.

`molosk login --server URL` asks for the token without echo. It also reads it from the standard input (`molosk login --server URL < token.txt`) or from `MOLOSK_TOKEN`. Avoid `--token`: the value stays in the shell history and shows in the process list.

`molosk login` validates the token at `GET /api/v1/whoami` and writes `config.toml` to:

- Linux: `$XDG_CONFIG_HOME/molosk` or `~/.config/molosk` (mode 600, also when the file already existed)
- macOS: `~/Library/Application Support/molosk` (mode 600)
- Windows: `%APPDATA%\molosk`

`MOLOSK_CONFIG_DIR` changes the folder. In CI, prefer the `MOLOSK_SERVER` and `MOLOSK_TOKEN` variables.

## Environment variables

| Variable | Use |
| --- | --- |
| `MOLOSK_SERVER`, `MOLOSK_TOKEN` | Dashboard and token for `--upload` and `login`. |
| `MOLOSK_CONFIG_DIR` | User configuration folder. |
| `MOLOSK_LANG` | Output language: `en` (default), `pt-BR`, `es`, `de`, `fr`, or `zh-CN`. Only `--lang` takes priority over it. |
| `MOLOSK_OSV_URL` | Address of an OSV mirror (default `https://api.osv.dev`). |
| `NO_COLOR` | Turns colors off. `FORCE_COLOR` turns them on even outside a terminal. |
| `MOLOSK_TIMING` | With `1`, prints the time spent per rule at the end (diagnostics). |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy for network calls. |
