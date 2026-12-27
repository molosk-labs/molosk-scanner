<div align="center">
  <img src="docs/assets/logo.svg" alt="Logo do Molosk Scanner" width="112" />
  <h1>Molosk Scanner</h1>
  <p><strong>O cão de guarda das suas bibliotecas</strong></p>
  <p>Análise local de qualidade do código, comportamento suspeito, segredos esquecidos e dependências. O seu código-fonte nunca sai da máquina.</p>

  <p>
    <a href="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml"><img alt="Build e release" src="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml/badge.svg?branch=main"></a>
    <img alt="Rust" src="https://img.shields.io/badge/Rust-1.85%2B-B7410E?logo=rust&logoColor=white">
    <img alt="Plataformas" src="https://img.shields.io/badge/Bin%C3%A1rios-Linux_x86__64_%7C_Linux_ARM64_%7C_Windows_x86__64-0F172A">
    <img alt="Docker" src="https://img.shields.io/badge/Docker-linux%2Famd64_%7C_linux%2Farm64-2496ED?logo=docker&logoColor=white">
    <img alt="Regras" src="https://img.shields.io/badge/Regras-84-5ED6FF">
    <img alt="Saída" src="https://img.shields.io/badge/Sa%C3%ADda-text_%7C_JSON_%7C_SARIF_%7C_HTML-7C3AED">
    <img alt="Idiomas" src="https://img.shields.io/badge/Idioma_do_CLI-en_%7C_pt--BR_%7C_es-2E9E5B">
  </p>

  <p><a href="README.md">English</a> · <strong>Português (Brasil)</strong></p>
</div>

## Molosk Scanner em ação

Um comando analisa uma pasta e mostra as notas, os achados com `arquivo:linha`, as dependências com as vulnerabilidades conhecidas e um veredito.

<p align="center">
  <img src="docs/assets/scan.svg" alt="Saída real do molosk scan no projeto de exemplo em tests/fixtures/node-suspeito" width="90%" />
</p>

<sub>Saída real do scanner v0.2.1 no projeto de exemplo em <a href="tests/fixtures/node-suspeito"><code>tests/fixtures/node-suspeito</code></a>, um pacote npm inofensivo e defeituoso de propósito. Desenhada a partir da captura do terminal por <a href="tools/term-svg.mjs"><code>tools/term-svg.mjs</code></a>; alguns achados foram omitidos onde está indicado. A captura mostra a saída padrão, em inglês; com <code>--lang pt-BR</code> o mesmo relatório sai em português.</sub>

## Saiba o que o seu código e as bibliotecas dele realmente fazem

`molosk` é um binário único de linha de comando, escrito em Rust, que analisa um projeto **na sua máquina**. Ele faz o papel dos scanners do SonarQube e do Qodana, com um tipo de regra a mais: **suspeita**, as técnicas usadas para esconder código malicioso em pacotes.

O scanner **nunca envia código-fonte**. Duas coisas saem da máquina, e as duas podem ser desligadas: o ecossistema, o nome e a versão de cada dependência vão ao [OSV](https://osv.dev) para a consulta de vulnerabilidades (não com `--offline`, e nunca para as bibliotecas que você marca como privadas), e, só se você pedir, com `--upload`, os resultados da análise vão ao seu painel Molosk: métricas e contagens, o nome do projeto, o endereço do repositório, branch e commit, e a lista de dependências com o caminho do arquivo que declara cada uma. A lista exata está no [modelo de segurança](#modelo-de-segurança).

### Principais recursos

- **Regras de comportamento suspeito** — 43 regras para ofuscação, execução dinâmica, download em tempo de execução, endereços escondidos, coleta de segredos, ganchos de instalação, persistência, evasão, sabotagem e mineração.
- **Regras de qualidade de código** — vulnerabilidades, pontos sensíveis de segurança, bugs e code smells, no vocabulário do SonarQube e do Qodana. 84 regras no total.
- **Quatro notas de A a E** — suspeita, segurança, confiabilidade e manutenibilidade.
- **Dependências de 8 ecossistemas** — npm, PyPI, crates.io, NuGet, Packagist, Go, Maven e RubyGems, com as vulnerabilidades conhecidas consultadas no [OSV](https://osv.dev).
- **Bibliotecas privadas continuam privadas** — as dependências que casam com os seus padrões `private` nunca são consultadas fora da máquina.
- **Portões de qualidade para CI** — `--fail-on` e `--fail-on-rating` transformam o resultado em código de saída.
- **Quatro formatos de relatório** — texto de terminal, JSON (`molosk.report/1`), SARIF 2.1.0 e um relatório HTML em arquivo único.
- **Banners no README** — banners SVG autocontidos com o resultado, mantidos em dia no seu README pelo `molosk readme`.
- **Modo offline** — `--offline` não faz nenhuma chamada de rede.
- **Três idiomas** — inglês por padrão, português do Brasil e espanhol.
- **Um binário estático** — sem runtime, sem OpenSSL, sem precisar de compilador C para compilar.

## Como funciona

```mermaid
flowchart LR
    A[Pasta do projeto] --> B[molosk scan]
    B --> C[Regras de código<br/>84 regras, por linha e por arquivo]
    B --> D[Arquivos de dependências<br/>8 ecossistemas]
    D -. só ecossistema, nome e versão .-> E[(OSV)]
    C --> F[Notas de A a E<br/>e achados]
    D --> F
    E -. vulnerabilidades conhecidas .-> F
    F --> G[texto · JSON · SARIF · HTML]
    F --> H[Banners SVG<br/>e bloco no README]
    F --> I{Portão de qualidade}
    I --> J[Código de saída para CI]
    F -. só com --upload:<br/>métricas, dados do projeto e do git,<br/>lista de dependências .-> K[Painel Molosk]
```

Uma análise tem quatro etapas:

1. **Percorrer** a pasta, respeitando o `.gitignore`, a lista interna de pastas ignoradas e os seus padrões `exclude`.
2. **Analisar o código** com o motor de regras do próprio scanner: regras de linha, regras de arquivo inteiro e regras combinadas, que olham vários sinais no mesmo arquivo.
3. **Ler os arquivos de dependências** e, a não ser que `--offline` esteja ligado, pedir ao OSV as vulnerabilidades conhecidas de cada versão fixada.
4. **Relatar**: notas, métricas, achados, dependências e um veredito, no formato que você escolher. O portão de qualidade decide o código de saída.

As setas cheias ficam na máquina. As setas pontilhadas são as únicas chamadas de rede, e o que trafega em cada uma está listado no [modelo de segurança](#modelo-de-segurança).

## Exemplos de uso

| Caso de uso | O que o Molosk Scanner oferece |
| --- | --- |
| Revisar um pacote de terceiros antes de adotá-lo | Regras de suspeita para ganchos de instalação, ofuscação, endereços escondidos e coleta de segredos. |
| Verificações em pull requests | Portões de qualidade por gravidade ou por nota, um resumo da execução em Markdown e SARIF para o code scanning. |
| Higiene de dependências | Vulnerabilidades conhecidas por dependência, com gravidade e a versão que corrige cada uma. |
| Ambientes isolados da rede ou regulados | Análise com `--offline`, sem chamadas de rede e sem código-fonte saindo da máquina. |
| Situação do projeto num relance | Banners SVG com notas e totais, atualizados no README pela pipeline. |
| Painéis da equipe | Envio opcional dos resultados (métricas, dados do projeto e do git, lista de dependências) a um painel Molosk, nunca o código. |

## Início rápido com Docker

### Pré-requisitos

- Docker Desktop ou Docker Engine com Docker Compose
- Git
- Mais nada: a imagem é pública em `ghcr.io/molosk-labs/molosk-scanner`, sem login.

Nenhuma porta é aberta: o scanner é um comando de execução única, não um serviço.

### Windows PowerShell

```powershell
git clone https://github.com/molosk-labs/molosk-scanner.git
Set-Location molosk-scanner

$env:MOLOSK_SCAN_PATH = 'C:\path\to\your\project'

docker compose -f compose.yaml -f compose.ghcr.yaml config
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

### Linux e macOS

```bash
git clone https://github.com/molosk-labs/molosk-scanner.git
cd molosk-scanner

export MOLOSK_SCAN_PATH=/path/to/your/project

docker compose -f compose.yaml -f compose.ghcr.yaml config
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

Isso baixa a imagem pronta, publicada para `linux/amd64` e `linux/arm64`, e analisa a pasta indicada em `MOLOSK_SCAN_PATH`. Sem essa variável, analisa o próprio checkout.

Para fixar uma versão publicada, defina `MOLOSK_IMAGE_TAG` antes de rodar o Compose. `MOLOSK_IMAGE` troca o repositório da imagem:

```powershell
$env:MOLOSK_IMAGE_TAG = '0.2.1'
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

Para compilar a imagem a partir do código baixado, use:

```bash
docker compose build
docker compose run --rm scanner
```

Tudo o que vem depois do nome do serviço substitui o comando padrão `scan .`:

```bash
docker compose run --rm scanner scan . --offline --fail-on critical
docker compose run --rm scanner rules
```

| Variável | Padrão | Para que serve |
| --- | --- | --- |
| `MOLOSK_SCAN_PATH` | `.` | Pasta do host montada em `/src` e analisada. |
| `MOLOSK_MOUNT_MODE` | `ro` | Use `rw` para o scanner poder gravar relatórios, banners ou o bloco do README na pasta. |
| `MOLOSK_USER` | `10001:10001` | Usuário com que o contêiner roda. Com `rw` no Linux, use o seu `uid:gid`. |
| `MOLOSK_IMAGE`, `MOLOSK_IMAGE_TAG` | `ghcr.io/molosk-labs/molosk-scanner`, `latest` | Imagem publicada, usada com o `compose.ghcr.yaml`. |
| `MOLOSK_LOCAL_IMAGE`, `MOLOSK_VERSION` | `molosk-scanner`, `dev` | Nome e tag da imagem compilada localmente. `MOLOSK_VERSION` também é gravada no binário. |
| `MOLOSK_LANG` | idioma do sistema, depois `en` | Idioma da saída: `en`, `pt-BR` ou `es`. |
| `MOLOSK_SERVER`, `MOLOSK_TOKEN` | sem valor | Endereço do painel e token. Usados só com `--upload`. |

O contêiner roda com um usuário sem root, com o sistema de arquivos raiz somente leitura, sem capacidades adicionais e com a pasta analisada montada somente para leitura, a não ser que você mude isso.

> [!NOTE]
> Dentro do contêiner a pasta analisada é sempre `/src`, então o nome padrão do projeto é `src`. Defina o nome com `--project my-app` ou com `project = "my-app"` no `molosk.toml`.

### Sem o Compose

```bash
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner:0.2.1 scan . --project my-app
```

- Para o scanner gravar na pasta montada no Linux, acrescente `--user "$(id -u):$(id -g)"`.
- Para enviar métricas ao painel, acrescente `-e MOLOSK_SERVER -e MOLOSK_TOKEN` e `--upload`. Sem o valor na linha de comando, o Docker repassa as variáveis do seu ambiente.

### Instalar sem Docker

Linux (x86_64 e ARM64):

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

Os dois scripts ([`install.sh`](install.sh) e [`install.ps1`](install.ps1)) leem o `manifest.json` do endereço de download, baixam o arquivo da plataforma, **conferem o SHA-256** e só então instalam. Nenhum deles pede `sudo` nem direitos de administrador. Se o hash não confere, ou se não há binário publicado para a plataforma, o script para com uma mensagem e não instala nada. O download só trafega por `https://`, inclusive nos redirecionamentos: um redirecionamento para qualquer outra coisa é recusado, e também um endereço de download que não seja `https://` (o `http://` só é aceito para `localhost`, que é como os instaladores são testados). O `install.sh` é uma única função chamada na última linha, então um download do script cortado no meio não executa nada.

| Plataforma | Binário pronto |
| --- | --- |
| Linux x86_64 | Sim, estático (musl) |
| Linux ARM64 | Sim, estático (musl) |
| Windows x86_64 | Sim |
| macOS (Intel e Apple Silicon) | Ainda não publicado. Use o Docker ou compile do código. |

| | `install.sh` | `install.ps1` |
| --- | --- | --- |
| Destino padrão | `/usr/local/bin` se der para gravar nela (contêiner, CI como root); senão `~/.local/bin` | `%LOCALAPPDATA%\Molosk\bin` |
| Trocar o destino | `MOLOSK_INSTALL_DIR` | `-InstallDir` ou `MOLOSK_INSTALL_DIR` |
| PATH | Não mexe; avisa se a pasta não estiver no PATH | Acrescenta a pasta ao PATH do usuário (`-NoPath` ou `MOLOSK_NO_PATH=1` para não mexer) |
| Trocar a origem (`https://`) | `MOLOSK_DOWNLOAD_URL` | `-DownloadUrl` ou `MOLOSK_DOWNLOAD_URL` |
| Idioma das mensagens | `MOLOSK_LANG`, depois a localidade do sistema, depois inglês | `MOLOSK_LANG`, depois a língua de exibição do Windows, depois inglês |
| Precisa de | `curl` ou `wget`; `sha256sum`, `shasum` ou `openssl`; `tar` | Windows PowerShell 5.1 ou PowerShell 7 |

### Compilar do código

Precisa só do Rust estável, 1.85 ou mais novo. Não precisa de OpenSSL nem de compilador C.

```sh
git clone https://github.com/molosk-labs/molosk-scanner.git
cd molosk-scanner
cargo build --release
# o binário fica em target/release/molosk (molosk.exe no Windows)
```

Para um binário estático no Linux:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

As chamadas de rede usam `rustls`, com um provedor de criptografia escolhido na compilação:

| Feature | O que é | Quando usar |
| --- | --- | --- |
| `tls-rustcrypto` (padrão) | 100% Rust (RustCrypto). Compila em qualquer alvo sem compilador C. | Compilação simples e compilação cruzada. |
| `tls-ring` | Provedor `ring`, o mais usado e auditado no ecossistema. Precisa de compilador C. | Quando a política da empresa exigir um provedor auditado. |

```sh
cargo build --release --no-default-features --features tls-ring
```

O provedor RustCrypto para `rustls` ainda não passou por auditoria independente. A rede só é usada para consultar o OSV e, com `--upload`, para falar com o seu painel. Com `--offline` nenhum código de rede é executado.

## Referência de comandos

```sh
molosk scan                      # analisa a pasta atual
molosk scan path/to/project      # analisa outra pasta
molosk scan --offline            # sem nenhuma chamada de rede
molosk scan --format html -o report.html
molosk scan --fail-on critical   # para CI: código de saída 1 se houver achado crítico ou pior
```

### Comandos

| Comando | Para que serve |
| --- | --- |
| `molosk scan [PATH]` | Analisa uma pasta: código, comportamento suspeito e dependências. |
| `molosk rules` | Lista as 84 regras, com tipo, gravidade e explicação. `--format json` mostra o mesmo catálogo em JSON. |
| `molosk init [PATH]` | Cria um `molosk.toml` comentado. `--force` sobrescreve um que já exista. |
| `molosk login --server URL` | Pede o token sem eco (ou lê da entrada padrão ou de `MOLOSK_TOKEN`), valida e guarda o acesso ao painel na pasta de configuração do usuário. `--token TOKEN` continua funcionando, com um aviso: um argumento fica no histórico do shell e aparece na lista de processos. |
| `molosk logout` | Remove o acesso guardado. |
| `molosk banner --from report.json` | Grava os banners SVG a partir de um relatório JSON da análise, sem analisar de novo. |
| `molosk readme [PATH]` | Põe ou atualiza os banners no README, entre os marcadores do Molosk. |
| `molosk version` | Mostra a versão, o sistema e a arquitetura. |

### Opções do `scan`

| Opção | O que faz |
| --- | --- |
| `--format text\|json\|sarif\|html` | Formato do relatório. Padrão: `text`. |
| `-o, --output FILE` | Grava o relatório no arquivo em vez de mostrar na tela. |
| `--fail-on SEVERITY` | Falha se houver achado com esta gravidade ou pior: `blocker`, `critical`, `major`, `minor`. |
| `--fail-on-rating RATING` | Falha se alguma das quatro notas for esta ou pior: `A` a `E`. Por exemplo, `D` reprova com D ou E. |
| `--offline` | Não faz nenhuma chamada de rede: sem consulta de vulnerabilidades (que envia nomes e versões das dependências ao OSV) e sem envio. Não combina com `--upload`. |
| `--upload` | Envia os resultados ao painel Molosk: métricas, nome do projeto, endereço do repositório, branch, commit e a lista de dependências com o caminho de cada manifesto. Nunca o código. |
| `--with-locations` | Com `--upload`: inclui regra, arquivo e linha de cada achado. Nunca o trecho. |
| `--server URL` | Endereço do painel. Também: `MOLOSK_SERVER`, `molosk login`; padrão `https://app.molosk.com`. O `molosk.toml` do projeto não pode escolhê-lo (veja [Acesso ao painel](#acesso-ao-painel)). |
| `--token TOKEN` | Token do scanner. Também: `MOLOSK_TOKEN`, `molosk login`. |
| `--project NAME` | Nome do projeto. Padrão: `molosk.toml` ou o nome da pasta. |
| `--exclude GLOB` | Tira arquivos da análise, estilo `.gitignore`. Pode repetir. |
| `--no-deps` | Não lê os arquivos de dependências. |
| `--no-code` | Não analisa o código, só as dependências. |
| `--no-color` | Desliga as cores do relatório de texto. A variável `NO_COLOR` faz o mesmo. |
| `--banner MODELS` | Grava banners SVG do resultado: modelos separados por vírgula, ou `all`. Veja [Banners no README](#banners-no-readme). |
| `--banner-dir DIR` | Pasta dos banners. Padrão: `.molosk/banners` dentro da pasta analisada. |
| `--banner-theme THEME` | `dark` (padrão), `light` ou `both`. |
| `--banner-no-date` | Não põe a data da análise nos banners. |
| `--summary FILE` | Grava o resumo em Markdown, para o resumo da execução da pipeline. |
| `--lang LANGUAGE` | Idioma da saída: `en`, `pt-BR` ou `es`. Vale para todos os comandos. Veja [Idiomas](#idiomas). |

### Idiomas

A saída sai em inglês (`en`), português do Brasil (`pt-BR`) ou espanhol (`es`). O idioma é escolhido nesta ordem:

1. opção `--lang`, em qualquer comando: `molosk scan --lang pt-BR`, `molosk --lang es rules`;
2. variável de ambiente `MOLOSK_LANG`;
3. chave `lang` do `molosk.toml` (no `scan`, o da pasta analisada; nos outros comandos, o da pasta atual);
4. idioma do sistema: `LC_ALL`, `LC_MESSAGES` e `LANG`; no Windows, sem essas variáveis, a língua de exibição do usuário;
5. inglês.

Variantes regionais são aceitas e caem no idioma correspondente: `pt`, `pt_BR`, `en-US`, `es-ES`, `es_MX.UTF-8`. Um idioma desconhecido em `--lang`, `MOLOSK_LANG` ou `molosk.toml` é erro de uso (código de saída 2). Um idioma de sistema sem tradução (`fr_FR`, `C`) cai para o inglês, sem erro.

Em CI, fixe o idioma (`MOLOSK_LANG=en` ou `--lang`) se algum passo lê o texto da saída. Sem isso, vale o idioma da máquina.

> [!IMPORTANT]
> Até a v0.2.1 o último recurso era `pt-BR`. Para manter a saída em português onde nenhum idioma está configurado e o sistema não está em português, defina `MOLOSK_LANG=pt-BR` ou `lang = "pt-BR"` no `molosk.toml`.

O que muda com o idioma: a ajuda, as mensagens de progresso, de erro e de aviso, os relatórios `text` e `html` (inclusive o atributo `lang` da página), os textos do SARIF (`message.text`, descrições e `tags` das regras), o `molosk rules`, o modelo criado pelo `molosk init`, os textos dos banners e os rótulos de tipo, gravidade e nota. Números seguem o idioma (`1,234.5` em en; `1.234,5` em pt-BR e es).

O que **não** muda: códigos de saída, ids de regra, nomes de campos e valores enumerados (`suspeita`, `vuln`, `blocker`, `CRITICAL`, `prod`...), o esquema `molosk.report/1` e o envio `molosk.scan/1`, que é idêntico em qualquer idioma.

Alguns textos gerados pelo analisador de argumentos (clap) ficam em inglês em qualquer idioma: os erros de argumento inválido, os marcadores `[OPTIONS]`/`<COMMAND>` da linha de uso e os sufixos `[default: ...]`, `[possible values: ...]` e `[env: ...]` da ajuda. Mensagens que vêm de fora (erros do sistema operacional, respostas do painel, resumos de vulnerabilidades do OSV) aparecem como chegaram.

### Quais arquivos entram na análise

- O `.gitignore` do projeto é respeitado.
- Estas pastas nunca entram: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `out`, `.venv`, `venv`, `__pycache__`, `coverage`, `.next`, `.nuxt`, `.gradle`, `.idea`, `.vs` e outras pastas de cache. `bin/`, `obj/` e `packages/` saem quando há um projeto .NET ao lado.
- Linguagens analisadas: JavaScript e TypeScript, Python, Rust, C#, shell, batch, PowerShell e arquivos MSBuild (`.targets`, `.props`), além dos ganchos de instalação do `package.json`.
- Arquivos de código com mais de 3 MB ficam de fora e são contados como fora da análise.
- Executáveis e bibliotecas nativas prontos dentro do projeto disparam a regra S068.
- Em pastas de teste, exemplo, documentação, CI e scripts (`tests/`, `examples/`, `docs/`, `scripts/`, `.github/`...), as suspeitas pesam um nível a menos, e os bugs, pontos sensíveis e code smells não são avaliados.

### Códigos de saída

| Código | Significado |
| --- | --- |
| 0 | Análise concluída. Portões de qualidade aprovados ou não configurados. |
| 1 | Portão de qualidade reprovado (`--fail-on`, `--fail-on-rating` ou `[gate]` do `molosk.toml`). No `molosk readme --check`: o README precisa mudar. |
| 2 | Erro de uso ou de configuração: argumento inválido, `molosk.toml` inválido, idioma desconhecido, `--upload` sem servidor ou token. |
| 3 | Falha na análise: pasta não encontrada, erro ao gravar o relatório. |
| 4 | Falha no envio ao painel ou na validação do token. O relatório local sai mesmo assim. |

Se o portão reprova e o envio também falha, o código é 1. Falha na consulta ao OSV não muda o código de saída: o relatório avisa que as vulnerabilidades não foram consultadas.

## Formatos de saída

### `text`

O relatório de terminal, no [idioma](#idiomas) escolhido: notas de A a E, métricas, achados agrupados por tipo com `arquivo:linha`, a tabela de dependências e o veredito. Sai colorido quando a saída é um terminal.

### `json`

Esquema `molosk.report/1`. É estável: campos novos podem aparecer, os existentes não mudam de nome nem de tipo.

| Campo | Conteúdo |
| --- | --- |
| `schema` | `"molosk.report/1"` |
| `project` | `{ name, repoUrl, branch, commit }` (os três últimos vêm da pasta `.git`, quando existe) |
| `root` | Pasta analisada |
| `scanner` | `{ version, os, arch }` |
| `scannedAt`, `durationMs` | Data em UTC (ISO 8601) e duração |
| `codeAnalyzed`, `depsAnalyzed` | `false` com `--no-code` / `--no-deps` |
| `ratings` | `{ suspicion, security, reliability, maintainability }`, cada um de `"A"` a `"E"` |
| `metrics` | `files`, `lines`, `codeLines`, `functions`, `complexity`, `complexityPerFunction`, `duplication` (0 a 100), `languages`, `filesSeen`, `minified`, `binaries`, `skipped`, `debtMinutes`, `debtRatio` |
| `counts` | `{ byType: { bug, vuln, hotspot, smell, suspeita }, bySeverity: { blocker, critical, major, minor, info } }` |
| `rules` | `[ { id, type, severity, count, files } ]`: ocorrências e arquivos afetados por regra |
| `findings` | `[ { rule, type, severity, title, group, file, line, snippet, detail?, install?, test? } ]` |
| `capabilities` | O que o código consegue fazer (rede, comandos do sistema...) |
| `installFiles` | Arquivos que rodam na instalação ou no build |
| `verdict`, `note` | Resumo em texto |
| `manifests` | `[ { path, count, lock, error } ]`: arquivos de dependências lidos |
| `dependencies` | `[ { eco, name, version, declared, scope, direct, manifest, locked, local, private, checked, vulns } ]` |
| `dependencies[].vulns` | `[ { id, cve, summary, severity, cvss, fixed, url } ]`; `severity` é `CRITICAL`, `HIGH`, `MODERATE`, `LOW` ou `UNKNOWN` |
| `vulnerabilities` | `{ checked, reason, source, queried, total, depsAffected, bySeverity, truncated }` |
| `gate` | `{ failed, reasons }`: resultado de `--fail-on` e `--fail-on-rating` |

`snippet` existe só nos relatórios locais. Nas regras de segredo (V001 e V002) o valor é trocado por `…[oculto]` (`…[hidden]` em inglês) até no relatório local.

Os campos de texto livre seguem o idioma da saída: `findings[].title`, `findings[].group`, `findings[].detail`, `findings[].snippet` nas regras de arquivo inteiro, `capabilities`, `verdict`, `note`, `manifests[].error`, `vulnerabilities.reason`, `gate.reasons` e os avisos dentro de `dependencies[].declared`. Todo o resto é igual em qualquer idioma: para integrar com outra ferramenta, use esses campos, não o texto. O mesmo vale para `molosk rules --format json`: `id`, `type`, `sev`, `langs` e `scope` são fixos; `label`, `plural`, `about`, `group`, `title` e `why` seguem o idioma.

### `sarif`

SARIF 2.1.0, para o GitHub code scanning e outras ferramentas. Cada achado vira um resultado com regra, nível (`error` para bloqueante e crítica, `warning` para alta, `note` para baixa e informativa), arquivo e linha. Vulnerabilidades conhecidas de dependências entram como a regra `D001`, apontando para o arquivo de dependências. O SARIF não leva trechos de código. As mensagens, as descrições e as `tags` das regras seguem o idioma; `ruleId`, `level`, `partialFingerprints` e as propriedades `molosk/type` e `molosk/severity` não.

### `html`

Um arquivo único, sem recursos externos, com o mesmo conteúdo do relatório de texto e um filtro por tipo de achado.

## Banners no README

O scanner desenha banners SVG com o resultado da análise e mantém um bloco com eles no README do projeto. Tudo é feito **na máquina ou no runner onde a análise rodou**. Os banners levam só números agregados, o nome do projeto, a data e a versão do scanner. Nenhum nome de arquivo, nome de biblioteca ou trecho de código entra neles.

```sh
molosk scan --banner summary,vulns     # grava .molosk/banners/molosk-summary.svg e molosk-vulns.svg
molosk readme                          # cria ou atualiza o bloco no README.md
```

Os exemplos abaixo foram desenhados pelo scanner v0.2.1 para o projeto de exemplo em [`tests/fixtures/node-suspeito`](tests/fixtures/node-suspeito), com `--banner all --banner-theme both`. Eles acompanham o seu tema do GitHub.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-hero-light.svg">
    <img src="docs/assets/banners/molosk-hero.svg" alt="banner hero: nome do projeto, as quatro notas e os totais" width="100%">
  </picture>
</p>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-summary-light.svg">
    <img src="docs/assets/banners/molosk-summary.svg" alt="banner summary: notas, vulnerabilidades, bibliotecas e achados no código" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-grade-light.svg"><img src="docs/assets/banners/molosk-grade.svg" alt="selo da nota geral"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-ratings-light.svg"><img src="docs/assets/banners/molosk-ratings.svg" alt="selo das notas"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-vulns-light.svg"><img src="docs/assets/banners/molosk-vulns.svg" alt="selo de vulnerabilidades"></picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-libs-light.svg"><img src="docs/assets/banners/molosk-libs.svg" alt="cartão de bibliotecas" width="40%"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-code-light.svg"><img src="docs/assets/banners/molosk-code.svg" alt="cartão de análise de código" width="40%"></picture>
</p>

### Modelos

Os nomes são estáveis: entram na linha de comando e no nome do arquivo, `molosk-<model>.svg`. `molosk banner --list` mostra a lista.

| Modelo | O que mostra | Tamanho |
| --- | --- | --- |
| `hero` | Faixa larga para o topo do README: o cão, o nome do projeto, as quatro notas e os totais de vulnerabilidades, bibliotecas e achados. | 1200×300 |
| `summary` | Cartão resumo: as quatro notas com os achados de cada uma, vulnerabilidades por gravidade, bibliotecas (diretas e transitivas) e achados no código. | 880×270 |
| `grade` | Selo compacto com a nota geral, que é a pior das quatro notas (A a E). | altura 34 |
| `ratings` | Selo compacto com as quatro notas: suspeita, segurança, confiabilidade e manutenibilidade. | altura 34 |
| `vulns` | Selo compacto com as vulnerabilidades conhecidas das bibliotecas: críticas, altas, médias e baixas. | altura 34 |
| `libs` | Cartão de bibliotecas: total, com vulnerabilidade, sem falha conhecida, não consultadas, diretas, transitivas e privadas. | 432×244 |
| `code` | Cartão de análise de código: achados por gravidade, as quatro notas, linhas de código e duplicação. | 432×244 |

- Só entra o que o scanner mede. A nota de reputação de 0 a 100 é calculada pela plataforma Molosk depois de um envio e **não** aparece nos banners.
- Sem consulta ao OSV (`--offline`), as vulnerabilidades aparecem como "não consultadas", nunca como zero. Com `--no-code` ou `--no-deps`, a parte que não foi analisada aparece como não analisada.
- **Tema.** `--banner-theme dark` (padrão) grava `molosk-<model>.svg`; `light` grava `molosk-<model>-light.svg`; `both` grava os dois, e o bloco do README usa `<picture>` para o GitHub mostrar o que combina com o tema de quem lê.
- **Idioma.** Os textos seguem `--lang`.
- **Arquivos.** SVG autocontido: sem fonte externa, sem script, sem CSS externo, sem `foreignObject`. Aparece como imagem no GitHub e no Azure Repos. Um arquivo com o mesmo conteúdo não é regravado.
- **Data.** A data da análise (dia, em UTC) aparece no `hero` e no `summary`. Com ela, o arquivo muda uma vez por dia mesmo sem mudança no resultado; `--banner-no-date` tira a data, e o mesmo resultado dá sempre o mesmo arquivo.

`molosk banner --from molosk.json` desenha os mesmos banners a partir de um relatório `molosk scan --format json` já gravado, sem analisar de novo (`--model`, `--dir`, `--theme`, `--no-date`, `--summary`).

### O bloco no README

`molosk readme [PATH]` escreve os banners entre dois marcadores:

```html
<!-- molosk:start -->
<!-- Bloco gerado pelo Molosk Scanner (molosk readme). Não edite à mão: ele é reescrito a cada execução. -->
<p align="center"><img src=".molosk/banners/molosk-summary.svg" alt="Molosk: resumo da análise"></p>
<!-- molosk:end -->
```

- Sem os marcadores, o bloco é criado logo depois do título do README, ou no começo, se não houver título. Sem README, ele é criado. Para escolher o lugar, ponha os dois marcadores onde quiser: daí em diante só o que está entre eles muda.
- **O resto do arquivo não é tocado**, e as quebras de linha (LF ou CRLF) são mantidas.
- **Idempotente:** se o bloco já está certo, o arquivo não é regravado.
- Marcadores incompletos ou repetidos são erro (código de saída 2); o scanner não adivinha.

| Opção | O que faz |
| --- | --- |
| `--file FILE` | README a alterar, a partir da pasta do projeto. Padrão: `README.md`. |
| `--dir DIR` | Pasta dos banners, a partir da pasta do projeto. Padrão: `.molosk/banners`. Precisa ficar dentro do projeto. |
| `--model MODELS` | Quais mostrar. Padrão: todos os que estão na pasta. |
| `--link URL` | Endereço aberto ao clicar num banner, por exemplo o projeto no painel. |
| `--check` | Não grava: sai com código 1 se o README precisar mudar. |

Os modelos largos (`hero`, `summary`) ficam um por linha; os selos, lado a lado; os cartões (`libs`, `code`), em duas colunas.

### Resumo da pipeline

`--summary FILE` grava um resumo em Markdown com notas, achados por gravidade, bibliotecas e vulnerabilidades. Ele é feito para o resumo da execução: `$GITHUB_STEP_SUMMARY` no GitHub Actions e `##vso[task.uploadsummary]` no Azure Pipelines. Os SVGs não servem para isso, porque o resumo da execução não mostra imagens do repositório.

## Exemplos de CI

O painel Molosk monta estes arquivos a partir de um formulário (plataformas, envio ao painel, portões, banners, nome do segredo) na página de instalação. Os exemplos abaixo fixam `MOLOSK_LANG: pt-BR`, para o scanner rodar em português; sem isso, o padrão é o inglês. Troque por `es` para espanhol.

### GitHub Actions

```yaml
name: Molosk
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  molosk:
    runs-on: ubuntu-latest
    permissions:
      contents: write          # só para gravar os banners e o README; sem banners, use read
    env:
      MOLOSK_LANG: pt-BR
    steps:
      - uses: actions/checkout@v4
      - name: Instalar o Molosk Scanner
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: Analisar
        run: molosk scan . --fail-on critical --banner summary,vulns --summary molosk-summary.md
      - name: Resumo da execução
        if: ${{ !cancelled() }}
        run: cat molosk-summary.md >> "$GITHUB_STEP_SUMMARY"
      - name: Atualizar os banners no README
        # só na branch principal: nunca em pull request (o de um fork não tem permissão de escrita)
        if: ${{ !cancelled() && github.event_name == 'push' && github.ref == 'refs/heads/main' }}
        run: |
          molosk readme .
          git add README.md .molosk/banners
          if git diff --cached --quiet; then echo "Banners sem mudança."; exit 0; fi
          git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" commit -m "docs(readme): atualiza banners do Molosk [skip ci]"
          git push
      # opcional: resultados no painel Molosk (métricas, dados do projeto e do git, lista de dependências; nunca o código)
      - name: Enviar métricas ao painel
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

O commit dos banners leva `[skip ci]` e é feito com o token da própria execução, que não dispara outra pipeline, então não há laço. Para o SARIF no code scanning, acrescente `--format sarif --output molosk.sarif`, a permissão `security-events: write` e o passo `github/codeql-action/upload-sarif@v3`.

### Azure DevOps

```yaml
trigger:
  branches:
    include:
      - main

pr:
  branches:
    include:
      - main

pool:
  vmImage: ubuntu-latest

variables:
  MOLOSK_LANG: pt-BR

steps:
  - checkout: self

  - script: |
      curl -fsSL https://app.molosk.com/install.sh | MOLOSK_INSTALL_DIR="$(Agent.TempDirectory)/molosk" sh
      echo "##vso[task.prependpath]$(Agent.TempDirectory)/molosk"
    displayName: Instalar o Molosk Scanner

  # MOLOSK_TOKEN é uma variável secreta da pipeline; segredos não ficam disponíveis para pull requests de forks
  - script: molosk scan . --upload --fail-on critical --summary $(Agent.TempDirectory)/molosk-summary.md
    displayName: Analisar e enviar métricas
    condition: and(succeeded(), ne(variables['Build.Reason'], 'PullRequest'))
    env:
      MOLOSK_SERVER: https://app.molosk.com
      MOLOSK_TOKEN: $(MOLOSK_TOKEN)

  - script: molosk scan . --fail-on critical --summary $(Agent.TempDirectory)/molosk-summary.md
    displayName: Analisar (pull request)
    condition: and(succeeded(), eq(variables['Build.Reason'], 'PullRequest'))

  - script: |
      if [ -f $(Agent.TempDirectory)/molosk-summary.md ]; then echo "##vso[task.uploadsummary]$(Agent.TempDirectory)/molosk-summary.md"; fi
    displayName: Resumo da execução
    condition: succeededOrFailed()
```

### GitLab CI

```yaml
molosk:
  stage: test
  image: alpine:3
  variables:
    MOLOSK_LANG: pt-BR
  before_script:
    - wget -qO- https://app.molosk.com/install.sh | sh
  script:
    - molosk scan --format html --output molosk.html --fail-on critical --fail-on-rating D
  after_script:
    - molosk scan --format json --output molosk.json || true
  artifacts:
    when: always
    paths: [molosk.html, molosk.json]
```

O binário Linux é estático (musl): roda em Alpine, Debian, Ubuntu, CentOS e imagens `scratch`.

## Regras, gravidades e notas

`molosk rules` mostra o catálogo completo. Os tipos seguem o SonarQube e o Qodana, mais o tipo próprio do Molosk:

| Tipo | Equivale a | O que é |
| --- | --- | --- |
| `suspeita` (43 regras) | Próprio do Molosk | Comportamento suspeito: técnicas para esconder ou disparar código malicioso, como ofuscação, execução dinâmica, download em tempo de execução, endereços escondidos, coleta de segredos, ganchos de instalação, persistência, evasão, sabotagem e mineração. |
| `vuln` (7) | Vulnerability / Security | Código que pode ser explorado: segredo no código, SQL e comandos por concatenação, TLS sem validação, desserialização insegura. |
| `hotspot` (11) | Security Hotspot | Código que pede revisão humana: HTML sem tratamento, `http://`, criptografia fraca, `unsafe`, XXE, ReDoS. |
| `bug` (10) | Bug / Probable bugs | Erros de programação: comparação com NaN, atribuição em condição, erro engolido, `unwrap` em E/S. |
| `smell` (13) | Code Smell | Manutenção: pendências, `var`, comparação frouxa, complexidade, aninhamento, arquivo longo, duplicação. |

O id de tipo `suspeita` é um valor fixo, de máquina; o rótulo dele em inglês é "Suspicious behavior".

Gravidades: `blocker`, `critical`, `major`, `minor`, `info`.

Notas de A a E:

- **Suspeita**, **Segurança** e **Confiabilidade**: o pior achado de tipo `suspeita`, `vuln` e `bug`. A: nenhum. B: baixo. C: alto. D: crítico. E: bloqueante. Pontos sensíveis de segurança não mexem nas notas.
- **Manutenibilidade**: tempo estimado para corrigir os code smells dividido pelo custo de escrever o código (30 s por linha). A: até 5%. B: até 10%. C: até 20%. D: até 50%. E: acima disso.

Regras combinadas olham o arquivo inteiro: S061 (script de instalação com rede, shell ou execução dinâmica), S080 (lê segredos e acessa a rede), S081 (bloco codificado grande com `eval`), S052 (levanta vários tipos de dados da máquina num arquivo com acesso à rede).

### Dependências e vulnerabilidades

| Stack | Arquivos | Versão resolvida por arquivo de trava |
| --- | --- | --- |
| npm | `package.json` | `package-lock.json`, `npm-shrinkwrap.json` (inclui transitivas) |
| PyPI | `requirements*.txt`, `pyproject.toml` (PEP 621, grupos e Poetry) | não |
| crates.io | `Cargo.toml` | `Cargo.lock` (inclui transitivas) |
| NuGet | `.csproj`, `.fsproj`, `.vbproj`, `Directory.Packages.props`, `Directory.Build.props`, `packages.config` | não |
| Packagist | `composer.json` | não |
| Go | `go.mod` | o próprio `go.mod` já fixa as versões |
| Maven | `pom.xml` (com propriedades `${...}`) | não |
| RubyGems | `Gemfile` | não |

Sem `--offline`, o scanner consulta o [OSV](https://osv.dev) e mostra, por dependência, as vulnerabilidades abertas na versão em uso, com gravidade e a versão que corrige cada uma. Só dá para consultar quando a versão exata é conhecida, seja declarada com versão fixa, seja resolvida por um arquivo de trava. As demais aparecem como "versão não fixada".

## Configuração

### `molosk.toml`

`molosk init` cria o arquivo comentado no projeto. Campos:

```toml
server = "https://molosk.example.com"      # painel para onde o projeto envia: uma conferência, não um destino (veja abaixo)
project = "my-project"                      # nome no painel; padrão: o nome da pasta
lang = "en"                                 # idioma da saída: en, pt-BR ou es; padrão: o idioma do sistema

exclude = ["legacy/**", "**/*.generated.cs"]

# bibliotecas internas: nunca consultadas fora da máquina. Aceita * e ?.
# prefixo opcional do stack: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = ["@my-company/*", "nuget:MyCompany.*"]

[gate]
fail_on = "critical"       # blocker, critical, major ou minor
fail_on_rating = "D"       # A a E
```

As opções da linha de comando têm prioridade sobre o arquivo. O arquivo não aceita token.

### Acesso ao painel

O token e o endereço para onde ele vai são escolhidos só por quem roda o comando. O projeto analisado pode ser o repositório de outra pessoa, então o `molosk.toml` dele **não pode redirecionar um token**:

| De onde vem o token | Endereço dado por `--server` ou `MOLOSK_SERVER` | Nenhum endereço dado |
| --- | --- | --- |
| `--token` ou `MOLOSK_TOKEN` | Enviado a esse endereço. | Enviado ao endereço do `molosk login`, quando há um; senão a `https://app.molosk.com`. |
| `molosk login` (guardado) | Enviado só se for o endereço desse login; senão, recusado. | Enviado ao endereço desse login. |

- Precedência: opção, depois variável de ambiente, depois o que o `molosk login` guardou, depois o padrão. O `molosk.toml` não está na lista.
- A chave `server` do `molosk.toml` é uma conferência: quando nenhum endereço vem por opção ou ambiente e o arquivo indica um painel diferente do de cima, o envio é **recusado** (código de saída 2) antes de qualquer coisa ser enviada, com uma mensagem dizendo como autorizar: `molosk login --server URL`, ou `--server URL`/`MOLOSK_SERVER` junto com um token desse servidor.
- Só `https://`. O `http://` é aceito apenas para a própria máquina (`localhost`, `127.0.0.1`, `[::1]`), no `scan` e no `login`; endereços com usuário (`usuario@host`), query ou fragmento são recusados.
- Uma requisição que leva o token nunca segue um redirecionamento: a resposta vira um erro que informa o novo endereço.
- Em CI, defina `MOLOSK_SERVER` e `MOLOSK_TOKEN`, como fazem os workflows gerados.

`molosk login --server URL` pede o token sem eco. Também lê da entrada padrão (`molosk login --server URL < token.txt`) ou de `MOLOSK_TOKEN`. Evite `--token`: o valor fica no histórico do shell e aparece na lista de processos.

`molosk login` valida o token em `GET /api/v1/whoami` e grava `config.toml` em:

- Linux: `$XDG_CONFIG_HOME/molosk` ou `~/.config/molosk` (permissão 600, também quando o arquivo já existia)
- macOS: `~/Library/Application Support/molosk` (permissão 600)
- Windows: `%APPDATA%\molosk`

`MOLOSK_CONFIG_DIR` troca a pasta. Em CI, prefira as variáveis `MOLOSK_SERVER` e `MOLOSK_TOKEN`.

### Variáveis de ambiente

| Variável | Uso |
| --- | --- |
| `MOLOSK_SERVER`, `MOLOSK_TOKEN` | Painel e token para `--upload` e `login`. |
| `MOLOSK_CONFIG_DIR` | Pasta de configuração do usuário. |
| `MOLOSK_LANG` | Idioma da saída: `en`, `pt-BR` ou `es`. Perde só para `--lang`. |
| `LC_ALL`, `LC_MESSAGES`, `LANG` | Idioma do sistema, usado quando não há `--lang`, `MOLOSK_LANG` nem `lang` no `molosk.toml`. |
| `MOLOSK_OSV_URL` | Endereço de um espelho do OSV (padrão `https://api.osv.dev`). |
| `NO_COLOR` | Desliga as cores. `FORCE_COLOR` liga mesmo fora de um terminal. |
| `MOLOSK_TIMING` | Com `1`, mostra no fim o tempo gasto por regra (diagnóstico). |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy para as chamadas de rede. |

### O endereço de download

`MOLOSK_DOWNLOAD_URL` (padrão `https://app.molosk.com/download`) é uma pasta com `manifest.json` e os arquivos, publicada pelo projeto `molosk-web`. Formato do manifest (`molosk.download/1`):

```json
{
  "schema": "molosk.download/1",
  "version": "0.2.1",
  "files": {
    "linux-x86_64": { "file": "molosk-v0.2.1-x86_64-unknown-linux-musl.tar.gz", "sha256": "…", "size": 3141592 },
    "windows-x86_64": { "file": "molosk-v0.2.1-x86_64-pc-windows-gnu.zip", "sha256": "…", "size": 2718281 }
  },
  "docker": { "image": "ghcr.io/molosk-labs/molosk-scanner", "tag": "0.2.1", "published": true }
}
```

Chaves de `files`: `linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64`, `windows-x86_64`. Uma plataforma sem entrada é uma plataforma sem binário publicado. Os arquivos `.tar.gz` e `.zip` trazem uma pasta com o `molosk` (ou `molosk.exe`), o README e a licença. Os tamanhos e os hashes acima são ilustrativos.

O `install.ps1` é UTF-8 **sem BOM**: com BOM, o `irm | iex` não consegue ler o bloco `param`. Quem serve o arquivo precisa mandar `Content-Type: text/plain; charset=utf-8`. Rodado como arquivo salvo em disco no Windows PowerShell 5.1, que lê arquivos sem BOM como ANSI, ele mostra as mensagens em inglês em vez de acentos embaralhados.

## Arquitetura

| Componente | Tecnologia | Responsabilidade |
| --- | --- | --- |
| `src/main.rs` | Rust, clap | Linha de comando, escolha do idioma, códigos de saída |
| `src/walk.rs`, `src/analyze.rs`, `src/engine.rs` | Rust, `ignore`, `regex`, `fancy-regex` | Percurso da pasta, análise por arquivo, duplicação, regras combinadas, métricas e notas |
| `src/rules.rs`, `src/rules_data.rs` | Rust | Tipos de regra, gravidades, notas e o catálogo de regras gerado |
| `src/manifest.rs`, `src/osv.rs` | Rust, `ureq`, `rustls` | Arquivos de dependências e de trava, consulta de vulnerabilidades |
| `src/report/` | Rust, `serde_json` | Saídas `text`, `json`, `sarif` e `html` |
| `src/banner.rs`, `src/readme.rs` | Rust | Banners SVG, resumo em Markdown e o bloco no README |
| `src/upload.rs`, `src/config.rs` | Rust, `toml` | O corpo `molosk.scan/1`, chamadas ao painel, `molosk.toml` e credenciais do usuário |
| `src/i18n/` | Rust | Escolha do idioma, tabelas de mensagens e traduções do catálogo de regras |
| `Dockerfile`, `compose.yaml` | Docker, Docker Compose | Imagem multiarquitetura e análise de execução única de uma pasta montada |

```text
molosk-scanner/
├── src/
│   ├── main.rs              # CLI, escolha do idioma, códigos de saída
│   ├── scan.rs              # uma análise: percurso, análise, dependências, relatório
│   ├── report/              # text, json, sarif, html
│   └── i18n/                # en, pt-BR, es
├── tests/
│   ├── cli.rs               # testes de ponta a ponta, que rodam o binário
│   └── fixtures/            # projetos de exemplo
├── tools/                   # gerador do catálogo de regras, renderizador da captura do terminal
├── docs/assets/             # imagens do README, geradas pelo scanner
├── install.sh, install.ps1  # instaladores de uma linha
├── Dockerfile
├── compose.yaml             # compila a partir do checkout
├── compose.ghcr.yaml        # usa a imagem publicada
├── Makefile
└── README.md
```

`src/rules_data.rs` é **gerado** por `tools/gen-rules.mjs` a partir do catálogo oficial de regras do Molosk. Não edite à mão:

```sh
node tools/gen-rules.mjs path/to/collector/rules.mjs > src/rules_data.rs
cargo test
```

O gerador avisa quais regras estão sem tradução em `src/i18n/rules.en.json` e `rules.es.json`, e `cargo test` falha enquanto faltar alguma.

## Verificação e testes

Rode os testes de unidade e os testes de ponta a ponta, que rodam o binário contra `tests/fixtures`:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

Analise o projeto de exemplo sem tocar na rede:

```bash
cargo run -- scan tests/fixtures/node-suspeito --offline
```

Confira a configuração do Docker. O segundo comando analisa este repositório dentro do contêiner:

```bash
docker compose config
docker compose build
docker compose run --rm scanner scan . --offline
```

Os pull requests rodam os mesmos comandos de clippy e de teste no GitHub Actions; depois o scanner analisa o próprio código com `--offline --fail-on blocker`.

Também há alvos úteis no Make:

```bash
make build
make test
make test-linux
make lint
make scan
make docker-build
make docker-scan
make docker-scan-published
```

### Verificações de privacidade

`molosk scan --offline` não abre conexão nenhuma. Os testes em [`tests/cli.rs`](tests/cli.rs) rodam o binário contra um servidor local e verificam exatamente o que é enviado ao OSV e ao painel, e que o corpo do envio é idêntico em qualquer idioma.

### Alterar os textos

- **Mensagens**: cada texto tem uma chave em `src/i18n/en.rs`, `pt_br.rs` e `es.rs`, com parâmetros no formato `{name}`. No código, `t!("key")` ou `t!("key", name = value)`. Os testes exigem as mesmas chaves e os mesmos parâmetros nos três arquivos. Se uma chave faltar em tempo de execução, sai o texto em inglês.
- **Regras**: a fonte do catálogo está em português (`rules_data.rs`, gerado). Os títulos, descrições, grupos, tipos, gravidades e notas em inglês e em espanhol ficam em `src/i18n/rules.<language>.json`, indexados pelo id da regra.
- **Idioma novo**: uma variante em `Lang` (`src/i18n/mod.rs`), uma tabela de mensagens e um `rules.<language>.json`.

## Modelo de segurança

O scanner é feito para que a própria análise nunca seja um vazamento de dados.

1. **O código não sai da máquina.** A análise roda toda localmente, com o motor do próprio scanner. Não existe modo que envie código-fonte, trechos ou conteúdo de arquivos.
2. **Sem `--upload`, nada vai para o painel Molosk.** O envio é opcional e pedido a cada execução.
3. **`--offline` não faz nenhuma chamada de rede.**
4. **O que vai para o OSV** (a não ser com `--offline`): só o ecossistema, o nome e a versão das dependências. Nada do projeto: nem nome, nem caminho, nem código, nem o token do painel.
5. **Bibliotecas privadas nunca são consultadas.** As dependências que casam com os padrões `private` do `molosk.toml` não são enviadas ao OSV nem a nenhum outro serviço externo, e aparecem como "privada" no relatório. Dependências locais (caminho, git, workspace) também não são consultadas.
6. **O que vai para o painel com `--upload`**: o corpo `molosk.scan/1`, montado campo a campo:
   - projeto: nome, endereço do repositório (sem usuário e senha), branch e commit;
   - scanner: versão, sistema e arquitetura;
   - notas, métricas, contagens por tipo e gravidade, contagens por regra;
   - lista de dependências: ecossistema, nome, versão, uso (`prod`/`dev`), direta ou transitiva e o arquivo que a declara;
   - `findings`: `null`. Com `--with-locations`, a lista de `{ rule, file, line }`.

   Nunca vão: trechos de código, conteúdo de arquivos, a pasta local, os detalhes das vulnerabilidades. As bibliotecas privadas entram na lista de dependências do envio, porque o painel mostra a você as suas; pelo contrato da plataforma elas ficam só no documento do dono e nunca entram na base pública.
7. **O token fica fora do projeto, e o projeto não pode movê-lo.** `molosk login` grava o endereço e o token na pasta de configuração do usuário. O `molosk.toml` não aceita token, e a chave `server` dele não pode mandar o seu token a lugar nenhum: o token só vai para o endereço que você mesmo informou (veja [Acesso ao painel](#acesso-ao-painel)), por `https://`, e nunca acompanha um redirecionamento.
8. **Nada é gravado através de link simbólico.** A pasta analisada pode trazer links plantados por outra pessoa. Tudo o que o scanner grava dentro do projeto (o README, `.molosk/banners` e cada SVG, `.molosk/public-report.json`, `molosk.toml`, e `--output`, `--summary` ou `--banner-dir` quando apontam para dentro do projeto) é recusado quando o alvo é um link simbólico ou quando o lugar real dele fica fora da pasta do projeto. Um caminho que não passa pelo projeto, como `--summary "$RUNNER_TEMP/molosk.md"`, é escolha explícita sua e é gravado como informado. A análise também não segue links: arquivo ou pasta ligados não são lidos.
9. **Nomes são texto puro.** O nome do projeto entra no título do README, no resumo em Markdown e nos banners SVG em uma única linha, sem caracteres de controle e com Markdown e HTML neutralizados.
10. **Segredos encontrados não são copiados.** Nas regras V001 e V002 o valor é ocultado até no relatório local.
11. **O contêiner roda sem privilégios.** A imagem roda com um usuário sem root, e o serviço do Compose monta a pasta analisada somente para leitura, com o sistema de arquivos raiz somente leitura e sem capacidades.

> [!IMPORTANT]
> Os instaladores baixam só por `https://` e conferem o SHA-256 do arquivo com o `manifest.json`, servido do mesmo endereço. Isso protege contra um download corrompido e contra adulteração na rede, não contra um endereço de download comprometido. Revise o [`install.sh`](install.sh) ou o [`install.ps1`](install.ps1) antes de passá-los a um shell, quando isso for importante para você.

## Limites

- **A análise é estática e por heurísticas**: expressões regulares linha a linha e medidas do arquivo. Não há análise de fluxo de dados nem de tipos. **Falsos positivos e falsos negativos acontecem.** Trate os achados como pontos a revisar, não como prova.
- Arquivos que descrevem os próprios padrões (catálogos de regras, listas de assinaturas, material de treinamento de segurança) disparam as regras que descrevem. Use `exclude` para eles.
- Comentários de bloco são reconhecidos de forma simples, linha a linha; textos de várias linhas (template strings, docstrings) são lidos como código.
- A complexidade é a contagem de pontos de decisão por arquivo, e as funções são contadas por palavras-chave. Os números servem para comparar versões do mesmo projeto, não para comparar com outras ferramentas.
- A duplicação compara blocos de 8 linhas iguais (sem espaços nas pontas), no projeto inteiro.
- Linguagens fora da lista (Java, Go, PHP, Ruby, Kotlin, Swift, C/C++...) ainda não têm regras de código; as dependências de Maven, Go, Composer e RubyGems são lidas.
- Sem arquivo de trava, só versões declaradas de forma exata são consultadas no OSV. `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Gemfile.lock`, `composer.lock`, Gradle, Swift e Dart ainda não são lidos.
- Até 20.000 arquivos de código e 400 arquivos de dependências por execução; até 600 vulnerabilidades com detalhes.
- No envio ao painel: corpo de até 2 MB, 20.000 dependências e 20.000 localizações de achados. O que passar disso fica de fora, com aviso. Dependências com nome fora do padrão aceito pela API também ficam de fora do envio.
- A nota de reputação das bibliotecas (0 a 100) é calculada pela plataforma Molosk depois de um envio. O scanner local mostra as vulnerabilidades conhecidas, não a reputação.
- O binário traz, dentro dele, as expressões que descrevem técnicas de malware. Alguns antivírus no Windows podem marcar um binário sem assinatura como suspeito (falso positivo). Se acontecer, peça à sua equipe de segurança uma exceção para o arquivo, ou assine o binário.
- Ainda não há binário pronto para macOS.

## Como contribuir

Relatos de bug e propostas são bem-vindos. Antes de abrir um pull request:

1. Mantenha as garantias de privacidade: nenhum código, trecho ou conteúdo de arquivo pode sair da máquina, e toda chamada de rede precisa estar coberta por um teste em `tests/cli.rs`.
2. Acrescente um caso positivo e um negativo para cada regra nova ou alterada, e as traduções dela em inglês e em espanhol.
3. Mantenha as três tabelas de mensagens em sincronia; o inglês é o padrão e o último recurso.
4. Escreva as mensagens de commit como [Conventional Commits](https://www.conventionalcommits.org): a versão da release é calculada a partir delas. Ative o gancho com `git config core.hooksPath .githooks`.
5. Rode os comandos de verificação acima.

Use as [GitHub Issues](https://github.com/molosk-labs/molosk-scanner/issues) para dúvidas, propostas e relatos de bug.

## Licença

A licença ainda não foi escolhida. Até que uma seja publicada, todos os direitos são reservados. Veja [LICENSE](LICENSE).
