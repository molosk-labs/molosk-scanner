# Molosk Scanner (community)

**Molosk: o cão de guarda das suas bibliotecas.**

`molosk` é um programa de linha de comando, escrito em Rust, que analisa um projeto **na sua máquina**: qualidade do código, sinais de comportamento suspeito, segredos esquecidos e as bibliotecas de que o projeto depende. O papel é parecido com o dos scanners do SonarQube e do Qodana, com um tipo de regra a mais: **suspeita**, as técnicas usadas para esconder código malicioso em pacotes.

O scanner **nunca envia código-fonte**. Se você quiser, ele envia só as métricas ao seu painel Molosk (`--upload`).

- [Instalação](#instalação)
- [Uso](#uso)
- [Formatos de saída](#formatos-de-saída)
- [Banners no README](#banners-no-readme)
- [Uso em CI](#uso-em-ci)
- [Tipos de regra, gravidades e notas](#tipos-de-regra-gravidades-e-notas)
- [Dependências e vulnerabilidades](#dependências-e-vulnerabilidades)
- [Privacidade](#privacidade)
- [Configuração](#configuração)
- [Códigos de saída](#códigos-de-saída)
- [Limites](#limites)
- [Desenvolvimento](#desenvolvimento)

## Instalação

### Instalador de uma linha

Linux e macOS (x86_64 e ARM64):

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

Os dois scripts ([`install.sh`](install.sh) e [`install.ps1`](install.ps1)) fazem o mesmo: leem o `manifest.json` do endereço de download, baixam o arquivo da plataforma, **conferem o SHA-256** e só então instalam. Não pedem `sudo` nem administrador.

| | `install.sh` | `install.ps1` |
| --- | --- | --- |
| Destino padrão | `/usr/local/bin` se der para gravar nela (contêiner, CI como root); senão `~/.local/bin` | `%LOCALAPPDATA%\Molosk\bin` |
| Trocar o destino | `MOLOSK_INSTALL_DIR` | `-InstallDir` ou `MOLOSK_INSTALL_DIR` |
| PATH | não mexe; avisa se a pasta não estiver no PATH | acrescenta a pasta ao PATH do usuário (`-NoPath` ou `MOLOSK_NO_PATH=1` para não mexer) |
| Trocar a origem | `MOLOSK_DOWNLOAD_URL` | `-DownloadUrl` ou `MOLOSK_DOWNLOAD_URL` |
| Precisa de | `curl` ou `wget`; `sha256sum`, `shasum` ou `openssl`; `tar` | Windows PowerShell 5.1 ou PowerShell 7 |

Se o hash não confere, ou se ainda não há binário publicado para a plataforma, o script para com uma mensagem e não instala nada.

O `install.ps1` é UTF-8 **sem BOM**: com BOM, o `irm | iex` não consegue ler o bloco `param`. Quem serve o arquivo precisa mandar `Content-Type: text/plain; charset=utf-8` (o nginx do `molosk-web` faz isso). Rodado como arquivo salvo em disco no Windows PowerShell 5.1, que lê sem BOM como ANSI, ele mostra as mensagens em inglês em vez de acentos embaralhados.

#### O endereço de download

`MOLOSK_DOWNLOAD_URL` (padrão `https://app.molosk.com/download`) é uma pasta com `manifest.json` e os arquivos. Quem publica é o `molosk-web` (`scripts/fetch-scanner.sh`). Formato do manifest (`molosk.download/1`):

```json
{
  "schema": "molosk.download/1",
  "version": "0.2.0",
  "files": {
    "linux-x86_64": { "file": "molosk-v0.2.0-x86_64-unknown-linux-musl.tar.gz", "sha256": "…", "size": 3141592 },
    "windows-x86_64": { "file": "molosk-v0.2.0-x86_64-pc-windows-msvc.zip", "sha256": "…", "size": 2718281 }
  },
  "docker": { "image": "ghcr.io/molosk-labs/molosk-scanner", "tag": "0.2.0", "published": true }
}
```

Chaves de `files`: `linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64`, `windows-x86_64`. Uma plataforma sem entrada é uma plataforma sem binário publicado. Os arquivos `.tar.gz` e `.zip` trazem uma pasta com o `molosk` (ou `molosk.exe`), o README e a licença.

### Docker

```sh
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner:0.2.0 scan .
```

A imagem ([`Dockerfile`](Dockerfile)) é o binário estático numa base Alpine, roda sem root (usuário 10001), na pasta `/src`, e existe para `linux/amd64` e `linux/arm64`. O comando padrão é `scan .`.

- Para o scanner gravar na pasta montada (relatório, banners, README), rode com o seu usuário: `--user "$(id -u):$(id -g)"`.
- Para enviar ao painel: `-e MOLOSK_SERVER -e MOLOSK_TOKEN` (sem o valor na linha de comando, o Docker repassa as variáveis do ambiente).
- Para compilar a imagem: `docker buildx build --platform linux/amd64,linux/arm64 -t molosk-scanner .`. Só o binário de uma arquitetura: `docker buildx build --target binary --platform linux/arm64 --output type=local,dest=out .`. A compilação é cruzada no estágio de build e o estágio final não tem `RUN`, então a imagem `arm64` sai de um runner `amd64` sem emulação. Em máquina pequena, `--build-arg JOBS=4` limita as tarefas do cargo.

### Binário pronto

Cada versão publica um binário único para Linux (x86_64 e aarch64, estático), Windows (x86_64) e macOS (x86_64 e aarch64). Baixe o arquivo da sua plataforma na página de releases, confira o `.sha256` e ponha o `molosk` no `PATH`.

### Compilar do código

Precisa só do Rust estável (1.85 ou mais novo). Não precisa de OpenSSL nem de compilador C.

```sh
git clone <endereço deste repositório>
cd molosk-scanner
cargo build --release
# o binário fica em target/release/molosk (molosk.exe no Windows)
```

Para um binário estático no Linux:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

#### Provedor de TLS

As chamadas de rede usam `rustls`. Há duas opções de criptografia, escolhidas na compilação:

| Feature | O que é | Quando usar |
| --- | --- | --- |
| `tls-rustcrypto` (padrão) | 100% Rust (RustCrypto). Compila em qualquer alvo sem compilador C. | Compilação simples e compilação cruzada. |
| `tls-ring` | Provedor `ring`, o mais usado e auditado no ecossistema. Precisa de compilador C. | Quando a política da empresa exigir um provedor auditado. |

```sh
cargo build --release --no-default-features --features tls-ring
```

O provedor RustCrypto para `rustls` ainda não passou por auditoria independente. A rede só é usada para consultar o OSV e, com `--upload`, para falar com o seu painel. Com `--offline` nenhum código de rede é executado.

## Uso

```sh
molosk scan                      # analisa a pasta atual
molosk scan caminho/do/projeto   # analisa outra pasta
molosk scan --offline            # sem nenhuma chamada de rede
molosk scan --format html -o relatorio.html
molosk scan --fail-on critical   # para CI: código de saída 1 se houver achado crítico ou pior
```

Opções do `scan`:

| Opção | O que faz |
| --- | --- |
| `--format text\|json\|sarif\|html` | Formato do relatório. Padrão: `text`. |
| `-o, --output ARQUIVO` | Grava o relatório no arquivo em vez de mostrar na tela. |
| `--fail-on GRAVIDADE` | Falha se houver achado com esta gravidade ou pior: `blocker`, `critical`, `major`, `minor`. |
| `--fail-on-rating NOTA` | Falha se alguma das quatro notas for esta ou pior: `A` a `E`. Ex.: `D` reprova com D ou E. |
| `--offline` | Não faz nenhuma chamada de rede. Não combina com `--upload`. |
| `--upload` | Envia as métricas ao painel Molosk. Nunca o código. |
| `--with-locations` | Com `--upload`: inclui regra, arquivo e linha de cada achado. Nunca o trecho. |
| `--server URL` | Endereço do painel. Também: `MOLOSK_SERVER`, `molosk.toml`, `molosk login`. |
| `--token TOKEN` | Token do scanner. Também: `MOLOSK_TOKEN`, `molosk login`. |
| `--project NOME` | Nome do projeto. Padrão: `molosk.toml` ou o nome da pasta. |
| `--exclude GLOB` | Tira arquivos da análise (estilo `.gitignore`). Pode repetir. |
| `--no-deps` | Não lê os arquivos de dependências. |
| `--no-code` | Não analisa o código, só as dependências. |
| `--no-color` | Desliga as cores do relatório de texto. A variável `NO_COLOR` faz o mesmo. |
| `--banner MODELOS` | Grava banners SVG do resultado: modelos separados por vírgula, ou `all`. Veja [Banners no README](#banners-no-readme). |
| `--banner-dir PASTA` | Pasta dos banners. Padrão: `.molosk/banners` dentro da pasta analisada. |
| `--banner-theme TEMA` | `dark` (padrão), `light` ou `both`. |
| `--banner-no-date` | Não põe a data da análise nos banners. |
| `--summary ARQUIVO` | Grava o resumo em Markdown, para o resumo da execução da pipeline. |
| `--lang IDIOMA` | Idioma da saída: `pt-BR`, `en` ou `es`. Vale para todos os comandos. Veja [Idiomas](#idiomas). |

Outros comandos:

```sh
molosk rules                 # lista as 84 regras, com tipo, gravidade e explicação
molosk rules --format json   # o mesmo catálogo, em JSON
molosk init                  # cria um molosk.toml comentado
molosk login --server https://molosk.exemplo.com.br --token mlk_...
molosk logout
molosk banner --from molosk.json   # banners SVG a partir de um relatório JSON
molosk readme                      # põe ou atualiza os banners no README
molosk version
```

### Idiomas

A saída sai em português do Brasil (`pt-BR`), inglês (`en`) ou espanhol (`es`). O idioma é escolhido nesta ordem:

1. opção `--lang` (em qualquer comando): `molosk scan --lang en`, `molosk --lang es rules`;
2. variável de ambiente `MOLOSK_LANG`;
3. chave `lang` do `molosk.toml` (no `scan`, o da pasta analisada; nos outros comandos, o da pasta atual);
4. idioma do sistema: `LC_ALL`, `LC_MESSAGES` e `LANG`; no Windows, sem essas variáveis, a língua de exibição do usuário;
5. `pt-BR`.

Variantes regionais são aceitas e caem no idioma correspondente: `pt`, `pt_BR`, `en-US`, `es-ES`, `es_MX.UTF-8`. Um idioma desconhecido em `--lang`, `MOLOSK_LANG` ou `molosk.toml` é erro de uso (código 2). Um idioma de sistema sem tradução (`fr_FR`, `C`) cai para `pt-BR`, sem erro.

Em CI, fixe o idioma (`MOLOSK_LANG=pt-BR` ou `--lang`) se algum passo lê o texto da saída: sem isso, vale o idioma da máquina.

O que muda com o idioma: a ajuda, as mensagens de progresso, de erro e de aviso, os relatórios `text` e `html` (inclusive o atributo `lang` da página), os textos do SARIF (`message.text`, descrições e `tags` das regras), o `molosk rules`, o modelo criado pelo `molosk init` e os rótulos de tipo, gravidade e nota. Números seguem o idioma (`1.234,5` em pt-BR e es; `1,234.5` em en).

O que **não** muda: códigos de saída, ids de regra, nomes de campos e valores enumerados (`suspeita`, `vuln`, `blocker`, `CRITICAL`, `prod`...), o esquema `molosk.report/1` e o envio `molosk.scan/1`, que é idêntico em qualquer idioma (não leva texto traduzido). No JSON, só os campos de texto livre seguem o idioma; a lista está em [`json`](#json).

Ficam em inglês alguns textos gerados pelo próprio analisador de argumentos (clap): os erros de argumento inválido (`error: unexpected argument...`), os marcadores `[OPTIONS]`/`<COMMAND>` da linha de uso e os sufixos `[default: ...]`, `[possible values: ...]` e `[env: ...]` da ajuda. Mensagens que vêm de fora (erro do sistema operacional, resposta do painel, resumo de uma vulnerabilidade no OSV) aparecem como chegaram.

### Quais arquivos entram na análise

- O `.gitignore` do projeto é respeitado.
- Estas pastas nunca entram: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `out`, `.venv`, `venv`, `__pycache__`, `coverage`, `.next`, `.nuxt`, `.gradle`, `.idea`, `.vs` e outras de cache. `bin/`, `obj/` e `packages/` saem quando há um projeto .NET ao lado.
- Linguagens analisadas: JavaScript e TypeScript, Python, Rust, C#, shell, batch, PowerShell e arquivos MSBuild (`.targets`, `.props`), além dos ganchos de instalação do `package.json`.
- Arquivos de código com mais de 3 MB ficam de fora e são contados em "fora da análise".
- Executáveis e bibliotecas nativas prontos dentro do projeto geram a regra S068.
- Em pastas de teste, exemplo, documentação, CI e scripts (`tests/`, `examples/`, `docs/`, `scripts/`, `.github/`...), as suspeitas pesam um nível a menos e os bugs, pontos sensíveis e code smells não são avaliados.

## Formatos de saída

### `text`

Relatório de terminal, no [idioma](#idiomas) escolhido: notas de A a E, métricas, achados agrupados por tipo com `arquivo:linha`, tabela de dependências e veredito. Sai colorido quando a saída é um terminal.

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

Campos de texto livre, que seguem o [idioma](#idiomas) da saída: `findings[].title`, `findings[].group`, `findings[].detail`, `findings[].snippet` nas regras de arquivo inteiro (ex.: "usa rede"; nas regras de linha é o trecho do código), `capabilities`, `verdict`, `note`, `manifests[].error`, `vulnerabilities.reason`, `gate.reasons` e, em `dependencies[].declared`, os avisos "herdada do projeto pai" e "caminho ou git". Todo o resto (nomes de campos, `rule`, `type`, `severity`, `counts`, `ratings`, `scope`, `eco`...) é igual em qualquer idioma: para integrar com outra ferramenta, use esses campos, não o texto. O mesmo vale para `molosk rules --format json`: `id`, `type`, `sev`, `langs` e `scope` são fixos; `label`, `plural`, `about`, `group`, `title` e `why` seguem o idioma.

### `sarif`

SARIF 2.1.0, para o GitHub code scanning e outras ferramentas. Cada achado vira um resultado com regra, nível (`error` para bloqueante e crítica, `warning` para alta, `note` para baixa e informativa), arquivo e linha. Vulnerabilidades conhecidas de dependências entram como a regra `D001`, apontando para o arquivo de dependências. O SARIF não leva trechos de código. As mensagens, as descrições e as `tags` das regras seguem o [idioma](#idiomas); `ruleId`, `level`, `partialFingerprints` e as propriedades `molosk/type` e `molosk/severity` não.

### `html`

Um arquivo único, sem recursos externos, com o mesmo conteúdo do relatório de texto e filtro por tipo de achado.

## Banners no README

O scanner desenha banners SVG com o resultado da análise e mantém um bloco com eles no README do projeto. Tudo é feito **na máquina (ou no runner) onde o scan rodou**: os banners levam só números agregados, o nome do projeto, a data e a versão do scanner. Nenhum nome de arquivo, de biblioteca ou trecho de código entra neles.

```sh
molosk scan --banner summary,vulns     # grava .molosk/banners/molosk-summary.svg e molosk-vulns.svg
molosk readme                          # cria ou atualiza o bloco no README.md
```

### Modelos

Os nomes são estáveis (entram na linha de comando e no nome do arquivo, `molosk-<modelo>.svg`). `molosk banner --list` mostra a lista.

| Modelo | O que mostra | Tamanho |
| --- | --- | --- |
| `hero` | Faixa larga para o topo do README: o cão, o nome do projeto, as quatro notas e os totais de vulnerabilidades, bibliotecas e achados. | 1200×300 |
| `summary` | Cartão resumo: as quatro notas com os achados de cada uma, vulnerabilidades por gravidade, bibliotecas (diretas e transitivas) e achados no código. | 880×270 |
| `grade` | Selo compacto com a nota geral, que é a pior das quatro notas (A a E). | altura 34 |
| `ratings` | Selo compacto com as quatro notas: suspeita, segurança, confiabilidade e manutenibilidade. | altura 34 |
| `vulns` | Selo compacto com as vulnerabilidades conhecidas das bibliotecas: críticas, altas, médias e baixas. | altura 34 |
| `libs` | Cartão de bibliotecas: total, com vulnerabilidade, sem falha conhecida, não consultadas, diretas, transitivas e privadas. | 432×244 |
| `code` | Cartão de análise de código: achados por gravidade, as quatro notas, linhas de código e duplicação. | 432×244 |

- Só entra o que o scanner mede. A nota de reputação de 0 a 100 é calculada pela plataforma depois do envio e **não** aparece nos banners. "Desatualizada" também não é medido: o cartão de bibliotecas mostra as que têm vulnerabilidade conhecida.
- Sem consulta ao OSV (`--offline`), as vulnerabilidades aparecem como "não consultadas", nunca como zero. Com `--no-code` ou `--no-deps`, a parte que não foi analisada aparece como não analisada.
- **Tema.** `--banner-theme dark` (padrão) grava `molosk-<modelo>.svg`; `light` grava `molosk-<modelo>-light.svg`; `both` grava os dois, e o README passa a usar `<picture>` para o GitHub mostrar o claro ou o escuro conforme o tema de quem lê.
- **Idioma.** Os textos seguem `--lang` (pt-BR, en, es).
- **Arquivos.** SVG autocontido: sem fonte externa, sem script, sem CSS externo, sem `foreignObject`. Aparece como imagem no GitHub e no Azure Repos. Um arquivo com o mesmo conteúdo não é regravado.
- **Data.** A data da análise (dia, em UTC) aparece no `hero` e no `summary`. Com ela, o arquivo muda uma vez por dia mesmo sem mudança no resultado; `--banner-no-date` tira a data e o mesmo resultado dá sempre o mesmo arquivo.

`molosk banner --from molosk.json` gera os mesmos banners a partir de um relatório `molosk scan --format json` já gravado, sem analisar de novo (`--model`, `--dir`, `--theme`, `--no-date`, `--summary`).

### O bloco no README

`molosk readme [PASTA]` escreve os banners entre dois marcadores:

```html
<!-- molosk:start -->
<!-- Bloco gerado pelo Molosk Scanner (molosk readme). Não edite à mão: ele é reescrito a cada execução. -->
<p align="center"><img src=".molosk/banners/molosk-summary.svg" alt="Molosk: resumo da análise"></p>
<!-- molosk:end -->
```

- Sem os marcadores, o bloco é criado logo depois do título do README (ou no começo, se não houver título). Sem README, ele é criado. Para escolher o lugar, ponha os dois marcadores onde quiser: daí em diante só o que está entre eles muda.
- **O resto do arquivo não é tocado**, e as quebras de linha (LF ou CRLF) são mantidas.
- **Idempotente:** se o bloco já está certo, o arquivo não é regravado.
- Marcadores incompletos ou repetidos são erro (código 2); o scanner não adivinha.

| Opção | O que faz |
| --- | --- |
| `--file ARQUIVO` | README a alterar, a partir da pasta do projeto. Padrão: `README.md`. |
| `--dir PASTA` | Pasta dos banners, a partir da pasta do projeto. Padrão: `.molosk/banners`. Precisa ficar dentro do projeto. |
| `--model MODELOS` | Quais mostrar. Padrão: todos os que estão na pasta. |
| `--link URL` | Endereço aberto ao clicar nos banners (por exemplo, o projeto no painel). |
| `--check` | Não grava: sai com código 1 se o README precisar mudar. |

Os modelos largos (`hero`, `summary`) ficam um por linha; os selos, lado a lado; os cartões (`libs`, `code`), em duas colunas.

### Resumo da pipeline

`--summary ARQUIVO` grava um resumo em Markdown (notas, achados por gravidade, bibliotecas, vulnerabilidades). É ele que vai para o resumo da execução: `$GITHUB_STEP_SUMMARY` no GitHub Actions e `##vso[task.uploadsummary]` no Azure Pipelines. Os SVGs não servem para isso, porque o resumo da execução não mostra imagens do repositório.

## Uso em CI

O painel do Molosk (`/painel/instalar`) monta estes arquivos a partir de caixas de opção: plataformas, envio ao painel, portões, banners e nome do segredo.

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
    steps:
      - uses: actions/checkout@v4
      - name: Instalar o Molosk Scanner
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: Analisar
        run: molosk scan . --fail-on critical --banner summary,vulns --summary molosk-summary.md
        env:
          MOLOSK_LANG: pt-BR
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
      # opcional: métricas no painel Molosk (nunca o código)
      - name: Enviar métricas ao painel
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

O commit dos banners leva `[skip ci]` e é feito com o token da própria execução, que não dispara outra pipeline: não há laço. Para o SARIF no code scanning, acrescente `--format sarif --output molosk.sarif`, a permissão `security-events: write` e o passo `github/codeql-action/upload-sarif@v3`.

### GitLab CI

```yaml
molosk:
  stage: test
  image: alpine:3
  # MOLOSK_SERVER e MOLOSK_TOKEN ficam nas variáveis protegidas do projeto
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

## Tipos de regra, gravidades e notas

`molosk rules` mostra o catálogo completo (84 regras). Os tipos seguem o SonarQube e o Qodana, mais o tipo próprio do Molosk:

| Tipo | Equivale a | O que é |
| --- | --- | --- |
| `suspeita` (43 regras) | próprio do Molosk | Técnicas para esconder ou disparar código malicioso: ofuscação, execução dinâmica, download em tempo de execução, endereços escondidos, coleta de segredos, ganchos de instalação, persistência, evasão, sabotagem, mineração. |
| `vuln` (7) | Vulnerability / Security | Código que pode ser explorado: segredo no código, SQL e comandos por concatenação, TLS sem validação, desserialização insegura. |
| `hotspot` (11) | Security Hotspot | Trecho que pede revisão humana: HTML sem tratamento, `http://`, criptografia fraca, `unsafe`, XXE, ReDoS. |
| `bug` (10) | Bug / Probable bugs | Erro de programação: comparação com NaN, atribuição em condição, erro engolido, `unwrap` em E/S. |
| `smell` (13) | Code Smell | Manutenção: pendências, `var`, comparação frouxa, complexidade, aninhamento, arquivo longo, duplicação. |

Gravidades: `blocker` (bloqueante), `critical` (crítica), `major` (alta), `minor` (baixa), `info` (informativa).

Notas de A a E:

- **Suspeita**, **Segurança** e **Confiabilidade**: pior achado de `suspeita`, `vuln` e `bug`. A: nenhum. B: baixo. C: alto. D: crítico. E: bloqueante. Pontos sensíveis (`hotspot`) não mexem nas notas.
- **Manutenibilidade**: tempo estimado para corrigir os code smells dividido pelo custo de escrever o código (30 s por linha). A: até 5%. B: até 10%. C: até 20%. D: até 50%. E: acima disso.

Regras combinadas olham o arquivo inteiro: S061 (script de instalação com rede, shell ou execução dinâmica), S080 (lê segredos e acessa a rede), S081 (bloco codificado grande com `eval`), S052 (levanta vários dados da máquina num arquivo com rede).

## Dependências e vulnerabilidades

Arquivos lidos:

| Stack | Arquivos | Versão resolvida por trava |
| --- | --- | --- |
| npm | `package.json` | `package-lock.json`, `npm-shrinkwrap.json` (inclui transitivas) |
| PyPI | `requirements*.txt`, `pyproject.toml` (PEP 621, grupos e Poetry) | não |
| crates.io | `Cargo.toml` | `Cargo.lock` (inclui transitivas) |
| NuGet | `.csproj`, `.fsproj`, `.vbproj`, `Directory.Packages.props`, `Directory.Build.props`, `packages.config` | não |
| Packagist | `composer.json` | não |
| Go | `go.mod` | o próprio `go.mod` já fixa as versões |
| Maven | `pom.xml` (com propriedades `${...}`) | não |
| RubyGems | `Gemfile` | não |

Sem `--offline`, o scanner consulta o [OSV](https://osv.dev) e mostra, por dependência, as vulnerabilidades abertas na versão em uso, com gravidade e a versão que corrige. Só dá para consultar quando a versão exata é conhecida (declarada com versão fixa ou resolvida por um arquivo de trava). As demais aparecem como "versão não fixada".

## Privacidade

O que o scanner garante:

1. **O código não sai da máquina.** A análise roda toda localmente, com o algoritmo do próprio scanner. Não existe modo que envie código-fonte, trechos ou conteúdo de arquivos.
2. **Sem `--upload`, nada vai para o painel Molosk.** O envio é opcional e pedido a cada execução.
3. **`--offline` não faz nenhuma chamada de rede.**
4. **O que vai para o OSV** (quando não está em `--offline`): só o ecossistema, o nome e a versão das dependências. Nada do projeto: nem nome, nem caminho, nem código, nem o token do painel.
5. **Bibliotecas privadas nunca são consultadas.** As dependências que casam com os padrões `private` do `molosk.toml` não são enviadas ao OSV nem a outro serviço externo, e aparecem como "privada" no relatório. Dependências locais (caminho, git, workspace) também não são consultadas.
6. **O que vai para o painel com `--upload`**: o corpo `molosk.scan/1`, montado campo a campo:
   - projeto: nome, endereço do repositório (sem usuário e senha), branch e commit;
   - scanner: versão, sistema e arquitetura;
   - notas, métricas, contagens por tipo e gravidade, contagens por regra;
   - lista de dependências: ecossistema, nome, versão, uso (`prod`/`dev`), direta ou transitiva e o arquivo que a declara;
   - `findings`: `null`. Com `--with-locations`, a lista de `{ rule, file, line }`.

   Nunca vão: trechos de código, conteúdo de arquivos, a pasta local, os detalhes das vulnerabilidades. As bibliotecas privadas entram na lista de dependências do envio, porque o painel mostra a você as suas; pelo contrato da plataforma elas ficam só no documento do usuário dono e nunca entram na base pública.
7. **O token fica fora do projeto.** `molosk login` grava o endereço e o token na pasta de configuração do usuário. O `molosk.toml` não aceita token.
8. **Segredos encontrados não são copiados.** Nas regras V001 e V002 o valor é ocultado até no relatório local.

Para conferir: `molosk scan --offline` não abre conexão nenhuma, e os testes em `tests/cli.rs` verificam, contra um servidor local, exatamente o que é enviado ao OSV e ao painel.

## Configuração

### `molosk.toml` (no projeto)

`molosk init` cria o arquivo comentado. Campos:

```toml
server = "https://molosk.exemplo.com.br"   # painel, usado só com --upload
project = "meu-projeto"                     # nome no painel; padrão: nome da pasta
lang = "pt-BR"                              # idioma da saída: pt-BR, en ou es; padrão: o do sistema

exclude = ["legacy/**", "**/*.generated.cs"]

# bibliotecas internas: nunca consultadas fora da máquina. Aceita * e ?.
# prefixo opcional do stack: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = ["@minha-empresa/*", "nuget:MinhaEmpresa.*"]

[gate]
fail_on = "critical"       # blocker, critical, major ou minor
fail_on_rating = "D"       # A a E
```

As opções da linha de comando têm prioridade sobre o arquivo.

### Acesso ao painel

Ordem de busca do endereço: `--server`, `MOLOSK_SERVER`, `molosk.toml`, `molosk login`. Do token: `--token`, `MOLOSK_TOKEN`, `molosk login`.

`molosk login` valida o token em `GET /api/v1/whoami` e grava `config.toml` em:

- Linux: `$XDG_CONFIG_HOME/molosk` ou `~/.config/molosk` (permissão 600)
- macOS: `~/Library/Application Support/molosk` (permissão 600)
- Windows: `%APPDATA%\molosk`

`MOLOSK_CONFIG_DIR` troca a pasta. Em CI, prefira as variáveis `MOLOSK_SERVER` e `MOLOSK_TOKEN`.

### Variáveis de ambiente

| Variável | Uso |
| --- | --- |
| `MOLOSK_SERVER`, `MOLOSK_TOKEN` | Painel e token para `--upload` e `login`. |
| `MOLOSK_CONFIG_DIR` | Pasta de configuração do usuário. |
| `MOLOSK_LANG` | Idioma da saída: `pt-BR`, `en` ou `es`. Perde só para `--lang`. |
| `LC_ALL`, `LC_MESSAGES`, `LANG` | Idioma do sistema, usado quando não há `--lang`, `MOLOSK_LANG` nem `lang` no `molosk.toml`. |
| `MOLOSK_OSV_URL` | Endereço de um espelho do OSV (padrão `https://api.osv.dev`). |
| `NO_COLOR` | Desliga as cores. `FORCE_COLOR` liga mesmo fora de um terminal. |
| `MOLOSK_TIMING` | Com `1`, mostra no fim o tempo gasto por regra (diagnóstico). |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy para as chamadas de rede. |

## Códigos de saída

| Código | Significado |
| --- | --- |
| 0 | Análise concluída. Portões de qualidade aprovados ou não configurados. |
| 1 | Portão de qualidade reprovado (`--fail-on`, `--fail-on-rating` ou `[gate]` do `molosk.toml`). No `molosk readme --check`: o README precisa mudar. |
| 2 | Erro de uso ou de configuração: argumento inválido, `molosk.toml` inválido, idioma desconhecido, `--upload` sem servidor ou token. |
| 3 | Falha na análise: pasta não encontrada, erro ao gravar o relatório. |
| 4 | Falha no envio ao painel ou na validação do token. O relatório local sai mesmo assim. |

Se o portão reprova e o envio também falha, o código é 1. Falha na consulta ao OSV não muda o código de saída: o relatório avisa que as vulnerabilidades não foram consultadas.

## Limites

- **A análise é estática e por heurísticas** (expressões regulares linha a linha e medidas do arquivo). Não há análise de fluxo de dados nem de tipos. **Falsos positivos e falsos negativos acontecem.** Trate os achados como pontos a revisar, não como prova.
- Arquivos que descrevem os próprios padrões (catálogos de regras, listas de assinaturas, material de treinamento de segurança) disparam as regras que descrevem. Use `exclude` para eles.
- Comentários de bloco são reconhecidos de forma simples (linha a linha); textos de várias linhas (template strings, docstrings) são lidos como código.
- A complexidade é a contagem de pontos de decisão por arquivo, e as funções são contadas por palavras-chave. Os números servem para comparar versões do mesmo projeto, não para comparar com outras ferramentas.
- A duplicação compara blocos de 8 linhas iguais (sem espaços nas pontas), no projeto inteiro.
- Linguagens fora da lista (Java, Go, PHP, Ruby, Kotlin, Swift, C/C++...) ainda não têm regras de código; as dependências de Maven, Go, Composer e RubyGems são lidas.
- Sem arquivo de trava, só versões declaradas de forma exata são consultadas no OSV. `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Gemfile.lock`, `composer.lock`, Gradle, Swift e Dart ainda não são lidos.
- Até 20.000 arquivos de código e 400 arquivos de dependências por execução; até 600 vulnerabilidades com detalhes.
- No envio ao painel: corpo de até 2 MB, 20.000 dependências e 20.000 localizações de achados. O que passar disso fica de fora, com aviso. Dependências com nome fora do padrão aceito pela API (com espaço, por exemplo) também ficam de fora do envio.
- A nota de reputação das bibliotecas (0 a 100) é calculada pela plataforma Molosk depois do envio. O scanner local mostra as vulnerabilidades conhecidas, não a reputação.
- O binário traz, dentro dele, as expressões que descrevem técnicas de malware. Alguns antivírus no Windows podem marcar um binário sem assinatura digital como suspeito (falso positivo). Se acontecer, peça à equipe de segurança da sua empresa uma exceção para o arquivo, ou assine o binário.
- As mensagens de erro de argumentos (geradas pela biblioteca de linha de comando) saem em inglês.

## Desenvolvimento

```sh
cargo test      # testes de unidade e de ponta a ponta (rodam o binário contra tests/fixtures)
cargo clippy --all-targets
cargo run -- scan tests/fixtures/node-suspeito --offline
```

Organização do código:

| Arquivo | Papel |
| --- | --- |
| `src/rules_data.rs` | Catálogo de regras. **Gerado** por `tools/gen-rules.mjs` a partir do catálogo oficial do Molosk; não edite à mão. |
| `src/rules.rs` | Tipos, gravidades, notas e compilação das expressões. |
| `src/analyze.rs` | Análise de um arquivo. |
| `src/engine.rs` | Soma dos arquivos: duplicação, regras combinadas, métricas, notas. |
| `src/walk.rs` | Percorre a pasta respeitando `.gitignore` e exclusões. |
| `src/manifest.rs` | Leitura dos arquivos de dependências e de trava. |
| `src/osv.rs` | Consulta de vulnerabilidades. |
| `src/upload.rs` | Corpo `molosk.scan/1` e chamadas ao painel. |
| `src/report/` | Saídas `text`, `json`, `sarif` e `html`. |
| `src/banner.rs` | Banners SVG (modelos, temas) e o resumo em Markdown da pipeline. |
| `src/readme.rs` | Bloco dos banners no README, entre os marcadores. |
| `install.sh`, `install.ps1` | Instaladores de uma linha (Linux/macOS e Windows). |
| `Dockerfile` | Imagem do scanner, `linux/amd64` e `linux/arm64`. |
| `src/config.rs` | `molosk.toml` e credenciais do usuário. |
| `src/i18n/` | Idiomas: escolha do idioma (`mod.rs`), mensagens (`pt_br.rs`, `en.rs`, `es.rs`) e traduções do catálogo de regras (`rules.en.json`, `rules.es.json`). |

Para atualizar o catálogo de regras a partir da plataforma:

```sh
node tools/gen-rules.mjs caminho/para/collector/rules.mjs > src/rules_data.rs
cargo test
```

O gerador avisa (na saída de erro) quais regras estão sem tradução em `src/i18n/rules.en.json` e `rules.es.json`, e `cargo test` falha enquanto faltar alguma.

Para mexer nos textos:

- Mensagens: cada texto tem uma chave em `src/i18n/pt_br.rs` (a referência), `en.rs` e `es.rs`, com parâmetros no formato `{nome}`. No código, `t!("chave")` ou `t!("chave", nome = valor)`. Os testes exigem as mesmas chaves e os mesmos parâmetros nos três arquivos; se uma chave faltar em tempo de execução, sai o texto em pt-BR.
- Regras: o pt-BR vem do catálogo (`rules_data.rs`, gerado). As traduções de título, descrição, grupo, tipo, gravidade e nota ficam em `src/i18n/rules.<idioma>.json`, indexadas pelo id.
- Idioma novo: uma variante em `Lang` (`src/i18n/mod.rs`), uma tabela de mensagens e um `rules.<idioma>.json`.

## Licença

A definir pelo proprietário. Veja [LICENSE](LICENSE).
