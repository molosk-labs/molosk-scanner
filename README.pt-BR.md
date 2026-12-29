<div align="center">
  <img src="docs/assets/logo.svg" alt="Logotipo do Molosk Scanner" width="112" />
  <h1>Molosk Scanner</h1>
  <p><strong>O cão de guarda do seu código, do commit ao deploy</strong></p>
  <p>Encontre código suspeito, segredos esquecidos, bugs e dependências vulneráveis direto da linha de comando.<br/>A análise roda na sua máquina, e nenhum código sai dela sem você pedir.</p>

  <p>
    <a href="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml"><img alt="Build e release" src="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml/badge.svg?branch=main"></a>
    <a href="https://github.com/molosk-labs/molosk-scanner/releases/latest"><img alt="Versão mais recente" src="https://img.shields.io/github/v/release/molosk-labs/molosk-scanner?label=Release&color=2E9E5B"></a>
    <a href="docs/installation.md#docker"><img alt="Docker" src="https://img.shields.io/badge/Docker-amd64_%7C_arm64-2496ED?logo=docker&logoColor=white"></a>
    <a href="docs/rules.md"><img alt="Regras" src="https://img.shields.io/badge/Rules-303-5ED6FF"></a>
    <a href="docs/output.md"><img alt="Relatórios" src="https://img.shields.io/badge/Reports-text_%7C_JSON_%7C_SARIF_%7C_HTML-7C3AED"></a>
  </p>

  <p>
    <a href="https://molosk.com"><strong>molosk.com</strong></a> ·
    <a href="https://molosk.com/#how-it-works">Como funciona</a> ·
    <a href="https://app.molosk.com/sign-up">Criar uma conta</a> ·
    <a href="#documentação">Documentação</a>
  </p>

  <p><a href="README.md">English</a> · <strong>Português (Brasil)</strong> · <a href="README.es.md">Español</a> · <a href="README.de.md">Deutsch</a> · <a href="README.fr.md">Français</a> · <a href="README.zh-CN.md">简体中文</a></p>
</div>

O Molosk Scanner é um único binário, escrito em Rust, que analisa um projeto **na sua própria máquina ou no runner de CI**. Ele faz o que os scanners de qualidade de código costumam fazer e acrescenta mais um tipo de regra: **suspeita**, ou seja, as técnicas usadas para esconder código malicioso dentro de pacotes.

Ele funciona sozinho, sem conta. Conectado ao [molosk.com](https://molosk.com), mostra também a reputação de cada biblioteca, o histórico de cada projeto e um relatório público que você pode linkar no seu README.

<p align="center">
  <img src="docs/assets/scan.svg" alt="Saída do molosk scan em um projeto de exemplo: notas, achados, dependências e veredito" width="92%" />
</p>

<sub>Saída real do projeto de exemplo em <a href="tests/fixtures/suspicious-node"><code>tests/fixtures/suspicious-node</code></a>, um pacote npm inofensivo e propositalmente cheio de falhas. Alguns achados foram omitidos nos pontos indicados.</sub>

## Destaques

- **Comportamento suspeito**: 43 regras para ofuscação, execução dinâmica, downloads em tempo de execução, coleta de segredos, hooks de instalação, persistência e mineração.
- **Qualidade de código**: vulnerabilidades, pontos sensíveis de segurança, bugs e code smells. São 303 regras no total, resumidas em quatro notas de A a E.
- **35 linguagens e tipos de arquivo**: JavaScript, TypeScript, Python, Rust, C#, Java, Kotlin, Go, PHP, Ruby, Swift, C, C++ e outras, além de Dockerfile, Kubernetes, Terraform, CloudFormation e pipelines.
- **Do seu jeito**: ligue e desligue regras, mude severidades e limites, deixe achados de fora com um motivo e escreva regras próprias no `molosk.toml`. As regras são mapeadas para OWASP, CWE, PCI DSS, CERT e MISRA.
- **Dependências de 11 ecossistemas**: npm, PyPI, crates.io, NuGet, Packagist, Go, Maven, RubyGems, Pub, Swift e Hex, com as vulnerabilidades conhecidas do [OSV](https://osv.dev), a versão que corrige cada uma, as licenças e a lista de componentes (SBOM).
- **Feito para pipelines**: portões de qualidade, códigos de saída estáveis, JSON, SARIF 2.1.0, resumo da execução e um banner vivo para o README.
- **Privado desde a concepção**: seus arquivos nunca são enviados, as linhas de um achado só vão com `--with-code`, bibliotecas privadas nunca são consultadas fora, e com `--offline` não há nenhuma chamada de rede.
- **Seis idiomas**: inglês por padrão, além de português do Brasil, espanhol, alemão, francês e chinês simplificado.

## Início rápido

**1. Instale**

Linux (x86_64 e ARM64):

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

Ou use a imagem Docker pública, sem instalar nada:

```sh
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner scan . --project my-app
```

Os instaladores conferem o SHA-256 do download e nunca pedem privilégios de administrador. Docker Compose, macOS, versões fixas e compilação a partir do código-fonte estão em [Installation](docs/installation.md).

**2. Analise**

```sh
molosk scan                                # a pasta atual
molosk scan path/to/project --offline      # sem nenhuma chamada de rede
molosk scan --format html -o report.html   # relatório em um único arquivo
molosk scan --fail-on critical             # para CI: código de saída 1 se houver achado crítico
```

**3. Veja a reputação das suas bibliotecas** (opcional, exige uma conta): siga [Uso com o molosk.com](#uso-com-o-moloskcom).

## Como funciona

```mermaid
flowchart LR
    subgraph local["Sua máquina ou runner de CI"]
        A[Projeto] --> B[molosk scan]
        B --> C[Regras de código]
        B --> D[Arquivos de dependências]
        C --> E[Notas, achados<br/>e portão de qualidade]
        D --> E
        E --> F[Relatório · banners<br/>· código de saída]
    end
    D -. ecossistema, nome, versão .-> O[(OSV)]
    E -. somente com --upload:<br/>métricas, sem código por padrão .-> P
    subgraph molosk["molosk.com"]
        P[Análise de reputação] --> Q[Painel · histórico<br/>· relatório público]
    end
    Q -. resultado: nota e totais .-> B
```

1. **Análise.** O scanner percorre a pasta, respeitando o `.gitignore`, e aplica as próprias regras ao código.
2. **Consulta.** Ele lê os arquivos de dependências e pergunta ao OSV quais são as vulnerabilidades conhecidas de cada versão fixada.
3. **Relatório.** Você recebe quatro notas, os achados com `file:line` e um veredito. O portão de qualidade define o código de saída.
4. **Análise na plataforma**, somente com `--upload`. O Molosk calcula a reputação de cada biblioteca, e **o scanner espera essa análise terminar** antes de encerrar.

Tudo até o passo 3 acontece localmente. As setas pontilhadas são o único tráfego de rede. Há uma explicação visual em [molosk.com/#how-it-works](https://molosk.com/#how-it-works).

## Uso com o molosk.com

| | Somente o scanner | Com uma conta no [molosk.com](https://molosk.com/#platform) |
| --- | :---: | :---: |
| Notas, achados e portões de qualidade | ✓ | ✓ |
| Vulnerabilidades conhecidas das dependências | ✓ | ✓ |
| Reputação de cada biblioteca, de 0 a 100, com os motivos | | ✓ |
| Histórico do projeto, envio após envio | | ✓ |
| Mapa de dependências em 3D | | ✓ |
| Relatório público e selo atualizado para o README | | ✓ |

### Passo a passo

1. **Crie sua conta** em [app.molosk.com/sign-up](https://app.molosk.com/sign-up).
2. **Crie um token do scanner** em [Painel → Tokens](https://app.molosk.com/dashboard/tokens). Ele é exibido uma única vez.
3. **Conecte o scanner.** O token é solicitado sem aparecer na tela e fica guardado fora do projeto:

   ```sh
   molosk login --server https://app.molosk.com
   ```

4. **Analise e envie**:

   ```sh
   molosk scan --upload --lang pt-BR
   ```

   ```text
   molosk: resultados enviados ao painel (análise 66f0c0ffee0000000000abcd).
   molosk: esperando a plataforma concluir a análise (até 30 min; use --no-wait para não esperar)
   molosk: análise da plataforma concluída em 42 s · reputação 87/100 (requer atenção) · bibliotecas: 48 públicas, 2 privadas · 3 com vulnerabilidades abertas
   ```

5. **Abra o resultado** no seu [painel](https://app.molosk.com/dashboard). Para compartilhar, acrescente `--banner vulns`: a análise abre um relatório público do projeto, e o banner do README leva até ele.

### Espera pela análise

Por padrão, `molosk scan --upload` só termina quando a análise da plataforma está completa. Assim, um pipeline que termina verde realmente tem o resultado.

| Opção | Efeito |
| --- | --- |
| *(padrão)* | Espera até 30 minutos. Se a análise falhar, for cancelada ou demorar mais, o código de saída é 4. |
| `--wait-timeout 2h` | Altera o limite: `90s`, `45m`, `2h`. |
| `--no-wait` | Encerra logo após o envio. A análise continua no painel. |

O que é enviado, e o que nunca é, está em [Privacidade e segurança](#privacidade-e-segurança).

## Integração contínua

Um job completo do GitHub Actions. Guarde o token no secret `MOLOSK_TOKEN`:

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
    steps:
      - uses: actions/checkout@v4
      - name: Instalar o Molosk Scanner
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: Analisar
        run: molosk scan . --fail-on critical --summary "$GITHUB_STEP_SUMMARY"
      - name: Enviar os resultados ao molosk.com e esperar a análise
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

A [página de instalação](https://app.molosk.com/dashboard/install) do painel monta esse arquivo para você, com os portões e banners que escolher. Azure DevOps, GitLab CI, SARIF e atualização automática do README estão em [Continuous integration](docs/ci.md).

| Código de saída | Significado |
| :---: | --- |
| 0 | Análise concluída, portões de qualidade aprovados. |
| 1 | Portão de qualidade reprovado. |
| 2 | Erro de uso ou de configuração. |
| 3 | A própria análise falhou. |
| 4 | O envio falhou, ou a plataforma não concluiu a análise. |

## Banners para o README

```sh
molosk scan --upload --banner summary,vulns   # envia os resultados e abre o relatório público
molosk readme                                 # adiciona ou atualiza o banner no README.md
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-summary-light.svg">
    <img src="docs/assets/banners/molosk-summary.svg" alt="Banner de resumo: notas, vulnerabilidades, bibliotecas e achados no código" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-grade-light.svg"><img src="docs/assets/banners/molosk-grade.svg" alt="Selo da nota geral"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-vulns-light.svg"><img src="docs/assets/banners/molosk-vulns.svg" alt="Selo de vulnerabilidades"></picture>
</p>

A imagem vem do molosk.com, acompanha cada análise nova sem commit e leva ao relatório público do projeto.

> [!IMPORTANT]
> Isso abre uma página que qualquer pessoa com o endereço pode ler: notas, totais e as vulnerabilidades conhecidas das suas bibliotecas públicas. Para deixar tudo local, acrescente `--banner-local`: os banners viram arquivos SVG no seu repositório e **nenhum relatório é aberto**. Você também pode desligar o relatório no painel quando quiser, e o scanner nunca liga de novo.

As duas formas e os sete modelos estão em [README banners](docs/banners.md).

## Privacidade e segurança

| Destino | Quando | O que é enviado |
| --- | --- | --- |
| Nenhum | Com `--offline` | Nada. |
| [OSV](https://osv.dev) | Por padrão | Ecossistema, nome e versão de cada dependência pública. Nunca as suas bibliotecas privadas. |
| [molosk.com](https://molosk.com/#privacy) | Somente com `--upload` | Nome do projeto, endereço do repositório, branch e commit, notas, métricas, contagens e a lista de dependências. |
| Qualquer pessoa com o endereço | Somente com `--upload --banner`, sem `--banner-local` | O [relatório público](docs/banners.md): nome do projeto, endereço do repositório, notas, totais e vulnerabilidades conhecidas das bibliotecas públicas. |
| Qualquer um | Nunca | Arquivos inteiros e o caminho local do projeto. |

- Suas bibliotecas privadas aparecem somente no seu painel e nunca entram no catálogo público.
- `--with-locations` acrescenta ao envio a regra, o arquivo e a linha de cada achado. Vem desativado por padrão.
- `--with-code` acrescenta também as poucas linhas de código em volta de cada achado, para o painel mostrar e explicar. Vem desativado por padrão. Valores com cara de segredo são escondidos antes do envio, mas nenhum filtro reconhece todos os segredos. Só você vê essas linhas: elas não aparecem no relatório público, para outros usuários nem nas telas dos administradores.
- O token vai apenas para o endereço que você escolheu, somente por `https://`, e um projeto analisado não consegue redirecioná-lo.

A lista completa, com as proteções contra repositórios hostis, está em [Security model](docs/security.md). Veja também a [política de privacidade](https://molosk.com/privacy) e os [termos de uso](https://molosk.com/terms) da plataforma.

## Idiomas

Tudo sai em inglês, em qualquer máquina, a menos que você peça outro idioma: o idioma do sistema não é usado.

```sh
molosk scan --lang de            # nesta execução
export MOLOSK_LANG=fr            # neste shell ou pipeline
```

Para definir o idioma de um projeto, escreva `lang = "zh-CN"` no `molosk.toml`. Valores: `en`, `pt-BR`, `es`, `de`, `fr`, `zh-CN`. Os ids das regras, os campos do JSON e os códigos de saída são iguais em todos os idiomas.

## Documentação

Os guias abaixo estão disponíveis apenas em inglês.

| Guia | Conteúdo |
| --- | --- |
| [Installation](docs/installation.md) | Instaladores, Docker e Compose, plataformas suportadas, compilação a partir do código-fonte |
| [Command reference](docs/cli.md) | Comandos, opções, idiomas, arquivos analisados, códigos de saída |
| [Configuration](docs/configuration.md) | `molosk.toml`: regras, exceções, limites, regras próprias, portão de qualidade; bibliotecas privadas, acesso ao painel, variáveis de ambiente |
| [Continuous integration](docs/ci.md) | GitHub Actions, Azure DevOps, GitLab CI |
| [Report formats](docs/output.md) | Texto, esquema do JSON, SARIF, HTML |
| [README banners](docs/banners.md) | Modelos, temas, o bloco no README, o resumo do pipeline |
| [Rules and limits](docs/rules.md) | Tipos de regra, gravidades, notas, arquivos de dependências, limitações conhecidas |
| [Security model](docs/security.md) | O que sai da máquina e como o scanner se protege |
| [Development](docs/development.md) | Arquitetura, testes, traduções, pull requests |
| [molosk.com](https://molosk.com) | A plataforma: [recursos](https://molosk.com/#features), [scanner](https://molosk.com/#scanner), [como funciona](https://molosk.com/#how-it-works) |

## Vale saber

A análise é estática e heurística, portanto há falsos positivos e falsos negativos: trate os achados como pontos a revisar, não como prova. As regras de código cobrem 35 linguagens e tipos de arquivo (`molosk rules --languages` mostra a lista); JavaScript, TypeScript, Python, Rust, C# e shell são as testadas há mais tempo. As demais limitações estão em [Rules and limits](docs/rules.md#limits).

## Como contribuir

Relatos de bugs e propostas são bem-vindos nas [GitHub Issues](https://github.com/molosk-labs/molosk-scanner/issues). Antes de abrir um pull request, leia [Development](docs/development.md#before-opening-a-pull-request).

## Licença

A licença ainda não foi escolhida. Até que uma seja publicada, todos os direitos são reservados. Veja [LICENSE](LICENSE).
