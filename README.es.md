<div align="center">
  <img src="docs/assets/logo.svg" alt="Logotipo de Molosk Scanner" width="112" />
  <h1>Molosk Scanner</h1>
  <p><strong>El perro guardián de su código, del commit al deploy</strong></p>
  <p>Encuentre código sospechoso, secretos olvidados, bugs y dependencias vulnerables desde la línea de comandos.<br/>El análisis se ejecuta en su máquina, y ningún código sale de ella si usted no lo pide.</p>

  <p>
    <a href="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml"><img alt="Compilación y publicación" src="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml/badge.svg?branch=main"></a>
    <a href="https://github.com/molosk-labs/molosk-scanner/releases/latest"><img alt="Última versión" src="https://img.shields.io/github/v/release/molosk-labs/molosk-scanner?label=Release&color=2E9E5B"></a>
    <a href="docs/installation.md#docker"><img alt="Docker" src="https://img.shields.io/badge/Docker-amd64_%7C_arm64-2496ED?logo=docker&logoColor=white"></a>
    <a href="docs/rules.md"><img alt="Reglas" src="https://img.shields.io/badge/Rules-303-5ED6FF"></a>
    <a href="docs/output.md"><img alt="Informes" src="https://img.shields.io/badge/Reports-text_%7C_JSON_%7C_SARIF_%7C_HTML-7C3AED"></a>
  </p>

  <p>
    <a href="https://molosk.com"><strong>molosk.com</strong></a> ·
    <a href="https://molosk.com/#how-it-works">Cómo funciona</a> ·
    <a href="https://app.molosk.com/sign-up">Crear una cuenta</a> ·
    <a href="#documentación">Documentación</a>
  </p>

  <p><a href="README.md">English</a> · <a href="README.pt-BR.md">Português (Brasil)</a> · <strong>Español</strong> · <a href="README.de.md">Deutsch</a> · <a href="README.fr.md">Français</a> · <a href="README.zh-CN.md">简体中文</a></p>
</div>

Molosk Scanner es un único binario, escrito en Rust, que analiza un proyecto **en su propia máquina o en el runner de CI**. Cubre lo que suelen hacer los analizadores de calidad de código y añade un tipo de regla más: la **sospecha**, es decir, las técnicas que se usan para ocultar código malicioso dentro de los paquetes.

Funciona por sí solo, sin cuenta. Conectado a [molosk.com](https://molosk.com), ofrece además la reputación de cada biblioteca, el historial de cada proyecto y un informe público que puede enlazar desde su README.

<p align="center">
  <img src="docs/assets/scan.svg" alt="Salida de molosk scan en un proyecto de ejemplo: notas, hallazgos, dependencias y veredicto" width="92%" />
</p>

<sub>Salida real del proyecto de ejemplo en <a href="tests/fixtures/suspicious-node"><code>tests/fixtures/suspicious-node</code></a>, un paquete npm inofensivo y con fallos puestos a propósito. Se omiten algunos hallazgos donde se indica.</sub>

## Características principales

- **Comportamiento sospechoso**: 43 reglas sobre ofuscación, ejecución dinámica, descargas en tiempo de ejecución, recolección de secretos, hooks de instalación, persistencia y minería.
- **Calidad del código**: vulnerabilidades, puntos críticos de seguridad, bugs y code smells. Son 303 reglas en total, resumidas en cuatro notas de la A a la E.
- **35 lenguajes y tipos de archivo**: JavaScript, TypeScript, Python, Rust, C#, Java, Kotlin, Go, PHP, Ruby, Swift, C, C++ y otros, además de Dockerfile, Kubernetes, Terraform, CloudFormation y pipelines.
- **A su medida**: active y desactive reglas, cambie severidades y límites, deje hallazgos fuera con un motivo y escriba reglas propias en `molosk.toml`. Las reglas se corresponden con OWASP, CWE, PCI DSS, CERT y MISRA.
- **Dependencias de 11 ecosistemas**: npm, PyPI, crates.io, NuGet, Packagist, Go, Maven, RubyGems, Pub, Swift y Hex, con las vulnerabilidades conocidas de [OSV](https://osv.dev), la versión que corrige cada una, las licencias y la lista de componentes (SBOM).
- **Pensado para pipelines**: puertas de calidad, códigos de salida estables, JSON, SARIF 2.1.0, resumen de la ejecución y un banner vivo para el README.
- **Privado por diseño**: sus archivos nunca se envían, las líneas de un hallazgo solo van con `--with-code`, las bibliotecas privadas nunca se consultan fuera y con `--offline` no se hace ninguna llamada de red.
- **Seis idiomas**: inglés de forma predeterminada, además de portugués de Brasil, español, alemán, francés y chino simplificado.

## Inicio rápido

**1. Instale**

Linux (x86_64 y ARM64):

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

O use la imagen pública de Docker, sin instalar nada:

```sh
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner scan . --project my-app
```

Los instaladores verifican el SHA-256 de la descarga y nunca piden permisos de administrador. Docker Compose, macOS, las versiones fijas y la compilación desde el código fuente se explican en [Installation](docs/installation.md).

**2. Analice**

```sh
molosk scan                                # la carpeta actual
molosk scan path/to/project --offline      # ninguna llamada de red
molosk scan --format html -o report.html   # un informe en un solo archivo
molosk scan --fail-on critical             # para CI: código de salida 1 ante un hallazgo crítico
```

**3. Consulte la reputación de sus bibliotecas** (opcional, requiere una cuenta): siga [Uso con molosk.com](#uso-con-moloskcom).

## Cómo funciona

```mermaid
flowchart LR
    subgraph local["Su máquina o runner de CI"]
        A[Proyecto] --> B[molosk scan]
        B --> C[Reglas de código]
        B --> D[Archivos de dependencias]
        C --> E[Notas, hallazgos<br/>y puerta de calidad]
        D --> E
        E --> F[Informe · banners<br/>· código de salida]
    end
    D -. ecosistema, nombre, versión .-> O[(OSV)]
    E -. solo con --upload:<br/>métricas, sin código por defecto .-> P
    subgraph molosk["molosk.com"]
        P[Análisis de reputación] --> Q[Panel · historial<br/>· informe público]
    end
    Q -. resultado: puntuación y totales .-> B
```

1. **Análisis.** El escáner recorre la carpeta, respetando `.gitignore`, y aplica sus propias reglas al código.
2. **Consulta.** Lee los archivos de dependencias y pregunta a OSV por las vulnerabilidades conocidas de cada versión fijada.
3. **Informe.** Usted obtiene cuatro notas, los hallazgos con `file:line` y un veredicto. La puerta de calidad determina el código de salida.
4. **Análisis en la plataforma**, solo con `--upload`. Molosk calcula la reputación de cada biblioteca y **el escáner espera a que ese análisis termine** antes de finalizar.

Todo hasta el paso 3 ocurre de forma local. Las flechas punteadas son el único tráfico de red. Hay un recorrido visual en [molosk.com/#how-it-works](https://molosk.com/#how-it-works).

## Uso con molosk.com

| | Solo el escáner | Con una cuenta de [molosk.com](https://molosk.com/#platform) |
| --- | :---: | :---: |
| Notas, hallazgos y puertas de calidad | ✓ | ✓ |
| Vulnerabilidades conocidas de las dependencias | ✓ | ✓ |
| Reputación de cada biblioteca, de 0 a 100, con sus motivos | | ✓ |
| Historial del proyecto, envío tras envío | | ✓ |
| Mapa de dependencias en 3D | | ✓ |
| Informe público e insignia actualizada para el README | | ✓ |

### Paso a paso

1. **Cree su cuenta** en [app.molosk.com/sign-up](https://app.molosk.com/sign-up).
2. **Cree un token del escáner** en [Panel → Tokens](https://app.molosk.com/dashboard/tokens). Se muestra una sola vez.
3. **Conecte el escáner.** El token se solicita sin mostrarlo en pantalla y se guarda fuera del proyecto:

   ```sh
   molosk login --server https://app.molosk.com
   ```

4. **Analice y envíe**:

   ```sh
   molosk scan --upload --lang es
   ```

   ```text
   molosk: resultados enviados al panel (análisis 66f0c0ffee0000000000abcd).
   molosk: esperando a que la plataforma termine el análisis (hasta 30 min; use --no-wait para no esperar)
   molosk: análisis de la plataforma terminado en 42 s · reputación 87/100 (requiere atención) · bibliotecas: 48 públicas, 2 privadas · 3 con vulnerabilidades abiertas
   ```

5. **Abra el resultado** en su [panel](https://app.molosk.com/dashboard). Para compartirlo, añada `--banner vulns`: el análisis abre un informe público del proyecto y el banner del README enlaza a él.

### Espera del análisis

De forma predeterminada, `molosk scan --upload` termina solo cuando el análisis de la plataforma está completo, de modo que un pipeline que acaba en verde tiene realmente su resultado.

| Opción | Efecto |
| --- | --- |
| *(predeterminado)* | Espera hasta 30 minutos. Si el análisis falla, se cancela o tarda más, el código de salida es 4. |
| `--wait-timeout 2h` | Cambia el límite: `90s`, `45m`, `2h`. |
| `--no-wait` | Termina justo después del envío. El análisis continúa en el panel. |

Lo que se envía, y lo que nunca se envía, se detalla en [Privacidad y seguridad](#privacidad-y-seguridad).

## Integración continua

Un job completo de GitHub Actions. Guarde el token en el secret `MOLOSK_TOKEN`:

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
      - name: Instalar Molosk Scanner
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: Analizar
        run: molosk scan . --fail-on critical --summary "$GITHUB_STEP_SUMMARY"
      - name: Enviar los resultados a molosk.com y esperar el análisis
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

La [página de instalación](https://app.molosk.com/dashboard/install) del panel genera este archivo por usted, con las puertas de calidad y los banners que elija. Azure DevOps, GitLab CI, SARIF y la actualización automática del README se explican en [Continuous integration](docs/ci.md).

| Código de salida | Significado |
| :---: | --- |
| 0 | Análisis completo, puertas de calidad superadas. |
| 1 | Puerta de calidad no superada. |
| 2 | Error de uso o de configuración. |
| 3 | El propio análisis falló. |
| 4 | El envío falló o la plataforma no terminó el análisis. |

## Banners para el README

```sh
molosk scan --upload --banner summary,vulns   # envía los resultados y abre el informe público
molosk readme                                 # añade o actualiza el banner en README.md
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-summary-light.svg">
    <img src="docs/assets/banners/molosk-summary.svg" alt="Banner de resumen: notas, vulnerabilidades, bibliotecas y hallazgos en el código" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-grade-light.svg"><img src="docs/assets/banners/molosk-grade.svg" alt="Insignia de la nota general"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-vulns-light.svg"><img src="docs/assets/banners/molosk-vulns.svg" alt="Insignia de vulnerabilidades"></picture>
</p>

La imagen viene de molosk.com, sigue cada análisis nuevo sin commit y lleva al informe público del proyecto.

> [!IMPORTANT]
> Esto abre una página que cualquiera con la dirección puede leer: notas, totales y las vulnerabilidades conocidas de sus bibliotecas públicas. Para dejarlo todo local, añada `--banner-local`: los banners pasan a ser archivos SVG en su repositorio y **no se abre ningún informe**. También puede desactivar el informe en el panel cuando quiera, y el escáner nunca lo vuelve a activar.

Las dos formas y los siete modelos están en [README banners](docs/banners.md).

## Privacidad y seguridad

| Destino | Cuándo | Qué se envía |
| --- | --- | --- |
| Ninguno | Con `--offline` | Nada. |
| [OSV](https://osv.dev) | De forma predeterminada | Ecosistema, nombre y versión de cada dependencia pública. Nunca sus bibliotecas privadas. |
| [molosk.com](https://molosk.com/#privacy) | Solo con `--upload` | Nombre del proyecto, dirección del repositorio, rama y commit, notas, métricas, recuentos y la lista de dependencias. |
| Cualquiera con la dirección | Solo con `--upload --banner`, sin `--banner-local` | El [informe público](docs/banners.md): nombre del proyecto, dirección del repositorio, notas, totales y vulnerabilidades conocidas de las bibliotecas públicas. |
| Cualquiera | Nunca | Archivos completos y la ruta local del proyecto. |

- Sus bibliotecas privadas aparecen únicamente en su propio panel y nunca entran en el catálogo público.
- `--with-locations` añade al envío la regla, el archivo y la línea de cada hallazgo. Está desactivado de forma predeterminada.
- `--with-code` añade también las pocas líneas de código alrededor de cada hallazgo, para que el panel las muestre y explique. Está desactivado de forma predeterminada. Los valores que parecen secretos se ocultan antes del envío, pero ningún filtro reconoce todos los secretos. Solo usted ve esas líneas: no aparecen en el informe público, ni para otros usuarios, ni en las pantallas de los administradores.
- El token solo va a la dirección que usted eligió, únicamente por `https://`, y un proyecto analizado no puede redirigirlo.

La lista completa, con las protecciones frente a repositorios hostiles, está en [Security model](docs/security.md). Consulte también la [política de privacidad](https://molosk.com/privacy) y los [términos de uso](https://molosk.com/terms) de la plataforma.

## Idiomas

Todo aparece en inglés, en cualquier máquina, salvo que usted indique otra cosa: el idioma del sistema no se utiliza.

```sh
molosk scan --lang de            # en esta ejecución
export MOLOSK_LANG=fr            # en este shell o pipeline
```

Para fijarlo en un proyecto, escriba `lang = "zh-CN"` en `molosk.toml`. Valores: `en`, `pt-BR`, `es`, `de`, `fr`, `zh-CN`. Los identificadores de las reglas, los campos del JSON y los códigos de salida son iguales en todos los idiomas.

## Documentación

Las siguientes guías están disponibles solo en inglés.

| Guía | Contenido |
| --- | --- |
| [Installation](docs/installation.md) | Instaladores, Docker y Compose, plataformas compatibles, compilación desde el código fuente |
| [Command reference](docs/cli.md) | Comandos, opciones, idiomas, archivos analizados, códigos de salida |
| [Configuration](docs/configuration.md) | `molosk.toml`: reglas, excepciones, límites, reglas propias, puerta de calidad; bibliotecas privadas, acceso al panel, variables de entorno |
| [Continuous integration](docs/ci.md) | GitHub Actions, Azure DevOps, GitLab CI |
| [Report formats](docs/output.md) | Texto, esquema JSON, SARIF, HTML |
| [README banners](docs/banners.md) | Modelos, temas, el bloque del README, el resumen del pipeline |
| [Rules and limits](docs/rules.md) | Tipos de regla, gravedades, notas, archivos de dependencias, limitaciones conocidas |
| [Security model](docs/security.md) | Qué sale de la máquina y cómo se protege el escáner |
| [Development](docs/development.md) | Arquitectura, pruebas, traducciones, pull requests |
| [molosk.com](https://molosk.com) | La plataforma: [funciones](https://molosk.com/#features), [escáner](https://molosk.com/#scanner), [cómo funciona](https://molosk.com/#how-it-works) |

## Conviene saber

El análisis es estático y heurístico, por lo que hay falsos positivos y falsos negativos: trate los hallazgos como puntos que revisar, no como pruebas. Las reglas de código cubren 35 lenguajes y tipos de archivo (`molosk rules --languages` muestra la lista); JavaScript, TypeScript, Python, Rust, C# y shell son los que llevan más tiempo probados. Las demás limitaciones se enumeran en [Rules and limits](docs/rules.md#limits).

## Cómo contribuir

Los informes de errores y las propuestas son bienvenidos en [GitHub Issues](https://github.com/molosk-labs/molosk-scanner/issues). Antes de abrir un pull request, lea [Development](docs/development.md#before-opening-a-pull-request).

## Licencia

Todavía no se ha elegido una licencia. Hasta que se publique una, todos los derechos están reservados. Consulte [LICENSE](LICENSE).
