<div align="center">
  <img src="docs/assets/logo.svg" alt="Logo von Molosk Scanner" width="112" />
  <h1>Molosk Scanner</h1>
  <p><strong>Der Wachhund für Ihre Bibliotheken</strong></p>
  <p>Finden Sie verdächtigen Code, vergessene Geheimnisse, Bugs und anfällige Abhängigkeiten direkt von der Kommandozeile aus.<br/>Die Analyse läuft auf Ihrem Rechner, und kein Code verlässt ihn, solange Sie es nicht verlangen.</p>

  <p>
    <a href="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml"><img alt="Build und Release" src="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml/badge.svg?branch=main"></a>
    <a href="https://github.com/molosk-labs/molosk-scanner/releases/latest"><img alt="Neuestes Release" src="https://img.shields.io/github/v/release/molosk-labs/molosk-scanner?label=Release&color=2E9E5B"></a>
    <a href="docs/installation.md#docker"><img alt="Docker" src="https://img.shields.io/badge/Docker-amd64_%7C_arm64-2496ED?logo=docker&logoColor=white"></a>
    <a href="docs/rules.md"><img alt="Regeln" src="https://img.shields.io/badge/Rules-303-5ED6FF"></a>
    <a href="docs/output.md"><img alt="Berichte" src="https://img.shields.io/badge/Reports-text_%7C_JSON_%7C_SARIF_%7C_HTML-7C3AED"></a>
  </p>

  <p>
    <a href="https://molosk.com"><strong>molosk.com</strong></a> ·
    <a href="https://molosk.com/#how-it-works">So funktioniert es</a> ·
    <a href="https://app.molosk.com/sign-up">Konto erstellen</a> ·
    <a href="#dokumentation">Dokumentation</a>
  </p>

  <p><a href="README.md">English</a> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.es.md">Español</a> · <strong>Deutsch</strong> · <a href="README.fr.md">Français</a> · <a href="README.zh-CN.md">简体中文</a></p>
</div>

Molosk Scanner ist eine einzelne, in Rust geschriebene Binärdatei, die ein Projekt **auf Ihrem eigenen Rechner oder CI-Runner** analysiert. Er deckt ab, was Scanner für Codequalität üblicherweise leisten, und ergänzt einen weiteren Regeltyp: **Verdacht**, also die Techniken, mit denen Schadcode in Paketen versteckt wird.

Er funktioniert eigenständig und ohne Konto. Verbunden mit [molosk.com](https://molosk.com) liefert er zusätzlich die Reputation jeder Bibliothek, den Verlauf jedes Projekts und einen öffentlichen Bericht, den Sie in Ihrer README verlinken können.

<p align="center">
  <img src="docs/assets/scan.svg" alt="Ausgabe von molosk scan für ein Beispielprojekt: Bewertungen, Befunde, Abhängigkeiten und Fazit" width="92%" />
</p>

<sub>Echte Ausgabe für das Beispielprojekt in <a href="tests/fixtures/suspicious-node"><code>tests/fixtures/suspicious-node</code></a>, ein absichtlich fehlerhaftes und harmloses npm-Paket. Einige Befunde sind an den markierten Stellen ausgelassen.</sub>

## Die wichtigsten Funktionen

- **Verdächtiges Verhalten**: 43 Regeln zu Verschleierung, dynamischer Ausführung, Downloads zur Laufzeit, Sammeln von Geheimnissen, Installations-Hooks, Persistenz und Mining.
- **Codequalität**: Schwachstellen, Security-Hotspots, Bugs und Code Smells. Insgesamt 303 Regeln, zusammengefasst in vier Bewertungen von A bis E.
- **35 Sprachen und Dateitypen**: JavaScript, TypeScript, Python, Rust, C#, Java, Kotlin, Go, PHP, Ruby, Swift, C, C++ und weitere, dazu Dockerfiles, Kubernetes, Terraform, CloudFormation und Pipelines.
- **Anpassbar**: Regeln ein- und ausschalten, Schweregrade und Grenzwerte ändern, Befunde mit Begründung ausnehmen und eigene Regeln in `molosk.toml` schreiben. Die Regeln sind OWASP, CWE, PCI DSS, CERT und MISRA zugeordnet.
- **Abhängigkeiten aus 11 Ökosystemen**: npm, PyPI, crates.io, NuGet, Packagist, Go, Maven, RubyGems, Pub, Swift und Hex, mit bekannten Schwachstellen aus [OSV](https://osv.dev), der Version, die die jeweilige Schwachstelle behebt, Lizenzen und einer Stückliste (SBOM).
- **Für Pipelines gemacht**: Quality Gates, stabile Exit-Codes, JSON, SARIF 2.1.0, eine Laufübersicht und ein Live-Banner für die README.
- **Datenschutz von Grund auf**: Ihre Dateien werden nie hochgeladen, die Zeilen eines Befunds nur mit `--with-code`, private Bibliotheken werden nie extern abgefragt, und mit `--offline` gibt es keinerlei Netzwerkzugriffe.
- **Sechs Sprachen**: standardmäßig Englisch, außerdem brasilianisches Portugiesisch, Spanisch, Deutsch, Französisch und vereinfachtes Chinesisch.

## Schnellstart

**1. Installieren**

Linux (x86_64 und ARM64):

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

Oder verwenden Sie das öffentliche Docker-Image, ganz ohne Installation:

```sh
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner scan . --project my-app
```

Die Installationsskripte prüfen die SHA-256-Prüfsumme des Downloads und verlangen nie Administratorrechte. Docker Compose, macOS, feste Versionen und das Bauen aus dem Quellcode sind unter [Installation](docs/installation.md) beschrieben.

**2. Scannen**

```sh
molosk scan                                # der aktuelle Ordner
molosk scan path/to/project --offline      # keinerlei Netzwerkzugriffe
molosk scan --format html -o report.html   # ein Bericht in einer einzigen Datei
molosk scan --fail-on critical             # für CI: Exit-Code 1 bei einem kritischen Befund
```

**3. Die Reputation Ihrer Bibliotheken ansehen** (optional, erfordert ein Konto): Folgen Sie der Anleitung unter [Nutzung mit molosk.com](#nutzung-mit-moloskcom).

## So funktioniert es

```mermaid
flowchart LR
    subgraph local["Ihr Rechner oder CI-Runner"]
        A[Projekt] --> B[molosk scan]
        B --> C[Coderegeln]
        B --> D[Abhängigkeitsdateien]
        C --> E[Bewertungen, Befunde<br/>und Quality Gate]
        D --> E
        E --> F[Bericht · Banner<br/>· Exit-Code]
    end
    D -. Ökosystem, Name, Version .-> O[(OSV)]
    E -. nur mit --upload:<br/>Metriken, standardmäßig ohne Code .-> P
    subgraph molosk["molosk.com"]
        P[Reputationsanalyse] --> Q[Dashboard · Verlauf<br/>· öffentlicher Bericht]
    end
    Q -. Ergebnis: Score und Summen .-> B
```

1. **Scannen.** Der Scanner durchläuft den Ordner unter Beachtung der `.gitignore` und wendet seine eigenen Regeln auf den Code an.
2. **Abfragen.** Er liest die Abhängigkeitsdateien und fragt bei OSV die bekannten Schwachstellen jeder festgelegten Version ab.
3. **Berichten.** Sie erhalten vier Bewertungen, die Befunde mit `file:line` und ein Fazit. Das Quality Gate bestimmt den Exit-Code.
4. **Auf der Plattform analysieren**, nur mit `--upload`. Molosk berechnet die Reputation jeder Bibliothek, und **der Scanner wartet, bis diese Analyse abgeschlossen ist**, bevor er sich beendet.

Alles bis Schritt 3 geschieht lokal. Die gestrichelten Pfeile sind der einzige Netzwerkverkehr. Eine bebilderte Erklärung finden Sie unter [molosk.com/#how-it-works](https://molosk.com/#how-it-works).

## Nutzung mit molosk.com

| | Scanner allein | Mit einem Konto bei [molosk.com](https://molosk.com/#platform) |
| --- | :---: | :---: |
| Bewertungen, Befunde und Quality Gates | ✓ | ✓ |
| Bekannte Schwachstellen der Abhängigkeiten | ✓ | ✓ |
| Reputation jeder Bibliothek, von 0 bis 100, mit Begründung | | ✓ |
| Verlauf des Projekts, Upload für Upload | | ✓ |
| 3D-Karte der Abhängigkeiten | | ✓ |
| Öffentlicher Bericht und Live-Badge für die README | | ✓ |

### Schritt für Schritt

1. **Erstellen Sie Ihr Konto** unter [app.molosk.com/sign-up](https://app.molosk.com/sign-up).
2. **Erstellen Sie ein Scanner-Token** unter [Dashboard → Tokens](https://app.molosk.com/dashboard/tokens). Es wird nur einmal angezeigt.
3. **Verbinden Sie den Scanner.** Das Token wird ohne Anzeige abgefragt und außerhalb des Projekts gespeichert:

   ```sh
   molosk login --server https://app.molosk.com
   ```

4. **Scannen und hochladen**:

   ```sh
   molosk scan --upload --lang de
   ```

   ```text
   molosk: Ergebnisse an das Dashboard gesendet (Scan 66f0c0ffee0000000000abcd).
   molosk: warte, bis die Plattform die Analyse abgeschlossen hat (höchstens 30 min; mit --no-wait überspringen)
   molosk: Analyse der Plattform in 42 s abgeschlossen · Reputation 87/100 (prüfbedürftig) · Bibliotheken: 48 öffentlich, 2 privat · 3 mit offenen Schwachstellen
   ```

5. **Öffnen Sie das Ergebnis** in Ihrem [Dashboard](https://app.molosk.com/dashboard). Um es zu teilen, ergänzen Sie `--banner vulns`: Der Scan öffnet einen öffentlichen Bericht des Projekts, und das Banner in der README verlinkt darauf.

### Auf die Analyse warten

Standardmäßig endet `molosk scan --upload` erst, wenn die Analyse der Plattform abgeschlossen ist. Eine Pipeline, die grün durchläuft, hat ihr Ergebnis also wirklich.

| Option | Wirkung |
| --- | --- |
| *(Standard)* | Wartet bis zu 30 Minuten. Wenn die Analyse fehlschlägt, abgebrochen wird oder länger dauert, ist der Exit-Code 4. |
| `--wait-timeout 2h` | Ändert das Limit: `90s`, `45m`, `2h`. |
| `--no-wait` | Endet direkt nach dem Upload. Die Analyse läuft im Dashboard weiter. |

Was hochgeladen wird und was niemals, steht unter [Datenschutz und Sicherheit](#datenschutz-und-sicherheit).

## Continuous Integration

Ein vollständiger Job für GitHub Actions. Speichern Sie das Token als Secret `MOLOSK_TOKEN`:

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
      - name: Molosk Scanner installieren
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: Scannen
        run: molosk scan . --fail-on critical --summary "$GITHUB_STEP_SUMMARY"
      - name: Ergebnisse an molosk.com senden und auf die Analyse warten
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

Die [Installationsseite](https://app.molosk.com/dashboard/install) im Dashboard erstellt diese Datei für Sie, mit den Gates und Bannern Ihrer Wahl. Azure DevOps, GitLab CI, SARIF und automatische Aktualisierungen der README sind unter [Continuous Integration](docs/ci.md) beschrieben.

| Exit-Code | Bedeutung |
| :---: | --- |
| 0 | Scan abgeschlossen, Quality Gates bestanden. |
| 1 | Quality Gate nicht bestanden. |
| 2 | Fehler bei Aufruf oder Konfiguration. |
| 3 | Der Scan selbst ist fehlgeschlagen. |
| 4 | Der Upload ist fehlgeschlagen, oder die Plattform hat die Analyse nicht abgeschlossen. |

## Banner für die README

```sh
molosk scan --upload --banner summary,vulns   # sendet die Ergebnisse und öffnet den öffentlichen Bericht
molosk readme                                 # fügt das Banner in README.md ein oder aktualisiert es
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-summary-light.svg">
    <img src="docs/assets/banners/molosk-summary.svg" alt="Übersichtsbanner: Bewertungen, Schwachstellen, Bibliotheken und Befunde im Code" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-grade-light.svg"><img src="docs/assets/banners/molosk-grade.svg" alt="Badge mit der Gesamtnote"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-vulns-light.svg"><img src="docs/assets/banners/molosk-vulns.svg" alt="Badge mit den Schwachstellen"></picture>
</p>

Das Bild kommt von molosk.com, folgt jedem neuen Scan ohne Commit und führt zum öffentlichen Bericht des Projekts.

> [!IMPORTANT]
> Dabei wird eine Seite geöffnet, die jeder mit der Adresse lesen kann: Bewertungen, Summen und die bekannten Schwachstellen Ihrer öffentlichen Bibliotheken. Damit alles lokal bleibt, ergänzen Sie `--banner-local`: Die Banner werden zu SVG-Dateien in Ihrem Repository, und **es wird kein Bericht geöffnet**. Sie können den Bericht auch jederzeit im Dashboard ausschalten; der Scanner schaltet ihn nie wieder ein.

Beide Wege und die sieben Vorlagen stehen unter [Banner für die README](docs/banners.md).

## Datenschutz und Sicherheit

| Ziel | Wann | Was gesendet wird |
| --- | --- | --- |
| Nirgendwohin | Mit `--offline` | Nichts. |
| [OSV](https://osv.dev) | Standard | Ökosystem, Name und Version jeder öffentlichen Abhängigkeit. Niemals Ihre privaten Bibliotheken. |
| [molosk.com](https://molosk.com/#privacy) | Nur mit `--upload` | Projektname, Repository-Adresse, Branch und Commit, Bewertungen, Metriken, Anzahlen und die Abhängigkeitsliste. |
| Alle, die die Adresse kennen | Nur mit `--upload --banner`, ohne `--banner-local` | Der [öffentliche Bericht](docs/banners.md): Projektname, Repository-Adresse, Bewertungen, Summen und bekannte Schwachstellen der öffentlichen Bibliotheken. |
| Irgendjemand | Niemals | Ganze Dateien und der lokale Pfad des Projekts. |

- Ihre privaten Bibliotheken erscheinen nur in Ihrem eigenen Dashboard und gelangen nie in den öffentlichen Katalog.
- `--with-locations` ergänzt den Upload um Regel, Datei und Zeile jedes Befunds. Standardmäßig ist die Option deaktiviert.
- `--with-code` ergänzt zusätzlich die wenigen Codezeilen rund um jeden Befund, damit das Dashboard sie zeigen und erklären kann. Standardmäßig ist die Option deaktiviert. Werte, die wie Geheimnisse aussehen, werden vor dem Senden verborgen, aber kein Filter erkennt jedes Geheimnis. Nur Sie sehen diese Zeilen: weder der öffentliche Bericht noch andere Benutzer noch die Ansichten der Administratoren zeigen sie.
- Das Token geht nur an die von Ihnen gewählte Adresse, nur über `https://`, und ein gescanntes Projekt kann es nicht umleiten.

Die vollständige Liste samt den Schutzmaßnahmen gegen bösartige Repositorys finden Sie im [Sicherheitsmodell](docs/security.md). Beachten Sie auch die [Datenschutzerklärung](https://molosk.com/privacy) und die [Nutzungsbedingungen](https://molosk.com/terms) der Plattform.

## Sprachen

Ohne andere Vorgabe ist auf jedem Rechner alles auf Englisch: Die Systemsprache wird nicht verwendet.

```sh
molosk scan --lang de            # dieser Lauf
export MOLOSK_LANG=fr            # diese Shell oder Pipeline
```

Um die Sprache für ein Projekt festzulegen, schreiben Sie `lang = "zh-CN"` in die `molosk.toml`. Werte: `en`, `pt-BR`, `es`, `de`, `fr`, `zh-CN`. Regel-IDs, JSON-Felder und Exit-Codes sind in allen Sprachen gleich.

## Dokumentation

Die verlinkten Anleitungen unter `docs/` gibt es nur auf Englisch.

| Anleitung | Inhalt |
| --- | --- |
| [Installation](docs/installation.md) | Installationsskripte, Docker und Compose, unterstützte Plattformen, Bauen aus dem Quellcode |
| [Befehlsreferenz](docs/cli.md) | Befehle, Optionen, Sprachen, gescannte Dateien, Exit-Codes |
| [Konfiguration](docs/configuration.md) | `molosk.toml`: Regeln, Ausnahmen, Grenzwerte, eigene Regeln, Quality Gate; private Bibliotheken, Dashboard-Zugang, Umgebungsvariablen |
| [Continuous Integration](docs/ci.md) | GitHub Actions, Azure DevOps, GitLab CI |
| [Berichtsformate](docs/output.md) | Text, JSON-Schema, SARIF, HTML |
| [Banner für die README](docs/banners.md) | Vorlagen, Designs, der README-Block, die Pipeline-Übersicht |
| [Regeln und Grenzen](docs/rules.md) | Regeltypen, Schweregrade, Bewertungen, Abhängigkeitsdateien, bekannte Grenzen |
| [Sicherheitsmodell](docs/security.md) | Was den Rechner verlässt und wie der Scanner sich schützt |
| [Entwicklung](docs/development.md) | Architektur, Tests, Übersetzungen, Pull Requests |
| [molosk.com](https://molosk.com) | Die Plattform: [Funktionen](https://molosk.com/#features), [Scanner](https://molosk.com/#scanner), [So funktioniert es](https://molosk.com/#how-it-works) |

## Gut zu wissen

Die Analyse ist statisch und heuristisch, daher kommen Fehlalarme und übersehene Probleme vor: Betrachten Sie Befunde als Stellen, die zu prüfen sind, nicht als Beweis. Die Coderegeln decken 35 Sprachen und Dateitypen ab (`molosk rules --languages` zeigt die Liste); JavaScript, TypeScript, Python, Rust, C# und Shell sind am längsten erprobt. Die übrigen Grenzen sind unter [Regeln und Grenzen](docs/rules.md#limits) aufgeführt.

## Mitwirken

Fehlerberichte und Vorschläge sind in den [GitHub Issues](https://github.com/molosk-labs/molosk-scanner/issues) willkommen. Lesen Sie vor einem Pull Request den Abschnitt [Entwicklung](docs/development.md#before-opening-a-pull-request).

## Lizenz

Die Lizenz ist noch nicht festgelegt. Bis eine veröffentlicht wird, sind alle Rechte vorbehalten. Siehe [LICENSE](LICENSE).
