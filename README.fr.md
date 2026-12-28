<div align="center">
  <img src="docs/assets/logo.svg" alt="Logo de Molosk Scanner" width="112" />
  <h1>Molosk Scanner</h1>
  <p><strong>Le chien de garde de vos bibliothèques</strong></p>
  <p>Détectez le code suspect, les secrets oubliés, les bugs et les dépendances vulnérables depuis la ligne de commande.<br/>L'analyse s'exécute sur votre machine, et aucun code n'en sort sans votre demande.</p>

  <p>
    <a href="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml"><img alt="Build et publication" src="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml/badge.svg?branch=main"></a>
    <a href="https://github.com/molosk-labs/molosk-scanner/releases/latest"><img alt="Dernière version" src="https://img.shields.io/github/v/release/molosk-labs/molosk-scanner?label=Release&color=2E9E5B"></a>
    <a href="docs/installation.md#docker"><img alt="Docker" src="https://img.shields.io/badge/Docker-amd64_%7C_arm64-2496ED?logo=docker&logoColor=white"></a>
    <a href="docs/rules.md"><img alt="Règles" src="https://img.shields.io/badge/Rules-235-5ED6FF"></a>
    <a href="docs/output.md"><img alt="Rapports" src="https://img.shields.io/badge/Reports-text_%7C_JSON_%7C_SARIF_%7C_HTML-7C3AED"></a>
  </p>

  <p>
    <a href="https://molosk.com"><strong>molosk.com</strong></a> ·
    <a href="https://molosk.com/#how-it-works">Fonctionnement</a> ·
    <a href="https://app.molosk.com/sign-up">Créer un compte</a> ·
    <a href="#documentation">Documentation</a>
  </p>

  <p><a href="README.md">English</a> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.es.md">Español</a> · <a href="README.de.md">Deutsch</a> · <strong>Français</strong> · <a href="README.zh-CN.md">简体中文</a></p>
</div>

Molosk Scanner est un binaire unique, écrit en Rust, qui analyse un projet **sur votre propre machine ou votre runner de CI**. Il couvre ce que font habituellement les analyseurs de qualité de code et ajoute un type de règle : la **suspicion**, c'est-à-dire les techniques utilisées pour dissimuler du code malveillant dans des paquets.

Il fonctionne seul, sans compte. Connecté à [molosk.com](https://molosk.com), il vous donne aussi la réputation de chaque bibliothèque, l'historique de chaque projet et un rapport public vers lequel créer un lien depuis votre README.

<p align="center">
  <img src="docs/assets/scan.svg" alt="Sortie de molosk scan sur un projet d'exemple : notes, problèmes détectés, dépendances et verdict" width="92%" />
</p>

<sub>Sortie réelle pour le projet d'exemple de <a href="tests/fixtures/suspicious-node"><code>tests/fixtures/suspicious-node</code></a>, un paquet npm volontairement défectueux et inoffensif. Certains problèmes sont omis aux endroits indiqués.</sub>

## Points forts

- **Comportements suspects** : 43 règles pour l'obfuscation, l'exécution dynamique, les téléchargements à l'exécution, la collecte de secrets, les scripts d'installation, la persistance et le minage.
- **Qualité du code** : vulnérabilités, points sensibles de sécurité, bugs et défauts de conception. 235 règles au total, résumées en quatre notes de A à E.
- **35 langages et types de fichiers** : JavaScript, TypeScript, Python, Rust, C#, Java, Kotlin, Go, PHP, Ruby, Swift, C, C++ et d'autres, ainsi que Dockerfile, Kubernetes, Terraform, CloudFormation et les pipelines.
- **À votre mesure** : activez et désactivez des règles, changez les sévérités et les seuils, écartez des problèmes avec un motif et écrivez vos propres règles dans `molosk.toml`. Les règles sont reliées à OWASP, CWE, PCI DSS, CERT et MISRA.
- **Dépendances de 11 écosystèmes** : npm, PyPI, crates.io, NuGet, Packagist, Go, Maven, RubyGems, Pub, Swift et Hex, avec les vulnérabilités connues issues d'[OSV](https://osv.dev), la version qui corrige chacune d'elles, les licences et la nomenclature logicielle (SBOM).
- **Conçu pour les pipelines** : seuils de qualité, codes de sortie stables, JSON, SARIF 2.1.0, un résumé d'exécution et une bannière toujours à jour pour le README.
- **Confidentiel par conception** : vos fichiers ne sont jamais envoyés, les lignes d'un problème ne partent qu'avec `--with-code`, les bibliothèques privées ne sont jamais recherchées à l'extérieur, et `--offline` n'effectue aucun appel réseau.
- **Six langues** : l'anglais par défaut, ainsi que le portugais du Brésil, l'espagnol, l'allemand, le français et le chinois simplifié.

## Démarrage rapide

**1. Installer**

Linux (x86_64 et ARM64) :

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell) :

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

Ou utilisez l'image Docker publique, sans rien installer :

```sh
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner scan . --project my-app
```

Les programmes d'installation vérifient le SHA-256 du téléchargement et ne demandent jamais de droits d'administrateur. Docker Compose, macOS, les versions figées et la compilation à partir des sources sont traités dans [Installation](docs/installation.md).

**2. Analyser**

```sh
molosk scan                                # le dossier courant
molosk scan path/to/project --offline      # aucun appel réseau
molosk scan --format html -o report.html   # un rapport en un seul fichier
molosk scan --fail-on critical             # pour la CI : code de sortie 1 en cas de problème critique
```

**3. Consulter la réputation de vos bibliothèques** (facultatif, nécessite un compte) : suivez [Utilisation avec molosk.com](#utilisation-avec-moloskcom).

## Fonctionnement

```mermaid
flowchart LR
    subgraph local["Votre machine ou runner de CI"]
        A[Projet] --> B[molosk scan]
        B --> C[Règles de code]
        B --> D[Fichiers de dépendances]
        C --> E[Notes, problèmes<br/>et seuil de qualité]
        D --> E
        E --> F[Rapport · bannières<br/>· code de sortie]
    end
    D -. écosystème, nom, version .-> O[(OSV)]
    E -. uniquement avec --upload :<br/>métriques, sans code par défaut .-> P
    subgraph molosk["molosk.com"]
        P[Analyse de réputation] --> Q[Tableau de bord · historique<br/>· rapport public]
    end
    Q -. résultat : score et totaux .-> B
```

1. **Analyse.** Le scanner parcourt le dossier, en respectant `.gitignore`, et applique ses propres règles au code.
2. **Recherche.** Il lit les fichiers de dépendances et interroge OSV sur les vulnérabilités connues de chaque version figée.
3. **Rapport.** Vous obtenez quatre notes, les problèmes détectés avec `file:line` et un verdict. Le seuil de qualité détermine le code de sortie.
4. **Analyse sur la plateforme**, uniquement avec `--upload`. Molosk calcule la réputation de chaque bibliothèque, et **le scanner attend la fin de cette analyse** avant de se terminer.

Tout se passe en local jusqu'à l'étape 3. Les flèches en pointillés représentent le seul trafic réseau. Une présentation visuelle est disponible sur [molosk.com/#how-it-works](https://molosk.com/#how-it-works).

## Utilisation avec molosk.com

| | Scanner seul | Avec un compte [molosk.com](https://molosk.com/#platform) |
| --- | :---: | :---: |
| Notes, problèmes détectés et seuils de qualité | ✓ | ✓ |
| Vulnérabilités connues des dépendances | ✓ | ✓ |
| Réputation de chaque bibliothèque, de 0 à 100, avec les raisons | | ✓ |
| Historique du projet, envoi après envoi | | ✓ |
| Carte 3D des dépendances | | ✓ |
| Rapport public et badge dynamique pour le README | | ✓ |

### Pas à pas

1. **Créez votre compte** sur [app.molosk.com/sign-up](https://app.molosk.com/sign-up).
2. **Créez un jeton de scanner** dans [Dashboard → Tokens](https://app.molosk.com/dashboard/tokens). Il n'est affiché qu'une seule fois.
3. **Connectez le scanner.** Le jeton est demandé sans être affiché, puis enregistré en dehors du projet :

   ```sh
   molosk login --server https://app.molosk.com
   ```

4. **Analysez et envoyez** :

   ```sh
   molosk scan --upload --lang fr
   ```

   ```text
   molosk: résultats envoyés au tableau de bord (analyse 66f0c0ffee0000000000abcd).
   molosk: attente de la fin de l'analyse par la plateforme (jusqu'à 30 min ; utilisez --no-wait pour ne pas attendre)
   molosk: analyse de la plateforme terminée en 42 s · réputation 87/100 (à surveiller) · bibliothèques : 48 publiques, 2 privées · 3 avec des vulnérabilités ouvertes
   ```

5. **Ouvrez le résultat** dans votre [tableau de bord](https://app.molosk.com/dashboard). Pour le partager, ajoutez `--banner vulns` : l'analyse ouvre un rapport public du projet, et la bannière du README y mène.

### Attente de l'analyse

Par défaut, `molosk scan --upload` ne se termine qu'une fois l'analyse de la plateforme achevée : un pipeline qui finit au vert dispose donc réellement de son résultat.

| Option | Effet |
| --- | --- |
| *(par défaut)* | Attend jusqu'à 30 minutes. Si l'analyse échoue, est annulée ou prend plus de temps, le code de sortie est 4. |
| `--wait-timeout 2h` | Modifie la limite : `90s`, `45m`, `2h`. |
| `--no-wait` | Se termine juste après l'envoi. L'analyse se poursuit dans le tableau de bord. |

Ce qui est envoyé, et ce qui ne l'est jamais, est détaillé dans [Confidentialité et sécurité](#confidentialité-et-sécurité).

## Intégration continue

Un job GitHub Actions complet. Enregistrez le jeton dans le secret `MOLOSK_TOKEN` :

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
      - name: Installer Molosk Scanner
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: Analyser
        run: molosk scan . --fail-on critical --summary "$GITHUB_STEP_SUMMARY"
      - name: Envoyer les résultats à molosk.com et attendre l'analyse
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

La [page d'installation](https://app.molosk.com/dashboard/install) du tableau de bord génère ce fichier pour vous, avec les seuils et les bannières de votre choix. Azure DevOps, GitLab CI, SARIF et la mise à jour automatique du README sont traités dans [Intégration continue](docs/ci.md).

| Code de sortie | Signification |
| :---: | --- |
| 0 | Analyse terminée, seuils de qualité respectés. |
| 1 | Seuil de qualité non atteint. |
| 2 | Erreur d'utilisation ou de configuration. |
| 3 | L'analyse elle-même a échoué. |
| 4 | L'envoi a échoué, ou la plateforme n'a pas terminé l'analyse. |

## Bannières pour le README

```sh
molosk scan --upload --banner summary,vulns   # envoie les résultats et ouvre le rapport public
molosk readme                                 # ajoute ou met à jour la bannière dans README.md
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-summary-light.svg">
    <img src="docs/assets/banners/molosk-summary.svg" alt="Bannière de synthèse : notes, vulnérabilités, bibliothèques et problèmes dans le code" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-grade-light.svg"><img src="docs/assets/banners/molosk-grade.svg" alt="Badge de la note globale"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-vulns-light.svg"><img src="docs/assets/banners/molosk-vulns.svg" alt="Badge des vulnérabilités"></picture>
</p>

L'image vient de molosk.com, suit chaque nouvelle analyse sans commit et mène au rapport public du projet.

> [!IMPORTANT]
> Cela ouvre une page que toute personne ayant l'adresse peut lire : notes, totaux et vulnérabilités connues de vos bibliothèques publiques. Pour tout garder en local, ajoutez `--banner-local` : les bannières deviennent des fichiers SVG dans votre dépôt et **aucun rapport n'est ouvert**. Vous pouvez aussi désactiver le rapport dans le tableau de bord à tout moment ; le scanner ne le réactive jamais.

Les deux façons de faire et les sept modèles sont décrits dans [Bannières pour le README](docs/banners.md).

## Confidentialité et sécurité

| Destination | Quand | Ce qui est envoyé |
| --- | --- | --- |
| Nulle part | Avec `--offline` | Rien. |
| [OSV](https://osv.dev) | Par défaut | Écosystème, nom et version de chaque dépendance publique. Jamais vos bibliothèques privées. |
| [molosk.com](https://molosk.com/#privacy) | Uniquement avec `--upload` | Nom du projet, adresse du dépôt, branche et commit, notes, métriques, décomptes et liste des dépendances. |
| Toute personne ayant l'adresse | Uniquement avec `--upload --banner`, sans `--banner-local` | Le [rapport public](docs/banners.md) : nom du projet, adresse du dépôt, notes, totaux et vulnérabilités connues des bibliothèques publiques. |
| Qui que ce soit | Jamais | Fichiers entiers et chemin local du projet. |

- Vos bibliothèques privées n'apparaissent que dans votre propre tableau de bord et n'entrent jamais dans le catalogue public.
- `--with-locations` ajoute à l'envoi la règle, le fichier et la ligne de chaque problème. L'option est désactivée par défaut.
- `--with-code` ajoute aussi les quelques lignes de code autour de chaque problème, pour que le tableau de bord puisse les montrer et les expliquer. L'option est désactivée par défaut. Les valeurs qui ressemblent à des secrets sont masquées avant l'envoi, mais aucun filtre ne reconnaît tous les secrets. Vous seul voyez ces lignes : elles n'apparaissent ni dans le rapport public, ni pour les autres utilisateurs, ni dans les écrans des administrateurs.
- Le jeton n'est transmis qu'à l'adresse que vous avez choisie, uniquement via `https://`, et un projet analysé ne peut pas le rediriger.

La liste complète, avec les protections contre les dépôts hostiles, figure dans le [modèle de sécurité](docs/security.md). Consultez également la [politique de confidentialité](https://molosk.com/privacy) et les [conditions d'utilisation](https://molosk.com/terms) de la plateforme.

## Langues

Tout est en anglais sauf demande contraire, sur toutes les machines : la langue du système n'est pas utilisée.

```sh
molosk scan --lang de            # cette exécution
export MOLOSK_LANG=fr            # ce shell ou ce pipeline
```

Pour la définir pour un projet, écrivez `lang = "zh-CN"` dans `molosk.toml`. Valeurs possibles : `en`, `pt-BR`, `es`, `de`, `fr`, `zh-CN`. Les identifiants des règles, les champs JSON et les codes de sortie sont identiques dans toutes les langues.

## Documentation

Ces guides n'existent qu'en anglais.

| Guide | Contenu |
| --- | --- |
| [Installation](docs/installation.md) | Programmes d'installation, Docker et Compose, plateformes prises en charge, compilation à partir des sources |
| [Référence des commandes](docs/cli.md) | Commandes, options, langues, fichiers analysés, codes de sortie |
| [Configuration](docs/configuration.md) | `molosk.toml` : règles, exceptions, seuils, règles personnalisées, seuil de qualité ; bibliothèques privées, accès au tableau de bord, variables d'environnement |
| [Intégration continue](docs/ci.md) | GitHub Actions, Azure DevOps, GitLab CI |
| [Formats de rapport](docs/output.md) | Texte, schéma JSON, SARIF, HTML |
| [Bannières pour le README](docs/banners.md) | Modèles, thèmes, le bloc du README, le résumé du pipeline |
| [Règles et limites](docs/rules.md) | Types de règles, niveaux de gravité, notes, fichiers de dépendances, limites connues |
| [Modèle de sécurité](docs/security.md) | Ce qui quitte la machine et la façon dont le scanner se protège |
| [Développement](docs/development.md) | Architecture, tests, traductions, pull requests |
| [molosk.com](https://molosk.com) | La plateforme : [fonctionnalités](https://molosk.com/#features), [scanner](https://molosk.com/#scanner), [fonctionnement](https://molosk.com/#how-it-works) |

## À savoir

L'analyse est statique et heuristique, des faux positifs et des faux négatifs sont donc possibles : considérez les problèmes signalés comme des points à vérifier, et non comme des preuves. Les règles de code couvrent 35 langages et types de fichiers (`molosk rules --languages` en donne la liste) ; JavaScript, TypeScript, Python, Rust, C# et les scripts shell sont ceux qui sont testés depuis le plus longtemps. Les autres limites sont énumérées dans [Règles et limites](docs/rules.md#limits).

## Contribuer

Les signalements de bugs et les propositions sont les bienvenus dans les [GitHub Issues](https://github.com/molosk-labs/molosk-scanner/issues). Avant d'ouvrir une pull request, lisez [Développement](docs/development.md#before-opening-a-pull-request).

## Licence

La licence n'a pas encore été choisie. Tant qu'aucune n'est publiée, tous droits sont réservés. Voir [LICENSE](LICENSE).
