<div align="center">
  <img src="docs/assets/logo.svg" alt="Molosk Scanner 标志" width="112" />
  <h1>Molosk Scanner</h1>
  <p><strong>依赖库的看门犬</strong></p>
  <p>在命令行中发现可疑代码、遗留的密钥、Bug 和有漏洞的依赖。<br/>分析在您的机器上运行，除非您主动要求，否则任何代码都不会离开本机。</p>

  <p>
    <a href="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml"><img alt="构建与发布" src="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml/badge.svg?branch=main"></a>
    <a href="https://github.com/molosk-labs/molosk-scanner/releases/latest"><img alt="最新版本" src="https://img.shields.io/github/v/release/molosk-labs/molosk-scanner?label=Release&color=2E9E5B"></a>
    <a href="docs/installation.md#docker"><img alt="Docker" src="https://img.shields.io/badge/Docker-amd64_%7C_arm64-2496ED?logo=docker&logoColor=white"></a>
    <a href="docs/rules.md"><img alt="规则" src="https://img.shields.io/badge/Rules-235-5ED6FF"></a>
    <a href="docs/output.md"><img alt="报告" src="https://img.shields.io/badge/Reports-text_%7C_JSON_%7C_SARIF_%7C_HTML-7C3AED"></a>
  </p>

  <p>
    <a href="https://molosk.com"><strong>molosk.com</strong></a> ·
    <a href="https://molosk.com/#how-it-works">工作原理</a> ·
    <a href="https://app.molosk.com/sign-up">创建账户</a> ·
    <a href="#文档">文档</a>
  </p>

  <p><a href="README.md">English</a> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.es.md">Español</a> · <a href="README.de.md">Deutsch</a> · <a href="README.fr.md">Français</a> · <strong>简体中文</strong></p>
</div>

Molosk Scanner 是一个用 Rust 编写的单一可执行文件，**在您自己的机器或 CI runner 上** 分析项目。它涵盖代码质量扫描器的常见功能，并增加了一种规则类型： **可疑行为** ，即在软件包中隐藏恶意代码所用的手法。

它可以独立使用，无需账户。连接到 [molosk.com](https://molosk.com) 后，还可以获得每个库的信誉评估、每个项目的历史记录，以及可在 README 中链接的公开报告。

<p align="center">
  <img src="docs/assets/scan.svg" alt="molosk scan 扫描示例项目的输出：评级、问题、依赖和结论" width="92%" />
</p>

<sub>以上是示例项目 <a href="tests/fixtures/suspicious-node"><code>tests/fixtures/suspicious-node</code></a> 的真实输出。该项目是一个故意留有缺陷但无害的 npm 包。部分问题已在标注处省略。</sub>

## 功能亮点

- **可疑行为** ：43 条规则，涵盖混淆、动态执行、运行时下载、密钥窃取、安装钩子、持久化和挖矿。
- **代码质量** ：漏洞、安全热点、Bug 和代码异味。共 235 条规则，汇总为四项从 A 到 E 的评级。
- **35 种语言和文件类型** ：JavaScript、TypeScript、Python、Rust、C#、Java、Kotlin、Go、PHP、Ruby、Swift、C、C++ 等，以及 Dockerfile、Kubernetes、Terraform、CloudFormation 和流水线。
- **可按需定制** ：开启或关闭规则、调整严重级别和阈值、附带理由地排除问题，并在 `molosk.toml` 中编写自己的规则。规则对应 OWASP、CWE、PCI DSS、CERT 和 MISRA。
- **11 个生态系统的依赖** ：npm、PyPI、crates.io、NuGet、Packagist、Go、Maven、RubyGems、Pub、Swift 和 Hex，提供来自 [OSV](https://osv.dev) 的已知漏洞、各漏洞的修复版本、许可证以及软件物料清单（SBOM）。
- **为流水线而设计** ：质量门禁、稳定的退出码、JSON、SARIF 2.1.0、运行摘要，以及用于 README 的实时横幅。
- **以隐私为先** ：您的文件绝不会被上传，问题所在的代码行仅在使用 `--with-code` 时发送，私有库绝不在外部查询，`--offline` 则完全不发起网络请求。
- **六种语言** ：默认英语，另支持巴西葡萄牙语、西班牙语、德语、法语和简体中文。

## 快速开始

**1. 安装**

Linux（x86_64 和 ARM64）：

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows（PowerShell）：

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

也可以直接使用公开的 Docker 镜像，无需安装任何内容：

```sh
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner scan . --project my-app
```

安装脚本会校验下载内容的 SHA-256，且绝不要求管理员权限。Docker Compose、macOS、固定版本和从源码构建的说明见[安装指南](docs/installation.md)。

**2. 扫描**

```sh
molosk scan                                # 当前文件夹
molosk scan path/to/project --offline      # 完全不发起网络请求
molosk scan --format html -o report.html   # 单文件报告
molosk scan --fail-on critical             # 用于 CI：发现严重问题时退出码为 1
```

**3. 查看依赖库的信誉** （可选，需要账户）：参见[配合 molosk.com 使用](#配合-moloskcom-使用)。

## 工作原理

```mermaid
flowchart LR
    subgraph local["您的机器或 CI runner"]
        A[项目] --> B[molosk scan]
        B --> C[代码规则]
        B --> D[依赖文件]
        C --> E[评级、问题<br/>和质量门禁]
        D --> E
        E --> F[报告 · 横幅<br/>· 退出码]
    end
    D -. 生态系统、名称、版本 .-> O[(OSV)]
    E -. 仅在使用 --upload 时：<br/>发送指标，默认不含代码 .-> P
    subgraph molosk["molosk.com"]
        P[信誉分析] --> Q[控制台 · 历史记录<br/>· 公开报告]
    end
    Q -. 结果：分数和总计 .-> B
```

1. **扫描。** 扫描器遍历文件夹（遵循 `.gitignore`），并对代码应用自有规则。
2. **查询。** 读取依赖文件，并向 OSV 查询每个锁定版本的已知漏洞。
3. **报告。** 给出四项评级、带 `file:line` 的问题列表和结论。质量门禁决定退出码。
4. **在平台上分析** ，仅在使用 `--upload` 时进行。Molosk 计算每个库的信誉，**扫描器会等待该分析完成** 后才结束。

第 3 步及之前的所有操作都在本地完成。虚线箭头是仅有的网络通信。图文讲解见 [molosk.com/#how-it-works](https://molosk.com/#how-it-works)。

## 配合 molosk.com 使用

| | 单独使用扫描器 | 使用 [molosk.com](https://molosk.com/#platform) 账户 |
| --- | :---: | :---: |
| 评级、问题和质量门禁 | ✓ | ✓ |
| 依赖的已知漏洞 | ✓ | ✓ |
| 每个库的信誉分（0 到 100）及其依据 | | ✓ |
| 项目历史记录，逐次上传累积 | | ✓ |
| 3D 依赖关系图 | | ✓ |
| 公开报告和可放入 README 的实时徽章 | | ✓ |

### 分步操作

1. 在 [app.molosk.com/sign-up](https://app.molosk.com/sign-up) **创建账户** 。
2. 在[控制台 → 令牌](https://app.molosk.com/dashboard/tokens)中 **创建扫描器令牌** 。令牌只显示一次。
3. **连接扫描器。** 按提示输入令牌（输入内容不回显），令牌保存在项目之外：

   ```sh
   molosk login --server https://app.molosk.com
   ```

4. **扫描并上传** ：

   ```sh
   molosk scan --upload --lang zh-CN
   ```

   ```text
   molosk: 结果已发送到控制台（扫描 66f0c0ffee0000000000abcd）。
   molosk: 正在等待平台完成分析（最长 30 min；使用 --no-wait 可跳过）
   molosk: 平台分析已完成，用时 42 s · 信誉分 87/100 (需关注) · 库：公共 48 个，私有 2 个 · 3 个存在未修复的漏洞
   ```

5. 在[控制台](https://app.molosk.com/dashboard)中 **查看结果** 。如需分享，请添加 `--banner vulns`：扫描会打开项目的公开报告，README 横幅将链接到该报告。

### 等待分析

默认情况下，`molosk scan --upload` 在平台分析完成后才结束，因此流水线显示通过时，结果确实已经生成。

| 选项 | 作用 |
| --- | --- |
| *（默认）* | 最长等待 30 分钟。如果分析失败、被取消或超时，退出码为 4。 |
| `--wait-timeout 2h` | 更改时限：`90s`、`45m`、`2h`。 |
| `--no-wait` | 上传后立即结束。分析在控制台中继续进行。 |

上传哪些内容、哪些内容绝不上传，见[隐私与安全](#隐私与安全)。

## 持续集成

一个完整的 GitHub Actions 作业。请将令牌保存为 `MOLOSK_TOKEN` secret：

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
      - name: 安装 Molosk Scanner
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: 扫描
        run: molosk scan . --fail-on critical --summary "$GITHUB_STEP_SUMMARY"
      - name: 将结果发送到 molosk.com 并等待分析
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

控制台的[安装页面](https://app.molosk.com/dashboard/install)可按您选择的门禁和横幅生成此文件。Azure DevOps、GitLab CI、SARIF 和自动更新 README 的说明见[持续集成指南](docs/ci.md)。

| 退出码 | 含义 |
| :---: | --- |
| 0 | 扫描完成，质量门禁通过。 |
| 1 | 质量门禁未通过。 |
| 2 | 用法或配置错误。 |
| 3 | 扫描本身失败。 |
| 4 | 上传失败，或平台未完成分析。 |

## README 横幅

```sh
molosk scan --upload --banner summary,vulns   # 发送结果并打开公开报告
molosk readme                                 # 在 README.md 中添加或更新横幅
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-summary-light.svg">
    <img src="docs/assets/banners/molosk-summary.svg" alt="摘要横幅：评级、漏洞、库和代码问题" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-grade-light.svg"><img src="docs/assets/banners/molosk-grade.svg" alt="总评徽章"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-vulns-light.svg"><img src="docs/assets/banners/molosk-vulns.svg" alt="漏洞徽章"></picture>
</p>

图片来自 molosk.com，每次新扫描后自动更新，无需提交，并链接到项目的公开报告。

> [!IMPORTANT]
> 这会打开一个任何拥有该地址的人都能阅读的页面：评级、汇总数字以及您的公共库的已知漏洞。要全部保留在本地，请添加 `--banner-local`：横幅会成为仓库中的 SVG 文件，并且**不会打开任何报告**。您也可以随时在控制台中关闭报告，扫描器绝不会再次打开它。

两种方式和七种样式见 [README 横幅指南](docs/banners.md)。

## 隐私与安全

| 目的地 | 时机 | 发送内容 |
| --- | --- | --- |
| 无 | 使用 `--offline` 时 | 不发送任何内容。 |
| [OSV](https://osv.dev) | 默认 | 每个公共依赖的生态系统、名称和版本。绝不包含私有库。 |
| [molosk.com](https://molosk.com/#privacy) | 仅在使用 `--upload` 时 | 项目名称、仓库地址、分支和提交、评级、指标、各项计数和依赖列表。 |
| 任何拥有该地址的人 | 仅在使用 `--upload --banner` 且未使用 `--banner-local` 时 | [公开报告](docs/banners.md)：项目名称、仓库地址、评级、汇总数字以及公共库的已知漏洞。 |
| 任何人 | 绝不 | 完整文件和项目的本地路径。 |

- 私有库只出现在您自己的控制台中，绝不进入公共目录。
- `--with-locations` 会在上传内容中附带每个问题的规则、文件和行号。该选项默认关闭。
- `--with-code` 还会附带每个问题前后的几行代码，以便控制台展示并解释。该选项默认关闭。疑似机密的值会在发送前隐藏，但没有任何过滤器能识别所有机密。只有您能看到这些代码行：公开报告、其他用户以及管理员界面都不会显示。
- 令牌只会通过 `https://` 发送到您选择的地址，被扫描的项目无法将其重定向。

完整清单以及针对恶意仓库的防护措施见[安全模型](docs/security.md)。另请参阅平台的[隐私政策](https://molosk.com/privacy)和[使用条款](https://molosk.com/terms)。

## 语言

除非另行指定，所有机器上的输出均为英语：不使用系统语言。

```sh
molosk scan --lang de            # 仅本次运行
export MOLOSK_LANG=fr            # 当前 shell 或流水线
```

如需为项目设置语言，请在 `molosk.toml` 中写入 `lang = "zh-CN"`。可选值：`en`、`pt-BR`、`es`、`de`、`fr`、`zh-CN`。规则 ID、JSON 字段和退出码在所有语言中保持一致。

## 文档

以下指南目前仅提供英文版。

| 指南 | 内容 |
| --- | --- |
| [安装](docs/installation.md) | 安装脚本、Docker 和 Compose、支持的平台、从源码构建 |
| [命令参考](docs/cli.md) | 命令、选项、语言、扫描的文件、退出码 |
| [配置](docs/configuration.md) | `molosk.toml`：规则、例外、阈值、自定义规则、质量门禁；私有库、控制台访问、环境变量 |
| [持续集成](docs/ci.md) | GitHub Actions、Azure DevOps、GitLab CI |
| [报告格式](docs/output.md) | 文本、JSON schema、SARIF、HTML |
| [README 横幅](docs/banners.md) | 样式、主题、README 区块、流水线摘要 |
| [规则与限制](docs/rules.md) | 规则类型、严重程度、评级、依赖文件、已知限制 |
| [安全模型](docs/security.md) | 哪些内容会离开本机，以及扫描器如何保护自身 |
| [开发](docs/development.md) | 架构、测试、翻译、pull request |
| [molosk.com](https://molosk.com) | 平台：[功能](https://molosk.com/#features)、[扫描器](https://molosk.com/#scanner)、[工作原理](https://molosk.com/#how-it-works) |

## 须知

分析采用静态启发式方法，因此可能出现误报和漏报：请将发现的问题视为需要复查的点，而不是定论。代码规则覆盖 35 种语言和文件类型（`molosk rules --languages` 可列出）；其中 JavaScript、TypeScript、Python、Rust、C# 和 shell 经过的测试时间最长。其他限制见[规则与限制](docs/rules.md#limits)。

## 参与贡献

欢迎在 [GitHub Issues](https://github.com/molosk-labs/molosk-scanner/issues) 中提交 Bug 报告和建议。提交 pull request 之前，请先阅读[开发指南](docs/development.md#before-opening-a-pull-request)。

## 许可证

许可证尚未确定。在许可证发布之前，保留所有权利。参见 [LICENSE](LICENSE)。
