//! Simplified Chinese messages. Same keys and parameters as `en.rs`.

const TEMPLATE: &str = r#"# 本项目的 Molosk Scanner 配置。
# 此文件可以提交到版本库。令牌绝对不要写在这里：
# 请使用 `molosk login` 或 MOLOSK_TOKEN 环境变量。

# 本项目上报结果的 Molosk 控制台地址（仅在使用 --upload 时生效）。
# 它是一项校验，而不是发送目标：令牌只会发送到由
# `molosk login`、--server 或 MOLOSK_SERVER 指定的服务器；
# 当该服务器与此处填写的地址不一致时，上传会被拒绝。
# server = "https://molosk.example.com"

# 控制台上显示的项目名称。默认值：文件夹名称。
# project = "my-project"

# 输出语言："en"（默认）、"pt-BR"、"es"、"de"、"fr" 或 "zh-CN"。
# --lang 选项和 MOLOSK_LANG 变量的优先级高于此键。
# lang = "zh-CN"

# 不纳入扫描的文件夹和文件（.gitignore 风格的模式）。
# 项目的 .gitignore 已自动生效，node_modules、target、vendor、dist、
# build、.venv 等文件夹始终会被忽略。
exclude = [
    # "legacy/**",
    # "**/*.generated.cs",
]

# 私有库（公司内部使用）。名称匹配这些模式的库
# 绝不会在 OSV 或任何其他外部服务上查询，
# 并在报告中标记为“私有”。支持 * 和 ?。
# 如需将模式限定到某一技术栈，请添加前缀：npm:、pypi:、cargo:、nuget:、php:、go:、maven:、gem:
private = [
    # "@my-company/*",
    # "nuget:MyCompany.*",
]

# CI 质量门禁：未通过时命令以退出码 1 结束。
[gate]
# 存在达到或超过以下严重程度的问题时判定失败：blocker、critical、major、minor。
# fail_on = "critical"
# 任一评级（可疑性、安全性、可靠性、可维护性）
# 达到或差于以下值时判定失败：A、B、C、D 或 E。
# fail_on_rating = "D"
# 依赖存在达到或超过以下严重程度的已知漏洞时判定失败：critical、high、moderate 或 low。
# fail_on_vulnerability = "high"
# 可接受的最低行覆盖率（百分比）。需要覆盖率报告（见 [coverage]）。
# min_coverage = 80
# 可接受的最高重复行占比和最高技术债务比率（百分比）。
# max_duplication = 5
# max_debt_ratio = 10
# 每种类型可接受的最多问题数：suspicious、vuln、hotspot、bug、smell 或 total。
# max_findings = { vuln = 0, bug = 0 }
# 使用 --baseline 时，门禁只看新出现的问题。
# new_code_only = true

# 运行哪些规则。`molosk rules` 会列出全部规则及其 id、分组和标签。
[rules]
# "recommended"（默认）、"strict"（包含可选规则）或 "security"（不含代码异味）。
# profile = "recommended"
# 关闭和开启的规则。选择器可以是 id（"C003"）、前缀（"C0*"）、"type:smell"、
# "group:tests" 或 "tag:cwe-89"。`enable` 在 `disable` 之后生效。
# disable = ["C003", "type:smell"]
# enable = ["C121"]
# 为规则指定其他严重程度：blocker、critical、major、minor 或 info。
# severity = { C003 = "info", "tag:cwe-89" = "blocker" }

# 不计入报告的问题。所有键都可省略：`rules`（选择器）、`paths`、
# `pattern`（对该行测试的正则表达式）、`reason` 和 `expires`（YYYY-MM-DD）。
# [[ignore]]
# rules = ["V002"]
# paths = ["tests/**", "**/*.fixture.json"]
# reason = "测试数据"
# expires = "2027-12-31"

# 在代码中，一条注释可以屏蔽一个问题。`:` 之后的内容是原因。
#   // molosk-ignore V003: <原因>    本行
#   // molosk-ignore-next-line H002    下一行
#   // molosk-ignore-file C020         整个文件
#   // molosk-ignore-start C0*  ...  // molosk-ignore-end
[suppress]
# false：不理会这些注释。
# comments = true
# 其他可屏蔽所在行的标记。
# markers = ["NOSONAR"]

# 各项度量的上限。下面的值是默认值。
[thresholds]
# function_lines = 100
# function_complexity = 20
# cognitive_complexity = 15
# parameters = 8
# nesting = 4
# class_methods = 35
# class_lines = 1000
# imports = 40
# file_complexity = 250
# file_nesting = 6
# file_lines = 1500
# line_length = 300
# long_lines = 3
# duplicated_lines = 40

# 自定义规则：每条规则一个正则表达式。它们与其他规则一起运行，并出现在
# `molosk rules` 中。只有 `id`、`title` 和 `pattern` 是必填的。
# [[rule]]
# id = "ACME001"
# title = "直接使用旧版客户端"
# description = "LegacyClient 绕过了重试策略。"
# fix = "请使用 ResilientClient。"
# type = "smell"
# severity = "major"
# languages = ["cs", "js"]
# pattern = 'new\s+LegacyClient\('
# not = 'ResilientClient'
# paths = ["src/**"]
# exclude = ["src/legacy/**"]
# type：smell（默认）、bug、vuln、hotspot 或 suspicious。severity：blocker、critical、
# major（默认）、minor 或 info。`not`：该行同时匹配它时不报告。
# 其他键：file_has、file_not、multiline、code_only、comments、secret、scope、max、debt、tags。

# 不参与分析的语言。`molosk rules --languages` 会列出已知的语言。
[languages]
# disable = ["sql", "html"]

# 测试覆盖率报告（LCOV、Cobertura、JaCoCo、Clover、OpenCover、Go、Istanbul）。
# 扫描器只读取它们，从不运行测试。留空：尝试常见位置。
[coverage]
# reports = ["coverage/lcov.info"]

# 依赖的许可证，按 SPDX id 填写。`deny` 会使门禁失败；设置 `allow` 后，
# 其他许可证都会被报告。
[licenses]
# deny = ["AGPL-3.0-only", "GPL-3.0-only"]
# allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"]

# 项目自己的请求数据。`sources`：读取请求数据的表达式，作为扫描器已知来源的补充。
# `sanitizers`：结果安全的函数，或用于检查该值的函数。
[flow]
# sources = ['ctx\.input\(', 'getParam\(']
# sanitizers = ["safeUrl", "Acme.Security.Clean"]

# 项目各部分之间不允许存在的依赖。`to` 可以是文件路径，
# 也可以是导入语句中写的名称（可带 *）。
# [[architecture.forbid]]
# from = ["src/domain/**"]
# to = ["src/infrastructure/**", "Acme.Infrastructure*"]
# reason = "领域层不了解基础设施层"
"#;

pub static MESSAGES: &[(&str, &str)] = &[
    // ----- command line -----
    ("cli.molosk.about", "Molosk Scanner：依赖库的看门犬。\n在本机扫描代码和依赖，绝不上传源代码。\n未指定 --offline 时，依赖的名称和版本会在 OSV (api.osv.dev) 上查询。"),
    ("cli.molosk.lang", "输出语言：en（默认）、pt-BR、es、de、fr 或 zh-CN（也可用 MOLOSK_LANG 或 molosk.toml 设置）"),
    ("cli.molosk.lang.value", "语言"),
    ("cli.usage", "用法"),
    ("cli.commands", "命令"),
    ("cli.options", "选项"),
    ("cli.arguments", "参数"),
    ("cli.help", "显示此帮助"),
    ("cli.version", "显示版本号"),
    ("cli.scan.about", "扫描文件夹：代码、可疑行为和依赖"),
    ("cli.scan.path", "要扫描的文件夹"),
    ("cli.scan.format", "报告格式"),
    ("cli.scan.output", "将报告写入此文件，而不是打印出来"),
    ("cli.scan.output.value", "文件"),
    ("cli.scan.fail_on", "存在达到或超过此严重程度的问题时判定失败（退出码 1）：blocker、critical、major、minor"),
    ("cli.scan.fail_on.value", "严重程度"),
    ("cli.scan.fail_on_rating", "任一评级达到或差于此值时判定失败（退出码 1）：A、B、C、D、E"),
    ("cli.scan.fail_on_rating.value", "评级"),
    ("cli.scan.offline", "不发起任何网络请求：不查询漏洞（查询会将依赖名称和版本发送给 OSV），也不上传"),
    ("cli.scan.upload", "将结果发送到 Molosk 控制台：指标、项目名称、仓库地址、分支、提交，以及包含各清单文件路径的依赖列表（仅在使用 --with-code 时包含源代码）"),
    ("cli.scan.with_locations", "配合 --upload：附带每个问题的规则、文件和行号（绝不包含代码片段）"),
    ("cli.scan.with_code", "配合 --upload：同时发送每个问题前后的代码行（机密值已隐藏），以便控制台展示并解释（绝不发送整个文件）"),
    ("cli.scan.no_wait", "配合 --upload：结果送达后立即退出，不等待平台完成分析"),
    ("cli.scan.wait_timeout", "配合 --upload：等待平台分析的时长，例如 90s、45m 或 2h（默认：30m）"),
    ("cli.scan.wait_timeout.value", "时长"),
    ("cli.scan.server", "Molosk 控制台地址（或使用 MOLOSK_SERVER、`molosk login`；默认 https://app.molosk.com）。项目的 molosk.toml 无权指定该地址"),
    ("cli.scan.token", "个人扫描器令牌（或使用 MOLOSK_TOKEN、`molosk login`）"),
    ("cli.scan.project", "报告和控制台中使用的项目名称（默认：molosk.toml 中的值或文件夹名称）"),
    ("cli.scan.project.value", "名称"),
    ("cli.scan.exclude", "不纳入扫描的文件模式，.gitignore 风格（可重复指定）"),
    ("cli.scan.no_deps", "不读取依赖文件"),
    ("cli.scan.no_code", "不分析代码（仅分析依赖）"),
    ("cli.scan.no_color", "关闭文本输出中的颜色"),
    ("cli.rules.about", "列出规则目录"),
    ("cli.rules.format", "输出格式"),
    ("cli.init.about", "在项目文件夹中创建带注释的 molosk.toml"),
    ("cli.init.path", "项目文件夹"),
    ("cli.init.force", "覆盖已有的 molosk.toml"),
    ("cli.login.about", "验证令牌，并将控制台访问凭据保存到用户配置文件夹"),
    ("cli.login.server", "Molosk 控制台地址（或使用 MOLOSK_SERVER 变量）"),
    ("cli.login.token", "个人扫描器令牌，mlk_... 建议省略：此时会从 MOLOSK_TOKEN 或标准输入读取令牌，或提示输入且不回显"),
    ("cli.logout.about", "删除已保存的访问凭据"),
    ("cli.version.about", "显示版本号"),
    // ----- general messages -----
    ("label.error", "错误"),
    ("label.warning", "警告"),
    ("lang.invalid", "未知语言：{source} 中的 \"{value}\"（请使用 en、pt-BR、es、de、fr 或 zh-CN）"),
    ("err.not_dir", "{path} 不是文件夹"),
    ("err.write", "无法写入 {path}：{err}"),
    ("err.read", "无法读取 {path}：{err}"),
    ("err.create_dir", "无法创建 {path}：{err}"),
    ("err.remove", "无法删除 {path}：{err}"),
    ("logout.removed", "已从本机删除访问凭据。"),
    ("logout.none", "没有已保存的访问凭据。"),
    ("init.exists", "{path} 已存在。使用 --force 覆盖。"),
    ("init.created", "已创建 {path}。请调整排除项、私有库和质量门禁。"),
    ("init.template", TEMPLATE),
    ("login.bad_token", "令牌格式不符合预期。扫描器令牌以 mlk_ 开头，长度为 44 个字符。"),
    ("login.connected", "已以 {who} 身份连接到 {server}。"),
    ("login.saved", "访问凭据已保存到 {path}（位于项目之外）。"),
    ("login.validate_failed", "无法在 {server} 验证令牌：{err}"),
    ("config.invalid", "{path} 无效：{err}"),
    ("config.no_user_dir", "无法定位用户配置文件夹"),
    ("config.bad_server", "服务器地址无效：\"{url}\"（请使用 https://host，不含用户名、查询参数或片段）"),
    ("config.bad_severity", "严重程度无效：\"{value}\"（请使用 blocker、critical、major 或 minor）"),
    ("config.bad_rating", "评级无效：\"{value}\"（请使用 A、B、C、D 或 E）"),
    ("config.bad_type", "规则类型无效：\"{value}\"（请使用 smell、bug、vuln、hotspot 或 suspicious）"),
    ("config.bad_rule_severity", "严重程度无效：\"{value}\"（请使用 blocker、critical、major、minor 或 info）"),
    ("config.bad_profile", "规则配置无效：\"{value}\"（请使用 recommended、strict 或 security）"),
    ("config.unknown_rule", "\"{value}\" 不匹配任何规则（参见 `molosk rules`）"),
    ("config.bad_threshold", "阈值 \"{name}\" 必须大于零"),
    ("config.bad_language", "未知语言：\"{value}\"（参见 `molosk rules --languages`）"),
    ("config.bad_pattern", "表达式无效：{err}"),
    ("config.bad_rule", "规则 \"{id}\"：{err}"),
    ("config.rule.duplicate", "该 id 已被另一条规则使用"),
    ("config.rule.bad_id", "id 必须以字母开头，由 2 到 40 个字母、数字、\".\"、\"_\" 或 \"-\" 组成"),
    ("config.rule.bad_title", "标题为必填项（一行，最多 200 个字符）"),
    ("config.rule.bad_scope", "范围无效：\"{value}\"（请使用 prod、tests 或 all）"),
    ("config.bad_ignore", "[[ignore]] 第 {n} 项：{err}"),
    ("config.ignore.empty", "请至少填写 `rules`、`paths`、`pattern` 之一"),
    ("config.ignore.bad_date", "日期无效 \"{value}\"（请使用 YYYY-MM-DD）"),
    ("walk.not_found", "找不到文件夹：{path}（{err}）"),
    ("walk.bad_exclude", "排除模式 \"{glob}\" 无效：{err}"),
    ("walk.bad_excludes", "排除模式无效：{err}"),
    ("http.network", "网络故障：{err}"),
    ("http.not_json", "响应无效（不是 JSON）"),
    ("http.status", "服务器返回 {status}"),
    ("http.status_msg", "服务器返回 {status}：{msg}"),
    ("http.dashboard.401", "扫描器令牌缺失、无效、已过期或已吊销。请在控制台中创建令牌并运行 `molosk login`，或设置 MOLOSK_TOKEN。"),
    ("http.dashboard.403", "此账户已被封禁或停用"),
    ("http.dashboard.413", "上传内容超过大小限制"),
    ("http.dashboard.429", "请求过多，或已达到账户的每日上传上限。请稍后重试。"),
    ("http.dashboard.unavailable", "控制台暂时不可用。请稍后重试。"),
    ("config.http_server", "服务器地址 \"{url}\" 使用 http://（未加密）：令牌将以明文传输。请使用 https://。仅本机地址（localhost、127.0.0.1、[::1]）允许使用 http://。"),
    ("http.redirect", "服务器返回 {status}，即重定向到 {to}。令牌绝不会随重定向发送：请在 --server 中填写最终地址。"),
    ("upload.project_server_untrusted", "本项目的 molosk.toml 指向 {project}，但您的令牌属于 {trusted}。项目文件无权决定令牌的发送目标，因此未发送任何内容。如果您信任 {project}，请亲自指定：运行 `molosk login --server {project}`，或传入 --server {project}（或 MOLOSK_SERVER）并附带该服务器的令牌。"),
    ("upload.stored_token_other_server", "`molosk login` 保存的令牌属于 {stored}，而不是 {server}，且只会发送到保存时对应的服务器。请运行 `molosk login --server {server}`，或通过 MOLOSK_TOKEN 传入该服务器的令牌。"),
    ("login.prompt", "扫描器令牌（mlk_...）"),
    ("login.read_failed", "无法读取令牌：{err}"),
    ("login.no_token", "未提供令牌。请在提示时输入、通过标准输入传入，或设置 MOLOSK_TOKEN。"),
    ("login.token_flag_warning", "通过 --token 传入的令牌会保留在 shell 历史记录中，并显示在进程列表里。建议使用不带 --token 的 `molosk login`（输入令牌时不回显）、标准输入或 MOLOSK_TOKEN。"),
    ("write.err.symlink", "拒绝写入 {path}：它是符号链接"),
    ("write.err.outside", "拒绝写入 {path}：它指向项目文件夹（{root}）之外"),
    // ----- upload to the dashboard -----
    ("upload.need_server", "--upload 需要控制台地址：请使用 --server、MOLOSK_SERVER 或 `molosk login`。"),
    ("upload.need_token", "--upload 需要令牌：请使用 `molosk login`、--token 或 MOLOSK_TOKEN。"),
    ("upload.dropped_locations", "为符合 API 限制，上传时省略了 {n} 个问题位置。"),
    ("upload.dropped_deps", "上传时省略了 {n} 个依赖（名称不符合 API 接受的格式，或超出 20,000 个的上限）。"),
    ("upload.sent", "结果已发送到控制台（扫描 {id}）。"),
    ("upload.code_sent", "{n} 个问题已连同代码行一起发送（--with-code）。疑似机密的值已隐藏。"),
    ("upload.code_dropped", "为满足 API 限制，{n} 个问题未附带代码行。"),
    ("upload.code_refused", "如果此控制台尚不接受代码行，请不带 --with-code 发送结果。"),
    ("upload.registered", "已登记"),
    ("upload.see", "请访问 {url} 查看"),
    ("upload.public", "公开报告：{url}"),
    ("upload.failed", "上传到控制台失败：{err}"),
    ("upload.too_big", "上传内容为 {kb} KB，超过 API 的 2 MB 限制。请不带 --with-locations 上传。"),
    ("upload.bad_whoami", "服务器响应异常（缺少电子邮箱）。请确认这是 Molosk 控制台的地址。"),
    // ----- waiting for the platform -----
    ("wait.start", "正在等待平台完成分析（最长 {limit}；使用 --no-wait 可跳过）"),
    ("wait.queued", "排队中，当前第 {position} 位"),
    ("wait.queued_plain", "排队中"),
    ("wait.running", "正在分析依赖库：{pct}%"),
    ("wait.running_count", "正在分析依赖库：{pct}%（{current}/{total}）"),
    ("wait.stalled", "分析引擎没有响应"),
    ("wait.done", "平台分析已完成，用时 {time}"),
    ("wait.reputation", "信誉分 {value}/100"),
    ("wait.risk.trusted", "可信"),
    ("wait.risk.attention", "需关注"),
    ("wait.risk.risk", "有风险"),
    ("wait.libraries", "库：公共 {public} 个，私有 {private} 个"),
    ("wait.vulnerable", "{n} 个存在未修复的漏洞"),
    ("wait.unsupported", "此控制台不提供分析进度：扫描器未等待分析完成。"),
    ("wait.failed", "平台未能完成分析。结果已送达：请在控制台查看原因。"),
    ("wait.canceled", "分析已在平台上取消。"),
    ("wait.gone", "该扫描在分析过程中已从控制台删除。"),
    ("wait.lost", "结果已送达，但无法读取分析进度：{err}"),
    ("wait.timeout", "平台未在 {limit} 内完成分析。结果已送达，分析将在控制台中继续进行。使用 --wait-timeout 可延长等待时间，使用 --no-wait 则不等待。"),
    ("wait.err.duration", "--wait-timeout 中的时长无效：\"{value}\"（请使用 90s、45m 或 2h，范围为 1s 到 24h）"),
    // ----- scan -----
    ("scan.saved", "报告已写入 {path} · 评级：可疑性 {suspicion}，安全性 {security}，可靠性 {reliability}，可维护性 {maintainability} · {findings} 个问题，依赖中 {vulns} 个漏洞"),
    ("scan.gate_failed", "质量门禁未通过：{reasons}"),
    ("code.not_analyzed", "未分析代码（--no-code）。"),
    ("warn.unreadable", "{n} 个文件无法读取（权限不足、杀毒软件拦截或文件被占用），未纳入扫描。"),
    ("warn.manifests_limit", "{n} 个依赖文件未纳入扫描（上限为 {max} 个）。"),
    ("warn.osv_failed", "无法在 OSV 上查询漏洞：{err}"),
    ("warn.truncated", "漏洞列表可能不完整（已达到查询上限）。"),
    ("manifest.unreadable", "无法读取该文件"),
    ("manifest.bad_json", "JSON 无效：{err}"),
    ("manifest.bad_toml", "TOML 无效：{err}"),
    ("dep.inherited", "继承自父项目"),
    ("dep.path_or_git", "路径或 git"),
    ("vuln.reason.no_deps", "未分析依赖（--no-deps）"),
    ("vuln.reason.offline", "离线模式：未进行任何网络查询"),
    ("vuln.reason.failed", "OSV 查询失败：{err}"),
    ("gate.reason.findings", "{n} 个问题的严重程度达到或超过{severity}"),
    ("gate.reason.rating", "{rating}评级为 {value}（门限：{limit} 或更差）"),
    ("gate.reason.new_findings", "{n} 个新问题的严重程度达到或超过{severity}"),
    ("gate.reason.coverage", "行覆盖率为 {value}%（最低要求：{limit}%）"),
    ("gate.reason.no_coverage", "未找到覆盖率报告（最低覆盖率：{limit}%）"),
    ("gate.reason.duplication", "重复行占 {value}%（门限：{limit}%）"),
    ("gate.reason.debt", "技术债务比率为 {value}%（门限：{limit}%）"),
    ("gate.reason.count", "{kind}类问题 {n} 个（门限：{limit}）"),
    ("gate.reason.total", "共 {n} 个问题（门限：{limit}）"),
    ("gate.reason.vulns", "依赖中有 {n} 个已知漏洞的严重程度达到或超过{severity}"),
    ("gate.reason.license", "{n} 个依赖使用了项目拒绝的许可证"),
    ("config.bad_gate_type", "[gate] max_findings 中的问题类型未知：\"{value}\"（请使用 suspicious、vuln、hotspot、bug、smell 或 total）"),
    ("config.bad_vuln_severity", "漏洞严重程度无效：\"{value}\"（请使用 critical、high、moderate 或 low）"),
    ("config.bad_percent", "[gate] {key} 中的百分比无效：{value}（请使用 0 到 100 之间的数字）"),
    ("baseline.invalid", "{file} 不是由 `molosk scan --format json` 写出的报告"),
    ("coverage.invalid", "{file} 不是扫描器能读取的覆盖率报告（LCOV、Cobertura、JaCoCo、Clover、OpenCover、Go 覆盖率文件或 Istanbul JSON）"),
    ("coverage.outside", "{file}：molosk.toml 中列出的覆盖率报告必须位于项目内"),
    ("sbom.bad_format", "SBOM 格式无效：\"{value}\"（请使用 cyclonedx 或 spdx）"),
    ("sbom.saved", "SBOM 已写入 {path}（{format}，{n} 个组件）"),
    ("text.coverage", "测试覆盖率：行 {lines}%（{covered}/{total}）{branches} · {source}"),
    ("text.coverage_branches", "，分支 {rate}%"),
    ("text.coverage_low", "覆盖最少：{list}"),
    ("text.baseline", "与 {file} 比较：新增 {new} 个，已知 {known} 个，已消失 {fixed} 个"),
    ("tag.new", "新"),
    ("tag.optional", "可选"),
    ("text.suppressed", "项目排除的问题：代码注释排除 {comment} 个，molosk.toml 排除 {config} 个"),
    ("text.customization", "项目更改的规则：关闭 {disabled} 条，启用可选规则 {enabled} 条，自定义 {custom} 条"),
    ("text.expired", "已过期、不再生效的 [[ignore]] 条目：{list}"),
    ("text.licenses", "许可证：{known} 个依赖有声明，{unknown} 个没有"),
    ("text.license_denied", "{name} {version}：许可证 {license} 被项目拒绝"),
    ("text.license_not_allowed", "{name} {version}：许可证 {license} 不在项目接受的范围内"),
    ("text.malicious", "恶意软件包：{list}"),
    ("rules.languages_title", "扫描器读取的语言和文件类型（{n}）"),
    ("rules.count", "{n} 条规则"),
    ("rules.no_match", "没有与 \"{selector}\" 匹配的规则"),
    ("rules.standards", "标准：{list}"),
    ("rules.languages", "语言：{list}"),
    ("verdict.none", "未发现可疑手法。"),
    ("verdict.some", "{n} 个可疑信号；其中最严重的是：{title}。"),
    ("note.only_binaries", "该项目仅包含编译后的二进制文件：没有可读取的源代码。"),
    ("note.skipped", "{n} 个过大或超出数量上限的文件未纳入扫描。"),
    ("cap.net", "访问网络"),
    ("cap.shell", "执行系统命令"),
    ("cap.eval", "执行运行时拼装的代码"),
    ("cap.dynload", "按计算出的名称加载模块"),
    ("cap.envall", "读取全部环境变量"),
    ("cap.secretfile", "读取凭据文件"),
    ("cap.blob", "携带大段编码数据"),
    // ----- finding details -----
    ("detail.dup", "约 {n} 行重复代码"),
    ("detail.build_rs", "build.rs 会在项目编译时运行"),
    ("detail.decodes_to", "解码结果为 {value}"),
    ("detail.url_pieces", "由多段拼接而成的地址"),
    ("detail.url_codes", "以字符编码形式书写的地址"),
    ("detail.url_reversed", "倒序书写的地址"),
    ("detail.minified", "{kb} KB，共 {lines} 行"),
    ("detail.decisions", "{lines} 行中有 {decisions} 个判断点"),
    ("detail.nesting", "{depth} 层嵌套"),
    ("detail.lines", "{lines} 行"),
    ("detail.fn_lines", "{name}：{n} 行代码（上限：{max}）"),
    ("detail.fn_complexity", "{name}：函数内有 {n} 条路径（上限：{max}）"),
    ("detail.fn_cognitive", "{name}：认知复杂度 {n}（上限：{max}）"),
    ("detail.fn_nesting", "{name}：嵌套 {n} 层（上限：{max}）"),
    ("detail.fn_params", "{name}：{n} 个参数（上限：{max}）"),
    ("detail.class_methods", "{name}：{n} 个方法（上限：{max}）"),
    ("detail.class_lines", "{name}：{n} 行代码（上限：{max}）"),
    ("detail.cohesion", "{name}：{n} 组方法之间不共享任何字段（{sizes} 个方法）"),
    ("detail.imports", "{n} 个导入（上限：{max}）"),
    ("detail.same_as", "与 {name}（第 {line} 行）的函数体相同"),
    ("detail.cycle", "循环导入：{path}"),
    ("detail.cycle_more", "{n} 个文件的循环导入：{path}"),
    ("detail.layer", "导入了 {target}"),
    ("detail.layer_reason", "导入了 {target}：{reason}"),
    ("detail.flow", "{name}保存了第 {line} 行读取的请求数据"),
    ("detail.flow_param", "{name} 由框架用请求数据填充"),
    ("detail.flow_call", "{name} 在第 {line} 行的调用中收到请求数据"),
    ("config.bad_layer", "[[architecture.forbid]] 条目需要 `from` 和 `to`"),
    ("config.bad_sanitizer", "[flow] sanitizers 中的名称无效：\"{value}\"（请使用函数名，例如 clean 或 Acme.Security.Clean）"),
    ("config.bad_source", "[flow] sources 中的表达式无效：\"{value}\"：{err}"),
    ("config.source.empty", "它能匹配空文本，这样每一行都会被当作请求数据"),
    ("detail.flow_own", "请求数据，由项目在 [flow] sources 中定义"),
    ("detail.long_lines", "{n} 行超过 300 个字符"),
    ("detail.dense", "{lines} 行中有 {decisions} 个判断，{depth} 层嵌套"),
    ("detail.fingerprint", "在具有网络访问的文件中收集了 {n} 类机器数据"),
    ("detail.uses", "使用了{what}"),
    ("detail.what.net", "网络"),
    ("detail.what.shell", "系统命令"),
    ("detail.what.eval", "动态执行"),
    ("detail.secret_files_net", "凭据文件 + 网络"),
    ("detail.env_net", "全部环境变量 + 网络"),
    ("detail.blob_eval", "编码数据块 + 动态执行"),
    ("detail.cmdclass", "setup.py 替换了安装步骤（cmdclass）"),
    ("detail.msbuild", ".targets/.props 文件在构建期间执行命令"),
    ("detail.nuget", "{file} 会在安装 NuGet 包时运行"),
    ("detail.masked", "[已隐藏]"),
    // ----- severity of dependency vulnerabilities -----
    ("osv.sev.critical", "严重"),
    ("osv.sev.high", "高"),
    ("osv.sev.moderate", "中"),
    ("osv.sev.low", "低"),
    ("osv.sev.unknown", "未知"),
    // ----- texts shared by the reports -----
    ("tag.install", "安装"),
    ("tag.test", "测试/示例"),
    ("report.languages", "语言（行数）：{list}"),
    ("report.capabilities", "代码中发现的能力：{list}"),
    ("report.install_files", "在安装或构建时运行：{list}"),
    ("report.no_findings", "未发现问题。"),
    ("report.vulns_not_checked", "未查询漏洞：{reason}"),
    ("col.stack", "技术栈"),
    ("col.library", "库"),
    ("col.version", "版本"),
    ("col.use", "用途"),
    ("col.status", "状态"),
    ("col.origin", "来源"),
    ("dep.local", "本地（路径或 git）"),
    ("dep.clean", "无已知漏洞"),
    ("dep.unpinned", "版本未锁定"),
    ("dep.unchecked", "未查询"),
    ("vuln.fixed_in", "已在 {version} 中修复"),
    ("vuln.no_fix", "暂无修复信息"),
    // ----- text report -----
    ("text.header", "Molosk Scanner {version} · 依赖库的看门犬"),
    ("text.project", "项目：    "),
    ("text.folder", "文件夹：  "),
    ("text.git", "Git：     "),
    ("text.date", "日期：    "),
    ("text.ratings_title", "评级（A 最好，E 最差）"),
    ("text.metrics_title", "指标"),
    ("text.metrics_size", "分析文件数：{files} · 行数：{lines}（代码 {code_lines} 行）· 函数数：{functions}"),
    ("text.metrics_quality", "复杂度：{complexity}（每个函数 {per_function}）· 重复率：{duplication}% · 技术债务：{debt} 分钟（{ratio}%）"),
    ("text.metrics_skipped", "压缩代码：{minified} · 二进制文件：{binaries} · 未纳入（大小/上限）：{skipped}"),
    ("text.findings_title", "问题（{n}）"),
    ("text.more_findings", "... 另有 {n} 个（使用 --format json 或 html 查看全部）"),
    ("text.deps_title", "依赖（直接 {direct} 个，传递 {transitive} 个）"),
    ("text.no_manifests", "未找到受支持技术栈的依赖文件。"),
    ("text.manifest", "{path}（声明了 {n} 个）"),
    ("text.manifest_lock", "{path}（声明了 {n} 个，版本来自 {lock}）"),
    ("text.vulns_known", "已知漏洞：{deps} 个依赖中共 {total} 个 · 已在 OSV 上查询 {queried} 个"),
    ("text.private_count", "{n} 个私有库：绝不会在本机之外查询。"),
    ("text.unpinned_count", "{n} 个未锁定版本：没有确切版本就无法查询漏洞（请使用锁定文件）。"),
    ("text.dep_private", "私有（未查询）"),
    ("text.dep_vulns", "{n} 个未修复漏洞，最严重：{worst}"),
    ("text.transitive", "（传递依赖）"),
    ("text.more", "... 另有 {n} 个"),
    ("text.more_deps", "... 另有 {n} 个（使用 --format json 或 html 查看全部）"),
    ("text.verdict_title", "结论"),
    ("text.vulns_summary", "依赖中有 {n} 个已知漏洞；最严重的级别：{worst}。"),
    ("text.gate_failed", "质量门禁：未通过"),
    ("text.footer", "启发式静态分析：可能存在误报。没有任何代码离开本机。"),
    ("text.footer_shared", "启发式静态分析：可能存在误报。只有每个问题前后的代码行会发送到您的控制台（--with-code）。"),
    ("rules.title", "Molosk 规则目录（{n} 条规则）"),
    ("rules.severities", "严重程度"),
    ("rules.ratings", "评级"),
    // ----- HTML report -----
    ("html.analyzed", "扫描时间 {date} · {ms} ms · 扫描器 {version}"),
    ("html.vulns_summary", "{deps} 个依赖中有 {n} 个已知漏洞；最严重的级别：{worst}。"),
    ("html.gate_failed", "质量门禁：未通过"),
    ("html.ratings", "评级"),
    ("html.metrics", "指标"),
    ("html.m.files", "分析文件数"),
    ("html.m.code_lines", "代码行数"),
    ("html.m.functions", "函数数"),
    ("html.m.complexity", "复杂度"),
    ("html.m.per_function", "每个函数 {value}"),
    ("html.m.duplication", "重复率"),
    ("html.m.debt", "技术债务"),
    ("html.m.minified", "压缩代码 / 二进制文件"),
    ("html.m.skipped", "未纳入扫描"),
    ("html.findings", "问题（{n}）"),
    ("html.all", "全部（{n}）"),
    ("html.deps_title", "依赖（直接 {direct} 个，传递 {transitive} 个）"),
    ("html.vulns_known", "{deps} 个依赖中有 {total} 个已知漏洞。已在 OSV 上查询 {queried} 个（仅发送生态系统、名称和版本）。"),
    ("html.files_read", "已读取的文件："),
    ("html.no_deps", "未找到受支持技术栈的依赖。"),
    ("html.dep_private", "私有"),
    ("html.dep_private_note", "不在本机之外查询"),
    ("html.transitive", "传递依赖"),
    ("html.footer", "由 Molosk Scanner {version}（{os} {arch}）生成。启发式静态分析：可能存在误报。此报告为本地报告；没有任何代码离开执行扫描的机器。"),
    ("html.footer_shared", "由 Molosk Scanner {version}（{os} {arch}）生成。启发式静态分析：可能存在误报。此报告为本地报告。只有每个问题前后的代码行已发送到您的控制台（--with-code）。"),
    ("html.findings_intro", "每张卡片解释一个问题：为什么重要、如何修复以及所在位置。最严重的排在最前。"),
    ("html.why", "为什么重要"),
    ("html.fix", "如何修复"),
    ("html.whole_file", "针对整个文件，而不是某一行。"),
    ("html.more", "再显示 {n} 个"),
    ("html.masked", "{mask} 表示该值疑似机密，已隐藏。"),
    // ----- SARIF -----
    ("sarif.help", "{why} {fix} 类型：{kind}。严重程度：{severity}。"),
    ("sarif.dep.short", "存在已知漏洞的依赖"),
    ("sarif.dep.full", "当前使用的该库版本在 OSV 上记录有公开漏洞。"),
    ("sarif.dep.help", "请将库更新到消息中给出的修复版本。"),
    ("sarif.dep.tag", "依赖"),
    ("sarif.fixed_in", "已在 {version} 中修复。"),
    ("sarif.no_fix", "暂无修复版本信息。"),
    ("sarif.srcroot", "所扫描项目的根目录"),
    ("cli.scan.banner", "README 横幅：以逗号分隔的样式，或 `all`（参见 `molosk banner --list`）。使用 --upload 时，横幅来自项目的公开报告，该报告会被打开"),
    ("cli.scan.banner.value", "样式"),
    ("cli.scan.banner_local", "将横幅保留为项目中的 SVG 文件，不打开公开报告"),
    ("cli.scan.banner_dir", "横幅文件夹（默认：所扫描文件夹中的 .molosk/banners）"),
    ("cli.scan.banner_dir.value", "目录"),
    ("cli.scan.banner_theme", "横幅主题：dark、light 或 both"),
    ("cli.scan.banner_theme.value", "主题"),
    ("cli.scan.banner_no_date", "横幅中不显示扫描日期"),
    ("cli.scan.summary", "生成 Markdown 摘要，用于流水线运行摘要"),
    ("cli.scan.summary.value", "文件"),
    ("cli.banner.about", "根据 JSON 扫描报告生成 SVG 横幅"),
    ("cli.banner.from", "由 `molosk scan --format json` 生成的报告"),
    ("cli.banner.from.value", "文件"),
    ("cli.banner.model", "样式，以逗号分隔，或 `all`（默认：all）"),
    ("cli.banner.model.value", "样式"),
    ("cli.banner.dir", "SVG 的输出文件夹"),
    ("cli.banner.dir.value", "目录"),
    ("cli.banner.theme", "主题：dark、light 或 both"),
    ("cli.banner.theme.value", "主题"),
    ("cli.banner.no_date", "横幅中不显示扫描日期"),
    ("cli.banner.summary", "同时生成 Markdown 摘要，用于流水线运行摘要"),
    ("cli.banner.summary.value", "文件"),
    ("cli.banner.list", "列出可用的样式"),
    ("cli.readme.about", "在 README 的 Molosk 标记之间添加或更新横幅"),
    ("cli.readme.path", "项目文件夹"),
    ("cli.readme.file", "README 文件，相对于项目文件夹"),
    ("cli.readme.file.value", "文件"),
    ("cli.readme.dir", "横幅文件夹，相对于项目文件夹"),
    ("cli.readme.dir.value", "目录"),
    ("cli.readme.scanned", "传给 `molosk scan` 的文件夹（相对于项目文件夹），当它不是项目文件夹本身时使用"),
    ("cli.readme.scanned.value", "目录"),
    ("cli.readme.local", "使用项目中的 SVG 文件，不包含网站地址"),
    ("cli.readme.model", "要显示的样式，以逗号分隔（默认：上次扫描的样式，或文件夹中已有的样式）"),
    ("cli.readme.model.value", "样式"),
    ("cli.readme.link", "点击横幅时打开的地址（默认：项目的公开报告，如已发布）"),
    ("cli.readme.link.value", "URL"),
    ("cli.readme.check", "不写入：如果 README 需要更改，则以退出码 1 结束"),
    ("banner.about.hero", "用于 README 顶部的宽幅横条，包含小狗、评级和总计（1200×300）"),
    ("banner.about.summary", "摘要卡片：四项评级、漏洞、库和代码（880×270）"),
    ("banner.about.grade", "紧凑徽章，显示总评，即四项评级中最差的一项（A 到 E）"),
    ("banner.about.ratings", "紧凑徽章，显示四项评级：可疑性、安全性、可靠性和可维护性"),
    ("banner.about.vulns", "紧凑徽章，按严重程度显示库的已知漏洞"),
    ("banner.about.libs", "库卡片：总数、有漏洞、无已知缺陷和未检查（432×244）"),
    ("banner.about.code", "代码分析卡片：按严重程度统计的问题、评级、行数和重复率（432×244）"),
    ("banner.alt.hero", "Molosk：项目概览"),
    ("banner.alt.summary", "Molosk：扫描摘要"),
    ("banner.alt.grade", "Molosk：总评"),
    ("banner.alt.ratings", "Molosk：A 到 E 评级"),
    ("banner.alt.vulns", "Molosk：库漏洞"),
    ("banner.alt.libs", "Molosk：库"),
    ("banner.alt.code", "Molosk：代码分析"),
    ("banner.err.model", "未知的横幅样式：{value}。可用样式：{models}，或 all"),
    ("banner.err.none", "未指定横幅样式。可用样式：{models}，或 all"),
    ("banner.err.theme", "未知的横幅主题：{value}。请使用 dark、light 或 both"),
    ("banner.err.schema", "该文件不是 {schema} 报告。请使用 `molosk scan --format json` 生成"),
    ("banner.err.from", "请用 --from 指定报告（由 `molosk scan --format json` 生成），或使用 --list"),
    ("banner.err.json", "{path} 不是有效的 JSON：{err}"),
    ("banner.written", "{dir} 中有 {n} 个横幅（{changed} 个有变化）"),
    ("banner.summary_written", "Markdown 摘要已写入 {path}"),
    ("banner.site", "README 横幅来自此报告，任何拥有该地址的人都可以打开。要全部保留在本地，请使用 --banner-local"),
    ("banner.site_off", "此项目的公开报告已在控制台中关闭，因此横幅已写为文件。要使用网站的横幅，请在控制台中打开报告"),
    ("banner.site_unsupported", "此控制台尚不提供 README 横幅，因此横幅已写为文件"),
    ("banner.site_failed", "无法为 README 横幅打开公开报告：{err}"),
    ("banner.grade.label", "总评"),
    ("banner.grade.a", "优秀"),
    ("banner.grade.b", "良好"),
    ("banner.grade.c", "需关注"),
    ("banner.grade.d", "较差"),
    ("banner.grade.e", "危急"),
    ("banner.vuln.critical", "严重"),
    ("banner.vuln.high", "高危"),
    ("banner.vuln.moderate", "中危"),
    ("banner.vuln.low", "低危"),
    ("banner.vulns.label", "漏洞"),
    ("banner.vulns.unchecked", "未检查"),
    ("banner.vulns.none", "无已知漏洞"),
    ("banner.version", "扫描器 v{version}"),
    ("banner.summary.eyebrow", "Molosk Scanner 报告"),
    ("banner.findings.one", "{n} 个问题"),
    ("banner.findings.other", "{n} 个问题"),
    ("banner.code.title", "代码分析"),
    ("banner.code.skipped", "未分析代码"),
    ("banner.code.inlines", "个问题，共 {lines} 行"),
    ("banner.code.finding", "个代码问题"),
    ("banner.code.findings", "个代码问题"),
    ("banner.code.foot", "{lines} 行代码 · 重复率 {duplication}%"),
    ("banner.libs.title", "依赖库"),
    ("banner.libs.split", "直接：{direct} · 传递：{transitive}"),
    ("banner.libs.skipped", "未分析库"),
    ("banner.libs.total", "个项目依赖库"),
    ("banner.libs.affected", "有漏洞"),
    ("banner.libs.clean", "无已知缺陷"),
    ("banner.libs.unchecked", "未检查"),
    ("banner.libs.private.one", "{n} 个私有"),
    ("banner.libs.private.other", "{n} 个私有"),
    ("banner.short.suspicion", "可疑"),
    ("banner.short.security", "安全"),
    ("banner.short.reliability", "可靠"),
    ("banner.short.maintainability", "可维护"),
    ("banner.hero.eyebrow", "由 Molosk 守护"),
    ("banner.hero.line", "代码和库由依赖库的看门犬 Molosk Scanner 扫描。"),
    ("banner.hero.vuln.one", "{n} 个已知漏洞"),
    ("banner.hero.vuln.other", "{n} 个已知漏洞"),
    ("banner.hero.lib.one", "{n} 个库"),
    ("banner.hero.lib.other", "{n} 个库"),
    ("banner.hero.finding.one", "{n} 个代码问题"),
    ("banner.hero.finding.other", "{n} 个代码问题"),
    ("banner.md.title", "Molosk · {project}"),
    ("banner.md.rating", "评级"),
    ("banner.md.grade", "等级"),
    ("banner.md.findings", "问题"),
    ("banner.md.code", "{lines} 行中有 {findings} 个问题 · 重复率 {duplication}%"),
    ("banner.md.vulns", "{total} 个已知漏洞，涉及 {libs} 个库"),
    ("banner.md.foot", "由 Molosk Scanner 在本次运行中生成。源代码未发送到任何地方。"),
    ("banner.md.coverage_label", "测试覆盖率"),
    ("banner.md.coverage", "行 {lines}%"),
    ("banner.md.coverage_branches", "行 {lines}%，分支 {branches}%"),
    ("banner.md.baseline_label", "与基线比较"),
    ("banner.md.baseline", "新增 {new} 个，已知 {known} 个，已消失 {fixed} 个"),
    ("banner.md.gate_failed", "质量门禁：未通过"),
    ("readme.note", "此区块由 Molosk Scanner（molosk readme）生成。请勿手动编辑：每次运行都会重写。"),
    ("readme.err.outside", "横幅文件夹（{dir}）必须位于项目内，README 才能引用它"),
    ("readme.err.markers", "README 中的 Molosk 标记不完整或重复。请只保留一对：<!-- molosk:start --> 和 <!-- molosk:end -->"),
    ("readme.err.link", "--link 中的地址无效：{value}。请使用 http:// 或 https://"),
    ("readme.err.missing", "样式 {model} 在 {dir} 中没有横幅。请使用 `molosk scan --banner {model}` 生成"),
    ("readme.err.empty", "{dir} 中没有横幅。请使用 `molosk scan --banner all` 生成"),
    ("readme.unchanged", "{path}：横幅已是最新，无需写入"),
    ("readme.kept", "{path}：此文件夹中没有来自控制台的消息，因此保留了已有的网站横幅（使用 --local 可改为显示文件）"),
    ("readme.outdated", "{path}：README 中的横幅已过期"),
    ("readme.updated", "{path}：Molosk 区块已更新（{n} 个横幅）"),
    ("banner.vuln.critical.one", "严重"),
    ("banner.vuln.high.one", "高危"),
    ("banner.vuln.moderate.one", "中危"),
    ("banner.vuln.low.one", "低危"),
];
