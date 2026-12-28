//! Brazilian Portuguese messages. This is the reference table: the other
//! tables must have exactly the same keys and the same parameters.

const TEMPLATE: &str = r#"# Configuração do Molosk Scanner para este projeto.
# Este arquivo pode ir para o repositório. O token NUNCA fica aqui:
# use `molosk login` ou a variável de ambiente MOLOSK_TOKEN.

# Endereço do painel Molosk para onde este projeto envia (usado só com --upload).
# É uma conferência, não um destino: o token só vai para o servidor do
# `molosk login`, do --server ou do MOLOSK_SERVER, e o envio é recusado quando
# esse servidor não é o que está escrito aqui.
# server = "https://molosk.exemplo.com.br"

# Nome do projeto no painel. Padrão: nome da pasta.
# project = "meu-projeto"

# Idioma da saída: "en" (padrão), "pt-BR", "es", "de", "fr" ou "zh-CN".
# A opção --lang e a variável MOLOSK_LANG têm prioridade sobre esta chave.
# lang = "pt-BR"

# Pastas e arquivos fora da análise (padrões no estilo .gitignore).
# O .gitignore do projeto já é respeitado, e pastas como node_modules,
# target, vendor, dist, build e .venv são sempre ignoradas.
exclude = [
    # "legacy/**",
    # "**/*.generated.cs",
]

# Bibliotecas privadas (internas da empresa). Os nomes que casam com estes
# padrões NUNCA são consultados no OSV nem em outro serviço externo, e
# aparecem marcados como "privada" no relatório. Aceita * e ?.
# Para limitar a um stack, use o prefixo: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = [
    # "@minha-empresa/*",
    # "nuget:MinhaEmpresa.*",
]

# Portão de qualidade para CI: o comando termina com código 1 quando falha.
[gate]
# Falha se houver achado com esta gravidade ou pior: blocker, critical, major, minor.
# fail_on = "critical"
# Falha se alguma nota (suspeita, segurança, confiabilidade, manutenibilidade)
# for esta ou pior: A, B, C, D ou E.
# fail_on_rating = "D"
# Falha se uma dependência tiver vulnerabilidade conhecida desta gravidade ou pior: critical, high, moderate ou low.
# fail_on_vulnerability = "high"
# Menor cobertura de linhas aceita, em porcentagem. Precisa de um relatório de cobertura (veja [coverage]).
# min_coverage = 80
# Maior parcela aceita de linhas duplicadas e maior índice de dívida técnica, em porcentagem.
# max_duplication = 5
# max_debt_ratio = 10
# Maior número aceito de achados por tipo: suspicious, vuln, hotspot, bug, smell ou total.
# max_findings = { vuln = 0, bug = 0 }
# Com --baseline, o portão olha só para os achados que são novos.
# new_code_only = true

# Quais regras rodam. `molosk rules` lista todas, com ids, grupos e tags.
[rules]
# "recommended" (padrão), "strict" (também as regras opcionais) ou "security" (sem code smells).
# profile = "recommended"
# Regras desligadas e ligadas. Um seletor é um id ("C003"), um prefixo ("C0*"), "type:smell",
# "group:tests" ou "tag:cwe-89". `enable` é aplicado depois de `disable`.
# disable = ["C003", "type:smell"]
# enable = ["C121"]
# Outra gravidade para uma regra: blocker, critical, major, minor ou info.
# severity = { C003 = "info", "tag:cwe-89" = "blocker" }

# Achados deixados fora do relatório. Toda chave é opcional: `rules` (seletores), `paths`,
# `pattern` (expressão regular testada na linha), `reason` e `expires` (AAAA-MM-DD).
# [[ignore]]
# rules = ["V002"]
# paths = ["tests/**", "**/*.fixture.json"]
# reason = "dados de teste"
# expires = "2027-12-31"

# No código, um comentário silencia um achado. O que vem depois do `:` é o motivo.
#   // molosk-ignore V003: <motivo>    esta linha
#   // molosk-ignore-next-line H002    a próxima linha
#   // molosk-ignore-file C020         o arquivo todo
#   // molosk-ignore-start C0*  ...  // molosk-ignore-end
[suppress]
# false: esses comentários não são respeitados.
# comments = true
# Outros marcadores que silenciam a linha em que estão.
# markers = ["NOSONAR"]

# Limites das medições. Os valores abaixo são os padrões.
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

# Suas próprias regras: uma expressão regular para cada. Elas rodam com as outras e aparecem
# em `molosk rules`. Só `id`, `title` e `pattern` são obrigatórios.
# [[rule]]
# id = "ACME001"
# title = "Uso direto do cliente legado"
# description = "LegacyClient ignora a política de novas tentativas."
# fix = "Use ResilientClient."
# type = "smell"
# severity = "major"
# languages = ["cs", "js"]
# pattern = 'new\s+LegacyClient\('
# not = 'ResilientClient'
# paths = ["src/**"]
# exclude = ["src/legacy/**"]
# type: smell (padrão), bug, vuln, hotspot ou suspicious. severity: blocker, critical,
# major (padrão), minor ou info. `not`: a linha é poupada quando também casa com ela.
# Outras chaves: file_has, file_not, multiline, code_only, comments, secret, scope, max, debt, tags.

# Linguagens deixadas fora da análise. `molosk rules --languages` lista as conhecidas.
[languages]
# disable = ["sql", "html"]

# Relatórios de cobertura de testes (LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go, Istanbul).
# O scanner só os lê: nunca roda os testes. Vazio: os lugares de costume são tentados.
[coverage]
# reports = ["coverage/lcov.info"]

# Licenças das dependências, pelo id SPDX. `deny` faz o portão falhar; com `allow`, toda
# outra licença é apontada.
[licenses]
# deny = ["AGPL-3.0-only", "GPL-3.0-only"]
# allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"]

# Dados da requisição do projeto. `sources`: expressões que os leem, além das que o scanner
# já conhece. `sanitizers`: funções cujo resultado é seguro, ou que conferem o valor.
[flow]
# sources = ['ctx\.input\(', 'getParam\(']
# sanitizers = ["safeUrl", "Acme.Security.Clean"]

# Dependências que não podem existir entre as partes do projeto. `to` aceita caminhos
# de arquivos e nomes como escritos na importação (com *).
# [[architecture.forbid]]
# from = ["src/domain/**"]
# to = ["src/infrastructure/**", "Acme.Infrastructure*"]
# reason = "o domínio não conhece a infraestrutura"
"#;

pub static MESSAGES: &[(&str, &str)] = &[
    // ----- command line -----
    ("cli.molosk.about", "Molosk Scanner: o cão de guarda das suas bibliotecas.\nAnalisa código e dependências na sua máquina. Nunca envia código-fonte.\nSem --offline, nomes e versões das dependências são consultados no OSV (api.osv.dev)."),
    ("cli.molosk.lang", "Idioma da saída: en (padrão), pt-BR, es, de, fr ou zh-CN (ou MOLOSK_LANG, molosk.toml)"),
    ("cli.molosk.lang.value", "IDIOMA"),
    ("cli.usage", "Uso"),
    ("cli.commands", "Comandos"),
    ("cli.options", "Opções"),
    ("cli.arguments", "Argumentos"),
    ("cli.help", "Mostra esta ajuda"),
    ("cli.version", "Mostra a versão"),
    ("cli.scan.about", "Analisa uma pasta: código, comportamento suspeito e dependências"),
    ("cli.scan.path", "Pasta a analisar"),
    ("cli.scan.format", "Formato do relatório"),
    ("cli.scan.output", "Grava o relatório neste arquivo em vez de mostrar na tela"),
    ("cli.scan.output.value", "ARQUIVO"),
    ("cli.scan.fail_on", "Falha (código 1) se houver achado com esta gravidade ou pior: blocker, critical, major, minor"),
    ("cli.scan.fail_on.value", "GRAVIDADE"),
    ("cli.scan.fail_on_rating", "Falha (código 1) se alguma nota for esta ou pior: A, B, C, D, E"),
    ("cli.scan.fail_on_rating.value", "NOTA"),
    ("cli.scan.offline", "Não faz nenhuma chamada de rede: sem consulta de vulnerabilidades (que envia nomes e versões das dependências ao OSV) e sem envio"),
    ("cli.scan.upload", "Envia os resultados ao painel Molosk: métricas, nome do projeto, endereço do repositório, branch, commit e a lista de dependências com o caminho de cada manifesto (código-fonte só com --with-code)"),
    ("cli.scan.with_locations", "Com --upload: inclui regra, arquivo e linha de cada achado (nunca o trecho)"),
    ("cli.scan.with_code", "Com --upload: envia também as linhas de código em volta de cada achado, com os segredos escondidos, para o painel mostrar e explicar (nunca arquivos inteiros)"),
    ("cli.scan.no_wait", "Com --upload: sai assim que os resultados são entregues, sem esperar a plataforma concluir a análise"),
    ("cli.scan.wait_timeout", "Com --upload: quanto esperar pela análise da plataforma, como 90s, 45m ou 2h (padrão: 30m)"),
    ("cli.scan.wait_timeout.value", "DURAÇÃO"),
    ("cli.scan.server", "Endereço do painel Molosk (ou MOLOSK_SERVER, `molosk login`; padrão https://app.molosk.com). O molosk.toml do projeto não pode escolhê-lo"),
    ("cli.scan.token", "Token pessoal do scanner (ou MOLOSK_TOKEN, `molosk login`)"),
    ("cli.scan.project", "Nome do projeto no relatório e no painel (padrão: molosk.toml ou nome da pasta)"),
    ("cli.scan.project.value", "NOME"),
    ("cli.scan.exclude", "Padrão de arquivos fora da análise, estilo .gitignore (pode repetir)"),
    ("cli.scan.no_deps", "Não lê os arquivos de dependências"),
    ("cli.scan.no_code", "Não analisa o código (só dependências)"),
    ("cli.scan.no_color", "Desliga as cores na saída de texto"),
    ("cli.rules.about", "Lista o catálogo de regras"),
    ("cli.rules.format", "Formato da saída"),
    ("cli.init.about", "Cria um molosk.toml comentado na pasta do projeto"),
    ("cli.init.path", "Pasta do projeto"),
    ("cli.init.force", "Sobrescreve um molosk.toml existente"),
    ("cli.login.about", "Valida o token e guarda o acesso ao painel na pasta de configuração do usuário"),
    ("cli.login.server", "Endereço do painel Molosk (ou variável MOLOSK_SERVER)"),
    ("cli.login.token", "Token pessoal do scanner, mlk_... Prefira omitir: o token é lido de MOLOSK_TOKEN, da entrada padrão ou pedido sem eco"),
    ("cli.logout.about", "Remove o acesso guardado"),
    ("cli.version.about", "Mostra a versão"),
    // ----- general messages -----
    ("label.error", "erro"),
    ("label.warning", "aviso"),
    ("lang.invalid", "idioma inválido: \"{value}\" em {source} (use en, pt-BR, es, de, fr ou zh-CN)"),
    ("err.not_dir", "{path} não é uma pasta"),
    ("err.write", "não foi possível gravar {path}: {err}"),
    ("err.read", "não foi possível ler {path}: {err}"),
    ("err.create_dir", "não foi possível criar {path}: {err}"),
    ("err.remove", "não foi possível remover {path}: {err}"),
    ("logout.removed", "Acesso removido desta máquina."),
    ("logout.none", "Não havia acesso guardado."),
    ("init.exists", "{path} já existe. Use --force para sobrescrever."),
    ("init.created", "Criado {path}. Ajuste as exclusões, as bibliotecas privadas e os portões de qualidade."),
    ("init.template", TEMPLATE),
    ("login.bad_token", "token em formato inesperado. O token do scanner começa com mlk_ e tem 44 caracteres."),
    ("login.connected", "Conectado a {server} como {who}."),
    ("login.saved", "Acesso guardado em {path} (fora do projeto)."),
    ("login.validate_failed", "não foi possível validar o token em {server}: {err}"),
    ("config.invalid", "{path} inválido: {err}"),
    ("config.no_user_dir", "não foi possível localizar a pasta de configuração do usuário"),
    ("config.bad_server", "endereço do servidor inválido: \"{url}\" (use https://host, sem usuário, query ou fragmento)"),
    ("config.bad_severity", "gravidade inválida: \"{value}\" (use blocker, critical, major ou minor)"),
    ("config.bad_rating", "nota inválida: \"{value}\" (use A, B, C, D ou E)"),
    ("config.bad_type", "tipo de regra inválido: \"{value}\" (use smell, bug, vuln, hotspot ou suspicious)"),
    ("config.bad_rule_severity", "gravidade inválida: \"{value}\" (use blocker, critical, major, minor ou info)"),
    ("config.bad_profile", "perfil de regras inválido: \"{value}\" (use recommended, strict ou security)"),
    ("config.unknown_rule", "\"{value}\" não corresponde a nenhuma regra (veja `molosk rules`)"),
    ("config.bad_threshold", "o limite \"{name}\" precisa ser maior que zero"),
    ("config.bad_language", "linguagem desconhecida: \"{value}\" (veja `molosk rules --languages`)"),
    ("config.bad_pattern", "expressão inválida: {err}"),
    ("config.bad_rule", "regra \"{id}\": {err}"),
    ("config.rule.duplicate", "este id já é usado por outra regra"),
    ("config.rule.bad_id", "o id precisa começar com uma letra e ter de 2 a 40 letras, dígitos, \".\", \"_\" ou \"-\""),
    ("config.rule.bad_title", "o título é obrigatório (uma linha, até 200 caracteres)"),
    ("config.rule.bad_scope", "escopo inválido: \"{value}\" (use prod, tests ou all)"),
    ("config.bad_ignore", "entrada [[ignore]] {n}: {err}"),
    ("config.ignore.empty", "informe ao menos um entre `rules`, `paths` e `pattern`"),
    ("config.ignore.bad_date", "data inválida \"{value}\" (use AAAA-MM-DD)"),
    ("walk.not_found", "pasta não encontrada: {path} ({err})"),
    ("walk.bad_exclude", "padrão de exclusão inválido \"{glob}\": {err}"),
    ("walk.bad_excludes", "padrões de exclusão inválidos: {err}"),
    ("http.network", "falha de rede: {err}"),
    ("http.not_json", "resposta inválida (não é JSON)"),
    ("http.status", "o servidor respondeu {status}"),
    ("http.status_msg", "o servidor respondeu {status}: {msg}"),
    ("http.dashboard.401", "token do scanner ausente, inválido, vencido ou revogado. Crie um no painel e rode `molosk login`, ou defina MOLOSK_TOKEN."),
    ("http.dashboard.403", "esta conta está bloqueada ou desativada"),
    ("http.dashboard.413", "o envio passa do tamanho permitido"),
    ("http.dashboard.429", "requisições demais, ou o limite diário de envios da conta foi atingido. Tente de novo mais tarde."),
    ("http.dashboard.unavailable", "o painel está fora do ar no momento. Tente de novo em instantes."),
    ("config.http_server", "o endereço do servidor \"{url}\" usa http:// (sem criptografia): o token trafegaria em texto aberto. Use https://. O http:// só é aceito para esta máquina (localhost, 127.0.0.1, [::1])."),
    ("http.redirect", "o servidor respondeu {status}, um redirecionamento para {to}. O token nunca acompanha um redirecionamento: informe o endereço final em --server."),
    ("upload.project_server_untrusted", "o molosk.toml deste projeto aponta para {project}, mas o seu token é de {trusted}. Um arquivo do projeto não pode escolher para onde o seu token vai, então nada foi enviado. Se você confia em {project}, indique-o você mesmo: rode `molosk login --server {project}`, ou passe --server {project} (ou MOLOSK_SERVER) junto com um token desse servidor."),
    ("upload.stored_token_other_server", "o token guardado pelo `molosk login` é de {stored}, não de {server}, e só é enviado ao servidor para o qual foi guardado. Rode `molosk login --server {server}`, ou passe um token desse servidor em MOLOSK_TOKEN."),
    ("login.prompt", "Token do scanner (mlk_...)"),
    ("login.read_failed", "não foi possível ler o token: {err}"),
    ("login.no_token", "nenhum token informado. Digite quando for pedido, passe pela entrada padrão ou defina MOLOSK_TOKEN."),
    ("login.token_flag_warning", "um token passado com --token fica no histórico do shell e aparece na lista de processos. Prefira `molosk login` sem --token (ele pede o token sem eco), a entrada padrão ou MOLOSK_TOKEN."),
    ("write.err.symlink", "gravação recusada em {path}: é um link simbólico"),
    ("write.err.outside", "gravação recusada em {path}: o caminho leva para fora da pasta do projeto ({root})"),
    // ----- upload to the dashboard -----
    ("upload.need_server", "--upload precisa do endereço do painel: use --server, MOLOSK_SERVER ou `molosk login`."),
    ("upload.need_token", "--upload precisa de um token: use `molosk login`, --token ou MOLOSK_TOKEN."),
    ("upload.dropped_locations", "{n} localização(ões) de achados ficaram de fora do envio para caber nos limites da API."),
    ("upload.dropped_deps", "{n} dependência(s) ficaram de fora do envio (nome fora do padrão aceito pela API ou acima do limite de 20.000)."),
    ("upload.sent", "resultados enviados ao painel (análise {id})."),
    ("upload.code_sent", "{n} achado(s) foram com as linhas de código (--with-code). Valores com cara de segredo foram escondidos."),
    ("upload.code_dropped", "{n} achado(s) foram sem as linhas de código para caber nos limites da API."),
    ("upload.code_refused", "Se este painel ainda não aceita linhas de código, envie os resultados sem --with-code."),
    ("upload.registered", "registrada"),
    ("upload.see", "veja em {url}"),
    ("upload.public", "relatório público: {url}"),
    ("upload.failed", "o envio ao painel falhou: {err}"),
    ("upload.too_big", "o envio tem {kb} KB e passa do limite de 2 MB da API. Envie sem --with-locations."),
    ("upload.bad_whoami", "resposta inesperada do servidor (sem e-mail). O endereço é mesmo de um painel Molosk?"),
    // ----- waiting for the platform -----
    ("wait.start", "esperando a plataforma concluir a análise (até {limit}; use --no-wait para não esperar)"),
    ("wait.queued", "na fila, posição {position}"),
    ("wait.queued_plain", "na fila"),
    ("wait.running", "analisando as bibliotecas: {pct}%"),
    ("wait.running_count", "analisando as bibliotecas: {pct}% ({current} de {total})"),
    ("wait.stalled", "o motor de análise não está respondendo"),
    ("wait.done", "análise da plataforma concluída em {time}"),
    ("wait.reputation", "reputação {value}/100"),
    ("wait.risk.trusted", "confiável"),
    ("wait.risk.attention", "requer atenção"),
    ("wait.risk.risk", "em risco"),
    ("wait.libraries", "bibliotecas: {public} públicas, {private} privadas"),
    ("wait.vulnerable", "{n} com vulnerabilidades abertas"),
    ("wait.unsupported", "este painel não informa o andamento da análise: o scanner não esperou por ela."),
    ("wait.failed", "a plataforma não conseguiu concluir a análise. Os resultados foram entregues: veja o motivo no painel."),
    ("wait.canceled", "a análise foi cancelada na plataforma."),
    ("wait.gone", "a análise foi apagada do painel antes de terminar."),
    ("wait.lost", "os resultados foram entregues, mas não deu para acompanhar a análise: {err}"),
    ("wait.timeout", "a plataforma não concluiu a análise em {limit}. Os resultados foram entregues e a análise continua no painel. Use --wait-timeout para esperar mais, ou --no-wait para não esperar."),
    ("wait.err.duration", "duração inválida em --wait-timeout: \"{value}\" (use 90s, 45m ou 2h, de 1s a 24h)"),
    // ----- scan -----
    ("scan.saved", "relatório gravado em {path} · notas: suspeita {suspicion}, segurança {security}, confiabilidade {reliability}, manutenibilidade {maintainability} · {findings} achado(s), {vulns} vulnerabilidade(s) em dependências"),
    ("scan.gate_failed", "portão de qualidade reprovado: {reasons}"),
    ("code.not_analyzed", "Código não analisado (--no-code)."),
    ("warn.unreadable", "{n} arquivo(s) não puderam ser lidos (permissão negada, antivírus ou arquivo em uso) e ficaram fora da análise."),
    ("warn.manifests_limit", "{n} arquivos de dependências ficaram de fora (limite de {max})."),
    ("warn.osv_failed", "Não foi possível consultar vulnerabilidades no OSV: {err}"),
    ("warn.truncated", "A lista de vulnerabilidades pode estar incompleta (limite de consulta atingido)."),
    ("manifest.unreadable", "não foi possível ler o arquivo"),
    ("manifest.bad_json", "JSON inválido: {err}"),
    ("manifest.bad_toml", "TOML inválido: {err}"),
    ("dep.inherited", "herdada do projeto pai"),
    ("dep.path_or_git", "caminho ou git"),
    ("vuln.reason.no_deps", "dependências não analisadas (--no-deps)"),
    ("vuln.reason.offline", "modo offline: nenhuma consulta de rede foi feita"),
    ("vuln.reason.failed", "a consulta ao OSV falhou: {err}"),
    ("gate.reason.findings", "{n} achado(s) com gravidade {severity} ou pior"),
    ("gate.reason.rating", "nota de {rating} é {value} (limite: {limit} ou pior)"),
    ("gate.reason.new_findings", "{n} achado(s) novo(s) com gravidade {severity} ou pior"),
    ("gate.reason.coverage", "a cobertura de linhas é {value}% (mínimo: {limit}%)"),
    ("gate.reason.no_coverage", "nenhum relatório de cobertura foi encontrado (cobertura mínima: {limit}%)"),
    ("gate.reason.duplication", "as linhas duplicadas são {value}% (limite: {limit}%)"),
    ("gate.reason.debt", "a taxa de dívida técnica é {value}% (limite: {limit}%)"),
    ("gate.reason.count", "{n} achado(s) do tipo {kind} (limite: {limit})"),
    ("gate.reason.total", "{n} achado(s) ao todo (limite: {limit})"),
    ("gate.reason.vulns", "{n} vulnerabilidade(s) conhecida(s) com gravidade {severity} ou pior nas dependências"),
    ("gate.reason.license", "{n} dependência(s) com licença recusada pelo projeto"),
    ("config.bad_gate_type", "tipo de achado desconhecido em [gate] max_findings: \"{value}\" (use suspicious, vuln, hotspot, bug, smell ou total)"),
    ("config.bad_vuln_severity", "gravidade de vulnerabilidade inválida: \"{value}\" (use critical, high, moderate ou low)"),
    ("config.bad_percent", "porcentagem inválida em [gate] {key}: {value} (use um número de 0 a 100)"),
    ("baseline.invalid", "{file} não é um relatório gravado por `molosk scan --format json`"),
    ("coverage.invalid", "{file} não é um relatório de cobertura que o scanner saiba ler (LCOV, Cobertura, JaCoCo, Clover, OpenCover, perfil de cobertura do Go ou JSON do Istanbul)"),
    ("coverage.outside", "{file}: os relatórios de cobertura listados no molosk.toml precisam estar dentro do projeto"),
    ("sbom.bad_format", "formato de SBOM inválido: \"{value}\" (use cyclonedx ou spdx)"),
    ("sbom.saved", "SBOM gravado em {path} ({format}, {n} componentes)"),
    ("text.coverage", "Cobertura de testes: {lines}% das linhas ({covered} de {total}){branches} · {source}"),
    ("text.coverage_branches", ", {rate}% dos ramos"),
    ("text.coverage_low", "Menos cobertos: {list}"),
    ("text.baseline", "Comparado com {file}: {new} novo(s), {known} já conhecido(s), {fixed} que não aparece(m) mais"),
    ("tag.new", "novo"),
    ("tag.optional", "opcional"),
    ("text.suppressed", "Deixados de fora pelo projeto: {comment} por comentários no código, {config} pelo molosk.toml"),
    ("text.customization", "Regras alteradas pelo projeto: {disabled} desligada(s), {enabled} opcional(is) ligada(s), {custom} própria(s)"),
    ("text.expired", "Entradas [[ignore]] com a data vencida, que não valem mais: {list}"),
    ("text.licenses", "Licenças: declarada em {known} dependência(s), não declarada em {unknown}"),
    ("text.license_denied", "{name} {version}: a licença {license} é recusada pelo projeto"),
    ("text.license_not_allowed", "{name} {version}: a licença {license} não está entre as aceitas pelo projeto"),
    ("text.malicious", "PACOTES MALICIOSOS: {list}"),
    ("rules.languages_title", "Linguagens e tipos de arquivo que o scanner lê ({n})"),
    ("rules.count", "{n} regras"),
    ("rules.no_match", "nenhuma regra corresponde a \"{selector}\""),
    ("rules.standards", "Normas: {list}"),
    ("rules.languages", "Linguagens: {list}"),
    ("verdict.none", "Nenhuma técnica suspeita encontrada."),
    ("verdict.some", "{n} sinal(is) suspeito(s); o mais grave: {title}."),
    ("note.only_binaries", "O projeto traz só binários compilados: não há código-fonte para ler."),
    ("note.skipped", "{n} arquivo(s) grandes demais ou além do limite ficaram de fora."),
    ("cap.net", "Acessa a rede"),
    ("cap.shell", "Executa comandos do sistema"),
    ("cap.eval", "Executa código montado em tempo de execução"),
    ("cap.dynload", "Carrega módulos por nome calculado"),
    ("cap.envall", "Lê todas as variáveis de ambiente"),
    ("cap.secretfile", "Lê arquivos de credenciais"),
    ("cap.blob", "Traz blocos grandes de dados codificados"),
    // ----- finding details -----
    ("detail.dup", "cerca de {n} linhas repetidas"),
    ("detail.build_rs", "build.rs roda ao compilar o projeto"),
    ("detail.decodes_to", "decodifica para {value}"),
    ("detail.url_pieces", "endereço montado em pedaços"),
    ("detail.url_codes", "endereço escrito em códigos de caractere"),
    ("detail.url_reversed", "endereço escrito de trás para frente"),
    ("detail.minified", "{kb} KB em {lines} linha(s)"),
    ("detail.decisions", "{decisions} pontos de decisão em {lines} linhas"),
    ("detail.nesting", "{depth} níveis de aninhamento"),
    ("detail.lines", "{lines} linhas"),
    ("detail.fn_lines", "{name}: {n} linhas de código (limite: {max})"),
    ("detail.fn_complexity", "{name}: {n} caminhos pela função (limite: {max})"),
    ("detail.fn_cognitive", "{name}: complexidade cognitiva {n} (limite: {max})"),
    ("detail.fn_nesting", "{name}: {n} níveis de aninhamento (limite: {max})"),
    ("detail.fn_params", "{name}: {n} parâmetros (limite: {max})"),
    ("detail.class_methods", "{name}: {n} métodos (limite: {max})"),
    ("detail.class_lines", "{name}: {n} linhas de código (limite: {max})"),
    ("detail.cohesion", "{name}: {n} grupos de métodos que não compartilham nenhum campo ({sizes} métodos)"),
    ("detail.imports", "{n} imports (limite: {max})"),
    ("detail.same_as", "mesmo corpo de {name} (linha {line})"),
    ("detail.cycle", "ciclo de importação: {path}"),
    ("detail.cycle_more", "ciclo de importação de {n} arquivos: {path}"),
    ("detail.layer", "importa {target}"),
    ("detail.layer_reason", "importa {target}: {reason}"),
    ("detail.flow", "{name} guarda dado da requisição lido na linha {line}"),
    ("detail.flow_param", "{name} é preenchido pelo framework com dado da requisição"),
    ("detail.flow_call", "{name} recebe dado da requisição na chamada da linha {line}"),
    ("config.bad_layer", "uma entrada [[architecture.forbid]] precisa de `from` e `to`"),
    ("config.bad_sanitizer", "nome inválido em [flow] sanitizers: \"{value}\" (use o nome de uma função, como clean ou Acme.Security.Clean)"),
    ("config.bad_source", "expressão inválida em [flow] sources: \"{value}\": {err}"),
    ("config.source.empty", "ela casa com um texto vazio, então toda linha seria dado da requisição"),
    ("detail.flow_own", "dado da requisição, como o projeto define em [flow] sources"),
    ("detail.long_lines", "{n} linhas com mais de 300 caracteres"),
    ("detail.dense", "{decisions} decisões em {lines} linhas, {depth} níveis de aninhamento"),
    ("detail.fingerprint", "{n} tipos de dado da máquina coletados em arquivo com acesso à rede"),
    ("detail.uses", "usa {what}"),
    ("detail.what.net", "rede"),
    ("detail.what.shell", "comandos do sistema"),
    ("detail.what.eval", "execução dinâmica"),
    ("detail.secret_files_net", "arquivos de credenciais + rede"),
    ("detail.env_net", "todas as variáveis de ambiente + rede"),
    ("detail.blob_eval", "bloco codificado + execução dinâmica"),
    ("detail.cmdclass", "setup.py substitui etapas de instalação (cmdclass)"),
    ("detail.msbuild", "arquivo .targets/.props executa comandos durante o build"),
    ("detail.nuget", "{file} roda ao instalar o pacote NuGet"),
    ("detail.masked", "[oculto]"),
    // ----- severity of dependency vulnerabilities -----
    ("osv.sev.critical", "Crítica"),
    ("osv.sev.high", "Alta"),
    ("osv.sev.moderate", "Média"),
    ("osv.sev.low", "Baixa"),
    ("osv.sev.unknown", "Desconhecida"),
    // ----- texts shared by the reports -----
    ("tag.install", "instalação"),
    ("tag.test", "teste/exemplo"),
    ("report.languages", "Linguagens (linhas): {list}"),
    ("report.capabilities", "Capacidades vistas no código: {list}"),
    ("report.install_files", "Rodam na instalação ou no build: {list}"),
    ("report.no_findings", "Nenhum achado."),
    ("report.vulns_not_checked", "Vulnerabilidades não consultadas: {reason}"),
    ("col.stack", "Stack"),
    ("col.library", "Biblioteca"),
    ("col.version", "Versão"),
    ("col.use", "Uso"),
    ("col.status", "Situação"),
    ("col.origin", "Origem"),
    ("dep.local", "local (caminho ou git)"),
    ("dep.clean", "sem falhas conhecidas"),
    ("dep.unpinned", "versão não fixada"),
    ("dep.unchecked", "não consultada"),
    ("vuln.fixed_in", "corrigida em {version}"),
    ("vuln.no_fix", "sem correção informada"),
    // ----- text report -----
    ("text.header", "Molosk Scanner {version} · o cão de guarda das suas bibliotecas"),
    ("text.project", "Projeto:  "),
    ("text.folder", "Pasta:    "),
    ("text.git", "Git:      "),
    ("text.date", "Data:     "),
    ("text.ratings_title", "NOTAS (A é a melhor, E a pior)"),
    ("text.metrics_title", "MÉTRICAS"),
    ("text.metrics_size", "Arquivos analisados: {files} · Linhas: {lines} ({code_lines} de código) · Funções: {functions}"),
    ("text.metrics_quality", "Complexidade: {complexity} ({per_function} por função) · Duplicação: {duplication}% · Dívida técnica: {debt} min ({ratio}%)"),
    ("text.metrics_skipped", "Minificados: {minified} · Binários: {binaries} · Fora da análise (tamanho/limite): {skipped}"),
    ("text.findings_title", "ACHADOS ({n})"),
    ("text.more_findings", "... e mais {n} (use --format json ou html para ver todos)"),
    ("text.deps_title", "DEPENDÊNCIAS ({direct} diretas, {transitive} transitivas)"),
    ("text.no_manifests", "Nenhum arquivo de dependências dos stacks cobertos foi encontrado."),
    ("text.manifest", "{path} ({n} declaradas)"),
    ("text.manifest_lock", "{path} ({n} declaradas, versões de {lock})"),
    ("text.vulns_known", "Vulnerabilidades conhecidas: {total} em {deps} dependência(s) · {queried} consultadas no OSV"),
    ("text.private_count", "{n} biblioteca(s) privada(s): nunca consultadas fora desta máquina."),
    ("text.unpinned_count", "{n} sem versão fixada: não dá para consultar falhas sem a versão exata (use um arquivo de trava)."),
    ("text.dep_private", "privada (não consultada)"),
    ("text.dep_vulns", "{n} falha(s) aberta(s), pior: {worst}"),
    ("text.transitive", " (transitiva)"),
    ("text.more", "... e mais {n}"),
    ("text.more_deps", "... e mais {n} (use --format json ou html para ver todas)"),
    ("text.verdict_title", "VEREDITO"),
    ("text.vulns_summary", "{n} vulnerabilidade(s) conhecida(s) em dependências; a mais grave: {worst}."),
    ("text.gate_failed", "PORTÃO DE QUALIDADE: REPROVADO"),
    ("text.footer", "Análise estática por heurísticas: pode haver falsos positivos. Nenhum código saiu desta máquina."),
    ("text.footer_shared", "Análise estática por heurísticas: pode haver falsos positivos. Só as linhas em volta de cada achado vão para o seu painel (--with-code)."),
    ("rules.title", "Catálogo de regras do Molosk ({n} regras)"),
    ("rules.severities", "Gravidades"),
    ("rules.ratings", "Notas"),
    // ----- HTML report -----
    ("html.analyzed", "Analisado em {date} · {ms} ms · scanner {version}"),
    ("html.vulns_summary", "{n} vulnerabilidade(s) conhecida(s) em {deps} dependência(s); a mais grave: {worst}."),
    ("html.gate_failed", "Portão de qualidade: reprovado"),
    ("html.ratings", "Notas"),
    ("html.metrics", "Métricas"),
    ("html.m.files", "Arquivos analisados"),
    ("html.m.code_lines", "Linhas de código"),
    ("html.m.functions", "Funções"),
    ("html.m.complexity", "Complexidade"),
    ("html.m.per_function", "{value} por função"),
    ("html.m.duplication", "Duplicação"),
    ("html.m.debt", "Dívida técnica"),
    ("html.m.minified", "Minificados / binários"),
    ("html.m.skipped", "Fora da análise"),
    ("html.findings", "Achados ({n})"),
    ("html.all", "Todos ({n})"),
    ("html.deps_title", "Dependências ({direct} diretas, {transitive} transitivas)"),
    ("html.vulns_known", "{total} vulnerabilidade(s) conhecida(s) em {deps} dependência(s). {queried} consultadas no OSV (só ecossistema, nome e versão)."),
    ("html.files_read", "Arquivos lidos:"),
    ("html.no_deps", "Nenhuma dependência dos stacks cobertos encontrada."),
    ("html.dep_private", "privada"),
    ("html.dep_private_note", "não consultada fora desta máquina"),
    ("html.transitive", "transitiva"),
    ("html.footer", "Gerado pelo Molosk Scanner {version} ({os} {arch}). Análise estática por heurísticas: pode haver falsos positivos. Este relatório é local; nenhum código saiu da máquina que rodou a análise."),
    ("html.footer_shared", "Gerado pelo Molosk Scanner {version} ({os} {arch}). Análise estática por heurísticas: pode haver falsos positivos. Este relatório é local. Só as linhas em volta de cada achado foram enviadas ao seu painel (--with-code)."),
    ("html.findings_intro", "Cada cartão explica um problema: por que importa, como corrigir e onde está. Os mais graves vêm primeiro."),
    ("html.why", "Por que importa"),
    ("html.fix", "Como corrigir"),
    ("html.whole_file", "Vale para o arquivo inteiro, não para uma linha só."),
    ("html.more", "Mostrar mais {n}"),
    ("html.masked", "{mask} marca um valor escondido por parecer um segredo."),
    // ----- SARIF -----
    ("sarif.help", "{why} {fix} Tipo: {kind}. Gravidade: {severity}."),
    ("sarif.dep.short", "Dependência com vulnerabilidade conhecida"),
    ("sarif.dep.full", "A versão em uso desta biblioteca tem uma vulnerabilidade pública registrada no OSV."),
    ("sarif.dep.help", "Atualize a biblioteca para a versão corrigida indicada na mensagem."),
    ("sarif.dep.tag", "Dependências"),
    ("sarif.fixed_in", "Corrigida em {version}."),
    ("sarif.no_fix", "Sem versão corrigida informada."),
    ("sarif.srcroot", "Raiz do projeto analisado"),
    ("cli.scan.banner", "Banners do README: modelos separados por vírgula, ou `all` (veja `molosk banner --list`). Com --upload eles vêm do relatório público do projeto, que é aberto"),
    ("cli.scan.banner.value", "MODELOS"),
    ("cli.scan.banner_local", "Deixa os banners como arquivos SVG do projeto e não abre o relatório público"),
    ("cli.scan.banner_dir", "Pasta dos banners (padrão: .molosk/banners na pasta analisada)"),
    ("cli.scan.banner_dir.value", "PASTA"),
    ("cli.scan.banner_theme", "Tema dos banners: dark, light ou both"),
    ("cli.scan.banner_theme.value", "TEMA"),
    ("cli.scan.banner_no_date", "Não põe a data da análise nos banners"),
    ("cli.scan.summary", "Grava o resumo em Markdown, para o resumo da pipeline"),
    ("cli.scan.summary.value", "ARQUIVO"),
    ("cli.banner.about", "Gera os banners SVG a partir de um relatório JSON do scan"),
    ("cli.banner.from", "Relatório gerado por `molosk scan --format json`"),
    ("cli.banner.from.value", "ARQUIVO"),
    ("cli.banner.model", "Modelos, separados por vírgula, ou `all` (padrão: todos)"),
    ("cli.banner.model.value", "MODELOS"),
    ("cli.banner.dir", "Pasta onde gravar os SVGs"),
    ("cli.banner.dir.value", "PASTA"),
    ("cli.banner.theme", "Tema: dark, light ou both"),
    ("cli.banner.theme.value", "TEMA"),
    ("cli.banner.no_date", "Não põe a data da análise nos banners"),
    ("cli.banner.summary", "Grava também o resumo em Markdown, para o resumo da pipeline"),
    ("cli.banner.summary.value", "ARQUIVO"),
    ("cli.banner.list", "Lista os modelos disponíveis"),
    ("cli.readme.about", "Põe ou atualiza os banners no README, entre os marcadores do Molosk"),
    ("cli.readme.path", "Pasta do projeto"),
    ("cli.readme.file", "Arquivo README, a partir da pasta do projeto"),
    ("cli.readme.file.value", "ARQUIVO"),
    ("cli.readme.dir", "Pasta dos banners, a partir da pasta do projeto"),
    ("cli.readme.dir.value", "PASTA"),
    ("cli.readme.scanned", "Pasta passada ao `molosk scan`, a partir da pasta do projeto, quando não foi a própria pasta do projeto"),
    ("cli.readme.scanned.value", "PASTA"),
    ("cli.readme.local", "Usa os arquivos SVG do projeto, sem nenhum endereço do site"),
    ("cli.readme.model", "Modelos a mostrar, separados por vírgula (padrão: os da última análise, ou os que estão na pasta)"),
    ("cli.readme.model.value", "MODELOS"),
    ("cli.readme.link", "Endereço aberto ao clicar nos banners (padrão: o relatório público do projeto, quando publicado)"),
    ("cli.readme.link.value", "URL"),
    ("cli.readme.check", "Não grava: sai com código 1 se o README precisar mudar"),
    ("banner.about.hero", "faixa larga para o topo do README, com o cão, as notas e os totais (1200×300)"),
    ("banner.about.summary", "cartão resumo: as quatro notas, vulnerabilidades, bibliotecas e código (880×270)"),
    ("banner.about.grade", "selo compacto com a nota geral, a pior das quatro notas (A a E)"),
    ("banner.about.ratings", "selo compacto com as quatro notas: suspeita, segurança, confiabilidade e manutenibilidade"),
    ("banner.about.vulns", "selo compacto com as vulnerabilidades conhecidas das bibliotecas, por gravidade"),
    ("banner.about.libs", "cartão de bibliotecas: total, com vulnerabilidade, sem falha conhecida e não consultadas (432×244)"),
    ("banner.about.code", "cartão de análise de código: achados por gravidade, notas, linhas e duplicação (432×244)"),
    ("banner.alt.hero", "Molosk: visão geral do projeto"),
    ("banner.alt.summary", "Molosk: resumo da análise"),
    ("banner.alt.grade", "Molosk: nota geral"),
    ("banner.alt.ratings", "Molosk: notas de A a E"),
    ("banner.alt.vulns", "Molosk: vulnerabilidades das bibliotecas"),
    ("banner.alt.libs", "Molosk: bibliotecas"),
    ("banner.alt.code", "Molosk: análise de código"),
    ("banner.err.model", "modelo de banner desconhecido: {value}. Modelos: {models}, ou all"),
    ("banner.err.none", "nenhum modelo de banner informado. Modelos: {models}, ou all"),
    ("banner.err.theme", "tema de banner desconhecido: {value}. Use dark, light ou both"),
    ("banner.err.schema", "o arquivo não é um relatório {schema}. Gere com `molosk scan --format json`"),
    ("banner.err.from", "informe o relatório com --from (gerado por `molosk scan --format json`), ou use --list"),
    ("banner.err.json", "{path} não é um JSON válido: {err}"),
    ("banner.written", "{n} banner(s) em {dir} ({changed} alterado(s))"),
    ("banner.summary_written", "resumo em Markdown gravado em {path}"),
    ("banner.site", "os banners do README vêm deste relatório, que qualquer pessoa com o endereço pode abrir. Para deixar tudo local, use --banner-local"),
    ("banner.site_off", "o relatório público deste projeto foi desligado no painel, então os banners foram gravados como arquivos. Para usar os do site, ligue o relatório lá"),
    ("banner.site_unsupported", "este painel ainda não serve os banners do README, então eles foram gravados como arquivos"),
    ("banner.site_failed", "não foi possível abrir o relatório público para os banners do README: {err}"),
    ("banner.grade.label", "nota geral"),
    ("banner.grade.a", "excelente"),
    ("banner.grade.b", "bom"),
    ("banner.grade.c", "atenção"),
    ("banner.grade.d", "ruim"),
    ("banner.grade.e", "crítico"),
    ("banner.vuln.critical", "críticas"),
    ("banner.vuln.high", "altas"),
    ("banner.vuln.moderate", "médias"),
    ("banner.vuln.low", "baixas"),
    ("banner.vulns.label", "Vulnerabilidades"),
    ("banner.vulns.unchecked", "não consultadas"),
    ("banner.vulns.none", "nenhuma conhecida"),
    ("banner.version", "scanner v{version}"),
    ("banner.summary.eyebrow", "Análise do Molosk Scanner"),
    ("banner.findings.one", "{n} achado"),
    ("banner.findings.other", "{n} achados"),
    ("banner.code.title", "Análise de código"),
    ("banner.code.skipped", "código não analisado"),
    ("banner.code.inlines", "achados em {lines} linhas"),
    ("banner.code.finding", "achado no código"),
    ("banner.code.findings", "achados no código"),
    ("banner.code.foot", "{lines} linhas de código · {duplication}% de duplicação"),
    ("banner.libs.title", "Bibliotecas"),
    ("banner.libs.split", "diretas: {direct} · transitivas: {transitive}"),
    ("banner.libs.skipped", "bibliotecas não analisadas"),
    ("banner.libs.total", "bibliotecas no projeto"),
    ("banner.libs.affected", "com vulnerabilidade"),
    ("banner.libs.clean", "sem falha conhecida"),
    ("banner.libs.unchecked", "não consultadas"),
    ("banner.libs.private.one", "{n} privada"),
    ("banner.libs.private.other", "{n} privadas"),
    ("banner.short.suspicion", "Suspeita"),
    ("banner.short.security", "Segurança"),
    ("banner.short.reliability", "Confiab."),
    ("banner.short.maintainability", "Manut."),
    ("banner.hero.eyebrow", "Vigiado pelo Molosk"),
    ("banner.hero.line", "Código e bibliotecas analisados pelo Molosk Scanner, o cão de guarda das suas bibliotecas."),
    ("banner.hero.vuln.one", "{n} vulnerabilidade conhecida"),
    ("banner.hero.vuln.other", "{n} vulnerabilidades conhecidas"),
    ("banner.hero.lib.one", "{n} biblioteca"),
    ("banner.hero.lib.other", "{n} bibliotecas"),
    ("banner.hero.finding.one", "{n} achado no código"),
    ("banner.hero.finding.other", "{n} achados no código"),
    ("banner.md.title", "Molosk · {project}"),
    ("banner.md.rating", "Avaliação"),
    ("banner.md.grade", "Nota"),
    ("banner.md.findings", "Achados"),
    ("banner.md.code", "{findings} achados em {lines} linhas · {duplication}% de duplicação"),
    ("banner.md.vulns", "{total} conhecidas, em {libs} bibliotecas"),
    ("banner.md.foot", "Gerado pelo Molosk Scanner nesta execução. O código-fonte não foi enviado a lugar nenhum."),
    ("banner.md.coverage_label", "Cobertura de testes"),
    ("banner.md.coverage", "{lines}% das linhas"),
    ("banner.md.coverage_branches", "{lines}% das linhas, {branches}% dos ramos"),
    ("banner.md.baseline_label", "Comparado com a base"),
    ("banner.md.baseline", "{new} novo(s), {known} já conhecido(s), {fixed} que não aparece(m) mais"),
    ("banner.md.gate_failed", "Portão de qualidade: reprovado"),
    ("readme.note", "Bloco gerado pelo Molosk Scanner (molosk readme). Não edite à mão: ele é reescrito a cada execução."),
    ("readme.err.outside", "a pasta dos banners ({dir}) precisa ficar dentro do projeto, para o README apontar para ela"),
    ("readme.err.markers", "os marcadores do Molosk no README estão incompletos ou repetidos. Deixe um par só: <!-- molosk:start --> e <!-- molosk:end -->"),
    ("readme.err.link", "endereço inválido em --link: {value}. Use http:// ou https://"),
    ("readme.err.missing", "o modelo {model} não tem banner em {dir}. Gere com `molosk scan --banner {model}`"),
    ("readme.err.empty", "nenhum banner em {dir}. Gere com `molosk scan --banner all`"),
    ("readme.unchanged", "{path}: banners já atualizados, nada a gravar"),
    ("readme.kept", "{path}: sem notícia do painel nesta pasta, então os banners do site que já estavam lá foram mantidos (use --local para mostrar os arquivos)"),
    ("readme.outdated", "{path}: os banners do README estão desatualizados"),
    ("readme.updated", "{path}: bloco do Molosk atualizado ({n} banner(s))"),
    ("banner.vuln.critical.one", "crítica"),
    ("banner.vuln.high.one", "alta"),
    ("banner.vuln.moderate.one", "média"),
    ("banner.vuln.low.one", "baixa"),
];
