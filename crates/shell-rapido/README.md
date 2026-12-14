# `nucleo-shell-rapido` — Motor Nativo Cross-Platform (F1 + F2) do CorpPane

Motor nativo em Rust (`unsafe_code = "deny"`, com `unsafe` só no módulo `confinado::cru` do executor confinado, zero novas dependências externas no `Cargo.lock`, TLS exclusivamente `rustls`) para execução rápida de comandos, lotes paralelos/DAG, destilação de conteúdo web/saída e sessões em segundo plano no CorpPane (Linux e Windows).

## Ferramentas MCP (estritamente 3, zero `anyOf`/`oneOf`)

| Ferramenta (`orq_*`) | Função | Orçamento padrão |
|---|---|---|
| `orq_shell_executar` | Comando único POSIX ou pipeline de built-ins em memória sem spawn + fechamento de pipe órfão em `150 ms` | `16.384 B` (UTF-8 fence-safe + spill privado `0600`) |
| `orq_shell_lote` | Execução paralela (`cmds`) ou DAG topológico (`jobs` com `id`, `after`, `after_any`, `$OUT_<id>`, `$FILE_<id>`) numa única chamada | `8.800 B` inline |
| `orq_shell_sessao` | Sessões em segundo plano (`start`, `read`, `write`, `kill`, `list`) com `wait_for` (regex na saída), isoladas por titular | `16.384 B` por leitura delta |

## Built-ins sem spawn (Linux + Windows)

- **Busca e navegação:** `rg` / `grep` (`-i`, `-F`, `-l`, `-c`, `-n`, `-v`, `-e`, `-g`, `--counts` em varredura única), `fd` (`-t f|d`, `-e`, `-H`, `--max-depth`), `outline` (mapa estrutural `L<n>` de Rust/TS/JS/Python/Go/Markdown), `slice` (`arquivo:A-B`), `diff` (`similar::TextDiff`), `ls`, `stat`.
- **Texto e logs:** `compact` (dobra linhas de sucesso de teste/build e preserva blocos de erro), `cat`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, `jq`, `echo`, `printf`, `pwd`, `basename`, `dirname`, `true`, `false`.
- **Web destilada:** `fetch [--fresh] [--raw] [--query Q] [--section S] [--find P] [--lines A-B] <url>` com `smart_digest` (`< 8,8 KB` inline em mapa `L...`), cache local de 1 h e guarda SSRF R12 (`nucleo_fundacao::ssrf` com DNS pinning e `rustls`, bloqueando loopback/privado/metadados por padrão).

## Segurança e telemetria

- **Cerca de workspace (`cerca.rs`):** canonicalização passo a passo dentro das áreas permitidas do `NucleoDominio`, bloqueando travessia `..`, bytes nulos, symlinks para fora e escrita quando `permitir_escrita = false`.
- **Spill e cache privados:** gravados em `<pasta_dados>/shell-rapido/` (`0700`/`0600` em Unix) já com mascaramento de segredos.
- **Saída grande guardada:** numa subpasta própria de cada área, com nome aleatório; o agente recebe só o identificador `spill:saida-<hex>.txt` e lê por fatia com `slice spill:<nome>:A-B` (outra área não lê).
- **Comando externo sem rede:** sempre, com ou sem a permissão de rede (que vale só para o `fetch` interno, atrás da guarda SSRF).
- **Anti-prompt-injection:** conteúdo retornado por `fetch` é envolvido em `<conteudo-web url="...">` com escape em ponto fixo.
- **Métricas sem PII:** `GET /api/orq/shell/metricas` expõe `ResumoEconomiaShell` (contagens, bytes brutos/entregues/economizados, turnos poupados, pipes órfãos cortados e cache hits — zero comandos brutos).

## Proveniência

Reimplementação limpa para o CorpPane inspirada nos conceitos arquiteturais do [`QwinkleTee/fastsh`](https://github.com/QwinkleTee/fastsh) (licença MIT), com detalhamento em [`PROVENANCE.md`](../../PROVENANCE.md).
