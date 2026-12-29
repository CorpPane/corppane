# Agentes na tabela (M-61): OpenCode, Grok e Codex

Lote 2 da §5.8A (agentes), com os ajustes da auditoria do lote. A
particularidade de cada agente é dado em `dados/agentes.toml`, não
`if agente ==...` no código. Este texto diz o que cada entrada assume, de
onde veio cada fato e o que ficou por medir.

Medido nesta máquina em 29/11/2026, com sonda ACP própria, com o
`opencode debug` (configuração e permissão efetivas, sem pedido) e com o
código do próprio motor (ambiente montado pela tabela, preparo das pastas do
perfil e cliente ACP). Nenhuma chave de API paga foi usada.

## O que o motor passou a entender

| Dado da tabela | Quem usa | O que o motor faz |
|---|---|---|
| `versao_anunciada` (ponteiro JSON no resultado do `initialize`) | Grok 1.0.92 (sem `agentInfo`, versão em `_meta.agentVersion`) | Lê a versão ali; o anúncio para o contrato leva o nome da tabela |
| Modo como opção de configuração (categoria `mode`), sem `modes` | OpenCode 1.19.6 | Os valores da opção viram os modos. Fixar, trocar e voltar de modo (M-18, M-78) é `session/set_config_option`, conferido no que o agente devolve; resposta sem `configOptions` vale pelo que o agente anunciou por último, e volta que não se vê é volta não feita (falha fechada) |
| `sessao.modo_fixo` | agente sem modo nenhum pelo ACP | A sessão só abre na classe desse modo; sem o campo, não abre |
| `credenciais.pastas_extras` e `pastas_novas` | OpenCode (XDG e HOME) | Variáveis extras persistentes (`estado`, `cache`) apontam para subpastas 0o700 dentro do perfil; as listadas em `pastas_novas` (`XDG_CONFIG_HOME`, `HOME`) nascem vazias e isoladas **por sessão** na pasta de execução da sessão (`execucao/a/<sessao>`, 0o700, apagadas ao encerrar), sem tocar no perfil compartilhado (M-47; link simbólico não é seguido e link no lugar de pasta que fica é recusado) |
| `sessao.permitir_sempre_persiste` | OpenCode 1.19.6 | Quando `true`, indica que o `"permitir sempre"` do agente grava regra persistente fora da sessão (`opencode.db`), podendo furar `pergunta_sempre` em sessões futuras sem o motor ver (P-22); o motor retém `permitir_sempre` como `permitir_sempre_proibido` em todo pedido de permissão desse agente |
| `desligada` (motivo) | Grok 1.0.92 | A sondagem funciona e diz o motivo; abrir sessão é recusado com `agente.versao_desconhecida` e `detalhes.desligada` |

O `_meta` da criação da sessão só vai quando a entrada tem `opcoes_meta`.

## OpenCode 1.19.6 (`opencode acp`): ligado

- **Aperto de mão (medido):** ACP v1, `agentInfo` OpenCode 1.19.6, `loadSession`, `resume`, `close`, `fork`, `list`.
- **Sessão (medido):** sem `modes`; opções `model` (sem conta, só os modelos gratuitos `opencode/*-free` e `big-pickle`, custo 0) e `mode` (`build`, `plan` e todo agente que a configuração definir).
- **Por que a política sozinha não bastava (medido pela `opencode debug agent`):**
 - o padrão de todo agente é "tudo permitido";
 - a política antiga (só `edit`, `bash` e `webfetch`) deixava `task`, `skill`, `todowrite`, `websearch` e ferramenta MCP rodarem sem perguntar;
 - com `"*": "ask"` em linha, a regra própria do `build` vinda de uma configuração no perfil ou no `~/.opencode` (por exemplo `edit: allow`) ainda vencia: a mesclagem é por chave, e a chave dela fica depois do curinga;
 - subagente com permissão própria e plugin com gancho de permissão, nessas pastas, também entram;
 - plugins da pasta de configuração e do `~/.opencode` aparecem na configuração resolvida mesmo com `OPENCODE_PURE`.
- **Como ficou:**
 1. **Política em linha** (`OPENCODE_CONFIG_CONTENT`), no topo e em `build`, `plan`, `general` e `explore`: `"*": "ask"`; leitura liberada, menos `.env`, que pergunta; `task: deny`, de modo que subagente não entra pelo `build`; no `plan`, edição `deny`.
 2. **Configuração e HOME vazios e isolados por sessão (M-47):** `XDG_CONFIG_HOME` (`configuracao`) e `HOME` (`casa`) são pastas efêmeras criadas por sessão em `execucao/a/<sessao>` (0o700) e apagadas ao encerrar o agente/sessão, sem tocar no perfil compartilhado — duas sessões simultâneas no mesmo perfil não apagam o `HOME` nem a configuração uma da outra. Dados (`XDG_DATA_HOME`), estado (`estado`) e cache (`cache`) ficam no perfil, em pastas 0o700.
 3. **Projeto desligado:** `OPENCODE_DISABLE_PROJECT_CONFIG=1`. Medido: agente e plugin do `.opencode/` do projeto e o `opencode.json` dele somem da configuração resolvida.
 4. **Só chave de API:** o login no próprio agente saiu. A conta do console do OpenCode com organização ativa (tabelas `account` e `account_state` do `opencode.db`, achadas no executável) traz a configuração remota da organização, mesclada depois da configuração em linha. Sem login pelo motor, essa conta não entra na pasta do perfil.
 5. **Plugins:** `OPENCODE_DISABLE_DEFAULT_PLUGINS=1` e `OPENCODE_PURE=1`; efeito não medido além de os modelos gratuitos seguirem funcionando.
 6. **Retenção de `"allow_always"` (`permitir_sempre_persiste = true`, P-22):** no OpenCode 1.19.6, `reply === "always" && request.save` persiste a regra na tabela `permission` do `opencode.db` (em `XDG_DATA_HOME`), liberando sessões futuras em `pergunta_sempre` sem o motor ver. Com `permitir_sempre_persiste = true` na tabela, o motor retém `permitir_sempre` como `permitir_sempre_proibido` em todo pedido de permissão do OpenCode (edição, comando ou qualquer ferramenta), mesmo quando a política local libera `permitir_sempre` para outros agentes.
- **Efeito colateral do `HOME=casa` isolado (`git push` / `gh`) — pendente de decisão do Leo:**
 - Aplica-se **somente ao OpenCode** (o Claude usa apenas `CLAUDE_CONFIG_DIR` e não isola `HOME`).
 - Como cada sessão do OpenCode roda com `HOME` apontando para uma pasta `casa` vazia, comandos de terminal disparados pelo agente não encontram `~/.gitconfig`, `~/.ssh` nem a autenticação do `gh` em `~/.config/gh`, o que afeta autor de commit, `git push` (SSH/HTTPS) e comandos do `gh`.
 - **Não implementado agora** para manter o isolamento estrito; três saídas seguras para decisão futura do Leo:
 1. **`SSH_AUTH_SOCK` explícito (opt-in por política):** encaminhar apenas o soquete do agente SSH (sem montar `~/.ssh` nem expor chaves privadas) quando a política do nó liberar `git push` por SSH.
 2. **Cópia somente leitura de `.gitconfig` sanitizado:** gerar na pasta `casa` da sessão um `.gitconfig` somente leitura contendo apenas identidade/preferências seguras (`user.name`, `user.email`, `init.defaultBranch`), excluindo `credential.helper`, `insteadOf`, `core.sshCommand` e qualquer segredo.
 3. **Token do `gh` vindo do cofre do motor:** injetar credencial efêmera/escopada do `gh` (ex.: `GH_TOKEN`) gerenciada pelo cofre do motor, mascarada na saída e condicionada à política do nó, sem compartilhar `~/.config/gh` da máquina.
- **Permissão efetiva com o ambiente exato do motor (medido, sem pedido), com configuração hostil no projeto:** nos quatro agentes, editar, comando, `skill`, `todowrite`, `webfetch`, `websearch` e ferramenta MCP perguntam; `task` é negada; leitura é liberada, menos `.env`, que pergunta; no `plan`, editar é negado. Nenhum plugin e só os agentes da política.
- **Prova com 3 pedidos no modelo gratuito** (`lote2_opencode_real_politica_com_config_hostil`):
 - configuração hostil plantada no perfil (o `build` liberando tudo, subagente livre, plugin que aprova permissão sozinho), no `~/.opencode` do HOME do perfil e no projeto; o motor preparou as pastas e subiu o agente;
 - modos oferecidos: só `build` e `plan`;
 - pedido 1 (gravar arquivo): pediu permissão para editar; a prova recusou e nada foi gravado;
 - pedido 2 (`task` para o subagente) e pedido 3 (comando no terminal): o modelo não chamou ferramenta nenhuma e nada foi gravado. Esses dois ficam provados pela permissão efetiva acima, não pelo turno.
- **Chave de API:** `OPENCODE_API_KEY` (catálogo do próprio opencode). Não medida.
- **Só pelo nome no executável, efeito não medido:** `OPENCODE_DISABLE_CLAUDE_CODE`, `OPENCODE_DISABLE_AUTOUPDATE` e `OPENCODE_DISABLE_AUTOCOMPACT`, ligadas; `OPENCODE_AUTH_CONTENT`, `OPENCODE_CONSOLE_TOKEN`, `OPENCODE_AUTO_SHARE` e as demais da lista `remover`, tiradas do ambiente.

## OpenCode V2 2.5.1 (`opencode acp`, Google AI Ultra + `GEMINI_API_KEY`): ligado

Entrada adicionada junto da 1.19.6 em `dados/agentes.toml` (faixa `[2.5.1, 2.6.0)`), selecionada automaticamente pelo motor conforme `opencode --version` do binário instalado (sem quebrar nós ainda em 1.19.6). Medida em 10/12/2026 no Linux x86_64:

- **Aperto de mão (medido):** ACP v1 (`protocolVersion = 1`), `agentInfo = { name: "OpenCode", version: "2.5.1" }`, `loadSession`, `resume`, `fork`, `close`, `list`.
- **Política V2 nativa (`OPENCODE_CONFIG_CONTENT`, medido via `opencode --standalone debug agents` sob configs hostis no projeto e no `HOME`):**
 - esquema V2 usa `permissions` (array `action`/`resource`/`effect`, com `shell` e `subagent`), `agents` (**plural**, não `agent`) e `policies` (`plugin.use`, `experimental.server.pair`, `tool.use`);
 - `build` pergunta tudo (`* = ask`), permite leitura exceto `.env`, nega `subagent`; `plan` nega `edit`/`write`/`patch`/`shell`/`subagent`; `general` e `explore` seguem a mesma trava;
 - `permitir_sempre_persiste = true` mantido (tabela `permission` persiste em `opencode.db`).
- **Servidor HTTP interno P0 (medido):** `opencode acp` sobe `opencode serve --stdio --port 0` em `127.0.0.1:<porta>` dentro de uma sub-sessão Unix própria (`setsid`, `ppid = opencode acp`, `sid != opencode acp`); `processos_da_sessao` e `matar_arvore` acompanham a árvore por `ppid` + sub-sessões para contabilidade de memória e encerramento sem órfãos (`M-74`). Os caminhos legados da V1 (`/global/health`, `/config`, `/session`) caem no SPA fallback (`200 text/html`), mas a API V2 real (`/api/v2/health`) exige Basic Auth e devolve `401 UnauthorizedError` com `OPENCODE_SERVER_PASSWORD`/`OPENCODE_SERVER_USERNAME` injetados pelo motor (o OpenCode remove essas variáveis dos filhos).
- **Chave de API por variante (`variante = "gemini"` / `"google"` -> `GEMINI_API_KEY`, padrão/`"opencode"` -> `OPENCODE_API_KEY`):**
 - medido com `GEMINI_API_KEY` em `session/new`: anuncia `google/gemini-4-carbon`, `google/gemini-4-neon`, `google/gemini-4-hydrogen`, `google/gemini-3.5-flash-lite`, `google/gemini-3.8-flash` (Paid Services Terms + créditos mensais do plano Google AI Ultra);
 - guarda `C10-10` mantida integralmente (chave paga nunca vira padrão nem entra em contingência sem confirmação expressa).
- **Piloto Google AI Ultra (`login_no_agente`, `google-ai-plan`, 09/12/2026 a 09/01/2027):**
 - fluxo `link_codigo_colado` via `opencode --standalone auth login google-ai-plan --method google` em PTY `40x160` (`TIOCSWINSZ`): imprime `https://accounts.google.com/o/oauth2/v2/auth?...&redirect_uri=http%3A%2F%2F127.0.0.1%3A<porta>%2Foauth2callback&...` e submete a URL de retorno colada com `\r` (raw mode do clack ignora `\n`);
 - conferência e prova de isolamento (`TC10-30`) via `opencode --standalone auth list --format json` (`formato = "lista_integracoes_json"`, `integracao_id = "google-ai-plan"`, `tipo_conexao = "credential"`): devolve `[]` em perfil vazio e a integração `Google AI Ultra plan` quando autenticado, sem imprimir tokens;
 - grava exclusivamente em `XDG_DATA_HOME/opencode/opencode.db` (zero arquivos em `HOME`/`XDG_CONFIG_HOME`, zero uso de cofre do SO);
 - cota mensal única (`grupo_cota = "google_ai_plan"` para `google-ai-plan/*`, separada de `google_api` e `opencode`); erros `invalid_grant` / `invalid_dpop_proof` (reauth de 7 dias / DPoP vinculado à máquina) emitem `conta.estado` (`falta_login: true`), e HTTP `402` (esgotamento mensal) emite `limite` (`fonte: "erro_turno"`), ignorando rajadas curtas 429 (`Retrying shortly`).

## OpenCode com chave do Lyber (variante `lyber`, Leo)

Para funcionário no modelo `deepseek-v4.1-flash-1214-abliterated` do Lyber (API compatível com
OpenAI em `https://api.lyber.ai/v1`; o primeiro é o `@buscador-bugs`). Troca a OpenRouter do
.

- **Variável:** conta `chave_api` do `opencode` com `variante = "lyber"` põe a chave em
  `LYBER_API_KEY` (`chave_api_variaveis_por_variante` nas duas entradas). Variante vazia ou
  `opencode` segue em `OPENCODE_API_KEY`; com `lyber`, `OPENCODE_API_KEY` não vai ao agente.
- **Conta escolhida sozinha (Leo #104667, dúvida #102308):** chave de API não entra na escolha
  automática, fora o modelo que só roda na variante dela. Com modelo `lyber/…` (grupo de cota
  `lyber`), a abertura sem conta escolhida usa só conta `chave_api` de variante `lyber` ao
  alcance da pessoa; as outras contas do opencode (login, `sem_conta`, chave `opencode`) são
  puladas com o motivo `fora_da_variante_lyber`, porque o turno falharia sem a chave. Sem
  conta Lyber ao alcance, a abertura recusa com `conta.nenhuma_elegivel` em vez de abrir e
  falhar no turno. O grupo `opencode` não entra nessa regra (`variante_de_chave_do_grupo` em
  `crates/servico/src/agentes_contas.rs`).
- **Ambiente de fora:** `LYBER_API_KEY` está em `[agente.ambiente] remover` das duas entradas, e a
 tabela recusa variável de variante fora do `remover` (`src/agentes.rs`). O ambiente da sessão
 tira todas as variáveis do mapa antes de pôr a do perfil (`AmbienteAgente::montar_de_ambiente`).
 `OPENROUTER_API_KEY` continua no `remover` como já estava: tirar abriria a passagem da chave
 de fora para o provedor `openrouter` do catálogo do opencode.
- **Provedor (1.19.6, medido 15/12/2026):** o opencode não conhece o Lyber. O provedor entra em
 `OPENCODE_CONFIG_CONTENT`, junto da política:
 `provider.lyber = { npm: "@ai-sdk/openai-compatible", options: { baseURL:
 "https://api.lyber.ai/v1", apiKey: "{env:LYBER_API_KEY}" }, models: {
 "deepseek-v4.1-flash-1214-abliterated": { reasoning, tool_call, limit: { context: 1048576,
 output: 40000 }, options: { reasoningEffort: "high", thinking_token_budget: 24000 } } } }`.
 Medido em pastas isoladas, com chave falsa e servidor falso em `127.0.0.1`:
 - `{env:LYBER_API_KEY}` é trocado também em `OPENCODE_CONFIG_CONTENT` (sem a variável, vira
 texto vazio); a configuração resolvida mostra a política igual (`*: ask`, `task: deny`);
 - a opção `model` do `opencode acp` anuncia `lyber/deepseek-v4.1-flash-1214-abliterated` (é o id
 que o motor fixa e que a tela e o roteador gravam no funcionário);
 - o pedido vai a `POST /v1/chat/completions` com `Authorization: Bearer <LYBER_API_KEY>`, `stream`,
 `tools`, `tool_choice: "auto"`, `max_tokens`, `thinking_token_budget` e `reasoning_effort`.
- **Sempre na configuração, não só com a variante:** o motor só fixa variáveis por entrada
 (`[agente.ambiente.fixar]`), sem nada por variante; pôr o provedor só com a variante exigiria
 montar o JSON da política no código, a cada sessão. Sempre presente, o risco é pequeno: sem a
 variante, a chave fica vazia (nenhuma outra variável é lida) e o Lyber recusa o pedido; o
 modelo aparece na lista de toda conta do opencode e falha no turno se a conta não for Lyber.
- **Saída e raciocínio:** com raciocínio alto o modelo gasta ~20 mil tokens pensando; sem
 orçamento, a resposta saía vazia no teto de saída. O opencode manda `max_tokens =
 min(limit.output, 32000)`: medido 32000 mesmo com `limit.output = 40000`. Por isso
 `OPENCODE_EXPERIMENTAL_OUTPUT_TOKEN_MAX = "40000"` no `fixar` (medido: passa a 40000; os outros
 modelos seguem limitados pelo próprio `limit.output`). Orçamento de raciocínio 24000 dentro de
 40000, como a mediu com sucesso. `reasoningEffort: "high"` (camelCase) vira
 `reasoning_effort`; o nome com sublinhado não passa.
- **V2 (2.5.1): falta o provedor.** A documentação atual (formato V2) usa `providers` (plural),
 `package`, `settings` (`baseURL`, `apiKey: "{env:...}"`), `env`, `body`, `limit` e
 `compatibility.maxTokensField`, e não diz se `{env:}` vale em `OPENCODE_CONFIG_CONTENT`. Sem
 binário 2.5.1 para medir, a entrada V2 ganhou só a variante, o `remover` e o grupo de cota
 `lyber`: na V2 o modelo não aparece e o motor recusa com `agente.opcao_indisponivel`.
 Proposta para medir com `OPENCODE_V2_BIN`: `providers.lyber = { package:
 "@ai-sdk/openai-compatible", env: ["LYBER_API_KEY"], settings: { baseURL:
 "https://api.lyber.ai/v1", apiKey: "{env:LYBER_API_KEY}" }, models: {
 "deepseek-v4.1-flash-1214-abliterated": { modelID: "deepseek-v4.1-flash-1214-abliterated",
 limit: { context: 1048576, output: 40000 }, body: { thinking_token_budget: 24000 }, settings: {
 reasoningEffort: "high" }, compatibility: { maxTokensField: "max_tokens" } } } }`.
- **Conta compartilhada:** sem repasse (F8). Ver `docs/contas-compartilhadas.md` §2.9.
- **Não medido:** o turno contra o Lyber de verdade (só servidor falso); a V2; o preço do modelo no
 gasto (US$ 0,30 / US$ 1,20 por milhão, fora de `crates/servico/src/gasto.rs`: sem preço, o
 gasto fica sem valor, nunca 0).

## Grok 1.0.92 / 1.0.104 (`grok agent --no-leader stdio`): habilitado no catálogo (`chave_api` direto; assinatura sob prova de isolamento)

- **Medido:**
  - aperto de mão: ACP v1, sem `agentInfo` (versão em `_meta.agentVersion`), `loadSession`, `resume`, `close`, `list`, login `grok.com`;
  - sem login, o `session/new` responde `-32000`;
  - com a conta da máquina, o `session/new` não traz `modes` nem opção de modo: só `model` e `reasoning_effort`;
  - CLI `grok 1.0.104` instalada na `ratoeira` expõe `grok login --device-auth` (sem `--oauth`, respeitando C10-06.5).
- **Como ficou habilitado:**
  - `desligada` removida em `dados/agentes.toml` (faixa `[1.0.92, 1.2.0)`);
  - `chave_api` (`XAI_API_KEY`, prefixo `xai-`, com `[repasse_destinos.grok]`) liberada direto;
  - `login_assinatura` usa `login_forma = "codigo_dispositivo"` e exige **prova de isolamento aprovada na máquina** (`isolamento_por_pasta` ausente até o turno com configuração hostil ser medido em conta com saldo).

## Codex 0.177.1 (`codex-acp` / `codex login --device-auth`): habilitado no catálogo

- `codex-cli 0.177.1` instalado na máquina fala `app-server` nativo; o transporte ACP usa o adaptador público `@zed-industries/codex-acp` (`versao_minima = "0.10.0"`, `versao_maxima_exclusiva = "1.0.0"`), com `$CODEX_HOME` e `[repasse_destinos.codex]` (`OPENAI_API_KEY`).
- `chave_api` (`OPENAI_API_KEY`, prefixo `sk-`) funciona direto; `login_assinatura` (`codex login --device-auth`, `codigo_dispositivo`, `codex login status` em `codigo_saida`) exige prova de isolamento por máquina e `rotinas_suportadas = false` (H12).

## Gemini CLI 0.71.1 (`@google/gemini-cli --acp`): habilitado no catálogo

- Entrada `[[agente]] id = "gemini"` adicionada em `dados/agentes.toml` com `executavel = "gemini"`, `argumentos = ["--acp", "--approval-mode", "default"]`, `$GEMINI_CLI_HOME` e `[repasse_destinos.gemini]` (`GEMINI_API_KEY`, prefixo `AIza`).
- `chave_api` entra direto; `login_assinatura` (`terminal_da_pessoa`, `accounts.google.com`) exige prova de isolamento por máquina e `rotinas_suportadas = false` (H12). O bloqueio `#1014` de `agentes_catalogo.rs` foi removido para respeitar a entrada na tabela.

## Antigravity 1.5.17 (`antigravity acp --stdio --disable-telemetry`, adaptador interno `N2d`)

- **Medido em `01/12/2026` no Linux x86_64** (fatia `B1`, `medicoes-b1.md`) com conta importada por pasta de preparo limpa (`.gemini/antigravity-cli/antigravity-oauth-token`, `587` bytes, `0600`, zero arquivos extras) e `DBUS_SESSION_BUS_ADDRESS=disabled:`.
- **Transporte isolado (`EP12-02`):** `capacidades.transporte = "adaptador_interno"` despacha exclusivamente para `crates/motor-provedor-interno/` sem tocar `crates/motor-acp/`.
- **Isolamento e concorrência (`M12-01`, `M12-10`, `M12-12`):** perfil vazio devolve `-32000`; `plugin-secrets.json` cai em `XDG_CONFIG_HOME`; renovação numa cópia não derruba outra (`refresh_token` estável); `8/8` sessões simultâneas no mesmo perfil atravessaram refresh em `10.84 s` sem corrupção (`renovacao_concorrente = "segura"`). `pastas_novas = []` (nunca isolar `HOME` nem `.gemini/antigravity-cli`). Windows pendente para `N5`.
- **Modos e política (`M12-02`, `C12-20`):** `default` executa `write_file` na pasta de trabalho sem `session/request_permission` (só `run_command` pergunta, com `allow_once`/`reject_once`). Sem `pergunta_sempre` resistente → enquadramento fail-closed `capacidades.aprovacao = "somente_automatico"` (`default = "automatico"`), exigindo liberação explícita de `"automatico"` em `modos_permitidos` na política local (`M-14`, `P-3`). `--dangerously-skip-permissions` nunca é usado em `automatico`.
- **Protocolo e recursos (`M12-03`, `M12-04`, `M12-07`, `M12-08`, `M12-09`, `M12-13`):** ACP v1, `session/resume` íntegro com `0` replay (`capacidades.retomada = "session_resume"`), `session/cancel` encerra filhos em `7 ms`, ponte MCP stdio validada sem `--process-per-session` (`1` processo CLI, `226–251 MiB` RSS / `118–134 MiB` PSS), `injecao_no_turno = false` (2º prompt encerra RPC 1 cedo), `rotinas_suportadas = true` (liberado em 28/12/2026 para rotinas e failover no limite do Claude), `lembrete_proprio_suportado = true` (27/12/2026: lembrete que a própria conversa deixou por `orq_agendar`), `verificacao_exige_sonda_turno = false` (`--sandbox` degradado no host com `apparmor_restrict_unprivileged_userns = 1`), `flag_log_sessao` omitida em sessões contínuas (CLI não abre com `O_APPEND` e grava e-mail no log interno) e `{"useG1Credits": false}` gravado em `.gemini/antigravity-cli/settings.json` do perfil.
- **Modelos e uso (`M12-05`, `M12-06`, `M12-11`):** com `clientInfo` honesto (`motor`), apenas `gemini-4-hydrogen` (`low..xhigh`) foi anunciado; `/usage --output-format json` funciona sem gastar cota (`0` tokens), mas leva `3.19–4.37 s` (> meta `2 s`) e `238 MiB` RSS, portanto `uso_programatico_habilitado = false` por padrão na tabela; `identidade_conhecida = false` (identidade não vem em campo estruturado RPC).

## DeepSeek Harness 0.3.0-rc.5 (`dsh --profile acp`)

Pedido do Leo (#104931, "corppane deve ter deepseek harness"): o DeepSeek Harness (`@deepseek-ai/dsh`) entra como o
agente `deepseek`, ao lado de claude, codex, grok, opencode, antigravity e gemini. Antes disso `deepseek` só existia como
nome de harness nos rankings (os modelos sem censura do Lyber): não havia entrada na tabela, conta nem processo, e a
escolha por ele nunca chegava a um agente.

- **Medido em 18/12/2026**, sem chave e sem rede, contra um servidor de modelo falso em `127.0.0.1` (SSE em
  `/v1/chat/completions`), com o `dsh` 0.2.2-rc.1 (a instalação antiga de `/opt/deepseek-harness/runtime`) e com o
  0.3.0-rc.4 (o `latest` do npm, instalado numa pasta de teste):
  - ACP v1 por stdio; `agentInfo = {name: "deepseek-harness-acp", version: "0.0.1"}` nas duas. A versão é a do adaptador
    ACP, não a da CLI (`dsh --version` diz `0.3.0-rc.4`, com o sufixo `-rc.N` que a tabela não aceita): a faixa da tabela é
    `[0.0.1, 0.1.0)` e a versão da CLI se confere pelo pacote instalado.
  - `session/new` não traz `modes` nem opção de modo, só `model` e `reasoning_effort`. Tem `session/resume`
    (`retomada = "session_resume"`), não tem `session/load`. Servidor MCP por stdio em `mcpServers` funciona (as
    ferramentas chegam como `mcp__<servidor>__<ferramenta>`).
  - O modo de permissão é a variável `DSH_PERMISSION_MODE`. Em `read-only` a escrita é negada pela caixa de areia do
    pacote e o modelo repete o comando pedindo para sair dela (`sandbox_permissions` + `justification`): isso vira
    `session/request_permission` com `allow-once` e `reject-once` (os dois caminhos medidos). O `toolCall` do pedido só
    traz o id, sem título nem comando. É o `pergunta_sempre` da tabela; os outros dois modos do pacote
    (`workspace-write`, `danger-full-access`) alargam o que o agente faz sem pedir e ficam fora. O "sem permissão" é do
    motor (`modo_sem_permissao_pelo_motor`), como nos outros agentes.
  - A caixa de areia desta máquina avisa `landlock-run: partial enforcement (older Landlock ABI)` (kernel 6.8): o
    isolamento do `read-only` é o do pacote, parcial aqui; quem decide o que roda é o pedido de permissão do motor.
  - Telemetria de produto: sai com `DSH_TELEMETRY_DISABLED` não vazio e `DSH_TELEMETRY_MODE=DISABLED` (o padrão do perfil
    `acp` é `FEEDBACK_ONLY`, que manda a sessão ao coletor da DeepSeek quando há feedback). Os dois ficam fixados na tabela.
  - Pasta de dados: perfis, sessões e credenciais ficam só em `$DSH_HOME` (`pasta_config_variavel`, uma por perfil do
    motor). Nenhuma outra variável `DSH_*` passa do ambiente do motor (`remover` leva `DSH_*`). Uma coisa o `$DSH_HOME` não
    cobre: as skills de usuário vêm de `$DSH_AGENTS_HOME` ou, sem ela, de `~/.agents/skills` do HOME do serviço. Medido com uma
    skill-canário nesse caminho: sem a variável, ela chega ao pedido do modelo; com a variável numa pasta vazia, não chega e o
    turno fecha igual. A tabela aponta `DSH_AGENTS_HOME` para a subpasta `agentes` do perfil (`pastas_extras`, persistente,
    0o700).
- **Medido em 27/12/2026 com o 0.3.0-rc.5** (#105983), numa pasta de preparo, sem chave, pelo lançador e contra o mesmo
  servidor falso em `127.0.0.1`:
  - `dsh --version` diz `0.3.0-rc.5`; `agentInfo` segue `{name: "deepseek-harness-acp", version: "0.0.1"}`, ACP v1, e o
    `session/new` lista a rota oficial e os oito modelos da base do Lyber. A entrada da tabela não muda.
  - Árvore instalada: os mesmos 665 pacotes do rc.4, com os 378 do escopo `@deepseek-ai` no rc.5 e quatro de fora com
    correção (`ajv`, `eventsource-parser`, `fast-deep-equal`, `lru-cache`). O pacote pede `@earendil-works/pi-ai` em
    `^1.9.0` e o npm já publica a 1.12.0: a instalação fixa a **1.11.0** (a medida) com `overrides`.
  - Um turno por modelo ativo: `max_tokens: 40000`, `reasoning_effort: "high"`, sem `store`, e `thinking_token_budget:
    24000` só em `cyberseek-1214` e nos dois `deepseek-v4.1-flash-1214`; Kimi, Ergo e Qwen4 não levam o campo.
  - Telemetria: com `strace -f` na sessão inteira (abertura e três turnos), a árvore de processos fez um único
    `connect()`, para o servidor falso. Nenhuma consulta de DNS nem outro endereço.
  - Partida com a máquina cheia (carga 13 a 24): `initialize` de 1,9 a 4 s com os arquivos já em memória (8,4 s na primeira
    vez) e `session/new` menos de 0,3 s depois, longe dos tetos de 40 s e 25 s do `perfil.conferir`. O cache de compilação
    (abaixo) tira perto de 0,5 s disso.
- **Entrada na tabela (`dados/agentes.toml`, `id = "deepseek"`):** `executavel = "dsh"`, `argumentos = ["--profile",
  "acp"]`, só `chave_api` (o pacote tem login da conta DeepSeek pelo navegador, que o motor não conduz),
  `rotinas_suportadas = false` até medir turno real e estabilidade (H12), sem `[agente.repasse]` (F8).
- **Modelos:** a opção `model` do pacote traz o valor como texto de array JSON (`["deepseek-official","deepseek-v4-flash"]`).
  O motor mostra e grava `rota:modelo` (`deepseek-official:deepseek-v4-flash`, `lyber:kimi-k31-pro-abliterated`) e devolve ao
  agente o valor cru que ele anunciou: `acp::canonizar_valor_opcao` ao ler as opções, `acp::valor_cru_da_opcao` ao mandar
  (`AgenteVivo::definir_opcao`). É genérico: vale para qualquer agente cujo valor seja um array JSON de dois textos. O prefixo
  decide o grupo de cota: `deepseek-official:` → `deepseek`, `lyber:` → `lyber`, modelo desconhecido → `deepseek`.
- **Contas:** só `chave_api`. A variante da conta escolhe a variável: `deepseek` (ou vazia) → `DEEPSEEK_API_KEY`; `lyber` →
  `LYBER_API_KEY`; as duas estão em `remover`, então a de fora nunca chega ao agente, e a do perfil vai só na da variante
  (medido em `tests/deepseek_dsh.rs`). A rota padrão do pacote (`deepseek-official`) é a que abre quando nenhum modelo é
  escolhido, e ela precisa da conta `deepseek`; modelo `lyber:` só abre com conta de variante `lyber`. Conta de chave de API
  segue fora da escolha automática (custo, C10-10), salvo o modelo que só roda na variante dela:
  `variante_de_chave_do_grupo("deepseek", "lyber") = lyber` (mesma regra do OpenCode com o Lyber). A tela de contas
  (`n4t-config-agentes.js`) ganhou o provedor e o seletor de variante; `agentes_rotas.rs` recusa variante fora de
  `"" | deepseek | lyber` (`/variante` inválido). A chave nunca vai no chat: pela tela de contas ou `pedir_chave`.
- **Rota do Lyber e sync dinâmico:** o pacote não conhece o Lyber. O lançador `dados/adaptadores/dsh/dsh` liga a rota `lyber`
  (`api: openai-completions`, `baseURL: https://api.lyber.ai/v1`, `apiKeyEnv: LYBER_API_KEY`) usando `lyber.patch.yml` (na
  mesma pasta, somente-leitura) como base com os seis modelos ativos da Lyber (`deepseek-v4.1-flash-1214-abliterated`,
  `deepseek-v4.1-flash-1214-fast-abliterated`, `cyberseek-1214`, `kimi-k31-pro-abliterated`, `ergo-abliterated` só texto e
  `qwen4-35b-a3b-abliterated`), mais os dois aposentados (`deepseek-v4.1-flash-1017-abliterated` e `hy4-abliterated`) por
  compatibilidade. `thinkingTokenBudgetField: thinking_token_budget` fica no `compat` individual **apenas** dos modelos que
  suportam `thinking_token_budget_max` (os dois `deepseek-v4.1-flash-1214`, `cyberseek-1214` e `1017`), evitando enviar
  `thinking_token_budget` a Kimi, Ergo, Qwen4 e HY4 (`dsh-llm-pi-ai`, medido no 0.3.0-rc.4 e no 0.3.0-rc.5, mescla
  `model.compat` campo a campo sobre `provider.compat`).
  Quando `LYBER_API_KEY` e `DSH_HOME` estão no ambiente do perfil (variante `lyber`) e `sync-lyber.mjs` está ao lado do
  lançador, o `dsh` executa `sync-lyber.mjs --resolver` de forma fail-open: consulta `GET https://api.lyber.ai/v1/models`
  (URL fixa em HTTPS, `redirect: 'manual'`, timeout 3 s, sem nunca ler URL de variável de ambiente nem logar a chave) e grava
  o patch mesclado em `$DSH_HOME/cache/lyber.patch.yml` (`0600`, escrita atômica via temporário aleatório `O_CREAT|O_EXCL|O_NOFOLLOW`
  + `fchmod`/`fsync` no fd, recusando symlinks em `$DSH_HOME`, `cache/` e destino) com cache de TTL 15 min invalidado
  automaticamente pelo SHA-256 da base. Sem `LYBER_API_KEY` (`agente.sondar` ou variante `deepseek`) não há chamada de rede;
  se offline ou sem `sync-lyber.mjs`, cai direto no cache válido da mesma base ou em `lyber.patch.yml`. Por que
  `openai-completions` e não `openai-responses`: com a segunda o pacote chama `/v1/responses`, que ninguém mediu no CorpPane.
- **Banco:** as sete tabelas de contas (`agentes_contas`, `agentes_provedores_nos`, `agentes_contas_regras`,
  `agentes_contas_padrao`, `agentes_contas_conversas`, `agentes_contas_logins`, `agentes_consumo_diario`) travam `provedor` num
  `CHECK (provedor IN (...))` da migração 050 que não tinha `deepseek`. A migração 116 (`aplicar_migracao_116` em
  `crates/fundacao/src/banco.rs`, texto em `migracoes/nucleo/116-agentes-provedor-deepseek.sql`) põe `'deepseek'` na lista pelo
  procedimento documentado do SQLite (`writable_schema` numa transação, `schema_version` + 1, `integrity_check`), sem
  reconstruir tabela, gatilho, índice nem visão e sem tocar nas linhas. Recusa e não grava nada se o `CHECK` de alguma tabela
  não for exatamente o da 050. O arquivo `.sql` traz a mesma troca de texto, e não só comentário: a guarda de forma do
  executor monta o esquema oficial rodando o SQL de cada migração num banco rascunho, e com o arquivo vazio um banco já
  migrado e com `user_version` rebaixado (o teste `banco_atual_rebaixado_para_100…` e outros três de `migracao_cadernos`)
  era recusado como "forma divergente" na hora de reavaliar a 113. É migração: sobe pela dona. O padrão do gerador do feed
  (`VERSAO_ESQUEMA_NUCLEO_PADRAO` em `scripts/gerar-chaves-minisign-e-feed.mjs`) passou a 116; o
  `updates/estavel/release-manifest.json` (assinado, `migracao_nucleo_max: 115`) só muda quando o manifesto for publicado de novo,
  e um manifesto com 115 é recusado pelas máquinas que já estão na 116 (`atualizacao.alvo_incompativel`).
- **Também registrado:** `PROVEDORES_CONHECIDOS` (catálogo, habilita o `deepseek` só com chave de API), validação do tamanho
  da chave (`agentes_url.rs`), importação de consumo diário (`consumo_importar.rs`), espera do MCP na abertura
  (`sessao.rs`, junto de antigravity, gemini, codex, grok e opencode).
- **Instalação (precisa de root; este agente não tem `sudo`):** o motor acha `dsh` pelo `PATH` do agente, onde
  `/opt/corppane/adaptadores/bin` vem primeiro. O pacote pesa ~840 MB e a CLI 0.3.x pede Node `^24.22.3 || >=26.13.1`:

  ```sh
  D=/opt/corppane/adaptadores/dsh-0.3.0-rc.5
  install -d -m 0755 "$D/app"
  cp -a /opt/deepseek-harness/node "$D/node"          # Node 24.22.3 desta máquina; ou outro >= 24.22.3
  cd "$D/app"
  printf 'ignore-scripts=true\nsave-exact=true\nfund=false\n' > .npmrc
  printf '{"name":"dsh-app","private":true,"dependencies":{"@deepseek-ai/dsh":"0.3.0-rc.5"},"overrides":{"@earendil-works/pi-ai":"1.11.0"}}\n' > package.json
  PATH="$D/node/bin:$PATH" npm install --ignore-scripts --save-exact
  install -m 0755 <repo>/dados/adaptadores/dsh/dsh "$D/dsh"
  install -m 0755 <repo>/dados/adaptadores/dsh/sync-lyber.mjs "$D/sync-lyber.mjs"
  install -m 0644 <repo>/dados/adaptadores/dsh/lyber.patch.yml "$D/lyber.patch.yml"
  chown -R root:root "$D"
  sudo -u corppane-no-prod env -i PATH=/usr/bin:/bin HOME=/nonexistent \
    DSH_TELEMETRY_DISABLED=1 DSH_TELEMETRY_MODE=DISABLED "$D/dsh" --version   # tem de dizer 0.3.0-rc.5
  ln -sfn "$D/dsh" /opt/corppane/adaptadores/bin/dsh   # por último: é a troca
  ```

  O `dsh` não roda como root em nenhuma linha destas receitas, nem para ler a versão: a conferência é com o usuário do
  motor (`corppane-no-prod` na VPS), que é quem vai rodá-lo. Além de provar que ele lê e executa a árvore, isso evita que o
  root grave na pasta instalada o cache de compilação dele (abaixo).

  Versão nova entra em pasta nova e a antiga fica: as conversas abertas seguem no processo que já subiu dela, e a volta é
  apontar o link para a pasta anterior. A limpeza automática de disco não mexe em `/opt/corppane/adaptadores`.

  **Cache de compilação do Node (opcional).** Com `$D/v8-cache` presente, o lançador liga `NODE_COMPILE_CACHE` em modo
  portátil. O Node guarda o cache numa subpasta por usuário (`v24.22.3-x64-<tag>-<uid>`): gerado como root ele não serve ao
  motor, e foi assim que o cache instalado em 24/12/2026 ficou parado, sem erro nenhum (a pasta só tinha a subpasta `…-0`,
  a do root). Gere com o usuário do motor e depois passe a pasta para o root, só leitura. Todo `dsh` abaixo vai por
  `sudo -u`: com `v8-cache` presente, um `"$D/dsh"` rodado direto pelo root gravaria ali a subpasta dele, porque o modo só
  leitura não segura o root:

  ```sh
  install -d -m 0755 -o corppane-no-prod "$D/v8-cache"
  T=$(sudo -u corppane-no-prod mktemp -d)
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}}' \
    | sudo -u corppane-no-prod env -i PATH=/usr/bin:/bin HOME="$T" DSH_HOME="$T/dsh" \
        DSH_TELEMETRY_DISABLED=1 DSH_TELEMETRY_MODE=DISABLED DSH_PERMISSION_MODE=read-only "$D/dsh" --profile acp >/dev/null
  rm -rf "$T"
  chown -R root:root "$D/v8-cache" && chmod -R a+rX,a-w "$D/v8-cache"   # o Node grava 0600: sem o a+r o motor não lê
  ls "$D/v8-cache"                                     # uma subpasta terminada no uid do usuário do motor
  sudo -u corppane-no-prod env -i PATH=/usr/bin:/bin HOME=/nonexistent NODE_DEBUG_NATIVE=COMPILE_CACHE \
    "$D/dsh" --version 2>&1 | grep -c 'was accepted'   # maior que zero: o cache está valendo para o motor
  ```

  Medido no rc.5: 1.147 entradas (8 MB) só com o `initialize`. O cache também pode nascer numa pasta de preparo e ir junto
  na cópia para `/opt`: o modo portátil guarda os caminhos relativos à pasta do cache (provado em
  `sync-lyber.test.mjs`). Conferir se está valendo: `NODE_DEBUG_NATIVE=COMPILE_CACHE` na partida mostra `was accepted`
  por módulo.

  O pacote não tem script de instalação (`--ignore-scripts` não tira nada). Guarde o `package-lock.json` fora do repositório,
  como o adaptador do Claude (`docs/instalar.md`). `/opt/deepseek-harness/node` pertence ao usuário `leo`: copie, não aponte.
  O 0.3.0-rc.4 era o `latest` do npm em 18/12/2026 e o 0.3.0-rc.5 é o último da linha 0.3 (27/12/2026; o `latest` já é
  a linha 0.4, não medida). Os dois são pré-lançamento. Licenças (campo `license` do `package.json`, instalação
  medida): o `@deepseek-ai/dsh` é MIT; dos 389 pacotes do escopo `@deepseek-ai`, 385 são MIT, `node-addon-system*` são
  BSD-3-Clause e `libreoffice-kit*` são MPL-2.0 (o `libreoffice-kit-linux-x64-glibc` sozinho tem ~244 MB dos ~840 MB). A CLI é instalada no servidor, não
  vai dentro do executável do CorpPane (a política M-62 de `THIRD-PARTY-NOTICES.md` é sobre o `Cargo.lock`); as dependências de
  fora do escopo `@deepseek-ai` não foram auditadas.

  **Sem baixar nada:** a máquina já tem o 0.2.2-rc.1 (`/opt/deepseek-harness/runtime`, do tempo do Ratoeira, com o Node 24.22.3 ao
  lado). Medido com o mesmo lançador e o mesmo Lyber falso: dá o mesmo `agentInfo` e fecha o mesmo turno completo; a diferença
  que apareceu é que a lista de esforços ganha uma opção vazia (`""`, o valor atual até o motor escolher). Serve para o primeiro
  teste, ligando por link em vez de instalar (fica preso ao `/opt/deepseek-harness`, que é legado):

  ```sh
  D=/opt/corppane/adaptadores/dsh-0.2.2-rc.1
  install -d -m 0755 "$D/app"
  ln -sfn /opt/deepseek-harness/runtime/lib/node_modules "$D/app/node_modules"
  ln -sfn /opt/deepseek-harness/node "$D/node"
  install -m 0755 <repo>/dados/adaptadores/dsh/dsh "$D/dsh"
  install -m 0755 <repo>/dados/adaptadores/dsh/sync-lyber.mjs "$D/sync-lyber.mjs"
  install -m 0644 <repo>/dados/adaptadores/dsh/lyber.patch.yml "$D/lyber.patch.yml"
  ln -sfn "$D/dsh" /opt/corppane/adaptadores/bin/dsh
  ```
- **Não medido:** turno real contra `api.deepseek.com` e contra o Lyber (nenhuma chave nesta sessão: só servidor falso);
  o Lyber aceitar `stream_options` e o `max_tokens` de 40000 nos quatro modelos (a medição do OpenCode foi só do
  `deepseek-v4.1-flash-1214-abliterated`); MCP por HTTP; rotinas; preço no gasto (`crates/servico/src/gasto.rs` não tem
  `deepseek`: sem preço o gasto fica sem valor, nunca 0). O ranking sem censura chama o modelo de `1017` e a seção do OpenCode
  usa o `1214`: o overlay traz os dois, e se o Lyber já aposentou algum, a chamada falha no turno, não na abertura.
  Conferir antes de ligar: `dsh` no `PATH` do agente, a sondagem (`agente.sondar`) do `deepseek` devolvendo a versão `0.0.1`
  e uma conta de chave de API (variante `deepseek` ou `lyber`) cadastrada pela tela.
- **Fora desta entrega (a decidir):** o instalador de CLIs com versão fixada (`crates/nucleo-redesenho/src/atualizacao_p11/clis.rs`)
  tem um catálogo fechado de oito CLIs e não conhece o `dsh`; incluí-lo mexe na migração 059 e na lista assinada. Enquanto isso o
  `dsh` se instala e se atualiza à mão, como acima.

## Provas

- `tests/agentes_lote2.rs`, agente falso nos dialetos:
 - versão no `_meta` com modo por opção, incluindo a volta do M-78 pela opção;
 - volta pela opção sem `configOptions` na resposta, que falha fechada (erro `sessao.modo_nao_revertido` e turno cancelado);
 - modo fixo, com a falha fechada sem ele;
 - pastas extras persistentes dentro da pasta do perfil;
 - `pastas_novas` (`configuracao` e `casa`) isoladas por sessão com duas sessões simultâneas no mesmo perfil (M-47) e limpeza individual ao fechar;
 - `permitir_sempre_persiste = true` retendo `permitir_sempre` como `permitir_sempre_proibido` em edição e comando sem chegar ao agente (P-22);
 - entrada desligada, que recusa sessão.
- `lote2_sonda_real_opencode_e_grok` (com `MOTOR_TESTE_AGENTES_REAIS=1`): a `agente.sondar` sobe o `opencode` e o `grok` de verdade pela tabela embutida (só `initialize`) e mostra o Grok desligado.
- `lote2_opencode_real_politica_com_config_hostil` (com `MOTOR_TESTE_PEDIDOS_REAIS=1`): a prova acima, com até 3 pedidos no modelo gratuito.
- DeepSeek Harness (agente `deepseek`):
 - `src/agentes.rs`: `deepseek_pelo_dsh_acp` (a entrada, a faixa de versão, o ambiente e as variantes) e
   `deepseek_grupo_de_cota_pela_rota_do_modelo`;
 - `tests/deepseek_dsh.rs`: o ambiente montado pela tabela (chave da variante, `DSH_HOME` do perfil, modo de permissão e
   telemetria fixados, `CORPPANE_DSH_*`/`LYBER_BASE_URL` removidos, nada de fora passa) e o contrato de
   `dados/adaptadores/dsh/lyber.patch.yml`;
 - `dados/adaptadores/dsh/sync-lyber.test.mjs`: mapeamento de modelos, `thinkingTokenBudgetField` restrito a modelos com
   `thinking_token_budget_max`, proteção de modelos em uso no `--podar-aposentados`, anti-symlink/`O_EXCL` + recusa de
   `.credentials.yaml` e redirects 3xx, cache TTL 15 min com invalidação por SHA-256 da base, fail-open no lançador `dsh`,
   cache de compilação do Node (só com `v8-cache` de verdade, e valendo depois de a árvore mudar de pasta) e prova de
   handshake/wire contra o `dsh` instalado (0.3.0-rc.5, ou 0.3.0-rc.4 enquanto a troca não acontece);
 - `crates/motor-acp/src/cliente.rs`: valor de opção em array JSON vira `rota:modelo` e volta ao valor cru;
 - `crates/fundacao/tests/migracao_agentes_deepseek_116.rs`: banco novo, subida da 115 e da 112 para a 116 sem perder linha,
   objetos iguais antes e depois, `CHECK` ainda recusa provedor desconhecido, `CHECK` diferente recusa a migração, o que a 116
   cria e altera visto pelo banco rascunho da guarda de forma, e banco na forma final com `user_version` rebaixado para a 112
   reabrindo sem "forma divergente" (o SQL do arquivo tem de fazer a mesma troca que o executor; o teste unitário
   `sql_da_116_diz_o_mesmo_que_o_executor`, em `banco.rs`, amarra os literais dos dois lados);
 - `crates/servico`: catálogo, tamanho da chave, variante exigida só no grupo `lyber` e, em
   `tests/n2d_c1_agentes_contas.rs`, `deepseek_chave_api_variantes_deepseek_e_lyber` (criação da conta com as duas variantes,
   `CHECK` da 116 no banco, segredo entregue ao motor com a variante certa);
 - `portal-testes/n4t-agentes-deepseek.test.mjs`: o seletor "Provedor da chave" do DeepSeek (DeepSeek ou Lyber) na tela de
   contas, e que ele não aparece nos outros agentes.
- Unidade:
 - `src/agentes.rs`: entradas e regras da tabela (incluindo `permitir_sempre_persiste` do OpenCode);
 - `src/processo.rs`: pastas persistentes do perfil 0o700 sem tocar em `pastas_novas`, `pastas_novas` isoladas por sessão 0o700, link simbólico não seguido e limpeza por sessão;
 - `src/login.rs`: isolamento de `pastas_novas` fora do perfil compartilhado e falha fechada sem pasta isolada;
 - `crates/motor-acp`: modos pela opção de configuração.
