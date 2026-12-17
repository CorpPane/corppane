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
- **Conta escolhida sozinha (Leo 7, 8):** chave de API não entra na escolha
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

## Grok 1.0.92 (`grok agent --no-leader stdio`): desligado até medir

- **Medido:**
 - aperto de mão: ACP v1, sem `agentInfo` (versão em `_meta.agentVersion`), `loadSession`, `resume`, `close`, `list`, login `grok.com`;
 - sem login, o `session/new` responde `-32000`;
 - com a conta da máquina, o `session/new` não traz `modes` nem opção de modo: só `model` e `reasoning_effort`;
 - o `grok agent` não aceita `--permission-mode` (a ajuda dele não tem a opção).
- **Por que está desligado:**
 - o modo "ask" (`default`) vem da documentação, não de medição;
 - pela documentação, o modo pode ser trocado por `[ui] permission_mode` em `$GROK_HOME/config.toml` ou `managed_config.toml`, por `defaultMode` ou regras `allow` do `~/.claude/settings.json` do HOME, e por regras de projeto numa pasta confiada;
 - a linha de comando da entrada não fixa nada;
 - a conta da máquina está sem cota (`402`, "Grok Build usage balance exhausted"), então o turno com configuração hostil não pôde ser medido.
- **O que falta para ligar:**
 - medir um turno com configuração hostil (`[ui] permission_mode` em `$GROK_HOME/config.toml` e `managed_config.toml`, `defaultMode` e regras `allow` no `~/.claude/settings.json`, regra `allow` no `.grok/config.toml` do projeto) e ver o agente perguntar;
 - travar o modo: `ui.permission_mode = "ask"` num `requirements.toml` do perfil (a documentação aceita a chave ali e diz que o padrão do `grok agent` é `ask`, mas a chave não tem a marca `pin`: falta medir se nada a sobrescreve), e o `HOME` e o `GROK_HOME` novos a cada subida (`pastas_novas`), como no OpenCode;
 - repetir a sondagem e escrever as medições aqui.
- O `GROK_AUTO_PERMISSION_MODE` já sai do ambiente, junto de `GROK_FOLDER_TRUST` e das variáveis de credencial.

## Codex: fora da tabela por ora

O Codex 0.172.0 instalado não fala ACP (tem o protocolo próprio `app-server`). O adaptador público é o `@zed-industries/codex-acp` 0.16.0 (Apache-2.0; autentica por assinatura ChatGPT, `CODEX_API_KEY` ou `OPENAI_API_KEY`; o `codex` guarda tudo em `$CODEX_HOME`). Ele não está instalado nesta máquina, o Codex não tem login na conta padrão e o README não diz os modos. A tabela exige um modo que sempre pergunta (M-11), e sem medir isso a entrada não entra. Pra entrar: instalar o adaptador pelo canal do fornecedor, medir `initialize` e `session/new` (modos e opções), medir o modo com configuração hostil, como no OpenCode, e escrever a entrada com as fontes.

## Antigravity 1.5.17 (`antigravity acp --stdio --disable-telemetry`, adaptador interno `N2d`)

- **Medido em `01/12/2026` no Linux x86_64** (fatia `B1`, `medicoes-b1.md`) com conta importada por pasta de preparo limpa (`.gemini/antigravity-cli/antigravity-oauth-token`, `587` bytes, `0600`, zero arquivos extras) e `DBUS_SESSION_BUS_ADDRESS=disabled:`.
- **Transporte isolado (`EP12-02`):** `capacidades.transporte = "adaptador_interno"` despacha exclusivamente para `crates/motor-provedor-interno/` sem tocar `crates/motor-acp/`.
- **Isolamento e concorrência (`M12-01`, `M12-10`, `M12-12`):** perfil vazio devolve `-32000`; `plugin-secrets.json` cai em `XDG_CONFIG_HOME`; renovação numa cópia não derruba outra (`refresh_token` estável); `8/8` sessões simultâneas no mesmo perfil atravessaram refresh em `10.84 s` sem corrupção (`renovacao_concorrente = "segura"`). `pastas_novas = []` (nunca isolar `HOME` nem `.gemini/antigravity-cli`). Windows pendente para `N5`.
- **Modos e política (`M12-02`, `C12-20`):** `default` executa `write_file` na pasta de trabalho sem `session/request_permission` (só `run_command` pergunta, com `allow_once`/`reject_once`). Sem `pergunta_sempre` resistente → enquadramento fail-closed `capacidades.aprovacao = "somente_automatico"` (`default = "automatico"`), exigindo liberação explícita de `"automatico"` em `modos_permitidos` na política local (`M-14`, `P-3`). `--dangerously-skip-permissions` nunca é usado em `automatico`.
- **Protocolo e recursos (`M12-03`, `M12-04`, `M12-07`, `M12-08`, `M12-09`, `M12-13`):** ACP v1, `session/resume` íntegro com `0` replay (`capacidades.retomada = "session_resume"`), `session/cancel` encerra filhos em `7 ms`, ponte MCP stdio validada sem `--process-per-session` (`1` processo CLI, `226–251 MiB` RSS / `118–134 MiB` PSS), `injecao_no_turno = false` (2º prompt encerra RPC 1 cedo), `rotinas_suportadas = false`, `verificacao_exige_sonda_turno = false` (`--sandbox` degradado no host com `apparmor_restrict_unprivileged_userns = 1`), `flag_log_sessao` omitida em sessões contínuas (CLI não abre com `O_APPEND` e grava e-mail no log interno) e `{"useG1Credits": false}` gravado em `.gemini/antigravity-cli/settings.json` do perfil.
- **Modelos e uso (`M12-05`, `M12-06`, `M12-11`):** com `clientInfo` honesto (`motor`), apenas `gemini-4-hydrogen` (`low..xhigh`) foi anunciado; `/usage --output-format json` funciona sem gastar cota (`0` tokens), mas leva `3.19–4.37 s` (> meta `2 s`) e `238 MiB` RSS, portanto `uso_programatico_habilitado = false` por padrão na tabela; `identidade_conhecida = false` (identidade não vem em campo estruturado RPC).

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
- Unidade:
 - `src/agentes.rs`: entradas e regras da tabela (incluindo `permitir_sempre_persiste` do OpenCode);
 - `src/processo.rs`: pastas persistentes do perfil 0o700 sem tocar em `pastas_novas`, `pastas_novas` isoladas por sessão 0o700, link simbólico não seguido e limpeza por sessão;
 - `src/login.rs`: isolamento de `pastas_novas` fora do perfil compartilhado e falha fechada sem pasta isolada;
 - `crates/motor-acp`: modos pela opção de configuração.
