# Especificação Técnica Executável: Integrações Hermes Agent, OpenClaw, n8n e Paperclip

**Versão:** 1.0 (base `1c8f7778`)  
**Escopo:** Contratos, autenticação, mapeamento de eventos, validação de segurança e plano executável para acoplar **Hermes Agent**, **OpenClaw**, **n8n** e **Paperclip** à arquitetura real do CorpPane (`dados/agentes.toml`, `crates/motor-acp`, `crates/conectores`, `crates/agenda`, `crates/mcp` e `POST /api/orq/mcp` / `/mcp`).

---

## 1. Pontos de Acoplamento no CorpPane (Baseline Real)

| Camada | Artefato / Crate Real | Contrato Atual | Papel nas Integrações |
|---|---|---|---|
| **Catálogo de Agentes (M-61)** | `dados/agentes.toml` | `[[agente]]`, `[agente.credenciais]`, `[agente.ambiente]`, `[agente.sessao]`, `[agente.modos]`, `[repasse_destinos.*]` | Define provedores ACP sem `if agente == ...` no código; versão fora da faixa `[versao_minima, versao_maxima_exclusiva)` falha fechado |
| **Camada ACP v1 (M-60)** | `crates/motor-acp/src/lib.rs`, `cliente.rs` | `VERSAO_ACP = 1`, `pedido_inicializacao`, `ler_linha` (JSON-RPC stdio sem `\n` embutido), `TipoOpcao`, `MotivoFim`, `session/request_permission` | Ponte única para agentes ACP (`hermes acp`, `openclaw acp`) |
| **Conectores MCP de Saída** | `crates/conectores/src/conectores_catalogo.rs`, `mcp_cliente.rs`, `cofre_http.rs` | Streamable HTTP (`2025-06-18`), `OndeSegredo` (`cabecalho`, `consulta`, `caminho`), sem OAuth de navegador, proteção SSRF R12 | Conecta agentes do CorpPane a ferramentas externas (inclui modelo `id = "n8n"` já catalogado e `id = "proprio"`) |
| **Gatilhos e Webhooks** | `crates/agenda/src/gatilhos.rs`, `crates/servico/src/c6_agenda.rs` | `POST /api/v1/webhooks/{slug}`, `ModoAuthWebhook` (`bearer`, `header_secreto`, `path_token`, `hmac_github`, `hmac_stripe`, `hmac_padrao`), teto `64 KiB`, replay `±300 s`, dedup `24 h`, chaves `externo.*`, `TipoAcaoRegra::WebhookSaida` (Nível 3 + SSRF R12) | Entrada e saída assíncrona bidirecional com n8n e Paperclip |
| **MCP do Orquestrador** | `crates/servico/src/nucleo_rotas_mcp.rs`, `crates/mcp/src/mcp.rs`, `crates/fundacao/src/topicos.rs` | `POST /api/orq/mcp` (e rota protegida `/mcp` via ponte), JSON-RPC 2.0, `Authorization: Bearer` obrigatório (sem token em query), teto `512 KiB`, `CHAVES_BLOQUEADAS_PAYLOAD`, 26 ferramentas canônicas (`TOPICO_DA_FERRAMENTA`) | Superfície para clientes MCP externos autorizados invocarem ferramentas do CorpPane sem spoofing |

### Invariantes transversais de segurança (obrigatórios para todas as 4 integrações)
1. **Zero OAuth de navegador em automações:** toda autenticação usa chave de API, token Bearer em `ConstantTimeEq`, HMAC-SHA256 ou login isolado no diretório do perfil (`pasta_config_variavel`).
2. **Sem credencial em linha de comando (M-43) nem em URL (`parametro_proibido`):** segredos entram via `env` do processo filho (ACP) ou `Authorization: Bearer` / cabeçalho dedicado cifrado no `Cofre` (`EscopoCofre`).
3. **Fail-closed por padrão:** modo desconhecido, versão ACP ≠ `1`, versão do CLI fora da faixa medida, payload acima do teto (`64 KiB` webhook / `512 KiB` MCP) ou assinatura HMAC vencida (`|agora - ts| > 300 s`) são recusados.
4. **Anti-SSRF R12 em todo egress:** qualquer URL externa de saída (`webhook_saida`, conector MCP, adaptador HTTP) passa por `validar_url_sintaxe` + `enviar_post_http_seguro`, bloqueando loopback, RFC1918, link-local (`169.254.0.0/16`) e metadados.

---

## 2. Hermes Agent (`hermes acp`)

### 2.1 Modelo de integração
- **Tipo:** Adaptador ACP v1 nativo via transporte stdio (`crates/motor-acp`), registrado como entrada `[[agente]]` em `dados/agentes.toml`.
- **Invocação:** `hermes acp` (ou `hermes acp --stdio` conforme versão medida em `versoes_medidas`).
- **Isolamento por perfil (M-44):** diretório de configuração e estado do Hermes isolado por perfil via `pasta_config_variavel` (ex.: `HERMES_HOME`), removendo todas as variáveis de credenciais/config externa em `[agente.ambiente].remover` antes do `spawn`.

### 2.2 Contrato em `dados/agentes.toml` (rascunho executável pós-medição)
```toml
[[agente]]
id = "hermes"
nome = "Hermes Agent (ACP stdio)"
fornecedor = "nous"
executavel = "hermes"
argumentos = ["acp"]
versao_minima = "<medida_min>"
versao_maxima_exclusiva = "<medida_max_excl>"
versoes_medidas = ["<versao_real_medida>"]
protocolo_acp = 1
desligada = "aguardando medição real de hermes acp (modos, config hostil e versionamento)"

[agente.credenciais]
tipos = ["chave_api"]
login_no_agente_permitido = false
chave_api_variavel = "OPENROUTER_API_KEY" # ou variável do provedor escolhido
provedores_chave_api = ["openrouter", "openai", "anthropic"]
pasta_config_variavel = "HERMES_HOME"

[agente.ambiente]
remover = [
  "HERMES_HOME",
  "HERMES_CONFIG",
  "OPENROUTER_API_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
]

[agente.ambiente.fixar]
HERMES_DISABLE_AUTOUPDATE = "1"
HERMES_TELEMETRY = "0"

[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {}
opcoes_proibidas = ["dangerouslySkipPermissions", "yolo", "autoApprove"]
modo_sem_permissao_pelo_motor = { id = "sem-permissao", base = "default", nome = "Sem permissão" }

[agente.modos]
default = "pergunta_sempre"
plan = "planejamento"
sem-permissao = "sem_permissao"
```

### 2.3 Contrato ACP, eventos e permissões
1. **Inicialização (`initialize`):** `motor-acp` envia `protocolVersion = 1` com `ClientCapabilities::new()` (sem `fs`, `terminal` ou `auth.terminal`). Hermes deve responder `protocolVersion == 1` e `agentInfo.version` dentro de `[versao_minima, versao_maxima_exclusiva)`.
2. **Sessão e turno:** `session/new` / `session/resume` (se `retoma_sessao = true` for medido) + `session/prompt`; eventos retornam por `session/update` e encerram com `MotivoFim` fechado (`EndTurn`, `Cancelled`, `MaxTokens`, `MaxToolCalls`, `Refusal`).
3. **Permissões:** pedidos de ferramenta chegam via `session/request_permission` (`METODO_PEDIDO_PERMISSAO`) com `params_crus` preservado (M-26) e opções mapeadas estritamente por `TipoOpcao::do_protocolo`. Em política restritiva, o motor não habilita autoaprovação no CLI; modo `sem-permissao` só atua se liberado na política local.
4. **Ponte MCP:** o motor injeta o servidor MCP `orquestrador` apontando para `/api/orq/mcp` com credencial efêmera `mcf_...` da sessão.

### 2.4 Riscos de segurança e mitigação
- **Autoaprovação via config do usuário/projeto:** se Hermes ler `~/.hermes/config.yaml` ou `.hermes/` no `cwd`, pode burlar `pergunta_sempre`. Mitigação: isolar `HERMES_HOME` por perfil e testar turno com configuração hostil antes de remover `desligada`.
- **Ferramentas internas de rede/memória do Hermes:** bloquear servidores MCP implícitos via configuração do perfil isolado para não vazar contexto entre áreas (`area_id`).

---

## 3. OpenClaw (`openclaw acp` e API compatível OpenAI)

### 3.1 Dois caminhos de integração no CorpPane
1. **Caminho primário — Agente via ACP (`openclaw acp`):**
   - Segue a mesma trilha `dados/agentes.toml` + `crates/motor-acp`.
   - `executavel = "openclaw"`, `argumentos = ["acp"]` (ou subcomando stdio medido na CLI).
   - `pasta_config_variavel = "OPENCLAW_STATE_DIR"` / `OPENCLAW_HOME` isolado por perfil; limpar `OPENCLAW_*`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` e variáveis de proxy no `[agente.ambiente].remover`.
   - **Atenção especial (M-51 / servidor HTTP interno):** se `openclaw acp` subir gateway/daemon HTTP local (semelhante ao `opencode serve`), aplicar obrigatoriamente o padrão já medido para `opencode` em `dados/agentes.toml`: bind exclusivo `127.0.0.1` + senha efêmera por processo (`servidor_http_interno_exige_senha = true`) + bloqueio de reutilização de porta/sessão compartilhada (`--no-daemon` ou instância por sessão).
2. **Caminho secundário — Gateway / API compatível OpenAI (`/v1/chat/completions`, `/v1/responses`):**
   - **Repasse de chave / provedor (`[repasse_destinos.openclaw]`):** se o OpenClaw atuar como provedor de modelo atrás do repasse do CorpPane (`docs/contas-compartilhadas.md §2.9`), só é permitido com entrada explícita em `[repasse_destinos.*]` em `dados/agentes.toml`:
     - `caminhos = ["/v1/chat/completions", "/v1/responses", "/v1/models"]`
     - `auth_cabecalho = "authorization"`, `auth_prefixo = "Bearer "`
     - `consultas_permitidas = []`, `cabecalhos_permitidos = ["content-type", "accept"]`
   - **Nunca** aceitar URL arbitrária fornecida pelo usuário no repasse (prevenção de `repasse.destino_proibido` e exfiltração de credencial).

### 3.2 OpenClaw como cliente externo de `/mcp` (opcional)
- Caso um agente OpenClaw externo precise consultar o CorpPane (Wiki/Drive/Tarefas da sua área), ele consome `POST /api/orq/mcp` (ou a rota externa `/mcp`) usando **exclusivamente** `Authorization: Bearer <token>` escopado à conversa/área (`ChamadorArea::Conversa`), sujeito a:
  - teto de `512 KiB` (`LIMITE_CORPO_MCP_BYTES`),
  - bloqueio de `CHAVES_BLOQUEADAS_PAYLOAD` (`email`, `conversa_id`, `tela_com_login`, etc.),
  - `ContextoChamadaMcp::validar` fail-closed.

### 3.3 Riscos de segurança e mitigação
- **Exposição do gateway local do OpenClaw:** daemon padrão em `0.0.0.0:18789` ou sem auth permitiria acesso lateral por outros processos locais. Mitigação: forçar loopback + token gerado por sessão + verificação de porta antes do `session/new`.
- **Skills/plugins de terceiros no OpenClaw:** desabilitar auto-carregamento de skills globais via `[agente.ambiente.fixar]` e config do perfil isolado (equivalente ao P-7 do Claude).

---

## 4. n8n (Webhooks Assinados Bidirecionais + MCP Server Trigger)

O n8n possui **dois eixos nativos** na arquitetura atual do CorpPane:

### 4.1 Eixo 1 — CorpPane chamando workflows n8n via MCP (`crates/conectores`)
- **Já catalogado** em `crates/conectores/src/conectores_catalogo.rs` (`id = "n8n"`):
  - URL padrão: `https://<teu-n8n>/mcp/<caminho-do-no>` (apenas `https://`, validado por SSRF R12; endereço de produção do workflow publicado).
  - Transporte: **Streamable HTTP** (`2025-06-18`); SSE legado é recusado.
  - Autenticação: `OndeSegredo::Cabecalho` (`Authorization: Bearer <token>`), armazenado cifrado no `Cofre` (`EscopoCofre`).
  - Execução: agente no CorpPane descobre e invoca ferramentas expostas pelo nó **MCP Server Trigger** do n8n respeitando o nível de aprovação da conversa.

### 4.2 Eixo 2 — Integração bidirecional por Webhooks Assinados (`crates/agenda/src/gatilhos.rs`)
#### A. Entrada: n8n → CorpPane (`POST /api/v1/webhooks/{slug}`)
1. **Cadastro da fonte (`POST /api/v1/agenda/gatilhos/fontes`):** exige admin + Nível 3; cria `FonteWebhook` com `modo_auth = "hmac_padrao"` (preferido) ou `"bearer"` / `"header_secreto"` (`path_token` desaconselhado por vazar segredo em logs de proxy).
2. **Assinatura HMAC (`hmac_padrao` — Standard Webhooks):**
   - Cabeçalhos esperados: `webhook-id`, `webhook-timestamp` (epoch s), `webhook-signature` (`v1,<base64_hmac_sha256>`).
   - Mensagem assinada: `"{webhook_id}.{webhook_timestamp}.{raw_body}"` com chave simétrica guardada no `Cofre`.
   - Verificações automáticas em `gatilhos.rs`:
     - `ConstantTimeEq` na assinatura;
     - Janela anti-replay `|agora - ts| <= JANELA_REPLAY_HMAC_SEG` (**300 s**);
     - Deduplicação por `webhook-id` em `JANELA_DEDUP_MS` (**24 h**);
     - Corpo máximo `WEBHOOK_FONTE_MAX_CORPO` (**64 KiB**);
     - Limite de JSON (`MAX_CAMPOS_PAYLOAD = 24`, `MAX_PROFUNDIDADE_JSON = 4`, `MAX_VALOR_CAMPO_CHARS = 300`);
     - Rate limit por IP (`RATE_IP_FALHA_MIN = 30/min`, `RATE_IP_GERAL_MIN = 300/min`).
3. **Mapeamento para eventos e regras (`gatilho_regras`):**
   - O webhook autenticado emite evento `externo.<evento>` no `ServicoEventos`.
   - Regras fan-out disparam `criar_tarefa`, `caixa` ou rotina/agente na área vinculada à fonte.

#### B. Saída: CorpPane → n8n (`TipoAcaoRegra::WebhookSaida`)
1. **Criação/edição da regra (`POST/PATCH /api/v1/agenda/gatilhos/regras`):** exige **admin + Nível 3** (`agenda.regra.webhook_saida.criar`).
2. **Entrega segura:** `gatilhos.rs` assina o corpo JSON com HMAC-SHA256 + timestamp (`JANELA_REPLAY_HMAC_SEG = 300 s`) e envia via `enviar_post_http_seguro` (SSRF R12), com semáforo de concorrência (`MAX_SAIDAS_CONCORRENTES = 16`, fila `MAX_FILA_SAIDA_PENDENTES = 512`).
3. **Verificação no n8n:** o nó Webhook do n8n valida o cabeçalho de assinatura antes de processar a automação (nunca confiar apenas no path do webhook).

### 4.3 Eixo 3 — n8n chamando ferramentas do CorpPane (`/mcp` / `POST /api/orq/mcp`)
- Workflow n8n usando **MCP Client Tool** ou **HTTP Request** aponta para `https://<corppane>/mcp` (roteado para `post_mcp`) com `Authorization: Bearer <token_mcp_escopado>`.
- Corpo JSON-RPC 2.0 (`tools/list`, `tools/call`) limitado a **512 KiB**; identidade e área são resolvidas exclusivamente pelo token no servidor (`via = "chat"`, `tela_com_login = false`), impedindo spoofing de `email` ou `area_id`.

### 4.4 Riscos de segurança e mitigação
- **Loop infinito bidirecional (n8n ↔ CorpPane):** regra `webhook_saida` disparando workflow n8n que chama de volta `POST /api/v1/webhooks/{slug}`. Mitigação: incluir `origem` / `idempotency_key` (`webhook-id`) e filtrar eventos `externo.*` na regra de saída para não retroalimentar a própria fonte.
- **SSRF por URL de n8n interno (`http://127.0.0.1:5678` ou `10.x`):** bloqueado por SSRF R12 (`enviar_post_http_seguro`). Em self-hosted, publicar o n8n atrás de TLS/túnel com IP público ou política explícita de rede, nunca desabilitando o bloqueio de loopback/link-local.

---

## 5. Paperclip (Adaptador HTTP/REST de Orquestração e Tarefas)

### 5.1 Papel e arquitetura
Paperclip atua como plano de controle externo de tarefas/orçamentos/agentes via HTTP/REST. No CorpPane, ele não recebe privilégio de sessão humana nem acesso direto ao SQLite: integra-se via **adaptador HTTP/REST** com duas pernas:
1. **Saída (CorpPane → Paperclip):** conector/adaptador HTTP assinado ou `WebhookSaida` para sincronizar estado de tarefas, custos e aprovações.
2. **Entrada (Paperclip → CorpPane):**
   - Eventos/comandos assíncronos via `POST /api/v1/webhooks/{slug}` (`hmac_padrao` / `bearer` com chave `externo.*` escopada por área), disparando `criar_tarefa` / `caixa` / rotinas;
   - Invocação síncrona de ferramentas via `/mcp` (`POST /api/orq/mcp`) com token Bearer escopado à área/conversa, usando as ferramentas canônicas (`agendar`, `rotinas`, `falar`, `drive`, `wiki`, `entregar`).

### 5.2 Mapeamento de contratos HTTP/REST
| Operação Paperclip | Destino no CorpPane | Autenticação | Payload / Restrições |
|---|---|---|---|
| Despachar tarefa / heartbeat | `POST /api/v1/webhooks/paperclip-{area}` | `hmac_padrao` (`webhook-id`, `webhook-timestamp`, `webhook-signature`) | `≤ 64 KiB`, dedup 24 h, replay ±300 s; regra mapeia para `TipoAcaoRegra::CriarTarefa` na `area_id` da fonte |
| Consultar estado / executar tool | `POST /mcp` (`POST /api/orq/mcp`) | `Authorization: Bearer <token_mcp>` | JSON-RPC 2.0 `tools/call` (`≤ 512 KiB`), `CHAVES_BLOQUEADAS_PAYLOAD` ativo |
| Notificar conclusão / custo / bloqueio | `TipoAcaoRegra::WebhookSaida` → `POST https://<paperclip>/api/...` | HMAC-SHA256 + Bearer no `Cofre` | Passa por `enviar_post_http_seguro` (SSRF R12), max 16 saídas concorrentes |
| Ligar Paperclip como provedor de tools | `ModeloConector` (`id = "proprio"`, categoria `"Endereço teu"`) | `OndeSegredo::Cabecalho` (`Authorization: Bearer ...`) | Streamable HTTP `https://` apenas |

### 5.3 Riscos de segurança e mitigação
- **Escalonamento entre áreas (`area_id`) / multitenancy:** um token/webhook do Paperclip de `area_a` nunca pode abrir tarefa ou ler Wiki/Drive de `area_b`. Mitigação: vincular cada `FonteWebhook` e cada token MCP a uma `ChamadorArea::Conversa` / `area_id` única; nunca usar `ChamadorArea::Sistema` em rotas externas.
- **Confusão de aprovação humana vs. aprovação Paperclip:** Paperclip pode aprovar um card no painel dele, mas no CorpPane ações críticas (`Nível 3`, criação de `webhook_saida`, permissões restritas) continuam exigindo credencial/autorização própria do CorpPane (`tela_com_login == false` em `/mcp` bloqueia qualquer ação exclusiva de login web humano).
- **Replay e duplicidade em retries do Paperclip:** `JANELA_DEDUP_MS` (24 h) + `webhook-id` obrigatório em `hmac_padrao` garantem idempotência no lado do CorpPane.

---

## 6. Checklist Executável de Implantação (Ordem Recomendada)

1. **n8n (imediato — infraestrutura já pronta):**
   - Usar modelo `id = "n8n"` já existente em `crates/conectores/src/conectores_catalogo.rs`.
   - Criar fonte `hmac_padrao` em `POST /api/v1/agenda/gatilhos/fontes` + regra `webhook_saida` (Nível 3) para eventos específicos (evitando `externo.*` em loop).
   - Conectar workflow n8n ao `/mcp` com token Bearer escopado à área.
2. **Hermes Agent (`hermes acp`):**
   - Rodar medição empírica da CLI real (`hermes --version`, `hermes acp` stdio, `initialize`, `session/new`, `modes`, config hostil em `HERMES_HOME` e `cwd`).
   - Adicionar entrada `[[agente]]` em `dados/agentes.toml` com faixa fechada de versão e `[agente.ambiente]` sanitizado.
3. **OpenClaw (`openclaw acp`):**
   - Medir `openclaw acp` (e comportamento de porta/daemon interno se houver); se usar gateway compatível OpenAI, registrar `[repasse_destinos.openclaw]` em `dados/agentes.toml`.
   - Validar isolamento de estado (`OPENCLAW_STATE_DIR`) e bloqueio de autoaprovação fora da política.
4. **Paperclip (adaptador HTTP/REST):**
   - Provisionar `FonteWebhook` dedicada por área (`hmac_padrao`), chave `externo.*` escopada e conector/saída via `enviar_post_http_seguro`.
   - Adicionar testes de integração verificando isolamento de `area_id`, bloqueio de `CHAVES_BLOQUEADAS_PAYLOAD` e rejeição de replay (`> 300 s`).
