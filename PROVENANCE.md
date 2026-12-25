# Proveniência

Este software foi escrito a partir de especificação própria e de documentação pública. Nenhum código de terceiros foi copiado. As dependências e as licenças delas estão em `THIRD-PARTY-NOTICES.md`.

Os identificadores entre parênteses nas tabelas (por exemplo `M-60`, `W-1`, `C-8`) são números de requisito da especificação interna do projeto, mantidos para rastreio. Requisitos do portal cobertos pela suíte: W-1, W-6, W-11, W-15, W-21, W-28, W-29, C-8, C-27, C-36.

## Fontes consultadas

| Ref. | Fonte | O que se tirou dela |
|---|---|---|
| ACP-idx | https://agentclientprotocol.com/llms.txt | índice das páginas; existência de ACP v2 em prévia (não usado) |
| ACP-init | https://agentclientprotocol.com/protocol/v1/initialization.md | versão do protocolo (inteiro), negociação, capacidades do cliente e do agente |
| ACP-sess | https://agentclientprotocol.com/protocol/v1/session-setup.md | `session/new`, `load`, `resume`, `close`; `systemPrompt` modo `append`; servidores MCP (stdio, http); segurança de `env` e `headers`; comparação de caminho por componente |
| ACP-turno | https://agentclientprotocol.com/protocol/v1/prompt-turn.md | variantes de `session/update`; `usage_update`; motivos de parada; cancelamento (`session/cancel`, resposta `cancelled` às permissões pendentes) |
| ACP-ferr | https://agentclientprotocol.com/protocol/v1/tool-calls.md | tipos de ferramenta, estados, `diff` (oldText/newText), `session/request_permission`, os quatro tipos de opção, segurança das permissões |
| ACP-modos | https://agentclientprotocol.com/protocol/v1/session-modes.md | `availableModes`, `session/set_mode`, `current_mode_update`, troca de modo por ferramenta `switch_mode` com pedido de permissão |
| ACP-opc | https://agentclientprotocol.com/protocol/v1/session-config-options.md | categorias (`mode`, `model`, `thought_level`) e relação com os modos |
| ACP-seg | https://agentclientprotocol.com/protocol/v1/security.md | permissão é aviso, não barreira; caracteres de direção e largura zero; credenciais fora de `_meta`; intermediários não respondem permissão salvo política |
| ACP-transp | https://agentclientprotocol.com/protocol/v1/transports.md | stdio: uma mensagem JSON-RPC por linha, sem quebra embutida |
| ACP-aut | https://agentclientprotocol.com/protocol/v1/authentication.md | métodos de autenticação; `auth.terminal` (o motor não anuncia) |
| CL-npm | https://registry.npmjs.org/@agentclientprotocol%2fclaude-agent-acp | versão 0.112.0 (`latest`), licença Apache-2.0, dependências (inclui `@anthropic-ai/claude-agent-sdk`, por isso não é empacotado: M-63) |
| CL-readme | README.md do pacote 0.112.0 (tarball do registro npm) | CLI que vem com o adaptador; `CLAUDE_CODE_EXECUTABLE` faz a configuração MCP ir pela linha de comando (M-51); `CLAUDE_AGENT_ACP_PROTOCOL` (fixar v1) |
| CL-pkg | código publicado do pacote 0.112.0: `dist/claude-cli.js`, `dist/v1/acp-agent.js`, `dist/session-mode.js`, `dist/managed-policy.js` | identificadores dos modos (`default`, `acceptEdits`, `plan`, `auto`, `bypassPermissions`); `_meta.claudeCode.options`; `settingSources` padrão `["user","project","local"]`; `allowDangerouslySkipPermissions`; variáveis `ANTHROPIC_API_KEY` e `CLAUDE_CONFIG_DIR` |
| ACP-rs | crate `agent-client-protocol` 5.6.1 (documentação no código-fonte publicado: `src/lib.rs`, `src/v1.rs`) e `agent-client-protocol-schema` 1.22.0 (`src/version.rs`, `src/v1/agent.rs`, `src/v1/client.rs`, `src/v1/tool_call.rs`); https://crates.io/api/v1/crates/agent-client-protocol (versões, licença, dependências e recursos) | tipos do ACP v1, `ProtocolVersion::V1`, construtores de `InitializeRequest` e `ClientCapabilities` |
| MCP-idx | https://modelcontextprotocol.io/llms.txt | revisão atual da especificação MCP (2026-07-28) |
| MCP-http | https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http.md | transporte Streamable HTTP |
| MCP-aut | https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/index.md | `Authorization: Bearer`, token nunca na URL, audiência do token (indicador de recurso, RFC 8707), servidor não repassa token |
| DOC-rustls | documentação do rustls 0.23.46 (`src/conn.rs`, `export_keying_material`) | exportador de material de chave (RFC 5705), base do vínculo da prova com a conexão TLS |
| DOC-tung | README do tungstenite 0.30.0 | WebSocket (RFC 6455) |
| DOC-b64 | documentação do base64 0.23.1 (`alphabet.rs`) | alfabeto URL-safe sem preenchimento (RFC 4648) |
| DOC-crypto | documentação de `hmac` 0.13.0, `sha2` 0.11.2 e `ed25519-dalek` 3.0.0 (`SigningKey::from_bytes`, `VerifyingKey::verify_strict`) | HMAC-SHA-256 e assinatura Ed25519 |
| CC-settings | https://code.claude.com/docs/en/settings (P-6) | escopos de configuração (usuário, projeto, local, gerenciada) e precedência; a gerenciada vale acima de tudo |
| CC-managed | https://code.claude.com/docs/en/managed-settings.md (P-6) | caminhos no Linux: `/etc/claude-code/managed-settings.json`, `managed-settings.d/` e `managed-mcp.json`; existência de configuração gerenciada pelo servidor (pela rede) |
| CC-env | https://code.claude.com/docs/en/env-vars (P-6) (entrega 3, 26/11/2026) | `DISABLE_AUTOUPDATER` e `DISABLE_UPDATES` (atualização do agente desligada); `DEBUG`, `CLAUDE_CODE_DEBUG_LOGS_DIR`, `CLAUDE_CODE_DEBUG_LOG_LEVEL` (modo de depuração, que o motor tira do ambiente) |
| NPM-ci | documentação do npm 10.9.9 (`npm help ci`, `npm help audit`, `npm help config`: `ignore-scripts`, `save-exact`) (entrega 3, 26/11/2026) | instalação a partir do arquivo de travamento com conferência do `integrity` (sha512) de cada pacote; `npm audit signatures` |
| DOC-redb | documentação no código publicado de `redb` 5.0.0 (`src/db.rs`, `src/table.rs`, `src/transactions.rs`, `src/types.rs`) (entrega 2) | `Database::create`, transações de escrita com `commit` e `abort`, tabelas tipadas, chaves em tupla |
| DOC-similar | documentação no código publicado de `similar` 3.2.1 (`src/text/mod.rs`, `src/types.rs`) (entrega 2) | `TextDiff::from_lines`, `grouped_ops`, `iter_changes`, índices antigo e novo de cada linha |
| DOC-certs | documentação de `rustls-native-certs` 0.8.5 (`src/lib.rs`) (entrega 2) | `load_native_certs` e a precedência de `SSL_CERT_FILE` e `SSL_CERT_DIR` (como o teste faz o motor confiar na autoridade gerada na hora sem desligar a verificação) |
| DOC-tt | documentação de `tokio-tungstenite` 0.30.0 (`src/lib.rs`), `tokio-rustls` 0.26.6 e `rustls-pki-types` 1.16.0 (`pem::PemObject`) (entrega 2) | `client_async_with_config` e `accept_async` sobre um fluxo TLS próprio; tetos de mensagem e de quadro; leitura de PEM no servidor falso |
| DOC-tokio | documentação de `tokio` 1.54.1 (`process::Command::pre_exec`, `net::UnixListener`, `UnixStream::peer_cred`, `select!` com `biased`, `sync::Notify`) (entrega 2) | processo do agente, ponte local, ator de sessão |
| DOC-libc | documentação de `libc` 0.2.191 (`setsid`, `prctl`, `kill`, `flock`, `geteuid`, `gethostname`, `sysconf`) (entrega 2) | chamadas de sistema usadas |
| MAN-stat | https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html (entrega 2; ver P-18) | campo 6 de `/proc/<pid>/stat` é a sessão; o nome do processo vem entre parênteses |
| MAN-nnp | https://man7.org/linux/man-pages/man2/PR_SET_NO_NEW_PRIVS.2const.html (entrega 2; ver P-18) | `no_new_privs` é herdado no `fork`, mantido no `execve` e não se desfaz (M-70) |
| DOC-openssl | `openssl req` e `openssl x509` do sistema (entrega 2) | geração da autoridade e dos certificados de teste na hora do teste. Ferramenta do sistema, fora do projeto |
| DOC-getrandom | documentação do getrandom 0.4.3 (`fill`) | aleatório do sistema |

## Fontes tipográficas

Os `.woff2` e os `OFL.txt` vêm do portal, que os baixou do registro npm (`npm pack`); não foram modificados.

| Família | Pacote npm | Arquivo | Bytes | SHA-256 do `.woff2` |
|---|---|---|---:|---|
| Bricolage Grotesque | `@fontsource-variable/bricolage-grotesque@5.3.0` | `crates/servico/web/ativos/fontes/bricolage-grotesque/bricolage-grotesque-latin-wght-normal.woff2` | 41344 | `a97804dc9fbe5fc972a08018c5eda4dab7ef2346f64c57e61419d05e6de4ea1c` |
| Geist | `@fontsource-variable/geist@5.3.0` | `crates/servico/web/ativos/fontes/geist/geist-latin-wght-normal.woff2` | 29400 | `19f9c92546aa300c312235e3125af1b81394d8db9a4bc4a425cd5b641d2d54e1` |
| Geist Mono | `@fontsource-variable/geist-mono@5.3.0` | `crates/servico/web/ativos/fontes/geist-mono/geist-mono-latin-wght-normal.woff2` | 23128 | `684ad5b531f81d43c1e8c7038262d5db7cdc1f68006e04d6c7769efa8d33c8cc` |

O texto de cada `OFL.txt` está em `THIRD-PARTY-NOTICES.md` (gerado por `scripts/avisos-de-terceiros.mjs`, que também recalcula estes SHA-256 em `--conferir`).

## Atestação de chave Android: fontes públicas

- **Raízes de atestação de hardware do Google:** `https://android.googleapis.com/attestation/root`, baixadas em 06/12/2026. O endpoint devolve um JSON com dois PEM, e os dois foram fixados como constantes em `crates/clientes-nativos/src/atestacao_android.rs`. Cada um foi conferido com `openssl verify` (autoassinado) e tem o SHA-256 do DER escrito ao lado:
 - **RSA-4096**, `serialNumber=f92009e853b6b045`, de 20/03/2022 a 15/03/2042. SHA-256 `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc`.
 - **EC P-384**, `CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US`, de 17/07/2025 a 15/07/2035. SHA-256 `6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0`.

 A validade de cada raiz também é constante: fora dela, a raiz não vale. O `portal-testes/nivel3-atestacao.test.mjs` refaz o SHA-256 e a validade a partir do PEM com o `crypto` do Node.
- **Lista de revogação:** `https://android.googleapis.com/attestation/status`, um JSON `{"entries": {"<série em hex minúsculo, sem zeros à esquerda>": {"status", "reason"}}}`, com `cache-control: max-age=86400`. Em 06/12/2026 tinha 1.848 entradas e ~190 KiB.
- **Formato da `KeyDescription`** (`1.3.6.1.4.1.11129.2.1.17`) e das tags da `AuthorizationList`: documentação pública do Android Key Attestation (KeyMint/Keymaster).

## Símbolos dos agentes

**Arquivos:** `crates/servico/web/ativos/js/lazy/simbolos-agentes.js`, `crates/servico/web/ativos/css/lazy/simbolos-agentes.css`, `portal-testes/simbolos-agentes.test.mjs`, `scripts/avisos-de-terceiros.mjs` e `THIRD-PARTY-NOTICES.md` (seção "Símbolos dos agentes no portal web").

**Opção (A): glifos próprios (padrão até 15/12/2026; hoje reserva).**
- Desenhados à mão para este repositório (caminhos SVG num quadro de 24 × 24), sem partir de arquivo de terceiro.
- Nenhum reproduz logotipo:
 - Claude: "C" com um ponto.
 - Codex: prompt `>_`.
 - Grok: "G".
 - opencode: chaves `{ }`.
 - Antigravity: disco acima de uma curva.
 - Gemini: o sinal dos gêmeos (♊), de uso comum.
 - DeepSeek: lupa com onda.
 - Desconhecido: rosto de robô genérico.
- O nome de cada agente aparece só como texto ao lado e no nome acessível. É uso nominativo, para dizer qual agente roda.
- Licença: a do repositório.

**Opção (B): símbolo oficial. Em uso desde 15/12/2026 (Leo, via: "símbolo antigravity, claude e outros não está correto").**
- Fonte: as versões mono de `@lobehub/icons-static-svg@1.107.0` (pacote npm, licença MIT, repositório <https://github.com/lobehub/lobe-icons>, "Copyright (c) 2023 LobeHub"). Tarball baixado do registro e conferido pelo `integrity` (sha512) e pelo `shasum` (`898a14d4cb24ddb49a1217e3983d33b536dab38d`) que o registro publica.
- Copiado: só o atributo `d` do único `<path>` de cada `icons/<id>.svg`, sem modificação, em `OFICIAIS` (viewBox 24, `fill-rule`/`clip-rule` `evenodd`, cor `currentColor`). O Claude leva o tom da marca (`#d97757`, `#e08c70` no tema escuro) pelo CSS.
- A licença MIT cobre os arquivos do pacote, não a marca. As marcas continuam dos donos (tabela abaixo) e aparecem só para dizer qual agente roda, sempre ao lado do nome em texto. A diretriz da OpenAI e a da Anomaly (opencode) restringem o uso do logotipo (a da opencode proíbe pôr outras palavras ao lado). Isso foi avisado na entrega do; a decisão de usar é do Leo. O texto MIT vai em `THIRD-PARTY-NOTICES.md`.
- (A) segue de reserva para id sem símbolo oficial e para `<html data-simbolos-agentes="proprio">`.
- simbolos-agentes claude: <https://unpkg.com/@lobehub/icons-static-svg@1.107.0/icons/claude.svg> (sha256 `365a70a7eb3956d9b9a96086058ebe04e1dbd8e291a756ad964e8a283fbd6d38`) — licença MIT <https://github.com/lobehub/lobe-icons/blob/master/LICENSE>
- simbolos-agentes codex: <https://unpkg.com/@lobehub/icons-static-svg@1.107.0/icons/codex.svg> (sha256 `d08b4e824cd6727e89617f59e4737273ff53e44c1da849d016dd64dfd08b33e1`) — licença MIT <https://github.com/lobehub/lobe-icons/blob/master/LICENSE>
- simbolos-agentes grok: <https://unpkg.com/@lobehub/icons-static-svg@1.107.0/icons/grok.svg> (sha256 `9175fc90c22655160231976c849f25a03b888d7cc0e04c5f1b987b659bb07c95`) — licença MIT <https://github.com/lobehub/lobe-icons/blob/master/LICENSE>
- simbolos-agentes opencode: <https://unpkg.com/@lobehub/icons-static-svg@1.107.0/icons/opencode.svg> (sha256 `7cfa6e9d6726f7c9fa26c7d9aef0dfec52d20a137380454340f30f12ccbfd302`) — licença MIT <https://github.com/lobehub/lobe-icons/blob/master/LICENSE>
- simbolos-agentes antigravity: <https://unpkg.com/@lobehub/icons-static-svg@1.107.0/icons/antigravity.svg> (sha256 `43f551fd125c17fb54c8c74eb461924fb97f32bb64ac89f73bb73852753a6461`) — licença MIT <https://github.com/lobehub/lobe-icons/blob/master/LICENSE>
- simbolos-agentes gemini: <https://unpkg.com/@lobehub/icons-static-svg@1.107.0/icons/gemini.svg> (sha256 `87d5b3c4be75a66f54c1936482a263df68185545b741129badd1b7c2449c18d3`) — licença MIT <https://github.com/lobehub/lobe-icons/blob/master/LICENSE>
- simbolos-agentes deepseek: <https://unpkg.com/@lobehub/icons-static-svg@1.107.0/icons/deepseek.svg> (sha256 `8f9443e351b6dacce71871790201b799d92e8bf96a45ef79aeb5e9bf4db423e2`) — licença MIT <https://github.com/lobehub/lobe-icons/blob/master/LICENSE>

| Dono (agente) | Diretriz de marca | O que diz | Arquivo com licença de redistribuição |
|---|---|---|---|
| Anthropic (claude) | Não achada: `anthropic.com/legal/brand` e `anthropic.com/brand` deram 404. | — | Nenhum do dono. |
| OpenAI (codex) | <https://openai.com/brand> | Permissão "non-exclusive", "non-transferrable" e revogável "at any time". "Use the logo only when it directly relates to OpenAI services." Não pode modificar o logo nem dar a ele mais destaque que à marca própria. | Os arquivos da página vêm com "By using our logos, you agree to our Marks usage terms". Não há licença de redistribuição. |
| xAI (grok) | Não achada: `x.ai/legal` deu 403 e `x.ai/brand` deu 404. | — | Nenhum do dono. |
| Google (gemini, antigravity) | <https://partnermarketinghub.withgoogle.com/brands/google/overview/>. A página do Gemini pede login de parceiro. Para o Antigravity, <https://antigravity.google/press/> não traz termos. | Exige relação de co-marca com o Google para ver a orientação completa. | Kit de imprensa do Antigravity sem licença declarada. |
| DeepSeek (deepseek) | Não achada em <https://www.deepseek.com/>. | — | Nenhum do dono. |
| Anomaly (opencode) | <https://opencode.ai/brand> | "OpenCode and the OpenCode logo are trademarks of Anomaly." "Do not put other words next to the logo." Só autoriza o selo "Works with"/"Built with". | A licença MIT do código (<https://github.com/sst/opencode>) não cobre a marca. Nosso uso põe o nome ao lado do símbolo, o que a diretriz proíbe. |

- **Simple Icons** (<https://github.com/simple-icons/simple-icons>): tem `claude`, `anthropic`, `googlegemini`, `deepseek` e `opencode`.
 - A licença CC0 1.0 diz "No trademark or patent rights held by Affirmer are waived".
 - O DISCLAIMER.md diz "that doesn't mean to imply that all icons within the project are also CC0" e pede ao usuário "seek the correct permissions".
 - Não serve como fonte para (B).
- Até 15/12/2026 nada foi copiado de site, de pacote de ícones nem do Orquestrador antigo. Desde então, só os SVG da opção (B) acima.

## Componentes

Pacote raiz do espaço de trabalho: `motor` (`src/`, `tests/`). Demais membros:

- `crates/agenda`
- `crates/agente-falso`
- `crates/ajudante`
- `crates/ajudante-fio`
- `crates/arquivos-eventos`
- `crates/atualizacao`
- `crates/clientes-nativos`
- `crates/codemode`
- `crates/colab`
- `crates/conectores`
- `crates/desktop-core`
- `crates/desktop-win32`
- `crates/equipe`
- `crates/falha-disco`
- `crates/fundacao`
- `crates/mcp`
- `crates/modelos-area`
- `crates/motor-acp`
- `crates/motor-contrato`
- `crates/motor-provedor-interno`
- `crates/navegadores`
- `crates/nucleo-redesenho`
- `crates/nuvem-arquivos`
- `crates/recusa`
- `crates/regras`
- `crates/segredo`
- `crates/servico`
- `crates/servidores`
- `crates/shell-rapido`
- `crates/subir`
- `crates/wiki`

## Scripts

Todos escritos para este projeto, sem dependência externa além do Node.js e das ferramentas de sistema que cada um declara no cabeçalho:

- `scripts/ajudante-prova-conteiner.sh`
- `scripts/atualizar-da-fonte.sh`
- `scripts/avisos-de-terceiros.mjs`
- `scripts/chrome-online-gate.mjs`
- `scripts/conferir-delegacao.sh`
- `scripts/conferir-paleta-origem.mjs`
- `scripts/conferir-publicacao.excecoes.json`
- `scripts/conferir-publicacao.mjs`
- `scripts/diagnostico-instalacao.sh`
- `scripts/esquema-api-v1.mjs`
- `scripts/fumaca-pilha.sh`
- `scripts/gate-p10.mjs`
- `scripts/gerar-aparencia.mjs`
- `scripts/gerar-chaves-minisign-e-feed.mjs`
- `scripts/gerar-icones-extensao.mjs`
- `scripts/gerar-icones-pwa.mjs`
- `scripts/gerar-paletas.mjs`
- `scripts/guarda-ponte-nativa.mjs`
- `scripts/instalar-servico.sh`
- `scripts/p4/p4.mjs`
- `scripts/p4/roteiro-p4.toml`
- `scripts/pilha-local.sh`
- `scripts/portal-n1b.mjs`
- `scripts/validar-esquema-api-v1.mjs`
- `scripts/validar-habilidades-fabrica.mjs`
