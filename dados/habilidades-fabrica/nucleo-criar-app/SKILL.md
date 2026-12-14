---
name: nucleo-criar-app
description: Cria, estrutura e prepara aplicações internas para hospedagem segundo o contrato oficial do núcleo (manifesto estrito, proxy HMAC 60 s, origem isolada, ponte /_nucleo/*, SQLite concorrente, prova humana em 2 passos, CSP estrita e validação mobile). Use ao criar, adaptar ou revisar um app interno.
---

# Criação e contrato de aplicação interna do núcleo

Use esta habilidade ao projetar, implementar ou revisar uma aplicação interna hospedada na pasta `apps/<pasta>/` de uma área, seguindo rigorosamente o contrato oficial do núcleo (`CADERNO-4`).

## 1. Estrutura e manifesto estrito (`nucleo-app.json`)

Todo app vive em `apps/<pasta>/` e declara `apps/<pasta>/nucleo-app.json` em UTF-8 (`<= 64 KiB`). O parser do núcleo opera com **`deny_unknown_fields`** — qualquer campo fora do esquema recusa a publicação (`400 app.manifesto_invalido`):

- **Campos obrigatórios:**
  - `versao_manifesto`: inteiro `1`.
  - `nome`: slug `^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$` (1 a 32 chars; proibidos `portal`, `api`, `auth`, `www`, `previas` e prefixo `pv`).
  - `titulo`: string `1..=60` chars (sem anomalias Unicode `M-73`).
  - `papeis`: lista ordenada de `1` a `10` slugs (`^[a-z0-9_]{2,32}$`), do maior poder (`índice 0`) para o menor poder (`último índice`).
  - `transporte`: `{ "tipo": "tcp_loopback", "porta": 1024..65535 }` (escuta estritamente em `127.0.0.1:<porta>`) ou `{ "tipo": "uds", "socket_nome": "<nome>.sock" }`.
  - `comandos`: `{ "preparar"?: ["..."], "iniciar": ["..."] }` como `argv` explícito (sem shell intermediário).
  - `saude`: `{ "caminho": "/api/health", "timeout_inicial_s"?: 5..60, "intervalo_s"?: 10..300 }`.
- **Campos opcionais comuns:** `descricao` (`<= 240`), `icone`, `visibilidade_areas` (`area_origem` | `todas_areas` | `explicita`), `suporta_areas` (`bool`), `acesso_padrao` (`area` | `todos_completos` | `somente_admins` | `lista_explicita`), `rotas_publicas` (até `20`; proibidos `/`, `/api`, `/api/`, `/_nucleo*`), `websocket`, `palco_permitido`, `cartoes_prefixos` (até `10`, para cartões `APP-34`), `coop_popups`, `cookies_proprios` (até `10`), `pacotes_sistema` (até `20`, sujeitos à allowlist do `ajudante`), `chaves` (até `40`, só `nome`, `obrigatoria`, `descricao`), `env_publico` (até `40`, proibido nome de segredo ou prefixo `NUCLEO_`), `recursos` (`memoria_max_mb` `64..=4096`, `cpu_quota_pct` `10..=400`, `tarefas_max` `16..=512`), `tarefas_periodicas` (até `10` timers ativos, `timeout_min` `1..=60`, executados pelo agendador unificado do núcleo), `mcp` (`{ habilitado, caminho?, instrucoes_rel? }`) e `dados_compartilhados_area`.
- **Variáveis entregues na partida:** `NUCLEO_APP_SLUG`, `NUCLEO_APP_PORTA` (ou `NUCLEO_APP_SOCKET`), `NUCLEO_APP_DADOS_DIR`, `NUCLEO_APP_CODIGO_DIR`, `NUCLEO_APP_URL_PUBLICA`, `NUCLEO_PORTAL_URL`, `NUCLEO_API_INTERNA_UDS`, `NUCLEO_APP_SEGREDO_HMAC`, `NUCLEO_APP_ORIGENS_PORTAL`, além de `env_publico` e `chaves` resolvidas do cofre HKDF.

## 2. Origem separada e validação obrigatória do proxy HMAC (`60 s`)

1. **Isolamento de origem:** o app roda sob domínio próprio de apps (`https://<slug>.<dominio-apps>`, eTLD+1 distinto do portal e de publicados; no modo local, porta loopback exclusiva), **sem acesso ao cookie `__Host-motor_web` do portal**. A sessão do app usa exclusivamente `__Host-app_<slug>` (`SameSite=Lax` em aba própria; `SameSite=None; Partitioned` CHIPS no palco ou cartão `APP-34`), com revogação em cascata em `<= 2 s` (inclusive WebSockets).
2. **Cabeçalho assinado `x-nucleo-identidade`:** antes de encaminhar qualquer pedido autenticado, o proxy descarta todos os cabeçalhos `x-nucleo-*` e cookies do cliente e injeta:
   - `x-nucleo-identidade: <payload_b64url>.<hmac_sha256_b64url>` (assinado com `NUCLEO_APP_SEGREDO_HMAC`, TTL **`60 s`**), contendo `{ v, app, pessoa, nome, papel, papel_app, tipo_ator, usuario_so, areas?, sessao_ref, iat, expira_em, nonce }`;
   - `x-nucleo-tema` (`claro` | `escuro` | `sistema`) e `x-nucleo-ip-cliente`.
3. **Verificação obrigatória no backend do app:**
   - Recusar com **`401`** qualquer rota privada sem `x-nucleo-identidade` válido.
   - Validar o HMAC-SHA256 em **tempo constante**, conferir `v === 1`, `app === NUCLEO_APP_SLUG`, `agora <= expira_em` e `iat <= agora + 5`.
   - Aplicar autorização por `papel_app` (e `areas` quando `suporta_areas: true`) sem ler `/etc/group` nem arquivos do núcleo.
   - Em `rotas_publicas` (webhooks ou leitura pública), o proxy remove cookies e identidade — o app deve autenticar webhooks por assinatura/segredo próprio.
   - Nunca emitir `Set-Cookie` com atributo `Domain=`.

## 3. Ponte `/_nucleo/*` e protocolo fechado `postMessage`

Em aba própria, palco Web ou cartão embutido, o app fala com o núcleo na mesma origem via **`fetch` para `/_nucleo/ponte/*`** (autenticado pelo cookie `__Host-app_<slug>`, exigindo `Sec-Fetch-Site: same-origin` ou `Origin` exato, sem cabeçalhos CORS):
- **`POST /_nucleo/ponte/rascunho`:** recebe `{ texto }` (`1..=16.384` bytes, limite `30/h`, uso único, TTL `10 min`) e devolve `{ id, url }`. Qualquer pedido de envio automático é ignorado: o envio exige clique humano no portal e sai com `origem_entrada: "compartilhar"`.
- **`POST /_nucleo/ponte/tela`:** recebe `{ titulo <= 120, detalhe <= 140 | null }` (limite `60/min`, TTL `30 min`) -> `204`. Aparece no portal apenas como contexto opcional anexável pela pessoa (dado, nunca ordem).
- **`GET /_nucleo/ponte/tema`:** devolve `{ tema }` (complementando o cabeçalho SSR `x-nucleo-tema`).
- **Ativos estáticos opcionais da ponte (extensão fora do contrato mínimo do Kit Dual):** `/_nucleo/tema.css`, `/_nucleo/fontes/*.woff2` e `/_nucleo/app.js` (script leve sem `innerHTML`/`eval`). Apps portáteis não dependem de global proprietário — usam diretamente `fetch` na mesma origem para `/_nucleo/ponte/*` e o protocolo fechado de `postMessage` abaixo.
- **Lista fechada de `postMessage` (cartão `APP-34` e palco Web):** sempre informar `targetOrigin` exato (nunca `"*"`) e conferir simultaneamente `event.origin` e `event.source`:
  - **Portal -> `<iframe>`:** `nucleo:tema` (`{ tema }`) e `nucleo:terminou` (`{ sessao_id? }`, para recarregar dados frescos ao fim do turno), além do handshake `nucleo:bilhete` tratado pela página mínima `/_nucleo/embutir` do proxy;
  - **`<iframe>` -> Portal:** `nucleo:tela` (`{ titulo, detalhe }`), `nucleo:rascunho` (somente `{ id }` criado via `/_nucleo/ponte/rascunho`, nunca texto livre) e `nucleo:altura` (`{ px }` em `80..=1.200`, válido exclusivamente em cartão `APP-34` e ignorado no palco);
  - **Proxy -> Portal (erro de sessão em `<iframe>`):** `nucleo:sem_sessao` (enviado pela página mínima `401` do proxy quando o cookie CHIPS falha, disparando fallback sem laço para `"Abrir em aba própria"`).
- **Avisos assinados (`POST /api/v1/apps/{slug}/avisos` via `NUCLEO_API_INTERNA_UDS`):** assinar com `x-nucleo-app-assinatura: t=<unix_s>,n=<nonce>,sig=<hmac_hex>` (janela `5 min`, anti-replay `1 h`, teto `60/h`, até `50` destinatários autorizados do app), integrado ao sino e Push neutro `{ ref, cat, n }`.

## 4. MCP do app e prova humana em 2 passos (`S-24`)

1. Quando `manifesto.mcp.habilitado: true`, o servidor MCP local recebe `x-nucleo-mcp-contexto` assinado com `NUCLEO_APP_SEGREDO_HMAC` (TTL `60 s`) contendo `pessoa`, `papel`, `papel_app`, `sessao_id`, `turno_id`, `origem_turno` e `ultima_mensagem_humana` (preenchida somente quando a última mensagem cumpriu `CM-28`: pessoa online no app, cursor `g1:<n>` validado; `null` em rotina, webhook, fila offline, notificação, ditado sem revisão ou rascunho de app).
2. **Regra obrigatória de 2 passos (`S-24` / `APP-33`):** toda ação destrutiva, financeira ou com efeito externo DEVE separar **preparar** (turno `T`) de **confirmar** depois, aceitando confirmação exclusivamente por:
   - clique humano autenticado na tela do app ou em **cartão embutido `APP-34`** (retornado via `cartao_app: { caminho_rel, titulo, altura_inicial_px? }` sob um prefixo declarado em `cartoes_prefixos`); ou
   - nova chamada MCP em turno posterior `T' != T` cuja `ultima_mensagem_humana` não nula possua `criado_em > preparado_em` e número inteiro `evento_seq_global` estritamente maior que o da preparação (comparação numérica, nunca lexicográfica).

## 5. SQLite concorrente, código somente leitura e segredos

- **Separação de diretórios:** o código publicado roda montado somente leitura; grave bancos e arquivos exclusivamente em `NUCLEO_APP_DADOS_DIR` (e temporários em `PrivateTmp`). Nunca acesse `nucleo.db`, `eventos.db`, cofres nem pastas de outro app.
- **SQLite concorrente obrigatório:** em toda abertura de conexão, aplique:
  ```sql
  PRAGMA journal_mode = WAL;
  PRAGMA busy_timeout = 5000;
  PRAGMA foreign_keys = ON;
  ```
  Use transações curtas (permitindo acesso simultâneo com agentes quando `dados_compartilhados_area: true`), consultas parametrizadas tipadas, validação de entrada por esquema e `INSERT ... ON CONFLICT(...) DO UPDATE` em vez de `INSERT OR REPLACE`.
- **Backup e migração segura:** nunca copie `.db` em WAL com `cp` cru; extraia snapshots consistentes com **`VACUUM INTO`** e valide `PRAGMA integrity_check` e `PRAGMA foreign_key_check`.
- **Segredos:** declare os nomes em `manifesto.chaves`, solicite valores via `pedir_chave { app: "<slug>", ... }` (Nível 3 administrativo) e leia apenas do ambiente injetado na partida. Nunca retorne segredos em `GET` nem grave em arquivos versionados.

## 6. CSP estrita e validação mobile (`360–430 px`, claro e escuro)

- **Front-end endurecido:** zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `srcdoc`, `eval`, `new Function`, `javascript:`, `style="..."` inline ou `element.style.*`. Construa DOM com `createElement`/`textContent` e estilize por classes CSS externas com tokens claros e escuros (`data-tema`).
- **Teste mobile obrigatório:** valide todas as telas em desktop e **mobile (`360–430 px`)** nos temas **claro e escuro**, conferindo `viewport-fit=cover`, safe-area inferior, `0` overflow horizontal, alvos táteis `>= 40×40 px`, campos de formulário `>= 16 px` e zero erros de console ou CSP.

## 7. Publicação atômica e passo a passo verificável

A publicação, parada e remoção são ações administrativas (Nível 3) que exigem ordem humana explícita. O núcleo copia versão numerada `v<N>`, confere chaves obrigatórias e pacotes permitidos, sonda `saude.caminho` até HTTP `200` (máx. `60 s`), sincroniza `tarefas_periodicas` e faz **rollback automático** para `v<N-1>` se a saúde falhar.

1. **Especificar manifesto:** criar `apps/<pasta>/nucleo-app.json` estrito (`versao_manifesto: 1`, `transporte`, `comandos`, `saude`, `papeis`, `recursos`, `chaves`). *Critério:* JSON válido sem campos desconhecidos nem segredos.
2. **Implementar autenticação e dados:** validar `x-nucleo-identidade` (HMAC `60 s` em tempo constante), `papel_app`, rotas de saúde e SQLite (`WAL`, `busy_timeout >= 5000`, `foreign_keys = ON`). *Critério:* rota privada sem cabeçalho assinado devolve `401`; `/api/health` responde `200` localmente.
3. **Integrar ponte e prova `S-24` (quando aplicável):** conectar via `fetch` na mesma origem em `/_nucleo/ponte/*`, lista fechada de `postMessage` (validando `event.origin` e `event.source`) e confirmação em 2 passos para ações sensíveis. *Critério:* nenhum envio automático nem ação destrutiva em 1 turno.
4. **Validar CSP, testes e mobile `360–430 px`:** rodar testes automatizados do app e conferir telas em `360–430 px` nos temas claro e escuro. *Critério:* testes passando, `0` sinks proibidos de CSP, `0` overflow horizontal e alvos `>= 40×40 px`.
5. **Preparar entrega sem publicar sem ordem:** declarar o que foi testado e quais chaves obrigatórias (somente nomes) precisam estar no cofre antes da publicação administrativa. *Critério:* app pronto para revisão e publicação autorizada pelo administrador.
