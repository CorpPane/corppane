# Controle Administrativo pelo Chat/Caixa — Roadmap

Guia de referência do motor `admin_chat` e do operador local (`servico operar`) para gerir proxies, servidores SSH e recursos administrativos sem perder auditoria nem controle humano.

## Implementado na `main`

### Fase 1 — Motor `admin_chat` (S-24) e domínio `proxies` (`orq_proxies`)

- **Fila S-24 genérica (`admin_chat_pedidos`, migração `118-admin-chat-controle.sql`):**
  - Qualquer mutação administrativa disparada por chat/Caixa (em conversa local de administrador, nunca MCP externo nem rotina) cria um pedido `ac_...` cifrado com `Cofre::cifrar_no_escopo` e protegido por `resumo_hmac`.
  - Aparece nativamente em **Por ti › Envios** (`GET /api/v1/por-ti/envios`), somado no contador `GET /api/orq/por-ti/resumo`, e se aprova/cancela em 1 clique via `POST /api/v1/por-ti/envios/{ac_id}/responder` (valida administrador, `resumo` em tempo constante, TTL de 15 min e idempotência).
- **Política `roteador.admin_chat_direto` (`GET/PUT /api/v1/config/roteador`):**
  - Padrão `false` (toda alteração pede confirmação em **Por ti › Envios**).
  - Quando `true` (opt-in explícito com confirmação destrutiva em **Configurações › Roteador e permissões**), conversas locais de administrador executam mutações direto, mantendo auditoria e mantendo bloqueio para rotinas e MCP externo.
- **Resolução segura de segredos (`admin_chat::resolver_segredo_chat`):**
  - `senha_cofre`: lê diretamente do Cofre do CorpPane (`C5::resolver_chave_por_nome`).
  - `senha_env_arquivo` + `senha_env_chave`: lê chave de arquivo `.env` (`<= 64 KB`) restrito às raízes das áreas autorizadas da pessoa ou `pasta_dados` (recusa path traversal).
  - `senha`: literal opcional em `Zeroizing<String>`, nunca ecoada em `previa`, `parametros_json`, logs ou respostas.
- **Domínio `proxies` completo via `orq_proxies`:**
  - Ações administrativas: `criar`, `atualizar`, `remover`, `testar_todos` (além de `listar`, `status`, `testar`, `requisitar`, `abrir_tunel`, `listar_tuneis`, `fechar_tunel`).
  - `criar` e `atualizar` suportam `testar_apos` (padrão `true`) e retornam somente a visão sanitizada `json_tela(true)`.

### Fase 2 — Servidores SSH (`orq_servidor_gerenciar`) e `operador_local` (`servico operar`)

- **MCP `orq_servidor_gerenciar`:** `criar`, `atualizar`, `remover`, `sondar_host_key` (leitura direta), `confirmar_chave` e `permissoes` reusando `admin_chat` (padrão S-24 em **Por ti › Envios**, opt-in direto por `roteador.admin_chat_direto`; bloqueia MCP externo, não-admin e rotinas).
- **Chaves SSH:** padrão `gerada_cofre` (gera par Ed25519 no Cofre local do time sem nunca expor a privada). Fontes de importação aceitam `chave_privada`, `chave_privada_cofre` ou `chave_privada_env_arquivo` + `chave_privada_env_chave` (restrito às raízes permitidas).
- **`operador_local` (`servico operar` sobre `<pasta_dados>/operador.sock`, `0600` + `SO_PEERCRED`):**
  - `servidor listar|criar|atualizar|remover|sondar-host-key|confirmar-chave|sondar|permissoes`
  - `proxy listar|criar|atualizar|remover|testar|testar-todos`
  - Segredos nunca são aceitos em `argv` (`--senha`, `--chave-privada`, `--passphrase` recusados); entram por `--senha-stdin`, `--chave-privada-stdin`, `--senha-cofre` ou `--senha-env-arquivo` + `--senha-env-chave`, e `apagar_valor` zera e redige antes da auditoria.

---

## Próximas fases (sobre o mesmo motor `admin_chat`)

### Fase 2B — Proxy WARP (`orq_warp`)
- Adicionar `orq_warp` (`estado`, `configurar`, `iniciar`, `parar`, `reiniciar`, `testar`) reaproveitando `admin_chat::despachar_mutacao_admin` com `dominio = "warp"`.

### Fase 3 — Conectores e Cofres/Chaves
- Expandir `orq_conectores` com `criar`, `atualizar`, `remover`, `permissoes`.
- Criar `orq_cofres` (`listar_cofres`, `listar_chaves_nomes`, `criar_chave`, `rotacionar_chave`, `remover_chave`) — **nunca** devolvendo o valor decifrado ao agente.

### Fase 4 — Equipe, Áreas, Configurações, Apps e Plugins
- `orq_equipe` (convidar, alterar papel/escopo, suspender).
- `orq_areas` (criar, arquivar, membros).
- `orq_config` (`roteador`, `empresa`, `avisos` — com exclusões explícitas para Nível 3 / passkey / 2FA).
- `orq_apps` e `orq_plugins` (publicar, pausar, atualizar escopo).
