# Extensão CorpPane — Muse AI e Pareamento Criptográfico (v0.4.5+)

## Pareamento criptográfico (link/chave assinada)

Em vez de depender apenas de um código curto de 9 dígitos (`CHR-XXXX-XXXX`), a extensão aceita um **link ou chave de conexão assinada com Ed25519**:

- **Chave compacta:** `corppane-chrome:1.<payload_b64url>.<sig_b64url>`
- **Link direto (fragmento URL):** `https://<servidor>/#corppane-chrome:1.<payload_b64url>.<sig_b64url>`
- **Segredo de uso único:** `CPC-<43 caracteres base64url>` (256 bits CSPRNG; `CHR-XXXX-XXXX` segue aceito por compatibilidade no modo manual).
- **Verificação mútua no pareamento:**
  1. A extensão verifica assinatura Ed25519 do convite (`corppane-chrome-convite\0v1\0` + `payload_b64url`), expiração, origem do link e HTTPS (exceto `localhost` / `127.0.0.1`) antes de chamar o servidor.
  2. No `POST /api/extensao-chrome/parear`, envia `nonce_extensao` e valida `prova_servidor` assinada pelo mesmo servidor (`corppane-chrome-parear\0v1\0` + `sha256(codigo)` + `\0` + `nonce_extensao` + `\0` + `sha256(token)`) antes de persistir o token da sessão.

## Integração unificada Meta Muse AI (`https://muse.ai/*`)

A própria extensão **CorpPane Chrome (`v0.4.5`)** reúne o controle para agentes e os recursos de uso diário do **Muse AI** numa aba dedicada (**Muse**) no Side Panel, com paleta **Grade Ultramar (padrão)** e suporte opcional à **Old School**:

- **`content-muse-main.js`** (`world: "MAIN"`, `run_at: "document_start"`): bridge somente para `muse.ai` que inspeciona estado, mensagens, cota e aprovações e responde ao mundo isolado por eventos privados.
- **`content-muse.js` + `content-muse.css`** (`world: "ISOLATED"`, `run_at: "document_idle"`):
  - Motor de auto-aprovação opt-in (`muse_auto_aprovar`), drenagem opcional de *Análise pendente* (`muse_expandir_pendentes`) e "Sempre permitir" (`muse_preferir_sempre_permitir`), cache de cota semanal e log diário em `chrome.storage.local` (sem mensagens de aba para o SW).
  - Barra de **pastas coloridas** e atribuição por conversa na lateral do Muse AI (`muse_pastas`), exibição de horários em todos os chats (`muse_mostrar_horarios`) e movimentação da seção **Canais** para o final (`muse_canais_no_final`), com coexistência segura caso o Muse PRO standalone esteja ativo.
  - **Gatilhos `/` e hotkeys** (`muse_gatilhos`): menu flutuante ao digitar `/` no composer (`↑`/`↓`/`Enter`/`Esc`) e atalhos de teclado (`Alt+1`, etc.).
  - **Alertas sonoros suaves** opcionais ao concluir resposta (`muse_som_concluir`) e ao auto-aprovar (`muse_som_aprovar`).
  - Backup JSON compatível com exportação/importação de pastas e gatilhos (inclusive `{ groups, assignments, snippets }`).

### Operações da ferramenta `chrome` (`acao: "muse"`)

- **Leitura:** `estado` (inclui `precisa_login`, `cota`, `auto_aprovar_ativo`, `aprovacoes_hoje`), `ler_mensagens` (com `conversa_ativa`, `mensagens_total`, `ultima_mensagem_resumo`), `esperar`, `cota`.
- **Escrita:** `nova_conversa`, `enviar`, `parar`, `aprovar`, `aprovar_todos`.

### Segurança e contaminação

- Políticas: `perguntar` (padrão), `somente_leitura`, `tudo_exceto_pagamento` e `tudo` (acesso total opt-in).
- No modo `acesso_total` da extensão (ou política `tudo`), chats operam sem pendências de liberação (domínios novos, mensageiros protegidos e cartões/fila *Análise pendente* do Muse AI), mantendo `dominios_bloqueados` explícitos da pessoa e a proteção SSRF.
- Nas demais políticas (`perguntar`, `somente_leitura` e `tudo_exceto_pagamento`), ações financeiras (`pagamento`, `checkout`, `PIX`, `cartão`, exclusão de conta ou remoção de cobrança) seguem bloqueadas (`bloqueado_pagamento`).
- Presets `@muse` (`nucleo-equipe`) e a trava de contaminação do `codemode` separam leitura e escrita.
