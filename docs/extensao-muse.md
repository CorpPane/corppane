# Extensão CorpPane — Muse AI e Pareamento Criptográfico (v0.4.4+)

## Pareamento criptográfico (link/chave assinada)

Em vez de depender apenas de um código curto de 9 dígitos (`CHR-XXXX-XXXX`), a extensão v0.4.4+ aceita um **link ou chave de conexão assinada com Ed25519**:

- **Chave compacta:** `corppane-chrome:1.<payload_b64url>.<sig_b64url>`
- **Link direto (fragmento URL):** `https://<servidor>/#corppane-chrome:1.<payload_b64url>.<sig_b64url>`
- **Segredo de uso único:** `CPC-<43 caracteres base64url>` (256 bits CSPRNG; `CHR-XXXX-XXXX` segue aceito por compatibilidade no modo manual).
- **Verificação mútua no pareamento:**
  1. A extensão verifica a assinatura Ed25519 do convite (`corppane-chrome-convite\0v1\0` + `payload_b64url`), expiração, origem do link e HTTPS (exceto `localhost` / `127.0.0.1`) antes de chamar o servidor.
  2. No `POST /api/extensao-chrome/parear`, a extensão envia `nonce_extensao` e valida `prova_servidor` assinada pelo mesmo servidor (`corppane-chrome-parear\0v1\0` + `codigo` + `\0` + `nonce_extensao` + `\0` + `token`) antes de persistir o token da sessão.

## Integração Meta Muse AI (`https://muse.ai/*`)

A integração com o Meta Muse AI roda dentro da mesma extensão CorpPane com dois content scripts restritos a `https://muse.ai/*`:

- **`content-muse-main.js`** (`world: "MAIN"`, `run_at: "document_start"`): bridge somente para `muse.ai` que inspeciona estado, mensagens, cota e aprovações diretamente na árvore da página e responde ao mundo isolado por eventos privados.
- **`content-muse.js`** (`world: "ISOLATED"`, `run_at: "document_idle"`): motor em segundo plano que aplica auto-aprovação apenas quando habilitada por opt-in (`muse_auto_aprovar`), expande blocos colapsados de *Análise pendente* (`muse_expandir_pendentes`), publica o cache de cota e registra o log diário de aprovações em `chrome.storage.local`.

### Operações da ferramenta `chrome` (`acao: "muse"`)

- **Leitura:**
  - `estado`: aba ativa do Muse, login necessário (`precisa_login`), fila de aprovações pendentes, modo de política, `auto_aprovar_ativo`, cota e contador diário (`aprovacoes_hoje`).
  - `ler_mensagens`: histórico da conversa atual, `conversa_ativa`, `mensagens_total` e `ultima_mensagem_resumo`.
  - `esperar`: aguarda resposta concluir até `timeout_ms` (até 180s).
  - `cota`: lê uso e renovação de cota no painel do Muse.
- **Escrita:**
  - `nova_conversa`: abre nova conversa.
  - `enviar`: envia `prompt` (e cria nova conversa se `nova_conversa: true`).
  - `parar`: interrompe geração em andamento.
  - `aprovar`: aprova a solicitação pendente conforme política e categoria (`decisao`, `politica`, `sempre_permitir`).
  - `aprovar_todos`: percorre até `limite` (1..20) solicitações pendentes, expandindo *Análise pendente* quando habilitado e respeitando a política ativa.

### Segurança e contaminação

- Políticas disponíveis: `perguntar` (padrão), `somente_leitura` e `tudo_exceto_pagamento`.
- Ações financeiras (`pagamento`, `checkout`, `PIX`, `cartão`, exclusão de conta ou remoção de cobrança) são **sempre bloqueadas** (`bloqueado_pagamento`) para aprovação automática ou de agentes.
- Os presets `@muse` (`nucleo-equipe`) e a trava de contaminação do `codemode` distinguem operações de leitura e de escrita, exigindo aprovação do humano para ações mutáveis conforme a configuração da sessão.
