# Registro de mudanças

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o projeto adota [Versionamento Semântico](https://semver.org/lang/pt-BR/) a partir da primeira tag `1.0`.

Os pacotes estão na série `0.1.0` em operação contínua a partir do código-fonte (a API `/api/v1` e o contrato motor ↔ servidor podem evoluir até a `1.0`).

## [0.1.0-dev] — Em operação contínua

### Adicionado e evoluído recentemente

- **Servidores SSH conectados (`crates/servidores`, `servidores_rotas.rs`):** até 256 servidores por instalação, transportes `direto`, `proxy_jump` (até 2 saltos com criptografia fim a fim, sem `ForwardAgent`) e `cloudflared_access`, pinning de host key `SHA256:` antes de `ssh-userauth`, chaves Ed25519 no Cofre HKDF v2, pool multiplexado `russh`, telemetria completa (RTT, carga, CPU, memória, disco), terminal web SSE, SFTP confinado, tarefas longas desanexadas (`flock`), túneis locais (`uds` `0600` + `SO_PEERCRED` e `tcp_loopback`) e 7 ferramentas MCP (`orq_servidores_listar`, `orq_servidor_sondar/executar/tarefa/arquivos/tunel/gerenciar`).
- **Múltiplos nós conectados, PC desktop como núcleo pesado e distribuição (`src/`, `docs/distribuicao-entre-nos.md`, `docs/no-windows-processador.md`):** pareamento via código ou `corppane-convite:` com chave e `raiz_tls` do servidor fixados, distribuição automática de sessões entre VPS e PCs (`[distribuicao] ligada = true`), renomeação de nós (`PATCH /api/v1/nos/{no}` e `servico operar no renomear`) e nó processador Linux em PC Windows via Docker Desktop/WSL2 + ponte desktop (`deploy/no-windows/`).
- **Failover automático entre contas, modelos e motores (`agentes_limites.rs`, `reserva_modelos.rs`):** troca automática ao atingir cota ou limite de modelo (incluindo troca cross-motor), preservando título herdado, trocando a aba ao vivo no portal e recuperando `armazenamento.redb` corrompido no boot do `motor`.
- **Pools de proxies conectados (`proxies_rotas.rs`, migração `112`):** suporte a múltiplos proxies `socks5h`, `socks5`, `http`, `https` (TLS via `rustls`) e Cloudflare WARP local, senhas cifradas no Cofre v2, sondas automáticas/manuais de IP de saída e latência, seleção por país/região ou padrão, permissão `permitir_agentes`, túneis HTTP loopback efêmeros (`127.0.0.1:0`), guarda Anti-SSRF R12 e ferramenta MCP `orq_proxies` (11 ações).
- **Controle administrativo via chat, Por ti e operador local (`admin_chat`, `operador_local.rs`):** fila S-24 genérica (`admin_chat_pedidos`) em **Por ti › Envios** com opt-in `roteador.admin_chat_direto`, botão **Abrir chat** nos cartões de **Por ti**, gestão pelo chat de proxies (`orq_proxies`) e servidores SSH (`orq_servidor_gerenciar`), e CLI local `servico operar` sobre `<pasta_dados>/operador.sock` (`0600` + `SO_PEERCRED`) para `servidor`, `proxy`, `no`, `cofre`, `mcp-token`, `rotina`, `scripts`, `conta`, `app` e `publicado`.
- **Extensão Chrome `v0.5.1` + Muse AI (`extensao/`, `docs/extensao-muse.md`, `docs/extensao-citar-html.md`):** Side Panel embutido, pareamento criptográfico Ed25519 1-clique, citação estruturada de trecho/elemento/link/print em pilha, envio direto na Caixa com prints reais, modo `acesso_total`, ponte de abas (`orq_chrome`) e integração unificada Meta Muse AI (`orq_muse`).
- **Rede, borda e segurança operacional (`docs/rede-e-borda.md`, `crates/ajudante`):** integração com Cloudflare Tunnel, Access (Zero Trust / Service Token), WAF, Turnstile, firewall e ajudante privilegiado de lista fechada (`nucleo-ajudante`).
- **Cofre HKDF v2, cofres externos e MCP em modo código (`crates/codemode`, `crates/conectores`, `docs/cofre-e-modo-codigo.md`):** cofre local AES-256-GCM + HKDF-SHA256 com rotação de chave-mestra, conectores para cofres externos (Proton Pass, 1Password, LastPass, Bitwarden), conectores MCP Streamable HTTP com sandbox QuickJS/TS e contaminação (taint), e MCP externo autenticado (`/mcp`) com escopos (`leitura`, `conhecimento`, `execucao`) e `orq_muse`.
- **Conhecimento, sincronização em nuvem e GPU (`crates/wiki`, `crates/nuvem-arquivos`, `crates/colab`):** Drive versionado por área, Wiki com busca FTS5, sincronização e streaming por faixa com Cloudflare R2, Google Drive e GitHub, e execução em Google Colab (`orq_colab`).
- **Biblioteca pública de Apps e Plugins (`catalogo/biblioteca.json`, `docs/biblioteca-apps-plugins.md`):** separação arquitetural entre apps isolados e plugins de núcleo com revisão obrigatória por IA antes da instalação, além de hospedagem de apps por caminho (`docs/hospedagem-por-caminho-apps.md`).
- **Motor, servidor base e portal web/PWA:** sessões pelo Agent Client Protocol (`dados/agentes.toml`), política local do dono da máquina, contrato versão 1 (`docs/contrato.md`), API `/api/v1`, portal web/PWA embutido sem etapa de build (com busca na Caixa e visualizador de código) e banco SQLite (`nucleo.db`, `eventos.db`, `busca.db`).
- **Cascas nativas de desktop e celular:** base Tauri 2 (`desktop/`) e Capacitor 8 (`mobile/`) com contratos de isolamento, ponte `window.orquestradorNativo` e pipelines de CI.
- **Governança e higiene de repositório:** licença Sustainable Use License 1.0, titular Nerd Software House LTDA (`LICENSE`, `NOTICE`, `TRADEMARKS.md`), acordo de contribuição (`CLA.md`), `ONBOARDING-IA.md`, `SECURITY.md`, integração contínua (`.github/workflows/ci.yml`), `scripts/gate-p10.mjs` e `scripts/conferir-publicacao.mjs`.

### Roadmap (em aberto)

- Binários pré-compilados de release, instaladores empacotados e atualização automática ponta a ponta.
- Empacotamento final dos apps nativos de desktop (Tauri 2) e celular (Capacitor 8) — hoje o uso completo em desktop e celular funciona pelo portal web/PWA.
- Transporte `no_ponte` em servidores SSH (`EP13-02`, hoje responde `501`).
- Porte nativo do `motor` para Windows e macOS sem Docker (hoje o nó Windows roda via Docker Desktop/WSL2).
- Imposição de teto de memória e processos por sessão via cgroup v2 no `motor`.
