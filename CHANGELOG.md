# Registro de mudanças

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o projeto pretende seguir [Versionamento Semântico](https://semver.org/lang/pt-BR/) a partir da primeira versão publicada.

Ainda não há versão publicada. Todos os pacotes estão em `0.1.0` e a API `/api/v1` e o contrato motor ↔ servidor podem mudar sem aviso.

## [Não publicado]

### Adicionado

- **Servidores SSH conectados (`crates/servidores`, `servidores_rotas.rs`):** até 256 servidores por instalação, transportes `direto`, `proxy_jump` (até 2 saltos com criptografia fim a fim, sem `ForwardAgent`) e `cloudflared_access`, pinning de host key `SHA256:` antes de `ssh-userauth`, chaves Ed25519 no Cofre HKDF v2, pool multiplexado `russh`, telemetria completa (RTT, carga, CPU, memória, disco), terminal web SSE, SFTP confinado, tarefas longas desanexadas (`flock`), túneis locais (`uds` `0600` + `SO_PEERCRED` e `tcp_loopback`) e 7 ferramentas MCP (`orq_servidores_listar`, `orq_servidor_sondar/executar/tarefa/arquivos/tunel/gerenciar`).
- **Múltiplos nós conectados e distribuição de carga (`src/`, `docs/distribuicao-entre-nos.md`, `docs/no-windows-processador.md`):** pareamento via código ou `corppane-convite:` com chave do servidor fixada, distribuição automática de sessões entre vários nós (`[distribuicao] ligada = true`), renomeação de nós (`PATCH /api/v1/nos/{no}` e `servico operar no renomear`) e nó processador Linux em PC Windows via Docker Desktop/WSL2 + ponte desktop (`deploy/no-windows/`).
- **Pools de proxies conectados (`proxies_rotas.rs`, migração `112`):** suporte a múltiplos proxies `socks5h`, `socks5`, `http`, `https` (TLS via `rustls`) e Cloudflare WARP local, senhas cifradas no Cofre v2, sondas automáticas/manuais de IP de saída e latência, seleção por país/região ou padrão, permissão `permitir_agentes`, túneis HTTP loopback efêmeros (`127.0.0.1:0`), guarda Anti-SSRF R12 e ferramenta MCP `orq_proxies` (11 ações).
- **Controle administrativo via chat e operador local (`admin_chat`, `operador_local.rs`):** fila S-24 genérica (`admin_chat_pedidos`) em **Por ti › Envios** com opt-in `roteador.admin_chat_direto`, gestão pelo chat de proxies (`orq_proxies`) e servidores SSH (`orq_servidor_gerenciar`), e CLI local `servico operar` sobre `<pasta_dados>/operador.sock` (`0600` + `SO_PEERCRED`) para `servidor`, `proxy`, `no`, `cofre`, `mcp-token`, `rotina`, `scripts`, `conta`, `app` e `publicado`.
- **Rede, borda e segurança operacional (`docs/rede-e-borda.md`, `crates/ajudante`):** integração com Cloudflare Tunnel, Access (Zero Trust / Service Token), WAF, Turnstile, firewall e ajudante privilegiado de lista fechada (`nucleo-ajudante`).
- **Cofre HKDF v2, cofres externos e MCP em modo código (`crates/codemode`, `crates/conectores`, `docs/cofre-e-modo-codigo.md`):** cofre local AES-256-GCM + HKDF-SHA256 com rotação de chave-mestra, conectores para cofres externos (Proton Pass, 1Password, LastPass, Bitwarden), conectores MCP Streamable HTTP com sandbox QuickJS/TS e contaminação (taint), e MCP externo autenticado (`/mcp`) com escopos (`leitura`, `conhecimento`, `execucao`) e `orq_muse`.
- **Conhecimento, sincronização em nuvem e GPU (`crates/wiki`, `crates/nuvem-arquivos`, `crates/colab`):** Drive versionado por área, Wiki com busca FTS5, sincronização e streaming por faixa com Cloudflare R2, Google Drive e GitHub, e execução em Google Colab (`orq_colab`).
- **Extensão de navegador Chrome + Muse AI (`extensao/`, `docs/extensao-muse.md`):** Side Panel embutido no servidor, pareamento criptográfico Ed25519 1-clique, ponte de abas (`orq_chrome`) e integração unificada Meta Muse AI (`orq_muse`, v0.4.9).
- **Biblioteca pública de Apps e Plugins (`catalogo/biblioteca.json`, `docs/biblioteca-apps-plugins.md`):** separação arquitetural entre apps isolados e plugins de núcleo com revisão obrigatória por IA antes da instalação, além de hospedagem de apps por caminho (`docs/hospedagem-por-caminho-apps.md`).
- **Motor e servidor base:** sessões pelo Agent Client Protocol (`dados/agentes.toml`), política local do dono da máquina, contrato versão 1 (`docs/contrato.md`), API `/api/v1`, portal web embutido sem build e banco único SQLite (`nucleo.db`, `eventos.db`, `busca.db`).
- **Cascas de desktop e celular:** cascas Tauri 2 (`desktop/`) e Capacitor 8 (`mobile/`), ainda sem aplicativo instalável.
- **Governança e higiene de repositório:** licença Sustainable Use License 1.0, titular Nerd Software House LTDA (`LICENSE`, `NOTICE`, `TRADEMARKS.md`), acordo de contribuição (`CLA.md`), `ONBOARDING-IA.md`, `SECURITY.md`, integração contínua (`.github/workflows/ci.yml`), `scripts/gate-p10.mjs` e `scripts/conferir-publicacao.mjs`.

### Em aberto

- Instaladores empacotados, binários de release publicados e atualização automática ponta a ponta.
- Transporte `no_ponte` em servidores SSH (`EP13-02`, hoje responde `501`).
- Porte nativo do `motor` para Windows e macOS (hoje o nó Windows roda via Docker Desktop/WSL2).
- Aplicativos instaláveis de desktop e celular.
