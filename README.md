# CorpPane

**Central operacional self-hosted para pessoas e times que conduzem agentes de IA conectados à própria infraestrutura** — vários servidores SSH, múltiplos nós (VPS Linux e PC desktop como núcleo pesado de processamento), pools de proxies, túneis, navegadores, cofres de segredos, nuvem, GPU e MCPs, sob política local, aprovação humana e auditoria em SQLite.

[![Site](https://img.shields.io/badge/site-corppane.com-0f172a)](https://corppane.com/)
[![Demo](https://img.shields.io/badge/demo-demo.corppane.com-2563eb)](https://demo.corppane.com/)
[![Onboarding IA](https://img.shields.io/badge/setup-ONBOARDING--IA.md-059669)](ONBOARDING-IA.md)
[![Rust 1.99.1](https://img.shields.io/badge/rust-1.99.1-b45309)](rust-toolchain.toml)
[![Licença SUL-1.0](https://img.shields.io/badge/licen%C3%A7a-SUL--1.0-475569)](LICENSE)

> **Self-hosted em produção diária (compilado do código-fonte).** O servidor (`servico`), o motor Linux (`motor`), o portal web/PWA (desktop e celular pelo navegador), a extensão Chrome (`v0.5.1`) e o nó processador Windows via Docker/WSL2 rodam hoje em operação real. Compila direto do código-fonte em Rust (`cargo build --release`), sem dependência de serviço externo. Detalhes do que está pronto e do que está no roadmap em [Estado atual e roadmap](#estado-real).

[English summary below](#in-english)

---

## Como funciona na prática

```mermaid
flowchart LR
  subgraph Acesso["Acesso e controle"]
    WEB["Portal Web / PWA (desktop e celular)"]
    EXT["Extensão Chrome v0.5.1 (Side Panel + Muse AI)"]
    MCPX["Clientes MCP externos (/mcp)"]
  end

  subgraph Nucleo["Servidor CorpPane (servico)"]
    API["API /api/v1 · SSE · MCP"]
    DB["SQLite (nucleo.db · eventos.db · busca.db)"]
    VAULT["Cofre HKDF v2 · Aprovações S-24"]
  end

  subgraph Malha["Infraestrutura conectada"]
    VPS["Nós Linux (VPS 24/7)"]
    PC["PC Desktop (Docker/WSL2 · carga pesada)"]
    SSH["Servidores SSH (até 256 · Direto / Bastion / Cloudflared)"]
    PROXY["Pools de Proxies (SOCKS5 / HTTP / HTTPS / WARP)"]
    CLOUD["Nuvem & GPU (R2 · Google Drive · GitHub · Colab)"]
  end

  WEB --> API
  EXT --> API
  MCPX --> API
  API --- DB
  API --- VAULT
  API <-->|"WebSocket TLS 1.3"| VPS
  API <-->|"WebSocket TLS 1.3"| PC
  API --> SSH
  API --> PROXY
  API --> CLOUD
```

Em vez de prender cada agente a um único terminal local ou espalhar credenciais em vários servidores, o CorpPane centraliza a operação em um servidor Rust único com banco SQLite, política local por máquina (`politica.toml`) e fila de aprovação humana (**Por ti**).

---

## Comece rápido

| Objetivo | Caminho |
|---|---|
| **Testar agora no navegador** (sem instalar nada) | Abra [demo.corppane.com](https://demo.corppane.com/) |
| **Instalar guiado por IA** (recomendado) | Envie [`ONBOARDING-IA.md`](ONBOARDING-IA.md) para sua IA de código — ela conduz a entrevista de topologia e sobe passo a passo |
| **Rodar pilha local offline** (sem internet, agente simulado) | `cargo build --release && scripts/pilha-local.sh` |
| **Subir VPS leve 24/7 + PC desktop para tarefas pesadas** | Suba o `servico` na VPS ([`docs/servico.md`](docs/servico.md)) e conecte seu PC Windows como nó processador ([`docs/no-windows-processador.md`](docs/no-windows-processador.md)) |

### Topologia recomendada: VPS leve + PC desktop como núcleo pesado

Você não precisa pagar por uma VPS cara para rodar builds grandes, suítes de teste, edição de mídia ou dezenas de sessões simultâneas:

- **VPS enxuta (24/7):** mantém o servidor `servico`, o portal web/PWA, as rotinas agendadas, o banco SQLite, os servidores SSH e os pools de proxies sempre online.
- **PC desktop (núcleo pesado):** conecta como nó `motor` adicional via Docker Desktop/WSL2 (`deploy/no-windows/iniciar-no-processador.ps1`), sem abrir portas locais. Com `[distribuicao] ligada = true`, o CorpPane distribui automaticamente sessões e carga pesada entre a VPS e os PCs conectados ([`docs/distribuicao-entre-nos.md`](docs/distribuicao-entre-nos.md)).

---

## Infraestrutura conectada e recursos principais

Detalhes técnicos da malha em [`docs/servidores-nos-e-proxies.md`](docs/servidores-nos-e-proxies.md):

- **Vários servidores SSH conectados (`crates/servidores`, até 256 por instalação):** conexão `direto`, **ProxyJump / Bastion** (até 2 saltos com criptografia fim a fim, sem `ForwardAgent`) e **Cloudflare Access (`cloudflared_access`)** com binário pinado. Inclui pinning de host key `SHA256:` antes de `ssh-userauth`, chaves Ed25519 geradas no Cofre HKDF, pool multiplexado `russh`, telemetria (RTT, carga, CPU, memória, disco), terminal web SSE, SFTP confinado, tarefas longas desanexadas (`flock`), túneis locais (`uds` `0600` + `SO_PEERCRED` e `tcp_loopback` com TTL) e 7 ferramentas MCP (`orq_servidores_listar`, `orq_servidor_sondar/executar/tarefa/arquivos/tunel/gerenciar`).
- **Múltiplos nós conectados e distribuição de carga (`src/`, `docs/distribuicao-entre-nos.md`):** conecte várias VPS Linux e PCs Windows/WSL2 ([`docs/no-windows-processador.md`](docs/no-windows-processador.md)). Cada nó conecta por WebSocket sobre TLS 1.3 sem abrir portas locais, impõe a própria `politica.toml` (pastas, agentes e modos permitidos) e participa da distribuição automática de sessões.
- **Orquestração multi-agente com failover automático (`dados/agentes.toml`, `docs/agentes.md`):** conduz múltiplos agentes via [Agent Client Protocol](https://agentclientprotocol.com) (Claude, OpenCode, Codex, Gemini, Grok, Antigravity, DeepSeek e outros), com controle de cotas, fila de contas, failover automático entre contas/modelos/motores ao atingir limite e sessão persistente com adoção pós-reinício (`docs/anfitriao.md`).
- **Pools de proxies conectados e saída por região (`crates/servico/src/proxies_rotas.rs`):** gerencie múltiplos proxies **`socks5h`**, **`socks5`**, **`http`**, **`https`** (TLS via `rustls`) e **Cloudflare WARP** local. Senhas cifradas no Cofre v2 (nunca expostas aos agentes), sondas automáticas e manuais de IP de saída e latência, seleção por país/região ou padrão, permissão explícita (`permitir_agentes`), túneis HTTP loopback efêmeros (`127.0.0.1:0` com TTL), guarda Anti-SSRF R12 e ferramenta MCP `orq_proxies`.
- **Rede, borda e segurança operacional (`docs/rede-e-borda.md`):** integração com Cloudflare Tunnel, Cloudflare Access (Zero Trust / Service Token), WAF, Turnstile e firewall pelo ajudante privilegiado de lista fechada (`nucleo-ajudante`).
- **Navegadores, nuvem e GPUs:** extensão Chrome **v0.5.1** com Side Panel, pareamento Ed25519, citação estruturada de elementos/trechos HTML, envio direto na Caixa, modo `acesso_total` e integração **Muse AI** (`extensao/`, [`docs/extensao-muse.md`](docs/extensao-muse.md)); sincronização e streaming por faixa com **Cloudflare R2**, **Google Drive** e **GitHub** (`crates/nuvem-arquivos`, [`docs/sincronizacao-nuvem.md`](docs/sincronizacao-nuvem.md)); e execução em **Google Colab** (`crates/colab`, `orq_colab`).
- **Cofre, MCP em modo código e controle pelo chat:** Cofre local AES-256-GCM + HKDF-SHA256 com suporte a cofres externos (**Proton Pass**, **1Password**, **LastPass**, **Bitwarden**), conectores MCP Streamable HTTP com sandbox QuickJS/TS (`crates/codemode`), MCP externo autenticado (`/mcp`) para clientes como Claude Desktop, Codex, Cursor, Windsurf e OpenCode, e controle administrativo via chat/Caixa com aprovação S-24 em **Por ti** ou CLI local `servico operar` (`docs/controle-admin-chat-roadmap.md`).
- **Conhecimento, agenda e biblioteca de apps:** Drive versionado por área, Wiki com busca FTS5 (`crates/wiki`), agenda de rotinas e scripts com webhooks e gatilhos (`crates/agenda`), além de Biblioteca de Apps isolados e Plugins de núcleo com revisão obrigatória por IA (`docs/biblioteca-apps-plugins.md`).

---

## Componentes do repositório

| Componente | Onde | O que faz |
|---|---|---|
| **Motor (nó)** | `src/`, `crates/motor-*` | Roda em cada máquina conectada (VPS Linux ou PC Windows via Docker/WSL2). Abre sessões de agentes via ACP, aplica a `politica.toml` local do dono da máquina e conversa com o servidor sobre WebSocket TLS 1.3 sem escutar porta local. |
| **Servidor** | `crates/servico` | Recebe múltiplos nós pareados, gerencia servidores SSH e pools de proxies, serve a API `/api/v1`, o MCP (`/api/orq/mcp` e `/mcp`), o portal web/PWA embutido e o operador local (`operador.sock`). Guarda estado, eventos e busca em SQLite (`nucleo.db`, `eventos.db`, `busca.db`). |
| **Domínio** | `crates/fundacao`, `equipe`, `agenda`, `conectores`, `arquivos-eventos`, `wiki`, `regras`, `subir`, `navegadores`, `mcp`, `codemode`, `servidores`, `nuvem-arquivos`, `colab`, `shell-rapido`, `modelos-area`, `clientes-nativos`, `segredo`, `nucleo-redesenho` | Regras de negócio separadas do transporte: pessoas e permissões, agenda/webhooks, conectores e cofres, Drive, Wiki FTS5, publicação de apps, navegadores, ferramentas MCP, sandbox modo código, servidores SSH, sincronização em nuvem, Colab e clientes nativos. |
| **Ajudante** | `crates/ajudante`, `crates/ajudante-fio` | Processo à parte com privilégio mínimo e lista fechada de operações de sistema/borda que o servidor não deve fazer sozinho. |
| **Portal web / PWA** | `crates/servico/web` | Interface em HTML, CSS e JavaScript puros, sem etapa de build, embutida no executável do servidor com CSP estrita e instalável como PWA no desktop e no celular. |
| **Extensão de navegador** | `extensao/` | Extensão Chrome `v0.5.1` com Side Panel, pareamento Ed25519, citação de elementos/prints, envio direto na Caixa, ponte de abas e aba **Muse AI**. |
| **Desktop e nó Windows** | `desktop/`, `deploy/no-windows/` | Nó processador Windows via Docker Desktop/WSL2 + conector desktop (`deploy/no-windows/`) prontos para uso; casca nativa Tauri 2 em `desktop/` em evolução. |
| **Celular** | `mobile/` | Casca nativa Capacitor 8 para Android e iOS em evolução (hoje o acesso móvel completo roda pelo portal web/PWA). |

Peças de teste e simulação: `crates/agente-falso` (agente roteirizado), `crates/falha-disco` (simula disco cheio), `tests/banco` (servidor e servidor de ferramentas falsos), `portal-testes/servidor-simulado`.

*Nota sobre nomes internos:* o produto se chama **CorpPane**; alguns componentes, rotas e identificadores internos ainda usam nomes de trabalho históricos (`motor`, `servico`, `nucleo-*`, `orq_*`) mantidos para compatibilidade.

---

<a id="estado-real"></a>
## Estado atual e roadmap

| Área | Status hoje | Observações |
|---|---|---|
| **Servidor (`servico`) + Portal Web/PWA** | Pronto · uso diário | Compila do fonte em Linux x86_64; banco SQLite, API `/api/v1` validada por esquema (`docs/api-v1.schema.json`), portal responsivo/PWA para desktop e celular |
| **Motor Linux (`motor`) + Multi-nó** | Pronto · uso diário | Pareamento TLS 1.3 (`corppane-convite:` com `raiz_tls` pinada), distribuição entre nós, sessões persistentes, failover automático |
| **PC Windows como nó processador** | Pronto · uso diário | Via Docker Desktop + WSL2 (`deploy/no-windows/iniciar-no-processador.ps1`) + ponte desktop (`no-conector.mjs`) |
| **Servidores SSH, Proxies, Cofres, MCP, Nuvem, Colab** | Pronto · uso diário | Coberto por testes automatizados; transporte SSH `no_ponte` reservado para `EP13-02` (use `direto`, `proxy_jump` ou `cloudflared_access`) |
| **Extensão Chrome (`v0.5.1`)** | Pronto · uso diário | Carrega descompactada (`extensao/`); Side Panel, citação HTML, Caixa direta, `acesso_total` e Muse AI |
| **Binários pré-compilados e instaladores** | Roadmap | Hoje a instalação compila do código-fonte (`cargo build --release`) ou segue `ONBOARDING-IA.md`; releases binários e auto-update ponta a ponta estão em evolução |
| **Apps nativos empacotados (Desktop Tauri 2 / Mobile Capacitor 8)** | Roadmap | Cascas, pontes de segurança e pipelines de CI existem em `desktop/` e `mobile/`; hoje use o portal web/PWA no desktop e celular |
| **Motor nativo Windows/macOS (sem Docker) e cgroup por sessão** | Roadmap | `docs/windows.md` lista o porte nativo do `motor`; teto de memória/processos por sessão em cgroup v2 segue no roadmap |
| **Estabilidade de API/contrato (`0.1.0`)** | Pré-`1.0` | A API `/api/v1` e o contrato motor ↔ servidor podem evoluir até a primeira tag `1.0` |

*Nota sobre testes com agentes reais:* os testes automatizados da CI rodam 100% offline com `agente-falso`; testes contra provedores reais (`tests/real.rs`) são manuais porque consomem cota/crédito da conta de quem executa.

---

## Compilar, testar e rodar

### Requisitos

- **Linux x86_64** com `systemd` e `cgroup v2` (para o `servico` e o `motor` nativo; no Windows, use Docker Desktop + WSL2 conforme [`docs/no-windows-processador.md`](docs/no-windows-processador.md));
- **Rust 1.99.1**, fixado em `rust-toolchain.toml` (`rustup` instala automaticamente);
- **Node.js 22+**, para scripts, validação de esquema e testes de tela;
- `openssl`, `curl` e `jq` no `PATH`;
- ~8 GB de RAM livre para compilar o workspace inteiro (em máquina menor, use `CARGO_BUILD_JOBS=2` e compile/teste um crate por vez com `-p <crate>`).

### Compilar

```bash
cargo build --release
```

Executáveis gerados em `target/release/`: `servico`, `motor`, `nucleo-ajudante`, `nucleo-navegador`, `motor-agente-falso`.

### Rodar pilha local offline

Sobe servidor, portal web, um nó `motor` pareado e o agente simulado sem internet nem chave de API:

```bash
cargo build --release
scripts/pilha-local.sh
```

O script imprime uma linha JSON com o endereço do portal e as credenciais temporárias de teste e fica ativo até `Ctrl+C` (`scripts/pilha-local.sh --help` lista as opções).

### Testar e validar

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p <crate> --locked                 # um crate por vez; lista em Cargo.toml
node --test portal-testes/*.test.mjs           # telas, sem navegador
node --test desktop-testes/*.test.mjs mobile-testes/*.test.mjs extensao-testes/*.test.mjs scripts/*.test.mjs
node scripts/gate-p10.mjs                      # higiene, licenças e proveniência
node scripts/validar-esquema-api-v1.mjs        # esquema da API contra as rotas do código
node scripts/conferir-publicacao.mjs           # zero segredo, caminho local ou dado interno
```

---

## Documentação completa

### Início, infraestrutura e operação

| Arquivo | Assunto |
|---|---|
| [`ONBOARDING-IA.md`](ONBOARDING-IA.md) | **Onboarding guiado por IA** — entregue este repositório a uma IA para instalar e conectar tudo passo a passo (local, VPS, PC desktop como nó pesado, servidores SSH, proxies, Cloudflare Tunnel/Access, cofres, MCP e Biblioteca) |
| [`docs/servidores-nos-e-proxies.md`](docs/servidores-nos-e-proxies.md) | **Servidores SSH, múltiplos nós, proxies e túneis** — arquitetura, transportes, telemetria, SFTP, egress por região, ferramentas MCP e CLI |
| [`docs/no-windows-processador.md`](docs/no-windows-processador.md) | **PC Windows como nó processador** (`motor` via Docker Desktop / WSL2) + ponte desktop para tarefas pesadas |
| [`docs/distribuicao-entre-nos.md`](docs/distribuicao-entre-nos.md) | Distribuição automática de sessões e carga entre VPS e PCs conectados |
| [`docs/instalar.md`](docs/instalar.md) | Instalar e parear o `motor` em um nó Linux |
| [`docs/servico.md`](docs/servico.md) | O servidor (`servico`), `servico.toml`, SQLite, autenticação, SSE, operadores e publicados |
| [`docs/rede-e-borda.md`](docs/rede-e-borda.md) | Rede, firewall, Cloudflare Tunnel/Access, WAF, Turnstile e proxy WARP |
| [`docs/controle-admin-chat-roadmap.md`](docs/controle-admin-chat-roadmap.md) | Controle administrativo pelo chat (fila S-24 em **Por ti**, `orq_proxies`, `orq_servidor_gerenciar`) e CLI `servico operar` |
| [`docs/multi-instalacao.md`](docs/multi-instalacao.md) | Multi-instalação, convites de pareamento e promoção de mestre |

### Agentes, cofres, nuvem, extensão e apps

| Arquivo | Assunto |
|---|---|
| [`docs/agentes.md`](docs/agentes.md) | Agentes suportados pela tabela `dados/agentes.toml` (ACP, modos, cotas, failover) |
| [`docs/anfitriao.md`](docs/anfitriao.md) | Sessão persistente, adoção pós-reinício e hibernação |
| [`docs/cofre-e-modo-codigo.md`](docs/cofre-e-modo-codigo.md) | Cofre de segredos (HKDF v2 / cofres externos) e conectores MCP em modo código (QuickJS/TS) |
| [`docs/contas-compartilhadas.md`](docs/contas-compartilhadas.md) | Contas de IA compartilhadas, limites e concessões |
| [`docs/sincronizacao-nuvem.md`](docs/sincronizacao-nuvem.md) | Sincronização, offload e streaming por faixa com Cloudflare R2, Google Drive e GitHub |
| [`docs/extensao-muse.md`](docs/extensao-muse.md) | Extensão Chrome: pareamento criptográfico Ed25519 e integração Meta Muse AI |
| [`docs/extensao-citar-html.md`](docs/extensao-citar-html.md) | Citação estruturada de elementos HTML pela extensão do navegador |
| [`docs/biblioteca-apps-plugins.md`](docs/biblioteca-apps-plugins.md) | Biblioteca pública (`catalogo/biblioteca.json`): Apps isolados vs Plugins de núcleo com revisão por IA |
| [`docs/hospedagem-por-caminho-apps.md`](docs/hospedagem-por-caminho-apps.md) | Hospedagem de apps por caminho (`/app/`) e contrato de identidade |
| [`docs/integracoes-hermes-openclaw-n8n-paperclip.md`](docs/integracoes-hermes-openclaw-n8n-paperclip.md) | Integrações ACP/MCP/Webhooks com Hermes Agent, OpenClaw, n8n e Paperclip |
| [`docs/shell-rapido-usuario-por-area.md`](docs/shell-rapido-usuario-por-area.md) | Isolamento de usuário por área no shell rápido |

### Contratos, desenvolvimento, clientes e governança

| Arquivo | Assunto |
|---|---|
| [`docs/contrato.md`](docs/contrato.md), [`docs/contrato.schema.json`](docs/contrato.schema.json) | Contrato motor ↔ servidor, versão 1 |
| [`docs/api-v1.schema.json`](docs/api-v1.schema.json) | Esquema da API `/api/v1` (gerado por `scripts/esquema-api-v1.mjs`) |
| [`docs/desenvolvimento.md`](docs/desenvolvimento.md) | Clone limpo: requisitos, memória e grupos de teste |
| [`docs/windows.md`](docs/windows.md), [`docs/windows-prova-n5.md`](docs/windows-prova-n5.md) | Porte nativo do motor no Windows e roteiro de provas |
| [`desktop/README.md`](desktop/README.md), [`mobile/README.md`](mobile/README.md) | Cascas nativas de desktop (Tauri 2) e celular (Capacitor 8) |
| [`CHANGELOG.md`](CHANGELOG.md) | Registro de mudanças |
| [`PROVENANCE.md`](PROVENANCE.md) | Origem de cada módulo e fontes consultadas |
| [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) | Dependências e licenças |
| [`SECURITY.md`](SECURITY.md) | Como relatar uma falha de segurança |
| [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CLA.md`](CLA.md) | Como contribuir e acordo de contribuição |

---

## Licença

**Código-fonte disponível (source-available), não código aberto.** O CorpPane é licenciado sob a [Sustainable Use License 1.0](LICENSE). Pessoas e empresas podem usar e modificar de graça para os fins internos do próprio negócio, ou para uso pessoal e não comercial, rodando na própria infraestrutura. Vender, revender, sublicenciar ou oferecer o CorpPane a terceiros como produto ou serviço hospedado depende de licença comercial do titular. O que é gratuito e o que o titular oferece à parte (subida automática, hospedagem em nuvem, licença de revenda) está em [`COMMERCIAL.md`](COMMERCIAL.md).

- Titular: **Nerd Software House LTDA** (CNPJ 70.069.666/0001-81). Avisos obrigatórios em [`NOTICE`](NOTICE).
- O nome e o logotipo CorpPane não são licenciados junto com o código: [`TRADEMARKS.md`](TRADEMARKS.md).
- Contribuições são aceitas sob o acordo de [`CLA.md`](CLA.md); o fluxo está em [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Dependências possuem licenças próprias listadas em [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

Nomes de produtos e empresas de terceiros citados neste repositório pertencem aos seus respectivos titulares e aparecem apenas para indicar compatibilidade. O CorpPane não é afiliado a eles nem endossado por eles.

---

<a id="in-english"></a>
## In English

**CorpPane** ([corppane.com](https://corppane.com/) · [demo.corppane.com](https://demo.corppane.com/)) is a **self-hosted operational control plane for teams and solo builders running AI coding agents across their own infrastructure** — audited in SQLite and enforced by per-machine local policies.

### Connected Infrastructure & Core Capabilities

- **Multiple SSH servers (`crates/servidores`, up to 256 per instance):** direct, `ProxyJump` bastions (up to 2 hops, end-to-end encrypted, no `ForwardAgent`), and pinned `cloudflared_access`, with `SHA256:` host-key pinning, HKDF-vault Ed25519 keys, multiplexed `russh` pools, telemetry, SSE web terminals, confined SFTP, detached long-running tasks (`flock`), local UDS/TCP tunnels, and 7 MCP tools.
- **Multiple execution nodes & load distribution (`src/`, `docs/distribuicao-entre-nos.md`):** pair a lightweight 24/7 Linux VPS with **Windows desktop PCs as heavy compute nodes** via Docker Desktop/WSL2 (`deploy/no-windows/iniciar-no-processador.ps1`), plus extra Linux VPS/workstations. Each node connects outbound over TLS 1.3 WebSockets with zero open local ports and enforces its own `politica.toml`.
- **Multi-agent orchestration & automatic failover (`dados/agentes.toml`):** runs Claude, OpenCode, Codex, Gemini, Grok, Antigravity, DeepSeek and more over ACP, with quota tracking, automatic account/model/engine failover, and persistent sessions across restarts.
- **Proxy pools & regional egress (`proxies_rotas.rs`):** manage `socks5h`, `socks5`, `http`, `https` (TLS via `rustls`), and local Cloudflare WARP proxies with vault-encrypted credentials, exit-IP/latency probes, ephemeral loopback tunnels (`127.0.0.1:0`), Anti-SSRF R12 guards, and `orq_proxies` MCP tooling.
- **Browser, vaults, cloud & GPU:** Chrome extension `v0.5.1` (Side Panel, Ed25519 pairing, HTML element citation, Muse AI), HKDF v2 local vault + external vaults (Proton Pass, 1Password, LastPass, Bitwarden), code-mode MCP sandbox (QuickJS/TS), external `/mcp` endpoint, Cloudflare R2 / Google Drive / GitHub sync, Google Colab execution, Drive/Wiki FTS5/Agenda, and AI-reviewed App/Plugin Library.

### Quick Start & Current Scope

- **Try it online:** [demo.corppane.com](https://demo.corppane.com/)
- **AI-guided setup:** hand [`ONBOARDING-IA.md`](ONBOARDING-IA.md) to your AI coding assistant for step-by-step installation.
- **Build & run locally offline (Linux x86_64, Rust 1.99.1 pinned, Node.js 22+):**
  ```bash
  cargo build --release
  scripts/pilha-local.sh
  ```
- **Current scope:** The server (`servico`), Linux node engine (`motor`), embedded Web/PWA portal (usable on desktop & mobile browsers), Chrome extension (`v0.5.1`), and Windows Docker/WSL2 compute node are used daily in production (built from source). Prebuilt release binaries/installers, packaged native Tauri 2 / Capacitor 8 apps, native non-Docker Windows/macOS `motor`, and `1.0` API freeze are on the roadmap. Code, comments, and detailed guides are written in Portuguese.

### License

**Source-available, not open source:** licensed under the [Sustainable Use License 1.0](LICENSE) (see `NOTICE` and `COMMERCIAL.md`). Individuals and companies may use and modify CorpPane for free for their own internal business purposes or personal non-commercial use on their own infrastructure. Selling, reselling, sublicensing, or offering CorpPane to third parties as a product or hosted service requires a commercial license from **Nerd Software House LTDA** (`corppane@nerdofertas.com`). The CorpPane name and logo are not licensed with the code (`TRADEMARKS.md`). Third-party product names belong to their owners; CorpPane is not affiliated with or endorsed by them.
