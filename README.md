# CorpPane

Central operacional para times e pessoas que conduzem agentes de IA conectados à própria infraestrutura: **vários servidores SSH, múltiplos nós (VPS e PCs), pools de proxies, túneis, navegadores, cofres de segredos, nuvem, GPU e MCPs** sob política local, aprovação humana e auditoria em SQLite.

Site oficial: [corppane.com](https://corppane.com/) · Demonstração interativa: [demo.corppane.com](https://demo.corppane.com/) · Onboarding guiado por IA: [ONBOARDING-IA.md](ONBOARDING-IA.md)

> **Estado: em desenvolvimento, sem versão publicada.** Não há instalador, binário nem pacote oficial. O que existe é código-fonte que compila e passa nos próprios testes no Linux. As cascas de desktop e de celular ainda não geram aplicativo instalável. Leia [Estado real](#estado-real) antes de contar com qualquer parte.

Nomes: o produto se chama **CorpPane**. Dentro do código, componentes ainda usam nomes de trabalho internos (`motor`, `servico`, `nucleo-*`, "Orquestrador" em partes da interface e identificadores). A troca segue em andamento sem mudar o comportamento.

## Infraestrutura conectada

Em vez de prender cada agente a um único terminal local, o CorpPane conecta toda a sua operação em um único painel auditável (detalhes técnicos em [`docs/servidores-nos-e-proxies.md`](docs/servidores-nos-e-proxies.md)):

- **Vários servidores SSH conectados (`crates/servidores`, até 256 por instalação):** conexão direta, **ProxyJump / Bastion** (até 2 saltos com criptografia fim a fim, sem `ForwardAgent`), **Cloudflare Access (`cloudflared_access`)** com binário pinado e transporte reservado de nó ponte (`no_ponte`). Inclui pinning de host key `SHA256:` antes de `ssh-userauth`, chaves Ed25519 geradas no Cofre HKDF, pool multiplexado `russh`, telemetria (RTT, carga, CPU, memória, disco), terminal web SSE, SFTP confinado, tarefas longas desanexadas (`flock`), túneis locais (`uds` `0600` + `SO_PEERCRED` e `tcp_loopback` com TTL) e 7 ferramentas MCP (`orq_servidores_listar`, `orq_servidor_sondar/executar/tarefa/arquivos/tunel/gerenciar`).
- **Múltiplos nós conectados e distribuição de carga (`src/`, `docs/distribuicao-entre-nos.md`):** conecte várias VPS Linux e PCs (inclusive PC Windows como nó processador via Docker Desktop/WSL2 + ponte desktop, [`docs/no-windows-processador.md`](docs/no-windows-processador.md)). Cada nó se conecta por WebSocket sobre TLS 1.3 sem abrir portas locais, impõe sua própria `politica.toml` (pastas, agentes e modos permitidos) e participa da distribuição automática de sessões com `[distribuicao] ligada = true`.
- **Pools de proxies conectados e saída por região (`crates/servico/src/proxies_rotas.rs`):** gerencie múltiplos proxies **`socks5h`**, **`socks5`**, **`http`**, **`https`** (TLS via `rustls`) e **Cloudflare WARP** local. Senhas cifradas no Cofre v2 (nunca expostas aos agentes), sondas automáticas e manuais de IP de saída e latência, seleção por país/região ou padrão, permissão explícita por proxy (`permitir_agentes`), túneis HTTP loopback efêmeros (`127.0.0.1:0` com TTL) para CLIs/processos, guarda Anti-SSRF R12 em todo destino e ferramenta MCP `orq_proxies`.
- **Rede, borda e segurança operacional (`docs/rede-e-borda.md`):** integração com Cloudflare Tunnel, Cloudflare Access (Zero Trust / Service Token), WAF, Turnstile e firewall pelo ajudante privilegiado de lista fechada (`nucleo-ajudante`).
- **Navegadores, nuvem e GPUs:** extensão de navegador Chrome com Side Panel + integração **Muse AI** (`extensao/`, [`docs/extensao-muse.md`](docs/extensao-muse.md)), navegadores remotos/nuvem, sincronização e streaming por faixa com **Cloudflare R2**, **Google Drive** e **GitHub** (`crates/nuvem-arquivos`, [`docs/sincronizacao-nuvem.md`](docs/sincronizacao-nuvem.md)) e execução em **Google Colab** (`crates/colab`, `orq_colab`).
- **Cofre, MCP em modo código e controle pelo chat:** Cofre local AES-256-GCM + HKDF-SHA256 com suporte a cofres externos (**Proton Pass**, **1Password**, **LastPass**, **Bitwarden**), conectores MCP Streamable HTTP com sandbox QuickJS/TS (`crates/codemode`), MCP externo autenticado (`/mcp`) para clientes como Claude Desktop, Codex, Cursor, Windsurf e OpenCode, e controle administrativo via chat/Caixa com aprovação S-24 em **Por ti › Envios** ou CLI local `servico operar` (`docs/controle-admin-chat-roadmap.md`).
- **Conhecimento, agenda e apps:** Drive versionado por área, Wiki com busca FTS5 (`crates/wiki`), agenda de rotinas e scripts com webhooks e gatilhos (`crates/agenda`), além de Biblioteca de Apps isolados e Plugins de núcleo com revisão obrigatória por IA (`docs/biblioteca-apps-plugins.md`).

## Componentes

| Componente | Onde | O que faz |
|---|---|---|
| **Motor (nó)** | `src/`, `crates/motor-*` | Roda em cada máquina conectada (VPS ou estação). Abre sessões de agentes pelo [Agent Client Protocol](https://agentclientprotocol.com), aplica a `politica.toml` local do dono da máquina e conversa com o servidor sobre WebSocket TLS 1.3. Não escuta porta nenhuma. |
| **Servidor** | `crates/servico` | Recebe múltiplos nós pareados, gerencia servidores SSH e pools de proxies, serve a API `/api/v1`, o MCP `/api/orq/mcp` (`/mcp`), o portal web embutido e o operador local (`operador.sock`). Guarda estado, eventos e busca em SQLite (`nucleo.db`, `eventos.db`, `busca.db`). |
| **Domínio** | `crates/fundacao`, `equipe`, `agenda`, `conectores`, `arquivos-eventos`, `wiki`, `regras`, `subir`, `navegadores`, `mcp`, `codemode`, `servidores`, `nuvem-arquivos`, `colab`, `shell-rapido`, `modelos-area`, `clientes-nativos`, `segredo`, `nucleo-redesenho` | Regras de negócio separadas do transporte: pessoas e permissões, agenda/webhooks, conectores e cofres, Drive, Wiki FTS5, publicação de apps, navegadores, ferramentas MCP, sandbox modo código, servidores SSH, sincronização em nuvem, Colab e clientes nativos. |
| **Ajudante** | `crates/ajudante`, `crates/ajudante-fio` | Processo à parte com privilégio mínimo e lista fechada de operações de sistema/borda que o servidor não deve fazer sozinho. |
| **Portal web** | `crates/servico/web` | Interface em HTML, CSS e JavaScript puros, sem etapa de build, embutida no executável do servidor com CSP estrita. |
| **Extensão de navegador** | `extensao/` | Painel lateral para Chrome com pareamento criptográfico Ed25519, ponte de abas para agentes e aba **Muse AI**. Carrega descompactada. |
| **Desktop** | `desktop/`, `deploy/no-windows/` | Casca Tauri 2 para Windows (ainda não compila como app final) + scripts de conector e nó processador Windows via Docker Desktop/WSL2. |
| **Celular** | `mobile/` | Casca Capacitor 8 para Android e iOS. Traz os arquivos próprios e a ponte; os projetos nativos completos são gerados fora do repositório. |

Peças só de teste: `crates/agente-falso` (agente roteirizado), `crates/falha-disco` (simula disco cheio), `tests/banco` (servidor e servidor de ferramentas falsos), `portal-testes/servidor-simulado`.

## Estado real

Funciona hoje, coberto por teste automático:

- motor de ponta a ponta contra o agente falso e o servidor falso (testes de aceite em `tests/aceite.rs`);
- servidor com portal web, pareamento de múltiplos nós, distribuição entre nós, servidores SSH (`direto`, `proxy_jump`, `cloudflared_access`, SFTP, túneis, terminal SSE, tarefas), pools de proxies (`socks5h`/`socks5`/`http`/`https`, sondas, túneis loopback), controle administrativo via chat (S-24) e `servico operar`;
- pilha local completa offline (`scripts/pilha-local.sh`);
- API `/api/v1` descrita em `docs/api-v1.schema.json` e conferida contra o código (`scripts/validar-esquema-api-v1.mjs`).

Existe, mas com ressalva:

- **Agentes reais.** A tabela `dados/agentes.toml` descreve como subir agentes de terceiros pelo adaptador de cada um (Claude, OpenCode, Codex, Gemini, Grok, Antigravity, DeepSeek e outros; veja `docs/agentes.md`). O teste com agente real (`tests/real.rs`) é manual, custa dinheiro na conta de quem roda e não entra na integração contínua.
- **Windows e macOS.** O `servico` e o `motor` nativo dependem de recursos do Linux (systemd, cgroup v2, soquete Unix). No Windows, hoje o nó processador roda via Docker Desktop/WSL2 + conector (`docs/no-windows-processador.md`); `docs/windows.md` lista o que falta para o porte nativo.
- **Transporte `no_ponte` em servidores SSH.** O enum e as validações já existem, mas o transporte responde `501` até o fechamento do `EP13-02`; use `direto`, `proxy_jump` ou `cloudflared_access`.
- **Limites por sessão.** O motor ainda não impõe teto de memória e de processos por sessão; ele declara isso e só abre sessão se a política aceitar.

Não existe ainda:

- instalador empacotado, binário de release publicado ou atualização automática ponta a ponta;
- aplicativo de desktop ou de celular instalável;
- guia completo de alta disponibilidade / eleição automática de mestre (desenho em `docs/multi-instalacao.md`);
- garantia de estabilidade da API e do contrato: os dois podem mudar sem aviso até a primeira versão.

## Requisitos

- Linux x86_64 com systemd e cgroup v2 (para o motor);
- Rust **1.99.1**, fixado em `rust-toolchain.toml` (o `rustup` instala sozinho);
- Node.js **22** ou mais novo, para os scripts e os testes de tela;
- `openssl`, `curl` e `jq` no `PATH` (os testes geram a autoridade TLS na hora; a pilha local usa os três);
- para os testes de ponta a ponta do portal (opcionais): Google Chrome e Playwright instalados na máquina; veja `docs/desenvolvimento.md`;
- cerca de 8 GB de memória livre para compilar o conjunto todo. Em máquina menor, compile e teste um crate por vez (`-p <crate>`) com `CARGO_BUILD_JOBS=2`.

## Compilar

```bash
cargo build --release
```

Os executáveis saem em `target/release/`: `motor`, `servico`, `motor-agente-falso`, `nucleo-ajudante`, `nucleo-navegador`.

## Testar

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p <crate> --locked                 # um crate por vez; a lista está em Cargo.toml
node --test portal-testes/*.test.mjs           # telas, sem navegador
node --test desktop-testes/*.test.mjs mobile-testes/*.test.mjs extensao-testes/*.test.mjs scripts/*.test.mjs
node scripts/gate-p10.mjs                      # higiene, licenças e proveniência
node scripts/validar-esquema-api-v1.mjs        # esquema da API contra as rotas do código
node scripts/conferir-publicacao.mjs           # nada de segredo, caminho de máquina ou dado interno na ponta
```

`cargo test` no conjunto inteiro de uma vez consome muita memória na ligação; por isso a integração contínua (`.github/workflows/ci.yml`) roda um crate por job.

## Rodar

Pilha local completa, sem internet e sem credencial de fornecedor (servidor, portal, um motor pareado e o agente falso):

```bash
cargo build --release
scripts/pilha-local.sh
```

O script imprime uma linha JSON com o endereço do portal e os dados da pilha (as senhas das duas contas de teste ficam em arquivo na pasta temporária) e fica de pé até `Ctrl+C`. `scripts/pilha-local.sh --help` mostra as opções.

Para subir em produção pessoal ou de time: [`ONBOARDING-IA.md`](ONBOARDING-IA.md), [`docs/servico.md`](docs/servico.md), [`docs/instalar.md`](docs/instalar.md) e [`docs/servidores-nos-e-proxies.md`](docs/servidores-nos-e-proxies.md).

## Documentação

### Início, infraestrutura e operação

| Arquivo | Assunto |
|---|---|
| [`ONBOARDING-IA.md`](ONBOARDING-IA.md) | **Onboarding guiado por IA** — mande apenas este repositório para uma IA instalar e conectar tudo passo a passo (local, VPS, nós extras, servidores SSH, proxies, Cloudflare Tunnel/Access, cofres, MCP e Biblioteca) |
| [`docs/servidores-nos-e-proxies.md`](docs/servidores-nos-e-proxies.md) | **Servidores SSH, múltiplos nós, proxies e túneis** — arquitetura, transportes, telemetria, SFTP, egress por região, ferramentas MCP e operação por CLI |
| [`docs/instalar.md`](docs/instalar.md) | Instalar e parear o `motor` em um nó Linux |
| [`docs/servico.md`](docs/servico.md) | O servidor (`servico`), `servico.toml`, banco único SQLite, autenticação, SSE, operadores e publicados |
| [`docs/distribuicao-entre-nos.md`](docs/distribuicao-entre-nos.md) | Distribuição automática de sessões e carga entre múltiplos nós conectados |
| [`docs/no-windows-processador.md`](docs/no-windows-processador.md) | Conectar um PC Windows como nó processador Linux (`motor` via Docker Desktop / WSL2) + ponte desktop |
| [`docs/rede-e-borda.md`](docs/rede-e-borda.md) | Rede, firewall, Cloudflare Tunnel/Access, WAF, Turnstile e proxy WARP |
| [`docs/controle-admin-chat-roadmap.md`](docs/controle-admin-chat-roadmap.md) | Controle administrativo pelo chat (fila S-24 em **Por ti › Envios**, `orq_proxies`, `orq_servidor_gerenciar`) e CLI `servico operar` |
| [`docs/multi-instalacao.md`](docs/multi-instalacao.md) | Desenho de multi-instalação, convites de pareamento e promoção de mestre |

### Agentes, cofres, nuvem, extensão e apps

| Arquivo | Assunto |
|---|---|
| [`docs/agentes.md`](docs/agentes.md) | Agentes suportados pela tabela `dados/agentes.toml` (ACP, modos, limites) |
| [`docs/anfitriao.md`](docs/anfitriao.md) | Sessão persistente, adoção pós-reinício e hibernação |
| [`docs/cofre-e-modo-codigo.md`](docs/cofre-e-modo-codigo.md) | Cofre de segredos (HKDF v2 / cofres externos) e conectores MCP em modo código (QuickJS/TS) |
| [`docs/contas-compartilhadas.md`](docs/contas-compartilhadas.md) | Contas de IA compartilhadas, limites e concessões |
| [`docs/sincronizacao-nuvem.md`](docs/sincronizacao-nuvem.md) | Sincronização, offload e streaming por faixa com Cloudflare R2, Google Drive e GitHub |
| [`docs/extensao-muse.md`](docs/extensao-muse.md) | Extensão Chrome: pareamento criptográfico Ed25519 e integração Meta Muse AI |
| [`docs/extensao-citar-html.md`](docs/extensao-citar-html.md) | Citação estruturada de elementos HTML pela extensão do navegador |
| [`docs/biblioteca-apps-plugins.md`](docs/biblioteca-apps-plugins.md) | Biblioteca pública (`catalogo/biblioteca.json`): Apps isolados vs Plugins de núcleo com revisão por IA |
| [`docs/hospedagem-por-caminho-apps.md`](docs/hospedagem-por-caminho-apps.md) | Hospedagem de apps por caminho (`/app/`) e contrato de identidade |
| [`docs/integracoes-hermes-openclaw-n8n-paperclip.md`](docs/integracoes-hermes-openclaw-n8n-paperclip.md) | Especificação de integrações ACP/MCP/Webhooks com Hermes Agent, OpenClaw, n8n e Paperclip |
| [`docs/shell-rapido-usuario-por-area.md`](docs/shell-rapido-usuario-por-area.md) | Isolamento de usuário por área no shell rápido |

### Contratos, desenvolvimento, clientes e governança

| Arquivo | Assunto |
|---|---|
| [`docs/contrato.md`](docs/contrato.md), [`docs/contrato.schema.json`](docs/contrato.schema.json) | Contrato motor ↔ servidor, versão 1 |
| [`docs/api-v1.schema.json`](docs/api-v1.schema.json) | Esquema da API `/api/v1` (gerado por `scripts/esquema-api-v1.mjs`) |
| [`docs/desenvolvimento.md`](docs/desenvolvimento.md) | Clone limpo: requisitos, memória e grupos de teste |
| [`docs/windows.md`](docs/windows.md), [`docs/windows-prova-n5.md`](docs/windows-prova-n5.md) | O que falta para o motor nativo no Windows e roteiro de provas |
| [`desktop/README.md`](desktop/README.md), [`mobile/README.md`](mobile/README.md) | Cascas de desktop (Tauri 2) e de celular (Capacitor 8) |
| [`CHANGELOG.md`](CHANGELOG.md) | Registro de mudanças |
| [`PROVENANCE.md`](PROVENANCE.md) | Origem de cada módulo e fontes consultadas |
| [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) | Dependências e licenças |
| [`SECURITY.md`](SECURITY.md) | Como relatar uma falha de segurança |
| [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CLA.md`](CLA.md) | Como contribuir e o acordo de contribuição |

## Licença

**Código-fonte disponível, não código aberto.** O CorpPane é licenciado sob a [Sustainable Use License 1.0](LICENSE). Pessoas e empresas podem usar e modificar de graça para os fins internos do próprio negócio, ou para uso pessoal e não comercial, rodando na própria infraestrutura. Vender, revender, sublicenciar ou oferecer o CorpPane a terceiros como produto ou serviço hospedado depende de licença comercial do titular. O que é de graça e o que o titular oferece à parte (subida automática, hospedagem em nuvem, licença de revenda) está em [`COMMERCIAL.md`](COMMERCIAL.md).

- Titular: Nerd Software House LTDA (CNPJ 70.069.666/0001-81). Avisos obrigatórios em [`NOTICE`](NOTICE).
- O nome e o logotipo CorpPane não são licenciados junto com o código: [`TRADEMARKS.md`](TRADEMARKS.md).
- Contribuições são aceitas sob o acordo de [`CLA.md`](CLA.md); o caminho está em [`CONTRIBUTING.md`](CONTRIBUTING.md).
- As dependências têm licenças próprias, listadas em [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

Nomes de produtos e empresas de terceiros citados neste repositório (agentes de código, navegadores, provedores de nuvem, sistemas) pertencem aos seus donos e aparecem só para dizer com o que o CorpPane conversa. O CorpPane não é afiliado a eles nem endossado por eles.

---

## In English

**CorpPane** ([corppane.com](https://corppane.com/) · [demo.corppane.com](https://demo.corppane.com/)) is an operational hub for teams and solo builders running AI coding agents across their own infrastructure: **multiple SSH servers** (direct, `ProxyJump` bastions, `cloudflared_access`, SFTP, SSE web terminals, TCP/UDS tunnels, telemetry), **multiple connected nodes** (Linux servers and Windows workstations via Docker/WSL2 + desktop bridge, with load distribution and local per-node policies), **proxy pools** (`socks5h`, `socks5`, `http`, `https`, Cloudflare WARP, exit-IP/latency probes, ephemeral loopback tunnels, Anti-SSRF R12), **browser & cloud integrations** (Chrome extension + Muse AI, Cloudflare R2, Google Drive, GitHub, Google Colab), **HKDF & external secret vaults**, **code-mode MCP**, and **chat-driven admin approvals (S-24)** — all audited in SQLite.

**Status: under development, nothing released.** There are no official installers, binaries or packages yet. The source builds and passes its own tests on Linux. The desktop (Tauri 2) and mobile (Capacitor 8) shells do not produce an installable app yet. The API and the engine–server contract may change without notice.

Build with `cargo build --release` (Rust 1.99.1, pinned), then run `scripts/pilha-local.sh` for a complete offline local stack with a scripted fake agent, or hand `ONBOARDING-IA.md` to an AI coding assistant for guided setup. Code, comments and documentation are written in Portuguese.

**Source-available, not open source:** licensed under the Sustainable Use License 1.0 (see `LICENSE` and `NOTICE`). Anyone, companies included, may use and modify it for free for their own internal business purposes or for personal, non-commercial use, on their own infrastructure. Selling, reselling, sublicensing, or offering CorpPane to third parties as a product or hosted service requires a commercial license from the copyright holder, Nerd Software House LTDA (`COMMERCIAL.md`). The CorpPane name and logo are not licensed with the code (`TRADEMARKS.md`). Third-party product names belong to their owners; CorpPane is not affiliated with or endorsed by them.
