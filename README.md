<p align="center">
  <a href="https://corppane.com/">
    <img src="docs/assets/corppane-hero.svg" alt="CorpPane — Central operacional self-hosted para agentes de IA na sua infraestrutura" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://corppane.com/"><img src="https://img.shields.io/badge/site-corppane.com-181613?style=flat-square" alt="Site oficial" /></a>
  <a href="https://demo.corppane.com/"><img src="https://img.shields.io/badge/demo_ao_vivo-demo.corppane.com-4fb3a9?style=flat-square&logoColor=white" alt="Demo ao vivo" /></a>
  <a href="ONBOARDING-IA.md"><img src="https://img.shields.io/badge/onboarding-ONBOARDING--IA.md-059669?style=flat-square" alt="Onboarding guiado por IA" /></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-1.99.1-b45309?style=flat-square" alt="Rust 1.99.1" /></a>
  <img src="https://img.shields.io/badge/linux-x86__64%20%7C%20ARM64-334155?style=flat-square" alt="Linux x86_64 e ARM64" />
  <a href="extensao/manifest.json"><img src="https://img.shields.io/badge/extens%C3%A3o_chrome-v0.5.2-2563eb?style=flat-square" alt="Extensão Chrome v0.5.2" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licen%C3%A7a-SUL--1.0-475569?style=flat-square" alt="Licença SUL-1.0" /></a>
</p>

<p align="center">
  <a href="#comece-rapido">Comece rápido</a> ·
  <a href="#arquitetura">Arquitetura</a> ·
  <a href="#recursos-principais">Recursos</a> ·
  <a href="#atualizacao">Atualização</a> ·
  <a href="docs/README.md">Documentação</a> ·
  <a href="#estado-real">Estado atual</a> ·
  <a href="#in-english">English</a>
</p>

---

**CorpPane** é a **central operacional self-hosted para pessoas e times que conduzem agentes de IA conectados à própria infraestrutura** — múltiplos nós (VPS Linux `x86_64`/`ARM64` 24/7 + PC desktop como núcleo pesado de processamento), até 256 servidores SSH, pools de proxies, cofres de segredos (HKDF + Proton Pass), navegador controlado, nuvem, GPU e MCPs, tudo sob política local por máquina (`politica.toml`), aprovação humana (**Por ti**) e auditoria em SQLite.

> [!NOTE]
> **Self-hosted em produção diária (compilado do código-fonte).** O servidor (`servico`), o motor Linux (`motor`), o portal web/PWA (desktop e celular), a extensão Chrome (`v0.5.2`) e o nó processador Windows via Docker/WSL2 rodam hoje em operação real. Compila direto do fonte em Rust (`cargo build --release`) em **Linux `x86_64` e `aarch64` (ARM64)**, sem depender de serviço externo. Veja o escopo completo em [Estado atual e roadmap](#estado-real).

---

<a id="comece-rapido"></a>
## Comece rápido

> [!TIP]
> **Jeito mais rápido de instalar (Onboarding guiado por IA):** copie e cole o prompt abaixo no Claude Code, Codex, Antigravity, Cursor ou OpenCode. A IA faz uma entrevista curta de topologia, valida pré-requisitos com `scripts/diagnostico-instalacao.sh` e configura tudo passo a passo com você.
>
> ```text
> Quero instalar e configurar o CorpPane a partir de https://github.com/CorpPane/corppane.
> Leia ONBOARDING-IA.md antes de rodar qualquer comando e siga a entrevista etapa por etapa.
> ```

| O que você quer fazer | Comando / Caminho |
|---|---|
| **Testar agora no navegador** (sem instalar nada) | Abra [demo.corppane.com](https://demo.corppane.com/) |
| **Instalar guiado por IA** (recomendado) | Siga [`ONBOARDING-IA.md`](ONBOARDING-IA.md) |
| **Verificar pré-requisitos do servidor/máquina** | `bash scripts/diagnostico-instalacao.sh` |
| **Rodar pilha local 100% offline** (agente simulado) | `cargo build --release && scripts/pilha-local.sh` |
| **Atualizar instalação compilada do código-fonte** | `bash scripts/atualizar-da-fonte.sh` (`--seco` para simular) |

### Topologia recomendada: VPS leve 24/7 + PC desktop como núcleo pesado

Você não precisa pagar por uma VPS gigante para rodar compilações pesadas, suítes de teste, vídeo ou dezenas de sessões simultâneas:

- **VPS enxuta 24/7 (`x86_64` ou `ARM64`):** mantém o servidor `servico`, o portal web/PWA, as rotinas agendadas, o banco SQLite, os servidores SSH e os pools de proxies sempre online.
- **PC desktop (núcleo pesado):** conecta como nó `motor` adicional via Docker Desktop/WSL2 (`deploy/no-windows/iniciar-no-processador.ps1`) ou Linux nativo, **sem abrir nenhuma porta local**. Com `[distribuicao] ligada = true`, o CorpPane distribui automaticamente as sessões entre a VPS e os PCs conectados ([`docs/distribuicao-entre-nos.md`](docs/distribuicao-entre-nos.md)).

---

<a id="arquitetura"></a>
## Arquitetura

<p align="center">
  <img src="docs/assets/corppane-architecture.svg" alt="Arquitetura do CorpPane: Clientes, Servidor Rust+SQLite e Infraestrutura Conectada" width="100%" />
</p>

Em vez de prender cada agente a um terminal solto ou espalhar segredos por vários servidores, o CorpPane centraliza tudo em um único servidor Rust com SQLite (`nucleo.db`, `eventos.db`, `busca.db`), enquanto cada nó impõe localmente sua própria `politica.toml` e toda ação sensível passa pela fila **Por ti**.

---

<a id="recursos-principais"></a>
## Recursos principais

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>Orquestração Multi-Agente &amp; Radar</h3>
      <ul>
        <li>Conduz múltiplos agentes via <a href="https://agentclientprotocol.com">ACP</a> (<strong>Claude Opus/Sonnet 5.6</strong>, OpenCode, Codex, Gemini, Grok, Antigravity, DeepSeek).</li>
        <li>Login por chave de API ou assinatura conduzida (<code>login_assinatura</code>), controle de cotas e <strong>failover automático</strong> entre contas, modelos e motores.</li>
        <li><strong>Radar automático (6 h):</strong> monitora novas versões oficiais de adaptadores/CLIs (npm/GitHub) e lançamentos nos benchmarks, avisando em <strong>Por ti › Avisos</strong> e <strong>Equipe › Modelos</strong>.</li>
        <li>Sessões persistentes com adoção pós-reinício (<a href="docs/anfitriao.md"><code>docs/anfitriao.md</code></a>) e <strong>religada sem 5xx</strong> via <code>corppane-servico@.socket</code>.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>Malha: Nós, SSH &amp; Proxies</h3>
      <ul>
        <li><strong>Múltiplos nós conectados:</strong> VPS Linux (<code>x86_64</code> e <code>ARM64</code>) + PC desktop Windows/WSL2 (<a href="docs/no-windows-processador.md">guia</a>) via WebSocket TLS 1.3 sem portas locais abertas.</li>
        <li><strong>Até 256 servidores SSH</strong> (<code>direto</code>, <code>ProxyJump</code> Bastion até 2 saltos, <code>cloudflared_access</code>) com pinning <code>SHA256:</code>, chaves Ed25519 no Cofre, telemetria, terminal SSE, SFTP confinado e túneis locais.</li>
        <li><strong>Pools de proxies:</strong> <code>socks5h</code>, <code>socks5</code>, <code>http</code>, <code>https</code> e Cloudflare WARP com senhas cifradas, sondas de IP/latência, seleção por região e túneis loopback efêmeros (<code>orq_proxies</code>).</li>
        <li>Detalhes completos em <a href="docs/servidores-nos-e-proxies.md"><code>docs/servidores-nos-e-proxies.md</code></a>.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Cofre, Proton Pass &amp; Modo Código</h3>
      <ul>
        <li><strong>Agentes usam sem ver:</strong> Cofre local AES-256-GCM + HKDF-SHA256 e integração nativa com <strong>Proton Pass</strong> via <code>pass-cli</code> oficial (seletor <code>pass://&lt;Cofre&gt;/&lt;Item&gt;/&lt;Campo&gt;</code>, <code>orq.chave.listar()</code> e escopo de cofres).</li>
        <li><strong>Extensão Chrome v0.5.2:</strong> Side Panel, pareamento Ed25519, citação HTML, <strong>Muse AI</strong> e preenchimento de senha <code>preencher_cofre</code> resolvido no servidor com checagem de origem HTTPS anti-TOCTOU.</li>
        <li><strong>Modo Código QuickJS/TS:</strong> conectores MCP Streamable HTTP com sandbox sem rede, redator de segredos e rastreamento de contaminação (taint tracking).</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>Operação, Conhecimento &amp; Borda</h3>
      <ul>
        <li><strong>Aprovação humana (Por ti)</strong> com fila S-24, controle administrativo pelo chat e CLI local <code>servico operar</code>.</li>
        <li><strong>Conhecimento &amp; Rotinas:</strong> Drive versionado por área, Wiki com busca FTS5, agenda de rotinas e scripts com webhooks/gatilhos.</li>
        <li><strong>Nuvem, GPU &amp; Apps:</strong> sync com Cloudflare R2, Google Drive e GitHub; execução em Google Colab; Biblioteca de Apps isolados e Plugins com revisão obrigatória por IA.</li>
        <li><strong>Borda segura:</strong> Cloudflare Tunnel, Zero Trust Access (Service Token), WAF, Turnstile e ajudante privilegiado de lista fechada.</li>
      </ul>
    </td>
  </tr>
</table>

---

## Componentes do repositório

| Componente | Onde | O que faz |
|---|---|---|
| **Servidor** | `crates/servico` | Recebe múltiplos nós pareados, gerencia SSH, proxies, cofres, API `/api/v1`, MCP (`/api/orq/mcp` e `/mcp`), portal web/PWA embutido e operador local (`operador.sock`), persistindo tudo em SQLite. |
| **Motor (nó)** | `src/`, `crates/motor-*` | Roda em cada máquina conectada (VPS Linux ou PC Windows via Docker/WSL2). Abre sessões ACP, impõe a `politica.toml` local e conecta via WebSocket TLS 1.3 sem escutar porta local. |
| **Domínio** | `crates/fundacao`, `equipe`, `agenda`, `conectores`, `arquivos-eventos`, `wiki`, `regras`, `subir`, `navegadores`, `mcp`, `codemode`, `servidores`, `nuvem-arquivos`, `colab`, `shell-rapido`, `modelos-area`, `clientes-nativos`, `segredo`, `nucleo-redesenho` | Regras de negócio desacopladas do transporte: pessoas, permissões, agenda, cofres, Drive, Wiki FTS5, publicação, navegadores, MCP, sandbox QuickJS/TS, SSH, nuvem, Colab e clientes. |
| **Ajudante** | `crates/ajudante`, `crates/ajudante-fio` | Processo separado com privilégio mínimo e lista fechada de operações de sistema/borda. |
| **Portal Web / PWA** | `crates/servico/web` | HTML, CSS e JS puros sem build extra, embutidos no binário do servidor com CSP estrita e instalável como PWA no desktop e celular. |
| **Extensão Chrome** | `extensao/` | Extensão `v0.5.2` com Side Panel, pareamento Ed25519, citação HTML, Caixa direta, `preencher_cofre` e aba **Muse AI**. |
| **Desktop &amp; Mobile** | `deploy/no-windows/`, `desktop/`, `mobile/` | Nó processador Windows (Docker/WSL2) e ponte desktop prontos; cascas nativas Tauri 2 e Capacitor 8 em evolução. |

*Nota sobre nomes internos:* o produto se chama **CorpPane**; identificadores internos como `motor`, `servico`, `nucleo-*` e `orq_*` são mantidos por compatibilidade.

---

## Compilar, diagnosticar e rodar

### Requisitos

- **Linux `x86_64` ou `aarch64` (ARM64)** com `systemd` e `cgroup v2` (no Windows, use Docker Desktop + WSL2 conforme [`docs/no-windows-processador.md`](docs/no-windows-processador.md));
- **Rust 1.99.1**, fixado em `rust-toolchain.toml` (`rustup` instala automaticamente);
- **Node.js 22+**, para scripts de validação, testes de tela e adaptadores ACP;
- `git`, `openssl`, `curl`, `jq` (opcionais recomendados: `sqlite3`, `pass-cli`, `cloudflared`);
- ~8 GB de RAM livre para compilar o workspace inteiro (em VPS de 2–4 GB, crie swap e use `CARGO_BUILD_JOBS=2`).

### Diagnóstico + build + pilha local offline

```bash
# 1. Conferir ambiente, arquitetura, memória, política e adaptadores
bash scripts/diagnostico-instalacao.sh

# 2. Compilar servidor e motor em modo release
cargo build --release --locked --bin servico --bin motor

# 3. (Opcional) Subir pilha local 100% offline com agente simulado
cargo build --release
scripts/pilha-local.sh
```

---

<a id="atualizacao"></a>
## Atualização 1-clique sem depender de GitHub pago (Linux x86_64 e ARM64)

O botão **Configurações › Atualizações** funciona **1-clique direto na tela**, sem GitHub Actions pago nem hospedagem paga de binários — usando qualquer servidor Git (Forgejo/Gitea próprio, Codeberg, GitLab, espelho SSH ou GitHub via Git padrão). Guia completo em [`docs/atualizacao-da-fonte.md`](docs/atualizacao-da-fonte.md).

```toml
# servico.toml — libera "Procurar agora" + "Atualizar para …" na tela
[cadernos.c8_instalacao]
repo_dir = "/opt/corppane/src"
repo_remoto = "origin"
repo_branch = "main"
gatilho_atualizacao = "/var/lib/corppane/prod/atualizar-pedido.json"
```

```bash
# Ativar gatilho systemd isolado (sem sudo no usuário do serviço)
sudo install -m 0644 deploy/systemd/corppane-atualizar.{path,service} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now corppane-atualizar.path

# Ou atualizar direto pelo terminal (compila online, backup SQLite, /saude e rollback automático)
bash scripts/atualizar-da-fonte.sh --seco
sudo bash scripts/atualizar-da-fonte.sh
```

> [!TIP]
> Se preferir distribuir binários pré-compilados assinados (modo `feed` Minisign), basta hospedar `release-manifest.json` + `.minisig` em qualquer HTTPS estático gratuito — como **Cloudflare R2** (US$ 0 de egress) ou servidor próprio — igualmente sem depender do GitHub.

---

## Testar e validar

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

<a id="estado-real"></a>
## Estado atual e roadmap

| Área | Status hoje | Observações |
|---|---|---|
| **Servidor (`servico`) + Portal Web/PWA** | Pronto · uso diário | Compila do fonte em Linux `x86_64` e `ARM64`; SQLite, API `/api/v1` validada por esquema, religada sem 5xx via socket systemd, portal desktop/mobile |
| **Motor Linux (`motor`) + Multi-nó** | Pronto · uso diário | Pareamento TLS 1.3 (`corppane-convite:` com `raiz_tls`), distribuição entre nós, sessões persistentes, failover automático e login conduzido Claude/OpenCode/Codex/Grok |
| **PC Windows como nó processador** | Pronto · uso diário | Via Docker Desktop + WSL2 (`deploy/no-windows/iniciar-no-processador.ps1`) + ponte desktop (`no-conector.mjs`) |
| **SSH, Proxies, Cofres (+ Proton Pass), MCP, Nuvem, Colab** | Pronto · uso diário | Proton Pass via `pass-cli` oficial + `preencher_cofre`; transporte SSH `no_ponte` reservado para `EP13-02` |
| **Extensão Chrome (`v0.5.2`)** | Pronto · uso diário | Carrega descompactada (`extensao/`); Side Panel, citação HTML, Caixa direta, `preencher_cofre` e Muse AI |
| **Radar de novas versões e modelos** | Pronto · uso diário | Verifica adaptadores/CLIs (npm/GitHub), contas ACP e Kaggle Benchmarks a cada 6 h com avisos em **Por ti › Avisos** |
| **Releases binários assinados (1-clique na tela)** | Roadmap | Hoje a atualização self-hosted roda por `scripts/atualizar-da-fonte.sh` (x86_64 e ARM64); pipeline público de tarballs assinados Minisign segue no roadmap |
| **Apps nativos empacotados (Tauri 2 / Capacitor 8)** | Roadmap | Cascas e pipelines existem em `desktop/` e `mobile/`; hoje use o portal web/PWA no desktop e celular |
| **Motor nativo Windows/macOS (sem Docker) e cgroup por sessão** | Roadmap | `docs/windows.md` lista o porte nativo do `motor`; teto de recursos por sessão em cgroup v2 segue no roadmap |
| **Estabilidade de API/contrato (`0.1.0`)** | Pré-`1.0` | A API `/api/v1` e o contrato motor ↔ servidor podem evoluir até a primeira tag `1.0` |

*Nota sobre testes com agentes reais:* a CI roda 100% offline com `agente-falso`; testes contra provedores reais (`tests/real.rs`) são manuais porque consomem cota/crédito da conta de quem executa.

---

## Documentação

Índice completo por perfil e tarefa em **[`docs/README.md`](docs/README.md)**. Principais guias:

| Guia | Assunto |
|---|---|
| [`ONBOARDING-IA.md`](ONBOARDING-IA.md) | **Onboarding interativo guiado por IA** — instalação completa passo a passo, adaptadores, login de contas e troubleshooting |
| [`docs/atualizacao-da-fonte.md`](docs/atualizacao-da-fonte.md) | **Atualização segura do código-fonte** (`x86_64` e `ARM64`), backups, rollback automático e religada sem 5xx |
| [`docs/servidores-nos-e-proxies.md`](docs/servidores-nos-e-proxies.md) | **Servidores SSH, múltiplos nós, pools de proxies e túneis** |
| [`docs/no-windows-processador.md`](docs/no-windows-processador.md) | **PC Windows como nó processador** (Docker Desktop / WSL2) + ponte desktop |
| [`docs/distribuicao-entre-nos.md`](docs/distribuicao-entre-nos.md) | Distribuição automática de sessões e carga entre VPS e PCs |
| [`docs/instalar.md`](docs/instalar.md) · [`docs/servico.md`](docs/servico.md) | Instalação manual do `motor`, `politica.toml` e servidor `servico` |
| [`docs/agentes.md`](docs/agentes.md) · [`docs/anfitriao.md`](docs/anfitriao.md) | Agentes ACP suportados (`dados/agentes.toml`), cotas, failover e sessões persistentes |
| [`docs/cofre-e-modo-codigo.md`](docs/cofre-e-modo-codigo.md) | Cofre HKDF v2, Proton Pass (`pass-cli`) e MCP em modo código (QuickJS/TS) |
| [`docs/rede-e-borda.md`](docs/rede-e-borda.md) | Cloudflare Tunnel, Zero Trust Access, WAF, Turnstile e WARP |
| [`docs/extensao-muse.md`](docs/extensao-muse.md) · [`docs/extensao-citar-html.md`](docs/extensao-citar-html.md) | Extensão Chrome `v0.5.2`, pareamento Ed25519, `preencher_cofre` e Muse AI |
| [`docs/biblioteca-apps-plugins.md`](docs/biblioteca-apps-plugins.md) · [`docs/sincronizacao-nuvem.md`](docs/sincronizacao-nuvem.md) | Biblioteca de Apps/Plugins com revisão por IA e sync R2 / Drive / GitHub |
| [`docs/contrato.md`](docs/contrato.md) · [`docs/api-v1.schema.json`](docs/api-v1.schema.json) | Contrato motor ↔ servidor e esquema oficial da API `/api/v1` |

---

## Licença

**Código-fonte disponível (source-available), não código aberto.** O CorpPane é licenciado sob a [Sustainable Use License 1.0](LICENSE). Pessoas e empresas podem usar e modificar de graça para os fins internos do próprio negócio, ou para uso pessoal e não comercial, rodando na própria infraestrutura. Vender, revender, sublicenciar ou oferecer o CorpPane a terceiros como produto ou serviço hospedado depende de licença comercial do titular. O que é gratuito e o que o titular oferece à parte está em [`COMMERCIAL.md`](COMMERCIAL.md).

- Titular: **Nerd Software House LTDA** (CNPJ 70.069.666/0001-81). Avisos obrigatórios em [`NOTICE`](NOTICE).
- O nome e o logotipo CorpPane não são licenciados junto com o código: [`TRADEMARKS.md`](TRADEMARKS.md).
- Contribuições são aceitas sob o acordo de [`CLA.md`](CLA.md); fluxo em [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Segurança: [`SECURITY.md`](SECURITY.md) · Mudanças: [`CHANGELOG.md`](CHANGELOG.md) · Dependências: [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

Nomes de produtos e empresas de terceiros citados neste repositório pertencem aos seus respectivos titulares e aparecem apenas para indicar compatibilidade. O CorpPane não é afiliado a eles nem endossado por eles.

---

<a id="in-english"></a>
## In English

**CorpPane** ([corppane.com](https://corppane.com/) · [demo.corppane.com](https://demo.corppane.com/)) is a **self-hosted operational control plane for teams and solo builders running AI coding agents across their own infrastructure** — audited in SQLite and enforced by per-machine local policies.

### Quick Start

- **Try online (zero install):** [demo.corppane.com](https://demo.corppane.com/)
- **AI-guided setup (recommended):** paste this into Claude Code, Codex, Antigravity, Cursor, or OpenCode:
  ```text
  I want to install and configure CorpPane from https://github.com/CorpPane/corppane.
  Read ONBOARDING-IA.md first and guide me step by step.
  ```
- **Preflight & source build (Linux `x86_64` or `aarch64`/ARM64, Rust 1.99.1 pinned, Node.js 22+):**
  ```bash
  bash scripts/diagnostico-instalacao.sh
  cargo build --release --locked --bin servico --bin motor
  scripts/pilha-local.sh          # optional offline local stack with mock agent
  ```
- **Safe source updates (with SQLite backup + automatic rollback):**
  ```bash
  bash scripts/atualizar-da-fonte.sh --seco
  sudo bash scripts/atualizar-da-fonte.sh
  ```

### Core Capabilities

- **Multi-node execution (`src/`, `docs/distribuicao-entre-nos.md`):** pair a lightweight 24/7 Linux VPS (`x86_64` or `ARM64`) with **Windows desktop PCs as heavy compute nodes** via Docker Desktop/WSL2 (`deploy/no-windows/iniciar-no-processador.ps1`) or extra Linux machines. Zero open local ports; every node connects outbound over TLS 1.3 WebSockets and enforces its own `politica.toml`.
- **Multi-agent orchestration, failover & version radar (`dados/agentes.toml`):** runs Claude (Opus/Sonnet 5.6), OpenCode, Codex, Gemini, Grok, Antigravity, and DeepSeek over ACP, with quota tracking, automatic failover, zero-downtime `systemd` socket restarts, and a 6-hour version/model radar that notifies you when new adapters or models ship.
- **Up to 256 SSH servers & proxy pools (`docs/servidores-nos-e-proxies.md`):** direct, `ProxyJump` bastions (up to 2 hops, no `ForwardAgent`), and pinned `cloudflared_access`, with `SHA256:` host-key pinning, vault Ed25519 keys, SSE web terminals, confined SFTP, local tunnels, plus `socks5h`/`socks5`/`http`/`https`/WARP proxy pools with exit-IP probes and ephemeral loopback tunnels.
- **Vaults, Proton Pass & browser control:** AES-256-GCM + HKDF v2 vault, native **Proton Pass (`pass-cli`)** integration, QuickJS/TS code-mode MCP sandbox with taint tracking, external `/mcp` server, Cloudflare R2 / Google Drive / GitHub sync, Google Colab execution, and Chrome Extension `v0.5.2` (Side Panel, Ed25519 pairing, HTML citation, Muse AI, and server-side `preencher_cofre` password autofill where agents never see plaintext passwords).

### Current Scope & License

- **Scope:** The Rust server (`servico`), Linux node engine (`motor`), embedded Web/PWA portal, Chrome extension (`v0.5.2`), and Windows Docker/WSL2 compute node are used daily in production (built from source on `x86_64` and `ARM64`). Prebuilt signed release binaries, packaged Tauri 2 / Capacitor 8 native apps, native non-Docker Windows/macOS `motor`, and `1.0` API freeze are on the roadmap. Code and detailed guides are written in Portuguese.
- **License (Source-Available, not open source):** [Sustainable Use License 1.0](LICENSE) (see `NOTICE` and `COMMERCIAL.md`). Free for internal business or personal non-commercial use on your own infrastructure. Selling, reselling, sublicensing, or offering CorpPane as a hosted service requires a commercial license from **Nerd Software House LTDA** (`corppane@nerdofertas.com`). Trademarks are reserved (`TRADEMARKS.md`).
