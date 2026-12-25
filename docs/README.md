# Documentação do CorpPane

Índice central organizado por objetivo. Se você está instalando pela primeira vez com ajuda de uma IA, comece por [`ONBOARDING-IA.md`](../ONBOARDING-IA.md).

---

## 1. Começando e instalando

| Guia | Quando usar |
|---|---|
| [`ONBOARDING-IA.md`](../ONBOARDING-IA.md) | Roteiro interativo completo para instalar e conectar tudo guiado por IA |
| [`instalar.md`](instalar.md) | Instalação manual do nó `motor`, `politica.toml`, adaptadores ACP e serviço `systemd` |
| [`servico.md`](servico.md) | Configuração do servidor `servico`, `servico.toml`, SQLite, autenticação e operador local |
| [`atualizacao-da-fonte.md`](atualizacao-da-fonte.md) | Como atualizar instalações compiladas do código-fonte (`x86_64` e `ARM64`) com backup, `/saude` e rollback automático |
| `scripts/diagnostico-instalacao.sh` | Preflight somente leitura (arquitetura, RAM/swap, Rust, Node, `politica.toml`, adaptadores e `/saude`) |

## 2. Topologia, nós, SSH, proxies e borda

| Guia | Quando usar |
|---|---|
| [`servidores-nos-e-proxies.md`](servidores-nos-e-proxies.md) | Arquitetura de servidores SSH (até 256), múltiplos nós, pools de proxies (`SOCKS5`/`HTTP(S)`/WARP) e túneis |
| [`no-windows-processador.md`](no-windows-processador.md) | Conectar um PC Windows via Docker Desktop/WSL2 como núcleo pesado de processamento |
| [`distribuicao-entre-nos.md`](distribuicao-entre-nos.md) | Ativar distribuição automática de sessões e carga entre VPS e PCs conectados |
| [`rede-e-borda.md`](rede-e-borda.md) | Cloudflare Tunnel, Zero Trust Access (Service Token), WAF, Turnstile e firewall pelo ajudante |
| [`multi-instalacao.md`](multi-instalacao.md) | Multi-instalação, convites de pareamento (`raiz_tls`) e promoção de mestre |

## 3. Agentes de IA, modelos e sessões

| Guia | Quando usar |
|---|---|
| [`agentes.md`](agentes.md) | Provedores ACP suportados em `dados/agentes.toml` (Claude, OpenCode, Codex, Gemini, Grok, Antigravity, DeepSeek) |
| [`contas-compartilhadas.md`](contas-compartilhadas.md) | Contas de time vs pessoais, limites, repasse de chave e isolamento |
| [`anfitriao.md`](anfitriao.md) | Sessões persistentes, adoção pós-reinício e hibernação |
| [`fatia-r-reserva.md`](fatia-r-reserva.md) | Reserva automática e failover no limite de cota |

## 4. Segurança, Cofre, Extensão, Nuvem e Apps

| Guia | Quando usar |
|---|---|
| [`cofre-e-modo-codigo.md`](cofre-e-modo-codigo.md) | Cofre HKDF v2, Proton Pass (`pass-cli`), redação de segredos e sandbox MCP modo código (QuickJS/TS) |
| [`extensao-muse.md`](extensao-muse.md) | Extensão Chrome `v0.5.2`: pareamento Ed25519, `preencher_cofre` e integração Muse AI |
| [`extensao-citar-html.md`](extensao-citar-html.md) | Citação estruturada de elementos HTML pela extensão |
| [`sincronizacao-nuvem.md`](sincronizacao-nuvem.md) | Cloudflare R2, Google Drive e GitHub com offload e streaming por faixa |
| [`biblioteca-apps-plugins.md`](biblioteca-apps-plugins.md) | Biblioteca pública de Apps isolados e Plugins com revisão obrigatória por IA |
| [`hospedagem-por-caminho-apps.md`](hospedagem-por-caminho-apps.md) | Hospedagem de apps por caminho (`/app/`) e identidade |
| [`controle-admin-chat-roadmap.md`](controle-admin-chat-roadmap.md) | Controle administrativo pelo chat (fila S-24 em **Por ti**) e CLI `servico operar` |
| [`integracoes-hermes-openclaw-n8n-paperclip.md`](integracoes-hermes-openclaw-n8n-paperclip.md) | Integrações ACP, MCP e Webhooks com ferramentas externas |
| [`shell-rapido-usuario-por-area.md`](shell-rapido-usuario-por-area.md) | Isolamento de usuário por área no shell rápido |

## 5. Contratos, desenvolvimento e clientes nativos

| Guia | Quando usar |
|---|---|
| [`desenvolvimento.md`](desenvolvimento.md) | Clone limpo, requisitos de memória, testes por crate e gates de CI |
| [`contrato.md`](contrato.md) · [`contrato.schema.json`](contrato.schema.json) | Contrato de protocolo motor ↔ servidor (v1) |
| [`api-v1.schema.json`](api-v1.schema.json) | Esquema completo da API HTTP `/api/v1` |
| [`windows.md`](windows.md) · [`windows-prova-n5.md`](windows-prova-n5.md) | Porte nativo do `motor` no Windows e roteiro de provas |
| [`../desktop/README.md`](../desktop/README.md) · [`../mobile/README.md`](../mobile/README.md) | Cascas nativas Desktop (Tauri 2) e Mobile (Capacitor 8) |
