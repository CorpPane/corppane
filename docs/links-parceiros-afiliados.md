# Links de Parceiros e Afiliados — CorpPane

Checklist prático dos serviços externos, provedores, conectores MCP e projetos de terceiros citados ou integrados no repositório do CorpPane (`catalogo/links-parceiros.json`).

**Como usar este checklist:**
1. Itens com `[x]` já possuem link de indicação ativo em `catalogo/links-parceiros.json`.
2. Para cada item `[ ]` com programa de afiliado/indicação (`Sim` ou `Verificar`), gere o link no painel do parceiro e preencha `url_afiliado` + `"status": "ativo"` em `catalogo/links-parceiros.json`, marcando `[x]` aqui.
3. Provedores que atendem mais de uma frente (ex.: **OpenAI** e **Google Gemini** em IA e Voz; **Cloudflare** em Infraestrutura, Rede e MCP; **GitHub** em Infraestrutura e MCP) aparecem **uma única vez** na categoria principal para evitar IDs duplicados, com todas as ocorrências listadas na coluna **Onde aparece no CorpPane**.

---

## Resumo quantitativo

| Categoria | Total | Ativos | Pendentes (`pendente_link`) | Sem programa conhecido |
|---|---:|---:|---:|---:|
| Voz (STT / TTS) | 4 | 1 | 2 | 1 |
| Modelos, APIs e Agentes de IA | 15 | 0 | 6 | 9 |
| VPS, Cloud, CDN, Armazenamento e Push (`infra`) | 11 | 0 | 5 | 6 |
| Cofres de Senhas (`cofre`) | 4 | 0 | 3 | 1 |
| Rede, Navegadores na Nuvem, Proxies e Túneis (`rede`) | 7 | 0 | 2 | 5 |
| Ferramentas / MCPs Externos e Projetos (`projetos`) | 25 | 0 | 13 | 12 |
| **Total** | **66** | **1** | **31** | **34** |

---

## 1. Voz (STT / TTS)

> Nota: **OpenAI** (Whisper / TTS) e **Google Gemini** (Áudio STT / TTS) também estão integrados em `crates/servico/src/voz.rs` e `Configurações › Voz`, e ficam catalogados na seção **2. Modelos, APIs e Agentes de IA**.

| Status | Serviço | Programa afiliado? | Link oficial | Link de indicação | Onde aparece no CorpPane | Onde o link aparecerá após preencher |
|---|---|---|---|---|---|---|
| `[x]` | **AssemblyAI** (`assemblyai`) | Sim (Cello) | https://www.assemblyai.com | `https://assemblyai.cello.so/b73f5cpgioa` | `crates/servico/src/voz.rs`, `crates/servico/web/ativos/js/lazy/n4t-config-a.js` (Configurações › Voz › STT) | Configurações › Voz (seletor e ajuda do provedor STT AssemblyAI) e `docs/links-parceiros-afiliados.md` |
| `[ ]` | **ElevenLabs** (`elevenlabs`) | Sim (PartnerStack) | https://elevenlabs.io | *(pendente)* | `crates/servico/src/voz.rs`, `crates/servico/web/ativos/js/lazy/n4t-config-a.js` (Configurações › Voz › STT Scribe e TTS) | Configurações › Voz (provedor STT/TTS ElevenLabs) e `docs/links-parceiros-afiliados.md` |
| `[ ]` | **Groq** (`groq`) | Verificar | https://groq.com | *(pendente)* | `crates/servico/src/voz.rs`, `n4t-config-a.js` (STT Whisper Turbo), `c5_cofres.rs`, `dados/agentes.toml` (`GROQ_API_KEY`) | Configurações › Voz (provedor STT Groq) e Conexões › Chaves (inferência `GROQ_`) |
| `[ ]` | **Deepgram** (`deepgram`) | Não conhecido (Startups/Marketplace) | https://deepgram.com | — | `crates/servico/src/voz.rs`, `crates/servico/web/ativos/js/lazy/n4t-config-a.js` (Configurações › Voz › STT Nova) | Configurações › Voz (provedor STT Deepgram, se houver programa futuro) |

---

## 2. Modelos, APIs e Agentes de IA

| Status | Serviço | Programa afiliado? | Link oficial | Link de indicação | Onde aparece no CorpPane | Onde o link aparecerá após preencher |
|---|---|---|---|---|---|---|
| `[ ]` | **Anthropic (Claude / Claude Code)** (`anthropic-claude`) | Verificar | https://www.anthropic.com | *(pendente)* | `agentes_catalogo.rs`, `gasto.rs`, `clis.rs`, `n4t-config-agentes.js`, `mcp-externo.js`, `simbolos-agentes.js`, `docs/agentes.md`, `docs/instalar.md` | Configurações › Agentes (adicionar conta Claude) e Conexões › Integrações › MCP Externo |
| `[ ]` | **xAI (Grok)** (`xai-grok`) | Verificar | https://x.ai | *(pendente)* | `agentes_catalogo.rs`, `gasto.rs`, `clis.rs`, `n4t-config-agentes.js`, `simbolos-agentes.js`, `docs/agentes.md`, `docs/contas-compartilhadas.md` | Configurações › Agentes (adicionar conta Grok) |
| `[ ]` | **OpenRouter** (`openrouter`) | Verificar | https://openrouter.ai | *(pendente)* | `crates/mcp/src/jev_orq.rs`, `c5_cofres.rs`, `docs/agentes.md`, `docs/integracoes-hermes-openclaw-n8n-paperclip.md` | Configurações › Roteador (JEV via OpenRouter) e Conexões › Chaves |
| `[ ]` | **Lyber AI** (`lyber-ai`) | Verificar | https://api.lyber.ai/v1 | *(pendente)* | `n4t-config-agentes.js`, `docs/agentes.md`, `docs/contas-compartilhadas.md`, `dados/agentes.toml` | Configurações › Agentes (variante Lyber no OpenCode) |
| `[ ]` | **Cursor** (`cursor`) | Verificar | https://cursor.com | *(pendente)* | `crates/servico/web/ativos/js/lazy/mcp-externo.js`, `ONBOARDING-IA.md` | Conexões › Integrações › MCP para agentes externos (cliente Cursor) |
| `[ ]` | **Windsurf** (`windsurf`) | Verificar | https://windsurf.com | *(pendente)* | `ONBOARDING-IA.md` | `ONBOARDING-IA.md` e Conexões › Integrações › MCP para agentes externos |
| `[ ]` | **OpenAI (Codex / Whisper / TTS)** (`openai-codex`) | Não conhecido | https://openai.com | — | `voz.rs`, `agentes_catalogo.rs`, `clis.rs`, `n4t-config-a.js`, `n4t-config-agentes.js`, `mcp-externo.js`, `simbolos-agentes.js`, `docs/agentes.md` | Configurações › Agentes (Codex) e Configurações › Voz (Whisper / TTS) |
| `[ ]` | **Google AI (Gemini / Antigravity / Google AI Ultra)** (`google-gemini-antigravity`) | Não conhecido | https://ai.google.dev | — | `voz.rs`, `agentes_catalogo.rs`, `gasto.rs`, `motor-provedor-interno/src/classificador.rs`, `clis.rs`, `n4t-config-a.js`, `n4t-config-agentes.js`, `mcp-externo.js`, `docs/agentes.md` | Configurações › Agentes (Gemini / Antigravity) e Configurações › Voz (Gemini STT/TTS) |
| `[ ]` | **DeepSeek** (`deepseek`) | Não conhecido | https://www.deepseek.com | — | `crates/equipe/src/benchmarks.rs`, `simbolos-agentes.js`, `docs/agentes.md`, `PROVENANCE.md` | Configurações › Agentes e Benchmarks de modelos |
| `[ ]` | **OpenCode (Anomaly)** (`opencode`) | Não conhecido | https://opencode.ai | — | `agentes_catalogo.rs`, `clis.rs`, `n4t-config-agentes.js`, `simbolos-agentes.js`, `docs/agentes.md`, `docs/cofre-e-modo-codigo.md` | Configurações › Agentes (provedor OpenCode) |
| `[ ]` | **Meta Muse AI** (`meta-muse-ai`) | Não conhecido | https://muse.ai | — | `extensao/` (`manifest.json`, `background.js`, `content-muse*.js`, `lib/muse.js`), `modelos_agente.rs`, `mcp.rs`, `chrome.rs`, `muse-sugestao.js`, `n4t-conexoes.js`, `docs/extensao-muse.md`, `catalogo/biblioteca.json` | Extensão Chrome › aba Muse, Conexões › Navegadores e Apps › Biblioteca (Ponte Muse PRO) |
| `[ ]` | **Google Colab** (`google-colab`) | Não conhecido | https://colab.research.google.com | — | `crates/colab/`, `crates/servico/src/colab_rotas.rs`, `colab-painel.js`, `mcp-externo.js` | Conexões › Colab (execução GPU/TPU) |
| `[ ]` | **Artificial Analysis** (`artificial-analysis`) | Não conhecido | https://artificialanalysis.ai | — | `crates/servico/src/benchmarks_sync.rs`, `crates/equipe/src/benchmarks.rs` | Configurações / Equipe › Benchmarks de modelos |
| `[ ]` | **Kaggle Benchmarks** (`kaggle-benchmarks`) | Não conhecido | https://www.kaggle.com/benchmarks | — | `crates/servico/src/benchmarks_sync.rs`, `crates/equipe/src/benchmarks.rs` | Configurações / Equipe › Benchmarks de modelos |
| `[ ]` | **Hugging Face** (`huggingface`) | Não conhecido | https://huggingface.co | — | `crates/conectores/src/conectores_catalogo.rs` (`https://huggingface.co/mcp`), `c5_cofres.rs` | Conexões › Conectores (catálogo MCP Hugging Face) |

---

## 3. VPS, Cloud, CDN, Armazenamento e Push (`infra`)

| Status | Serviço | Programa afiliado? | Link oficial | Link de indicação | Onde aparece no CorpPane | Onde o link aparecerá após preencher |
|---|---|---|---|---|---|---|
| `[ ]` | **Cloudflare** (Tunnel, Access, WAF, Turnstile, R2, DNS, Workers, DoH, MCP) (`cloudflare`) | Verificar | https://www.cloudflare.com | *(pendente)* | `borda.rs`, `borda_cloudflare.rs`, `borda_access.rs`, `borda_turnstile.rs`, `backup_r2_s3.rs`, `crates/nuvem-arquivos/`, `servidores/src/transporte.rs`, `conectores_catalogo.rs`, `n4t-borda.js`, `n4t-config-b.js`, `nuvem-arquivos.js`, `login-cli.js`, `extensao/lib/dominios.js`, `docs/rede-e-borda.md`, `docs/sincronizacao-nuvem.md`, `ONBOARDING-IA.md` | Rede › Borda, Configurações › Onde roda (Backup R2), Conexões › Nuvem e Conexões › Conectores |
| `[ ]` | **Supabase** (`supabase`) | Sim | https://supabase.com | *(pendente)* | `crates/conectores/src/conectores_catalogo.rs` (`mcp.supabase.com/mcp`), `descoberta.rs`, `c5_cofres.rs` | Conexões › Conectores (catálogo MCP Supabase) |
| `[ ]` | **Neon** (`neon`) | Sim | https://neon.com | *(pendente)* | `crates/conectores/src/conectores_catalogo.rs` (`mcp.neon.tech/mcp`), `descoberta.rs` | Conexões › Conectores (catálogo MCP Neon) |
| `[ ]` | **Amazon Web Services (AWS)** (`aws`) | Verificar | https://aws.amazon.com | *(pendente)* | `conectores_catalogo.rs` (`knowledge-mcp.global.api.aws`), `nuvem-arquivos` (S3 SigV4), `descoberta.rs`, `docs/sincronizacao-nuvem.md` | Conexões › Conectores (AWS Documentação MCP) e Conexões › Nuvem (S3 compatível) |
| `[ ]` | **Oracle Cloud** (`oracle-cloud`) | Verificar | https://www.oracle.com/cloud/ | *(pendente)* | `crates/servico/web/ativos/js/lazy/proxies-painel.js` (placeholders `Oracle SP` / `São Paulo · Oracle`) | Conexões › Proxies (referência de provedor VPS) |
| `[ ]` | **Google Drive / Google Cloud OAuth & DNS** (`google-drive`) | Não conhecido | https://drive.google.com | — | `crates/nuvem-arquivos/src/google_drive.rs`, `crates/colab/src/oauth.rs`, `nuvem-arquivos.js`, `extensao/lib/dominios.js` (`dns.google`), `docs/sincronizacao-nuvem.md` | Conexões › Nuvem (destino Google Drive) |
| `[ ]` | **GitHub** (`github`) | Não conhecido | https://github.com | — | `crates/nuvem-arquivos/src/github.rs`, `conectores_catalogo.rs`, `login-cli.js`, `nuvem-arquivos.js`, `n4t-apps.js`, `catalogo/biblioteca.json`, `docs/sincronizacao-nuvem.md`, `docs/biblioteca-apps-plugins.md`, `ONBOARDING-IA.md` | Configurações › Agentes (GitHub nas máquinas), Conexões › Nuvem, Conexões › Conectores e Apps › Biblioteca |
| `[ ]` | **Google Firebase (FCM) & Android Key Attestation** (`firebase-fcm`) | Não conhecido | https://firebase.google.com | — | `crates/clientes-nativos/src/push_fcm.rs`, `atestacao_android.rs`, `mobile/android/`, `mobile/README.md` | Documentação Mobile / Avisos e aparelhos (infraestrutura push Android) |
| `[ ]` | **Apple Push Notification service (APNs) & TestFlight** (`apple-apns`) | Não conhecido | https://developer.apple.com | — | `crates/clientes-nativos/src/push_apns.rs`, `mobile/ios/`, `mobile/ci/mobile-ios-testflight.yml`, `mobile/README.md` | Documentação Mobile / Avisos e aparelhos (infraestrutura push iOS) |
| `[ ]` | **Microsoft Learn** (`microsoft-learn`) | Não conhecido | https://learn.microsoft.com | — | `crates/conectores/src/conectores_catalogo.rs` (`learn.microsoft.com/api/mcp`), `docs/windows.md` | Conexões › Conectores (catálogo MCP Microsoft Learn) |
| `[ ]` | **Docker** (`docker`) | Não conhecido | https://www.docker.com | — | `crates/ajudante/src/isolamento.rs`, `ajudante-fio/src/validadores.rs`, `arquivos_e_previas.rs`, `docs/rede-e-borda.md`, `docs/servico.md`, `ONBOARDING-IA.md` | `ONBOARDING-IA.md` e Apps / Publicados (modo contêiner) |

---

## 4. Cofres de Senhas Externos (`cofre`)

| Status | Serviço | Programa afiliado? | Link oficial | Link de indicação | Onde aparece no CorpPane | Onde o link aparecerá após preencher |
|---|---|---|---|---|---|---|
| `[ ]` | **Proton Pass** (`proton-pass`) | Sim (PartnerStack / CJ) | https://proton.me/pass | *(pendente)* | `c5_cofres.rs`, `arquivos-eventos/src/c5/repositorio.rs`, `n4t-conexoes.js` (Conexões › Chaves), `docs/cofre-e-modo-codigo.md`, `docs/servico.md`, `ONBOARDING-IA.md`, `catalogo/biblioteca.json` | Conexões › Chaves › Conectar cofre externo (Proton Pass) e Onboarding |
| `[ ]` | **1Password** (`1password`) | Sim (CJ Affiliate) | https://1password.com | *(pendente)* | `c5_cofres.rs`, `arquivos-eventos/src/c5/repositorio.rs`, `n4t-conexoes.js` (Conexões › Chaves), `docs/cofre-e-modo-codigo.md`, `docs/servico.md`, `ONBOARDING-IA.md`, `catalogo/biblioteca.json` | Conexões › Chaves › Conectar cofre externo (1Password) e Onboarding |
| `[ ]` | **LastPass** (`lastpass`) | Sim (Impact) | https://www.lastpass.com | *(pendente)* | `arquivos-eventos/src/c5/repositorio.rs`, `n4t-conexoes.js` (Conexões › Chaves), `docs/servico.md`, `ONBOARDING-IA.md`, `catalogo/biblioteca.json` | Conexões › Chaves › Conectar cofre externo (LastPass) e Onboarding |
| `[ ]` | **Bitwarden** (`bitwarden`) | Não conhecido (MSP/Revenda) | https://bitwarden.com | — | `arquivos-eventos/src/c5/repositorio.rs`, `n4t-conexoes.js` (Conexões › Chaves), `docs/servico.md`, `ONBOARDING-IA.md`, `catalogo/biblioteca.json` | Conexões › Chaves › Conectar cofre externo (Bitwarden, caso aderido como parceiro) |

---

## 5. Rede, Navegadores na Nuvem, Proxies e Túneis (`rede`)

| Status | Serviço | Programa afiliado? | Link oficial | Link de indicação | Onde aparece no CorpPane | Onde o link aparecerá após preencher |
|---|---|---|---|---|---|---|
| `[ ]` | **Browser Use** (`browser-use`) | Verificar | https://browser-use.com | *(pendente)* | `crates/navegadores/src/nuvem_provedores.rs` (`api.browser-use.com`), `nuvem.rs`, `regras/topicos/nuvem.md`, `n4t-conexoes.js` | Conexões › Navegadores › Na nuvem (cadastro de chave Browser Use) |
| `[ ]` | **Tailscale** (`tailscale`) | Verificar | https://tailscale.com | *(pendente)* | `crates/servico/src/borda.rs` (`TipoBorda::Tailscale`), `dominios_e_proxy.rs` (`ts.net`), `docs/rede-e-borda.md` | Rede › Borda (opção Rede privada Tailscale ou VPN) |
| `[ ]` | **Browserbase** (`browserbase`) | Não conhecido (Startups/Perks) | https://www.browserbase.com | — | `crates/navegadores/src/nuvem_provedores.rs` (`api.browserbase.com`), `nuvem.rs`, `mcp.rs`, `regras/topicos/nuvem.md`, `n4t-conexoes.js` | Conexões › Navegadores › Na nuvem (cadastro de chave Browserbase) |
| `[ ]` | **Cloudflare WARP** (`cloudflare-warp`) | Não conhecido | https://one.one.one.one | — | `crates/navegadores/src/c7/obscura_warp.rs`, `ajudante/src/servidor.rs`, `ajudante-fio/src/protocolo.rs`, `proxies-painel.js` (origem `warp`), `docs/rede-e-borda.md` | Conexões › Proxies e Rede › Borda (rota de saída WARP) |
| `[ ]` | **Caddy** (`caddy`) | Não conhecido | https://caddyserver.com | — | `crates/servico/src/borda.rs` (`TipoBorda::ProxyProprio`), `docs/rede-e-borda.md` | Rede › Borda (documentação Proxy próprio) |
| `[ ]` | **Nginx** (`nginx`) | Não conhecido | https://nginx.org | — | `crates/servico/src/borda.rs` (`TipoBorda::ProxyProprio`), `docs/rede-e-borda.md`, `ONBOARDING-IA.md` | Rede › Borda e `ONBOARDING-IA.md` (documentação Proxy próprio) |
| `[ ]` | **ipify** (`ipify`) | Não conhecido | https://www.ipify.org | — | `crates/servico/src/proxies_rotas.rs` (`https://api.ipify.org?format=json`) | Conexões › Proxies (sonda padrão de IP de saída) |

---

## 6. Ferramentas / MCPs Externos e Projetos de Terceiros (`projetos`)

> Nota: **Cloudflare**, **GitHub**, **Hugging Face**, **Supabase**, **Neon**, **AWS** e **Microsoft Learn** também fazem parte do catálogo oficial de conectores MCP (`crates/conectores/src/conectores_catalogo.rs`), catalogados em `ia` e `infra`.

| Status | Serviço / Projeto | Programa afiliado? | Link oficial | Link de indicação | Onde aparece no CorpPane | Onde o link aparecerá após preencher |
|---|---|---|---|---|---|---|
| `[ ]` | **n8n** (`n8n`) | Sim (PartnerStack) | https://n8n.io | *(pendente)* | `conectores_catalogo.rs` (MCP Server Trigger), `docs/integracoes-hermes-openclaw-n8n-paperclip.md` | Conexões › Conectores (modelo MCP n8n) e `docs/integracoes-hermes-openclaw-n8n-paperclip.md` |
| `[ ]` | **Composio** (`composio`) | Sim (Dub Partner) | https://composio.dev | *(pendente)* | `conectores_catalogo.rs` (`connect.composio.dev/mcp`), `c5_cofres.rs`, `descoberta.rs`, `regras/topicos/conectores.md` | Conexões › Conectores (cartão do modelo MCP Composio) |
| `[ ]` | **Firecrawl** (`firecrawl`) | Sim (Dub Partner) | https://www.firecrawl.dev | *(pendente)* | `conectores_catalogo.rs` (`mcp.firecrawl.dev/v2/mcp`), `descoberta.rs` | Conexões › Conectores (cartão do modelo MCP Firecrawl) |
| `[ ]` | **Apify** (`apify`) | Sim (FirstPromoter) | https://apify.com | *(pendente)* | `conectores_catalogo.rs` (`mcp.apify.com`) | Conexões › Conectores (cartão do modelo MCP Apify) |
| `[ ]` | **monday.com** (`monday`) | Sim (PartnerStack) | https://monday.com | *(pendente)* | `conectores_catalogo.rs` (`mcp.monday.com/mcp`) | Conexões › Conectores (cartão do modelo MCP monday.com) |
| `[ ]` | **Notion** (`notion`) | Sim | https://www.notion.com | *(pendente)* | `conectores_catalogo.rs` (`mcp.notion.com/mcp`), `c5_cofres.rs`, `descoberta.rs` | Conexões › Conectores (cartão do modelo MCP Notion) |
| `[ ]` | **Linear** (`linear`) | Verificar | https://linear.app | *(pendente)* | `conectores_catalogo.rs` (`mcp.linear.app/mcp`), `descoberta.rs` | Conexões › Conectores (cartão do modelo MCP Linear) |
| `[ ]` | **Postman** (`postman`) | Verificar | https://www.postman.com | *(pendente)* | `conectores_catalogo.rs` (`mcp.postman.com/minimal`) | Conexões › Conectores (cartão do modelo MCP Postman) |
| `[ ]` | **Stripe** (`stripe`) | Verificar | https://stripe.com | *(pendente)* | `conectores_catalogo.rs` (`mcp.stripe.com`), `c5_cofres.rs`, `descoberta.rs`, `gatilhos.rs`, `regras/topicos/conectores.md` | Conexões › Conectores (cartão do modelo MCP Stripe) |
| `[ ]` | **Mercado Pago** (`mercadopago`) | Verificar | https://www.mercadopago.com.br | *(pendente)* | `conectores_catalogo.rs` (`mcp.mercadopago.com/mcp`) | Conexões › Conectores (cartão do modelo MCP Mercado Pago) |
| `[ ]` | **Context7 (Upstash)** (`context7`) | Verificar | https://context7.com | *(pendente)* | `conectores_catalogo.rs` (`mcp.context7.com/mcp`) | Conexões › Conectores (cartão do modelo MCP Context7) |
| `[ ]` | **Intercom** (`intercom`) | Verificar | https://www.intercom.com | *(pendente)* | `conectores_catalogo.rs` (`mcp.intercom.com/mcp`) | Conexões › Conectores (cartão do modelo MCP Intercom) |
| `[ ]` | **PostHog** (`posthog`) | Verificar | https://posthog.com | *(pendente)* | `conectores_catalogo.rs` (`mcp.posthog.com/mcp`), `descoberta.rs` | Conexões › Conectores (cartão do modelo MCP PostHog) |
| `[ ]` | **Zapier** (`zapier`) | Não conhecido (apenas Integration/Solution Partners) | https://zapier.com | — | `conectores_catalogo.rs` (`mcp.zapier.com/api/v1/connect`) | Conexões › Conectores (cartão do modelo MCP Zapier) |
| `[ ]` | **Exa** (`exa`) | Não conhecido | https://exa.ai | — | `conectores_catalogo.rs` (`mcp.exa.ai/mcp`), `descoberta.rs` | Conexões › Conectores (cartão do modelo MCP Exa) |
| `[ ]` | **Tavily** (`tavily`) | Não conhecido | https://tavily.com | — | `conectores_catalogo.rs` (`mcp.tavily.com/mcp/`), `descoberta.rs` | Conexões › Conectores (cartão do modelo MCP Tavily) |
| `[ ]` | **DeepWiki (Devin / Cognition)** (`deepwiki`) | Não conhecido | https://deepwiki.com | — | `conectores_catalogo.rs` (`mcp.deepwiki.com/mcp`) | Conexões › Conectores (cartão do modelo MCP DeepWiki) |
| `[ ]` | **Hermes Agent (Nous Research)** (`hermes-agent`) | Não conhecido | https://github.com/NousResearch/hermes-agent | — | `docs/integracoes-hermes-openclaw-n8n-paperclip.md` | `docs/integracoes-hermes-openclaw-n8n-paperclip.md` (especificação ACP) |
| `[ ]` | **OpenClaw** (`openclaw`) | Não conhecido | https://openclaw.ai | — | `docs/integracoes-hermes-openclaw-n8n-paperclip.md`, `crates/equipe/src/benchmarks.rs` (`openclaw-foundation/shellbench`) | `docs/integracoes-hermes-openclaw-n8n-paperclip.md` (especificação ACP/API) |
| `[ ]` | **Paperclip** (`paperclip`) | Não conhecido | https://github.com/paperclipai/paperclip | — | `docs/integracoes-hermes-openclaw-n8n-paperclip.md` | `docs/integracoes-hermes-openclaw-n8n-paperclip.md` (adaptador HTTP/REST) |
| `[ ]` | **fastsh (`QwinkleTee/fastsh`)** (`fastsh`) | Não conhecido (OSS MIT) | https://github.com/QwinkleTee/fastsh | — | `crates/shell-rapido/README.md` | `crates/shell-rapido/README.md` e `PROVENANCE.md` |
| `[ ]` | **Agent Client Protocol (ACP)** (`agent-client-protocol`) | Não conhecido (Padrão aberto) | https://agentclientprotocol.com | — | `README.md`, `crates/motor-acp/`, `PROVENANCE.md` | `README.md` e documentação técnica do motor ACP |
| `[ ]` | **Model Context Protocol (MCP)** (`model-context-protocol`) | Não conhecido (Padrão aberto) | https://modelcontextprotocol.io | — | `conectores_catalogo.rs`, `crates/mcp/`, `PROVENANCE.md` | Conexões › Conectores (modelo Endereço próprio) e docs MCP |
| `[ ]` | **LobeHub Icons (`@lobehub/icons-static-svg`)** (`lobe-icons`) | Não conhecido (OSS MIT) | https://github.com/lobehub/lobe-icons | — | `crates/servico/web/ativos/js/lazy/simbolos-agentes.js`, `PROVENANCE.md` | `PROVENANCE.md` e `THIRD-PARTY-NOTICES.md` |
| `[ ]` | **Playwright** (`playwright`) | Não conhecido (OSS Apache-2.0) | https://playwright.dev | — | `crates/navegadores/src/cookies_util.rs`, `browser-cartao.js`, `docs/desenvolvimento.md` | `docs/desenvolvimento.md` (testes E2E opcionais) |
