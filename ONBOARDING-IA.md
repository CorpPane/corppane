# Onboarding Interativo por IA — CorpPane

> Se você recebeu apenas a URL deste repositório (`https://github.com/CorpPane/corppane`) com o pedido *"quero instalar o CorpPane"*, siga exatamente este roteiro interativo. **Não pule perguntas**: faça a entrevista curta por etapas e só execute cada bloco depois da resposta da pessoa usuária.

---

## Princípio deste fluxo

1. Nunca pedir segredos, tokens, senhas ou credenciais em chat (tudo entra por terminal local, cofre ou `stdin`).
2. Antes de compilar ou subir serviços, descobrir a topologia desejada.
3. Toda instalação de App isolado ou Plugin externo da Biblioteca (`catalogo/biblioteca.json`) passa por auditoria de código em leitura antes de executar.

---

## Passo 1 — Entrevista rápida de topologia (faça estas 4 perguntas juntas)

Pergunte à pessoa antes de rodar qualquer instalação:

1. **Onde o servidor principal (`servico`) vai rodar?**
   - **A. Local na própria máquina** (`localhost`, Linux / WSL2 / Docker).
   - **B. VPS Linux dedicado** (ex.: Ubuntu/Debian com `systemd`, IP público ou privado).
   - **C. VPS + nós auxiliares** (servidor principal na VPS e PCs Windows/macOS/Linux extras como nós conectados, ex.: nó Windows `PRINCIPAL1` em modo ponte segura).
2. **Como você quer acessar o portal web externamente?**
   - **A. Só local** (`http://127.0.0.1:PORTA` ou rede interna).
   - **B. Cloudflare Tunnel (`cloudflared`) + Cloudflare Access (Zero Trust / Service Token)** — recomendado para VPS sem abrir portas públicas diretamente.
   - **C. Proxy reverso próprio (Nginx/Caddy) ou Cloudflare Worker na borda**.
3. **Você quer conectar um Cloudflare Worker para borda, proxies ou páginas estáticas publicadas?**
   - **Não** (tudo direto no servidor Rust).
   - **Sim** (configure `/conexoes/borda` ou `/redes` após subir o servidor).
4. **Quais cofres externos e MCP externo quer ativar já no início?**
   - Cofre padrão embutido: **Cofre Local HKDF** (`local_hkdf`).
   - Cofres externos suportados nativamente: **Proton Pass** (`proton_pass`), **1Password** (`onepassword`), **LastPass** (`lastpass`), **Bitwarden** (`bitwarden`).
   - **MCP Externo** (Claude Desktop, Codex, Cursor, Windsurf, OpenCode): inclui `orq_muse`, `orq_chrome`, `orq_proxies`, `orq_nuvem` e `orq_desktop`.

---

## Passo 2 — Pré-requisitos e build conforme a resposta

### 2A. Pré-requisitos do servidor (`servico` + `motor`)
- **Linux x86_64** (ou Docker Linux com `rust-toolchain.toml` **1.99.1**).
- **Node.js 22+** (scripts de esquema/hashes, testes e adaptadores ACP).
- `openssl`, `curl`, `jq`, `git`.

### 2B. Compilar servidor e motor
```bash
cargo build --release --bin servico --bin motor --locked
```
Ou para testar uma pilha local completa offline na máquina primeiro:
```bash
cargo build --release
scripts/pilha-local.sh
```

---

## Passo 3 — Configuração por topologia escolhida

### Cenário A — Instalação 100% local
1. Crie a pasta de dados e configuração mínima (`docs/servico.md`).
2. Configure `~/.config/motor/politica.toml` conforme `docs/instalar.md` com suas `pastas_permitidas` reais.
3. Suba `servico` e pareie o `motor` local em loopback (`127.0.0.1`).

### Cenário B — VPS Linux (produção pessoal ou de time)
1. Provisione usuário dedicado no Linux (`systemd` + `cgroup v2`, sem rodar agente como root).
2. Instale `servico` e configure `[navegador]`, `[cadernos.*]` e limites em `servico.toml` (veja `docs/servico.md`).
3. Instale e ative o serviço de usuário do `motor` (`scripts/instalar-servico.sh` e `loginctl enable-linger`).
4. Pareie o nó da VPS na interface **Conexões › Servidores › Parear**.

### Cenário C — PC extra como nó Windows (`PRINCIPAL1` / nós adicionais)
1. Na máquina Windows:
   - Mantenha a lista explícita de pastas autorizadas (`pastas_permitidas`, ex.: `E:\MeuWorkspace`, `C:\wt`).
   - O executor seguro (`desktop/src/no_ponte.rs` e conector local) **recusa** tarefas com `cwd` vazio, travessia `..`, diretórios fora de `pastas_permitidas` e tarefas legadas protegidas (`id <= 864`).
2. Se houver **Cloudflare Access** protegendo o servidor, configure Service Token (`CF-Access-Client-Id` e `CF-Access-Client-Secret`) + token do nó (`x-orq-desktop-token`).
3. Confirme que o nó aparece conectado em **Conexões › Servidores** e respondendo heartbeat HTTP 200.

---

## Passo 4 — Rede e borda Cloudflare (Tunnel, Access e Worker)

### Com Cloudflare Tunnel + Cloudflare Access
1. Instale e autentique `cloudflared` na VPS criando um túnel apontando para `http://127.0.0.1:<PORTA_SERVICO>`.
2. Crie uma aplicação Access protegendo o hostname do portal (ex.: `corppane.seudominio.com`).
3. Para nós remotos e automações sem browser (OAuth interativo nunca deve ser usado em automação), crie um **Service Token** no Cloudflare Zero Trust (`Access > Service Auth > Service Tokens`) com política `Service Auth` no app.
4. No CorpPane, abra **Conexões › Rede** / **Borda** para revisar status e proxies conectados (`orq_proxies`).

### Com Cloudflare Worker (opcional)
- Use Worker apenas se precisar rotear subdomínios de apps publicados, edge caching ou proxy de entrada customizado sobre o túnel. Não é obrigatório para rodar o CorpPane completo.

---

## Passo 5 — Cofres, Chaves e Destinos de Nuvem

1. Abra **Conexões › Chaves**.
2. Use a busca instantânea para filtrar chaves por nome ou escopo e **Adicionar chave** diretamente no cofre desejado.
3. Em **Conectar ou criar cofre**, você pode:
   - Criar cofres locais criptografados com HKDF (`local_hkdf`).
   - Conectar cofres externos suportados: **Proton Pass** (`pass-cli`), **1Password** (`op`), **LastPass** (`lpass`) ou **Bitwarden** (`bw`), e clicar em **Testar** (`POST /api/v1/conexoes/cofres/{id}/testar`) para validar o HKDF + presença do CLI no nó.

---

## Passo 6 — MCP Externo (incluindo `orq_muse`)

1. No portal, abra a seção de **MCP Externo** e gere um token com o escopo adequado (`leitura` ou `execucao`).
2. Ferramentas disponíveis ao agente externo conforme escopo:
   - Escopo completo de leitura + ferramentas de navegação e mídia (`orq_muse`, `orq_chrome`), proxies (`orq_proxies`), nuvem (`orq_nuvem`) e nós desktop (`orq_desktop`).
3. Aponte seu cliente MCP (`claude mcp add`, `.mcp.json` ou Codex) para `/mcp` com `Authorization: Bearer <TOKEN_EXTERNO>`.

---

## Passo 7 — Apps, Plugins, Biblioteca e Atualizações

1. **Apps vs Plugins (`docs/biblioteca-apps-plugins.md`)**:
   - **Apps** rodam em processo/endereço isolado, com preview/ícone próprio (`/api/v1/apps/{app}/icone`) e podem abrir na aba, **Ao lado** (split view) ou em **Nova janela**.
   - **Plugins** integram diretamente no núcleo/portal do CorpPane.
2. **Regra obrigatória de instalação (`catalogo/biblioteca.json`)**:
   - Em **Apps › Biblioteca**, clicar em **Instalar com revisão de IA** (ou informar um repositório customizado) abre o prompt de revisão no chat.
   - **Você (IA)** deve primeiro inspecionar/clonar o repositório em leitura, auditar código, permissões e segredos, resumir os riscos à pessoa usuária e **aguardar confirmação explícita** antes de instalar.
3. **Atualização de versão**:
   - Em **Configurações › Atualizações**, verifique novas versões e acione **Aplicar atualização** (`POST /api/v1/config/atualizacoes/aplicar`).

---

## Passo 8 — Verificação Final da Instalação

Execute e confira antes de declarar concluído:

- `GET /api/v1/areas` respondendo autenticado no portal;
- Pelo menos 1 nó conectado em **Conexões › Servidores**;
- `Testar` OK em **Conexões › Chaves** no cofre ativo;
- `node scripts/validar-esquema-api-v1.mjs` e `node scripts/portal-n1b.mjs --conferir` passando sem divergências se houver alterações locais no código;
- Ferramenta `orq_muse` listada no endpoint MCP externo caso haja sessão Chrome pareada.
