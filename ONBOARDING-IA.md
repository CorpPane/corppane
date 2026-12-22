# Onboarding Interativo por IA — CorpPane

> Se você recebeu apenas a URL deste repositório (`https://github.com/CorpPane/corppane`) com o pedido *"quero instalar o CorpPane"*, siga exatamente este roteiro interativo. **Não pule perguntas**: faça a entrevista curta por etapas e só execute cada bloco depois da resposta da pessoa usuária.

---

## Princípio deste fluxo

1. Nunca pedir segredos, tokens, senhas ou credenciais em chat (tudo entra por terminal local, Cofre, arquivo `.env` em pasta autorizada ou `stdin`).
2. Antes de compilar ou subir serviços, descobrir a topologia desejada (servidor principal, múltiplos nós, servidores SSH, pools de proxies e borda).
3. Toda instalação de App isolado ou Plugin externo da Biblioteca (`catalogo/biblioteca.json`) passa por auditoria de código em leitura antes de executar.

---

## Passo 1 — Entrevista rápida de topologia (faça estas 5 perguntas juntas)

Pergunte à pessoa antes de rodar qualquer instalação:

1. **Onde o servidor principal (`servico`) vai rodar e quantos nós você quer conectar?**
   - **A. Local na própria máquina** (`localhost`, Linux / WSL2 / Docker).
   - **B. VPS Linux dedicada** (ex.: Ubuntu/Debian com `systemd`, IP público ou privado).
   - **C. VPS leve 24/7 + PC desktop como núcleo pesado de processamento (recomendado para economizar na VPS):** servidor principal + rotinas 24/7 numa VPS enxuta, e um ou mais PCs Windows/Linux potentes conectados como nós pareados para compilações, testes, mídia e sessões pesadas com `[distribuicao] ligada = true`.
2. **Como você quer acessar o portal web externamente?**
   - **A. Só local** (`http://127.0.0.1:PORTA` ou rede interna).
   - **B. Cloudflare Tunnel (`cloudflared`) + Cloudflare Access (Zero Trust / Service Token)** — recomendado para VPS sem abrir portas públicas diretamente.
   - **C. Proxy reverso próprio (Nginx/Caddy) ou Cloudflare Worker na borda**.
3. **Quais servidores SSH remotos e pools de proxies você quer conectar?**
   - **Servidores SSH (`docs/servidores-nos-e-proxies.md`):** conexão direta, `ProxyJump` / Bastion (até 2 saltos) ou `cloudflared_access`, com telemetria, SFTP, terminal web SSE e túneis locais.
   - **Proxies de saída (`orq_proxies`):** pool de proxies `socks5h`, `socks5`, `http`, `https` e/ou Cloudflare WARP local para egress por região ou IP separado.
   - **Nenhum agora** (pode adicionar depois pelo portal, pelo chat com aprovação S-24 ou via `servico operar`).
4. **Você quer conectar um Cloudflare Worker para borda, proxies ou páginas estáticas publicadas?**
   - **Não** (tudo direto no servidor Rust).
   - **Sim** (configure **Conexões › Rede / Borda** após subir o servidor; veja [`docs/rede-e-borda.md`](docs/rede-e-borda.md)).
5. **Quais cofres externos e MCP externo quer ativar já no início?**
   - Cofre padrão embutido: **Cofre Local HKDF** (`local_hkdf`).
   - Cofres externos suportados nativamente: **Proton Pass** (`proton_pass`), **1Password** (`onepassword`), **LastPass** (`lastpass`), **Bitwarden** (`bitwarden`).
   - **MCP Externo** (Claude Desktop, Codex, Cursor, Windsurf, OpenCode): escopos `leitura`, `conhecimento` e `execucao` (incluindo `orq_muse`, `orq_chrome`, `orq_proxies`, `orq_nuvem` e `orq_desktop`).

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

## Passo 3 — Configuração por topologia escolhida (servidor e múltiplos nós)

### Cenário A — Instalação 100% local
1. Crie a pasta de dados e a configuração mínima (`docs/servico.md`).
2. Configure `~/.config/motor/politica.toml` conforme `docs/instalar.md` com suas `pastas_permitidas` reais.
3. Suba `servico` e pareie o `motor` local em loopback (`127.0.0.1`).

### Cenário B — VPS Linux (produção pessoal ou de time)
1. Provisione usuário dedicado no Linux (`systemd` + `cgroup v2`, sem rodar agente como root).
2. Instale `servico` e configure `[navegador]`, `[cadernos.*]` e limites em `servico.toml` (veja `docs/servico.md`).
3. Instale e ative o serviço de usuário do `motor` (`scripts/instalar-servico.sh` e `loginctl enable-linger`).
4. Pareie o nó da VPS na interface **Conexões › Nós** (ou via `motor parear --convite -`).

### Cenário C — VPS leve 24/7 + PC desktop como núcleo pesado (ou outras VPS Linux)
1. **Para novas VPS/workstations Linux:** repita a instalação do `motor` em cada máquina (`docs/instalar.md`), usando sempre um convite de pareamento novo (`corppane-convite:...`) gerado no portal — o convite embute `raiz_tls` no `pareamento.json` e evita sobrescrever `SSL_CERT_FILE` com uma CA isolada (o que bloquearia HTTPS público nas pontes MCP).
2. **Para PC Windows como núcleo de processamento para tarefas pesadas + ponte desktop (`docs/no-windows-processador.md`):**
   - Suba o nó processador Linux no Docker Desktop + WSL2 com `deploy/no-windows/iniciar-no-processador.ps1` (ex.: `-NomeNo "pc-principal-win"`), mantendo a lista explícita de pastas autorizadas (`pastas_permitidas`, ex.: `C:\projetos\meu-workspace`, `C:\wt`). Isso permite manter uma VPS econômica para o servidor 24/7 enquanto builds, testes e tarefas pesadas rodam na CPU/RAM do PC desktop.
   - Se usar o conector desktop (`deploy/no-windows/no-conector.mjs` e `desktop/src/no_ponte.rs`), ele **recusa** tarefas com `cwd` vazio, travessia `..`, diretórios fora de `pastas_permitidas` e tarefas legadas protegidas (`id <= 864`).
   - Se houver **Cloudflare Access** protegendo o servidor, configure Service Token (`CF-Access-Client-Id` e `CF-Access-Client-Secret`) + token do nó (`x-orq-desktop-token`).
   - **Contas de IA em múltiplos nós:** para provedores com OAuth de refresh token rotativo (como assinatura do Claude), faça o login **independentemente em cada nó** (ou use `chave_api`). Nunca copie `.credentials.json` da VPS para o PC — a renovação em um nó invalida a cópia do outro.
3. **Ativar distribuição de carga entre os nós (`docs/distribuicao-entre-nos.md`):**
   - Vincule cada nó às áreas desejadas (`PUT /api/v1/nos/{no}/areas/{area}` ou pela tela).
   - Em `servico.toml`, adicione:
     ```toml
     [distribuicao]
     ligada = true
     max_nos_por_abertura = 3
     ```
   - Reinicie o `servico` e confirme que todos os nós aparecem `conectado` no portal.

---

## Passo 4 — Rede e borda Cloudflare (Tunnel, Access e Worker)

### Com Cloudflare Tunnel + Cloudflare Access
1. Instale e autentique `cloudflared` na VPS criando um túnel apontando para `http://127.0.0.1:<PORTA_SERVICO>`.
2. Crie uma aplicação Access protegendo o hostname do portal (ex.: `corppane.seudominio.com`).
3. Para nós remotos e automações sem browser (OAuth interativo nunca deve ser usado em automação), crie um **Service Token** no Cloudflare Zero Trust (`Access > Service Auth > Service Tokens`) com política `Service Auth` no app.
4. No CorpPane, abra **Conexões › Rede / Borda** para revisar status, regras e proxy WARP (`docs/rede-e-borda.md`).

### Com Cloudflare Worker (opcional)
- Use Worker apenas se precisar rotear subdomínios de apps publicados, edge caching ou proxy de entrada customizado sobre o túnel. Não é obrigatório para rodar o CorpPane completo.

---

## Passo 5 — Conectar vários servidores SSH e pools de proxies

Guia completo: [`docs/servidores-nos-e-proxies.md`](docs/servidores-nos-e-proxies.md) e [`docs/controle-admin-chat-roadmap.md`](docs/controle-admin-chat-roadmap.md).

### 5A. Servidores SSH remotos (até 256 por instalação)
1. Cadastre pela tela (**Conexões › Servidores**), pelo chat em conversa local de administrador (`orq_servidor_gerenciar`, com confirmação S-24 em **Por ti › Envios**) ou pelo operador local sem tela:
   ```bash
   servico operar servidor criar --config servico.toml --pessoa admin ...
   servico operar servidor sondar-host-key --config servico.toml --pessoa admin ...
   servico operar servidor confirmar-chave --config servico.toml --pessoa admin ...
   servico operar servidor sondar --config servico.toml --pessoa admin ...
   ```
2. Escolha o transporte adequado: `direto`, `proxy_jump` (até 2 saltos com criptografia fim a fim, sem `ForwardAgent`) ou `cloudflared_access`.
3. Por padrão (`gerada_cofre`), o CorpPane gera a chave Ed25519 dentro do Cofre e exibe a chave pública para adicionar em `~/.ssh/authorized_keys` no servidor de destino. Se importar chave existente via CLI, use **sempre** `--chave-privada-stdin` (nunca em argumento).
4. Confirme a impressão digital `SHA256:` do host antes de liberar uso e ajuste o perfil por pessoa/agente (`nenhum`, `somente_leitura`, `operar_com_aprovacao` ou `operar`).

### 5B. Pools de proxies conectados (`socks5h`, `socks5`, `http`, `https`, WARP)
1. Cadastre pela tela (**Conexões › Proxies**), pelo chat em conversa local de administrador (`orq_proxies` com aprovação S-24) ou via CLI local:
   ```bash
   servico operar proxy criar --config servico.toml --pessoa admin --nome "Proxy BR" --protocolo socks5h --host proxy.exemplo --porta 1080 --senha-cofre MINHA_CHAVE
   servico operar proxy testar-todos --config servico.toml --pessoa admin
   ```
2. Marque `permitir_agentes` apenas nos proxies liberados para os agentes. As senhas ficam cifradas no Cofre v2 (`EscopoCofre::Personalizado("proxies")`), nunca expostas aos agentes.
3. Para CLIs ou scripts que exigem `HTTP_PROXY`/`HTTPS_PROXY`, os agentes usam `orq_proxies` (`acao: "abrir_tunel"`) para abrir um túnel loopback efêmero (`127.0.0.1:0`) sem senha local.

---

## Passo 6 — Cofres, Chaves e Destinos de Nuvem

1. Abra **Conexões › Chaves**.
2. Use a busca instantânea para filtrar chaves por nome ou escopo e **Adicionar chave** diretamente no cofre desejado (ou grave via CLI sem expor no histórico: `servico operar cofre gravar --nome MINHA_CHAVE --escopo time < arquivo`).
3. Em **Conectar ou criar cofre**, você pode:
   - Criar cofres locais criptografados com HKDF (`local_hkdf`).
   - Conectar cofres externos suportados: **Proton Pass** (`pass-cli`), **1Password** (`op`), **LastPass** (`lpass`) ou **Bitwarden** (`bw`), e clicar em **Testar** (`POST /api/v1/conexoes/cofres/{id}/testar`) para validar o HKDF + presença do CLI no nó.
4. Opcionalmente, configure destinos de nuvem (**Cloudflare R2**, **Google Drive**, **GitHub**) conforme [`docs/sincronizacao-nuvem.md`](docs/sincronizacao-nuvem.md).

---

## Passo 7 — MCP Externo (incluindo `orq_muse`, `orq_proxies`, `orq_nuvem`)

1. No portal (ou via `servico operar mcp-token criar`), gere um token de **MCP Externo** com o escopo mínimo necessário (`leitura`, `conhecimento` ou `execucao`).
2. Ferramentas disponíveis ao agente externo conforme escopo:
   - `leitura` / `conhecimento`: leitura e escrita controlada em Drive, Wiki, Memória e coordenação.
   - `execucao`: ferramentas de navegação e mídia (`orq_muse`, `orq_chrome`), proxies (`orq_proxies`, somente leitura/uso — mutações administrativas são bloqueadas em MCP externo), nuvem (`orq_nuvem`) e nós desktop (`orq_desktop`).
3. Aponte seu cliente MCP (`claude mcp add`, `.mcp.json` ou Codex) para `/mcp` com `Authorization: Bearer <TOKEN_EXTERNO>`.

---

## Passo 8 — Apps, Plugins, Biblioteca e Atualizações

1. **Apps vs Plugins (`docs/biblioteca-apps-plugins.md`)**:
   - **Apps** rodam em processo/endereço isolado, com preview/ícone próprio (`/api/v1/apps/{app}/icone`) e podem abrir na aba, **Ao lado** (split view) ou em **Nova janela**.
   - **Plugins** integram diretamente no núcleo/portal do CorpPane.
2. **Regra obrigatória de instalação (`catalogo/biblioteca.json`)**:
   - Em **Apps › Biblioteca**, clicar em **Instalar com revisão de IA** (ou informar um repositório customizado) abre o prompt de revisão no chat.
   - **Você (IA)** deve primeiro inspecionar/clonar o repositório em leitura, auditar código, permissões e segredos, resumir os riscos à pessoa usuária e **aguardar confirmação explícita** antes de instalar.
3. **Atualização de versão**:
   - Em **Configurações › Atualizações**, verifique novas versões e acione **Aplicar atualização** (`POST /api/v1/config/atualizacoes/aplicar`).

---

## Passo 9 — Verificação Final da Instalação

Execute e confira antes de declarar concluído:

- `GET /api/v1/areas` respondendo autenticado no portal;
- Todos os nós planejados conectados em **Conexões › Nós** (e distribuição ativa se houver mais de 1 nó);
- Servidores SSH (se configurados) com host key confirmada e sonda verde em **Conexões › Servidores**;
- Pools de proxies (se configurados) com IP de saída e latência OK em **Conexões › Proxies**;
- `Testar` OK em **Conexões › Chaves** no cofre ativo;
- `node scripts/validar-esquema-api-v1.mjs` e `node scripts/portal-n1b.mjs --conferir` passando sem divergências se houver alterações locais no código;
- Ferramenta `orq_muse` listada no endpoint MCP externo caso haja sessão Chrome pareada.
