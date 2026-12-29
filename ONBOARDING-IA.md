# Onboarding Interativo por IA — CorpPane

> Se você recebeu apenas a URL deste repositório (`https://github.com/CorpPane/corppane`) com o pedido *"quero instalar o CorpPane"*, siga exatamente este roteiro interativo. **Não pule etapas nem invente atalhos**: diagnostique o ambiente, faça a entrevista curta e só execute cada bloco após a confirmação da pessoa usuária.

---

## Regras de ouro deste onboarding

1. **Nunca peça segredos, tokens, senhas ou chaves de API no chat.** Tudo entra por terminal local, Cofre, arquivo `0600` ou `stdin`.
2. **Linux `x86_64` e `aarch64` (ARM64) são ambos suportados** compilando direto do código-fonte (ex.: Oracle Cloud ARM, Hetzner CAX/CPX, Hostinger, DigitalOcean, Raspberry Pi 5 / Graviton). Em VPS com menos de 6 GB de RAM, configure swap e use `CARGO_BUILD_JOBS=2`.
3. **Atualização 1-clique pela tela funciona em x86_64 e ARM64 direto do código-fonte** (qualquer servidor Git, sem GitHub pago) assim que `[cadernos.c8_instalacao]` (`repo_dir` + `gatilho_atualizacao`) e `deploy/systemd/corppane-atualizar.path` estiverem ativos (Passo 9). Sem essa configuração em `servico.toml`, o botão *Procurar agora* fica desabilitado e a atualização pode ser feita manualmente por [`scripts/atualizar-da-fonte.sh`](scripts/atualizar-da-fonte.sh).
4. **Antes de conectar contas pela tela (`chave_api` ou `login_assinatura`),** confira que `~/.config/motor/politica.toml` tem `permitir_perfis_geridos = true` (obrigatório para qualquer conta gerida pelo portal) e, para login por assinatura, também `permitir_login_no_agente = true` + `permitir_login_conduzido = true`, além da versão do adaptador/CLI compatível com `dados/agentes.toml`.
5. Toda instalação de App isolado ou Plugin externo da Biblioteca (`catalogo/biblioteca.json`) exige auditoria em leitura do código antes de instalar.

---

## Passo 0 — Diagnóstico automático do ambiente (somente leitura)

Se já estiver na máquina alvo (ou conectado por SSH), rode primeiro:

```bash
bash scripts/diagnostico-instalacao.sh
```

O script confere arquitetura (`x86_64`/`aarch64`), `systemd`, `cgroup v2`, RAM/swap, Rust (`rust-toolchain.toml` **1.99.1**), Node.js **22+**, utilitários, `politica.toml` e adaptadores já presentes no `PATH`, sem alterar nada.

---

## Passo 1 — Entrevista rápida de topologia (faça estas 8 perguntas juntas)

Pergunte à pessoa antes de compilar ou subir qualquer serviço:

1. **Qual pasta de trabalho você quer usar no CorpPane (e nos nós)?**
   - **A. Criar a pasta padrão do CorpPane (recomendado):** cria automaticamente `~/corppane/areas/trabalho` no Linux (ou `%USERPROFILE%\corppane\areas\trabalho` no Windows, ou `/srv/corppane/areas/trabalho` na VPS), grava `politica.toml` pronta e vincula automaticamente a área `trabalho` quando o nó conectar.
   - **B. Usar uma pasta que você já tem:** informe o caminho existente (ex.: `~/meus-projetos` ou `C:\projetos`); o instalador (`--pasta` no Linux ou `-PastasPermitidas` no Windows) configura essa pasta em `politica.toml` e o portal (`Configurações › Áreas › Usar uma pasta que já tenho`) registra a área sem mover seus arquivos.
2. **As pastas de projeto são áreas confiáveis para carregar `CLAUDE.md`, `AGENTS.md` e `.mcp.json`?**
   - Por segurança (M-55), começa **desligado** para não executar instruções nem subir MCPs de repositórios de terceiros.
   - Se a pessoa confirmar que suas áreas são confiáveis, ligue `carregar_config_do_projeto = true` em **Configurações › Roteador e permissões** (ou no checklist **Primeiros passos** / ao criar a área).
3. **Onde o servidor principal (`servico`) vai rodar e quantos nós você quer conectar?**
   - **A. Local na própria máquina** (`localhost`, Linux / WSL2 / Docker).
   - **B. VPS Linux dedicada** (`x86_64` ou `ARM64`, Ubuntu/Debian com `systemd`).
   - **C. VPS leve 24/7 + PC desktop como núcleo pesado (recomendado):** servidor principal + rotinas 24/7 numa VPS econômica e um ou mais PCs Windows/Linux conectados como nós pareados para builds, testes e carga pesada (`[distribuicao] ligada = true`).
3. **Como você quer acessar o portal web externamente?**
   - **A. Só local** (`http://127.0.0.1:PORTA` ou rede privada/Tailscale).
   - **B. Cloudflare Tunnel (`cloudflared`) + Cloudflare Access (Zero Trust)** — recomendado para VPS sem expor portas públicas.
   - **C. Proxy reverso próprio (Nginx/Caddy) com TLS.**
4. **Qual agente de IA você quer conectar primeiro e com qual tipo de credencial?**
   - **Agentes suportados:** `claude` (Opus/Sonnet 5.6), `opencode`, `codex`, `gemini`, `grok`, `antigravity`, `deepseek`.
   - **Credencial:** **Chave de API** (padrão recomendado; zero fluxo interativo) ou **Login de assinatura conduzido** (pelo portal web, exige `permitir_perfis_geridos = true` + `permitir_login_no_agente = true` + `permitir_login_conduzido = true` na `politica.toml`).
5. **Quer conectar servidores SSH remotos ou pools de proxies já agora?**
   - Servidores SSH (direto, `ProxyJump` Bastion até 2 saltos, `cloudflared_access`).
   - Pools de proxies (`socks5h`, `socks5`, `http`, `https`, Cloudflare WARP local).
   - Ou deixar para adicionar depois pelo portal / chat.
6. **Quais cofres quer ativar?**
   - **Cofre Local HKDF** (`local_hkdf`, já vem pronto).
   - **Proton Pass** (`proton_pass` via `pass-cli` oficial + Personal Access Token — suporta autofill de senha no Chrome sem expor o segredo ao agente).
   - **1Password / LastPass / Bitwarden**.
7. **Quer ativar MCP Externo (`/mcp`) ou Extensão Chrome (`v0.5.4`)?**
   - MCP Externo para Claude Desktop, Codex, Cursor, Windsurf ou OpenCode.
   - Extensão Chrome (`extensao/`) para Side Panel, citação HTML, **Muse AI** e `preencher_cofre`.

---

## Passo 2 — Pré-requisitos e build (x86_64 e ARM64)

### 2A. Pré-requisitos mínimos
- **Linux `x86_64` ou `aarch64` (ARM64)** com `systemd` e `cgroup v2`.
- **Rust 1.99.1** (fixado em `rust-toolchain.toml`; `rustup` instala automaticamente ao entrar na pasta).
- **Node.js 22+** (scripts e adaptadores ACP em npm).
- `git`, `openssl`, `curl`, `jq` e `sqlite3` (recomendado para backups seguros em atualizações).

### 2B. VPS com menos de 6 GB de RAM (evitar OOM no `cargo build`)
```bash
# Exemplo: criar 4 GiB de swap se não houver
sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
export CARGO_BUILD_JOBS=2
```

### 2C. Compilar servidor e motor
```bash
cargo build --release --locked --bin servico --bin motor
```
Para experimentar uma pilha local completa offline com agente simulado antes de ir para produção:
```bash
cargo build --release
scripts/pilha-local.sh
```

---

## Passo 3 — Configuração por topologia escolhida

### Cenário A — Instalação 100% local
1. Crie a pasta de dados e o `servico.toml` mínimo ([`docs/servico.md`](docs/servico.md)).
2. **Crie a primeira conta de administrador com o `servico` parado** (a senha entra por `stdin`, nunca por argumento):
   ```bash
   servico conta definir --config servico.toml --pessoa admin --nome "Seu Nome" --papel administrador --senha-stdin
   ```
3. Crie `~/.config/motor/politica.toml` com permissão `0600` ([`docs/instalar.md`](docs/instalar.md)) listando suas `pastas_permitidas` reais e `permitir_perfis_geridos = true`.
4. Suba `servico` e pareie o `motor` local em `127.0.0.1`.

### Cenário B — VPS Linux (`x86_64` ou `ARM64`)
1. Provisione usuário dedicado no Linux (nunca rode agentes como `root`).
2. Instale `servico` e `motor` em `/usr/local/bin` (ou `~/.local/bin`) e configure `servico.toml` ([`docs/servico.md`](docs/servico.md)).
3. **Crie a primeira conta de administrador com o `servico` parado** (decisão B-2; a senha entra por `stdin`):
   ```bash
   servico conta definir --config /etc/corppane/servico.toml --pessoa admin --nome "Seu Nome" --papel administrador --senha-stdin
   ```
4. **Recomendado (zero erros 5xx ao atualizar/reiniciar):** habilite o socket `systemd` (`deploy/systemd/corppane-servico@.socket` + `40-soquete.conf` + `45-killmode-mixed.conf`), para que o systemd segure as conexões durante reinícios sem derrubar requisições nem rotinas.
5. Prepare a pasta de trabalho e a unidade do `motor` com a pasta escolhida no Passo 1:
   - **Pasta padrão do CorpPane (`~/corppane/areas/trabalho`):** `scripts/instalar-servico.sh` (cria a pasta, grava `~/.config/motor/politica.toml` `0600` com `permitir_perfis_geridos = true` e habilita `motor.service` já com `~/.npm-global/bin` no `PATH`).
   - **Pasta que já existe:** `scripts/instalar-servico.sh --pasta /caminho/da/sua/pasta`.
   - Para manter o motor ativo após fechar a sessão SSH: `sudo loginctl enable-linger <usuario>`.
6. Entre no portal com a conta de administrador criada no item 3, gere o primeiro convite em **Conexões › Nós** e pareie na VPS com `motor parear --convite - && systemctl --user start motor.service`. Ao conectar pela primeira vez, o servidor vincula automaticamente o nó à área correspondente em `nos_areas`.

### Cenário C — VPS leve 24/7 + PC desktop como núcleo pesado (ou mais VPS Linux)
1. **No `servico.toml` do servidor principal**, habilite a distribuição automática multi-nó:
   ```toml
   [distribuicao]
   ligada = true
   max_nos_por_abertura = 3
   balancear_ocupado = true
   ```
   Com isso ligado, todo nó novo ao conectar já:
   - hidrata automaticamente o `no.estado` completo (agentes, política, carga e voz) sem precisar abrir a tela de Máquinas;
   - encontra adaptadores tanto no `PATH` quanto nas pastas padrão (`~/.local/bin`, `~/.npm-global/bin`, `~/.opencode/bin`, `/usr/local/lib/motor-clis/bin`, `/opt/corppane/adaptadores/` e `adaptadores/` do volume do nó);
   - vincula automaticamente a pasta padrão à área correspondente em `nos_areas`;
   - distribui proativamente novas sessões quando a `Casa` está `Ocupada` e outro nó elegível está `Livre` (`balancear_ocupado = true`);
   - emite aviso automático no sino (e limpa sozinho quando resolvido) se o nó extra tiver CLIs instalados mas ainda não possuir conta de assinatura (`login_assinatura`) ou chave de API portável para eles.
2. **Para cada VPS/workstation Linux extra:** rode `scripts/instalar-servico.sh` (ou `--pasta <pasta-existente>`) e pareie com um convite novo (`corppane-convite:...`). O convite fixa `raiz_tls` no `pareamento.json` sem mexer em `SSL_CERT_FILE` global, e a pasta padrão é vinculada automaticamente à área ao conectar.
3. **Para PC Windows como núcleo pesado (`docs/no-windows-processador.md`):**
   - Suba o nó Linux no Docker Desktop + WSL2 com `deploy/no-windows/iniciar-no-processador.ps1` (ex.: `-NomeNo "pc-principal"`). Sem `-PastasPermitidas`, o script cria automaticamente `%USERPROFILE%\corppane\areas\trabalho` (montada em `/workspaces/trabalho`, vinculada sozinha à área `trabalho`); para usar uma pasta existente, passe `-PastasPermitidas @("C:\sua-pasta")`.
   - Se o servidor estiver atrás de **Cloudflare Access**, configure Service Token (`CF-Access-Client-Id` / `CF-Access-Client-Secret`) + `x-orq-desktop-token`.
   - **Atenção a contas OAuth em múltiplos nós:** para provedores com refresh token rotativo (ex.: assinatura do Claude), conecte **independentemente em cada nó** (ou use `chave_api`). Nunca copie `.credentials.json` de um nó para outro.
3. **Ativar distribuição de carga (`docs/distribuicao-entre-nos.md`):**
   - Confira em **Conexões › Nós › Áreas** o vínculo automático criado (ou ajuste/adicione outras áreas).
   - Adicione em `servico.toml` e reinicie o `servico`:
     ```toml
     [distribuicao]
     ligada = true
     max_nos_por_abertura = 3
     ```

---

## Passo 4 — Instalar adaptadores/CLIs de IA e conectar a 1ª conta

> Este passo evita os 3 travamentos mais comuns do onboarding: versão do adaptador fora da faixa de `dados/agentes.toml`, falta de `permitir_login_conduzido = true` na política e executável fora do `PATH` do serviço `motor`.

### 4A. Política mínima no nó (`~/.config/motor/politica.toml`, `chmod 600`)
```toml
pastas_permitidas = ["/home/ana/projetos"]
agentes_permitidos = ["claude"]
modos_permitidos = ["pergunta_sempre", "aceita_edicoes"]
teto_sessoes_acordadas = 0
abrir_sem_limites_impostos = true
# Obrigatório para criar e gerenciar contas de IA (chave de API ou assinatura) pelo portal web:
permitir_perfis_geridos = true

# Adicione as 2 linhas abaixo SOMENTE se quiser conectar conta por assinatura pela tela web:
permitir_login_no_agente = true
permitir_login_conduzido = true
```
*(Sem `permitir_perfis_geridos = true`, o portal recusa criar qualquer conta neste nó com `politica.perfis_geridos_nao_liberado`. Para assinatura pela tela web, são necessárias também `permitir_login_no_agente = true` e `permitir_login_conduzido = true`.)*

### 4B. Instalar o adaptador e CLI do agente escolhido
Confira sempre a faixa aceita em [`dados/agentes.toml`](dados/agentes.toml) — o motor recusa versões fora da faixa por segurança (fail-closed):

- **Claude (Opus/Sonnet 5.6 — `claude-agent-acp 0.120.1` + `claude 2.1.357`):**
  ```bash
  mkdir -p ~/.npm-global/adaptadores/claude-agent-acp-0.120.1 ~/.npm-global/bin
  cd ~/.npm-global/adaptadores/claude-agent-acp-0.120.1
  printf 'ignore-scripts=true\nsave-exact=true\nfund=false\n' > .npmrc
  npm init -y >/dev/null
  npm install --ignore-scripts --save-exact @agentclientprotocol/claude-agent-acp@0.120.1
  ln -sf "$PWD/node_modules/.bin/claude-agent-acp" ~/.npm-global/bin/claude-agent-acp
  ```
  Instale também o CLI oficial `claude` (versão provada em `dados/agentes.toml`, ex.: `2.1.357`) pelo canal oficial da Anthropic e garanta que `~/.npm-global/bin` e o binário `claude` estão no `PATH` da unidade `motor.service` (`docs/instalar.md`, passo 6).
- **Outros provedores (opcional):** OpenCode (`opencode`, V2 `2.5.x`), Codex (`@zed-industries/codex-acp`), Gemini (`@google/gemini-cli`), Grok (`grok`), Antigravity (`antigravity`), DeepSeek (`@deepseek-ai/dsh`). Detalhes em [`docs/agentes.md`](docs/agentes.md).

### 4C. Conectar a conta no portal
1. Abra **Conexões › Minhas contas** (ou **Contas do time**).
2. Escolha o provedor e clique em **Conectar**:
   - **Chave de API:** cole a chave no formulário (cifrada no Cofre HKDF; nunca gravada em claro).
   - **Assinatura (ex.: Claude):** clique em **Conectar**, abra o link oficial exibido pelo CorpPane, autorize no navegador e cole o código retornado no campo do diálogo.
3. Confirme que a conta aparece **Ativa** e abra uma conversa teste na Caixa.

*(Depois de conectado, o **Radar automático** do servidor verifica a cada 6 h novas versões oficiais de adaptadores/CLIs e novos modelos nos benchmarks, avisando em **Por ti › Avisos** e no topo de **Equipe › Modelos e reservas**.)*

---

## Passo 5 — Rede e borda Cloudflare (Tunnel, Access e Worker)

### Com Cloudflare Tunnel + Cloudflare Access
1. Instale e autentique `cloudflared` na VPS apontando para `http://127.0.0.1:<PORTA_SERVICO>`.
2. Crie uma aplicação Access protegendo o hostname do portal (ex.: `corppane.exemplo.com`).
3. Para nós remotos e automações sem browser (**nunca use OAuth interativo em automação**), crie um **Service Token** em Zero Trust (`Access > Service Auth > Service Tokens`) com política `Service Auth`.
4. Revise status, regras e proxy WARP em **Conexões › Rede / Borda** ([`docs/rede-e-borda.md`](docs/rede-e-borda.md)).

### Com Cloudflare Worker (opcional)
Use Worker apenas se precisar rotear subdomínios de apps publicados ou proxy customizado na borda. Não é obrigatório para rodar o CorpPane completo.

---

## Passo 6 — Conectar servidores SSH e pools de proxies

Guia completo: [`docs/servidores-nos-e-proxies.md`](docs/servidores-nos-e-proxies.md).

### 6A. Servidores SSH remotos (até 256)
- Cadastre em **Conexões › Servidores**, pelo chat (`orq_servidor_gerenciar` com aprovação S-24 em **Por ti**) ou via `servico operar servidor criar`.
- Transportes: `direto`, `proxy_jump` (até 2 saltos com criptografia fim a fim, sem `ForwardAgent`) ou `cloudflared_access`.
- Por padrão (`gerada_cofre`), o CorpPane gera a chave Ed25519 no Cofre e exibe a chave pública para `~/.ssh/authorized_keys`. Confirme sempre a impressão `SHA256:` do host e defina o perfil por agente (`somente_leitura`, `operar_com_aprovacao` ou `operar`).

### 6B. Pools de proxies (`socks5h`, `socks5`, `http`, `https`, WARP)
- Cadastre em **Conexões › Proxies**, pelo chat (`orq_proxies`) ou via `servico operar proxy criar`.
- Senhas ficam cifradas no Cofre v2; habilite `permitir_agentes` apenas nos proxies liberados para os agentes. Para CLIs que exigem `HTTP_PROXY`/`HTTPS_PROXY`, o agente abre túnel loopback efêmero (`127.0.0.1:0`) via `orq_proxies`.

---

## Passo 7 — Cofres, Proton Pass (`pass-cli`), Extensão Chrome e Nuvem

1. Abra **Conexões › Chaves**.
2. **Cofre Local HKDF** já nasce ativo para API keys, envs e senhas.
3. **Conectar Proton Pass (nativo via `pass-cli` oficial):**
   - Instale o binário oficial `pass-cli` da Proton no servidor (`https://proton.me/download/pass-cli/versions.json`, validando o `SHA-256`) em `/usr/local/bin/pass-cli` (`0755`).
   - Gere um **Personal Access Token (PAT)** no Proton Pass Web (`pass.proton.me`).
   - Em **Conexões › Chaves › Conectar cofre**, escolha **Proton Pass**, cole o PAT (e opcionalmente restrinja os cofres visíveis) e clique em **Testar**.
   - Ao clicar em **Adicionar chave**, use **Buscar itens no Proton Pass** para gravar referências `pass://<Cofre>/<Item>/<Campo>` (o segredo fica só no Proton Pass e nunca é salvo localmente).
4. **Preenchimento seguro de senha no navegador (Extensão Chrome `v0.5.2`):**
   - Carregue `extensao/` no Chrome (`chrome://extensions` → Modo desenvolvedor → Carregar sem compactação) e pareie com o portal.
   - Cadastre a chave no Cofre com tipo **Senha** e informe as origens HTTPS em **Alvos permitidos** (ex.: a origem exata do site alvo).
   - O agente lista chaves disponíveis com `orq.chave.listar()` e pede `orq_chrome(acao: "preencher_cofre", chave: "<NOME>", tab_id: ...)` — o servidor resolve o segredo, a extensão confere a origem HTTPS antes e depois da aprovação humana e preenche o campo sem o agente jamais ver a senha.
5. **Nuvem (opcional):** configure Cloudflare R2, Google Drive ou GitHub em [`docs/sincronizacao-nuvem.md`](docs/sincronizacao-nuvem.md).

---

## Passo 8 — MCP Externo, Apps e Plugins

1. **MCP Externo (`/mcp`):** gere um token com escopo mínimo (`leitura`, `conhecimento` ou `execucao`) no portal ou via `servico operar mcp-token criar` e conecte seu cliente (Claude Desktop, Codex, Cursor, Windsurf, OpenCode) em `/mcp` com `Authorization: Bearer <TOKEN>`.
2. **Biblioteca de Apps e Plugins (`docs/biblioteca-apps-plugins.md`):** em **Apps › Biblioteca**, toda instalação via IA exige clonar/inspecionar o repositório em leitura, resumir permissões/riscos à pessoa usuária e aguardar confirmação explícita antes de instalar.

---

## Passo 9 — Atualização 1-clique pela tela (sem GitHub pago)

Guia completo: [`docs/atualizacao-da-fonte.md`](docs/atualizacao-da-fonte.md).

O botão **Configurações › Atualizações** funciona **1-clique direto na tela** em Linux `x86_64` e `ARM64`, sem depender de GitHub Actions/Releases pago — basta apontar `repo_dir` para o clone local (de qualquer servidor Git: Forgejo/Gitea próprio, Codeberg, GitLab, espelho SSH ou GitHub):

1. Adicione em `servico.toml`:
   ```toml
   [cadernos.c8_instalacao]
   repo_dir = "/opt/corppane/src"
   repo_remoto = "origin"
   repo_branch = "main"
   gatilho_atualizacao = "/var/lib/corppane/prod/atualizar-pedido.json"
   ```
2. Ative o gatilho `systemd` (roda fora do cgroup do `servico`, sem precisar de `sudo` no usuário do servidor):
   ```bash
   sudo install -m 0644 deploy/systemd/corppane-atualizar.path /etc/systemd/system/
   sudo install -m 0644 deploy/systemd/corppane-atualizar.service /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now corppane-atualizar.path
   ```
3. Na tela **Configurações › Atualizações**, clique em **Procurar agora** (lista os commits novos) e depois em **Atualizar para …** — ou rode manualmente com `bash scripts/atualizar-da-fonte.sh` (`--seco` para simular).

*(Opcional: quem preferir distribuir binários pré-compilados assinados pode publicar `release-manifest.json` + `.minisig` em qualquer HTTPS gratuito como **Cloudflare R2** — também sem depender do GitHub.)*

---

## Passo 10 — Verificação final & Troubleshooting rápido

### Checklist de conclusão
- `bash scripts/diagnostico-instalacao.sh --saude-url http://127.0.0.1:<PORTA>/saude` saindo com `0 erro(s)`;
- `GET /api/v1/areas` respondendo autenticado no portal;
- Todos os nós planejados com estado `conectado` em **Conexões › Nós**;
- Ao menos 1 conta de IA **Ativa** em **Conexões › Minhas contas** respondendo uma conversa teste;
- Servidores SSH, proxies e cofres (se configurados) com teste/sonda verde.

### Erros comuns no onboarding (causa → solução imediata)

| Sintoma | Causa | Como resolver |
|---|---|---|
| `politica.perfis_geridos_nao_liberado` | Falta `permitir_perfis_geridos = true` em `politica.toml` | Adicione `permitir_perfis_geridos = true` em `~/.config/motor/politica.toml` (`chmod 600`) e reinicie o `motor` |
| `A política local não libera login conduzido` | Falta `permitir_login_conduzido = true` em `politica.toml` | Adicione `permitir_perfis_geridos = true`, `permitir_login_no_agente = true` e `permitir_login_conduzido = true` em `~/.config/motor/politica.toml` (`chmod 600`) e reinicie o `motor` |
| `A entrada da tabela não declara login_imprime_credencial = false` | Versão antiga do CorpPane antes da correção do Claude | Atualize com `scripts/atualizar-da-fonte.sh` (já traz `login_imprime_credencial = false` + `login_padroes` reais do `claude auth login`) |
| `Permissões inseguras na pasta do perfil: bits_grupo_ou_outros` | Pasta de perfil com permissão de grupo/outros (`755`/`775`) | Corrija para `chmod 700` na raiz da pasta de perfis e garanta `umask 077` no serviço |
| `A pasta da sessão fica na pasta de áreas, mas fora da pasta desta área (PS-A1)` | A sessão tentou abrir na pasta-mãe (`/srv/corppane/areas`) em vez da subpasta da área (`/srv/corppane/areas/trabalho`) | Use a subpasta da área (ex.: `/srv/corppane/areas/trabalho`); o portal já resolve isso automaticamente a partir de `pastas_permitidas` |
| `CLI do provedor não está instalada neste nó (conta.provedor_desligado)` | O executável/adaptador daquele agente (ex.: `codex` + `codex-acp`) não está no `PATH` do `motor` | Instale a CLI/adaptador na máquina (o diálogo **Adicionar conta** mostra o comando) e reinicie o serviço `motor` |
| `atualizacao.nao_configurada` / botão *Procurar agora* desabilitado | Falta `[cadernos.c8_instalacao]` (`repo_dir` + `gatilho_atualizacao`) em `servico.toml` | Siga o Passo 9 para habilitar 1-clique pela tela (qualquer Git, x86_64/ARM64) ou rode `bash scripts/atualizar-da-fonte.sh` |
| `versão desconhecida` / fora da faixa no agente | Adaptador/CLI instalado difere de `dados/agentes.toml` | Instale a versão exata listada em `dados/agentes.toml` (ex.: `claude-agent-acp@0.120.1`) |
| Compilação `cargo build` morta pelo kernel (`Killed` / OOM) | VPS com < 6 GB de RAM sem swap | Crie 4 GiB de swap e compile com `CARGO_BUILD_JOBS=2` |
| Nó ou automação leva 302/403 atrás do Cloudflare Access | Sessão OAuth expirou ou redirecionou para login | Use **Service Token** (`CF-Access-Client-Id` + `CF-Access-Client-Secret`) em vez de OAuth |
