# Servidores SSH, Múltiplos Nós, Proxies e Túneis

Guia de referência da camada de infraestrutura conectada do CorpPane: como a mesma instalação conecta **vários servidores SSH**, **múltiplos nós de execução (VPS e PCs)**, **pools de proxies** e **túneis temporários**, mantendo credenciais no Cofre, aprovação humana e auditoria em SQLite.

---

## 1. Visão geral da topologia

```
                        ┌────────────────────────────────────┐
                        │        CorpPane (servico)          │
                        │  Portal Web · API /api/v1 · MCP    │
                        │  Cofre HKDF v2 · Auditoria SQLite  │
                        └──────┬──────────────┬───────┬──────┘
                               │              │       │
          ┌────────────────────┘              │       └────────────────────┐
          ▼                                   ▼                            ▼
┌───────────────────┐              ┌────────────────────┐        ┌────────────────────┐
│  Servidores SSH   │              │   Nós conectados   │        │  Pools de Proxies  │
│  (até 256 / inst) │              │  (VPS + PCs/WSL2)  │        │  (egress / região) │
├───────────────────┤              ├────────────────────┤        ├────────────────────┤
│ • direto          │              │ • motor (Linux)    │        │ • socks5h / socks5 │
│ • proxy_jump (2x) │              │ • PC Windows/WSL2  │        │ • http / https TLS │
│ • cloudflared     │              │ • política local   │        │ • Cloudflare WARP  │
│ • SFTP + SSE +    │              │ • WebSocket TLS1.3 │        │ • IP saída + RTT   │
│   túneis UDS/TCP  │              │ • distribuição     │        │ • túnel 127.0.0.1  │
└───────────────────┘              └────────────────────┘        └────────────────────┘
```

Cada camada resolve um papel distinto:

- **Servidores SSH (`crates/servidores`):** máquinas remotas (VPS de produção, banco, homologação, bastions) onde agentes e pessoas executam comandos, transferem arquivos via SFTP, abrem terminal web ou criam túneis sem precisar instalar o `motor` no destino.
- **Nós conectados (`src/`, `crates/servico`):** máquinas com o `motor` pareado que executam as próprias sessões dos agentes de IA (Claude, OpenCode, Codex, Gemini, Grok, Antigravity, etc.) sob uma `politica.toml` local.
- **Pools de proxies (`crates/servico/src/proxies_rotas.rs`):** saídas HTTP/HTTPS/SOCKS5/WARP gerenciadas no servidor para consultas de rede, CLIs e agentes saírem por outro IP ou região sem jamais receber a senha do proxy.

---

## 2. Vários servidores SSH conectados

Implementação: `crates/servidores/` (`russh`, `#![forbid(unsafe_code)]`) e `crates/servico/src/servidores_rotas.rs` (migrações `055-servidores-remotos-ssh.sql` e `008-servidores-remotos-telemetria.sql`).

### 2.1 Capacidade e organização

- Até **256 servidores SSH** por instalação (`MAX_SERVIDORES_INSTALACAO`).
- Classificação por ambiente: `producao`, `homologacao`, `desenvolvimento`, `banco` e `outro` (`producao` e `banco` recebem tratamento crítico).
- Pool multiplexado por cadeia de transporte com keepalive (`20 s`, até 3 falhas), ociosidade, disjuntor e derrubada transitiva (`<= 2 s`).

### 2.2 Transportes suportados

| Transporte | Valor | Como funciona |
|---|---|---|
| **Direto** | `direto` | Resolve DNS uma única vez pela guarda anti-SSRF (`ssrf_ssh.rs`) e conecta no `SocketAddr` aprovado. |
| **ProxyJump / Bastion** | `proxy_jump` | Até **2 saltos** já cadastrados e com host key pinada. Cada salto autentica com a própria chave e abre `direct-tcpip` para o próximo destino; a chave do servidor final **nunca passa pelo bastion** (criptografia fim a fim dentro do canal). |
| **Cloudflare Access** | `cloudflared_access` | Usa o binário `cloudflared` pinado (padrão `/usr/local/bin/cloudflared`, dono `root`), `argv` fixo de 4 argumentos sem shell, ambiente limpo e processo encerrado ao fechar o canal. Aceita Service Token opcional do Cofre (`cf_access_token_cofre_id`, segredo local `time`/`restrito` em JSON `{"client_id","client_secret"}`), injetado somente via variáveis de ambiente (`TUNNEL_SERVICE_TOKEN_ID` / `TUNNEL_SERVICE_TOKEN_SECRET`, nunca em `argv`/logs). |
| **Nó ponte** | `no_ponte` | Reservado para túneis via nó pareado; responde `501 servidor.transporte_indisponivel_no_contrato` até o fechamento do `EP13-02`. |

`ForwardAgent`, port forwarding reverso (`-R`), X11 e `ProxyCommand` arbitrário são desabilitados por desenho.

### 2.3 Chaves, host keys e segurança

- **Pinning de host key (`SHA256:`):** conferido em tempo constante **antes** de `ssh-userauth` em todos os saltos. Divergência coloca o servidor em estado `chave_alterada` (parada dura, sem retentativa automática).
- **Chaves privadas no Cofre HKDF v2:** por padrão (`gerada_cofre`), o CorpPane gera um par Ed25519 direto no Cofre e nunca expõe a chave privada. Também aceita `cofre_existente` ou `importada_cofre` (via `stdin` no CLI ou referência segura, nunca via argumento de linha de comando). O material decifrado existe apenas em buffer `Zeroizing` durante o handshake.
- **Permissões por interseção mínima:** perfis `nenhum` < `somente_leitura` < `operar_com_aprovacao` < `operar`. Um agente nunca recebe permissão acima da pessoa dona da conversa.
- **Saída cercada e redigida:** toda saída devolvida a agentes passa por redação de segredos e volta cercada em `<saida-servidor-remoto>` (tratada como dado, nunca como instrução).

### 2.4 Operações disponíveis

- **Telemetria (`sonda`):** RTT, carga, CPU, memória e disco (cache de 30 s; até 6 sondas forçadas/min por servidor; sonda periódica opt-in com piso de 120 s).
- **Execução curta (`exec`) e tarefas longas desanexadas (`tarefas`):** tarefas longas usam `flock` + `starttime` no destino (até 8 simultâneas por servidor / 32 globais).
- **SFTP confinado (`sftp`):** `realpath` + `lstat`, `fstat` (`S_ISREG`), escrita atômica com `EXCL` + `rename`, teto de `2 MiB` em `sftp_escrever` (staging `0700` acima de `512 KiB`) e `50 MiB` em upload HTTP.
- **Terminal web SSE (`terminal`):** buffer circular com sequência, até 4 terminais por pessoa/servidor (8 por pessoa, 32 globais), ociosidade de 30 min e vida máxima de 12 h.
- **Túneis locais (`tuneis`):** `uds` (`0600` + conferência de `SO_PEERCRED`) no modo multi-usuário (`base`) e `tcp_loopback` no modo `sozinho`, com TTL entre `60 s` e `3.600 s`.

### 2.5 Ferramentas MCP e CLI para servidores SSH

Os agentes (em conversa autorizada) operam servidores por 7 ferramentas MCP:

- `orq_servidores_listar` — lista servidores acessíveis, estado e perfil efetivo.
- `orq_servidor_sondar` — mede RTT e telemetria (carga, memória, disco).
- `orq_servidor_executar` — executa comando curto; escrita pode aguardar aprovação S-24 (`<= 600 s`).
- `orq_servidor_tarefa` — inicia, acompanha, lista ou para tarefas longas desanexadas.
- `orq_servidor_arquivos` — `listar`, `stat`, `ler` ou `escrever` por SFTP confinado.
- `orq_servidor_tunel` — `abrir`, `listar` ou `fechar` túneis locais com TTL.
- `orq_servidor_gerenciar` — `criar`, `atualizar`, `remover`, `sondar_host_key`, `confirmar_chave` e `permissoes` (somente conversa local de administrador; nunca MCP externo nem rotina; mutações vão para **Por ti › Envios** por padrão).

Via operador local no servidor (`operador.sock`, `0600` + `SO_PEERCRED`, sem precisar da tela):

```bash
servico operar servidor listar --config servico.toml --pessoa admin
servico operar servidor criar --config servico.toml --pessoa admin ...
servico operar servidor sondar-host-key --config servico.toml --pessoa admin ...
servico operar servidor confirmar-chave --config servico.toml --pessoa admin ...
servico operar servidor sondar --config servico.toml --pessoa admin ...
servico operar servidor permissoes --config servico.toml --pessoa admin ...
```

Chave privada importada no CLI entra exclusivamente por `--chave-privada-stdin` (nunca em `argv`).

---

## 3. Vários nós conectados e distribuição de carga

Implementação: `src/` (`motor`), `crates/servico/src/canal.rs`, `docs/distribuicao-entre-nos.md`, `docs/no-windows-processador.md` e `docs/multi-instalacao.md`.

### 3.1 Como conectar vários nós

1. **Nó Linux (VPS, servidor dedicado ou workstation):** compile o `motor`, defina `~/.config/motor/politica.toml` (pastas, agentes e modos permitidos), gere um código ou convite (`corppane-convite:...`) no portal e rode `motor parear --convite -`. Detalhes em [`docs/instalar.md`](instalar.md).
2. **Nó processador em PC Windows:** rode o `motor` dentro de container Linux via Docker Desktop + WSL2 (`deploy/no-windows/iniciar-no-processador.ps1`) e, opcionalmente, o conector desktop (`deploy/no-windows/no-conector.mjs`) para ponte visual/comandos locais. Detalhes em [`docs/no-windows-processador.md`](no-windows-processador.md).
3. **Renomear nós:** pela tela, `PATCH /api/v1/nos/{no}` ou `servico operar no renomear --no <no_id> --nome <apelido>`.

### 3.2 Segurança do canal de nós

- O `motor` **não escuta nenhuma porta**; abre conexão de saída WebSocket sobre **TLS 1.3** para o servidor.
- O pareamento usa código de uso único de 60 bits (`XXXX-XXXX-XXXX`) ou convite `corppane-convite:` que fixa a chave Ed25519 do servidor (e a raiz TLS própria, quando houver), com confirmação humana obrigatória da impressão do nó na tela.
- Se o servidor ficar fora do ar, o nó termina o turno em andamento, retém eventos localmente e reconecta com espera exponencial reenviando a partir do último `seq` confirmado.

### 3.3 Distribuição entre nós

Habilite em `servico.toml`:

```toml
[distribuicao]
ligada = true
max_nos_por_abertura = 3
```

Com a distribuição ligada e os nós vinculados às áreas (`PUT /api/v1/nos/{no}/areas/{area}`), novas aberturas escolhem o nó elegível com maior folga (respeitando afinidade/casa quando livre) e fazem fallback automático se um nó recusar antes de criar a sessão.

---

## 4. Pools de proxies conectados e egress por região

Implementação: `crates/servico/src/proxies_rotas.rs` (migração `112-proxies-conectados.sql`) e [`docs/rede-e-borda.md`](rede-e-borda.md).

### 4.1 Protocolos, provedores, rotas e saúde

- **Protocolos de saída:** `socks5h`, `socks5`, `http` e `https` (TLS via `rustls`), além da receita local de **Cloudflare WARP** (`proxy_warp_local`).
- **Provedores externos (migração `125-proxies-provedores.sql`):** integração nativa com a **Proxy-Seller API v2** (`crates/servico/src/proxies_provedores.rs`), armazenando a chave de API cifrada no Cofre v2 (`chaves_cofre`, vinculada por `chave_cofre_id` sem nunca expor o segredo), deduplicando por `item_externo_id` (múltiplos slots ISP no mesmo gateway com logins distintos) e reconciliando proxies expirados/removidos sob controle do administrador.
- **Rotas `/api/v1/conexoes/proxies*`:**
  - `GET /api/v1/conexoes/proxies` — lista proxies (visão sanitizada, nunca devolve senha), provedores conectados, último IP de saída, país/região, latência e estado.
  - `POST /api/v1/conexoes/proxies` · `PATCH /api/v1/conexoes/proxies/{id}` · `DELETE /api/v1/conexoes/proxies/{id}` — cadastro e manutenção.
  - `POST /api/v1/conexoes/proxies/{id}/testar` · `POST /api/v1/conexoes/proxies/testar-todos` — sonda de conectividade, latência e IP de saída (também há sonda periódica a cada `300 s`, até 4 sondas por volta).
  - `DELETE /api/v1/conexoes/proxies/tuneis/{tunel_id}` — encerra túnel loopback ativo.
  - `GET /api/v1/conexoes/proxies/provedores` · `POST /api/v1/conexoes/proxies/provedores` · `PATCH /api/v1/conexoes/proxies/provedores/{id}` · `DELETE /api/v1/conexoes/proxies/provedores/{id}` · `POST /api/v1/conexoes/proxies/provedores/{id}/sincronizar` — gestão e sincronização 1-clique de provedores (Proxy-Seller) usando chave no Cofre.

### 4.2 Segurança e túneis loopback para processos

- **Credenciais cifradas:** senhas dos proxies são armazenadas no Cofre v2 (`EscopoCofre::Personalizado("proxies")`), jamais retornadas pela API nem entregues ao agente.
- **Anti-SSRF R12:** toda requisição e toda abertura de túnel valida o destino via `nucleo_fundacao::ssrf`, bloqueando loopback, faixas privadas (RFC 1918), CGNAT, link-local e metadados de nuvem.
- **Permissão por proxy (`permitir_agentes`):** somente proxies explicitamente liberados ficam disponíveis aos agentes.
- **Túnel HTTP loopback efêmero (`127.0.0.1:0`):** quando um CLI ou script precisa sair pelo proxy, o `servico` abre um proxy HTTP local sem senha com TTL de `60 s` a `1.800 s` (padrão `300 s`; até `8` túneis simultâneos e `16` conexões por túnel) e injeta a autenticação upstream apenas em memória. O agente passa `HTTP_PROXY`/`HTTPS_PROXY` apontando para o endereço local, sem nunca ver a senha real.

### 4.3 Ferramenta MCP `orq_proxies` e CLI

A ferramenta `orq_proxies` (e `orq.proxies` no modo código) expõe 15 ações:

- **Leitura e uso:** `listar`, `status`, `testar`, `testar_todos`, `requisitar` (HTTP/HTTPS direto via proxy, seleção por `proxy`, `pais` ISO-2 ou padrão, limite de até `256 KiB` e `30 s`), `abrir_tunel`, `listar_tuneis`, `fechar_tunel`, `listar_provedores`.
- **Administração (conversa local de admin):** `criar`, `atualizar`, `remover`, `conectar_provedor`, `sincronizar_provedor` e `remover_provedor` (com `testar_apos`, padrão `true`). Aceitam referência ao Cofre (`chave_cofre_id`/`chave_cofre_nome`/`senha_cofre`), arquivo `.env` em área autorizada (`*_env_arquivo` + `*_env_chave`) ou literal opcional (nunca ecoada). Passam por aprovação S-24 em **Por ti › Envios**, salvo opt-in `roteador.admin_chat_direto`.

Via operador local (`servico operar proxy`):

```bash
servico operar proxy listar --config servico.toml --pessoa admin
servico operar proxy criar --config servico.toml --pessoa admin --nome "Proxy BR" --protocolo socks5h --host proxy.exemplo --porta 1080 --senha-cofre MINHA_CHAVE
servico operar proxy testar-todos --config servico.toml --pessoa admin
```

---

## 5. Governança unificada (S-24, Cofre e Operador Local)

- **Aprovação humana por padrão (`admin_chat`):** mutações em servidores SSH ou proxies pedidas pelo chat geram um pedido `ac_...` cifrado com `resumo_hmac` e TTL de 15 min em **Por ti › Envios** (`docs/controle-admin-chat-roadmap.md`). Rotinas agendadas e clientes MCP externos nunca executam mutações administrativas.
- **Modo direto (opt-in explícito):** administradores podem ativar `roteador.admin_chat_direto` em **Configurações › Roteador e permissões** para conversas locais, mantendo a auditoria e o bloqueio para MCP externo/rotinas.
- **Segredos fora de `argv`:** tanto no chat quanto em `servico operar`, senhas e chaves privadas entram via Cofre, arquivo `.env` em pasta autorizada ou `stdin`, sendo redigidas e zeradas antes da auditoria.
