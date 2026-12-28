# Nó Processador Linux no PC Windows (`motor` via Docker Desktop / WSL2)

Este guia descreve como usar o seu **PC desktop Windows como núcleo de processamento para tarefas pesadas** (`servico_nos`) rodando o `motor` em container Linux via Docker Desktop + WSL2. Assim você mantém uma **VPS leve 24/7** rodando o servidor `servico`, enquanto builds grandes, testes, mídia e sessões pesadas são distribuídos automaticamente para a CPU/RAM do PC quando `[distribuicao] ligada = true`.

## Visão geral da arquitetura

No Windows, o conector `deploy/no-windows/no-conector.mjs` atende `desktop_nos` (comandos pontuais, controle visual Win32 e ponte leve/pesada), além de publicar no heartbeat o estado de `capacidades.processador_ia`.

Já as sessões completas de agentes (`claude`, `opencode`, `codex`, `gemini`) rodam pelo binário `motor` em Linux (`crates/servico` + `src/`). No PC Windows, isso é entregue por:

- `deploy/no-windows/Dockerfile.motor-pc`: imagem Debian Bookworm slim multi-stage com o binário `motor`, Node.js 22 LTS, Git, GitHub CLI (`gh`), `@agentclientprotocol/claude-agent-acp`, `@anthropic-ai/claude-code` e OpenCode (quando disponível), rodando como usuário não-root `corppane` (`UID 10001`), sem segredos embutidos.
- `deploy/no-windows/iniciar-no-processador.ps1`: script PowerShell 5.1 que valida o Docker Desktop, compila a imagem, grava `politica.toml` dentro do volume persistente `corppane-motor-pc-estado` com permissões `0700`/`0600` (exigidas por M-69), executa o pareamento e sobe o container `corppane-no-pc` com `--restart unless-stopped`.

> Por que a `politica.toml` fica no volume Linux e não montada direto do Windows?
> O motor exige (M-69) que `politica.toml` e sua pasta pai pertençam ao dono do processo e não sejam graváveis por grupo/outros. Montagens de arquivo do Windows no Docker aparecem como `0777`, o que faria o motor recusar a política e operar no modo fechado.

## Pré-requisitos no Windows

1. **Docker Desktop** instalado com backend **WSL2** ativo e em execução (`docker info` funcionando).
2. **Pasta de trabalho:** por padrão, o script cria automaticamente `%USERPROFILE%\corppane\areas\trabalho` (montada em `/workspaces/trabalho` e vinculada automaticamente à área `trabalho` ao conectar). Se preferir usar uma pasta que você já tem, passe `-PastasPermitidas @("C:\meus-projetos")`.
3. **Código ou convite de pareamento** gerado na tela do portal (nós do motor).

## Passo 1 — Subir e parear o nó processador no PC

Na raiz do repositório, execute em PowerShell 5.1:

```powershell
.\deploy\no-windows\iniciar-no-processador.ps1 `
  -UrlServidor "wss://servidor.exemplo:8443" `
  -CodigoPareamento "SEU-CODIGO-DE-PAREAMENTO"
```

Ou usando a string de convite (`corppane-convite:...`):

```powershell
.\deploy\no-windows\iniciar-no-processador.ps1 `
  -CodigoPareamento "corppane-convite:..."
```

### Parâmetros principais

| Parâmetro | Padrão | Descrição |
|---|---|---|
| `-UrlServidor` | `""` | Endereço `wss://` (ou `https://`, convertido para `wss://`) do servidor de nós |
| `-CodigoPareamento` | `""` | Código de pareamento ou `corppane-convite:...` (omitir para apenas atualizar política/subir container já pareado) |
| `-NomeNo` | `"pc-principal-win"` | Hostname/nome lógico do nó registrado no servidor |
| `-PastasPermitidas` | *(cria `%USERPROFILE%\corppane\areas\trabalho`)* | Pastas Windows existentes montadas em `/workspaces/<nome>` e liberadas na `politica.toml` |
| `-NomeAreaPadrao` | `"trabalho"` | Slug da pasta padrão criada automaticamente quando `-PastasPermitidas` é omitido |
| `-CriarPastas` | desligado | Cria pastas informadas em `-PastasPermitidas` caso ainda não existam |
| `-MaxSessoesAcordadas` | `24` | Teto gravado na `politica.toml` (`0` = sem teto fixo) |
| `-MemoriaNoMb` | `32768` | Limite de memória do container (`--memory`) e `teto_memoria_no_mb` |
| `-MemoriaSessaoMb` | `4096` | `teto_memoria_sessao_mb` na política |
| `-PermitirLoginNoAgente` | ligado por padrão (use `-SemLoginNoAgente` para desligar) | Controla `permitir_login_no_agente` e `permitir_login_conduzido` na política local |
| `-SoloBuild` | desligado | Compila apenas a imagem `corppane-motor-pc:local` sem alterar volume ou container |

## Passo 2 — Ligar o nó às áreas e ativar distribuição no servidor

1. Confira no container se o nó está pareado e com política válida:

   ```powershell
   docker exec corppane-no-pc motor estado
   docker logs -f corppane-no-pc
   ```

2. No portal (ou API `PUT /api/v1/nos/{no}/areas/{area}`), vincule o nó `pc-principal-win` às áreas desejadas informando a raiz **dentro do container**, por exemplo:

   - Área principal: `/workspaces/MeuWorkspace`
   - Worktrees: `/workspaces/wt`

3. No `servico.toml` do servidor (VPS), habilite a distribuição multi-nó:

   ```toml
   [distribuicao]
   ligada = true
   max_nos_por_abertura = 3
   balancear_ocupado = true
   ```

   Reinicie o serviço na VPS para aplicar. A partir daí, assim que o nó do PC conecta, o servidor hidrata automaticamente o `no.estado` completo, vincula áreas padrão e descobre adaptadores instalados em `/var/lib/corppane-motor/adaptadores/`. Novas aberturas distribuem automaticamente quando a `Casa` está ocupada e o PC está livre (`balancear_ocupado = true`) ou quando a `Casa` está saturada/offline, com fallback automático em `recusa_certa`. Se o PC tiver uma CLI instalada sem conta de assinatura conectada nele (e sem chave de API portável), o sino avisa automaticamente com link direto para **Configurações › Agentes**.

## Passo 3 — Conector Windows + painel Computadores

Se o `no-conector.mjs` estiver rodando no host Windows, ele detecta automaticamente (com cache curto de 30 s) as CLIs de IA instaladas (`claude`, `codex`, `gemini`, `opencode`, `antigravity`), o estado do Docker/WSL e se o container `corppane-no-pc` está ativo, enviando `capacidades.processador_ia` no heartbeat.

Na sub-aba **Conexões › Computadores** do portal, o cartão do PC exibe o selo de disponibilidade do nó processador e as CLIs detectadas.

O acesso do PC ao servidor vale 30 dias contados do último uso e se renova sozinho, uma vez por dia, enquanto o conector estiver ligado. Se o PC passar mais que isso sem se conectar, o cartão mostra **acesso venceu** e o botão **Reconectar** devolve o acesso sem mexer no PC (o segredo continua o mesmo). O sino avisa quando o acesso vence e quando o PC fica 15 min sem sinal com trabalho esperando na fila; o aviso sai sozinho quando ele volta.

## Credenciais de agentes e TLS no nó do PC

- **TLS no pareamento (`raiz_tls`):** prefira parear usando a string de convite (`corppane-convite:...`), que grava a raiz TLS privada diretamente em `pareamento.json` (`raiz_tls`). Evite subir o container com `SSL_CERT_FILE` apontando só para uma CA privada: em Rust (`rustls-native-certs`), `SSL_CERT_FILE` substitui as raízes públicas do sistema e faz a ponte MCP (`ponte-mcp`) falhar ao falar com endpoints HTTPS públicos.
- **Contas `chave_api` (recomendado):** com `permitir_perfis_geridos = true` habilitado pelo script, o servidor entrega a chave por sessão sem gravar segredos na imagem.
- **Contas `login_assinatura` (OAuth independente por nó):** habilite `-PermitirLoginNoAgente` e autentique a conta **separadamente dentro do volume do PC** (pelo fluxo de login conduzido / reautenticação por máquina no portal ou dentro do container). **Nunca copie `.credentials.json` da VPS para o PC**: provedores com refresh token de uso único (como o Claude) invalidam o token do outro nó na primeira renovação.

  ```powershell
  docker exec -it corppane-no-pc motor perfil criar assinatura --agente claude --tipo login_no_agente
  docker exec -it corppane-no-pc motor perfil login assinatura
  ```
