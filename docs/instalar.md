# Instalar o motor

> **Quer configurar tudo guiado por uma IA?** Envie a URL deste repositório e siga o roteiro de [ONBOARDING-IA.md](../ONBOARDING-IA.md): ele conduz a escolha entre máquina local, VPS, vários nós conectados (inclusive nó processador no Windows via Docker/WSL2, [no-windows-processador.md](no-windows-processador.md)), servidores SSH remotos e pools de proxies ([servidores-nos-e-proxies.md](servidores-nos-e-proxies.md)), Cloudflare Tunnel/Access, cofres externos (`Proton Pass`, `1Password`, `LastPass`, `Bitwarden`), MCP externo (`orq_muse`) e Biblioteca de Apps/Plugins ([biblioteca-apps-plugins.md](biblioteca-apps-plugins.md)). Para distribuir sessões entre vários nós, veja [distribuicao-entre-nos.md](distribuicao-entre-nos.md).

Guia curto para o primeiro uso real. Tudo roda como o usuário dono do nó, nunca como administrador. O único passo que normalmente pede administrador é o `loginctl enable-linger` do fim, e ele é opcional.

## 1. O que a máquina precisa

- **Linux `x86_64` ou `aarch64` (ARM64)** com **systemd**, sessão de usuário do systemd (`systemctl --user` funcionando) e **cgroup v2** unificado (`/sys/fs/cgroup/cgroup.controllers` existe).
- **Node.js 22+** e npm, para os adaptadores ACP em npm e scripts.
- **Rede de saída** para o servidor pareado (TLS) e, para o agente, para o fornecedor. O motor não escuta porta nenhuma (M-3).
- Para compilar: o Rust fixado em `rust-toolchain.toml` (**1.99.1**). Em máquinas com < 6 GiB de RAM, crie swap e use `CARGO_BUILD_JOBS=2`.
- Para conferir tudo de uma vez antes de começar: `bash scripts/diagnostico-instalacao.sh`. Para atualizações futuras do código-fonte: [`docs/atualizacao-da-fonte.md`](atualizacao-da-fonte.md).

## 2. Compilar e instalar o executável

```
cargo build --release --bin motor
```

O executável fica em `target/release/motor`. O passo 6 copia esse arquivo para `~/.local/bin/motor`.

## 3. Instalar o adaptador do Claude

O adaptador não vem com o motor (M-63): ele é instalado na máquina, pelo npm, num prefixo do próprio usuário. Use a versão exata que a tabela `dados/agentes.toml` conhece (ex.: `0.119.2`, com suporte a Opus/Sonnet 5.6) e não deixe os scripts de instalação rodarem:

```
mkdir -p ~/.npm-global/adaptadores/claude-agent-acp-0.119.2 ~/.npm-global/bin
cd ~/.npm-global/adaptadores/claude-agent-acp-0.119.2
printf 'ignore-scripts=true\nsave-exact=true\nfund=false\n' > .npmrc
npm init -y >/dev/null
npm install --ignore-scripts --save-exact @agentclientprotocol/claude-agent-acp@0.119.2
ln -sf "$PWD/node_modules/.bin/claude-agent-acp" ~/.npm-global/bin/claude-agent-acp
npm ls --all >/dev/null && npm audit signatures      # árvore inteira coerente e assinada
install -D -m 0600 package-lock.json ~/.config/motor-adaptadores/claude-agent-acp-0.119.2.package-lock.json
```

Guarde o arquivo de travamento fora de qualquer repositório. Para reinstalar a mesma árvore, conferindo o sha512 de cada pacote, rode `npm ci --ignore-scripts` com ele. O motor acha o executável pelo `PATH`, então ponha `~/.npm-global/bin` no `PATH` do serviço (passo 6) ou use um caminho absoluto numa tabela local (`~/.config/motor/agentes.toml`).

A atualização automática e o modo de depuração do agente ficam desligados pela própria tabela de agentes: o motor fixa `DISABLE_AUTOUPDATER=1` e `DISABLE_UPDATES=1` e tira as variáveis de depuração do ambiente do agente. Trocar de versão é reinstalar pelo npm, depois de a tabela ser revista.

## 4. Política local mínima

Sem política, nenhuma sessão abre (M-11). Crie `~/.config/motor/politica.toml`, só do dono (M-69):

```
mkdir -p ~/.config/motor && chmod 700 ~/.config/motor
cat > ~/.config/motor/politica.toml <<'FIM'
pastas_permitidas = ["/home/ana/projetos/site"]
agentes_permitidos = ["claude"]
modos_permitidos = ["pergunta_sempre", "aceita_edicoes"]
teto_sessoes_acordadas = 0
abrir_sem_limites_impostos = true
permitir_perfis_geridos = true
FIM
chmod 600 ~/.config/motor/politica.toml
```

- `pastas_permitidas`: o caminho real, conferido por componente (M-12).
- `modos_permitidos`: `sem_permissao` e `automatico` só entram aqui como liberação explícita (M-14, P-3).
- `abrir_sem_limites_impostos = true`: necessário enquanto o motor não cria o grupo com teto por sessão (M-77). Sem essa linha, nenhuma sessão abre e `motor estado` diz por quê.

## 5. Perfil de credencial e pareamento

A chave de API entra pela entrada padrão, nunca pela linha de comando nem por variável de ambiente (M-43). Ela vai para o armazenamento de credenciais do motor (`~/.local/share/motor/segredos/`, arquivo `0600`):

```
~/.local/bin/motor perfil criar trabalho --agente claude < /caminho/do/arquivo-com-a-chave
```

### 5.1 Login feito no próprio agente (opcional; Claude)

Chave de API é o tipo padrão e o recomendado. Os termos públicos do fornecedor orientam usar chave de API em produtos feitos com o kit de desenvolvimento dele (Agent SDK, que o adaptador do Claude usa); usar o login da assinatura é escolha e risco do dono da instalação.

Esse tipo fica desligado até a política local liberar. Acrescente em `~/.config/motor/politica.toml`:

```
permitir_perfis_geridos = true
permitir_login_no_agente = true
# Adicione também a linha abaixo para liberar o botão "Conectar" por assinatura direto no portal web:
permitir_login_conduzido = true
```

Crie o perfil sem chave e entre pelo fluxo do próprio agente, no seu terminal:

```
~/.local/bin/motor perfil criar assinatura --agente claude --tipo login_no_agente
~/.local/bin/motor perfil login assinatura
```

- O `motor perfil login` roda o CLI oficial do Claude Code (`claude auth login`, da tabela de agentes), sem modificação, apontado para a pasta do perfil (`~/.local/share/motor/perfis/assinatura/config`, por `CLAUDE_CONFIG_DIR`). Instale o `claude` pelo canal do fornecedor antes.
- Não é uma tela de login do motor. O agente usa o seu terminal direto, e o motor não lê nem registra nada do que passa por ali. Também não vê, guarda, copia nem repassa token nenhum. Quem grava o login na pasta do perfil, e quem o lê depois, é o agente.
- O ambiente do login leva só as variáveis de terminal, idioma e tela, mais a pasta do perfil. Nenhuma variável de credencial passa, e nenhuma variável de proxy também (P-50).
- Só funciona na linha de comando desta máquina. O servidor não consegue disparar esse comando.
- `claude setup-token` não vale aqui. Ele imprime um token para alguém repassar, e o motor não aceita token repassado.
- Sem login feito, a sessão não abre, e o servidor recebe `conta.estado` com `falta_login`. Com `permitir_login_no_agente = false` (padrão), o perfil não é criado e a sessão é recusada com `perfil.tipo_nao_aceito`.
- Na lista de reserva de uma sessão não pode haver dois perfis de login de assinatura do mesmo fornecedor (M-47).

Parear com o servidor: a pessoa pede um código na tela do servidor e o digita aqui. Confira se a impressão da chave que o comando mostra é a mesma da tela antes de confirmar lá (M-2):

```
~/.local/bin/motor parear wss://servidor.exemplo <código>
```

Ou, com o convite que a tela mostra junto com o código (um texto só, que começa com `corppane-convite:`), colado na entrada padrão:

```
~/.local/bin/motor parear --convite -
```

O convite fixa a chave do servidor: se o servidor do outro lado tiver outra chave, o motor recusa e não guarda nada. Se o servidor usa uma autoridade própria no canal dos nós, o convite leva também essa raiz, e o motor passa a confiar só nela para esse servidor, sem precisar instalá-la no sistema. A conferência da impressão na tela continua igual.

## 6. Pasta padrão, política e serviço de usuário do systemd

```
scripts/instalar-servico.sh                         # cria ~/corppane/areas/trabalho, gera politica.toml (0600) e sobe o serviço
scripts/instalar-servico.sh --pasta ~/meu-projeto   # usa uma pasta que você já tem em vez da pasta padrão
```

O script prepara a pasta de trabalho escolhida, cria `~/.config/motor/politica.toml` com permissão `0600` se ainda não existir (preservando uma política já existente), copia `dist/systemd/motor.service` para `~/.config/systemd/user/`, roda `systemctl --user daemon-reload` e `systemctl --user enable --now motor.service`. Ao conectar pela primeira vez após o pareamento, o servidor vincula automaticamente a área correspondente em `nos_areas`. A unidade tem `Delegate=yes` (o systemd entrega ao motor uma subárvore do cgroup v2, regra P-11) e `KillMode=process`, para que um `systemctl --user restart motor.service` religue apenas o daemon enquanto os processos `motor anfitriao` e os turnos em andamento seguem vivos e são adotados automaticamente na volta (ver `docs/anfitriao.md`).

**Nenhuma chave vai na unidade.** Não ponha chave em `Environment=` nem em `EnvironmentFile=`. A chave fica no armazenamento de credenciais do motor, e o motor a entrega só ao processo do agente de cada sessão. Para o `PATH` com o adaptador, use `systemctl --user edit motor.service` e acrescente só isto:

```
[Service]
Environment=PATH=%h/.npm-global/bin:/usr/local/bin:/usr/bin:/bin
```

Para o motor seguir de pé sem sessão aberta do usuário (depois de sair, ou depois de reiniciar a máquina):

```
sudo loginctl enable-linger "$USER"
```

Esse comando **normalmente pede administrador**. Sem ele, o serviço sobe no login e para quando a última sessão do usuário fecha.

## 7. Como saber que está de pé

```
systemctl --user status motor.service       # active (running)
journalctl --user -u motor.service -n 50    # registro do motor (sem segredo: M-38, M-43)
~/.local/bin/motor estado                   # pareamento, política em vigor, desparelhado (M-68)
scripts/conferir-delegacao.sh               # Delegate=yes e controladores memory, cpu e pids no grupo
```

Na tela do servidor, o nó aparece conectado e manda o sinal de vida (`no.estado`) periodicamente (M-9). Se o servidor recusar a identidade, o motor para de reconectar e `motor estado` mostra "desparelhado". Nesse caso, pareie de novo (M-68).
