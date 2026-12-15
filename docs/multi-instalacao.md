# Instalação fácil em vários servidores, várias instâncias e um mestre (levantamento e desenho)

Pedido do Leo (08/12/2026), literal: "ter como instalar varias instancias e etc, facilidade para instalar em novos servidores, rodar multiplos lugares, linux, windows, etc, tendo um elegido como o mestre".

Esta etapa é só levantamento e desenho. Não tem código de produto. Base: `main` em `2dd574c`. Ramo: `feat/nucleo-multi-instalacao-20261208`.

Conversa com: a distribuição de trabalho entre nós (`docs/distribuicao-entre-nos.md` no ramo `feat/nucleo-distribuicao-nos-20261208`, aqui chamada de **DIST**), o preparo de publicação (ramo `chore/nucleo-preparo-publicacao-20261207`, aqui **PUB**) e o modelo comercial (subida automática em máquina e hospedagem em nuvem).

## 0. Leitura do pedido

A leitura da coordenação vale, com quatro ajustes que saíram do código:

1. **Os papéis já têm nome no banco.** A migração 059 criou `instalacao_estado.modo` com `sozinho` (mestre e nó na mesma máquina), `base` (mestre) e `no` (`crates/fundacao/migracoes/nucleo/059-instalacao-atualizacao-p11.sql:14-31`), e a configuração do `servico` já aceita esses três valores (`crates/servico/src/c8_instalacao.rs:183-188`, `:221-223`). Só que **ninguém grava essa linha**: não há `INSERT INTO instalacao_estado` fora de teste. A rota `GET /api/v1/config/instalacao` mostra o modo da configuração enquanto "o instalador ainda não gravou" (`c8_instalacao.rs:184-185`). O desenho usa esses nomes e não cria papel novo.
2. **Hoje, "mestre" = o `servico` com o banco, e cada nó confia na chave de identidade dele.** O nó guarda, no pareamento, o endereço, o id do servidor e a **chave pública Ed25519 do servidor** (`src/segredos.rs:76-83`). A semente dessa chave fica em `<pasta_dados>/identidade/servidor.chave` (`crates/servico/src/chave.rs:1-4`, `:24-26`). Consequência boa: promover outro servidor a mestre **com a mesma identidade** não exige reparear os nós. Consequência ruim: a mesma chave em duas máquinas é exatamente o cérebro dividido. A cerca (seção 5) existe para isso.
3. **O nó já aguenta o mestre fora do ar.** O motor reconecta com espera exponencial (`src/conexao.rs:199-229`), guarda os eventos no armazenamento local e, na volta, reenvia a partir do que o servidor diz ter (M-32, `src/conexao.rs:303-319`). Isso também faz de cada nó uma **réplica parcial dos eventos**, útil na promoção forçada (5.4).
4. **Windows e macOS estão bem mais longe do que "falta empacotar".** O motor no Windows é um esqueleto que recusa tudo (`docs/windows.md:3`), e o `servico` usa `std::os::unix` sem `cfg` em vários módulos (seção 2). O caminho curto para Windows é o nó Linux dentro do WSL2, e o porte nativo é uma frente própria.

## 1. O que já existe

### 1.1 Executáveis e comandos

| Peça | O que faz hoje | Onde |
|---|---|---|
| `servico` | `executar`, `conferir`, `token`, `conta definir`, `importar-redb`, `migrar-legado` | `crates/servico/src/main.rs:14-21` |
| `motor` | `executar`, `parear <endereço> <código> [--sim]`, `perfil`, `estado`, `anfitriao` | `src/main.rs:22-23`, `:92-172` |
| `nucleo-ajudante` | processo privilegiado de lista fechada (só leitura na fatia C0), `--config` único | `crates/ajudante/src/main.rs:1-4`; unidade `deploy/systemd/orquestrador-ajudante.service` |
| crate `subir` | **não é instalação do núcleo**: é a subida de projetos e apps (risco, release, fiscal de subidas, publicados) | `crates/subir/src/lib.rs:1-15` |
| crate `servidores` | SSH real para servidores de terceiros: `exec`, SFTP confinado, túneis, terminal, tarefas desanexadas | `crates/servidores/src/lib.rs:3-23` |
| crate `clientes-nativos` | pareamento de aparelhos (celular/desktop), DPoP, passkey, push; **não é o pareamento de nó** | `crates/clientes-nativos/src/pareamento.rs` |
| `desktop/` | casca Tauri do app Desktop Windows, com o fluxo de release Windows em rascunho | `desktop/README.md:1-30`, `desktop/ci/windows-release.yml` |

### 1.2 Instalação: o que é manual e o que é um comando

Do `docs/instalar.md` (só o motor; não existe guia do `servico`):

| Passo | Hoje | Onde |
|---|---|---|
| Requisitos: Linux, `systemctl --user`, cgroup v2 | conferência manual | `docs/instalar.md:7` |
| Obter o executável | **compilar** (`cargo build --release --bin motor`); não há download | `docs/instalar.md:14-18` |
| Adaptador do Claude | 8 linhas de npm manual, com travamento e `npm audit signatures` | `docs/instalar.md:24-33` |
| Política local | escrever `politica.toml` à mão | `docs/instalar.md:41-52` |
| Perfil e chave | `motor perfil criar` pela entrada padrão (bom: nada em linha de comando) | `docs/instalar.md:64` |
| Parear | `motor parear wss://… <código>` e comparar a impressão na tela | `docs/instalar.md:92-96` |
| Serviço | **um comando**: `scripts/instalar-servico.sh` (unidade de usuário, `Delegate=yes`, `KillMode=process`) | `docs/instalar.md:101-104`; `dist/systemd/motor.service` |
| Seguir de pé sem login | `sudo loginctl enable-linger` | `docs/instalar.md:116` |

Do lado do `servico`, tudo é manual. A pilha de teste (`playground/nucleo/imagem/iniciar.sh`, só leitura) é hoje o único "instalador" que existe, e mostra o que um instalador de verdade tem de fazer:

- escreve o `servico.toml` com `pasta_dados`, `endereco_nos` e `endereco_api` no laço local (`iniciar.sh:42-48`);
- cria uma autoridade própria e o certificado do canal dos nós com `openssl` (`iniciar.sh:297-302`), porque o canal dos nós é sempre TLS 1.3 (`crates/servico/src/config.rs:370-381`);
- cria as contas pela entrada padrão e pareia o motor pelo fluxo real: entra como administrador, pede o código em `POST /api/v1/nos/pareamento`, roda `motor parear`, lê a tentativa e confirma a impressão (`iniciar.sh:228-265`);
- republica a porta da API com `socat`, porque fora do laço local o `servico` exige TLS (`iniciar.sh:388`, `README.md` da pilha).

### 1.3 Pareamento de nó e canal TLS

- Código de uso único: 12 símbolos Crockford (60 bits) em `XXXX-XXXX-XXXX` (`crates/servico/src/api.rs:700-708`), só pedido por pessoa (`:718-720`), guardado só como resumo (`:724-733`), validade de 1 a 600 s (`config.rs:465-466`). Rotas: `/v1/pareamentos/*` e `/v1/nos/*` (`api.rs:148-157`) e `/api/v1/nos/pareamento(s)` (`crates/servico/src/api_v1.rs:704-705`).
- Canal dos nós: WebSocket sobre TLS 1.3, só `/pareamento` e `/contrato` (`crates/servico/src/canal.rs:1-8`, `:144`, `:170`). Bloqueio por endereço depois de falhas, que sobrevive a reinício (`canal.rs:197-226`, `:254-264`). Uma tentativa pendente por código e confirmação humana da impressão (`canal.rs:310-328`; `api.rs:800-820`).
- Prova de identidade dos dois lados amarrada ao material exportado da sessão TLS (`canal.rs:130-137`; `src/conexao.rs:4-6`). O motor confia na cadeia até as raízes do sistema e no nome (`src/tls.rs:1-26`): com autoridade própria, o nó precisa da raiz no sistema (`SSL_CERT_FILE`), que é como a pilha de teste faz.
- Versões: contrato versão 1 (`crates/motor-contrato/src/contrato.rs:16`); a revisão estava em 7 quando este levantamento foi feito e está em 8 na main de 09/12/2026 (`:18`). O servidor marca `versao_incompativel` no nó (`canal.rs:505-517`, `:640`, `:670`). A revisão seguinte é da DIST (bloco `carga`).
- **Revisão do mandato (`REV_MANDATO`):** neste documento, a revisão do contrato que o mandato e a época (I8) vão usar se chama `REV_MANDATO`. O número é dado pela coordenação na hora da junção (hoje seria a 10, depois da 9 da DIST). Nenhuma das fatias I1 e I3 mexe no contrato.

### 1.4 Atualização (P11)

- Verificação do feed assinado (Minisign, duas chaves pinadas na configuração, anti-downgrade, quarentena), sem baixar pacote: `crates/servico/src/c8_instalacao.rs:15-46`; rotas `:435-437`.
- Domínio puro de troca atômica, drenagem (`PRAZO_DRENAGEM_PADRAO_S` = 6 h), sonda de saúde e rollback em 30 s: `crates/nucleo-redesenho/src/atualizacao_p11/troca_rollback.rs:1-18`. O manifesto já traz `contrato_motor_min/max` e o artefato é escolhido pela interseção com o que o host suporta (`atualizacao_p11/manifesto.rs:138-139`, `:884-911`). Testes: `crates/nucleo-redesenho/tests/atualizacao_p11.rs` (3.293 linhas).
- Tabela por componente e por nó, com `papel_binario` (`servico`, `motor`, `executor`, `janela`, `ajudante`), versão rodando e drenagem (`059-…sql:262-277`). A rota lê essa tabela (`c8_instalacao.rs:760-839`), mas **nada a preenche**: o motor manda a versão no `no.estado` e ela não chega lá.
- **Não ligado:** a troca, a drenagem e o rollback não são chamados pelo `servico` (nenhuma referência a `troca_rollback`, `ca_interna` ou `receitas_endereco` em `crates/servico/src`). O motor não tem atualização própria.
- Release (PUB): `.github/workflows/release.yml`, rascunho desligado, gera `.tar.gz` + `.sha256` + `SHA256SUMS` por alvo, com macOS e Windows como experimentais (`release.yml:87-105`, `:134-158`); atestação de procedência e assinatura ainda são notas (`:170-177`).

### 1.5 Cópia e restauração

- Rotas `GET/PUT /api/v1/config/backup`, `POST …/agora` e `POST …/restaurar` existem só com as travas: respondem "não ligado" (`crates/servico/src/c3_admin.rs:146-149`, `:1051-1053`, `:1116-1117`). Tabela `backup_execucoes` com tipos `automatico`, `manual`, `pre_migracao` e `pre_atualizacao` (`049-banco-unico.sql:616-630`).
- O plano de cópia segura por `VACUUM INTO` existe como domínio puro (`crates/subir/src/c4/mcp_e_range.rs:2427-2440`), usado para apps.
- Na prática, a cópia de hoje é a do volume da pilha de teste, feita à mão (`.tgz` do volume, descrito no README da pilha).

### 1.6 Pasta de dados e identidade

- `pasta_dados` única por `servico` (`config.rs:17`), com `nucleo.db`, `eventos.db` e `busca.db` em WAL, pasta `0700` e arquivos `0600` (`crates/servico/src/banco.rs:1-15`), `identidade/servidor.chave` (`chave.rs:24-26`), `cofre.key` (`crates/servico/src/nucleo_estado.rs:760`) e `enderecos.json` (`crates/servico/src/lib.rs:698-699`).
- **Não há trava de uso exclusivo da pasta no `servico`.** Dois processos com a mesma configuração só esbarram no bind das portas (`lib.rs:678-681`); com portas diferentes, os dois escreveriam no mesmo banco. O motor tem trava (`flock`, `src/sistema/diversos.rs:56-58`).
- Identificadores: `servidor` (id estável em `servico_meta`, `chave.rs:49-56`) e `instalacao_id` (059, nunca gravado).
- Motor: pastas XDG (`src/caminhos.rs:1-8`, `:34-55`). Variáveis XDG separadas permitem mais de um motor por usuário, mas o padrão é um motor por usuário do sistema, com um pareamento só.

### 1.7 Ajudante privilegiado

Um por máquina: soquete fixo em `/run/orquestrador-ajudante/`, configuração fixa em `/etc/orquestrador/ajudante.toml` e **um único** `uid_servico_autorizado` (`crates/ajudante/src/config.rs:9`, `:31`; `deploy/systemd/orquestrador-ajudante.service:5-17`). Com duas instâncias na mesma máquina, a segunda não tem ajudante (4.3).

## 2. Suporte por sistema (hoje)

Conferido por leitura de código e de `Cargo.toml`. Nada foi compilado para outro alvo nesta etapa (sem cargo).

| Peça | Linux | Windows | macOS |
|---|---|---|---|
| **`servico` (mestre)** | **funciona** (produção da pilha de teste, Debian 13) | **falta muito**: `use std::os::unix` sem `cfg` em `banco.rs:19`, `chave.rs:7`, `areas.rs:19`, `arquivos.rs:32-34`, `navegador.rs:31`, `nucleo_estado.rs:11`, `c5_conteudo.rs:109`, `m1_midias.rs:27`, `nucleo_migracao.rs:15`, `importar_redb.rs:23`, `c4_estatico.rs:49`; `rustix` só em `cfg(unix)` (`crates/servico/Cargo.toml:64-65`) mas usado em código sem `cfg`; terminal por PTY; PDF e git com Landlock (Linux, com alternativa recusando em outro sistema: `arquivos.rs:4435`, `:4552`). Não compila. | **falta pouco a médio, não conferido**: é Unix, mas `terminal.rs:96-97` importa `openat2` do `rustix` sob `cfg(unix)`, e `openat2` só existe em Linux; o mesmo risco em `navegador.rs:58`. Landlock já tem ramo "não Linux". |
| **`motor` (nó)** | **funciona** (systemd de usuário, cgroup v2, `Delegate=yes`) | **falta muito**: compila como esqueleto que recusa tudo (`src/sistema/mod.rs:14-21`; `docs/windows.md:3`). São 17 itens, três de dificuldade alta: tarefa de processos (job object), ficha restrita e subir o adaptador `.cmd` sem passar pelo interpretador (`docs/windows.md:27`, `:30`, `:40`) | **falta muito**: `compile_error!` para qualquer sistema que não seja Linux nem Windows (`src/sistema/mod.rs:23-26`); precisaria de uma terceira implementação de `sistema::*` (sem cgroup: `setrlimit` e `posix_spawn`) |
| Agentes no nó (Claude via ACP) | funciona (Node 22 + adaptador fixo) | depende do motor; adaptador vira `.cmd` (item 14 de `docs/windows.md`) | depende do motor |
| `nucleo-ajudante` | funciona (só leitura) | não se aplica (é `nft`/systemd) | não se aplica |
| Serviço do sistema | systemd (usuário para o motor; sistema para o ajudante) | tarefa agendada por usuário proposta (`docs/windows.md:35`); Serviço do Windows pede administrador | não existe (launchd) |
| Release | alvo principal (`release.yml:96-101`) | experimental (`:104-105`) | experimental (`:102`) |
| Desktop (PC da pessoa, ponte) | — | casca Tauri e fluxo de release Windows em rascunho (`desktop/README.md`) | — |

**WSL2 (Windows):** o motor Linux deve rodar dentro de uma distribuição WSL2 com systemd ligado. **Não conferido aqui**: falta medir se a sessão de usuário do systemd e a delegação de cgroup v2 funcionam no WSL2 da versão atual. Se a delegação falhar, o motor já recusa e diz por quê em `motor estado`, por causa da regra M-77 com `abrir_sem_limites_impostos` (`docs/instalar.md:57`).

Resumo: **mestre só em Linux** (ou em contêiner Linux em qualquer sistema). **Nó em Linux já; nó em Windows pelo WSL2 a curto prazo, e nativo depois do porte de `docs/windows.md`.** macOS fica para depois, se sair barato depois do Windows.

## 3. Desenho da instalação

### 3.1 Pacote e verificação (mínimos de segurança)

- **Um arquivo por alvo**, o que o `release.yml` já produz: `corppane-<versão>-<alvo>.tar.gz` com `servico`, `motor`, `nucleo-ajudante`, licença e avisos. A esse arquivo se somam **`SHA256SUMS` assinado por Minisign**, com as mesmas duas chaves (primária e de rotação) que o P11 já exige para o feed (`c8_instalacao.rs:41-46`). Não entra chave nova no produto.
- **Nada de `curl | sh`.** O instalador é um script curto e legível (`instalar.sh`, POSIX sh), publicado junto com o pacote e com as **duas chaves públicas escritas dentro dele**. O caminho documentado é: baixar o script, ler, conferir o sha256 do próprio script contra a página de release, e só então rodar. O script baixa o `.tar.gz` e o `SHA256SUMS.minisig`, confere a assinatura (com o `minisign` do sistema, ou com o próprio `motor` já baixado, que ganha um subcomando `verificar-assinatura` reaproveitando `motor_contrato::identidade::conferir_bytes`, citado em `c8_instalacao.rs:44`) e o sha256 do arquivo. **Se a conferência falha, nada é extraído.**
- **Instalação sem rede** (máquina isolada ou "subida automática"): `instalar.sh --pacote <arquivo.tar.gz> --somas <SHA256SUMS> --assinatura <.minisig>`. A conferência é a mesma.
- Pacote `.deb`/`.rpm` e MSI ficam para quando houver procura, depois de o script estar estável (pergunta 3).

### 3.2 Instalador Linux

```
sudo sh instalar.sh mestre --instancia acme --endereco mestre.acme.com
sudo sh instalar.sh no --instancia acme --convite 'corppane-convite:…'
sudo sh instalar.sh sozinho --instancia acme # mestre e nó na mesma máquina
```

O instalador precisa de administrador **uma vez**: para criar o usuário de sistema, as pastas e a unidade. **Os serviços rodam sem root**, cada um com um usuário próprio:

| Papel | Usuário do sistema | Unidade | Pastas |
|---|---|---|---|
| mestre | `corppane-<inst>` | `corppane-servico@<inst>.service` (sistema, `User=`) | `/etc/corppane/<inst>/servico.toml` (root:corppane-<inst> 0640), `/var/lib/corppane/<inst>/` (0700) |
| nó | `corppane-no-<inst>` | `corppane-motor@<inst>.service` (sistema, `User=`, `Delegate=yes`, `DelegateSubgroup=motor`, `KillMode=process`, iguais a `dist/systemd/motor.service`; `RuntimeDirectory=corppane-no-<inst>` **com `RuntimeDirectoryPreserve=restart`**: sem ela, a religada apaga os soquetes `motor/h/*.sock` e, com o `KillMode=process`, o anfitrião vivo fica sem soquete e a sessão vai a erro na adoção —, provado numa unidade descartável) | `XDG_*` apontados para `/var/lib/corppane-no/<inst>/{config,dados}` e `/run/corppane-no/<inst>` |
| ajudante (opcional) | root, lista fechada | `corppane-ajudante@<inst>.service` | `/etc/corppane/<inst>/ajudante.toml`, `/run/corppane-ajudante/<inst>/` |

- **Unidade de sistema com `User=` para nó em servidor**, em vez da unidade de usuário com `enable-linger`: o servidor não tem login de pessoa, e o `Delegate=` vale do mesmo jeito em unidade de sistema. A unidade de usuário de hoje continua para o nó no computador pessoal (pergunta 4).
- O `servico` sobe com **`endereco_api` e `endereco_nos` em `127.0.0.1`**, como hoje. O instalador **não abre porta**. A exposição é uma escolha à parte, `--borda <tipo>`: túnel (receita `borda_tls_tunel`, `crates/nucleo-redesenho/src/atualizacao_p11/receitas_endereco.rs:51-56`), proxy reverso já existente (com `proxy_confiavel`, que só vale com os dois ouvintes no laço local, `config.rs:383-391`) ou TLS direto (`tls_consumo`, `config.rs:375-380`). Nos dois últimos casos, o próprio instalador imprime a regra de firewall para a pessoa aplicar, mas não a aplica.
- O canal dos nós precisa de um nome com certificado. Sem domínio, o instalador cria uma **autoridade própria da instância** (como a pilha de teste faz, `iniciar.sh:297-302`), guarda a chave da autoridade fora da pasta do serviço e põe a impressão da raiz no convite (3.3). Com domínio, usa o certificado da borda.
- O instalador do mestre chama um subcomando novo, `servico instalar` (fatia I2). Ele grava a configuração mínima, gera a identidade, grava a linha `instalacao_estado` (modo, plataforma, arquitetura, `instalacao_id`) e cria a conta de administrador **com a senha pela entrada padrão**, do jeito que `servico conta definir` já faz (`main.rs:16`). Ele é idempotente: se a instância já existe, recusa.

### 3.3 Como o nó novo entra (convite)

Hoje, o nó entra com endereço e código digitados, e a pessoa confere a impressão na tela (`docs/instalar.md:92-96`). O desenho mantém isso e acrescenta o **convite**, um texto só, para copiar e colar:

```
corppane-convite:1.<endereço wss>.<código>.<impressão da chave do servidor>.<impressão da raiz TLS, se autoridade própria>
```

- Sai na mesma resposta do código de pareamento de hoje (campo `convite` em `POST /v1/pareamentos/codigo` e `POST /api/v1/nos/pareamento`, só pessoa, como `gerar_codigo` em `api.rs:718-720`), sem rota nova. O código é o de hoje: uso único, 60 bits, no máximo 10 min. *(Feito na I3; o desenho original previa uma rota própria, que ficou desnecessária.)*
- `motor parear --convite` **fixa a chave do servidor** que veio no convite: se o servidor do outro lado apresentar outra chave, o motor recusa **antes de gravar** qualquer coisa. Com autoridade própria, o motor confia **só naquela raiz** para aquele endereço, sem mexer nas raízes do sistema.
- A confirmação humana da impressão do **nó** na tela continua obrigatória (S-13/S-14). O convite tira o risco de digitação, mas não a confirmação.
- **Nenhuma chave privada é copiada à mão**: o nó gera o próprio par (como hoje), e o convite só leva valores públicos e o código de uso único.
- Para a "subida automática em máquina" e para a nuvem, o mesmo convite vai no arquivo de respostas do instalador (`--convite-arquivo`, `0600`, apagado depois do uso), e a confirmação da impressão é feita na tela por quem pediu a máquina. Uma confirmação automática sem pessoa fica fora (pergunta 7).
- Fatia futura (I12): a tela do mestre instala um nó num servidor já cadastrado em `crates/servidores`, mandando o pacote por SFTP e rodando o instalador por `exec`. Como isso exige `sudo` no servidor de destino, ela pede aprovação humana explícita.

### 3.4 Windows e macOS

- **Fase 1, Windows = nó no WSL2.** O instalador do Windows é um script PowerShell que confere a assinatura, garante uma distribuição WSL2 com systemd e roda o `instalar.sh no` dentro dela. O motor é o de Linux. **O mestre no Windows fica fora** (pergunta 2): quem quiser roda o contêiner Linux.
- **Fase 2, nó nativo no Windows**: o porte de `docs/windows.md`, na ordem que ele mesmo sugere (`docs/windows.md:45-51`). O serviço é a tarefa agendada por usuário (item 9), e o instalador vira MSI assinado, depois que a assinatura de código do `desktop/ci/windows-release.yml` estiver de pé.
- **macOS**: só depois do Windows nativo, com `launchd` e uma terceira implementação de `sistema::*`.

### 3.5 Atualização coordenada mestre × nós

Regra: **o mestre atualiza primeiro, e os nós depois.** O mestre aceita nós da revisão de contrato atual e da anterior (hoje são só `VERSOES_CONTRATO = [1]` e a revisão vai sendo acrescida sem quebrar). O manifesto já carrega `contrato_motor_min/max` (`manifesto.rs:138-139`).

1. O mestre passa a **preencher `atualizacao_componentes_estado`** com o `motor` e a versão que cada nó manda no `no.estado` (fatia I6; a tabela e a rota de leitura existem, `059-…sql:262-277`, `c8_instalacao.rs:789-839`).
2. Antes de aplicar uma versão, o mestre confere se **algum nó ativo ficaria fora** da faixa `contrato_motor_min..max` do novo manifesto. Se ficar, recusa com a lista dos nós, salvo confirmação de quem administra.
3. Nó: `motor atualizar` busca o mesmo feed, confere com as mesmas chaves e faz a troca com o `KillMode=process` de hoje: os turnos em andamento seguem vivos e são adotados (`docs/instalar.md:104`). O nó só se atualiza com o mestre já na versão nova.
4. Um nó de versão incompatível aparece como `versao_incompativel` (já existe) e não recebe sessão nova.

A troca do binário do mestre (drenagem, sonda e rollback) é o P11 já desenhado. Ligá-la é frente dele, e este desenho só depende dela para a atualização automática. A atualização manual (parar, trocar o binário, subir) já funciona hoje.

### 3.6 Desinstalação limpa

- `instalar.sh remover --instancia X` para e desabilita as unidades, remove as unidades e os executáveis da instância e **mantém os dados**. A remoção dos dados é um passo separado, `--apagar-dados`, que pede a pessoa digitar o nome da instância.
- No nó, antes de remover, `motor desparear` (subcomando novo, I7) avisa o mestre (revoga o nó na lista) e apaga `segredos/` e os perfis. Se o mestre não estiver acessível, o nó apaga localmente e avisa que a revogação no mestre fica pendente.
- O usuário de sistema da instância é removido no fim. Fica o registro em `/var/log` do journal, sem segredo nenhum (M-38).

## 4. Várias instâncias

### 4.1 O que separa uma instância da outra

| Coisa | Por instância | Como |
|---|---|---|
| Nome | `<inst>`: `[a-z0-9-]{1,32}` | novo campo `instancia` no `servico.toml`, conferido na subida e mostrado nos registros e na rota de instalação |
| Pasta de dados | `/var/lib/corppane/<inst>/` | já é `pasta_dados` |
| Trava | arquivo `trava` na pasta com `flock` exclusivo | **falta** no `servico` (1.6); fatia I1 |
| Portas | API e nós no laço local, alocadas pelo instalador a partir de uma base, gravadas no `servico.toml` | o instalador recusa porta ocupada |
| Usuário do sistema | `corppane-<inst>` e `corppane-no-<inst>` | as permissões `0700`/`0600` já isolam por uid |
| Nome do serviço | `corppane-servico@<inst>`, `corppane-motor@<inst>`, `corppane-ajudante@<inst>` | unidades-modelo do systemd |
| Identidade | `servidor` e `servidor.chave`, `instalacao_id` | gerados por instância, nunca copiados entre instâncias |
| Ajudante | um por instância, com soquete e configuração próprios | hoje é um por máquina (1.7); fatia I5 |

### 4.2 O que nunca se compartilha entre instâncias

- `identidade/servidor.chave` (senão os nós de uma instância aceitam a outra);
- `cofre.key`, `rotinas-aprovacao.key` e qualquer chave de selo (a pilha de teste já trata essas chaves como não copiáveis);
- `nucleo.db`, `eventos.db` e `busca.db`;
- a chave TLS do canal dos nós, a chave TLS de consumo e a chave da autoridade própria;
- a chave de `proxy_confiavel`;
- os segredos e perfis do motor (um motor é pareado a um mestre só: `Pareamento` é único, `src/segredos.rs:76-83`). Uma máquina que serve duas instâncias roda **dois motores, cada um com seu usuário**.

Pode ser compartilhado: os executáveis da mesma versão (`/opt/corppane/<versão>/`), as chaves públicas de atualização, o adaptador npm (só leitura) e as raízes de certificado do sistema.

### 4.3 Na mesma máquina

Funciona com os itens de 4.1. Os pontos de atrito são três: (a) o ajudante único e o `uid_servico_autorizado` único, que se resolvem com um ajudante por instância (I5); (b) as receitas de máquina inteira (`firewall_base`, `proxy_warp_local`), que não podem ser aplicadas por duas instâncias, e por isso passam a valer só para a instância marcada como **dona da máquina** no instalador, enquanto as outras recebem `403`; (c) o teto de memória: o instalador mostra a soma dos tetos (`teto_sessoes_acordadas` × ~460 MB por sessão, da medida do M-54) contra a memória da máquina, e avisa quando passa.

## 5. Mestre

### 5.1 Papel fixo na instalação

O papel é escolhido no instalador (`mestre`, `no` ou `sozinho`) e gravado em `instalacao_estado.modo` (`base`, `no` ou `sozinho`). Cada instância tem **um mestre só**, e o papel não muda sozinho. Uma máquina pode ser mestre da instância A e nó da instância B.

Instâncias podem ter também um servidor **reserva**: tem o `servico` instalado, a unidade desabilitada e nenhum dado. Ele existe para receber a promoção.

### 5.2 Mandato e época (a cerca)

A promoção só é segura se o mestre antigo não puder voltar escrevendo. A cerca tem três camadas, e a primeira é a que garante:

1. **Época no canal dos nós (contrato, revisão `REV_MANDATO`).** O mestre guarda em `servico_meta` uma `epoca_mestre` (começa em 1) e manda no `ola_servidor` um **mandato** assinado pela chave do servidor: `{servidor, instalacao_id, epoca, host_id, emitido_em}`. O nó guarda a **maior época que já viu** no armazenamento local e **recusa** um servidor com época menor, mesmo com a chave certa, sem desparelhar. Assim, um mestre antigo que volte com a mesma chave não consegue abrir sessão, nem receber evento, nem disparar rotina em nenhum nó que já falou com o novo.
2. **Guarda na subida do `servico`.** Depois da primeira promoção (`epoca_mestre > 1`), o `servico` sobe em **"aguardando mandato"**: tela só leitura, agenda parada, conectores sem saída externa e webhooks recusados, até que **um nó confirme** que a época dele é a maior que o nó conhece, ou que **quem administra confirme no console da máquina** (`servico assumir-mandato`, que pede a pessoa digitar o nome da instância). Se um nó responder com uma época maior, o `servico` entra em **"cassado"**: fica só leitura, com aviso na tela e auditoria, e não sai desse estado sozinho. Antes da primeira promoção, nada muda (custo zero para quem nunca promove).
3. **Lápide local e borda.** A entrega planejada grava `MESTRE_ENTREGUE` na pasta de dados do antigo, e o `servico` recusa subir com ela. A borda (DNS, túnel ou proxy) aponta para o novo, e o antigo, que escuta só em `127.0.0.1`, deixa de ser alcançável pelas pessoas.

Limite que fica registrado: um mestre antigo que volte **sem nenhum nó alcançável** e com a guarda 2 desligada por alguém no console pode servir a tela a quem chegar até ele pela borda antiga. Por isso, a confirmação manual da guarda 2 pede a pessoa digitar o nome da instância e fica na auditoria. O núcleo não tenta resolver isso sem quórum (5.5).

### 5.3 Promoção planejada (o mestre antigo está de pé)

1. Na reserva: `instalar.sh reserva --instancia acme` (executáveis da **mesma versão** do mestre, unidade desabilitada).
2. No mestre: `servico entregar-mestre --instancia acme`. Ele (a) para de aceitar escrita e sessão nova, como na drenagem do P11, e espera os turnos em andamento até um prazo (padrão de 15 min, depois do qual corta); (b) esvazia os outboxes; (c) faz `VACUUM INTO` dos três bancos com `integrity_check`; (d) junta identidade, `cofre.key`, chaves de selo e o material TLS do canal dos nós num **pacote de entrega cifrado** com uma frase mostrada uma vez no console (nunca no chat nem na tela web); (e) grava a lápide e para.
3. A pessoa leva o pacote para a reserva (scp, por exemplo; o pacote é cifrado).
4. Na reserva: `servico assumir-mestre --pacote <arquivo>` pede a frase pela entrada padrão, confere os sha256 do manifesto do pacote, restaura, **incrementa a época** e sobe.
5. A borda passa a apontar para a reserva. **O nome do mestre não muda** (pergunta 6): os nós reconectam sozinhos, com a mesma chave do servidor e uma época maior, e reenviam os eventos que faltam (M-32).

Critério de pronto: os nós que estavam conectados voltam a `conectado` sem reparear, e nenhum evento falta nem se repete na linha do tempo.

### 5.4 Promoção forçada (o mestre antigo caiu e não volta)

Igual à 5.3, mas o ponto de partida é a **última cópia cifrada** (`/config/backup`, que hoje responde "não ligado"; depende da frente de cópia) e o pacote de identidade guardado fora da máquina. A época sobe **duas** casas, para ficar acima de qualquer mandato que o antigo possa ter emitido depois da cópia. O que se perde é o que aconteceu entre a cópia e a queda. Os nós devolvem parte disso: eles reenviam, a partir do `ultimo_seq` do mestre restaurado, os eventos que ainda guardam (`src/conexao.rs:303-319`). Contas, decisões e mensagens feitas na tela nesse intervalo se perdem. O RPO (perda máxima aceitável) é o intervalo da cópia, e isso aparece na tela de promoção.

### 5.5 O que os nós fazem com o mestre fora

O que já é verdade hoje (nenhuma mudança proposta):

- **Terminam o turno em andamento.** O agente segue rodando no nó, e os eventos vão para o armazenamento local. Pedido de permissão fica esperando a pessoa (não há quem responda sem o mestre).
- **Guardam e reenviam.** O nó reconecta com espera exponencial e, na volta, reenvia a partir do que o servidor tem (`src/conexao.rs:199-229`, `:303-319`).
- **Por quanto tempo:** não há prazo em tempo. Há teto em bytes do armazenamento (`teto_registro_bytes`, com poda, `src/armazenamento.rs:705-708`) e os degraus do M-72: quando o armazenamento enche, novas mensagens ficam `na_fila` com `eventos_retidos` ou `disco_cheio`.
- **Não começam trabalho novo**, porque todo trabalho novo vem do mestre.

O que se acrescenta: a recusa por época (5.2). Para rotinas, vale a espera durável que já existe na agenda (`agenda_esperas_no`, 12 h a 72 h, citada na DIST 1.3), contada no mestre.

### 5.6 Eleição automática: avaliação

O que ela exigiria:

1. **Réplica do banco em outra máquina, quase em tempo real.** O banco é SQLite local em WAL. As saídas conhecidas são: enviar o WAL para uma réplica (assíncrono, com janela de perda), usar um sistema de arquivos replicado com líder por concessão (depende de um serviço de consenso externo) ou trocar o armazenamento por um SQLite distribuído com Raft (troca a API e reescreve `banco.rs`). Nenhuma delas é pequena.
2. **Quórum.** Pelo menos três votantes. Os nós podem ser testemunhas, porque já têm canal autenticado com o mestre e o reserva. Com um nó só, não há quórum.
3. **Cerca com token monotônico.** A época de 5.2 é exatamente esse token. O mestre teria de **se cercar sozinho** quando perde contato com a maioria (concessão que vence), antes de a reserva se promover.
4. **Efeitos externos idempotentes.** O mestre manda e-mail, webhook, push e chamadas de conectores. Em troca de mestre, uma ação pode sair duas vezes ou nenhuma, e só um registro de saída com chave de idempotência por época resolve isso.

Riscos: cérebro dividido com a réplica assíncrona (dois mestres aceitando escrita por alguns segundos), perda de dados igual à janela de réplica, troca de mestre por um soluço de rede (precisa de histerese), e muito mais estado para testar.

**Recomendação:** não fazer agora. A ordem é: (1) promoção manual com época (I8 a I10); (2) **reserva quente**, com o WAL enviado para a reserva e o RPO medido; (3) só então, e **só para a hospedagem em nuvem**, uma eleição assistida (os nós são as testemunhas, a reserva só se promove com a maioria dos nós dizendo que perdeu o mestre por N minutos, e o mestre se cerca sozinho quando perde a maioria). Essa eleição é opcional e fica desligada por padrão. Sem a cerca de 5.2 já ligada e testada, não há eleição automática.

## 6. Fatias

Ordem proposta. Cada fatia junta sozinha. **Migrações novas: nenhuma necessária.** O que se grava cabe em `servico_meta` (época, instância), em `instalacao_estado` e em `atualizacao_componentes_estado` (ambas da 059) e na trilha de auditoria (`registro`). Se a coordenação quiser um histórico consultável de mandatos, isso é **1 migração opcional** (tabela só de inserção, `mestre_mandatos`), e eu não recomendo agora.

**Contrato:** uma revisão, a `REV_MANDATO` (a seguinte à da DIST; hoje seria a 10): o mandato no `ola_servidor` e a recusa por época menor.

| # | Fatia | Critério verificável | Testes |
|---|---|---|---|
| **I1** | `servico`: campo `instancia` e trava exclusiva (`flock`) em `<pasta_dados>/trava` | o segundo `servico` com a mesma pasta e outras portas sai com erro claro e não abre o banco | integração: dois processos na mesma pasta temporária; `conferir` recusa nome de instância inválido |
| **I2** | `servico instalar`: configuração mínima, identidade, autoridade própria do canal, conta de administrador pela entrada padrão, linha `instalacao_estado` | numa pasta vazia, `instalar` e depois `conferir` passam; rodar de novo recusa; pasta `0700` e arquivos `0600`; `GET /api/v1/config/instalacao` responde `registrada: true` | integração em pasta temporária (sem rede, sem root); senha nunca aparece na saída |
| **I3** | Convite: campo `convite` na resposta do código + `motor parear --convite` com a chave do servidor e a raiz fixadas | convite com chave trocada: o motor recusa antes de gravar; convite certo: pareia com a confirmação humana igual à de hoje | `tests/` do motor com servidor falso; rota só para pessoa (agente leva 403) |
| **I4** | `instalar.sh` (Linux) + unidades-modelo `corppane-{servico,motor}@.service` + `motor verificar-assinatura` | assinatura ou sha errados: nada é extraído; as unidades passam na conferência no estilo de `tests/instalavel.rs`; nenhum segredo em `Environment=` | teste estático das unidades e do script (como `tests/instalavel.rs`); a prova em contêiner é da coordenação |
| **I5** | Várias instâncias: alocação de portas, usuários, ajudante por instância, "dona da máquina" para as receitas de máquina | duas instâncias na mesma máquina de teste sem colisão; o ajudante de uma recusa o `servico` da outra | integração com duas pastas; teste de configuração do ajudante com uid de outra instância |
| **I6** | Versões dos nós em `atualizacao_componentes_estado` + recusa de atualização que deixaria nó fora da faixa + `motor atualizar` | a rota de atualizações lista cada nó com a versão; um manifesto fora da faixa de um nó ativo é recusado com a lista | unitários sobre as migrações reais (`sqlite3` + 001..060); motor falso com versão antiga |
| **I7** | Desinstalação: `instalar.sh remover`, `motor desparear` | depois de remover sem `--apagar-dados`, os dados ficam e as unidades somem; com `--apagar-dados`, só com o nome digitado | teste do script em pasta raiz falsa |
| **I8** | Mandato e época (contrato rev. `REV_MANDATO`): `ola_servidor` assinado com época; o nó guarda a maior e recusa a menor | um servidor com a mesma chave e época menor é recusado e o nó **não** desparelha; com época maior, conecta e reenvia | `motor-contrato`: ida e volta e campo ausente (a revisão anterior continua aceita); integração com dois `servico` e um motor falso |
| **I9** | `entregar-mestre` / `assumir-mestre` + lápide + guarda "aguardando mandato"/"cassado" | a promoção planejada de ponta a ponta numa máquina de teste: os nós voltam sem reparear, sem evento faltando nem repetido; o antigo, religado sem lápide, fica "cassado" | integração: dois `servico` + motor falso; o pacote errado ou a frase errada não restauram nada |
| **I10** | Promoção forçada a partir de cópia (época +2) | depende da cópia cifrada (`/config/backup`) estar ligada | integração com cópia antiga: os nós reenviam o que guardam |
| **I11** | Windows: script PowerShell para o nó no WSL2 | em máquina Windows: o nó pareia e roda um turno | precisa de máquina Windows (não há aqui) |
| **I12** | Instalar um nó pela tela, num servidor da crate `servidores` | com aprovação humana: o nó aparece pareado | integração com servidor SSH de teste |
| **I13** | Reserva quente (WAL enviado para a reserva) e RPO medido | fora desta frente; base para a eleição assistida | — |

Dependências: I1 → I2 → I4 → I5. I3 é independente. I6 depende de I4. I8 depende da revisão da DIST (D1) ter juntado ou de combinar o número com ela. I9 depende de I1 e I8. I10 depende de I9 e da cópia. O porte nativo para Windows é a frente de `docs/windows.md`, fora daqui.

## 7. Perguntas abertas para o Leo

Cada uma vem com a recomendação, que é o padrão seguido se não houver resposta.

1. **Windows na primeira entrega: nó pelo WSL2 e porte nativo depois?** Recomendo que sim. O porte nativo tem três itens de risco alto (`docs/windows.md:27`, `:30`, `:40`). **Padrão:** nó no WSL2; porte nativo como frente própria.
2. **Mestre só em Linux (e em contêiner Linux em qualquer sistema)?** Recomendo que sim. O `servico` não compila no Windows hoje, e um mestre é servidor. **Padrão:** só Linux.
3. **Formato do instalador: script + `.tar.gz` assinado primeiro, pacotes do sistema depois?** Recomendo que sim: um formato só, conferido, antes de `.deb`/`.rpm`/MSI. **Padrão:** `instalar.sh` + Minisign.
4. **Nó em servidor: unidade de sistema com usuário dedicado (pede root na instalação) em vez de unidade de usuário com `enable-linger`?** Recomendo a de sistema: o servidor não tem login de pessoa. A unidade de usuário continua para o PC. **Padrão:** sistema em servidor, usuário no PC.
5. **Eleição automática: só depois da promoção manual e da reserva quente, e só na hospedagem em nuvem, desligada por padrão?** Recomendo que sim (5.6). **Padrão:** fora até I13.
6. **O mestre tem nome estável (DNS ou túnel), e trocar o nome exige reparear os nós?** Recomendo exigir nome estável. A troca de nome sem reparear pede uma mensagem assinada de mudança de endereço, que fica para depois. **Padrão:** nome estável obrigatório para quem quer promoção.
7. **Na "subida automática em máquina", a confirmação da impressão do nó continua humana?** Recomendo que sim. Confirmar sozinho tira a única proteção contra um código vazado nos 10 minutos de validade. Na nuvem, quem confirma é quem pediu a máquina, com um clique. **Padrão:** humana.
8. **Nomes nos caminhos do sistema: `corppane` (`/etc/corppane`, `corppane-<inst>`) no lugar de `orquestrador`/`nucleo-servico` da unidade do ajudante?** Recomendo `corppane`, porque é o nome do produto na publicação. **Padrão:** `corppane`, e a unidade do ajudante muda junto na I5.
9. **Um mestre "cassado" pode voltar como reserva?** Recomendo que só depois de reinstalado como reserva (pasta vazia), sem reaproveitar os bancos. **Padrão:** reinstalar.
