# Distribuição de trabalho entre nós quando um está sobrecarregado (levantamento e desenho)

Pedido do Leo (08/12/2026), literal: "ter modo de distribuir ia para rodar entre os servidores, tasks e etc se estiver sobrecarregado".

Esta é a etapa 1: levantamento e desenho. Não tem código de produto. Base: `main` em `0972e7a`, migração 060. Ramo: `feat/nucleo-distribuicao-nos-20261208`.

## 0. Leitura do pedido

A leitura da coordenação vale, com três ajustes que saíram do código:

1. **O que se distribui é o começo de um trabalho, não um turno no meio.** Uma sessão está presa ao nó onde nasceu: lá estão o processo do agente, o histórico ACP local, o perfil da conta e a pasta de trabalho. Por isso, o que pode ir para outro nó é: a abertura de uma conversa ou de um subchat, o disparo de uma rotina e uma tarefa de processamento (a ponte pesada/leve do Desktop). Uma conversa que já existe só muda de nó por **sucessão**: uma conversa nova, em outro nó, com o histórico repassado. É o mesmo mecanismo do bastão (`crates/equipe/src/bastao.rs:1-19`) e do `transferir_para_vps` do Orquestrador de hoje (`agente/topicos/desktop.md:36-37`). A sucessão nunca acontece no meio de um turno.
2. **"Sobrecarregado" tem duas camadas.** A primeira é a capacidade declarada pelo nó: os tetos da política (`teto_sessoes_acordadas`, `teto_memoria_no_mb`). Essa camada já é imposta hoje: o nó recusa ou enfileira. A segunda é a pressão real da máquina: CPU, memória disponível e disco. Essa camada hoje ninguém mede no canal do motor.
3. **Hoje o núcleo não escolhe nó.** Se a pessoa tem 0 nós conectados, ou 2 ou mais, a abertura sem nó explícito é recusada com `escolha o servidor` (`crates/servico/src/nucleo_despachante.rs:18-24`, `:351-360`). Distribuir é, antes de tudo, preencher esse "nada escolhe por você" com uma regra auditada, que falha fechada.

## 1. O que já existe no núcleo

### 1.1 Três registros de "nó", que não se falam

| Registro | Onde | Para que serve | Medida de carga que tem |
|---|---|---|---|
| Nó do motor (canal TLS 8443) | banco `NOS`, struct `No` em `crates/servico/src/canal.rs:42-66`; espelho SQL `nos_usuarios_so` e `nos_autorizados_so` em `crates/fundacao/migracoes/nucleo/049-banco-unico.sql:146-175` | roda sessões de agente (o motor `src/`) | `no.estado` a cada 30 s (ver 1.2) |
| Computador Desktop | `crates/nucleo-redesenho/src/desktop.rs` (`NoDesktop`, `:316-366`; id `i64`) | ponte de processamento pesado/leve, sessões locais do PC, rotinas SO no PC | `CapacidadesDesktop` (`:185-213`): `cpus_logicos`, `cpu_uso_pct`, `ram_total_mb`, `ram_livre_mb`, `disco_livre_gb`, `ponte.{max,rodando}_{pesadas,leves}`, `na_fila`, `fila_local` (`:154-171`) |
| Servidor remoto SSH | `crates/servidores` (`lib.rs:3-23`), migração 055 | `exec`, SFTP, túneis, terminal e tarefas desanexadas em servidores de terceiros | nenhuma de carga; o pool tem tetos de conexão e um disjuntor (`crates/servidores/src/pool.rs:1-20`) |

Conclusão: **o candidato natural a receber trabalho de IA é o nó do motor.** O Desktop é o caso particular "PC da pessoa", com a ponte própria. O servidor SSH não roda agente: ele fica fora desta frente (ver 5.3).

### 1.2 Canal dos nós e o que o nó já informa

- Transporte: WebSocket sobre TLS 1.3 em `endereco_nos` (`docs/servico.md:19-24`). Ping do servidor a cada 30 s (`INTERVALO_PING` e `VigiaPong` em `crates/servico/src/canal.rs`); o motor derruba a conexão se fica 60 s sem nenhum quadro do servidor (`VigiaServidor` em `src/conexao.rs`). Dos dois lados qualquer quadro vale como sinal de vida, e quem ficou parado não julga o outro pelo silêncio (`docs/contrato.md`, seção 1).
- Sinal de vida: evento `no.estado` a cada **30 s**, só com a conexão de pé (`docs/contrato.md:418`; `src/conexao.rs:416-420`). No sinal de vida vão só os campos obrigatórios (`src/nucleo.rs:1415-1443`): `motor`, `contrato`, `sessoes_abertas`, `sessoes_rodando` (em turno), `sessoes_acordadas` (processo do agente de pé, o que o teto limita) e `memoria_bytes` (RSS do motor + agentes + anfitrião). O retrato completo (`politica` com os tetos, `agentes`, `perfis` com `estado: pronto|sem_login|no_limite|desconhecido`, `rede`) só vem no **comando** `no.estado` (`docs/contrato.md:310-333`).
- Projeção no servidor: `crates/servico/src/projecao.rs:37-42` **sobrescreve** `No.ultimo_no_estado` com o retrato do evento e grava `sinal_de_vida`. Achado: como o sinal de vida de 30 s é o retrato reduzido, o servidor perde `politica`, `perfis` e `agentes` do último retrato completo logo depois da primeira batida. Quem lê `ultimo_no_estado["perfis"]` (`crates/servico/src/agentes_rotas_extra.rs:850-869`, `agentes_rotas.rs:915`, `:1156`, `:6989`) depende da ordem das mensagens. Não abri isso como defeito nesta frente, mas a fatia D1 corrige do jeito que a distribuição precisa (o retrato completo e o de carga ficam em campos separados).
- Visibilidade: o detalhe de `no.estado` vai só ao dono e aos autorizados (S-22, `crates/servico/src/canal.rs:1260`; `servidores_rotas.rs:1580-1581`).
- Contrato: versão 1, revisão 7 (`crates/motor-contrato/src/contrato.rs:16-18`). Campo desconhecido no `no.estado` não quebra o servidor: o valor é guardado como `Value`.

### 1.3 Vagas e filas que já existem

| Onde | O que faz | Arquivo |
|---|---|---|
| Motor (no nó) | `ha_vaga`: teto de sessões acordadas; `esperar_vaga` põe a sessão na fila local | `src/nucleo.rs:792-803`, `src/sessao.rs:4794-4804` |
| Motor | `sessao.enviar` devolve `na_fila` com `motivo_espera` (`teto_sessoes`, `teto_memoria`, `eventos_retidos`, `disco_cheio`, `limite`, `parada`) | `docs/contrato.md:223` |
| Motor | abertura recusada com `politica.teto_sessoes` / `politica.teto_memoria` (repetível) | `docs/contrato.md:537-538` |
| Servidor | uma abertura em voo por nó (`trava_de_abertura`), com graça de reconexão | `crates/servico/src/api.rs:1464-1480`, `crates/servico/src/lib.rs:537` |
| Servidor | `abrir_sessao_com`: área ativa, nó autorizado (`pode_usar_no` = dono ou `autorizados`), pasta presa na área, conta resolvida | `crates/servico/src/api.rs:244-262`, `:428`, `:1279-1360` |
| Servidor | escolha de nó do despachante: o nó da sessão de referência (mãe, delegação, bastão); senão, o único nó ativo e conectado de que a pessoa é **dona**; senão, recusa `escolha o servidor` | `crates/servico/src/nucleo_despachante.rs:315-361`; `crates/equipe/src/bastao.rs:1101-1111` |
| Equipe | teto de subchats trabalhando (`cfg.autonomia.rodando`, 429) e fila automática de conversas simultâneas (`MSG_NA_FILA`), que expira em 2 h | `crates/equipe/src/empresa.rs:2885-2889`, `:4390-4400`; `crates/equipe/src/trocas.rs:27`, `:231-236` |
| Contas | failover por `(conta, grupo_cota)` + lista de reserva (até 6 opções), contingência e volta à primária, esperas de limite duráveis | `crates/servico/src/agentes_limites.rs:1115`, `:1257-1340`, `:1876`, `:2617` |
| Contas por nó | `agentes_contas_perfis (conta_id, no_id)` com `estado_local`; `agentes_provedores_nos (no_id, provedor)` ligado ou desligado | `crates/fundacao/migracoes/nucleo/050-agentes-contas-e-limites.sql:649-696` |
| Agenda | `agenda_itens.no_id` (nó fixo da rotina, com gatilho de isolamento por dono ou autorizado) | `050-...sql:136`, `:198-210` |
| Agenda | `agenda_leases` com `fencing_token` monotônico (não duplica disparo) | `050-...sql:272-300` |
| Agenda | `agenda_esperas_no`: espera durável de um nó fora do ar (12 h a 72 h) com estado `seguiu_sem_no` | `050-...sql:468-500`; `crates/agenda/src/c6/esperas_e_virada.rs:201`, `:608` |
| Agenda | rotina SO com `executar_em` `vps`/`pc_se_online`/`pc` (paridade com o Orquestrador de hoje) | `crates/agenda/src/rotina_aprovacao.rs:151-214`; `crates/agenda/src/rotinas_so.rs:76` |
| Desktop | `escolher_no_para_processamento`: o primeiro PC online com a ponte ativa; se não há, o ativo; sem carga na conta | `crates/nucleo-redesenho/src/desktop.rs:1029-1097` |
| Desktop | batida (`HeartbeatNo`, `:661-684`), janela de online de 45 s (`:22`), tarefa órfã depois de 2 min de graça, teto de 45 min rodando (`:23-24`, `:1898-2122`) | idem |
| Retomada | retomada reativa por eventos do motor, com guarda anti-duplicação | `crates/nucleo-redesenho/src/retomada.rs:1-6` |

### 1.4 O que falta

- Nenhuma medida de pressão da máquina no canal do motor (CPU, memória disponível, PSI, disco). Só há a memória do próprio motor e a contagem de sessões.
- Nenhum vínculo entre nó e área. `areas` tem `raiz_rel` no disco do **servidor** (`049-...sql:82-100`) e `prender_pasta_na_area` resolve a pasta contra as raízes do servidor (`crates/servico/src/api.rs:428-450`). Isso só é coerente porque, hoje, o nó usado é a mesma máquina. Em outro nó, a pasta pode não existir, ou ser outra coisa.
- Nenhuma escolha automática entre 2 ou mais nós, nenhuma preferência da pessoa e nenhum registro de por que um nó foi escolhido.
- O Desktop e o motor têm registros e batidas separados. Não existe uma visão única de "onde dá para rodar".

## 2. O que o Orquestrador de hoje faz (paridade mínima)

Leitura do código do sistema anterior e da fila de suítes da máquina de desenvolvimento.

1. **Ponte de processamento do Desktop** (`agente/topicos/desktop.md`). A regra para o agente é: "sempre que o PC da pessoa estiver online, descarregue" trabalho pesado (`:5-14`). Há duas categorias: `pesado` (fila serializada em baixa prioridade, 1 por vez) e `leve` (até 4 paralelos) (`:21`; padrões em `crates/nucleo-redesenho/src/desktop.rs:176-181`). As entradas vão em streaming com SHA-256, e as saídas voltam verificadas. Há `transferir_para_vps` e `transferir_para_pc` para levar uma conversa de um lado para o outro, com o histórico resumido (`:36-37`). O CLI `ponte-pc.mjs` serve para scripts (`:40-53`).
2. **Rotina SO com `Onde roda`** (`desktop.md:55-60`; `lib/rotinas-so.ts:271`, `:861-928`): `vps` (padrão), `pc_se_online` (PC se online com a ponte ativa, senão **cai na VPS**) e `pc` (exige o PC; offline sai com código `125`, sem sobrecarregar a VPS). **Isto é a distribuição mínima de hoje.** Ela é decidida só por online/offline, sem olhar carga.
3. **fila de suítes** (script da máquina de desenvolvimento): fila de builds e suítes com vagas (2 principais, 1 reservada para deploy, pista rápida de 15 min). Ela **reduz as vagas sob pressão**: cgroup acima de 70% (`PRESSAO_CGROUP_PCT`) ou `MemAvailable` do host abaixo de 20% (`PRESSAO_HOST_LIVRE_PCT`), com piso de 6 GiB para a vaga de deploy. O que fica de lição para o desenho: a medida é `MemAvailable`/cgroup lida localmente; a decisão é "menos vagas", não "derrubar"; e a espera tem prazo (3 h).
4. **Troca de conta/modelo no limite** (`lib/reserva.ts:1-19`, `:40-60`): primeiro o mesmo modelo em outra conta do mesmo agente, depois a lista de reserva do funcionário. **Só se troca com erro certo**, quando a recusa veio antes de a conversa nascer. Sem resposta ou com 5xx, repetir abriria a conversa em dobro. O núcleo já tem isso em `agentes_limites.rs`. **A mesma regra vale para tentar outro nó** (ver 3.5).

Paridade mínima exigida antes de desligar o Orquestrador de hoje: `pc_se_online` e `pc` nas rotinas e na ponte, cair para o servidor quando o PC está fora, e nunca repetir uma abertura sem saber se ela nasceu.

## 3. Desenho

### 3.1 O que cada nó informa

Um bloco opcional **`carga`** no `no.estado`, na **revisão 9** do contrato (a 8 ficou com o anexo ao agente). Ele vai também no sinal de vida reduzido, porque é a medida que muda. Nada de mensagem nova nem frequência nova: a medida pega carona nos 30 s que já existem.

| Campo | Fonte (Linux) | Nota |
|---|---|---|
| `lido_em` | relógio | obrigatório no bloco |
| `cpus` | `available_parallelism` / cgroup `cpu.max` | o que o motor pode usar de fato |
| `carga_1m` | `/proc/loadavg` | |
| `cpu_pct` | delta de `/proc/stat` entre duas batidas | `null` na primeira batida |
| `mem_total_bytes`, `mem_disponivel_bytes` | `MemAvailable` de `/proc/meminfo`, limitado por `memory.max` do cgroup se houver | mesma medida a fila de testes |
| `psi_cpu_some10`, `psi_mem_some10` | `/proc/pressure/{cpu,memory}` `some avg10` | opcional (kernel sem PSI: ausente) |
| `disco_livre_bytes` | `statvfs` da pasta de dados do motor | |
| `fila_local` | pedidos `na_fila` + sessões em `esperar_vaga` | o nó já sabe |
| `tetos` | `{sessoes_acordadas, memoria_no_mb}` copiados da política vigente | resolve a perda do retrato completo (1.2) |
| `saturado` | booleano calculado **pelo nó** com os limiares da sua política | o servidor recalcula também e vale o pior dos dois |
| `motivo` | `teto_sessoes` \| `teto_memoria` \| `memoria_host` \| `cpu` \| `disco` \| `fila` \| vazio | código fechado |

Custo: ler 4 arquivos de `/proc` e fazer um `statvfs`, abaixo de 1 ms a cada 30 s, com menos de 300 bytes a mais por batida. Em Windows e macOS os campos que não existem vão ausentes. Ausente não vira zero: vira **desconhecido** (3.2).

O Desktop já manda o equivalente em `CapacidadesDesktop`. A fatia D6 converte esses campos para o mesmo formato `carga` no servidor, sem mexer no app Desktop.

### 3.2 Estado de carga de um nó no servidor

Uma função pura `estado_carga(retrato, agora) -> Livre | Ocupado | Saturado | Desconhecido`:

- **Desconhecido**: sem retrato `carga`, ou bloco sem `mem_total_bytes`/`mem_disponivel_bytes` (memória é a medida mínima), ou `lido_em` inválido ou com mais de **75 s** (2,5 batidas), ou nó desconectado. **Falha fechada: desconhecido nunca recebe trabalho redistribuído.** Só recebe trabalho que já era dele por fixação ou afinidade, com o comportamento de hoje.
- **Saturado**, se qualquer uma destas condições valer: `sessoes_acordadas >= tetos.sessoes_acordadas`; `memoria_bytes >= tetos.memoria_no_mb`; `mem_disponivel < max(10%, 1 GiB)`; `psi_mem_some10 > 20`; `carga_1m / cpus > 1,5` **em duas batidas seguidas**; `disco_livre < 2 GiB`; `fila_local > 0`; ou o nó disse `saturado`.
- **Ocupado**: `sessoes_acordadas >= 80%` do teto, ou `cpu_pct > 80`, ou `mem_disponivel < 25%`.
- **Livre**: o resto.

Histerese: um nó só sai de Saturado depois de duas batidas seguidas abaixo dos limiares. Os limiares ficam na configuração do servidor (`[distribuicao]`), com estes padrões.

### 3.3 Como o servidor escolhe o nó

Um módulo novo e puro, `crates/servico/src/distribuicao.rs`: sem `Srv`, sem I/O, entra e sai em estruturas simples e é testado sozinho. O `escolher_no` do despachante (`nucleo_despachante.rs:315`) e a abertura pela rota passam a chamar o módulo. A decisão tem três passos.

**Passo 1, filtros duros (elegibilidade)**, na ordem. Cada nó excluído leva o código do motivo para a auditoria:

1. `acesso`: `pode_usar_no` (dono ou autorizado) e `estado = ativo` (o mesmo do `no_utilizavel`, `api.rs:248`).
2. `area`: o nó está ligado à área do trabalho em `nos_areas` (migração 067). **Sem vínculo, o nó não recebe trabalho da área.** O nó de origem de hoje continua valendo pela regra atual (3.8).
3. `pasta`: a pasta pedida, relativa à raiz da área, tem raiz mapeada nesse nó (`nos_areas.raiz_no`) e cai em `politica.pastas_permitidas`. Um worktree ou um repositório que não existe no nó torna o nó inelegível. **Nada é copiado nem sincronizado automaticamente.**
4. `agente`: agente instalado (`agentes`), permitido pela política, e provedor `ligado` em `agentes_provedores_nos`.
5. `conta`: a conta resolvida por `resolver_conta_para_abertura` (`agentes_contas.rs:2148`) tem perfil `pronto` **nesse nó** (`agentes_contas_perfis`). Senão, vale outra conta da fila de contas da pessoa que tenha perfil pronto lá, pelas mesmas regras do failover. **A conta nunca viaja.**
6. `conexao`: conectado e com sinal fresco.
7. `carga`: não Saturado e não Desconhecido. Esse filtro não vale para o nó fixado, que vai para a fila dele (3.5).

**Passo 2, afinidade (prioridade, não peso):**

1. o nó **fixado** pela pessoa na conversa ou rotina, ou pelo modo "só este nó";
2. o nó da sessão de referência (mãe, delegação, bastão), que é a regra de hoje;
3. o **nó de casa** da pessoa para a área (`nos_areas.casa`, um por pessoa e área);
4. os demais elegíveis.

Fica no nó de maior afinidade sempre que ele for elegível e **não estiver Saturado**. Ocupado não basta para sair: assim o trabalho não se espalha à toa, e os arquivos, os caches e o histórico ficam onde estão.

**Passo 3, desempate entre os demais**, por uma folga determinística:

nó de que a pessoa é **dona** antes de nó em que ela é só autorizada; depois a maior `folga = min(vagas_livres / teto_sessoes, mem_disponivel / mem_total, 1 - cpu_pct/100)` (só com as partes lidas, arredondada em 4 casas); depois `no_id` em ordem lexical. Não há sorteio: o mesmo estado dá a mesma decisão, o que facilita o teste e a auditoria.

Resultado: `Escolhido{no, motivo}` | `Fila{no, motivo}` | `Recusado{motivo}`. `Fila` acontece quando todo elegível está Saturado: o trabalho espera no nó de maior afinidade, pela fila que já existe (motor e equipe), e a tela mostra o motivo.

### 3.4 O que pode migrar e o que não pode

| Trabalho | Pode ir para outro nó? | Como |
|---|---|---|
| Abertura de conversa nova (pela tela ou pela equipe) | sim | decisão 3.3 na abertura |
| Subchat | sim, só se a mãe está Saturada **e** outro nó tem a mesma área, a mesma pasta e uma conta pronta | hoje é sempre o nó da mãe (`nucleo_despachante.rs:321-330`). O retorno já atravessa nós pelo servidor (`ler_subchat`) |
| Turno novo numa sessão existente | **não** | fica na fila do nó dela (`na_fila`) |
| Turno em curso | **nunca** | |
| Conversa existente, com o nó saturado por muito tempo | só por **sucessão** com o histórico do servidor (`eventos.db`), por escolha da pessoa ou em modo automático com "pode mudar de nó" ligado na conversa | o bastão já migra os vínculos (`bastao.rs:12-14`) |
| Rotina com agente (`agenda_itens`) | sim, se o modo da rotina deixar | `agenda_itens.no_id` passa a ser preferência; o lease com fencing impede disparo em dobro |
| Rotina SO / tarefa de processamento | sim | `pc_se_online` generalizado (3.7) |
| Sessão com permissão pendente, terminal, túnel, navegador do nó | não | presos à máquina |

### 3.5 Trabalho em curso quando o nó satura ou cai

- **O nó satura:** ele para de receber trabalho **redistribuível** novo. Os turnos em curso continuam e os pedidos que já estão na fila do motor ficam lá. Nada é morto. É o mesmo princípio a fila de testes: reduzir a entrada, não derrubar o que roda.
- **Abertura que falhou: quando tentar o próximo nó.** Só com recusa certa, antes de a sessão nascer: `politica.teto_sessoes`, `politica.teto_memoria`, `no.eventos_retidos`, nó desconectado **antes** do envio, ou recusa de política. **Sem resposta, prazo estourado ou 5xx não passam ao próximo nó.** A abertura vira "incerta" e a rota de reconciliação da abertura em voo resolve (`api.rs:1467-1480`), como manda `reserva.ts:18-19`. No máximo **3 nós** por abertura, sempre com a mesma chave de idempotência lógica e uma chave por nó (`chave_de`, `nucleo_despachante.rs:365`).
- **O nó cai com sessão em turno:** primeiro, a graça de reconexão que já existe (M-8, eventos retidos). Passados **10 min**, abre-se uma `agenda_esperas_no` da sessão (a tabela já tem `sessao_id` e `seguiu_sem_no`). Daí em diante:
 - no modo "só este nó": espera até expirar (12 a 72 h);
 - no modo automático, com "pode mudar de nó" ligado: segue sem o nó, isto é, faz a sucessão em outro nó elegível pelo histórico do servidor, e a espera vira `seguiu_sem_no`;
 - sem isso: a tela pergunta (`precisa_acao`), com o botão "continuar em X".
- **Sem duplicar turno:** a sucessão marca a sessão antiga como substituída (`ultimo_checkpoint.substituidaPorId`, `bastao.rs:9-10`) **na mesma transação** em que grava a decisão. Se o nó antigo volta, o servidor (a) manda `sessao.fechar` à sessão substituída antes de qualquer outro comando e (b) projeta os eventos atrasados dela, mas sem entregá-los à conversa nem à equipe, marcados `apos_substituicao`. Um pedido do usuário que estava `na_fila` no nó antigo e não tinha turno é **reenviado** na sucessora. Um pedido que já tinha turno aberto (`turno` conhecido) é considerado **feito pela metade**: ele não é reenviado e a sucessora recebe esse aviso no bloco de histórico.
- **Rotina:** o lease (`agenda_leases`, fencing) já garante uma execução. Se o nó da execução cai, o lease expira e o próximo disparo passa pela decisão 3.3. A execução perdida fica `erro` com o motivo `no_caiu`, sem reexecução automática do mesmo disparo (mesma regra da tarefa órfã do Desktop, `desktop.rs:1960`).

### 3.6 Limites por pessoa e por área

- Distribuir **não cria vaga nova para a pessoa**: o teto de subchats trabalhando (`empresa.rs:2885`) e a fila automática de conversas simultâneas continuam **globais** por pessoa, somando todos os nós.
- Teto novo **por área por nó**: `nos_areas.teto_sessoes`. Uma área barulhenta não ocupa um servidor emprestado inteiro. Padrão: metade do `teto_sessoes_acordadas` do nó quando o nó não é da pessoa, e sem teto extra quando é.
- Teto novo **de redistribuição por pessoa**: no máximo N sessões em nós de que ela não é dona (padrão 4, na config `[distribuicao]`).
- Cota de conta (`agentes_limites`) não muda: ela é por conta, não por nó.

### 3.7 O que a pessoa vê e escolhe

Na tela, um único seletor **"Onde roda"**, com três níveis: preferência da pessoa por área, sobrescrita por conversa, sobrescrita por rotina. Opções:

- **Automático**: a decisão 3.3. Na conversa existe ainda o interruptor "pode mudar de nó se o nó cair" (desligado por padrão).
- **Fixar em <nó>**: sempre esse nó. Se ele está saturado, entra na fila dele; se está fora, espera (`agenda_esperas_no`).
- **Só este nó**: igual a fixar, e também proíbe sucessão e subchat em outro nó. É o "nunca sair deste nó".
- Para rotina SO e processamento, os valores `vps`/`pc_se_online`/`pc` continuam (paridade) e viram atalhos: `pc_se_online` = automático entre {PC, servidor} com o PC preferido; `pc` = só este nó (código 125 quando fora); `vps` = fixar no servidor.

O que aparece:

- Na conversa: "rodando em **X**", e, quando foi movida, "**movida de Y**: Y estava saturado (memória)". Na fila: "na fila em Y: todos os nós da área estão cheios".
- Na tela de Servidores/Nós: um chip Livre/Ocupado/Saturado/Desconhecido, as vagas `acordadas/teto`, a memória disponível e a carga, só para o dono e os autorizados (S-22). Para quem não pode ver o detalhe, aparece só "disponível/indisponível".
- O motivo de cada decisão recente, lido da auditoria (3.8), na aba do nó e no detalhe da conversa.

### 3.8 Compatibilidade com o comportamento de hoje

- Pessoa com **um** nó conectado: a escolha é idêntica à de hoje. O nó é o candidato único, e Saturado vira `Fila`, não recusa.
- Nó sem nenhuma linha em `nos_areas`: ele vale para as áreas do dono como hoje, mas **não** entra como alternativa automática para ninguém. A redistribuição só existe entre nós ligados à área de forma explícita.
- Sem bloco `carga` (motor antigo): o nó é Desconhecido para redistribuição e segue a regra de hoje para o que já é dele.

### 3.9 Auditoria de cada decisão

Tabela `distribuicao_decisoes` (migração 069), só de inserção. Um gatilho recusa `UPDATE` e `DELETE`, como `espera_limite.delete_proibido`. A retenção é de 90 dias, feita por `retencao.rs`, que é o único que apaga.

Colunas: `id`, `criado_em`, `pessoa`, `area_id`, `tipo` (`abertura|subchat|rotina|processamento|sucessao|retentativa`), `ref` (sessão, item ou tarefa), `modo` (`auto|fixo|so_este`), `no_preferido`, `no_escolhido` (pode ser nulo), `resultado` (`escolhido|fila|recusado`), `motivo` (código fechado), `candidatos_json` (lista de `{no, elegivel, excluido_por, estado_carga, folga}`, no máximo 32 itens, até 8 KiB), `versao_regra`.

Não entram na tabela segredo, caminho absoluto nem texto do pedido. A pasta é gravada como `sha256` do caminho relativo. A projeção para a auditoria central é um **gatilho** `AFTER INSERT` na própria `distribuicao_decisoes`, que escreve a linha em `servico_auditoria_outbox` (via `dist:decisao`) na mesma transação. Não há dreno próprio, porque `servico_auditoria_outbox` tem vários drenos e a linha fica com quem ler primeiro (ver `crates/servico/src/banco.rs:1055` `drenar_outbox_async`). Todos eles copiam qualquer via para `eventos.db::registro` sem validar. Há também um evento SSE `distribuicao.decidida`, só para o dono do trabalho.

## 4. Segurança

1. **Um nó só recebe trabalho de quem tem permissão nele.** O filtro `acesso` (3.3, passo 1) é o mesmo `pode_usar_no`. Ser autorizado num nó **não** basta para receber redistribuição de uma área: falta o vínculo `nos_areas`, que só o dono do nó cria, com 2FA de nível 3 como os demais atos administrativos de nó (o nível 3 é do C3). Um gatilho SQL em `nos_areas` repete a regra do A7 (`050-...sql:198-210`): só se liga nó ativo, e só quem é dono pode ligar.
2. **Segredo e conta de IA não viajam.** O filtro `conta` usa só perfis que **já existem** no nó (`agentes_contas_perfis`). A decisão nunca dispara `perfil.criar`, login conduzido nem importação de perfil. Chave de cofre vai ao nó apenas pelo caminho que já existe para aquele nó e aquela conta. A sucessão repassa o histórico da conversa, mas não repassa credenciais de MCP: o nó novo recebe credenciais próprias pelo fluxo da seção 7 do contrato.
3. **Trabalho de uma área não cai em nó de outra.** O filtro `area` usa `nos_areas` com `area_id` + `raiz_no`, e a pasta é presa na raiz **daquele nó**. O gatilho de inserção de sessão confere que `area_id` da sessão ∈ áreas do nó. Um teste prova a negativa: pessoa com acesso às áreas A e B, nó ligado só a B, abertura em A saturada → `Fila`, nunca o nó de B.
4. **Falha fechada quando a carga é desconhecida.** Desconhecido, retrato velho, motor sem revisão 9 e erro ao ler o retrato tiram o nó da redistribuição (3.2). Se a decisão em si falha (erro de banco ao gravar a auditoria), a abertura cai para o caminho atual, só com afinidade, e nunca para um nó qualquer. **Sem auditoria gravada, não há redistribuição.**
5. A medida vem do nó e é dado, não ordem. O servidor recalcula `saturado`; um nó que declara `saturado: false` com tetos estourados conta como saturado. Um nó que mente para cima (diz que está livre) atrai trabalho só das áreas a que o dono dele já o ligou: o risco fica contido no vínculo explícito.
6. A visibilidade da carga segue a S-22. A auditoria só mostra à pessoa os candidatos a que ela tem acesso. Os outros aparecem como "outro nó (sem acesso)".

## 5. Fatias, contrato, migrações e o que fica fora

### 5.1 Fatias (pequenas e em ordem; cada uma junta sozinha)

| # | Fatia | Critério verificável | Testes previstos |
|---|---|---|---|
| **D1** | Contrato rev. 9: bloco `carga` no `no.estado` (motor, `src/carga.rs`) + projeção que **não perde** o retrato completo (feito com mescla em `projecao::mesclar_retrato_no`, sem campo novo em `No`; a `carga` fica dentro de `ultimo_no_estado` e vale pelo `lido_em`) | o sinal de vida leva `carga`; depois de 2 batidas, `politica`/`perfis` ainda aparecem na rota do nó | contrato: serde ida e volta e campo ausente; motor: leitura de `/proc` com raiz falsa (sem PSI, cgroup v1/v2); servico: projeção de batida reduzida não apaga o completo |
| **D2** | `distribuicao.rs` puro: `estado_carga` + `decidir` (filtros, afinidade, folga, histerese) | tabela de casos documentada, com saída determinística | ~40 testes unitários de tabela, incluindo cada `excluido_por`, desconhecido → fora, empate → `no_id`, dono antes de autorizado |
| **D3** | Migração **067** `nos_areas` (`no_id`, `area_id`, `raiz_no`, `teto_sessoes`, gatilhos de dono/ativo/área ativa e de desligamento) + rotas do dono com nível 3 + preferência "Onde roda" por pessoa e área (068, com o nó "casa" que antes seria `casa_de`) | o dono liga/desliga um nó a uma área; quem não é dono leva 403; nó revogado não liga | repositório SQLite sobre as migrações reais (`sqlite3` + migrações 001..068); rotas: dono, autorizado, sem nível 3, área alheia (ver 5.4) |
| **D4** | Migração **069** `distribuicao_decisoes` (só inserção, gatilho de projeção por `via`) + gravação na mesma transação | cada decisão gera exatamente 1 linha; `UPDATE`/`DELETE` abortam; nenhuma linha com `/` absoluto | SQL puro sobre as migrações reais; teste de que o dreno de outra via não leva nem aborta a linha |
| **D5** | Ligar `decidir` no `escolher_no` (despachante) e na abertura pela rota; retentativa só com recusa certa (até 3 nós); `ERRO_ESCOLHA_SERVIDOR` só quando a pessoa tem 2+ nós sem vínculo de área | com 1 nó: igual a hoje (testes atuais verdes); com 2 nós ligados à área e um saturado: abre no outro; 5xx/prazo: não tenta o segundo | `tests/nucleo_integracao.rs`: mundo com 2 motores falsos (`agente-falso`); casos saturado, desconhecido, conta só num nó, área cruzada (negativa), prazo estourado sem dobra |
| **D6** | Desktop no mesmo modelo: `CapacidadesDesktop` → `carga`; `escolher_no_para_processamento` usa `estado_carga` (PC Saturado = como offline para `pc_se_online`) | `pc_se_online` cai para o servidor com o PC saturado; `pc` dá 125 com o PC fora | `tests/desktop_core.rs`: casos novos de ponte; paridade com `lib/rotinas-so.ts:904-930` |
| **D7** | Rotinas: `agenda_itens.no_id` vira preferência + modo (`auto|fixo|so_este`), decisão no disparo dentro do lease | rotina automática com nó saturado dispara em outro elegível; fencing impede disparo em dobro | `c6_repositorio_sqlite.rs`: disparo concorrente em 2 nós, lease expirado no nó caído |
| **D8** | Nó caído: espera de nó para sessão + "seguir sem nó" por sucessão; `sessao.fechar` da substituída quando o nó volta; eventos `apos_substituicao` não entregues | depois da queda e da sucessão, a volta do nó não entrega a resposta velha na conversa; pedido `na_fila` sem turno é reenviado 1 vez | integração com motor falso que cai e volta; bastão sem re-delegar; contagem de turnos = 1 |
| **D9** | Tela: seletor "Onde roda", chip de carga, "movida de Y", motivo da fila; visão da auditoria | o simulado do mundo da onda vê os 3 modos e o motivo | Playwright no mundo da onda (não no tw composto), API v1 no esquema |
| **D10** | Subchat em outro nó quando a mãe está saturada (opcional, depois de D5 estável) | subchat abre em outro nó só com a mesma área, pasta e conta pronta; "só este nó" na mãe proíbe | integração: retorno do subchat atravessa nós |

As fatias D1, D2 e D4 podem andar em paralelo. A D5 depende de D1 a D4. A D6 e a D7 dependem de D2. A D8 depende de D5. A D9 entra no fim, e a D10 é opcional.

### 5.2 Mudanças de contrato e de migração

- **Contrato motor↔servidor, revisão 9** (`REVISAO_CONTRATO = 9`, versão continua 1; a 8 é do anexo ao agente): bloco opcional `carga` no `no.estado`, no sinal de vida e no comando; nenhum comando novo (`sessao.fechar` já existe). Seção 4.6 e a seção 23 de `docs/contrato.md`; `docs/contrato.schema.json`.
- **API v1:** campo `carga` no nó (com S-22); `onde_roda` em conversa e rotina; `GET /api/v1/distribuicao/decisoes` (paginado, só o que é da pessoa). Atualizar `docs/api-v1.schema.json`.
- **Migrações** (060 é a main; 061–066 têm dono):
 - **067** `nos_areas` + gatilhos de isolamento;
 - **068** preferências "Onde roda": `distribuicao_preferencias (pessoa, area_id, modo, no_fixo, no_casa, incluir_autorizados)`. As colunas `onde_roda`/`no_fixo`/`pode_mudar_no` em conversas e `modo_no` em `agenda_itens` ficam para as fatias que as usam (D7/D8), em migração própria, com `DEFAULT` que reproduz o comportamento de hoje;
 - **069** `distribuicao_decisoes` + gatilhos só de inserção + gatilho de projeção que escreve a linha de auditoria em `servico_auditoria_outbox` (via `dist:decisao`) na mesma transação. Qualquer dreno leva a linha para `eventos.db::registro` sem validar por via, então não há tabela própria em `eventos.db` nem migração lá.
- **Config** `[distribuicao]`: limiares de 3.2, teto de redistribuição por pessoa, `max_nos_por_abertura = 3`, `graca_queda_min = 10`, `ligada = false` até a D5 juntar. Feito na D5 (5.6); continua desligada por padrão: ligar é decisão de quem instala.

### 5.3 Fora desta frente

- Servidores SSH (`crates/servidores`) como destino de agente: eles não rodam o motor. Se um dia rodarem, passam pelo pareamento do motor e entram como nó comum.
- Copiar ou sincronizar pasta, worktree ou repositório entre nós automaticamente. A afinidade de pasta é filtro, não transferência.
- Mover um turno em curso, ou "migrar ao vivo" o processo do agente.
- Balancear por custo de conta ou de modelo (isso é de `agentes_limites`, a reserva).
- Unificar os registros de nó (Desktop `i64` × motor `String`). A D6 só adapta a medida.
- Previsão de carga, autoescala e acordar máquina.
- Nó de terceiro (outra organização) e nó de outra pessoa sem vínculo explícito.

### 5.4 Como a D3 ficou

- **Rotas** (`crates/servico/src/distribuicao_rotas.rs`, no `api_v1::ROTAS` e em `docs/api-v1.schema.json`):
 - `GET /api/v1/nos/{no}/areas`: dono e autorizados do nó. O autorizado vê só os vínculos das áreas em que ele entra.
 - `PUT /api/v1/nos/{no}/areas/{area}` `{ raiz_no, teto_sessoes?, desafio_id? }`: só o dono do nó, com o nó ativo, escrita na área e prova de **Nível 3** (`nos.area.ligar`, com o alvo `{no, area, raiz_no, teto_sessoes}` montado pelo servidor). Grava por UPSERT, nunca por REPLACE (o REPLACE apagaria a linha e a "casa" das preferências).
 - `DELETE /api/v1/nos/{no}/areas/{area}` `{ desafio_id? }`: mesmas travas (`nos.area.desligar`, alvo `{no, area}`). Exige acesso à área, mas não que ela esteja ativa.
 - `GET`/`PUT /api/v1/distribuicao/preferencias/{area}`: só a da própria pessoa, sem Nível 3. Quem garante que o nó está ligado à área e que a pessoa pode usá-lo é o gatilho da 068 (`422 distribuicao.no_invalido`).
- **Ordem das travas:** pessoa → `X-Nucleo-Acao` → identificadores e corpo (`deny_unknown_fields`) → dono do nó (só leitura do registro do nó; nó desconhecido dá o mesmo `403 no_area.so_dono`, sem oráculo) → acesso à área → Nível 3 → escrita. A prova só é queimada depois das recusas baratas.
- **Auditoria:** cada mudança grava uma linha em `servico_auditoria_outbox` na mesma transação (via `dist:no_area` ou `dist:preferencia`). O caminho `raiz_no` não vai para o detalhe.
- **Nível 3 só de administrador:** o `exigir_nivel3` do C3 recusa quem não é administrador (`auth.nivel3_requer_administrador`). Com isso, o dono de nó que não é administrador ainda não consegue ligar o nó a uma área. Segui o padrão de falha fechada e deixei a pergunta 9 para o Leo.
- **Contagens do esquema:** +2 tabelas e +9 gatilhos sobre a base (main 2dd574c, até a 060: 198 tabelas e 321 gatilhos → 200 e 330).

### 5.5 Como a D4 ficou

- **069 `distribuicao_decisoes`:** só inserção. UPDATE aborta sempre (`dist_decisao.so_insercao`). DELETE aborta enquanto a linha tem menos de 90 dias (`dist_decisao.delete_proibido`); a retenção é o único que apaga. INSERT com `id` já usado aborta antes do conflito, e assim `INSERT OR REPLACE` e UPSERT não reescrevem uma decisão (o REPLACE apaga sem disparar gatilho de DELETE quando `recursive_triggers` está desligado).
- **Sem FK** para pessoa e área: a trilha sobrevive à conta e à área, como `registro`.
- **Sem caminho absoluto:** `CHECK` em `ref` e em `candidatos_json` (Unix e `X:\`). `candidatos_json` é lista JSON de no máximo 32 itens e 8 KiB. Escolhido tem nó, recusado não tem.
- **Projeção:** gatilho `AFTER INSERT` → `servico_auditoria_outbox` (via `dist:decisao`, ação `distribuicao.decidida`, alvo `tipo:ref`). O detalhe leva o número de candidatos, e não a lista.
- **Contagens:** +1 tabela e +4 gatilhos (e 2 índices) sobre a D3. Base até a 060: 198 tabelas e 321 gatilhos → 201 e 334.
- **Gravação:** entra com a D5 (5.6). A D4 não tem rota nem escritor.

### 5.6 Como a D5 ficou

Módulo `crates/servico/src/distribuicao_abertura.rs`, ligado ao despachante da equipe (`nucleo_despachante.rs`) e à rota `POST /api/v1/sessoes`. Sem migração nova e sem mudança de contrato.

- **Config `[distribuicao]`:** `ligada = false`, `max_nos_por_abertura = 3`, `graca_queda_min = 10` (só a D8 usa), `teto_redistribuicao_por_pessoa = 4` e `[distribuicao.limiares]` com os padrões de 3.2. **Desligada, nenhum caminho muda**: o despachante chama `escolher_no` antes de qualquer registro, como hoje, e a rota sem `no` continua `400`.
- **Onde decide:**
 - Conversa aberta pela equipe: sempre. A sessão de referência (mãe, delegação, bastão) vira afinidade, e não mais o nó obrigatório.
 - Subchat: só sem mãe do servidor e sem nó pedido. Com mãe do servidor, o subchat continua preso ao nó dela até a D10. Nó pedido é escolha da pessoa.
 - Rota: só quando o corpo vem **sem `no`**. Com `no`, é escolha da pessoa e não grava decisão. `no` saiu de `required` em `AbrirSessao`.
- **Fatos de cada nó (só leitura):**
 - Nós: `pode_usar_no` sobre o registro `NOS`. Vínculo de área: `nos_areas`; nó sem nenhuma linha, de que a pessoa é dona, é `LegadoDoDono`.
 - Pasta: a raiz da área no nó (`raiz_no`) tem de cair em `politica.pastas_permitidas` do retrato. Agente: a lista `agentes` e `politica.agentes_permitidos` do retrato, mais `agentes_provedores_nos` sem `desligado`. Retrato sem a lista passa, e a recusa de política do nó conta como certa.
 - Conta: `resolver_conta_automatica` (só leitura) naquele nó. Com `conta_id` ou `perfil` da pessoa, vale o perfil `pronto` naquele nó. **A decisão nunca cria perfil.**
 - Teto da área no nó e vagas em nós alheios: contados nas sessões vivas, e só quando algum `teto_sessoes` ou `incluir_autorizados` pede.
 - Carga: `avaliar_carga` com o histórico de cada nó guardado no `Srv` (`historico_carga`). O histórico avança a cada decisão que lê um retrato novo, e não a cada batida. Por isso a histerese conta leituras vistas, não batidas seguidas. Ligar a avaliação ao recebimento do `no.estado` fica para a D6.
- **Pasta no nó:** com a distribuição ligada e o nó ligado à área, `abrir_sessao_com` troca a raiz da área no servidor pela `raiz_no` daquele nó, depois de prender a pasta na área (M-5). O caminho relativo é o mesmo.
- **Auditoria antes do envio:** cada nó tentado leva uma linha em `distribuicao_decisoes` antes de o comando sair (tipo `abertura` ou `subchat`, e `retentativa` nas seguintes).
 - **Desvio de 3.9/D4:** a sessão mora em outro banco (`SESSOES`), então a linha não fica na mesma transação da sessão. `ref` é a chave lógica da abertura (`equipe-<tipo>-<sha256>` ou `rota-abertura-<sha256>`), e não o id da sessão.
 - Falha ao gravar: segue só se a escolha foi por afinidade (o caminho de hoje). Senão, o despachante cai em `escolher_no` e a rota responde `503` (4.4).
- **Sem dobra:** antes de decidir, a mesma `ref` com nó já escolhido volta para esse nó, sem decisão nova e sem retentativa. É o que segura a abertura incerta (202, prazo, queda) num nó só, mesmo quando a equipe repete. Na rota isso exige `Idempotency-Key`: sem ela, cada pedido é uma abertura nova, como hoje.
- **Retentativa:**
 - Só no modo automático e só com recusa certa: `politica.*`, `no.eventos_retidos`, `sessao.abertura_em_andamento` (a do servidor, antes do envio), `provedor.desligado_no_no`, `perfil.sem_login` e `agente.nao_instalado`.
 - O nó que recusou passa a contar como Saturado, e a decisão roda de novo. Se ela cair num nó já tentado, acaba e volta a recusa do último.
 - **`no_desconectado` não passa adiante:** o mesmo código sai quando o nó cai depois do envio (incerto), e o nó desconectado antes já sai pelo filtro `conexao`.
 - Com anexo (`primeiro_pedido.anexos_ids`) a rota não tenta outro nó, porque o pedido pode já ter ido à sessão aberta.
- **Recusas:**
 - Despachante: recusa passageira com o prefixo `ERRO_ESCOLHA_SERVIDOR`, para a tela mostrar `precisa_acao`. Isso inclui o nó fixado inelegível, que pede ação da pessoa.
 - Rota: `409 distribuicao.sem_no`.
- **Testes** (escritos, não rodados), em arquivos próprios em vez de `nucleo_integracao.rs`. Usam nós falsos em `srv.conexoes`, como `fatia_r_despachante.rs`, no lugar do motor com `agente-falso`: a decisão só lê o `no.estado` e a resposta do `sessao.abrir`.
 - `tests/d5_distribuicao_despachante.rs`: um nó só (saturado, sem carga), dois nós sem vínculo, casa saturada com pasta pela raiz do nó, desconhecido, conta só num nó, área cruzada, recusa certa e 5xx, prazo sem dobra.
 - `tests/d5_distribuicao_rota.rs`: rota sem `no`, mesma chave, `no` explícito e distribuição desligada.

**Ajustes da revisão cross-model ** (5 altos, 4 médios, 3 baixos; todos fechados, com teste de regressão):

1. **Perfil sem módulo de contas:** com `perfil` e sem linha em `agentes_contas_perfis` naquele nó, a conta passa quando o módulo de contas está desligado para o provedor (perfil local do nó), como em `resolver_conta_para_abertura`.
2. **Conta escolhida:** `conta_id` (e o `perfil` registrado) só conta com as mesmas portas de `validar_conta_explicita`: alcance da pessoa (`agentes_contas_alcance`), conta pessoal só da dona, mesmo provedor, sem remoção, sem pausa e sem estado que recusa; `sem_conta` e `chave_api` valem em qualquer nó (o perfil nasce na abertura). Conta alheia e conta que não existe dão a mesma resposta (`409 distribuicao.sem_no`). Serviço com `conta_id` ou `perfil` é recusado (`403 conta.escolha_so_pessoa`) antes de decidir.
3. **Pasta já no nó:** em `abrir_sessao_com`, com a distribuição ligada e o nó ligado à área, uma pasta que a M-5 recusaria, mas que fica fora da árvore de áreas do servidor e dentro da `raiz_no` daquele nó (por componente, sem `..` nem caractere de controle), vale como a pasta da área no nó. É o caso do subchat de mãe aberta num nó com raiz própria, e de quem já manda o caminho do nó.
4. **Chave reusada noutra área:** a decisão anterior da mesma `ref` só prende a abertura se for da mesma área; senão, `409 contrato.conflito_idempotencia` (no despachante, recusa de conflito 409), sem abrir.
5. **Corrida e erro de leitura:** a primeira tentativa (ler a anterior, juntar, decidir, gravar) corre sob uma trava por `(pessoa, ref)` (`Srv::trava_de_decisao`, 32 fatias fixas; o serviço é um processo só). Erro ao ler a anterior fecha falhando, sem decidir de novo e sem cair na regra de hoje.
6. **Tradução da pasta:** feita sobre o caminho real (resolve o link da raiz no servidor) e recusada (`403`) se o resto tiver `\`, `.`, `..`, caractere de controle ou `:` (nó Windows).
7. **Pasta pedida na decisão:** a `Abertura` leva a `pasta`; cada nó é conferido pelo caminho que ela teria lá (traduzida, já na `raiz_no`, ou como chegou), no estilo do nó (Windows com Windows) e nas `pastas_permitidas` do retrato.
8. **Sem auditoria:** "por afinidade" vem do motivo da decisão (`afinidade`, `afinidade_saturada`, `fixado*`), nunca da afinidade do candidato.
9. **Prazo do despachante:** com a distribuição ligada, o prazo de fora é `prazo_abrir_s × max_nos_por_abertura` mais a folga.
10. **`candidatos_json`:** para antes de passar de 8192 bytes (teto da 069).
11. **Forma antes de decidir:** a rota confere `area`, `conta_id`, `pasta` e a `Idempotency-Key` antes de gravar decisão, e a área decidida vai fixa no corpo (rota e despachante). `area_da_decisao` passa por `autorizar_ativa`.
12. **Política no retrato:** lista presente vale como no motor (comparação exata, lista vazia não permite nada) e `politica.valida = false` tira o nó; só o campo ausente passa.

Testes novos: unidade em `distribuicao_abertura.rs` (tradução, link da raiz, estilo, política, motivo, teto do JSON) e em `nucleo_despachante.rs` (prazo); `d5_distribuicao_rota.rs` (achados 1, 2, 3, 4, 7 e 11) e `d5_distribuicao_despachante.rs` (achados 3, 5, 8 e 12).

## 6. Perguntas abertas para o Leo

Cada uma traz a recomendação e o padrão que sigo se não houver resposta.

1. **O automático vem ligado para quem tem mais de um nó?** Recomendo: ligado para **aberturas novas** entre nós de que a pessoa é **dona**; nós em que ela é só autorizada ficam de fora até ela marcar. Padrão: esse.
2. **Uma conversa pode mudar de nó sozinha quando o nó cai?** Recomendo: não por padrão. A tela pergunta, e a pessoa pode ligar "pode mudar de nó" por conversa. Padrão: desligado (3.5).
3. **Nó de colega (autorizado) pode receber redistribuição da minha área?** Recomendo: só se o **dono do nó** ligou o nó à área (`nos_areas`). Ser autorizado não basta. Padrão: esse.
4. **Limiares de saturação.** Recomendo os de 3.2 (memória disponível < max(10%, 1 GiB), carga/CPU > 1,5 em 2 batidas, PSI de memória > 20, disco < 2 GiB, teto de sessões). Padrão: esses, ajustáveis na config.
5. **O PC da pessoa entra no automático das conversas (não só da ponte)?** Recomendo: sim, como qualquer nó do motor ligado à área. Mas, enquanto o PC não tiver motor pareado, ele continua só na ponte (`pc_se_online`). Padrão: esse.
6. **Quantos nós tentar por abertura?** Recomendo 3, e só com recusa certa. Padrão: 3.
7. **Quanto tempo guardar a auditoria de decisões?** Recomendo 90 dias. Padrão: 90 dias.
8. **Quando todos os nós estão saturados: fila ou recusa?** Recomendo fila no nó de maior afinidade, com o motivo na tela e o prazo de 2 h que a equipe já usa. Padrão: fila.
9. **Dono de nó que não é administrador pode ligar o nó a uma área?** O Nível 3 do C3 hoje é só de administrador, e por isso, na D3, só o dono que é administrador liga. A alternativa é aceitar a reautenticação de titular (`exigir_titular`) quando o dono não é administrador, já que o nó é dele e a área é uma em que ele já tem escrita. Recomendo a alternativa, numa fatia própria, depois da D5. Padrão: só administrador (falha fechada).
