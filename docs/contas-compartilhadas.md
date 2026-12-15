# Contas de IA: sem teto fixo, conta do time e compartilhar conta entre pessoas

Pedido do Leo (08/12/2026): "nao ter limite de contas, ter conta do time, poder compartilhar
conta com uma pessoa, usuario poder compartilhar conta com outro usuario se quiser dentro do mesmo
corppane". Os símbolos dos agentes são da equipe de telas e ficam fora daqui.

Este documento tem três partes: como é hoje (com arquivo:linha), o desenho e as fatias. Abreviações:
`M050` = `crates/fundacao/migracoes/nucleo/050-agentes-contas-e-limites.sql`,
`M049` = `.../nucleo/049-banco-unico.sql`, `contas.rs` = `crates/servico/src/agentes_contas.rs`,
`rotas.rs` = `crates/servico/src/agentes_rotas.rs`, `extra.rs` = `crates/servico/src/agentes_rotas_extra.rs`,
`catalogo.rs` = `crates/servico/src/agentes_catalogo.rs`. Linhas conferidas em `main` 2dd574c.

---

## 1. Como funciona hoje

### 1.1 Conta, perfil e nó

- **Conta** (`agentes_contas`, M050:578). `escopo_conta` é `pessoal` ou `time` (M050:581). Conta
 pessoal tem `dono_pessoa`; conta do time não tem dono (M050:624). `tipo`: `login_assinatura`,
 `token_longo` (desligado por gatilho, M050:979), `chave_api` (aponta para `chaves_cofre`) ou
 `sem_conta`. `quem_usa` (M050:590) é `dono` na pessoal e `lista` ou `todos` na do time (M050:625).
- **Perfil** (`agentes_contas_perfis`, M050:649) é a credencial materializada num **nó**: a pasta de
 configuração do agente dentro de um usuário do SO. Chave primária `(conta_id, no_id)`: uma conta tem
 um perfil por nó em que é usada.
- **Nó** (`nos_usuarios_so`, M049:146) pertence a uma pessoa (`dono_pessoa`) e fixa um usuário do SO
 (`usuario_so_fixado`, `uid_so_fixado`; imutáveis por gatilho, M049:158). É isso que dá o isolamento:
 o processo do agente de uma pessoa roda sob o usuário do SO do nó dela.
- **`trg_ag_perfis_isolamento`** (M050:1201): só nasce perfil num nó cujo dono seja
 **mantenedor** da conta (`agentes_contas_mantenedores`, M050:897): o dono da pessoal; na do time,
 administradores e quem tem alcance. Em palavras: a credencial só vai parar no usuário do SO de quem
 tem direito de usá-la.
- `origem_auth` (M049:51, `local | oidc`) é da conta de **login na instalação**, não da conta de IA.
 Não interfere neste desenho.

### 1.2 Quem pode usar o quê

- `agentes_contas_permissao` (M050:866) é a regra única: `sem_conta` para todos; pessoal só para o
 dono (salvo regra `sempre_time`); do time para quem tem regra `sempre_time` ou `propria_senao_time`
 e está em `quem_usa = 'todos'`, é administrador ou consta de `agentes_contas_acessos` (M050:698).
- `agentes_contas_alcance` (M050:891) = permissão ∩ pessoa ativa. **Tudo lê esta visão**: abertura
 (`resolver_conta_automatica`, contas.rs:2446), padrão, fila de contingência, validação da conversa
 (gatilhos `trg_ag_conversas_valida_*`, M050:1461) e o filtro de reserva de modelo do ramo
 `feat/nucleo-modelos-reserva-20261207` (`reserva_modelos.rs`, `conta_da_pessoa`, consulta a
 `agentes_contas_alcance`).
- Regra por pessoa e provedor (`agentes_contas_regras`, M050:709): `so_propria` (padrão),
 `sempre_time`, `propria_senao_time`. Só administrador define (`trg_ag_regras_so_admin_*`).
- Ordem automática (contas.rs:2620–2690): padrão `sem_conta` > regra (pessoal: padrão → mais antiga;
 time: padrão → menor `prioridade`). `chave_api` **nunca** entra na escolha automática.
- Conta do time: só administrador cria (`trg_ag_contas_time_so_admin`, M050:1004), com desafio de
 nível 3 (`desafio_tipo = 'admin_nivel3'`, M050:635) e, se for assinatura, aceite de risco
 (`risco_aceito_*`, M050:630; versão `AVISO_RISCO_TIME_VERSAO = "risco-1"`, contas.rs:35; conferido
 em rotas.rs:1816–1832). Acessos (`agentes_contas_acessos`) só por administrador
 (`trg_ag_acessos_validos`, M050:1348), com desafio de nível 3; rota `definir_acessos`, rotas.rs:3211.
 `chave_api` do time não pode ser `todos` (M050:633).

**Conclusão: a "conta do time" (item b) já existe no esquema e nas rotas.** Falta o que o pedido
acrescenta: limite por pessoa na conta do time, consumo por pessoa visível ao dono/administrador e,
sobretudo, o compartilhamento **pessoa → pessoa** (item c), que hoje é impossível: conta pessoal tem
`quem_usa = 'dono'` fixo por CHECK (M050:625) e `agentes_contas_acessos` só aceita conta do time
(M050:1350).

### 1.3 Perda de alcance e remoção de pessoa

- Toda perda de alcance passa por `agentes_alcance_sinais` (M050:857), e `trg_ag_alcance_limpa`
 (M050:917) limpa padrão, fila, conversa (`conta_id = NULL`, guarda `conta_anterior`), põe em
 `removendo` os perfis do time no nó da pessoa e cancela logins. Disparos: acesso retirado
 (M050:1379), lista fechada (`trg_ag_contas_quem_usa_restringe`), regra alterada, papel rebaixado ou
 pessoa suspensa (`trg_auth_contas_alcance_c10`, M050:1704), nó revogado
 (`trg_nos_usuarios_so_revogado_c10`, M050:1743).
- Em `definir_acessos` (rotas.rs:3211–4200) o servidor manda `perfil.remover` ao nó para cada perfil
 em remoção e audita `acesso_concedido` / `acesso_retirado`.
- **Lacuna encontrada:** não achei encerramento explícito de **sessão viva** que estava na conta
 perdida. A linha da conversa fica sem conta e o perfil é apagado, mas um processo de agente já de pé
 segue com o que carregou na memória até o fim do turno ou da sessão. O desenho fecha isso (2.5).

### 1.4 Fila, rodízio e troca no limite

- Orquestrador de hoje (`lib/reserva.ts` do sistema anterior, só leitura): na
 abertura, se a conta pedida recusa, tenta sem conta fixada e depois a lista de reserva
 (`alternativasDeAbertura`, reserva.ts:40; `MAX_ALTERNATIVAS = 4`, reserva.ts:36); na conversa parada
 por limite, a marca "girar contas" (modelo vazio) segue para outra conta do mesmo agente
 (reserva.ts:56–88).
- Núcleo: `agentes_fila_config` (troca automática, voltar à primária, esperar no limite) e
 `agentes_fila_itens` (M050:819; `posicao` 1..200, M050:822) por pessoa. A troca no evento de limite
 está em `agentes_limites.rs` (`processar_evento_limite`:122; leitura da fila em:1433 e:1636).
 O ramo de reserva acrescenta a lista de modelos (`reserva_modelos.rs`) e a migração 061.
- Como fila, padrão e reserva leem `agentes_contas_alcance`, **conta compartilhada comigo entra no
 rodízio sem código novo de rodízio** se entrar na visão (2.4).

### 1.5 Consumo

- `agentes_consumo_diario` (M050:829) já tem chave `(dia, pessoa, provedor, conta_id, modelo,
 funcionario, moeda)` e é gravado por quem usou (contas.rs:5070–5130). Consumo por pessoa numa conta
 compartilhada **já existe**; falta a consulta para o dono/administrador (hoje `obter_consumo`,
 extra.rs:2572, mostra a pessoa a si mesma ou a instalação ao administrador).

### 1.6 Onde está o teto de contas e de onde vem

| Teto | Onde | Valor |
|---|---|---|
| Pessoais por pessoa e provedor (servidor) | `EntradaAgente::teto_pessoais`, catalogo.rs:143 (`unwrap_or(10).clamp(1, 50)`); conferido em rotas.rs:1183–1205, extra.rs:363–399 (importar), extra.rs:963–999 (adotar) | 10 (Antigravity: 50, `dados/agentes.toml:464`, "C10-18.2") |
| Do time por provedor (servidor) | literal `20` em rotas.rs:1211, extra.rs:373, extra.rs:973 | 20 |
| Pessoais (banco) | `trg_ag_contas_teto_pessoal`, M050:1016 | 50 |
| Do time (banco) | `trg_ag_contas_teto_time`, M050:1026 | 20 |
| Posições na fila por pessoa (todas as provedoras juntas) | M050:822; extra.rs:2234–2275 | 200 |
| Logins em andamento na instalação | `trg_ag_logins_teto_instalacao`, M050:1558 | 4 simultâneos |
| Logins por pessoa | `MAX_LOGINS_EM_24_H`, contas.rs:42 | 20 em 24 h |
| Sessões acordadas por conta | `sessoes_acordadas_max`, M050:614 | 1..200, opcional |

**O que o teto de contas protege.** Uma conta custa uma linha no banco, uma pasta de perfil por nó
em que é usada (dezenas de KB) e uma linha em `agentes_cotas_estado`. Não há leitura periódica por
conta no servidor (`uso_programatico_habilitado` é do motor e por sessão), e a escolha automática é
uma varredura linear em memória sobre as contas ao alcance. **Memória e vagas não dependem da
quantidade de contas**: o que limita processo é `sessoes_acordadas_max` e o teto de sessões do nó, e o
que limita trabalho de login são os tetos de login (4 simultâneos, 20/24 h), que ficam.
O teto de 10 serve hoje só para conter lista enorme por engano ou por script. Por isso o certo é
**teto configurável com padrão alto**, mantendo um teto de segurança no banco (que vira configurável
por migração, 4.1), e não remover sem limite nenhum.

---

## 2. Desenho

### 2.1 Modelo de dono

| Dono | Como fica no banco | Quem cria | Quem gerencia |
|---|---|---|---|
| Pessoa | `escopo_conta = 'pessoal'`, `dono_pessoa` | a própria pessoa | o dono |
| Time (instalação) | `escopo_conta = 'time'`, sem dono | administrador, nível 3 | administradores |
| Área | **não cria escopo novo**: conta do time com **alcance por área** (2.2) | administrador | administradores |

Recomendação: não criar `escopo_conta = 'area'`. Área vira **restrição de uso** na concessão ("só em
conversas da área X"), o que evita mais um ramo em todas as visões e gatilhos. Padrão se o Leo não
decidir: assim.

### 2.2 Concessão de uso

Tabela nova `agentes_contas_concessoes` (substitui e absorve `agentes_contas_acessos` para os dois
escopos; a antiga vira visão de compatibilidade):

```
concessao_id TEXT PK
conta_id → agentes_contas ON DELETE CASCADE
pessoa → auth_contas ON DELETE CASCADE -- quem recebe
concedida_por TEXT -- dono (pessoal) ou administrador (time)
area_id TEXT NULL -- NULL = qualquer área da pessoa
expira_em INTEGER NULL -- prazo opcional
teto_custo_micros_dia INTEGER NULL -- teto por pessoa (2.6)
teto_turnos_dia INTEGER NULL
aviso_termos_versao TEXT NOT NULL DEFAULT '' -- 2.8, só assinatura pessoal
desafio_hash / desafio_id -- reautenticação do titular ou nível 3
criada_em, revogada_em, revogada_por, motivo_revogacao
UNIQUE (conta_id, pessoa) WHERE revogada_em IS NULL
```

Regras (gatilhos, falha fechada):

- **Quem concede:** conta pessoal, só o `dono_pessoa`, com reautenticação do titular
 (`titular_reauth`, mesmo desafio já usado na criação). Conta do time, só administrador com nível 3
 (como hoje). Administrador **não** concede conta pessoal de outra pessoa.
- **A quem:** pessoa da mesma instalação, `estado = 'ativa'`, `escopo_acesso = 'completo'`, diferente
 do dono. Nunca credencial de serviço.
- **Alcance:** só **usar em conversas** pelo servidor. A concessão não dá: ver nem exportar a
 credencial, reautenticar, renomear, pausar, remover, mudar `quem_usa`, conceder adiante,
 ver consumo de outras pessoas. Só o dono vê o consumo de todos na conta dele.
- **`chave_api`**: pode ser compartilhada (é para isso que existe), mas continua fora da escolha
 automática; quem recebe escolhe à mão, e o primeiro uso pede a confirmação de cobrança de quem
 recebe (`cobranca_confirmada_em` em `agentes_fila_itens` já faz isso na fila).
- **Prazo:** `expira_em` vencido equivale a revogação; uma varredura do agendador (já existente para
 esperas) grava o sinal de alcance. A visão também filtra `expira_em > agora`, para não depender da
 varredura.
- **Revogação:** dono (pessoal), administrador (time) ou a própria pessoa que recebeu ("largar").
 Efeito imediato (2.5).
- **CHECK de hoje que muda:** `(escopo_conta = 'pessoal') = (quem_usa = 'dono')` (M050:625)
 continua; o compartilhamento da pessoal não usa `quem_usa`, só concessões. Assim conta pessoal
 nunca vira "todos" por engano.

Visão `agentes_contas_permissao` ganha um ramo:

```
OR (c.escopo_conta = 'pessoal' AND c.dono_pessoa != p.pessoa
 AND EXISTS (SELECT 1 FROM agentes_contas_concessoes k
 WHERE k.conta_id = c.conta_id AND k.pessoa = p.pessoa
 AND k.revogada_em IS NULL
 AND (k.expira_em IS NULL OR k.expira_em > CAST(strftime('%s','now') AS INTEGER))))
```

e o ramo do time troca `agentes_contas_acessos` pela mesma consulta. Conta compartilhada comigo **não
depende** da regra `so_propria/sempre_time`: quem recebeu escolhe à mão ou a põe como padrão (2.4).
O filtro por área fica fora da visão (a visão não conhece a sessão) e é conferido na abertura e no
`trocar_conta_sessao` (extra.rs:2969).

### 2.3 Por que a visão `agentes_contas_mantenedores` NÃO ganha quem recebe pessoal

Hoje mantenedor = quem pode ter perfil no próprio nó (M050:897, 1201). Se quem recebe uma conta
pessoal virar mantenedor, `trg_ag_perfis_isolamento` deixaria materializar a credencial do dono no
usuário do SO de quem recebe. Ver 3.

### 2.4 Escolha de conta na conversa

Seletor da conversa, em três grupos, nesta ordem:

1. **Minhas** (pessoais; padrão de hoje: padrão → mais antiga);
2. **Do time** (como hoje, pela regra);
3. **Compartilhadas comigo** (nome da conta + "de <dono>"; nunca a identificação mascarada do dono,
 que já é dele).

Ordem automática (sem escolha explícita): **não muda** para minhas e do time. Compartilhada comigo
**só** entra na escolha automática se a pessoa a marcar como padrão ou a puser na fila de
contingência; nunca por conta própria. Motivo: gastar a assinatura de outra pessoa sem a pessoa ter
escolhido é surpresa ruim para os dois. `escolha` em `agentes_contas_conversas` continua
`explicita | padrao | regra | contingencia`.

### 2.5 Revogação e sessão em curso

Na mesma transação da revogação: `revogada_em`, sinal em `agentes_alcance_sinais` (motivo novo
`concessao_revogada`; hoje o CHECK de M050:860 só aceita 5 motivos) e auditoria. Depois, fora da
transação, para cada sessão em `agentes_contas_conversas` de quem perdeu, na conta revogada:

1. `sessao.cancelar` do turno em curso e encerramento do processo do agente (não só "conversa sem
 conta"): a credencial não pode ficar viva em memória de processo de quem perdeu;
2. a conversa fica parada com aviso "a conta X deixou de estar disponível; escolha outra" (sem
 troca automática para conta compartilhada; troca automática só para minhas/time, se a fila estiver
 ligada);
3. nó desconectado: o encerramento vai no reencontro e, até lá, a abertura de turno nova já é
 recusada pela visão (falha fechada).

Remoção ou suspensão da pessoa: `trg_auth_contas_alcance_c10` já dispara; acrescenta-se revogar
**todas** as concessões em que ela recebe **e** as que ela deu (conta pessoal de quem saiu deixa de
servir a qualquer um). Exclusão física já cascateia por FK.

### 2.6 Consumo e limites por pessoa

- `agentes_consumo_diario` já separa por pessoa e conta (1.5). Rota nova (ou filtro em
 `obter_consumo`): o **dono** vê o consumo de cada pessoa na conta dele; o **administrador** vê o das
 contas do time; quem recebeu vê só o próprio.
- Teto por pessoa numa conta compartilhada ou do time (`teto_custo_micros_dia`, `teto_turnos_dia` na
 concessão; e campo análogo por padrão da conta do time). Antes de cada turno, o servidor soma o dia
 daquela pessoa naquela conta; passou do teto, o turno é recusado com `conta.teto_pessoa_atingido`
 e, se a fila estiver ligada, segue para a próxima conta, como no limite do fornecedor. Custo só onde
 o fornecedor informa (chave de API); para assinatura o teto útil é de turnos.
- O limite do fornecedor (5 h, semanal) continua por conta, como hoje (`agentes_cotas_estado`); ele é
 de todos que usam a conta, e a tela mostra quem consumiu.

### 2.7 Auditoria

Toda concessão, revogação (com motivo: dono, administrador, a própria pessoa, prazo, pessoa
removida), uso (abertura de turno numa conta que não é minha) e recusa por teto vai para
`agentes_contas_auditoria` (eventos 004). O CHECK de `acao` ali é fechado: ações novas
`concessao_criada`, `concessao_revogada`, `concessao_expirada`, `conta_usada_por_concessao`,
`teto_pessoa_atingido`. O `detalhe` é texto fixo do servidor (nunca nome, e-mail ou apelido digitado
pela pessoa), para que o detector de segredo do CHECK não aborte uma revogação.

### 2.8 Aviso de termos dos fornecedores (não decide, não bloqueia)

Registro, sem decidir pelo Leo: as assinaturas individuais (planos pessoais do Claude, ChatGPT/Codex,
Grok, Google/Antigravity) em geral são de uso de uma pessoa, e compartilhar entre pessoas pode
contrariar os termos do fornecedor. Chave de API de organização e planos de time/empresa são feitos
para uso por várias pessoas. O produto mostra o aviso **no momento de compartilhar conta de tipo
`login_assinatura`** e pede confirmação do dono (versão do aviso gravada em
`aviso_termos_versao`, como já se faz com `risco_aceito` na conta do time). A decisão é de quem usa;
o aviso não impede.

---

### 2.9 Intermediário do servidor para chave de API (F8): plano fechado

Estado: **F1–F7 na main (6c18906e); F8 escrita e revisada (`@rev-codigo` r1+r2) no ramo `feat/nucleo-contas-repasse-f8-20261210` (base `main @ 575c9b00`, aguardando suíte do chefe).**
Inclui: migração núcleo 087, contrato revisão 11 (`repasse.abrir`, `repasse.ler`, `repasse.cancelar`,
códigos `repasse.*`, recurso `repasse`), catálogo `repasse_destinos` em `dados/agentes.toml`,
ouvinte HTTP/1.1 local no motor (`src/repasse.rs`), intermediário e cliente HTTP/TLS no servidor
(`crates/servico/src/agentes_repasse.rs` sobre `nucleo-segredo` e `construir_tls_config`), integração
com F6/F7, testes com fornecedor TLS falso e liberação de `TIPOS_COMPARTILHAVEIS = &["chave_api"]`.

**Caminho.** O agente de quem recebe (B) fala com um ouvinte local que o motor abre na sessão. O
motor leva cada chamada pelo canal WS que o nó já tem com o servidor. O servidor confere a
concessão, põe a chave do cofre e repassa ao fornecedor. Não há porta nova nem endereço público, e
nada secreto fica no nó de B: o servidor autoriza pela conexão do nó (já autenticada) mais
sessão → conversa → concessão viva. Não existe token para vazar.

**Migração núcleo 087** (renumerada de 081 → 083 → 087 após 082 e 084–086 do cofre na main; escrita e conferida em `sqlite3` com chave estrangeira e todos os gatilhos).
- Mudou do plano: `agentes_contas_perfis.origem` **não** ganha `'repasse'`. O SQLite não altera
 CHECK com ALTER TABLE, e recriar `agentes_contas_perfis` levaria junto os oito gatilhos da 050 e
 os objetos de outras tabelas que a citam. No lugar:
 - o perfil de repasse usa a origem que já existe, `sem_credencial` (o nó de B não guarda
 credencial nenhuma);
 - a marca do repasse é uma tabela nova, `agentes_contas_perfis_repasse` (`conta_id`, `no_id`,
 `concessao_id`, `criado_em`), uma linha por (conta, nó), criada **antes** do perfil. Ela só nasce
 para conta `chave_api` vigente com concessão viva dela para o dono do nó, em nó não revogado
 (`repasse.sem_alcance`), e não muda depois (`repasse.marca_imutavel`). Perfil apagado leva a
 marca junto.
- `trg_ag_perfis_isolamento` é recriado com um segundo caminho, só para `origem = 'sem_credencial'`
 com marca cuja concessão está viva e é do dono do nó. O caminho de hoje (mantenedor) não muda.
- `trg_ag_perfis_origem_coerente` é recriado com um quarto ramo: conta `chave_api` com perfil
 `sem_credencial` só com marca. Os três ramos de hoje não mudam. Com marca, perfil
 `chave_do_cofre` no nó de B continua recusado pelo isolamento: a chave não vai para lá.
- Gatilho novo: a revogação da concessão marca `removendo` (`motivo_local = 'concessao_revogada'`)
 no perfil de repasse.
- A conversa de B fica então presa à conta (`conta_id`), e a F6 e a F7 valem sem mudança.
- A tabela de tokens do plano anterior não entra: com o túnel ela não é necessária.
- Contagem: +1 tabela (205 sobre f462b04f) e +4 gatilhos (347); `IF NOT EXISTS` nos objetos novos e
 `DROP TRIGGER IF EXISTS` nos dois recriados. Reaplicar não falha e deixa o `sqlite_master` igual.

**No motor (contrato, revisão 11, pedidos do nó; a 9 é da distribuição, já na main, a 10 da multi-instalação e a 12 do cofre). Mudança aditiva:**
- Nó que não anuncia a revisão 11 nunca recebe perfil de repasse. O servidor confere a revisão
 anunciada pelo nó antes de criar o perfil. Se o nó for antigo, recusa com
 `422 conta.compartilhamento_indisponivel` (`motivo: "no_desatualizado"`), auditado. Isso é uma
 recusa normal de rota, não um erro de protocolo.
- Nó novo ligado a servidor antigo: o servidor antigo devolve o erro de pedido desconhecido. O motor
 trata isso como repasse indisponível e o agente recebe uma resposta HTTP 503 do ouvinte local. A
 conexão do nó não cai.
- Nenhum comando ou evento que já existe muda de forma.
- **O ouvinte local.**
 - Fica em `127.0.0.1:0`, com uma porta por sessão de agente.
 - O endereço base dado ao agente leva um segredo local de 32 bytes no caminho
 (`http://127.0.0.1:<p>/r/<segredo>`). Esse segredo vale só para a vida do processo e só barra
 outro usuário da máquina.
 - O cabeçalho de autenticação que o agente mandar é descartado.
 - O perfil de repasse escreve o endereço base e uma chave fictícia fixa (`repasse`) nas
 variáveis do fornecedor.
- **`repasse.abrir`** `{ sessao, perfil, id_repasse, metodo, caminho, consulta?, cabecalhos: [[nome, valor]], corpo_b64? }`
 → `retorno` `{ status, cabecalhos: [[nome, valor]], fluxo: bool, corpo_b64?, fim: bool }`.
 - `cabecalhos` só vai com os nomes da lista do provedor (por exemplo `anthropic-version`,
 `anthropic-beta`, `content-type`, `accept`); qualquer outro é descartado no motor e outra vez
 no servidor.
 - `id_repasse`: 16 a 32 caracteres `[A-Za-z0-9_-]`, gerado pelo motor.
- **`repasse.ler`** `{ id_repasse, seq }` → `retorno` `{ partes: [corpo_b64], seq, fim, erro? }`.
 - Long-poll de até 25 s.
 - Cada `retorno` leva no máximo 256 KiB.
 - Serve para resposta em fluxo (SSE) e para corpo grande.
- **`repasse.cancelar`** `{ id_repasse }`: quando o agente fecha a conexão.
- **Erros novos** (todos sem segredo na mensagem): `repasse.sem_alcance`,
 `repasse.destino_proibido`, `repasse.grande_demais`, `repasse.tempo_esgotado`,
 `repasse.fornecedor_indisponivel`, `repasse.limite`. O teto por pessoa usa o
 `conta.teto_pessoa_atingido` da F7.

**O que o servidor confere a cada `repasse.abrir`:**
1. A sessão é deste nó e a conversa está na conta.
2. A concessão está viva: revogou, a próxima chamada já volta `repasse.sem_alcance`. As chamadas em
 curso são canceladas pela F6, que passa a cancelar também os repasses da sessão.
3. O teto da F7.
4. O destino está na lista.
5. Os limites abaixo.

**Limites:**

| Limite | Valor |
|---|---|
| Corpo do pedido | 4 MiB (o canal aceita 16 MiB por mensagem, e base64 cresce um terço) |
| Resposta inteira | 64 MiB |
| Cada parte | 256 KiB |
| Conectar (TCP + TLS) | 10 s |
| Até o primeiro byte | 120 s |
| Sem dados entre partes | 120 s |
| Chamada inteira | 15 min |
| Repasses ao mesmo tempo | 4 por sessão, 16 por concessão |
| Taxa por pessoa e conta | 120 chamadas/min (passou: `repasse.limite`, `pode_repetir: true`) |

**Destinos permitidos por provedor:**
- A lista fica no catálogo, num campo novo `repasse_destinos` de `dados/agentes.toml`, nunca em
 configuração da pessoa. Cada endereço será conferido na documentação de cada fornecedor quando a
 F8 for escrita.
- Para todos: só `https`, porta 443, métodos `GET` e `POST`. Redirecionamento não é seguido (3xx
 vira `repasse.fornecedor_indisponivel`). O caminho é normalizado e recusa `..`, `//` e `%2f`. A
 consulta só passa com chaves da lista; `key=` é sempre recusada.

| Provedor | Destino | Caminhos |
|---|---|---|
| claude | `api.anthropic.com` | `/v1/messages`, `/v1/messages/count_tokens`, `/v1/models` |
| codex | `api.openai.com` | `/v1/responses`, `/v1/chat/completions`, `/v1/models` |
| grok | `api.x.ai` | `/v1/responses`, `/v1/chat/completions`, `/v1/models` |
| gemini | `generativelanguage.googleapis.com` | `/v1beta/models/*`, consulta só `alt` |
| opencode, antigravity | nenhum | sem destino até haver definição: `repasse.destino_proibido` |

**OpenCode com a variante `lyber` (Leo, `api.lyber.ai`): segue sem destino.** A conta Lyber
(`chave_api`, variante `lyber`) é pessoal ou do time, nunca concessão pessoa a pessoa:
- a lista de destinos é por provedor (`repasse_destinos.<provedor>`). Uma linha `opencode` valeria
 para as variantes `opencode`, `google` e `lyber` de uma vez, e o servidor confere o destino pelo
 provedor da conta, sem a variante;
- `aplicar_repasse` põe a chave fictícia só em `chave_api_variavel` (`OPENCODE_API_KEY`), não na
 variável da variante, e precisa de `[agente.repasse] base_url_variavel`;
- o endereço do Lyber está fixo em `OPENCODE_CONFIG_CONTENT` (`options.baseURL`), sem variável de
 endereço base que o ouvinte local possa trocar.

Se um dia o desenho ganhar destino por (provedor, variante), a chave fictícia na variável da
variante e `baseURL` por `{env:…}`, o destino mínimo seria `api.lyber.ai`, caminho
`/v1/chat/completions` (o único que o opencode chamou na medição), sem consulta, cabeçalhos
`content-type` e `accept`, `auth_cabecalho = "authorization"`, `auth_prefixo = "Bearer "`. Não entra
agora. Até lá, a concessão de conta Lyber falha fechada (`conta.compartilhamento_indisponivel`,
`motivo: "provedor_sem_repasse"`). A conta do time não passa pelo repasse: o perfil com a chave
nasce no nó de quem tem alcance (§3.1, `risco-1`).

**O que o servidor registra por chamada.** Uma linha em `agentes_contas_auditoria`, ação
`conta_usada_por_concessao`, que já está na eventos 012.
- Entra: pessoa, conta, provedor, nó, resultado, código de erro e, em `detalhe`, `id_repasse`,
 método, host, caminho sem consulta, status, bytes de ida e de volta e duração em ms.
- **Nunca entra** corpo, cabeçalho, consulta nem a chave.
- O consumo (tokens e custo) continua vindo dos eventos de turno do motor, como hoje. O repasse não
 soma de novo, para não contar duas vezes; ele só confere o teto antes de repassar.

**Como a chave nunca aparece em log de erro do cliente HTTP:**
1. **Cliente.** É um cliente HTTP/1.1 mínimo do próprio `servico`, sobre `tokio-rustls`, que já
 está nas dependências. Não usa cliente de terceiro que formate o pedido em erro.
 - Raízes do sistema por `rustls-native-certs`, que já está no `Cargo.lock` (via
 `nucleo-clientes-nativos`).
 - De preferência, reusar `construir_tls_config` de `clientes-nativos/src/push_apns.rs`, tornando
 público, sem dependência nova no `servico`. Se precisar declarar a dependência direto, o
 `Cargo.lock` é gerado no teu build.
 - A imagem do núcleo instala `ca-certificates` (`playground/nucleo/imagem/Dockerfile`, linha 9),
 então as raízes do sistema servem e `webpki-roots` não entra.
 - Sem raiz nenhuma, a chamada falha fechada com `repasse.fornecedor_indisponivel` (registrado
 como `tls_sem_raizes`).
2. **A chave.** Sai do cofre para o tipo comum `nucleo_segredo::Segredo` (crate `crates/segredo`,
 da frente de rede, ainda fora da main). Nada de tipo de segredo próprio desta frente:
 - lido só por `expor` / `em_zeroizing`, no ponto em que a chave vai para o buffer de saída,
 que também é `Zeroizing`;
 - se a saída HTTP comum (`RequisicaoSaida` com cabecalhos `Vec<(String, Segredo)>`,
 `ClienteHttpNuvem::enviar_saida`) já atender o repasse em fluxo (SSE, partes, tempos acima),
 ela substitui o cliente mínimo do item 1; se não atender, o cliente mínimo recebe `Segredo`
 do mesmo jeito;
 - a decisão fica para quando a F8 for escrita, com a base já na main.
 - Nenhum `format!`, `registrar`, `ErroApi` ou auditoria recebe o pedido ou os cabeçalhos.
3. **Erros.** Todo erro do cliente vira um código fixo (`conexao`, `tls`, `tempo`,
 `resposta_invalida`), sem `Display` do erro de origem.
 - O texto do erro de I/O ou TLS não carrega o pedido.
 - Mesmo assim, ele não é copiado inteiro: entra só o `ErrorKind`.
4. **Resposta do fornecedor.** Antes de voltar ao nó, cabeçalhos e corpo passam por uma busca do
 valor exato da chave. Se a chave aparecer (eco em erro 4xx, por exemplo), é trocada por `***` e
 a chamada é auditada com `codigo_erro = 'repasse.eco_de_segredo'`.
5. **Teste.**
 - Fornecedor falso em `127.0.0.1` com TLS de teste: raiz injetável só em teste, como no
 `push_apns`.
 - A chave é um marcador fixo, e o teste varre o log do processo, a auditoria e as respostas:
 o marcador não aparece em lugar nenhum.
 - Também: falha de TLS, tempo esgotado, eco da chave no corpo, destino fora da lista,
 revogação no meio do fluxo, e varredura do usuário do SO de B atrás da chave.

**Liberação:** só depois disso `TIPOS_COMPARTILHAVEIS = &["chave_api"]`.

### 2.10 O que da 075 é de conta de agente e o que é genérico (para o cofre decidir)

**Genérico** (serve para qualquer "dono libera uso a outra pessoa"):
- a forma da linha: `concessao_id`, `pessoa`, `concedida_por`, `area_id`, `expira_em`,
 `desafio_hash`/`desafio_id`, `criada_em`, `revogada_em`, `revogada_por`, `motivo_revogacao`;
- uma concessão viva por (recurso, pessoa) (`uq_ag_concessoes_viva`);
- imutável, a não ser a revogação, que acontece uma vez só;
- quem revoga conforme o motivo (dono, quem recebeu, administrador, sistema);
- pessoa suspensa ou rebaixada perde o que recebeu e o que deu;
- a revogação viva com varredura de prazo (F6, no `servico`).

**Específico de conta de agente:**
- a chave estrangeira `conta_id → agentes_contas`;
- a validação na criação (conta pessoal, `tipo != 'sem_conta'`, `ciclo = 'vigente'`, dono ativo);
- `aviso_termos_versao` (termos de fornecedor de IA);
- o sinal em `agentes_alcance_sinais`, que limpa padrão, fila e conversa;
- o ramo novo em `agentes_contas_permissao` e o recorte em `agentes_contas_mantenedores`;
- a revogação quando a conta entra em remoção;
- `agentes_contas_tetos_pessoa`;
- a auditoria em `agentes_contas_auditoria`.

**Recomendação para a 3224:**
- Não adotar a tabela da 075. A chave estrangeira para `agentes_contas` e os gatilhos de alcance
 prendem a tabela às contas, e uma tabela polimórfica (`recurso_tipo`, `recurso_id`) perderia a
 chave estrangeira e a cascata.
- Copiar a **forma** genérica numa tabela própria do cofre (ex.: `cofre_concessoes` com `item_id`),
 com os mesmos três gatilhos genéricos: imutabilidade, quem revoga e pessoa que saiu.
- Se o cofre quiser uma revogação viva parecida, a função de varredura do `servico`
 (`agentes_concessoes::varrer_concessoes`) é o modelo.

## 3. Segurança, sem atalho

### 3.1 Fato de partida

Hoje **toda** credencial que um agente usa fica em arquivo no perfil do nó de quem usa: assinatura
(login conduzido ou importado) e também `chave_api` (`assegurar_perfil_chave_api_no_no`,
contas.rs:1975, materializa a chave do cofre no nó). O agente tem shell. **Um agente com shell lê o
que o processo dele lê.** Logo, se o perfil de uma conta existe no usuário do SO de B, B consegue
extrair a credencial pelo próprio agente ("mostre o conteúdo de ~/.claude/..."), e apagar o perfil
depois não invalida o que foi copiado.

Isso já vale hoje para a **conta do time**: o perfil é materializado no nó de cada membro com alcance
(`trg_ag_perfis_isolamento` aceita mantenedor = membro). É por isso que existe o aceite de risco
`risco-1`. Este desenho não esconde isso: deixa escrito e não estende a mesma exposição para o
compartilhamento pessoa → pessoa sem dizer.

### 3.2 Opções para "B usa a conta pessoal de A"

| Opção | Onde roda o processo de B | O que B consegue extrair | Veredito |
|---|---|---|---|
| A. Materializar o perfil de A no nó de B | usuário do SO de B | **a credencial de A inteira** (token de login com renovação, ou a chave) | Recusada como padrão: a credencial sai para outra pessoa |
| B. Rodar a sessão de B no nó de A | usuário do SO de A | a credencial **e todo o resto** do usuário de A (arquivos, outros perfis, chaves) | Recusada sempre: afrouxa `trg_ag_perfis_isolamento` e o isolamento A7 |
| C. Usuário do SO dedicado por concessão (`ag-c-<id>`), só com aquele perfil e a pasta de trabalho da conversa | usuário dedicado, sem acesso ao home de A nem de B | a credencial daquela conta (a mesma coisa que A) | Contém o estrago aos dados de A, mas a credencial continua extraível |
| D. Credencial nunca no nó de B: o servidor faz de intermediário (o agente fala com um ponto do servidor que injeta a credencial e repassa ao fornecedor) | usuário do SO de B | nada além de um token curto, válido só para aquele ponto e aquela concessão, revogável na hora | **Recomendada** para `chave_api` (o fornecedor aceita trocar o endereço base) |

Para **assinatura** (`login_assinatura`) não há D limpo: os programas dos fornecedores renovam o
próprio token e esperam ler o arquivo; trocar o token no meio do caminho é frágil e entra na zona dos
termos (2.8). Então, para assinatura, o desenho fica assim, **falha fechada**:

- **Padrão: compartilhamento de assinatura usa C**, com a verdade dita ao dono no momento de
 compartilhar: "quem recebe consegue, pelo próprio agente, ler o login desta conta; tirar o acesso
 depois não desfaz uma cópia já feita; para cortar de vez, saia de todas as sessões no site do
 fornecedor". O dono confirma junto com o aviso de termos (uma confirmação, dois textos).
- Contenção em C, exatamente: processo sob o usuário `ag-c-<concessao_id>` criado pelo motor do nó
 de **B** (o nó continua de B; a concessão não dá acesso ao nó de A); dono dos arquivos do perfil é
 esse usuário, 0700; o home do usuário dedicado só contém o perfil e a pasta de execução da sessão
 (`execucao/a/<sessao>`, já isolada por M-47, `docs/agentes.md:38`); a pasta de trabalho da conversa
 de B é montada com o acesso que B já tem. B extrai: a credencial daquela conta. B **não** extrai:
 nada do usuário de A, outros perfis de A, o cofre, chaves de outras contas.
- `trg_ag_perfis_isolamento` **não é afrouxado**: ganha um segundo caminho explícito, só para perfil
 `origem = 'concessao'` em nó-filho dedicado (`nos_usuarios_so` com `usuario_so_fixado` dedicado e
 vínculo à concessão viva), nunca no usuário principal de B. Perfil de concessão é apagado na
 revogação e o usuário dedicado é removido pelo motor.
- Detecção: o motor já mede `impressao_local` e `suspeitas_renovacao` (M050:669–670); renovação vinda
 de fora (token usado de outra máquina) marca a conta e avisa o dono.

Para **conta do time**: hoje é A (materializada em cada membro). Proposta: conta do time de
**chave de API** passa a usar D (a chave nunca vai para o nó de membro); conta do time de
**assinatura** passa a usar C (usuário dedicado por membro). Até a fatia de D/C entrar, nada muda no
time e o aviso `risco-1` continua valendo.

### 3.3 Regras invariáveis

- Nenhuma rota devolve credencial, conteúdo de perfil ou identificação completa a quem recebeu.
 `identificacao_mascarada` só para o dono e administradores.
- Concessão nunca muda `nos_usuarios_so` de ninguém nem `dono_pessoa` de nó.
- Credencial de serviço não concede, não revoga e não escolhe conta compartilhada (contas.rs:2169–2190).
- Pessoa removida ou suspensa: todas as concessões dela (dadas e recebidas) revogadas na mesma
 transação do sinal; sessões encerradas (2.5).
- Qualquer dúvida na conferência (concessão expirada, área diferente, pessoa inativa, nó sem usuário
 dedicado pronto): recusa. Nunca cai para outra conta da pessoa sem ela ter pedido.

---

## 4. Fatias

Migrações: **2 no núcleo** e **1 em eventos**. Números ficam com o chefe.

| # | Fatia | Migração | Critério verificável | Testes |
|---|---|---|---|---|
| F1 | Teto configurável (item a), **feita neste ramo** | nenhuma | `[limites] contas_pessoais_por_provedor` e `contas_time_por_provedor`, com padrão igual ao teto do banco (decisão do chefe: o pedido é não ter limite) valem nas três rotas de criação; catálogo só baixa por provedor; configuração fora de 1..teto do banco recusa a partida | config: padrão, limites e recusa; TC10-19 com `contas_pessoais_por_provedor = 10` continua dando `conta.teto_pessoal` na 11ª |
| F2 | Teto do banco em 1000 por provedor, **feita** | núcleo 074: recria `trg_ag_contas_teto_pessoal/time` com 1000 | 1000ª conta pessoal passa, 1001ª recusada, outro provedor livre; padrão de `[limites]` acompanha (1000); `posicao` da fila fica 1..200 (é lista de contingência escolhida à mão, não quantidade de contas) | `migracao_cadernos.rs` (objetos da 074; banco anterior sobe e aceita 1000) |
| F3 | Concessões no esquema, **feita** | núcleo 075: `agentes_contas_concessoes`, `agentes_contas_tetos_pessoa`, ramo da concessão em `agentes_contas_permissao`, `agentes_contas_mantenedores` sem herdar conta pessoal pelo alcance; `agentes_contas_acessos` (time) fica como está | gatilhos recusam: concessão por quem não é dono, a si mesmo, a pessoa inativa, de conta do time/`sem_conta`/em remoção; revogação só por dono, quem recebeu, administrador ou sistema, uma vez; quem recebe não vira mantenedor | `migracao_cadernos.rs` (objetos da 075; concessão, revogação, prazo, dono suspenso, conta em remoção, teto por pessoa) |
| F4 | Auditoria, **feita** | eventos 012: recria `agentes_contas_auditoria` com `concessao_criada`, `concessao_revogada`, `concessao_expirada`, `conta_usada_por_concessao`, `teto_pessoa_definido`, `teto_pessoa_atingido` no CHECK | linhas, `id` e sequência preservados; ação nova aceita, inventada recusada; continua append-only; falha de gravação da auditoria só vai para o log (não aborta revogação) | `migracao_cadernos.rs` (objetos da 012; 011 sobe para 012 com dados) |
| F5 | Rotas de concessão (pessoal), **feita** | — | `GET/POST /api/v1/config/agentes/contas/{id}/concessoes` (só o dono concede, com reautenticação `agente_conta.compartilhar`; administrador só vê), `GET /api/v1/config/agentes/concessoes` (recebidas, sem identificação da conta, e dadas), `DELETE /api/v1/config/agentes/concessoes/{id}` (dono, quem recebe ou administrador com aparelho admin; idempotente). Aviso de termos obrigatório na assinatura. **Falha fechada:** enquanto não houver intermediário (F8) ou usuário do SO dedicado (F9), todo tipo responde `422 conta.compartilhamento_indisponivel` (`motivo` `intermediario_pendente` ou `assinatura_sem_isolamento`) e a tentativa fica auditada. Guardas: conta pessoal alheia não entra na escolha automática, não é aceita como conta explícita e `assegurar_perfil_chave_api_no_no` recusa antes de falar com o nó de quem não mantém a conta | `n2d_c1_agentes_contas.rs` (`f5_concessoes_rotas_isolamento_e_revogacao`) |
| F6 | Revogação viva, **feita** | — | revogar pela rota para o turno e fecha a sessão no nó (`sessao.parar` + `sessao.fechar`, 5 s por comando, sob a trava da sessão), cancela esperas por limite e revoga as credenciais de ferramenta da sessão; a resposta traz `sessoes_encerradas`. A varredura do agendador de esperas vence concessões de prazo passado (`prazo`, `sistema`, auditada `concessao_expirada`) e derruba as sessões das revogadas pelo banco (dono ou quem recebe suspenso/rebaixado, conta em remoção) em até 30 s. A sessão é achada por `conta_anterior` (o banco já tirou a conta da conversa); o aviso na tela é o próprio fechamento da sessão | `n2d_c1_agentes_contas.rs` (`f6_revogar_encerra_a_sessao_em_curso`, nó simulado) |
| F7 | Consumo por pessoa e teto por pessoa, **feita** | (tabela na 075) | `PUT /api/v1/config/agentes/contas/{id}/tetos-pessoa` (`pessoa`, `teto_turnos_dia`, `teto_custo_micros_dia`; os dois nulos tiram o teto; dono na pessoal, administrador com aparelho admin na do time; auditado `teto_pessoa_definido`) e `GET.../contas/{id}/consumo-pessoas?dia=` (dono ou administrador; turnos, custo e tokens do dia UTC por pessoa, com o teto). Abrir sessão e enviar turno numa conta em que a pessoa passou do teto do dia: `429 conta.teto_pessoa_atingido`, auditado `teto_pessoa_atingido`; as outras pessoas da conta seguem. O custo soma as moedas registradas da conta (uma conta tem uma moeda na prática) | `n2d_c1_agentes_contas.rs` (`f7_teto_e_consumo_por_pessoa`) |
| F8 | Intermediário do servidor para `chave_api` (D), **escrita em `feat/nucleo-contas-repasse-f8-20261210`** (2.9) | núcleo 087 | chave do cofre nunca escrita em nó de quem não é dono; agente de B não acha a chave em nenhum arquivo do usuário dele | teste com fornecedor falso TLS + eco + fluxo SSE + revogação |
| F9 | Usuário dedicado por concessão para assinatura (C) | (vínculo na F3) | perfil de concessão só em usuário `ag-c-*`; usuário principal de B sem o arquivo; remoção apaga perfil e usuário | motor (Linux primeiro; Windows/macOS depois) |

Ordem: F1 (feita) → F2 → F3+F4 → F5 → F6 → F7 → F8 → F9. Compartilhar **chave de API** pode ser
liberado após F8; **assinatura** só após F9 (até lá a rota recusa `login_assinatura` com
`conta.compartilhamento_indisponivel`).

---

## 5. Perguntas abertas para o Leo (com recomendação e padrão)

1. **Assinatura compartilhada com o risco dito (C) ou só chave de API (D)?** Recomendo C com o aviso
 duplo (extração + termos) e confirmação do dono. Padrão se não responder: liberar só chave de API
 primeiro (F8) e assinatura depois de F9.
2. **Conta compartilhada comigo entra na escolha automática?** Recomendo não, só se a pessoa a puser
 como padrão ou na fila. Padrão: não.
3. **Administrador pode revogar concessão de conta pessoal alheia?** Recomendo sim, só revogar (nunca
 conceder), com auditoria. Padrão: sim.
4. **Prazo padrão de concessão?** Recomendo sem prazo, com opção 1 dia / 7 dias / 30 dias. Padrão: sem
 prazo.
5. ~~Valor padrão do teto de contas~~ **Decidido pelo chefe:** o padrão de `[limites]` é o
 próprio teto do banco; a F2 sobe o teto do banco para 1000 pessoais e 1000 do time por provedor.
6. **Conta do time de assinatura migra de "perfil no nó do membro" para usuário dedicado (C)?**
 Recomendo sim, na F9. Padrão: sim, sem mudar nada antes.

---

## 6. Junção (para o chefe conferir)

- **Números.** Sobre a main 295302e4 (que já tem 067–069 da distribuição), este ramo leva o
 núcleo de 069 a 074 e 075; a F8 fica com a 087 (082 é da extensão do Chrome e 084–086 são do cofre). O executor só aplica `versao > user_version`:
 banco que já subiu para 075 **pula** qualquer 061–066 ou 070–073 que pouse depois. Na junção com
 o ramo de reservas (061) e com as rotas faltantes (070–073), a ordem da lista e os números têm de
 ficar crescentes **antes** de qualquer banco real subir para 074.
- **A 075 e a 061 não se tocam**: a 075 não cria nem altera `equipe_aplicacoes`,
 `funcionarios_reserva` nem `conversas_troca_limite` (teste
 `migracao_075_cria_as_concessoes_e_so_troca_duas_visoes`). O texto da visão
 `agentes_contas_alcance` não muda; o que muda é o que ela devolve.
- **Comportamento a conferir com a 061:** `reserva_modelos::conta_da_pessoa` lê
 `agentes_contas_alcance` e passa a ver também as contas **compartilhadas com a pessoa**. Os modelos
 delas entram na lista do que a pessoa "tem". Pela decisão de padrão (pergunta 2), conta
 compartilhada só deve ser usada automaticamente se a pessoa a puser como padrão ou na fila. Na
 junção, `conta_da_pessoa` deve filtrar `c.escopo_conta != 'pessoal' OR c.dono_pessoa = ?1` (ou
 aceitar a compartilhada só se estiver no padrão ou na fila da pessoa).
- **Contagens fixas em teste** que as duas frentes mudam: em `unidade_e_seguranca.rs`, as duas
 de tabelas do núcleo (este ramo: +2 → 203 sobre a main 201; reservas: +3) e a de gatilhos (+9 →
 343 sobre 334, conferidas em `sqlite3` sobre as migrações reais), a última da lista e a ordem por
 posição em `migracao_cadernos.rs` (as duas frentes já usam a conferência por posição), as
 sentinelas (uma por migração, na ordem) e `VERSAO_ESQUEMA_NUCLEO`.
- **Eventos:** a F4 usa o 012, ainda o próximo livre na main 295302e4 (a distribuição não somou
 migração de eventos).
