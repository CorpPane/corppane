# Fatia R: reserva na queda por erro de conta ou cobrança (legado 957)

Pedido: chefe, (08/12/2026). Este documento só desenha; nada de código neste ramo.
Base: `main` em 2dd574c. Referências de linha são de 2dd574c, salvo onde dito. Os ramos
`feat/nucleo-modelos-reserva-20261207` (@ 83f73f3) e `feat/nucleo-contas-compartilhadas-20261208`
foram lidos com `git show`, sem tomá-los por base.

## 1. O caso do legado

`teste/resiliencia-orquestracao.test.ts:957`: a mãe para com o erro de assinatura do Claude
("can't use your Claude subscription … payment is past due … claude.ai/settings/billing"), gravado
como limite `{tipo:'conta'}`. Ela tem um sub chat vivo.

1. **Primeira passada:** havendo reserva (`temReserva`), a retomada manda "continue" **uma vez, na
 mesma sessão**. A plataforma que hospedava o sistema anterior, ao receber, já punha a sessão noutra conta saudável. Não abre conversa
 nova.
2. **Segunda passada:** a mesma sessão voltou a cair pelo mesmo bloqueio depois do cooldown. Então
 passa o bastão (`continuarMae`) **sem cancelar filhos**: o sub chat segue ativo e com `mae_id` na
 sucessora.

De onde isso vem no legado (só leitura):

- `lib/retomada.ts:395-408`. Com `lim.tipo === 'conta'`, se o limite voltou, ou se está na faixa,
 sem tentativa anterior e `temReserva`, retoma (`motivo 'limite'`). Senão, se é assinatura Claude
 (`RE_ASSINATURA_CLAUDE`, `lib/continuacao-mae.ts:64`), sem `volta` e com delegados vivos, faz
 `acao = 'bastao'`.
- `lib/retomada.ts:390-394`. Com `tipo 'erro'` de conta, só é transitório se houver reserva e
 nenhuma tentativa: `erroEhTransitorio(texto, temOutraConta)`, em `lib/retomada.ts:132-138`.
- `temReserva` é `criarSaidaDaConversa` (`lib/reserva.ts:61-88`, ligado em `servidor.ts:268-288`).
 Ele responde sim em três situações:
 - a pessoa tem a capacidade de reserva;
 - a lista de reserva da conversa tem outro **modelo**;
 - ou, quando a lista só tem a marca "girar contas", o servidor de agentes mostra **outra conta do
 mesmo agente** que não está parada (`opcoesDe(...).contas`).

 A resposta fica guardada por 20 min.

## 2. Como o núcleo classifica hoje (2dd574c)

Na queda, o erro chega à retomada como `EventoMotorRetomada::TurnoFalhou`.

| Passo | Onde | O que faz |
|---|---|---|
| Erro de conta no evento | `nucleo-redesenho/src/retomada.rs:463`, `erro_de_conta` (`:37`). A lista inclui `"billing"` (`:57`), `"credit balance"`, `"quota"`, `"401"`, `"rate limit"` | Marca `eh_conta` |
| Grava o limite | `retomada.rs:486`. Grava o **texto cru**, cortado em 300, em `conversas.limite` | Não grava `{"tipo":"erro"}` |
| Leitura do limite | `equipe/src/bastao.rs:185` (`ler_limite_bruto`). Texto que não é JSON vira `tipo: "conta"` (`:213`) | — |
| Passo da retomada | `retomada.rs:682`. Limite não vazio e não explícito (`tipo` fora de `erro`/`credito`/`interrompido`) dá `ignoradas += 1; continue` | **A mãe fica parada** |
| Bastão por erro definitivo | `retomada.rs:688` → `limite_eh_definitivo` (`bastao.rs:240`). Só vale para `credito`, ou `erro` com `definitivo`/permanente/conta | Nunca é alcançado com `tipo conta` |
| Erro de conta pela RAM | `retomada.rs:729`. `erro_de_conta(erro_ev \|\| ultima_resposta)` dá `ignoradas` | Mesmo destino |
| Falha ao reenviar | `retomada.rs:928`. Erro de conta no envio também grava o texto cru | Mesmo destino |
| Delegados | `retomada.rs:1194`. Mesma regra: `tipo conta` não retoma | — |

O texto do contém "billing" e cai em `erro_de_conta`. Fica `tipo conta` e a mãe fica parada
para sempre. Não há reserva nem bastão. O escopo é tratado à parte em 4d7c807
(`escopo_solto_pela_conversa`): erro só de conta segura o escopo até a retomada esgotar, e com isso
o escopo também fica preso.

O servidor também não ajuda nessa queda:

- **A troca de conta só acontece no evento `limite` do nó.** O caminho é
 `servico/src/agentes_limites.rs:122` `processar_evento_limite` → `:1140`
 `aplicar_failover_ou_espera`. Ela não reage a erro de turno, e nenhum texto de cobrança vira
 `limite` (não há "past due" em `crates/servico/src`).
- **O envio da retomada vai direto ao nó.** `servico/src/nucleo_despachante.rs:231-263`
 (`enviar_retomada` → `enviar_texto`) não passa por `tentar_retornar_a_primaria_antes_de_enviar`
 (`agentes_limites.rs:2617`, só chamada em `api.rs:2093`). O "mandar 1x e a plataforma pré-troca de
 conta" do legado **não tem equivalente**: um "continue" na mesma sessão cairia na mesma conta
 bloqueada.

## 3. O que é "tentar a reserva 1x na mesma sessão e, persistindo, passar o bastão sem cancelar filhos"

**Definição para o núcleo.** Vale para conversa com item entregue, parada por erro de conta ou
cobrança (o texto cru `tipo conta` acima, ou `{"tipo":"erro"}` com `erro_de_conta_chat`), que não foi
vista nem tocada pela pessoa depois da parada (mesmas guardas de hoje):

1. **Tentativa de reserva (uma vez por item).**
 - **Condição:** não há `retomadas` do item com `tentativas > 0`, e há saída (§4).
 - **Troca:** a retomada pede ao servidor que troque a sessão para a saída: outra conta do mesmo
 agente pela fila, ou outro modelo da lista de reserva servido por conta da pessoa. Só **depois**
 manda o "continue" na **mesma sessão**. A troca e o envio são um passo só no servidor, sob a
 `trava_sessao`, para o envio não sair na conta bloqueada.
 - **Registro:** `retomadas` com `motivo = 'reserva'`, `tentativas = 1`.
 - **Trava de reenvio:** a conta que falhou fica fora da escolha nesta parada
 (`marcar_e_listar_tentadas_parada`, `agentes_limites.rs:1199`).
2. **Persistiu.**
 - **Condição:** a mesma sessão volta a parar pelo mesmo tipo de erro
 (`mesmo_motivo_bastao`, `bastao.rs` em 4d7c807) depois de `COOLDOWN_RETOMADA_MS`, ou não havia
 saída.
 - **Com delegados vivos ou retornos pendentes:** `talvez_passar_bastao` →
 `continuar_mae_quebrada` (`equipe/src/empresa.rs:3674`). Ela já migra vínculos e não para,
 cancela nem reabre nenhum delegado (comentário em `:3673`). O teto de 3 por 24 h e o bloqueio
 "sucessora caiu pelo mesmo erro" (4d7c807) continuam valendo: a sucessora que nascer na mesma
 conta bloqueada não abre outra, fica esgotada e avisa.
 - **Sem delegados:** fica para a pessoa, como hoje (aviso "Parou ou erro").
3. **Sem saída na primeira passada.** Pula direto ao passo 2. É o ramo `RE_ASSINATURA_CLAUDE` do
 legado, generalizado para qualquer erro de conta ou cobrança sem `volta`.

**O que muda na classificação:**

- **Tipo do limite:** `retomada.rs:486`/`:928` passam a gravar `{"tipo":"conta", "texto":…,
 "definitivo":…}` (JSON, com classificação no texto inteiro, como `limite_de_erro`) em vez do texto
 cru. Assim a retomada distingue "conta com volta" (rate limit, espera o limite) de "conta sem volta"
 (cobrança, chave, login). Texto cru antigo continua lido como `tipo conta` sem `definitivo`
 (compatível).
- **Passo da retomada:** `retomada.rs:682` deixa passar `tipo conta` **sem volta** para o passo 1/2
 acima. `tipo conta` com `volta` (rate limit) segue ignorado: quem cuida é o failover por `limite`
 do servidor.
- **Fora do escopo:** "Resource not found" segue passageiro (decisão R2; diferença escrita no teste
 em e6e621c).

**Por que a tentativa não abre conversa nova.** A mesma sessão mantém o contexto inteiro. O bastão
só vem se a troca não resolver.

## 4. Onde encosta nas duas frentes, e qual escolha de conta usar

### 4.1 Reserva de modelos (`feat/nucleo-modelos-reserva-20261207` @ 83f73f3)

- **Migração:** `crates/fundacao/migracoes/nucleo/061-equipe-reservas-modelo.sql` (reservas por
 funcionário e perfil).
- **`servico/src/reserva_modelos.rs`:**
 - `conta_da_pessoa(pool, pessoa, no)`, nas linhas 64-108, devolve **o que a pessoa tem ao
 alcance**: provedores e modelos/esforços medidos, por `agentes_contas_alcance` ⋈ `agentes_contas`
 ⋈ `agentes_contas_perfis`, fora `ciclo = 'removendo'`. Filtra a lista de reserva. **Não escolhe
 conta.**
 - `gravar_reserva_da_abertura` e `atualizar_reserva_da_sessao` gravam `sessao.reserva`.
 - `ao_aplicar_troca` (M2) registra `troca-modelo` e avisa a conversa quando o failover aplica a
 troca. Está ligada em `agentes_limites.rs` ao lado de `executar_troca_perfil_failover` e
 `executar_troca_modelo_mesma_conta` (diff do ramo).
- **Escolha da conta:** quem escolhe a conta continua sendo `aplicar_failover_ou_espera`.
 - **Passo 1:** a fila, `listar_contas_fila_livres` (`agentes_limites.rs:1415`), que também lê
 `agentes_contas_alcance`.
 - **Passo 2:** até 6 itens de `sessao.reserva`, **só do mesmo agente** (`:1268`).

### 4.2 Contas compartilhadas (`feat/nucleo-contas-compartilhadas-20261208`)

- **Migrações:** 074 (tetos) e 075 (concessões pessoa→pessoa). Os gatilhos da 075 fazem a visão
 `agentes_contas_alcance` (M050:891) devolver também a conta concedida. A visão não muda de forma.
- **O que diz o doc do ramo:** `docs/contas-compartilhadas.md` §1.2 e §1.4 diz que **tudo lê esta
 visão**: abertura, padrão, fila, validação e o filtro da reserva de modelos. Conta compartilhada
 entra no rodízio "sem código novo de rodízio".

### 4.3 Recomendação: a mesma escolha, nenhuma outra

A reserva da queda deve usar **a mesma escolha de conta do failover por limite**, e não uma nova.

- **Uma regra só de "quem pode usar o quê".** Tudo passa por `agentes_contas_alcance`. Uma
 escolha própria da queda teria de reimplementar alcance, fila, `ciclo`, cota e restrições, e
 divergiria na hora em que a 075 entrar.
- **O que já se ganha.** A fila (`entra = 1`, posição), o `ja_tentadas` da parada, a trava de sessão
 e o registro/aviso M2 (`ao_aplicar_troca`) já existem ali.
- **Como fica.** No servidor, uma entrada nova
 `aplicar_reserva_por_erro_de_conta(srv, sessao, conta_atual, motivo)` que chama o mesmo núcleo de
 `aplicar_failover_ou_espera`, com estas diferenças:
 - não cria espera de limite (erro de cobrança não tem `volta`);
 - marca a conta atual como tentada e indisponível para o grupo. O `estado_grupo = 'credito_aparte'`
 de `agentes_cotas_estado` (M050:380) já tira a conta da fila sem migração;
 - devolve "trocou/não trocou" em vez de criar espera.
- **"Tem saída?" (o `temReserva`).** É a mesma consulta sem aplicar:
 `listar_contas_fila_livres(...)` não vazia **ou** algum item de `sessao.reserva` do mesmo agente
 servido por `conta_da_pessoa`. `listar_contas_fila_livres` já trata `credito_aparte` como grupo não livre (`agentes_limites.rs:1489-1497`). Assim o "sim" da pergunta e a troca de fato nunca discordam.
- **Outro agente na reserva.** Item de reserva de outro agente continua fora (`:1268`). Isso é a
 troca de agente do item 4 do (precisa de o motor emitir `troca`). Não entra nesta fatia: aqui
 a saída é sempre outra conta ou outro modelo do **mesmo** agente.

## 5. Fatias

| Fatia | O quê | Onde | Depende de |
|---|---|---|---|
| R-res-1 | `tipo conta` em JSON com `definitivo` (cobrança, chave, login sem `volta`); leitura compatível com texto cru; testes de classificação, incluindo o texto do | `equipe/src/bastao.rs`, `nucleo-redesenho/src/retomada.rs:486/:928` | — |
| R-res-2 | Bastão sem reserva: `tipo conta` definitivo com delegados vivos → `talvez_passar_bastao`, sem cancelar filhos. Espelha a segunda passada do 957 | `retomada.rs:682/:688` | R-res-1 |
| R-res-3 | Porta `PortaReservaRetomada { tem_saida, trocar_e_enviar }` na retomada; tentativa única (`retomadas.motivo = 'reserva'`); persistiu → R-res-2. Teste com porta falsa espelhando as duas passadas do 957 | `nucleo-redesenho/src/retomada.rs` | R-res-2 |
| R-res-4 | Implementação da porta no servidor: `aplicar_reserva_por_erro_de_conta` sobre `listar_contas_fila_livres` / reserva da sessão, troca + envio sob `trava_sessao`, conta marcada `credito_aparte`; teste de servico com nó falso | `servico/src/agentes_limites.rs`, `nucleo_despachante.rs` | R-res-3; usa `conta_da_pessoa` se a reserva de modelos já estiver na main (senão, só a fila de contas) |

R-res-1 a R-res-3 não tocam o servidor e podem seguir sem esperar as duas frentes. R-res-4 deve
entrar **depois** de `feat/nucleo-modelos-reserva-20261207`, para chamar o mesmo `conta_da_pessoa` e
o mesmo `ao_aplicar_troca` em vez de duplicar. A 075 não muda nada aqui (lê a mesma visão).

## 6. Migração

**Nenhuma necessária** nas fatias acima:

- `retomadas.motivo` é texto livre (`046-esquema-nucleo.sql:506`);
- `conversas.limite` é texto;
- `agentes_cotas_estado.estado_grupo` já aceita `credito_aparte`.

Se se quiser um estado próprio "assinatura bloqueada" visível na tela, distinto de `credito_aparte`,
é preciso mudar o `CHECK` de `estado_grupo` (M050:380). Aí peço número: a próxima livre informada
é **082**.

## 7. Fora desta fatia

- **Troca para outro agente** (motor emitir `troca`; failover entre agentes; braço
 `Some("troca")` em `servico/src/agentes_contas.rs:3418-3436` → `registrar_troca_de_modelo`). Isso
 é o item 4 do.
- **Tela do aviso de esgotada**.
