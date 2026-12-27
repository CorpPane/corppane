# Anfitrião persistente por sessão e hibernação segura

Este documento descreve o funcionamento operacional do subcomando interno `motor anfitriao` e da hibernação segura por ociosidade (contrato v1, revisão 6).

## 1. Por que existe o anfitrião por sessão

Quando `anfitriao_persistente = true` (padrão em `config.toml`), o `motor` não segura mais diretamente os pipes `stdin`/`stdout` do agente ACP. Em vez disso, cada sessão aberta sobe um processo destacado **`motor anfitriao --sessao <id>`** (mesmo binário `motor`, em sessão Unix própria via `setsid`), que passa a deter o processo filho do agente.

Com isso:
- **Religar ou atualizar o daemon `motor`** (`systemctl --user restart motor.service`, com `KillMode=process`) **não interrompe turnos em andamento**, nem com o agente falando sem parar: a saída é marcada (`Motor::sair`) antes de qualquer tarefa acabar, e a conexão que cai daí em diante é a leitura do soquete terminando com o processo, não a queda do agente. O ator da sessão para sem encerrar nada.
- Durante a janela sem `motor`, o anfitrião continua recebendo `session/update`, pedidos `session/request_permission` e o fim do `session/prompt`, gravando cada evento com `ev_id` monotônico num diário privado `0600` limitado (padrão `64 MiB` de bytes **não confirmados**). Enquanto o `motor` confirma os lotes (`ack`), o contador de bytes não confirmados recua e o arquivo é truncado/compactado dinamicamente — turnos maiores que `64 MiB` concluem sem perda. Eventos críticos de controle (`PromptFim`, `AgenteFechou`, `Permissao`, `InteracaoRespondida`) nunca são bloqueados pelo teto.
- Ao voltar, o `motor` lê o descritor `0600`, valida UID (`SO_PEERCRED`), segredo de 256 bits e identidade imutável de posse (`sessao`, `agente`, `pasta`, `perfil`, `host_ns`), recebe o snapshot em cache (`initialize`, `session/*`, `modes`, `configOptions`) **sem repetir `initialize` nem `session/new|resume|load`**, reconcilia eventual divergência de modo (`session/set_mode`), encerra com aviso caso o anfitrião segure um turno que o `redb` não conhece, drena o diário em ordem causal e confirma (`ack`) somente após a durabilidade no `redb`.
- **Relação com `M-58`, `M-37` e `P-22` na sobrevivência com anfitrião vivo:** quando o anfitrião sobrevive à religada do `motor`, o processo do agente nunca caiu — portanto **não** há `session/resume`/`session/load`, não há reprodução de histórico (`M-37`), não há refixação de modelo/esforço nem reversão do modo `"permitir sempre"` (`P-22`). Esses comportamentos seguem integrais na volta de hibernação (`ADR-002`) e no fallback clássico `M-58` (quando o próprio anfitrião morreu ou `anfitriao_persistente = false`).
- **`M-74` atravessa a religada:** o que foi negado no turno (por pessoa, por prazo ou pelo teto de pedidos) é refeito na adoção pelos pedidos gravados, e uma chamada negada antes da religada que avance depois dela continua a cancelar o turno. O cancelamento em andamento também atravessa: a adoção repete o `session/cancel` e o prazo, e o agente que o ignora tem a árvore encerrada.
- **Disco cheio:** enquanto alguma gravação da sessão não entrou, nenhum ACK sai (ele é cumulativo e confirmaria o que falhou junto). O anfitrião mantém no diário o que não foi confirmado: com o espaço de volta, o motor regrava o estado inteiro (eventos de estado retidos inclusive) e então confirma; derrubado no meio, ele recupera o fim do turno na adoção. Vale também para o lote que a reabertura do armazenamento pode ter descartado (`geracao_perdida_em`): a geração dele não vira durável. O `ultimo_ev_host` vai na mesma transação do efeito do evento; quem grava mais de uma vez ao tratar um evento segura o número anterior até a gravação que importa (o `PromptFim` só conta como tratado na gravação do `turno.fim`), e uma queda no meio repete o evento em vez de perdê-lo ou de reenviar o pedido.
- **Encerramento de órfãos sem controlador:** se o `motor` ficar ausente além de `prazo_orfao_anfitriao_s` (padrão `600 s`) sem turno em andamento e sem permissão pendente (ex.: `systemctl --user stop motor.service`, desinstalação ou `IncompativelVivo`), o anfitrião encerra a si mesmo e ao agente filho e remove descritor, soquete e diário. O prazo também vale para um turno travado pelo teto do diário (agente parado na escrita da própria saída, sem ninguém para esvaziar o diário), e um agente que saiu com a leitura parada não fica zumbi (o processo é conferido a cada intervalo e o fim vai para o diário). O fim do `stderr` do agente não prende o laço do anfitrião: os prazos seguem valendo com o agente morto.
- **Fallback `M-58`:** se o próprio anfitrião morreu (ou se `anfitriao_persistente = false` e não há anfitrião vivo da sessão), o comportamento clássico `M-58` continua intacto (`sessao.interrompida_por_reinicio`, fila parada por queda e retomada nativa). A fila parada por queda (`fila.parada_por: "queda"`) volta a andar com o `sessao.enviar` seguinte ou com `fila.soltar` (regra P-2 do contrato). Se ainda houver anfitrião vivo que este motor não adota (versão incompatível, descritor ilegível ou modo anfitrião desligado), falha fechado: processo, descritor, soquete, diário e pastas da sessão ficam como estão (inclusive ao fechar a sessão e na saída do motor), a sessão volta em `erro` e nenhum agente novo sobe por cima. A fila fica parada com `fila.parada_por: "anfitriao_vivo"`, avisada por `fila.mudou` na partida do motor: mensagem nova não a solta, só `fila.soltar` ou `fila.promover`, e toda subida segue falhando fechada enquanto o anfitrião antigo viver.
- **Prazo do início do turno:** o motor espera até `20 s` o anfitrião confirmar que recebeu o `session/prompt` de um turno novo (eram `5 s`; com a máquina carregada o prazo estourava e o motor derrubava um agente são, parando a fila). Não há segunda tentativa: no prazo estourado o anfitrião pode ter recebido o pedido, e repetir rodaria o trabalho duas vezes. Passado o prazo, vale a queda (`agente.morreu`, fila parada por queda): o motor encerra o agente e o anfitrião antes de devolver o erro. O erro é passageiro (`pode_repetir`) e não fica preso à chave de idempotência: quem mandou repete o mesmo `sessao.enviar` com a mesma chave, a fila volta a andar e o pedido roda uma vez só. O pedido que saiu da fila e não começou volta para a frente dela e roda, uma vez, quando a mensagem seguinte desfaz a parada.

## 2. Arquivos e segurança (`M-43`, `M-66`, `M-69`)

- **Descritor (`0600`):** `$XDG_DATA_HOME/motor/anfitrioes/<sessao>.json` — contém `versao`, `host_ns`, `segredo_b64` (capacidade local do soquete), `soquete`, `pid_anfitriao`, `pid_agente` e `dono` (`sessao`, `agente`, `pasta`, `perfil`). **Nunca carrega chave de API nem segredo de provedor.**
- **Diário (`0600`):** `$XDG_DATA_HOME/motor/anfitrioes/<sessao>.diario.jsonl` — truncado a zero assim que não há eventos pendentes de `ack` (inclusive durante turnos ativos) e compactado atomicamente quando o arquivo ultrapassa o teto com lixo confirmado.
- **Soquete Unix (`0600`):** `$XDG_RUNTIME_DIR/motor/h/<sha256_16>.sock` — pasta `0700`, nome curto para caber no limite `sun_path`, controlador único exclusivo e verificação de `SO_PEERCRED` do mesmo UID. Se ainda houver anfitrião vivo ou descritor incompatível para a sessão, `acordar` falha fechado sem sobrescrever o soquete nem subir concorrente.
- **Bootstrap sem disco:** o ambiente filtrado do agente (incluindo eventual chave de API) vai uma única vez pelo `stdin` em memória do anfitrião e é zerado imediatamente após o `spawn` do agente.

## 3. Hibernação segura e `sessao.presenca`

Uma sessão só hiberna quando **todas** as condições abaixo valem ao mesmo tempo:
1. Processo vivo (`ag.is_some()`), estado `livre`, último turno fechado e confirmado (`turno == None`, `!interrompida`) e zero eventos pendentes de ACK no anfitrião.
2. Zero permissões (`permissao.pedida`) e zero perguntas (`pergunta.pedida`) pendentes.
3. Sem trabalho em 2º plano ativo (`sessao.segundo_plano`).
4. Fila vazia ou explicitamente parada (`fila_parada == true`, por qualquer motivo de `fila.parada_por`).
5. Sem retenção de disco cheio, cancelamento armado ou modo incerto.
6. Nenhum observador ativo (`sessao.presenca` com `observando: true` vencido ou encerrado).
7. Agente suporta retomada nativa (`session/resume` ou `session/load`).

Consultas de leitura (`sessao.listar`, `sessao.historico`, `fila.listar`, `no.estado`) nunca acordam uma sessão hibernada. Quando chega novo trabalho (`sessao.enviar`, `fila.soltar` ou `sessao.presenca { observando: true, acordar: true }`), o motor sobe um novo anfitrião, reabre a sessão no modo/modelo/esforço gravados e limpa `hibernada_em`.

## 4. Opções em `config.toml`

```toml
# Padrão: true (false usa o modo filho direto legado)
anfitriao_persistente = true

# Teto de bytes não confirmados no diário por sessão (padrão 64 MiB; faixa 1 MiB..=256 MiB)
teto_diario_anfitriao_bytes = 67108864

# Prazo para anfitrião ocioso sem controlador encerrar sozinho (padrão 600 s; faixa 1 s..=86400 s)
prazo_orfao_anfitriao_s = 600

# Lease padrão de presença de visualização (padrão 30 s; teto 120 s)
prazo_presenca_s = 30

# Opcional: prazo mais curto para hibernar quando ninguém está olhando
# (se ausente, vale `dormir_apos_s`, padrão 1800 s)
hibernar_sem_observador_apos_s = 300
```

## 5. Testes

- `cargo test --test anfitriao` roda os cenários do anfitrião no padrão de produção (`anfitriao_persistente = true`), inclusive disco cheio com a `falha-disco` (`t10`, `t11`), anfitrião travado pelo diário cheio (`t12`), anfitrião vivo incompatível (`t13`), agente morto sem motor, com o diário cheio (`t14`) e folgado (`t16`), religada graciosa no meio de um turno que fala sem parar (`t15`) e o `M-74` através da religada (`t17`, chamada negada que avança; `t18`, cancelamento que o agente ignora).
- As demais suítes (`aceite`, `lacunas_58a`, `agentes_lote2`…) rodam no modo direto por padrão. Com `MOTOR_TESTE_ANFITRIAO=1`, a bancada as roda no modo anfitrião. Diferença esperada por desenho: o turno sobrevive à religada e não há `session/resume` nem reversão do "permitir sempre" (`M-58`, `M-37`, `P-22`, seção 1).

## 6. Latência medida (01/12/2026)

`cargo test --test medir_latencia -- --ignored --nocapture` (com `MOTOR_TESTE_ANFITRIAO=1` para o modo anfitrião), binário de depuração, VPS com load 6 a 18, três voltas alternadas com a main `1f6fea1`. Faixa das três voltas, p50 / p95 em ms:

| | main (direto) | entrega, direto | entrega, anfitrião |
|---|---|---|---|
| `sessao.enviar` na fila | 57–60 / 93–128 | 57–58 / 92–96 | 57–58 / 92–125 |
| `sessao.enviar` que abre turno | 80–86 / 92–159 | 79–81 / 92–103 | 75–82 / 93–96 |
| `fila.listar` (só lê) | 45 / 48–64 | 44–45 / 48–53 | 44–45 / 47–53 |
| pedaço, agente → evento do motor | 1–3 / 7–17 | 2–4 / 12–692 | 2–5 / 8–59 |

O anfitrião não muda o tempo dos comandos (eles não passam por ele) e acrescenta de 0 a 2 ms no p50 de um pedaço; os picos de p95 são da máquina (aparecem também no modo direto). Boa parte dos 57 ms é da rede, igual na main: a conexão motor–servidor não liga `TCP_NODELAY`. Com ele ligado só no motor, numa cópia de medição, o `fila.listar` caiu de 45 para 12 ms de p50 (fica para uma mudança à parte). Memória do anfitrião, depuração: RSS 14,4–14,7 MiB, PSS 6,8–7,0 MiB por sessão (a do binário de produção não foi medida).

## 7. Sinalização neutra `trabalho_ativo` (`EP12-06(b)`)

Para provedores cujo trabalho continua após o `PromptFim` do RPC (comandos em segundo plano, janela de sossego, turnos espontâneos ou comandos promovidos após `prazo_comando_turno_s`), o protocolo anfitrião ↔ controlador inclui o comando neutro:

```json
{"tipo": "trabalho_ativo", "ativo": true, "turno_id": "t-..."}
```

- O anfitrião mantém `trabalho_ativo: Option<{ turno_id?: string }>` em memória e o devolve em `SnapshotAnfitriao`.
- Enquanto `trabalho_ativo.is_some()` e o diário não atingiu `teto_diario`, `parado_sem_controlador()` devolve `false` e não arma `prazo_orfao` durante a religada do `motor`.
- O `ack` de `PromptFim` continua imediato logo após gravar a transição no `redb`, sem reter o diário.
- Na religada do `motor`, `construir_adotado()` cobre os 3 estados válidos (`d.turno == Some(tid)` com `trabalho_ativo == Some(tid)`, queda pré-`ack(PromptFim)` com `turno_ativo == Some(tid)` + `resultado_ev_id.is_some()`, e `d.turno == None` com comandos promovidos e `trabalho_ativo == Some(turno_id: None)`). Para provedores `acp_v1`, `trabalho_ativo` permanece ausente (`None`).
