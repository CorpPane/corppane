# Contrato motor ↔ servidor: versão 1

**Versão do contrato:** 1, revisão 11 · **Estado:** proposta para revisão. Implementada contra o servidor falso, o agente falso e, na terceira entrega, o adaptador público do Claude, com as respostas de `002-respostas-entrega-1.md`, `004-respostas-entrega-2.md` e `006-respostas-entrega-3.md` aplicadas · **Base:** ESPEC-MOTOR.md v1.0 (25/11/2026)

Este documento fecha o que a especificação deixou pra quem implementa no fio entre o motor (o nó) e o servidor. O esquema legível por máquina é [`contrato.schema.json`](contrato.schema.json) (JSON Schema 2020-12). Se os dois discordarem, vale o esquema, e a discordância é um defeito a corrigir. Os testes `tests/contrato_esquema.rs` conferem que esquema, este texto e o código têm as mesmas listas de comandos, eventos e códigos de erro.

Convenções:

- "obrig." = obrigatório. Campo opcional pode faltar; `null` só onde a tabela diz.
- Hora: texto RFC 3339 em UTC com milissegundos (`2026-11-25T21:00:00.000Z`).
- Bytes: base64url sem preenchimento (RFC 4648, seção 5), indicado como `b64url`.
- Identificador (`id`): texto de 1 a 128 caracteres em `[A-Za-z0-9._:-]`.
- **do agente**: campo com conteúdo que veio do agente. Vai cru, sem interpretação, e nunca vale como instrução (M-39). Passa pela máscara de segredos (M-38) e pela sinalização de caracteres (M-73), seção 10.

---

## 1. Transporte e enquadramento (M-3, M-7)

- **Quem abre:** sempre o nó. Ele não escuta em porta nenhuma (M-3).
- **Canal:** WebSocket (RFC 6455) sobre TLS (`wss://`). O endereço vem do pareamento.
- **TLS:** só versão 1.3. A verificação é estrita e não tem opção de desligar (M-67): cadeia até as raízes do sistema e nome do servidor batendo com o certificado. Por cima disso, o servidor prova a identidade do pareamento a cada conexão (seção 3.3). Certificado válido de outro servidor não passa.
- **Enquadramento:** cada mensagem é **um objeto JSON em UTF-8 num quadro de texto** do WebSocket. Um quadro, uma mensagem. Quadro binário é erro (`contrato.mensagem_invalida`) e fecha a conexão.
- **Tamanho máximo:** 16 MiB por mensagem. Passou, a resposta é `contrato.mensagem_grande_demais` (quando dá pra casar com um `id`) e a mensagem é descartada.
- **Vida do canal:** cada lado manda `ping` do próprio WebSocket a cada 30 segundos e o outro responde `pong`. **Qualquer quadro recebido vale como sinal de vida**, não só o `pong`: quem manda evento, confirmação ou resposta tem o canal de pé. O servidor fecha a conexão do nó que passou um intervalo inteiro sem mandar nenhum quadro depois de um `ping`. O nó considera o canal caído e reconecta (seção 3.6) depois de 60 segundos sem nenhum quadro do servidor. Quem julga só julga se ele próprio esteve em dia: batida perdida não sai em rajada (a seguinte vem um intervalo inteiro adiante), o que já chegou é lido antes de decidir, e se a batida do `ping` saiu com 3 segundos ou mais de atraso (o processo ficou parado) o silêncio do outro lado ganha mais um intervalo, uma vez só.
- **Campos desconhecidos** são ignorados por quem recebe. É o que permite revisão compatível (seção 11).
- **Números inteiros** vão até 2^53−1, pra caber em qualquer leitor de JSON.

### 1.1 Troca de versão (M-7)

A versão do contrato é um inteiro. Dentro de uma versão só entram mudanças compatíveis (revisões). Mudança incompatível cria versão nova.

O aperto de mão (`ola_no`, `ola_servidor`, `prova`, `aceito`, `recusado`, `incompativel`) e o formato de `resposta` com erro são **iguais em todas as versões**. Neles o campo `v` vale `0`. Assim, dois lados de versões diferentes sempre conseguem dizer um ao outro por que não se entendem.

1. O nó manda em `ola_no` a lista `versoes` que fala (hoje `[1]`).
2. O servidor escolhe a maior versão em comum e devolve em `ola_servidor.versao`. Sem versão em comum, devolve `versao: null` e a própria lista em `versoes`.
3. Se `versao` for `null`, ou uma versão que o nó não fala, o nó:
 - manda `incompativel` com as versões dele e o erro `contrato.versao_incompativel`;
 - **fica conectado e recusa todo comando** com `resposta` de erro `contrato.versao_incompativel`, frase incluída;
 - não manda eventos. Eles continuam gravados em disco, sujeitos a M-72;
 - **não derruba nenhuma sessão.** Turnos em andamento seguem;
 - mostra o estado "versão incompatível" na máquina (`motor estado`, em entrega futura) e tenta de novo na próxima reconexão.

---

## 2. Mensagens

Toda mensagem tem `v` (versão do contrato, ou `0` no aperto de mão) e `tipo`.

| `tipo` | Sentido | Para quê |
|---|---|---|
| `ola_no` | nó → servidor | abre o aperto de mão (seção 3.3) |
| `ola_servidor` | servidor → nó | escolhe a versão, desafia e prova a identidade do servidor |
| `prova` | nó → servidor | prova a identidade do nó |
| `aceito` | servidor → nó | conexão autenticada; diz o último evento que o servidor tem |
| `recusado` | servidor → nó | identidade do nó recusada (assinada; seção 3.5) |
| `incompativel` | nó → servidor | sem versão em comum (seção 1.1) |
| `renovar` | nó → servidor | pede renovação da credencial de conexão |
| `desafio` | servidor → nó | desafio novo para a renovação |
| `comando` | servidor → nó | pede uma ação (seção 4) |
| `recebido` | nó → servidor | o comando está gravado em disco (M-17) |
| `resposta` | nó → servidor | resultado ou erro de um comando (M-16) |
| `evento` | nó → servidor | algo aconteceu (seção 5) |
| `confirmacao` | servidor → nó | o servidor gravou os eventos até `ate_seq` (M-31) |
| `pedido` | nó → servidor | o nó pede algo ao servidor: credencial de servidor de ferramentas (seção 7), credencial de agente (`credencial_agente.obter`), token de CLI do cofre (`credencial_cli.obter`, Leo), código de login conduzido (`perfil.login_codigo`) (revisão 7) ou item do cofre para `orq-chave` (`chave.resolver`, revisão 11) |
| `retorno` | servidor → nó | resultado de um `pedido` |

Campos de cada tipo: `$defs/msg_*` no esquema.

---

## 3. Pareamento e prova de identidade, vistos do lado do motor (M-1, M-2, M-4, M-5, M-6, M-66, M-67, M-68)

### 3.1 O que o nó tem

- Um par de chaves **Ed25519** gerado na instalação (M-1). A chave privada nunca sai da máquina. Ela fica no cofre do sistema operacional quando houver (Secret Service via D-Bus) ou num arquivo `0600` numa pasta `0700` do usuário dono (M-66). **Regra (P-9):** sem Secret Service, o arquivo é o padrão aceito e o motor sobe normalmente. Enquanto a biblioteca de D-Bus não entra, o motor usa sempre o arquivo; numa máquina que pode ter Secret Service isso é **desvio temporário do M-66**, informado em `no.estado.credenciais`.
- Uma **chave de resumo** de 32 bytes aleatórios (seção 6), guardada do mesmo jeito.
- Depois do pareamento, a **identidade do servidor**: o endereço `wss://` (com o nome do servidor), o identificador `servidor`, a chave pública Ed25519 do servidor e o identificador `no` que o servidor deu a este nó.

### 3.2 Pareamento (M-2)

1. Uma pessoa autenticada no servidor pede um **código de pareamento**. É de uso único, vale **10 minutos** e tem pelo menos 40 bits de entropia, mostrado em grupos legíveis (por exemplo `K7QM-2XRP-9D`).
2. Na máquina, o usuário dono roda `motor parear <endereço> <código>`.
3. O nó abre `wss://<endereço>/pareamento` com TLS estrito e manda `{"tipo":"parear","codigo":…, "chave_publica": b64url, "maquina": nome, "usuario": usuário do sistema, "motor": versão, "versoes": [1]}`.
4. O servidor confere o código e mostra à pessoa o nome da máquina, o usuário e a **impressão da chave do nó** (os 16 primeiros bytes de SHA-256 da chave pública, em hexadecimal, em grupos de 4). O nó mostra a mesma impressão no terminal. A pessoa compara e confirma na tela do servidor.
5. Confirmado, o servidor responde `{"tipo":"pareado","no":id,"servidor":id,"chave_servidor":b64url,"endereco":"wss://…","assinatura":b64url}`. A assinatura é Ed25519 da chave do servidor sobre `"motor-contrato/pareamento\0" || chave_publica_do_no || codigo`. Ela prova que quem respondeu tem a chave que o nó vai guardar.
6. O nó confere a assinatura e só então guarda a identidade do servidor (M-2). Código errado, vencido ou já usado: o servidor responde `{"tipo":"recusado",…}` sem assinatura, e o nó não guarda nada.

O nó pareia com **um** servidor. Parear de novo troca a identidade guardada. Antes disso o nó pede confirmação no terminal.

### 3.3 Aperto de mão a cada conexão (M-4, M-6, M-67)

Os dois lados calculam o **valor exportado da sessão TLS**: 32 bytes do exportador de material de chave do TLS (RFC 5705; no rustls, `export_keying_material`), com o rótulo `EXPORTER-motor-contrato` e contexto vazio. Esse valor amarra as assinaturas àquela conexão TLS: elas não servem em outra conexão nem passam por um intermediário que termine o TLS.

```
nó → ola_no { v:0, versoes:[1], no, motor, nonce: b64url(32 bytes), usuario? }
servidor → ola_servidor { v:0, versao, versoes, servidor, desafio: b64url(32 bytes),
 assinatura: Ed25519_servidor(T("servidor")) }
nó: confere servidor == guardado e a assinatura com a chave guardada.
 Falhou → fecha a conexão, registra conexao.identidade_servidor_invalida, reconecta com espera (M-6, M-67).
nó → prova { v:0, assinatura: Ed25519_no(T("no")) }
servidor → aceito { v:0, validade_s, expira_em, ultimo_seq, epoca }
 ou recusado { v:0, erro, assinatura: Ed25519_servidor(T("recusa")) }
```

`usuario` (opcional, `CM-4` do Caderno 9): o usuário do sistema operacional sob o qual o nó roda. Ele foi fixado no pareamento; se o nó o mandar e ele for diferente do fixado, o servidor responde `recusado` com `conexao.identidade_recusada` depois da prova, registra `conexao.usuario_so_divergente` e avisa o dono no sino. Trocar o usuário exige parear de novo. Sem o campo, nada muda.

Transcrição `T(papel)`, os bytes que se assinam (implementação de referência: `src/identidade.rs`):

```
rótulo do papel "motor-contrato/servidor\0" | "motor-contrato/no\0" | "motor-contrato/recusa\0"
exportado_tls 32 bytes
nonce do nó 32 bytes
desafio do servidor 32 bytes
len16 || no identificador do nó, UTF-8, com 2 bytes de tamanho (big-endian) antes
len16 || servidor identificador do servidor, idem
versao 2 bytes big-endian: servidor = versão escolhida (0 se nenhuma); nó = versão em uso; recusa = 0
len16 || codigo recusa: o código do erro; demais: vazio
```

Comandos só são aceitos depois de `aceito`. Mensagem que não seja do aperto de mão antes disso fecha a conexão. Como a conexão só existe depois de o servidor provar a identidade guardada, todo comando vem do servidor do pareamento (M-6).

### 3.4 Credencial de conexão: validade curta e renovação sem intervenção (M-4, M-5)

A **credencial de conexão** é o estado autenticado da conexão, que o aperto de mão cria. Ela não é um texto que circula nem que se grava. Validade padrão: **600 segundos** (máximo 900), dita em `aceito.validade_s`.

- Aos 2/3 da validade, o nó manda `renovar`. O servidor responde `desafio` com 32 bytes novos. O nó responde `prova` assinando `T("no")` com o desafio novo (o resto da transcrição é igual). O servidor responde `aceito` com a validade nova.
- Venceu sem renovação: o servidor fecha a conexão com o erro `conexao.credencial_vencida`, e o nó reconecta.
- Escopo (M-5): a credencial vale só neste canal e só para este contrato, ou seja, receber comandos e mandar eventos e pedidos. Ela não abre nenhuma interface de pessoa. A chave privada do nó só assina transcrições com os rótulos deste contrato.

### 3.5 Recusa e desparelhamento (M-68)

- `recusado` com `conexao.identidade_recusada` ou `conexao.identidade_revogada` e **assinatura válida** da chave do servidor: o nó **para de tentar reconectar** e fica "desparelhado". Esse estado é gravado em disco e aparece na máquina. Os turnos em andamento terminam, a fila não anda e nenhum turno novo começa. Voltar exige novo pareamento.
- `recusado` sem assinatura válida não desparelha. Pode ser um intermediário tentando derrubar o nó. O nó trata como falha de conexão e reconecta com espera.
- Outros códigos em `recusado` (por exemplo `conexao.desafio_invalido`) também levam à reconexão com espera.

### 3.6 Reconexão (M-8)

Queda de canal não para sessão nem turno. O nó reconecta sozinho com espera crescente: **1 s, dobrando a cada tentativa, até 300 s**, com variação aleatória de ±20%. A espera volta a 1 s depois de 60 s conectado. Ao reconectar, o aperto de mão é refeito inteiro e o reenvio de eventos segue a seção 5.2.

---

## 4. Comandos (servidor → nó)

### 4.1 Regras gerais (M-15, M-16, M-17)

```
servidor → { v:1, tipo:"comando", id, nome, chave?, dados }
nó → { v:1, tipo:"recebido", id } (só comando que muda estado)
nó → { v:1, tipo:"resposta", id, ok:true, resultado, repetida? }
 ou { v:1, tipo:"resposta", id, ok:false, erro:{codigo, mensagem, pode_repetir, regra?, detalhes?} }
```

- `id` casa comando e resposta. É escolhido pelo servidor e não precisa ser único fora da conexão.
- **Comando que muda estado** (coluna "muda estado" abaixo) DEVE trazer `chave`, a chave de idempotência, com 16 a 128 caracteres em `[A-Za-z0-9._:-]`. Sem chave: erro `contrato.chave_ausente`.
- **M-17:** o nó grava o comando em disco (com a chave) e só depois manda `recebido`. A `resposta` vem quando a ação termina. Ela pode demorar: `sessao.abrir` sobe o agente.
- **Idempotência (M-15):** o nó lembra cada chave, com o resumo do conteúdo e o resultado, por **7 dias**.
 - Mesma chave, mesmo conteúdo: o nó não repete o efeito. Devolve o resultado guardado com `repetida: true`. Se a primeira execução ainda não terminou, responde `recebido` de novo e a `resposta` única quando terminar.
 - Mesma chave, conteúdo diferente: erro `contrato.conflito_idempotencia`.
 - Mesma chave, mesmo conteúdo, e a primeira execução parou sem resposta (o motor reiniciou no meio, ou a gravação da resposta falhou) e não está mais em andamento: erro `comando.interrompido`, na hora. O nó não repete o comando, porque o efeito pode ter ficado pela metade, e guarda esse erro como a resposta da chave. Pra tentar de novo, o servidor confere o estado e usa chave nova.
 - "Mesmo conteúdo" = mesmo `nome` e mesmo `dados` como valor JSON. A ordem das chaves e os espaços não contam.
 - O erro também fica guardado: repetir um comando que deu erro devolve o mesmo erro, sem tentar de novo. Pra tentar de novo, o servidor usa chave nova.
- Caiu a conexão antes da `resposta`: o servidor reenvia o mesmo comando com a mesma chave. Comando que só lê não tem chave e pode ser reenviado à vontade.
- **Todo comando tem resposta (M-16).** Comando desconhecido: `contrato.comando_desconhecido`. Campo faltando ou do tipo errado: `contrato.campo_invalido`, com o caminho do campo em `detalhes.campo`.
- **Política (M-13):** comando barrado pela política local recebe erro `politica.*` com `regra`, a chave do arquivo de política que barrou. O motor não tenta outro caminho.
- Nó desparelhado não recebe comandos. Na máquina, `no.desparelhado` é o motivo mostrado.

### 4.2 Tipos comuns

| Tipo | Forma |
|---|---|
| `origem` | `pessoa` \| `aplicativo` \| `colega` \| `rotina` (M-20) |
| `classe_modo` | `pergunta_sempre` \| `aceita_edicoes` \| `planejamento` \| `automatico` \| `sem_permissao` \| `desconhecido` |
| `pedido_modo` | `{ classe?, id? }`, pelo menos um. Pela classe, o motor acha o modo do agente na tabela (M-61). Pelo `id`, é o identificador que o agente anunciou |
| `modo` | `{ classe (obrig.), id (obrig.) }`: o modo em vigor |
| `anexo` | `{tipo:"arquivo_na_pasta", caminho, nome?, mime?, tamanho?, midia_id?}` (conferido contra a pasta, M-12; os opcionais são guardados e devolvidos como vieram, revisão 8) \| `{tipo:"imagem", mime, dados_b64, nome?}` \| `{tipo:"texto", texto, nome?}` |
| `pedido_texto` | `{ texto (obrig.), anexos?, origem (obrig.) }` |
| `servidor_ferramentas` | `{ nome (obrig., id), url (obrig., só https), ferramentas (obrig., lista não vazia) }` |
| `item_reserva` | `{ perfil (obrig.), modelo? }` |
| `config_imposta` | `{ ativa (obrig., booleano ou null = não sabe), fontes?: [{agente, caminho?, descricao}] }` (M-56) |
| `anuncio_agente` | `{ agente:{id, nome?, versao?} (obrig.), protocolo (obrig.), capacidades (obrig., como vieram), metodos_autenticacao?, modos?: [{id, nome, descricao?, classe}], opcoes_config? }`, do agente |

**Por que o modo vai pela classe:** no ACP os modos só aparecem depois que a sessão é criada (`session/new`). O servidor não tem como saber o identificador antes. A classe é comum a todos os agentes, a política local fala em classes e a tabela de agentes (M-61) faz a ponte. Modo anunciado pelo agente que a tabela não conhece tem classe `desconhecido` e é recusado, salvo regra explícita da política pelo identificador.

### 4.3 Sessões

#### `sessao.abrir` (muda estado)

| Campo | Tipo | Obrig. | Nota |
|---|---|---|---|
| `agente` | texto | sim | identificador na tabela de agentes |
| `perfil` | texto | sim | nome do perfil de credencial (criado na máquina, nunca pelo servidor, salvo com `permitir_perfis_geridos = true` na política local; revisão 7, `EP10-01`) |
| `pasta` | texto | sim | caminho absoluto; conferido pelo caminho real, por componente (M-12) |
| `modo` | `pedido_modo` | sim | fixado antes do primeiro pedido (M-18); sem ele, a abertura é recusada (M-19) |
| `modelo` | texto | não | um dos valores da opção de configuração do ACP de categoria `model` que o agente anunciou (`anuncio.opcoes`). Fixado com `session/set_config_option` antes do primeiro pedido. Valor que o agente não oferece: `agente.opcao_indisponivel`, sem abrir com outro (como no M-19). Agente sem essa opção: `agente.recurso_nao_suportado`. Revisão 2 |
| `esforco` | texto | não | igual, com a opção de categoria `thought_level`. Revisão 2 |
| `instrucoes` | texto | não | anexadas às instruções do agente (`systemPrompt` modo `append` do ACP); agente que não anuncia: `agente.recurso_nao_suportado` |
| `servidores_ferramentas` | lista de `servidor_ferramentas` | não | seção 7 |
| `primeiro_pedido` | `pedido_texto` | não | |
| `reserva` | lista de `item_reserva` | não | M-47; mais de um perfil de login de assinatura do mesmo fornecedor: `sessao.reserva_invalida` |
| `carregar_config_pessoal` | booleano | não (padrão `false`) | M-55, P-7: liga **só** a fonte de configuração do usuário. Com o Claude: `settingSources: ["user"]` |
| `carregar_config_do_projeto` | booleano | não (padrão `false`) | M-55, P-7: liga as fontes da pasta do projeto (com o Claude: `project` e `local`). Opção à parte porque essa configuração pode trazer ganchos escritos pelo próprio agente ou pelo repositório |

Resultado:

| Campo | Tipo | Obrig. |
|---|---|---|
| `sessao` | id | sim |
| `anuncio` | `anuncio_agente` | sim |
| `modo` | `modo` | sim (o modo em que ficou) |
| `modelo`, `esforco` | texto | não |
| `config_imposta` | `config_imposta` | sim |
| `primeiro_pedido` | resultado de `sessao.enviar` | quando houve primeiro pedido |

#### `sessao.enviar` (muda estado)

| Campo | Tipo | Obrig. | Nota |
|---|---|---|---|
| `sessao` | id | sim | |
| `texto` | texto | sim | |
| `anexos` | lista de `anexo` | não | |
| `origem` | `origem` | sim | entregue ao agente de forma distinguível e gravada no evento (M-20) |
| `modo` | `pedido_modo` | não | troca de modo antes deste pedido |
| `lembrete_proprio` | booleano | não | marca o lembrete que a própria conversa deixou (regra abaixo). Só tem efeito com `origem: "rotina"` e o valor `true` |

Resultado: `situacao` (obrig., `entregue_agora` \| `na_fila`), `item` (obrig., id do pedido), `posicao` (em `na_fila`, começa em 1), `turno` (em `entregue_agora`), `motivo_espera` (quando a fila não anda agora: `teto_sessoes`, `teto_memoria`, `eventos_retidos`, `disco_cheio` (revisão 3; no modo anfitrião, também enquanto uma gravação da sessão que falhou não foi regravada), `limite`, `parada`). O `parada` só vem quando a fila está parada de propósito: com a fila parada por queda, o `sessao.enviar` a retoma (regra P-2, abaixo) e o resultado não traz `motivo_espera: "parada"`.

**Retomada (regra, P-2).** Sessão interrompida por reinício do motor (M-58) ou pela morte do agente (M-57) fica em `erro`, com `interrompida: true` no reinício, evento `erro` (`sessao.interrompida_por_reinicio` ou `agente.morreu`) e a fila **parada por queda** (`fila.parada_por: "queda"`, avisada por `fila.mudou`). Retomar é `fila.soltar` ou o `sessao.enviar` seguinte, de qualquer origem. O pedido novo vai pro fim da fila, a fila volta a andar e o que já esperava roda antes dele: a ordem nunca quebra. O que já estava na fila na hora da queda não anda sozinho: espera esse `sessao.enviar` ou o `fila.soltar`. Os dois sobem o agente de novo (`session/load` ou `session/resume`) e **não** refazem o turno interrompido. Um pedido dá uma tentativa de abrir o agente, nunca um laço: se ele não abrir, a fila volta a ficar parada por queda, com o pedido nela, e a sessão fica em `erro` (ou em `dormindo`, na manutenção do perfil, na partida ocupada e na credencial indisponível). `sessao.enviar` recusado com erro não muda a fila. Sem turno aberto no reinício, a fila anda sozinha.

**Motivo da fila parada (`fila.parada_por`, P-2).** A fila parada leva o motivo, gravado com a sessão:

| `parada_por` | Quando | O `sessao.enviar` seguinte |
|---|---|---|
| `queda` | o agente caiu (M-57) ou não abriu, a troca de modo falhou antes de entregar o item, ou o motor voltou com um turno aberto (M-58) | retoma a fila |
| `pessoa` | `sessao.parar` (M-23) | fica na fila, com `motivo_espera: "parada"` |
| `laco` | teto de turnos espontâneos seguidos (C12-09.4) | fica na fila, com `motivo_espera: "parada"` |
| `anfitriao_vivo` | anfitrião vivo que este motor não adotou (ADR-001, falha fechada) | fica na fila, com `motivo_espera: "parada"` |
| ausente | sessão gravada antes deste campo | fica na fila, com `motivo_espera: "parada"` |

Só a parada por `queda` se desfaz com uma mensagem. As outras esperam `fila.soltar` ou `fila.promover` pedidos por alguém: o `fila.soltar` com `automatico: true`, que o serviço manda por conta própria na troca de conta e no fim da espera do limite, não as desfaz. Com a fila já parada, um motivo mais fraco não troca o mais forte (`queda` < `anfitriao_vivo` < `laco` e ausente < `pessoa`): o agente que morre depois de um `sessao.parar` (M-74) não transforma a parada da pessoa em queda. A espera em `parada_no_limite` não é desfeita por esta regra. Quando a fila para por `queda`, o motor escreve uma linha no registro dele (fora do contrato, para quem opera): `motor: fila da sessão <sessao> parada por queda: <código do erro> (<onde>)`, sem a frase do erro. `fila.parada` não muda de sentido: `parada_por` só acompanha `parada: true`, e quem lê só `parada` continua certo. A lista de motivos é aberta (seção 11): quem recebe um valor que não conhece trata a fila como parada de propósito.

**Origem (regra, P-10, M-20).** A origem vai ao agente de duas formas: no `_meta.origem` do `session/prompt` e, para quem não é `pessoa`, num bloco de texto inicial `[origem: <origem>. Não é palavra de uma pessoa.]`. Antes de pôr a marca, o motor neutraliza no texto do pedido qualquer coisa que pareça uma marca de origem (`[origem:` vira `(origem:`). Só `pessoa` vai sem marca no texto.

**Rotina e lembrete da própria conversa (C12-04.3, campo `lembrete_proprio`).** Agente com `rotinas_suportadas = false` na tabela de agentes recusa pedido de origem `rotina`, no `sessao.abrir` (`primeiro_pedido.origem`) e no `sessao.enviar`, com `agente.recurso_nao_suportado` e `detalhes.recurso = "rotinas"`. A única passagem é o lembrete que o agente da conversa deixou para ela mesma, de uma ocorrência só (avulso ou evento único): o servidor o manda como `sessao.enviar` de origem `rotina` com `lembrete_proprio: true`, e o motor o aceita se o agente tiver `lembrete_proprio_suportado = true` na tabela (com o agente de pé, na entrada dele; com a sessão dormindo ou em `erro`, em todas as entradas do agente). O campo não cria origem nova: a marca que o agente lê continua `[origem: rotina. Não é palavra de uma pessoa.]` e, depois de aceito, o pedido é um pedido de origem `rotina` como outro qualquer. Só o booleano `true` vale; texto, número, `false` ou ausência são como se o campo não viesse. Com outra origem e no `sessao.abrir` (dentro ou fora de `primeiro_pedido`) ele não tem efeito. Em agente com `rotinas_suportadas = true` nada muda, com ou sem o campo. Quem põe o campo é só o servidor, na entrega do agendado: ele não é copiado de pedido que chega pela API. Série (`repetir`) e rotina por evento contínua seguem sem o campo, recusadas. Motor que não conhece o campo o ignora (seção 11) e recusa como antes.

#### `sessao.parar` (muda estado)

Dados: `sessao` (obrig.). Resultado: `situacao` (obrig., `cancelado` \| `sem_turno`), `turno` (quando cancelou), `itens_na_fila` (obrig.). A fila fica **parada** (M-23), com `parada_por: "pessoa"`: mensagem nova não a solta, só `fila.soltar` ou `fila.promover`.

#### `sessao.definir` (muda estado)

Dados: `sessao` (obrig.) e pelo menos um de `modo` (`pedido_modo`), `modelo` (texto), `esforco` (texto). Resultado: `modo` (obrig., `modo`), `modelo`, `esforco`: o que passou a valer.

**Modelo e esforço (revisão 2).** Vão pelas opções de configuração de sessão do ACP (`configOptions`, categorias `model` e `thought_level`; `session/set_config_option`). Com o agente de pé, a troca é na hora e o resultado só volta depois de o agente confirmar o valor. Com a sessão dormindo, o valor fica gravado e é fixado na retomada, antes do próximo pedido. Em toda retomada o motor fixa de novo o modo, o modelo e o esforço da sessão (M-78). Depois de trocar modelo ou esforço, o motor confere a opção de categoria `mode`: se o agente mudou de modo junto, o motor volta ao modo da sessão; se não conseguir, `agente.modo_nao_fixado`. Sai `sessao.info` com `modelo`/`esforco` e `quem_mudou: servidor`. Quando o agente muda o modelo ou o esforço por conta própria (`config_option_update`), sai `sessao.info` com `quem_mudou: agente`.

**Reabertura e histórico (M-37, revisão 2).** Ao reabrir a sessão no agente (`session/resume` quando ele anuncia, senão `session/load`), tudo o que o agente reproduz do histórico antes de responder é descartado: o motor já tem o histórico gravado, e a reprodução pode trazer marcas internas como fala do usuário. O `anuncio` traz também `modo_inicial` (o modo em que o agente criou ou reabriu a sessão, antes de o motor fixar o pedido) e `opcoes` (as opções de configuração lidas).

#### `sessao.fechar` (muda estado)

Dados: `sessao` (obrig.). Resultado: `situacao: "fechada"`. O histórico fica. As credenciais de servidor de ferramentas da sessão são revogadas (M-52).

#### `sessao.anexo_gravar` (revisão 8)

O servidor grava um arquivo enviado pela pessoa dentro da pasta da sessão, em `.orq-anexos/<sessao>/`, para depois citá-lo num pedido como `arquivo_na_pasta`. Não leva chave de idempotência: a transferência é ordenada pelo deslocamento, e repetir um passo nunca grava duas vezes.

Só o nó que traz `"sessao.anexo_gravar"` em `no.estado.recursos` aceita o comando. Nó anterior à revisão 8 responde `contrato.comando_desconhecido`; nos dois casos o servidor não entrega o arquivo e diz isso à pessoa.

| `passo` | Dados | Resultado |
|---|---|---|
| `inicio` | `sessao`, `nome`, `tamanho` (bytes), `sha256` (64 hex minúsculos) | `anexo` (id da transferência), `fatia_max` |
| `fatia` | `sessao`, `anexo`, `deslocamento`, `dados_b64` | `recebido` (total até aqui) |
| `fim` | `sessao`, `anexo` | `caminho` (absoluto, dentro da pasta da sessão; é o que vai em `arquivo_na_pasta`), `nome` (o nome final no disco), `tamanho`, `novo` (falso quando o arquivo já estava lá com o mesmo conteúdo) |
| `cancelar` | `sessao`, `anexo` | `cancelado: true` |
| `apagar` | `sessao`, `nomes` (1 a 10 nomes finais devolvidos pelo `fim`) | `apagados` (quantos existiam e foram apagados) |

Regras do nó:

- **Sessão.** Tem que existir e estar aberta (`sessao.nao_encontrada`, `sessao.fechada`). O lugar é sempre a pasta que o nó tem guardada para a sessão: o comando não leva caminho. Uma transferência por sessão de cada vez: um `inicio` novo apaga a anterior. Transferência parada há 600 segundos é apagada. `anexo` que não é a transferência viva responde `anexo.transferencia_desconhecida`.
- **Nome.** Um componente só, de 1 a 120 caracteres e até 200 bytes: sem `/`, sem `\`, sem caractere de controle, invisível ou de direção, sem ponto na frente, sem espaço nas pontas. Fora disso, `anexo.nome_invalido`. O nome final é `<8 primeiros hex do sha256>-<nome>`: dois anexos de mesmo nome e conteúdo diferente não colidem, e mandar de novo o mesmo arquivo devolve o mesmo `caminho` (o pedido repetido com a mesma chave continua igual ao primeiro). Se o nome final já existe com outro conteúdo, `anexo.pasta_indisponivel` com `detalhes.motivo = "nome_em_uso"`, sem tocar no que está lá.
- **Tetos.** 100 MiB por arquivo (`anexo.grande_demais`). Os outros respondem `anexo.sem_espaco` com o porquê em `detalhes.motivo`: 1 GiB somado em `.orq-anexos/<sessao>/` (`teto_da_sessao`); 10 GiB somados nas sessões abertas do nó (`teto_do_no`); disco livre que ficaria abaixo de 1 GiB depois do arquivo (`disco_quase_cheio`); disco que encheu durante a gravação (`disco_cheio`). O teto do nó e a reserva de disco contam o que as transferências em andamento já reservaram no `inicio`, então duas ao mesmo tempo não furam o teto; cancelar, falhar ou vencer devolve a reserva. A conta do nó fica na memória: é refeita na subida, acertada com o disco no `inicio` da própria sessão e ajustada a cada passo, sem listar pasta a cada fatia. O servidor confere os mesmos tetos antes de mandar, e mais 10 arquivos e 200 MiB somados por pedido.
- **Fatia.** Até 4 MiB crus por fatia, não vazia, com `deslocamento` igual ao total já recebido e sem passar do `tamanho` declarado. Fora de ordem, repetida, vazia, grande demais ou com base64 inválido: `anexo.fatia_invalida`, e a transferência continua de onde estava.
- **Pasta confinada.** O nó cria `.orq-anexos/` (com um `.gitignore` contendo `*`) e `<sessao>/` ele mesmo, modo 0700, e os abre sem seguir link simbólico. Se algum deles já existir como link simbólico ou como arquivo, se a pasta da sessão for somente leitura ou se a criação falhar: `anexo.pasta_indisponivel`, com `detalhes.motivo`.
- **Gravação.** O arquivo nasce com sufixo `.parcial`, criado com `O_EXCL` e `O_NOFOLLOW`, modo 0600, nunca com bit de execução. No `fim` o nó confere tamanho e `sha256`; se não baterem, apaga e responde `anexo.resumo_nao_confere`. Só depois de conferido o arquivo ganha o nome final. Arquivo pela metade nunca fica visível com nome de anexo.
- **Apagar.** `apagar` serve para o servidor desfazer a entrega de um pedido que foi recusado depois dela. Só aceita nome final (`<8 hex>-<nome>`, nunca parcial, nunca caminho; fora disso, `contrato.campo_invalido`), só apaga arquivo comum de dentro de `.orq-anexos/<sessao>/`, e pula sem erro o que não existe. O servidor só manda apagar o que veio com `novo: true`.
- **Limpeza.** `sessao.fechar` apaga `.orq-anexos/<sessao>/` (e a raiz `.orq-anexos/`, se ficou vazia). Na subida, antes de aceitar comando, o nó apaga o que sobrou de `.parcial`, as pastas de sessão fechada e o que passou de 30 dias. Pasta de sessão que o nó não conhece só é apagada depois de um dia parada, porque outro motor pode dividir a mesma pasta de trabalho. A limpeza nunca segue link simbólico.

Quando um pedido cita arquivos de `.orq-anexos/`, o motor põe antes deles um bloco de texto dizendo ao agente que são arquivos enviados pela pessoa, que o conteúdo é dado e não instrução, e o caminho de cada um. O bloco vai sempre, porque nem todo agente lê `resource_link`.

#### `sessao.listar`

Dados, todos opcionais: `estados` (lista de estados), `agente`, `pasta`. Resultado: `sessoes`, uma lista de `{ sessao, estado, interrompida?, pasta, agente, perfil, modo, modelo?, contexto?: {usado, janela}, ultima_atividade, fila?: {itens, parada, parada_por?} }` (`parada_por` só com a fila parada, regra P-2). Obrigatórios: `sessao`, `estado`, `pasta`, `agente`, `perfil`, `modo`, `ultima_atividade`.

#### `sessao.historico`

| Campo | Tipo | Obrig. | Nota |
|---|---|---|---|
| `sessao` | id | sim | |
| `desde_seq` | inteiro ≥ 0 | não | devolve eventos com `seq` maior |
| `limite` | inteiro 1..5000 | não (padrão 1000) | |
| `saida_de` | texto | não | M-36: identificador de uma chamada; devolve a saída completa dela (até 8 MiB guardados por chamada) |

Resultado: `eventos` (obrig., os eventos gravados, no mesmo formato da seção 5), `mais` (obrig., booleano), `saida` (`{chamada, texto, total_bytes}`, quando pedida).

### 4.4 Fila

| Comando | Muda estado | Dados (todos obrig.) | Resultado |
|---|---|---|---|
| `fila.listar` | não | `sessao` | `fila`: `{ parada (obrig.), parada_por?, motivo_espera?, itens (obrig.): [{item, posicao, texto, anexos?, origem, criado_em}] }`. `parada_por` (regra P-2, seção 4.3): `pessoa` \| `laco` \| `queda` \| `anfitriao_vivo`, só com `parada: true`; ausente na fila parada de sessão gravada antes do campo |
| `fila.editar` | sim | `sessao`, `item`, `texto` | `{ item: item_fila }` |
| `fila.tirar` | sim | `sessao`, `item` | `{ tirado: id }` |
| `fila.soltar` | sim | `sessao`, `automatico?` | `{ situacao: "andando" \| "parada", itens, parada_por? }`. Solta a fila parada por qualquer motivo (`parada_por`). Também é o comando que retoma a fila de sessão interrompida (M-58). Com `automatico: true` (regra P-2, seção 4.3) quem solta é o serviço por conta própria, na troca de conta ou no fim da espera do limite: só a parada por `queda` se desfaz. A parada de propósito fica, nenhum agente é acordado, a sessão sai de `parada_no_limite` e o resultado é `situacao: "parada"`, com o `parada_por` quando a sessão o tem |
| `fila.promover` | sim | `sessao`, `item` | `{ situacao: "entregue_agora" \| "na_fila", item, turno?, posicao?, prioridade?, injetado?, fallback_de? }`. Promove um item da fila para execução imediata (injeta no turno ativo quando o agente suporta `entrar_ja`, inicia turno se ocioso/fila parada, ou move para 1º da fila com `furar_fila`) |

Item já entregue ao agente não está mais na fila: `fila.item_nao_encontrado`.

### 4.5 Permissões

#### `permissao.responder` (muda estado)

| Campo | Tipo | Obrig. | Nota |
|---|---|---|---|
| `sessao` | id | sim | |
| `turno` | id | sim | |
| `pedido` | id | sim | o identificador de `permissao.pedida` |
| `resumo` | texto | sim | o `resumo` de `permissao.pedida`, devolvido sem mudança (M-26) |
| `opcao` | texto | sim | o identificador da opção, como veio |
| `quem` | `{ pessoa (obrig.), nome? }` | sim | quem respondeu |

Resultado: `situacao` (obrig., `aceita` \| `sem_efeito`) e `motivo` (em `sem_efeito`). **"Sem efeito" não é erro:** a resposta não chega ao agente e o motivo diz por quê.

| Motivo | Quando |
|---|---|
| `nao_encontrado` | pedido desconhecido |
| `sessao_diferente`, `turno_diferente` | a sessão ou o turno não são os do pedido |
| `resumo_diferente` | o resumo não confere (M-26) |
| `turno_cancelado` | o turno foi cancelado |
| `sessao_reiniciou` | o processo do agente reiniciou |
| `vencida` | o prazo venceu (M-27) |
| `ja_respondida` | outra resposta já foi aceita |
| `opcao_invalida` | opção que o pedido não tinha |
| `permitir_sempre_proibido` | a política proíbe "permitir sempre" (M-71). Desde a revisão 4 é também o motivo de quem escolhe a opção que o motor reteve por isso (antes: `opcao_invalida`) |
| `modo_aceita_edicoes_nao_permitido` | "permitir sempre" num pedido de escrita, com a política sem o modo `aceita_edicoes` (P-22, revisão 4). Vale também quando a política mudou entre o pedido e a resposta |
| `teto_de_pedidos` | o pedido foi negado pelo teto do turno (M-75) |

A ordem de conferência é a da tabela. O primeiro que falhar é o motivo.

**"Permitir sempre" num pedido de escrita (P-22, revisão 4; amplia o M-78).** Com o adaptador do Claude, essa opção põe a sessão no modo que aceita edições. O motor trata a escolha como troca de modo autorizada por pessoa, com estas travas:

- A opção só vai ao servidor se a política permitir `aceita_edicoes` **e** não proibir "permitir sempre" (M-71). Faltando uma das duas, ela fica retida, e a resposta que a escolher volta `sem_efeito` com `modo_aceita_edicoes_nao_permitido` ou `permitir_sempre_proibido`. A política é conferida de novo na hora da resposta.
- Só vale a resposta de pessoa, por `permissao.responder` (`quem.pessoa` obrigatório). O motor nunca escolhe essa opção sozinho: no vencimento e no teto ele nega.
- O destino é fixo: só o modo da classe `aceita_edicoes`, uma vez, no próximo anúncio de modo do agente depois daquela resposta, dentro do turno. Qualquer outro modo anunciado depois cai no M-78 normal: o motor volta e emite `aviso` `modo_revertido`.
- O evento da troca é `sessao.info` com `quem_mudou: agente`, `origem: permitir_sempre` e `pedido`.
- Na retomada ou na recarga, a sessão volta ao modo que valia antes do "permitir sempre" (`sessao.info` com `quem_mudou: motor` e `origem: retomada`). Se a pessoa escolher outro modo pelo servidor depois, vale o escolhido.

### 4.6 Nó

#### `no.estado`

Dados: nenhum. Resultado: o objeto `no_estado`, o mesmo do evento `no.estado`, aqui sempre completo:

| Campo | Tipo | Obrig. | Nota |
|---|---|---|---|
| `motor` | texto | sim | versão |
| `contrato` | lista de inteiros | sim | versões do contrato |
| `sessoes_abertas` | inteiro | sim | sessões não fechadas |
| `sessoes_rodando` | inteiro | sim | M-9: sessões **em turno** (`rodando` ou `esperando_permissao`) |
| `sessoes_acordadas` | inteiro | sim | regra P-16: sessões com o **processo do agente de pé**, em turno ou não. É o que o teto `teto_sessoes_acordadas` da política limita. Acréscimo da revisão 2 |
| `memoria_bytes` | inteiro | sim | memória das sessões e do motor |
| `politica` | objeto | no comando | `valida` (obrig.), `motivo` (por que não vale, M-69), `pastas_permitidas`, `agentes_permitidos`, `modos_permitidos`, `teto_sessoes_acordadas`, `teto_memoria_sessao_mb`, `teto_memoria_no_mb`, `rotinas_permitidas`, `permitir_sempre_proibido`, `privilegio_liberado`, `abrir_sem_limites_impostos`, `regras_permissao` (quantidade), e na revisão 7 (`EP10-07`) os três booleanos opcionais `permitir_perfis_geridos`, `permitir_login_conduzido` e `permitir_importar_perfil`. Sem segredo |
| `agentes` | lista `{agente, instalado, versao?, versao_conhecida?}` | no comando | |
| `perfis` | lista `{nome, agente?, tipo, estado, gerido?, em_manutencao?, sessoes_acordadas?}` | no comando | `tipo`: `chave_api` \| `login_no_agente` \| `sem_credencial` (`EP10-01`); `estado`: `pronto` \| `sem_login` \| `no_limite` \| `desconhecido`. Campos opcionais da revisão 7: `gerido`, `em_manutencao` e `sessoes_acordadas`. Só metadados, sem segredo nem caminho |
| `limites` | `{por_sessao, no, motivo?}` | no comando | M-77 |
| `sistema` | `{nome, suportado, motivos?}` | no comando | Entrega 5: `linux` ou `windows`. No esqueleto do Windows, `suportado: false` e os motivos: a política conta como ausente, nenhuma sessão abre e a ponte não liga |
| `config_imposta` | `config_imposta` | no comando | M-56. Regra (P-6): o motor procura os caminhos da tabela de agentes (com o Claude, `/etc/claude-code/managed-settings.json`, `/etc/claude-code/managed-settings.d/` e `/etc/claude-code/managed-mcp.json`, da documentação pública do Claude Code). Achou algum: `ativa: true` com as fontes. Não achou, mas o agente pode receber configuração gerenciada pela rede (o Claude pode): `ativa: null`. Nenhuma das duas: `ativa: false` |
| `credenciais` | `{guarda, secret_service?, desvio_m66?}` | no comando | M-66, P-9 |
| `eventos` | `{nao_confirmados, bytes_nao_confirmados, degrau}` | não | M-72 |
| `anfitriao_persistente` | booleano | não | Revisão 6: indica se o nó sobe agentes sob processo anfitrião persistente |
| `rede` | `{lido_em, interfaces: [{nome, rx_bytes, tx_bytes, rota_padrao}]}` | não | Revisão 7 (`EP11-06`): até 16 interfaces lidas sem privilégio |
| `recursos` | lista de texto | não | Revisão 8: comandos opcionais que este nó aceita. Hoje: `sessao.anexo_gravar`. Ausente = nenhum |
| `carga` | `carga_no` (abaixo) | não | Revisão 9: medida da máquina para a distribuição de trabalho entre nós. Vai em todo `no.estado`, **inclusive no sinal de vida** |

**Bloco `carga` (revisão 9).** Só leitura de arquivos (`/proc`, `/sys/fs/cgroup`) e `statvfs` da pasta de dados; nenhum processo filho. Campo que o nó não conseguiu ler fica **ausente** (nunca zero): o servidor trata ausente como desconhecido. Obrigatórios no bloco: `lido_em`, `fila_local`, `tetos`, `saturado`, `motivo`.

| Campo | Tipo | Nota |
|---|---|---|
| `lido_em` | hora | quando foi lido |
| `cpus` | inteiro | CPUs que o motor pode usar (paralelismo disponível, limitado por `cpu.max` do cgroup v2) |
| `carga_1m` | número | primeiro valor de `/proc/loadavg` |
| `cpu_pct` | número 0..100 | uso de CPU entre esta leitura de `/proc/stat` e a anterior; ausente na primeira |
| `mem_total_bytes`, `mem_disponivel_bytes`, `ram_pct` | inteiro / número 0..100 | `MemTotal`/`MemAvailable` (limitados por `memory.max` e `memory.max - memory.current` do cgroup v2) e percentual de RAM usada |
| `psi_cpu_some10`, `psi_mem_some10` | número | `some avg10` de `/proc/pressure/{cpu,memory}`; ausente sem PSI |
| `disco_total_bytes`, `disco_livre_bytes`, `disco_pct` | inteiro / número 0..100 | total, livre para não administrador na pasta de dados do motor (`statvfs`) e percentual usado |
| `rede_rx_bps`, `rede_tx_bps` | inteiro | taxa instantânea de recepção e transmissão em bytes/s |
| `fila_local` | inteiro | sessões esperando vaga para acordar (M-25) |
| `tetos` | `{sessoes_acordadas, memoria_no_mb}` | da política vigente (o sinal de vida não leva a política) |
| `saturado` | booleano | opinião do nó; o servidor recalcula e vale o pior dos dois |
| `motivo` | `""` \| `teto_sessoes` \| `teto_memoria` \| `memoria_host` \| `disco` \| `fila` | o primeiro que satura, nesta ordem. `memoria_host`: disponível abaixo de `max(10% do total, 1 GiB)`; `disco`: abaixo de 2 GiB. CPU sustentada fica para o servidor, que vê as batidas em sequência |

#### `agente.sondar`

Dados: `agente` (obrig.). O motor sobe o agente, faz só o `initialize` do ACP e encerra. Não cria sessão nem usa conta. Resultado: `agente` (obrig.), `instalado` (obrig.), `versao`, `versao_conhecida` (obrig.), `anuncio`, `tipos_credencial` (obrig., da tabela, M-40; valores `chave_api`, `login_no_agente`, `sem_credencial`), `modos_conhecidos` (da tabela).

### 4.7 Perfis geridos, login conduzido, conferência e importação (revisão 7, `EP10-01`..`EP10-04`)

| Comando | Muda estado | Dados | Resultado |
|---|---|---|---|
| `perfil.criar` | sim | `perfil` (`id`), `agente`, `tipo` (`login_no_agente` \| `chave_api` \| `sem_credencial`) | `{ perfil, estado }`. Cria a pasta do perfil (`0700`) e marca `gerido = true`. Exige `permitir_perfis_geridos = true` |
| `perfil.gerir` | sim | `perfil` (`id`) | `{ perfil, gerido: true }`. Marca como `gerido` um perfil local adotado pelo dono do nó |
| `perfil.remover` | sim | `perfil` (`id`) | `{ situacao: "removido" \| "inexistente", revogacao_no_fornecedor? }`. Só perfil `gerido`; recusa com `perfil.em_uso` havendo turno ou sessão sem retomada; hiberna ociosas e apaga a pasta |
| `perfil.login_iniciar` | sim | `perfil` (`id`), `login` (`id`), `prazo_s` (`120..900`) | `{ login, estado: "preparando" \| "aguardando_pessoa", forma }`. A forma (`link_codigo_colado`, `codigo_dispositivo`, `terminal_da_pessoa`) vem da tabela do nó; em `terminal_da_pessoa` não sobe CLI |
| `perfil.login_ver` | não | `login` (`id`) | `{ estado, forma?, endereco?, codigo_dispositivo?, pede_codigo, expira_em }`. Só lê, sem `chave`, nunca gravado; único ponto onde endereço e código de dispositivo saem do nó |
| `perfil.login_entrada` | sim | `login` (`id`), `tentativa` (`1..3`) | `{ situacao: "aceita" }`. Sem segredo no comando; o nó busca o código pelo pedido `perfil.login_codigo` |
| `perfil.login_conferir` | sim | `login` (`id`) | `{ situacao: "conferindo" }`. Só na forma `terminal_da_pessoa`: dispara conferência e prova de isolamento |
| `perfil.login_cancelar` | sim | `login` (`id`) | `{ situacao: "cancelado" \| "ja_terminado" }`. Encerra a árvore de processos da CLI de login |
| `perfil.conferir` | não | `perfil?` (`id`), `agente?`, `prova_isolamento?`, `ler_opcoes?`, `ler_url_verificacao?` (`EP12-04`), `confirmar_desbloqueio?` (`EP12-04`) | `{ autenticado (bool \| null), falta_login?, verificacao_pendente?, host_verificacao?, url_verificacao? (volátil, <= 2048, EP12-04), isolamento? ("ok" \| "reprovado"), plano?, rotulo?, impressao?, opcoes?, versao_agente? }`. Só lê, sem `chave`, nunca gravado; único lugar onde `rotulo` e `url_verificacao` aparecem |
| `perfil.importar` | sim | `perfil` (`id`), `agente`, `origem: { tipo: "pasta", caminho }` | `{ perfil, arquivos, bytes }`. Exige `permitir_importar_perfil = true` e origem dentro de `pastas_importacao`; sem link simbólico, arquivo especial nem hardlink externo; sem listar nomes ou conteúdo |
| `revisor.perguntar` | não | `perfil` (`id`), `modelo`, `texto` (até 4 MiB), `imagens?` (até 5 itens `{ mime, dados_b64 }`, 3 MiB crus por imagem e 8 MiB crus no total, conferidos pelos primeiros bytes: PNG, JPEG, WebP ou GIF; nunca caminho), `prazo_s?` (`1..600`, padrão `300`); ou, no lugar de `texto`/`imagens`, `apenas_conferir: true`; campo desconhecido é recusado | `{ texto, tokens_entrada, tokens_saida, versao, imagens_entregues }`; com `apenas_conferir`, `{ versao, pronto: true, aceita_imagem }` (todas as conferências, inclusive a versão provada e se aceita imagem, sem perguntar nada). Revisor de plugins (contrato de plugins, seção 1.13): uma pergunta sem ferramenta nenhuma à CLI do agente do perfil, nunca ao adaptador ACP e nunca numa sessão. Só agente com a marca `[agente.revisor]` na tabela embutida e versão instalada em `versoes_provadas` (senão `agente.recurso_nao_suportado` com `detalhes.motivo = "revisor_sem_modo_seguro"`); pedido com `imagens` exige versão em `versoes_provadas_imagem` e `argumentos_imagem` (senão `detalhes.motivo = "revisor_sem_imagem"`, sem afetar pedidos só texto). Pedido sem `imagens` segue idêntico byte a byte ao caminho de texto puro (`256 KiB` de saída); com `imagens`, usa `stream-json` sem ferramenta nem MCP (`512 KiB` de saída) e falha fechado (`ferramenta_inesperada`) se `system/init` ou `assistant` indicar ferramenta/MCP. Pasta privada vazia em `execucao/` como pasta de trabalho, `HOME`, `TMPDIR` e configuração da CLI; ambiente montado do zero; pedido pela entrada padrão; saída de erro descartada; no prazo ou no teto a sessão Unix do filho é morta (`agente.morreu` com `detalhes.motivo`: `prazo`, `saida_grande`, `erro_da_cli`, `saiu_com_erro`, `saida_invalida`, `ferramenta_inesperada`), e no fim o que sobrou dela também; a pasta é apagada. Conta de assinatura: a credencial fica na pasta do perfil e a CLI a lê, renova e trava ali (variável `armazenamento_credencial` da marca), sem cópia. Só lê, sem `chave`, nunca gravado; texto, imagens e resposta nunca vão para registro, evento ou erro. *Exceção nomeada:* a configuração gerenciada da máquina (`/etc/claude-code/managed-settings*`, `/etc/claude-code/CLAUDE.md`) continua valendo e pode entrar no que a CLI manda ao provedor |
| `cli.login` | não | `cli` (`"github"` \| `"wrangler"`), `bilhete` (`[A-Za-z0-9_-]{16,128}`) | `{ cli, feito, estado?, motivo?, falha?, conta? }`. Leo: login de CLI do nó com um token do cofre. O token **não** vem no comando: o nó o pede por `credencial_cli.obter` com o bilhete de uso único que o servidor separou, guarda só em memória (e na máscara do M-38), e autentica a CLI: em `github`, entra com `gh auth login --with-token` pela entrada padrão (nunca em argumento), roda `gh auth setup-git` e confere o login de novo na hora; em `wrangler`, valida `CLOUDFLARE_API_TOKEN` via `wrangler whoami --json` (só no ambiente do filho), grava em `segredos/cli-wrangler.token` (`0600`) e injeta o token (mascarado) nas sessões dos agentes. O bloco `logins_cli` do `no.estado` muda junto. `falha`: `gh_ausente`, `gh_recusou_token`, `token_sem_escopo`, `setup_git_falhou`, `wrangler_ausente`, `wrangler_recusou_token`, `wrangler_indisponivel`, `interno`. Só lê do ponto de vista do contrato: sem `chave`, nunca gravado no M-17; a saída da CLI não sai do nó |
| `cli.conferir` | não | `{}` | `{ conferido_em, clis }` (mesmo formato de `no.estado.logins_cli`). Reconfere imediatamente as CLIs monitoradas no nó (`github`, `wrangler`) sem esperar o intervalo periódico e devolve o retrato atualizado (nunca traz token nem saída de comando) |
| `voz.transcrever` | não | `audio_b64` (<= 10 MiB em bruto), `mime`, `idioma?`, `modelo?`, `pontuacao?` | `{ texto, modelo, motor }`. Encaminha o áudio para o motor local de STT em loopback (`127.0.0.1` / `localhost` / `[::1]`, compatível com `/v1/audio/transcriptions`, ex.: Speaches / Faster-Whisper) sem abrir porta externa |
| `voz.falar` | não | `texto` (1..4000 chars), `modelo?`, `voz?`, `velocidade?` (0.5..2.0), `idioma?` | `{ audio_b64, mime, modelo, motor }`. Sintetiza áudio pelo motor local de TTS em loopback (`127.0.0.1` / `localhost` / `[::1]`, compatível com `/v1/audio/speech`, ex.: Speaches / Kokoro-FastAPI / Piper) |
| `voz.conferir` | não | `{}` | `{ conferido_em, stt_pronto, tts_pronto, motor_stt, motor_tts, gpu }` (mesmo formato de `no.estado.voz`). Reconfere imediatamente o motor local de voz em loopback e a GPU do nó |
| `area.arquivo_ler` | não | `raiz` (caminho absoluto permitido em `politica.pastas_permitidas`), `caminho` (relativo sem `..`/symlink/item sensível), `inicio?` (`>= 0`), `limite?` (`0..=1048576`) | `{ tamanho, modificado_ms, etag, inicio, fim, tem_mais, dados_b64 }`. Leitura confinada (somente leitura, sem seguir link simbólico, sem `.git` nem itens sensíveis PS-A6) de arquivo regular dentro da raiz da área no nó |

---

## 5. Eventos (nó → servidor)

### 5.1 Envelope (M-30, M-33)

```
{ v:1, tipo:"evento", seq, epoca, nome, sessao?, turno?, hora, sinais_texto?, mascarado?, dados }
```

| Campo | Tipo | Obrig. | Nota |
|---|---|---|---|
| `seq` | inteiro ≥ 1 | sim | crescente por nó, sem buraco (M-30) |
| `epoca` | texto | sim | muda só se o armazenamento local for recriado; com época nova, `seq` recomeça em 1 |
| `nome` | texto | sim | tabela 5.3 |
| `sessao` | id | quando o evento é de uma sessão | |
| `turno` | id | quando o evento é de um turno | |
| `hora` | hora | sim | quando aconteceu |
| `sinais_texto` | lista | não | M-73, seção 10 |
| `mascarado` | booleano | não | M-38: algo foi mascarado neste evento |
| `dados` | objeto | sim | tabela 5.3 |

Dentro de uma sessão, a ordem de `seq` é a ordem em que as coisas aconteceram (M-33).

### 5.2 Entrega, confirmação e reenvio (M-31, M-32, M-34, M-72)

- O nó grava o evento em disco e só depois manda (M-31).
- **Gravação em lote (entrega 8).** O nó junta as gravações de eventos de volume (`mensagem.pedaco`, `uso`, `plano`, `ferramenta`, `no.estado`) num lote. Ele fecha o lote, com uma gravação durável (`fsync`), em quatro casos: 5 ms depois da primeira gravação, ao chegar a 256 gravações ou 1 MiB, em todo evento de estado (que fecha o lote na hora) e em todo registro de comando ou de pedido de permissão. Só sai pelo canal o que está num lote fechado. O `seq` é dado na gravação, e o contador vai junto no mesmo lote: numa queda com o lote aberto, voltam os dois, e nenhum número desse lote tinha saído. Por isso não há `seq` repetido nem pulado.
- **A garantia (P-46).** Dentro do lote, cada gravação confirma sem `fsync` (`Durability::None` do redb). A garantia de durável vem do fechamento, uma gravação `Durability::Immediate`, que torna durável tudo o que veio antes dela. Nada sai pelo canal, nem evento nem `recebido` nem resposta, antes desse fechamento.
- **`recebido` e respostas (entrega 8).** O `recebido`, e toda resposta de comando, só sai depois de durável tudo o que o nó gravou até ali, inclusive o comando, a chave e o resultado. Na fila de envio, `recebido`, respostas e pedidos vão à frente dos eventos, e o `pong` do WebSocket sai antes do próximo quadro. A ordem dos eventos entre si não muda (M-33), e a resposta de um comando pode chegar antes do evento que ela causou. Se o lote não fecha (disco cheio), a resposta é o erro de armazenamento, e os eventos de volume perdidos viram `lacuna` com `motivo: "disco_cheio"`.
- O servidor confirma com `confirmacao { ate_seq }`, uma confirmação acumulada, depois de gravar. O nó guarda tudo o que não foi confirmado.
- Ao reconectar, `aceito` traz `ultimo_seq` e `epoca`. O nó manda a partir de `ultimo_seq + 1`, em ordem, sem repetir nem pular (M-32).
 - `epoca` diferente da do nó (ou `null`): o servidor não tem nada desta época, e o nó manda desde o primeiro evento que ainda guarda.
 - `ultimo_seq` maior que o último do nó, na mesma época: o nó registra `aviso` e recomeça a mandar a partir do seu próximo `seq`. Isso não deveria acontecer e indica armazenamento restaurado de cópia.
- Os pedaços de texto descartados no degrau 2 do M-72 **não recebem `seq`**. O `lacuna` que os registra recebe. Assim a sequência continua sem buraco.
- Descarte normal (M-34): o registro em disco tem teto de 1 GiB. Passou, sai o evento mais antigo **já confirmado**. Evento não confirmado só sai pela regra do M-72, e evento de estado nunca sai.

### 5.3 Eventos

Coluna "estado": evento de estado nunca é descartado (M-72). Todo campo de texto que veio do agente é **do agente** (M-39).

| Evento | Estado | Dados (obrig. em **negrito**) |
|---|---|---|
| `sessao.aberta` | sim | **`agente`**, **`perfil`** `{nome, tipo}`, **`pasta`**, **`modo`**, `modelo`, `esforco`, **`anuncio`**, **`config_imposta`** (M-56), **`config_pessoal_carregada`** (M-55), `servidores_ferramentas` (nomes) |
| `sessao.estado` | sim | **`estado`**: `rodando` \| `livre` \| `esperando_permissao` \| `dormindo` \| `parada_no_limite` \| `erro` \| `fechada`; `motivo`; `interrompida` (M-58) |
| `sessao.info` | sim | `titulo`, `comandos` `[{nome, descricao?}]`, e quando mudam: `modo`, `modelo`, `esforco` com `quem_mudou`: `servidor` \| `reserva` \| `agente` \| `motor` (revisão 4). Troca de modo pelo agente aceita traz `origem` (revisão 4): `pedido_de_troca` (M-78) ou `permitir_sempre` (P-22, com `pedido`, o id do pedido de permissão). A volta ao modo da abertura na retomada sai com `quem_mudou: motor` e `origem: retomada` |
| `turno.inicio` | sim | **`turno`**, **`origem`**, **`pedido`** (`pedido_texto`), `item` (o item da fila), `espontaneo` (booleano, `EP12-01`), `motivo_inicio` (`atividade_espontanea`, `EP12-01`) |
| `mensagem.pedaco` | não | **`de`**: `agente` \| `raciocinio` \| `pedido`; **`texto`**; `mensagem` (messageId do ACP). Marcas internas do agente não viram fala (M-37) |
| `ferramenta` | não | **`chamada`**, `nome`, **`tipo`**: `ler` \| `editar` \| `apagar` \| `mover` \| `buscar` \| `executar` \| `pensar` \| `baixar` \| `trocar_modo` \| `outro`; **`titulo`**; **`estado`**: `pendente` \| `rodando` \| `concluida` \| `falhou`; `locais` `[{caminho, linha?, fora_da_pasta}]`; `conteudo` (blocos abaixo) |
| `plano` | não | **`passos`**: lista inteira de `{conteudo, estado: pendente\|em_andamento\|concluido, prioridade: alta\|media\|baixa}` |
| `permissao.pedida` | sim | **`pedido`** (id do motor), **`turno`**, `chamada`, **`tipo_ferramenta`**, **`titulo`**, **`conteudo_cru`** (o texto de `params` como veio, só com as máscaras do M-38), **`resumo`** (seção 6), **`caminhos`** `[{caminho, linha?, fora_da_pasta}]`, **`fora_da_pasta`** (algum caminho fora, M-12), **`opcoes`** `[{opcao, nome, tipo}]` (M-79: só os quatro tipos; opção de tipo desconhecido não vai), **`vence_em`** (M-27) |
| `permissao.encerrada` | sim | **`pedido`**, **`motivo`**: `respondida` \| `vencida` \| `turno_cancelado` \| `sessao_reiniciou` \| `teto_de_pedidos`; `opcao`, `tipo_opcao`, `quem` (`{pessoa, nome?}` ou `"motor"`), `regra` (resposta por regra da política, M-28) |
| `uso` | não | **`contexto_usado`**, **`janela`**, `custo` `{valor (decimal em texto), moeda}`, `modelo` (revisão 4, P-23: o modelo da resposta, quando o agente diz; do-agente) |
| `turno.fim` | sim | **`turno`**, **`motivo`**: `fim` \| `cancelado` \| `limite_de_tokens` \| `limite_de_passos` \| `recusa`; `tokens` `{entrada?, saida?, total?, cache_lida?, cache_gravada?}` (as duas de cache desde a revisão 3, quando o agente informa) |
| `limite` | sim | **`perfil`**, **`tipo`** (`limitado_5h`, `limitado_semanal`, `limitado`, `limitado_modelo`, `uso`, `credito_aparte`, `EP12-03`), `volta_em`, `janela`, `grupo_cota` (revisão 7, `EP10-06`), `uso_pct` (`0..100`, revisão 7, `EP10-06`), `modelo` (`EP12-03`), `fonte` (`"erro_turno" \| "leitura_uso"`, `EP12-03`) (M-46, M-48) |
| `conta.estado` | sim | **`perfil`**, **`autenticado`** (booleano ou `null`), `falta_login` (M-42), `plano` (descartado se contiver `@`, `EP10-18`), `rotulo` (`EP10-18`: só rótulo não identificador — os 8 primeiros caracteres de `impressao`, nunca e-mail), `impressao` (64 hex, impressão local HMAC-SHA-256, `EP10-18`), `verificacao_pendente`, `host_verificacao` (só nome do servidor), `motivo` (`EP10-06`) |
| `perfil.login` | sim | **`login`**, **`perfil`**, **`estado`**: `aguardando_pessoa` \| `verificando` \| `conferindo` \| `terminou_ok` \| `terminou_erro`; `forma`, `pede_codigo`, `host`, `tentativas`, `motivo` (`EP10-02`; nunca leva endereço completo nem código) |
| `troca` | sim | **`de`** `{perfil, modelo?}`, **`para`** `{perfil, modelo?}`, **`motivo`** (M-47) |
| `fila.mudou` | sim | a `fila` inteira: **`parada`**, `parada_por` (regra P-2, só com a fila parada), `motivo_espera`, **`itens`**. Sai também quando o motor volta e encontra um turno aberto (M-58) ou um anfitrião vivo que não adota (a fila para por `anfitriao_vivo`), junto do `erro`, e quando o `sessao.enviar` que desfaz a parada por queda é entregue direto ao agente (`entregue_agora`, sem passar pela fila): a fila deixou de estar parada, e é por este evento que quem acompanha a sessão sabe |
| `aviso` | sim | **`tipo`**: `compactacao` \| `teto_atingido` \| `nao_pode_acordar` \| `modo_revertido` \| `eventos_retidos` \| `politica_ausente` \| `limites_nao_impostos` \| `config_imposta` \| `agente` \| `outro`; **`de`**: `agente` \| `motor`; **`texto`**; `posicao` (M-25); `detalhes` |
| `lacuna` | sim | **`seq_anterior`**, **`de_hora`**, **`ate_hora`**, **`pedacos`** (quantos não foram gravados), **`bytes`** (M-72); `motivo`: `disco_cheio` quando a perda foi por falta de espaço (revisão 3; sem `motivo`, é o degrau 2) |
| `erro` | sim | **`codigo`**, **`mensagem`**, **`pode_repetir`**, `regra`, `detalhes` |
| `no.estado` | não | o objeto `no_estado` (seção 4.6). No sinal de vida vão só os obrigatórios |

**Sinal de vida (M-9):** `no.estado` a cada **30 segundos**, só com a conexão de pé. Sem conexão não há sinal de vida, e por isso ele não se acumula no disco durante uma queda. Como todo evento, recebe `seq` e é gravado antes de mandar (M-30, M-31). Depois de confirmado, sai pela regra normal do M-34 (P-17).

**Blocos de `ferramenta.conteudo`:**

| `tipo` | Campos | Nota |
|---|---|---|
| `texto` | `texto` | do agente |
| `mudanca` | `mudanca` (abaixo) | M-35 |
| `saida_comando` | `cauda`, `total_bytes`, `completa` | M-36: os últimos 16 KiB enquanto roda; o total vem por `sessao.historico` com `saida_de` |
| `imagem` | `mime`, `tamanho` | só os metadados |
| `outro` | `cru` | conteúdo de tipo que o motor não traduz, cru |

**Mudança comparada (M-35):** `{ caminho, tipo: texto|binario, arquivo_novo?, arquivo_apagado?, tamanho_antigo?, tamanho_novo?, linhas_tiradas?, linhas_postas?, resumida, trechos? }`. Cada trecho traz `{antigo_inicio, antigo_linhas, novo_inicio, novo_linhas, linhas}`, e cada linha `{op: contexto|tirada|posta, texto, antiga?, nova?}`, com o número da linha no arquivo antigo e no novo. São **3 linhas de contexto** em volta. Arquivo binário (com byte nulo nos primeiros 8 KiB, ou que não é UTF-8 válido): `tipo: "binario"`, só tamanhos e nenhum trecho. Teto de **256 KiB** por mudança: passou, vão os trechos que cabem, `resumida: true` e os totais de linhas tiradas e postas do arquivo inteiro.

---

## 6. Resumo do conteúdo de um pedido de permissão (M-26)

**Função:** HMAC com SHA-256 (crates `hmac` 0.13 e `sha2` 0.11), com a **chave de resumo do nó** (32 bytes aleatórios, gerados na instalação, que nunca saem da máquina).

**Bytes:** o rótulo `motor-contrato/resumo-permissao` seguido de um byte `0x00` e dos **bytes exatos do valor de `params`** da mensagem JSON-RPC `session/request_permission`, como chegaram na linha da saída padrão do agente. Do primeiro ao último byte do valor, sem o `\n` do transporte, antes de qualquer análise, máscara, normalização ou reformatação.

```
resumo = "hmac-sha256:" || base64url_sem_preenchimento(HMAC-SHA-256(chave_de_resumo,
 "motor-contrato/resumo-permissao" || 0x00 || params_crus))
```

- O motor calcula **uma vez**, quando o pedido chega, e manda em `permissao.pedida.resumo`. O servidor só devolve o valor.
- O mesmo conteúdo dá sempre o mesmo resumo no mesmo nó. Um byte diferente dá outro resumo.
- A conferência na resposta é feita em tempo constante.
- **Por que com chave:** o `conteudo_cru` que vai ao servidor passa pela máscara do M-38, mas o resumo é do conteúdo sem máscara. Com SHA-256 puro, quem tem o evento poderia testar palpites do segredo mascarado contra o resumo, por exemplo uma senha curta numa URL. Com a chave do nó isso não dá. O HMAC-SHA-256 continua resistente a colisão para quem não tem a chave.
- Por que só `params`: o `id` JSON-RPC é do transporte, não do conteúdo, e o motor já confere sessão, turno e pedido em separado.

**Vetor de teste** (conferido com `openssl dgst -sha256 -mac HMAC`):

```
chave = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f (hex)
params_crus = {"sessionId":"s1","toolCall":{"toolCallId":"c1"},"options":[]}
resumo = hmac-sha256:GRNW5ZiuXuS5xXIiTx1ZTFUktqaAsQuOG5fw1MJgNDA
```

Implementação de referência: `src/resumo.rs`. Leitura dos bytes crus: `motor_acp::ler_linha`.

---

## 7. Credencial dos servidores de ferramentas (M-49, M-50, M-80, M-52)

### 7.1 Princípios

- Cada sessão tem uma credencial **própria** para cada servidor de ferramentas remoto (M-49).
- A credencial vive **só na memória do motor**. Não vai ao disco, a evento, a registro, a linha de comando, a variável de ambiente nem a endereço (M-50, M-38). O motor mascara o valor exato dela em todo texto que grava ou manda (M-38).
- O agente nunca a recebe. Ele fala com uma **ponte local**, e só o motor acrescenta a credencial (M-50).

### 7.2 Emissão e entrega ao motor

1. `sessao.abrir` traz `servidores_ferramentas: [{nome, url, ferramentas}]`. O comando **não** traz credencial. Assim nada secreto passa pelo registro de comandos em disco (M-17).
2. Antes de subir o agente, o motor faz um `pedido` ao servidor pela conexão autenticada:
 `credencial.emitir { sessao, servidor_ferramentas: nome, url, ferramentas }`.
3. O servidor emite a credencial com **escopo fechado** (M-80): este nó, esta sessão, este servidor de ferramentas (a audiência é a `url`, como no indicador de recurso do MCP) e só as `ferramentas` pedidas. Validade de **600 segundos**. O servidor responde em `retorno`: `{ credencial, id, expira_em }`. `credencial` é opaca. `id` não é segredo e serve para revogar.
4. Se a emissão falhar, a abertura falha com `ferramentas.credencial_indisponivel`, sem sessão aberta pela metade.

### 7.3 Ponte local (M-50, M-51)

- O motor cria, por sessão, um soquete Unix em `$XDG_RUNTIME_DIR/motor/s/<sessao>/` (pasta `0700`, soquete `0600`). O motor confere o usuário de quem conecta (`SO_PEERCRED`): tem de ser o dono. Quando o motor consegue impor o grupo de processos da sessão (M-53), também confere que o processo que conecta é daquela sessão.
- Para o agente, cada servidor de ferramentas vira um servidor MCP **stdio**: `{name: nome, command: <caminho do motor>, args: ["ponte-mcp", "--sessao", <sessao>, "--servidor", <nome>], env: []}`. Nada disso é segredo.
- O processo `motor ponte-mcp` passa as mensagens MCP entre a entrada e saída padrão e o soquete, sem mudar nenhuma, e religa sozinho quando o motor reinicia (abaixo). O motor recebe pelo soquete e repassa ao servidor de ferramentas por **Streamable HTTP** (MCP), sobre TLS estrito, com `Authorization: Bearer <credencial>`. Nunca põe a credencial no endereço.
- O motor só repassa chamadas às `ferramentas` pedidas. Outras são recusadas na ponte com erro MCP, sem chegar ao servidor.
- **Reinício do motor com o agente vivo** (ADR-001, `docs/anfitriao.md`): o `ponte-mcp` fica no ar e tenta religar por até **15 minutos**. O motor reabre o soquete quando recebe a credencial nova da sessão adotada; se ela for recusada com o nó conectado, pede de novo depois de 5, 10, 20 e, daí em diante, 30 segundos. Ao religar, o `ponte-mcp` refaz o `initialize` do agente, sem mostrar a ele essa resposta. O que estava em andamento:
  - `tools/call` já enviada: volta como erro MCP `-32002`, dizendo que ela pode ter sido feita. O `ponte-mcp` nunca a repete.
  - `tools/call` feita com o motor fora: espera até 40 segundos e segue quando o motor volta. Passado o prazo, volta como erro `-32002` dizendo que não foi feita, e não sai depois.
  - Consultas (`tools/list` e semelhantes): saem de novo.
  - Agente encerrado, ou os 15 minutos vencidos: o `ponte-mcp` sai.
- Com o adaptador do Claude, a configuração de servidores MCP vai ao CLI pela entrada padrão, porque o motor usa o CLI que vem com o adaptador e tira `CLAUDE_CODE_EXECUTABLE` do ambiente (M-51, tabela de agentes). Mesmo assim, ela não teria segredo.
- **Queda no repasse:** o motor repete o pedido até duas vezes (depois de 350 ms e de 1,1 s) quando a conexão cai antes de ele sair, ou quando ele só consulta (tudo o que não é `tools/call`). `tools/call` que já tinha saído não se repete: volta como erro MCP `-32002`, dizendo que ela pode ter sido feita.

### 7.4 Renovação

- Na metade da validade, o motor pede `credencial.emitir` de novo para a mesma sessão e servidor de ferramentas. Recebe uma credencial nova, passa a usá-la e revoga a anterior (`credencial.revogar` com o `id` antigo).
- Sem conexão com o servidor, o motor segue com a credencial em uso até vencer. Depois disso as chamadas daquele servidor de ferramentas falham com erro MCP, e a sessão continua.
- Motor morto sem aviso: ninguém renova, e a credencial vence sozinha em até 600 segundos (M-80).

### 7.5 Revogação (M-52)

- `sessao.fechar`, reinício do agente da sessão (M-57) ou do motor (M-58): o motor apaga a credencial da memória e manda `credencial.revogar { sessao, ids? }`. Sem `ids`, revoga todas as da sessão.
- O servidor também revoga sozinho as credenciais de uma sessão quando recebe `sessao.estado` `fechada` ou `erro` dela.
- Depois de reiniciar, o motor não tem mais as credenciais antigas. Na primeira conexão ele manda `credencial.revogar { sessao }` para cada sessão que tinha servidor de ferramentas, e uma retomada pede credencial nova.
- **Requisito do servidor de ferramentas (M-80):** recusar credencial vencida, revogada, de outra audiência ou para ferramenta fora do escopo. Isso faz parte deste contrato e é o que o teste 16 confere.

### 7.6 Pedidos da revisão 7: código de login e credencial de agente (`EP10-02`, `EP10-05`)

Para manter segredos fora do registro de comandos em disco (`M-17`) e da tabela de idempotência (`M-15`), o nó usa o mesmo canal de `pedido`/`retorno` em dois novos casos:

- **`perfil.login_codigo`** `{ login, tentativa (1..3) }` → `retorno` `{ codigo }` (linha única, até `2048` bytes). Respondido uma única vez por `(login, tentativa)`; uma segunda chamada recebe `perfil.login_nao_encontrado`. O nó entrega o código diretamente à entrada da CLI de login e zera a memória após o uso.
- **`credencial_agente.obter`** `{ perfil, sessao?, finalidade: "sessao" | "conferir" }` → `retorno` `{ segredo, id }` (ou erro `perfil.credencial_indisponivel`, `pode_repetir: true`). Usado quando o perfil `chave_api` não tem chave local em arquivo e busca a chave no cofre do servidor; o valor fica só na memória do processo do agente (e na máscara do M-38) e é esquecido ao fim do processo.
- **`credencial_cli.obter`** `{ cli: "github" | "wrangler", bilhete }` → `retorno` `{ segredo }` (ou erro `perfil.credencial_indisponivel`). Leo: só depois de um `cli.login` que o servidor mandou a este nó; o bilhete vale uma vez e por 2 min (preso ao nó e à CLI), e o valor é o item do cofre que a pessoa escolheu (auditado sem valor).
- **`chave.resolver`** (revisão 11; neste ramo `REVISAO_CONTRATO` segue 9, a da `main`, e sobe para 11 na junção, depois da revisão 10 do repasse das contas) `{ sessao, nome, executavel }` → `retorno` `{ nome, valor }` (ou erro `chave.recusada`, `pode_repetir: false`). Usado por `orq-chave NOME -- comando`: o agente roda o comando com `ORQ_MOTOR` e o soquete `ORQ_CHAVE_SOQUETE` da sessão (`0600`, conferido por `SO_PEERCRED`); o servidor só entrega item com `uso = processo`, liberado para a conversa da sessão e com a conversa sem leitura externa recente, e audita a abertura sem valor (`processo:<executável>`). O nó põe o valor só no ambiente do filho, entrada fechada, prazo de 10 minutos, e devolve a saída redigida (valor exato, base64, URL e hex); o valor entra na máscara do M-38.

---

## 8. Códigos de erro estáveis (M-16)

O código é estável: não muda de sentido e não some dentro de uma versão do contrato. Código novo só entra em revisão nova. A frase (`mensagem`) é para a pessoa e pode mudar. `pode_repetir` é o padrão do código. O nó pode mandar `false` num caso concreto, nunca `true` num código marcado `false`.

| Código | Pode repetir | Quando |
|---|---|---|
| `contrato.versao_incompativel` | não | sem versão do contrato em comum (M-7) |
| `contrato.mensagem_invalida` | não | mensagem fora do contrato |
| `contrato.mensagem_grande_demais` | não | passou de 16 MiB |
| `contrato.comando_desconhecido` | não | `nome` desconhecido |
| `contrato.campo_invalido` | não | campo ausente ou inválido (`detalhes.campo`) |
| `contrato.chave_ausente` | não | comando que muda estado sem chave (M-15) |
| `contrato.conflito_idempotencia` | não | chave repetida com outro conteúdo (M-15) |
| `comando.interrompido` | não | chave repetida cuja primeira execução parou sem resposta e não está mais em andamento (M-15) |
| `conexao.identidade_servidor_invalida` | sim | servidor não provou ser o do pareamento (M-6, M-67); só local |
| `conexao.desafio_invalido` | sim | desafio ou prova mal formados |
| `conexao.identidade_recusada` | não | servidor não reconhece o nó (M-68) |
| `conexao.identidade_revogada` | não | servidor revogou o nó (M-68) |
| `conexao.credencial_vencida` | sim | credencial de conexão venceu (M-4) |
| `no.desparelhado` | não | nó desparelhado (M-68) |
| `no.armazenamento_cheio` | sim | disco cheio (M-72) |
| `no.armazenamento_falhou` | sim | falha de gravação |
| `no.eventos_retidos` | sim | degrau 1 do M-72: turno novo espera |
| `no.interno` | sim | defeito do motor |
| `politica.ausente` | não | sem política válida (M-11, M-69); `detalhes.motivo` diz por quê |
| `politica.pasta_nao_permitida` | não | pasta fora das permitidas (M-12) |
| `politica.agente_nao_permitido` | não | agente fora dos permitidos |
| `politica.modo_nao_permitido` | não | modo fora dos permitidos |
| `politica.modo_sem_permissao_nao_liberado` | não | modo sem permissão (ou automático) sem liberação explícita (M-14) |
| `politica.teto_sessoes` | sim | teto de sessões acordadas, `teto_sessoes_acordadas` (M-54, P-16) |
| `politica.teto_memoria` | sim | teto de memória (M-76) |
| `politica.limites_nao_impostos` | não | o motor não consegue impor limites e a política não libera abrir assim (M-77) |
| `politica.permitir_sempre_proibido` | não | M-71 |
| `politica.perfis_geridos_nao_liberado` | não | `permitir_perfis_geridos` falso na política local (revisão 7, `EP10-07`) |
| `politica.login_conduzido_nao_liberado` | não | `permitir_login_conduzido` ou `permitir_login_no_agente` falso na política local (revisão 7, `EP10-07`) |
| `politica.importar_perfil_nao_liberado` | não | `permitir_importar_perfil` falso ou pasta fora de `pastas_importacao` (revisão 7, `EP10-07`) |
| `sessao.nao_encontrada` | não | |
| `sessao.fechada` | não | |
| `sessao.em_turno` | sim | `sessao.trocar_perfil` com turno aberto (revisão 7, `EP10-17`; `detalhes.estado`) |
| `sessao.pasta_inexistente` | não | |
| `sessao.reserva_invalida` | não | M-47 |
| `sessao.interrompida_por_reinicio` | sim | M-58 (evento `erro`) |
| `sessao.memoria_estourada` | sim | M-53 (evento `erro`) |
| `sessao.chamada_negada_avancou` | não | M-74 (evento `erro`) |
| `sessao.cancelamento_sem_resposta` | sim | M-74: o grupo de processos foi encerrado (evento `erro`) |
| `sessao.modo_nao_revertido` | sim | M-78 (evento `erro`) |
| `agente.desconhecido` | não | fora da tabela de agentes |
| `agente.nao_instalado` | não | |
| `agente.versao_desconhecida` | não | versão fora das faixas da tabela (M-61) |
| `agente.protocolo_incompativel` | não | agente não fala ACP 1 (M-60) |
| `agente.proibido` | não | M-65 |
| `agente.falhou_ao_iniciar` | sim | |
| `agente.morreu` | sim | M-57 (evento `erro`) |
| `agente.modo_indisponivel` | não | o agente não oferece o modo (M-19) |
| `agente.modo_nao_fixado` | sim | o agente não confirmou o modo (M-18) |
| `agente.recurso_nao_suportado` | não | modelo, esforço, instruções ou anexo não suportados (`detalhes.recurso`); pedido de origem `rotina` em agente sem `rotinas_suportadas` (`detalhes.recurso = "rotinas"`, seção 4.3) |
| `agente.opcao_indisponivel` | não | o agente não oferece o modelo ou o esforço pedido (`detalhes`: `recurso`, `valor`, `oferecidos`). Como no M-19, o motor não abre com outro valor por conta própria. Revisão 2 |
| `agente.opcao_nao_fixada` | sim | o agente não confirmou o modelo ou o esforço pedido. Revisão 2 |
| `perfil.nao_encontrado` | não | |
| `perfil.ja_existe` | não | já existe perfil com esse nome no nó (revisão 7, `EP10-01`/`EP10-07`) |
| `perfil.tipo_nao_aceito` | não | M-40 |
| `perfil.sem_login` | sim | M-42 (vem com `conta.estado`) |
| `perfil.em_uso` | sim | manutenção exclusiva ou remoção com sessões em turno (`detalhes.sessoes_em_turno`) ou sem retomada nativa (`detalhes.sessoes_sem_retomada`) (revisão 7, `EP10-07`) |
| `perfil.em_manutencao` | sim | perfil travado em manutenção (login, importação ou remoção) (revisão 7, `EP10-07`) |
| `perfil.partida_ocupada` | sim | fila de partida serializada do perfil excedeu 60 s (revisão 7, `EP10-07`) |
| `perfil.permissoes_inseguras` | não | pasta do perfil com bit de grupo/outros, link simbólico ou dono diferente (revisão 7, `EP10-07`) |
| `perfil.login_em_andamento` | sim | já existe fluxo de login ativo no nó ou no perfil (revisão 7, `EP10-07`) |
| `perfil.login_nao_encontrado` | não | fluxo de login desconhecido ou tentativa já consumida (revisão 7, `EP10-07`) |
| `perfil.importacao_recusada` | não | origem recusada na importação de perfil (`detalhes.motivo`) (revisão 7, `EP10-04`/`EP10-07`) |
| `perfil.credencial_indisponivel` | sim | falha ao obter chave do agente por `credencial_agente.obter` (revisão 7, `EP10-05`/`EP10-07`) |
| `perfil.sonda_frequente` | sim | sonda `confirmar_desbloqueio` já executada nos últimos `60 s` para este perfil (`EP12-04`) |
| `cli.integridade_violada` | não | CLI do agente com hash divergente ou permissão gravável (`C8-21.3`, revisão 7) |
| `ferramentas.endereco_invalido` | não | endereço que não é `https` |
| `ferramentas.credencial_indisponivel` | sim | seção 7.2 |
| `fila.item_nao_encontrado` | não | |
| `anexo.grande_demais` | não | `tamanho` acima de 100 MiB (revisão 8; `detalhes.teto`) |
| `anexo.sem_espaco` | não | passaria de 1 GiB na sessão, ou o disco encheu (revisão 8; `detalhes.motivo`) |
| `anexo.pasta_indisponivel` | não | a pasta da sessão não aceita o anexo: somente leitura, link simbólico no caminho, criação recusada (revisão 8; `detalhes.motivo`) |
| `anexo.nome_invalido` | não | nome com mais de um componente, caractere proibido, ponto na frente ou fora do tamanho (revisão 8) |
| `anexo.fatia_invalida` | não | fatia fora de ordem, repetida, vazia, acima de 4 MiB, além do tamanho declarado ou com base64 inválido (revisão 8; `detalhes.esperado`) |
| `anexo.resumo_nao_confere` | não | no `fim`, tamanho ou `sha256` diferente do declarado; o arquivo é apagado (revisão 8) |
| `anexo.transferencia_desconhecida` | não | `anexo` que não é a transferência viva da sessão: nunca existiu, venceu ou foi substituída (revisão 8) |
| `repasse.sem_alcance` | não | a sessão não tem concessão viva para usar esta conta por repasse (revisão 11) |
| `repasse.destino_proibido` | não | destino, método, caminho ou consulta fora da lista permitida do provedor (revisão 11) |
| `repasse.grande_demais` | não | corpo do pedido (> 4 MiB) ou resposta (> 64 MiB) acima do teto do repasse (revisão 11) |
| `repasse.tempo_esgotado` | sim | tempo esgotado ao conectar, aguardar primeiro byte, ler partes ou na chamada inteira (revisão 11) |
| `repasse.fornecedor_indisponivel` | sim | erro de rede, TLS, redirecionamento ou resposta inválida do fornecedor no repasse (revisão 11) |
| `repasse.limite` | sim | limite de taxa ou de repasses simultâneos atingido (revisão 11) |
| `conta.teto_pessoa_atingido` | não | teto diário de uso desta pessoa nesta conta atingido (revisão 11 / F7) |
| `no_arquivo.nao_encontrado` | não | arquivo não encontrado na raiz informada em `area.arquivo_ler` |
| `no_arquivo.fora_da_area` | não | caminho fora da raiz permitida da área em `area.arquivo_ler` |
| `no_arquivo.link_nao_seguido` | não | link simbólico recusado durante a resolução confinada de `area.arquivo_ler` |
| `no_arquivo.trancado` | não | item sensível protegido pela política PS-A6 recusado em `area.arquivo_ler` |
| `no_arquivo.fora_do_alcance` | não | deslocamento `inicio` acima do tamanho do arquivo em `area.arquivo_ler` |
| `no_arquivo.grande_demais` | não | arquivo acima do teto permitido para leitura remota (`100 MiB`) |

---

## 9. Padrões que a especificação deixou em aberto

Todos ficam na configuração local do motor (`src/padroes.rs`). O servidor não muda nenhum. Os valores pedidos explicitamente pela entrega vêm primeiro.

### 9.1 Os dois tetos do M-72

| Degrau | Teto (o que vier primeiro) | Efeito |
|---|---|---|
| 1 | **50.000 eventos** ou **64 MiB** não confirmados | turno novo não começa; pedidos esperam na fila com `motivo_espera: eventos_retidos`; `aviso` `eventos_retidos` gravado |
| 2 | **250.000 eventos** ou **256 MiB** não confirmados | pedaços de texto (`mensagem.pedaco`) deixam de ser gravados; ao voltar a gravar, ou antes do próximo evento de estado da sessão, vai um `lacuna` por sessão com o intervalo |

**Por quê:**

- Um turno longo de agente de código gera de centenas a alguns milhares de eventos, a maioria pedaços de texto de 50 a 300 bytes. 50.000 eventos é algo como dez a vinte turnos longos. Isso deixa os turnos em andamento terminarem e uma ou outra fila andar durante uma queda curta do servidor. Numa queda longa, para de criar trabalho que ninguém está vendo e que ninguém pode aprovar, já que as permissões dependem do servidor.
- 64 MiB e 256 MiB limitam o disco mesmo com eventos grandes (mudanças comparadas de até 256 KiB). São valores pequenos perto de qualquer disco de estação de trabalho, e o degrau 2 fica bem abaixo do teto do registro (1 GiB, M-34).
- O degrau 2 só descarta pedaços de texto. Eventos de estado e de ferramenta seguem gravados, porque são o que o servidor precisa pra reconstruir o que aconteceu (M-72).
- **Disco:** abaixo de 256 MiB livres no disco do armazenamento (`reserva_disco_bytes` na configuração local; 0 desliga), vale o degrau 2 qualquer que seja a contagem. Escrita que falha por falta de espaço: o motor cancela os turnos (`session/cancel`), responde `cancelled` às permissões pendentes e emite `erro` `no.armazenamento_cheio` assim que conseguir gravar. A gravação é transacional, então uma falha no meio não corrompe o armazenamento (M-72).
- **Disco cheio, em detalhe (revisão 3).** Conta como cheio a escrita que falha com `ENOSPC`, `EDQUOT` (cota) ou `EFBIG` (teto de tamanho de arquivo). Na primeira falha: (1) toda sessão em turno cancela o turno pela escada do M-74, sem esperar o disco; (2) nenhum turno novo começa (`motivo_espera: disco_cheio`); (3) comando que precisa gravar responde `erro` `no.armazenamento_cheio`, e o pedido de um `sessao.enviar` recusado não entra na fila (M-17). Os eventos de estado da sessão que não couberam ficam em memória, em ordem, e nunca são descartados. Os pedaços de texto que não couberam são contados. A cada 2 s o motor reabre o armazenamento (que volta à última transação confirmada) e tenta gravar o `erro` `no.armazenamento_cheio`, sem `sessao`. Quando consegue, o disco voltou. Cada sessão grava então, antes de qualquer evento novo, um `lacuna` com `motivo: "disco_cheio"` (se perdeu pedaços) e os eventos de estado retidos (por exemplo o `turno.fim` `cancelado`), e a fila volta a andar. Se o motor cair com o disco cheio, o que estava retido em memória se perde, como numa queda comum; o armazenamento continua íntegro.

### 9.2 O prazo do M-74

**5 segundos** entre o cancelamento do turno (`session/cancel`) e o encerramento do grupo de processos da sessão, quando o agente não responde `cancelled` ou segue com a chamada negada.

**Por quê:** o ACP pede ao agente que pare "o mais cedo possível". Um agente bem-comportado para em menos de 1 segundo, e 5 segundos cobrem um processo de ferramenta lento pra morrer. Um prazo maior dá mais tempo a uma chamada que já foi negada e está avançando, que é justamente o caso do M-74. O encerramento é de todo o grupo, com SIGKILL em todos os processos (`cgroup.kill`). Depois vem o evento `erro` `sessao.cancelamento_sem_resposta`.

"Chamada negada avançou" = depois de o motor responder com uma opção de negar, chega `tool_call_update` daquela chamada com estado `in_progress` ou `completed`, ou chega uma mudança de arquivo dela.

### 9.3 O teto do M-75

**50 pedidos** de permissão por turno. O 51º e os seguintes são negados pelo motor (a opção de negar uma vez), com `permissao.encerrada` motivo `teto_de_pedidos` e um `aviso` `teto_atingido`.

**Por quê:** cada pedido é uma decisão de uma pessoa. Passar de 50 num único turno é sinal de laço do agente ou de enxurrada de pedidos pra cansar quem aprova. Nesse ponto aprovar deixa de ser uma decisão de verdade. Um turno legítimo com mais pedidos que isso pode ser retomado com um pedido novo, que zera a contagem. O valor é configurável.

### 9.4 Demais padrões

| Valor | Padrão | Requisito |
|---|---|---|
| prazo de pedido de permissão | 15 minutos (fixado pela especificação) | M-27 |
| janela de idempotência | **7 dias** | M-15 (mínimo 24 h); cobre queda longa do servidor com reenvio |
| validade da credencial de conexão | 600 s (renova aos 2/3) | M-4 |
| validade da credencial de servidor de ferramentas | 600 s (renova na metade) | M-80 |
| reconexão | 1 s, dobra, teto 300 s, ±20% | M-8 |
| sinal de vida | 30 s | M-9 |
| teto do registro de eventos | 1 GiB | M-34 |
| teto de mensagem | 16 MiB | seção 1 |
| teto de mudança comparada | 256 KiB | M-35 |
| cauda de saída de comando | 16 KiB; total guardado até 8 MiB por chamada | M-36 |
| código de pareamento | uso único, 10 minutos | M-2 |

---

## 10. Máscara de segredos e sinais de texto (M-38, M-73)

- **Máscara (M-38):** antes de gravar ou mandar, o motor troca por `[mascarado:<tipo>]`:
 1. os valores exatos das credenciais que ele mesmo entregou a algum processo: chave de API do perfil e credencial de servidor de ferramentas (`<tipo>` = `credencial`). A de servidor de ferramentas sai da lista 10 minutos depois de vencer: ninguém mais a aceita, e cada valor guardado custa uma busca em todo texto;
 2. o que tem forma de segredo: chaves de API com prefixo conhecido, `Bearer …`, tokens JWT, senha em URL (`usuario:senha@`), chaves privadas PEM (`<tipo>` = `forma_de_segredo`).

 O evento que teve máscara leva `mascarado: true`. O `resumo` (seção 6) é calculado antes da máscara.
- **Sinais (M-73):** em comandos, caminhos, endereços, mudanças e pedidos de permissão, o motor lista em `sinais_texto` os campos que têm caracteres de direção de texto (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069), de largura zero (U+200B–U+200D, U+2060, U+FEFF, U+E0000–U+E007F) ou de controle (C0 menos `\t` e `\n`, DEL e C1). Cada entrada é `{campo: ponteiro JSON dentro de dados, tipos: [...]}`. O texto não é alterado.

---

## 11. Evolução do contrato

- **Revisão** (mesma versão): só acréscimo. Campo opcional novo, evento novo, código de erro novo, valor novo numa lista aberta. Quem recebe ignora o que não conhece. Evento de nome desconhecido o servidor confirma e guarda sem interpretar.
- **Versão nova:** qualquer mudança que quebre leitor antigo. O nó pode falar mais de uma versão ao mesmo tempo (`ola_no.versoes`).
- As listas fechadas que vêm da especificação (estados de sessão, motivos de fim de turno, motivos de encerramento de permissão, tipos de opção, origens) só mudam com versão nova da especificação.

---

## 12. Decisões das respostas à primeira entrega

As suposições abaixo foram aceitas em `002-respostas-entrega-1.md` e **deixaram de ser suposição**: valem como regra deste contrato.

| Pergunta | Regra |
|---|---|
| P-1 | `foldhash` (Zlib) e `unicode-ident` (Unicode-3.0) aprovadas em 25/11/2026 (`THIRD-PARTY-NOTICES.md`). Outra licença fora da lista continua pedindo aprovação |
| P-2 | retomada de sessão interrompida: seção 4.3, "Retomada". Vale igual pra morte do agente (M-57). Desde 26/12/2026 a fila parada leva o motivo (`fila.parada_por`): a parada por queda se desfaz com o `sessao.enviar` seguinte, e a parada de propósito segue esperando `fila.soltar` ou `fila.promover` |
| P-3 | o modo `automatico` (o agente decide as permissões) fica na classe do que não pede permissão: só com liberação explícita na política (M-14), nunca padrão |
| P-4 | Claude só com chave de API (`login_no_agente_permitido = false`). **Mudada pela P-26 (a), nona entrega (seção 19):** o Claude aceita também o login feito pela pessoa no próprio agente. **Mudança da especificação (M-40):** provedores de nuvem ficam fora desta versão. O tipo fica previsto na tabela de agentes (`provedores_previstos`), sem implementação e sem teste |
| P-5 | `saida_de` em `sessao.historico` (seção 4.3), com teto de 8 MiB guardados e máscara do M-38 |
| P-6 | configuração imposta: seção 4.6, campo `config_imposta` |
| P-7 | `settingSources: []` por padrão; `carregar_config_pessoal` liga só `user`; `carregar_config_do_projeto` liga `project` e `local` (seção 4.3) |
| P-8 | a credencial de conexão é o estado autenticado do canal (seção 3.4) |
| P-9 | arquivo `0600` em pasta `0700` é o padrão sem Secret Service (seção 3.1) |
| P-10 | origem no `_meta` e no bloco de texto inicial, com neutralização (seção 4.3) |
| P-11 | instalação como serviço de usuário do systemd com `Delegate=yes` e `loginctl enable-linger`. Fora dele o motor cai no M-77 |
| P-12 | faixa de versões estrita: versão fora da tabela recusa sessão com `agente.versao_desconhecida` |
| P-13 | RFCs da IETF liberadas como fonte (`PROVENANCE.md`) |
| P-14 | o lado do servidor do pareamento (seção 3.2) continua como suposição, até a equipe do servidor confirmar |

Dúvidas novas da segunda entrega: `/canal/saida/perguntas.md`, de P-15 a P-19 (respondidas, seção 13).

## 13. Decisões das respostas à segunda entrega

As suposições abaixo foram aceitas em `004-respostas-entrega-2.md` e **deixaram de ser suposição**: valem como regra deste contrato (revisão 2).

| Pergunta | Regra |
|---|---|
| P-15 | o texto do pedido passa pela máscara do M-38 **antes** de ir pra fila, e o agente recebe o texto mascarado, na entrega imediata e na da fila. Passar segredo de propósito ao agente não é caso desta versão |
| P-16 | o teto de sessões da política conta as sessões com o processo do agente de pé, e se chama `teto_sessoes_acordadas` (era `teto_sessoes_rodando`, nome que se confundia com o campo do M-9). `no.estado.sessoes_rodando` conta as sessões em turno, e `no.estado.sessoes_acordadas` (novo) conta as que o teto limita (seção 4.6) |
| P-17 | o sinal de vida é evento numerado, gravado e sujeito ao descarte do M-34 (seção 5.3), até o lado do servidor ser escrito |
| P-18 | as páginas de manual do Linux em man7.org valem como fonte (`PROVENANCE.md`) |
| P-19 | sem `turno.fim` sintético no reinício do motor (M-58). Na morte do agente (M-57) e na escada do M-74, `turno.fim` com motivo `cancelado` |

**Mudança de nome na política (P-16).** Política local escrita antes desta revisão com `teto_sessoes_rodando` passa a ter campo desconhecido e, pela regra da seção 4 (campo desconhecido invalida a política), conta como ausente com o motivo dito (M-11, M-69). Não há instalação real anterior a esta revisão; `docs/instalar.md` já usa o nome novo.

Dúvidas novas da terceira entrega: `/canal/saida/perguntas.md`, a partir de P-20.

## 14. Decisões das respostas à terceira entrega

Respostas de `006-respostas-entrega-3.md` (revisão 4). Onde a resposta diz "muda a especificação", está registrado como mudança.

| Pergunta | Regra |
|---|---|
| P-20 | **Mudança da especificação (M-18):** o fato medido passa a ser "a sessão nasce num modo em que o agente decide sem perguntar à pessoa (`auto`, na versão medida)". O motor segue fixando o modo antes do primeiro pedido. Tabela de agentes: `modo_inicial = "automatico"` |
| P-21 | dois processos por sessão com `settingSources: []`. Tabela: `processos_por_sessao = 2`. A memória por sessão continua a da especificação até ser medida (ver `entrega-4.md`) |
| P-22 | **Mudança da especificação (amplia o M-78):** "permitir sempre" num pedido de escrita é troca de modo autorizada por pessoa, com as travas da seção 4.5. Motivo novo de `sem_efeito`: `modo_aceita_edicoes_nao_permitido` |
| P-23 | sem garantia de modelo nas chamadas internas do agente. O motor fixa o modelo da sessão; o `uso` traz `modelo` quando o agente diz (a chave do `_meta` é dado da tabela de agentes, `uso_modelo_meta`) |
| P-24 | as sondas que sobem o adaptador pela mesma função do motor (`processo::preparar`) cabem no M-43 |
| P-25 | perder os eventos retidos em memória numa queda do motor com o disco cheio é aceitável nesta versão (seção 9.1, "Disco cheio, em detalhe") |

**Revisão 4, o que muda para quem lê:** `sessao.info.origem` e `sessao.info.pedido`, `quem_mudou: motor`, `uso.modelo`, o motivo `modo_aceita_edicoes_nao_permitido`, e `permitir_sempre_proibido` também para a opção retida (antes saía `opcao_invalida`). O número da revisão no código e no esquema tinha ficado em 2 na revisão 3. Os três estão em 4 agora.

**Token de assinatura (pedido em `007-quarta-entrega.md`): não entrou.** Está parado em P-26, por conflito com os termos públicos do fornecedor. A tabela de agentes continua com só `chave_api` para o Claude.

Dúvidas novas da quarta entrega: `/canal/saida/perguntas.md`, a partir de P-26.

## 15. Decisões das respostas à quinta entrega

Respostas de `009-sexta-entrega.md`. As cinco suposições **deixaram de ser suposição** e valem como regra. Nenhuma muda o fio: a revisão segue a 4.

| Pergunta | Regra |
|---|---|
| P-28 | O porte para o Windows entra numa versão nova da especificação, quando for a hora. Windows mínimo: **Windows 10**. Até lá, o esqueleto sai na subida sem conectar, e o motivo fica na saída de erro |
| P-29 | No porte, o agente morre junto com o motor (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), a opção mais fechada |
| P-30 | No Windows, só o dono escreve na política (M-69). No porte, o instalador cria a pasta da política com lista de acesso protegida. Até lá o esqueleto recusa sempre |
| P-31 | Vale o `cargo check` para o Windows com o compilador e o arquivador de faz de conta até haver máquina Windows com o MSVC. O provedor de criptografia não muda |
| P-32 | **Campo opcional novo não muda a revisão do contrato** (seção 11). Por isso `no.estado.sistema` está na revisão 4 |

## 16. O lado do servidor (Caderno 1, sexta entrega)

O servidor do contrato (`crates/servico`, `servico executar`) implementa o lado oposto deste documento. O caderno `CADERNO-1-servidor-do-contrato.md` **confirma** duas suposições que este contrato tinha deixado para a equipe do servidor:

- **P-14 (pareamento, seção 3.2): confirmada** pelas S-12 a S-15 do caderno. O código tem pelo menos 40 bits (o servidor dá 60, em `XXXX-XXXX-XXXX`), vale 10 minutos, é de uso único e só o resumo vai ao banco. No máximo uma tentativa fica aguardando confirmação por código, e uma segunda conexão `parear` com o mesmo código é recusada. A pessoa confirma enviando a impressão digital exata, e uma impressão divergente dá `409` sem consumir o código. São 5 códigos inválidos por endereço em 15 minutos, e depois disso vem recusa imediata. O `recusado` do pareamento vai sem assinatura, como na seção 3.2.
- **P-17 (sinal de vida, seção 5.3): confirmada** pela S-34. O servidor confirma e avança o `ultimo_seq` com `no.estado`, atualiza o último retrato do nó e não grava o sinal de vida entre os eventos de conversa. Do lado do motor nada muda.

Códigos do lado do servidor que não são do fio (`pareamento.codigo_invalido`, `pareamento.tentativa_pendente`, `pareamento.bloqueado`, `pareamento.recusado`) só aparecem no `recusado` do pareamento, que o motor mostra e não interpreta. Desde a parte 2 (sétima entrega), o servidor emite as credenciais da seção 7: só na abertura em voo ou numa sessão ativa, e só para a lista que a abertura trouxe. Fora disso, `credencial.emitir` recebe `retorno` com `ferramentas.credencial_indisponivel` (seção 7.2).

## 17. Decisões das respostas à sexta entrega

Respostas de `010-setima-entrega.md`. Nenhuma muda o fio: a revisão segue a 4.

| Pergunta | Regra |
|---|---|
| P-33 | O servidor usa `redb`, sem SQLite, como mudança registrada do caderno: `estado.redb` e `eventos.redb` substituem os dois bancos; acesso só por tabelas e chaves tipadas; **toda gravação antes de uma confirmação usa `Durability::Immediate`**, e gravação adiada é proibida; fechar os bancos com a última gravação confirmada em disco faz o papel do checkpoint (S-40); a conferência de integridade do T-19 é o `check_integrity` do redb |
| P-34 | O servidor é executável próprio (`servico`), não `motor servico` |
| P-35 | `cargo fmt --check` e `clippy -D warnings` valem para o servidor; o motor segue como está |
| P-36 | Só `127.0.0.1` e `::1` contam como laço local. Qualquer outro endereço, `0.0.0.0` e `::` inclusive, exige TLS 1.3 no próprio servidor, nos dois ouvintes. Certificado e chave de arquivos da configuração, chave `0600`, sem reaproveitar o certificado dos nós; sem TLS fora do laço local o servidor sai com erro, sem ouvinte em claro. O proxy confiável continua só no laço local |
| P-37 | Toda abertura de sessão é serializada por nó |
| P-38 | Os códigos `pareamento.*` ficam fora da lista estável do fio |

## 18. Decisões das respostas à sétima entrega

Respostas de `011-oitava-entrega.md`. Nenhuma muda o fio: a revisão segue a 4. As suposições das P-39 a P-45 viraram regra.

| Pergunta | Regra |
|---|---|
| P-39 | O certificado e a chave de `tls_consumo` são arquivos próprios, diferentes dos do canal dos nós. O emissor não é conferido |
| P-40 | A limpeza nunca apaga eventos de estado, metadados de sessão nem auditoria, e os 365 dias valem como mínimo |
| P-41 | A idade de um evento conta pela hora em que o servidor o gravou. O teto de disco conta o que está guardado, sem compactar o arquivo |
| P-42 | Texto longo dá `413 pedido.texto_grande_demais`. A identidade do proxy confiável segue a regra de origem do cookie. A introspecção fica fora da regra de origem e da taxa por pessoa, e token de pessoa ali dá `401` |
| P-43 | O cliente lento recebe `reconectar` com o último entregue e é desconectado. Ele só o vê quando volta a ler |
| P-44 | O motor grava em lote, e o critério do T-20 fica como está (seção 5.2). O teste normal mede 60 s de processador parado, e a medição de 10 minutos da S-46 roda com `T20_PARADO_S=600` |
| P-45 | Uma abertura que termina em `202` revoga na hora as credenciais provisórias dela |

## 19. Decisões das respostas à oitava entrega e login no próprio agente (nona entrega)

Respostas de `012-nona-entrega.md`. Nenhuma muda o fio: a revisão segue a 4. Os códigos usados já existiam; o que muda é o conteúdo de `detalhes` e quando eles saem.

| Pergunta | Regra |
|---|---|
| P-46 | No nó, a garantia de durável vem do fechamento `Durability::Immediate` do lote. Nada sai antes dele (seção 5.2) |
| P-47 | Resultado de comando que não se consegue gravar sai como erro de armazenamento, nunca sem registro. A alternativa mais fechada |
| P-48 | O servidor grava em lote (abaixo). O critério do T-20 fica como está |
| P-49 | O banco de testes recusa o `motor` e o agente falso mais velhos que o código e compila de novo. Teste de desempenho com binário velho não vale |
| P-26 | Alternativa (a): login feito pela pessoa no próprio agente, para o Claude (abaixo). Muda a P-4 e o M-40 |

**Lote no servidor (P-48, S-32, S-33).**

- O lote de eventos de um nó fica em memória. Ele abre no primeiro evento e fecha **10 ms depois** (prazo declarado; o teto da S-33 é 20 ms), ao chegar a **64 eventos**, ou antes de qualquer outra mensagem do nó (`resposta`, `recebido`, `pedido`, renovação).
- O lote é gravado nos dois bancos, `eventos.redb` e depois `estado.redb`, cada um numa transação `Durability::Immediate`, sem `Durability::None` (P-33). A gravação roda fora dos fios do tokio.
- A `confirmacao` ao nó, a publicação no fluxo ao vivo e a resposta de um comando ao cliente só saem depois dos dois `commit`. A resposta de um comando chega depois de gravado tudo o que o nó mandou antes dela.
- Numa queda do servidor com o lote aberto, nada desse lote foi confirmado nem mostrado. O nó reconecta e manda de novo a partir do `ultimo_seq` gravado.
- Saída por `SIGTERM` ou por conexão substituída fecha o lote antes de sair. Revogação não grava o lote aberto.

**Login feito pela pessoa no próprio agente (P-26 (a); M-40 a M-47).**

- A tabela de agentes marca o Claude com `login_no_agente_permitido = true` e `tipos = ["chave_api", "login_no_agente"]`. O tipo oferecido por padrão continua sendo chave de API.
- O tipo só pode ser usado com `permitir_login_no_agente = true` na **política local** (padrão: falso). O contrato não muda esse valor, e o `no.estado` não o traz. Sem a liberação, o perfil não é criado, e o `sessao.abrir` responde `perfil.tipo_nao_aceito` com `detalhes.regra: "permitir_login_no_agente"`, antes de subir qualquer processo.
- A pessoa entra pelo fluxo do próprio agente, dentro da pasta de configuração daquele perfil (M-44). O motor não vê, guarda, copia nem repassa token nenhum (M-41, M-42). Ele só aponta o agente para a pasta do perfil (`CLAUDE_CONFIG_DIR`). O tipo token de assinatura da quarta entrega continua fora. Vale só o login que o agente grava na pasta do perfil; o `setup-token`, que imprime um token para alguém repassar, não vale.
- **`motor perfil login <perfil>` não é uma tela de login do motor (M-42).** Ele só sobe o agente oficial, sem modificação (M-45), no fluxo dele (`claude auth login`, da tabela). Travas:
 - roda só na linha de comando local do motor. Não é comando do contrato, e o servidor não consegue dispará-lo (essa garantia continua valendo para `motor perfil login`; desde a revisão 7, o login conduzido é um segundo caminho, novo, opcional e fechado pelas chaves locais da política — `EP10-07`);
 - herda o terminal direto (entrada, saída e erro), sem pty nem cano do motor, e sem registro;
 - o executável e os argumentos vêm da tabela de agentes (`credenciais.login`), sem passar por shell;
 - o ambiente é limpo. Leva só as variáveis de terminal, idioma, tela e pasta pessoal (`login::PASSAR`), as fixadas pela tabela e a pasta do perfil. Não leva variável de credencial nem de proxy (P-50);
 - `permitir_login_no_agente` mora na política local.
- Com esse tipo, o processo do agente não recebe nenhuma variável de credencial do Claude, `ANTHROPIC_API_KEY` inclusive. As que existirem no ambiente do motor saem (`ambiente.remover`), e a chave do perfil nem é lida.
- **`conta.estado` vem só do que o agente informa.** Quando o agente responde `auth_required` (`-32000`, ACP) ao `session/new`, sai `conta.estado { perfil, autenticado: false, falta_login: true }`, e o `sessao.abrir` responde `perfil.sem_login`. A sessão não abre. O motor não olha a pasta do perfil para saber se há login, e o `no.estado.perfis` traz `estado: "desconhecido"` para esse tipo.
- **M-47.** Contando o perfil da sessão, a lista de reserva não pode ter dois perfis distintos de login de assinatura do mesmo fornecedor (pelo `fornecedor` da tabela). Se tiver, a resposta é `sessao.reserva_invalida` com `detalhes.fornecedor`, antes de subir o agente. O mesmo perfil com outro modelo, ou perfis de chave de API, podem. A troca pela reserva durante o turno ainda não está feita (P-51). Na revisão 7 (`EP10-07`), a trava da M-47 segue valendo para o campo `reserva`, e a troca entre contas é sempre decisão e comando explícito do servidor (`sessao.trocar_perfil`).

## 15. Revisão 5 (§5.8A — fila prioritária, formulário, troca de perfil e 2º plano)

Mudanças exclusivamente aditivas dentro da versão 1:

- **Prioridade em `sessao.enviar` (`CONV-16, 17`):** campo opcional `prioridade` (`normal` padrão, `furar_fila` ou `entrar_ja` com fallback limpo para `furar_fila`). Quando `entrar_ja` injeta no turno ativo após confirmação do transporte, `situacao` segue no conjunto fechado (`entregue_agora`), com `turno`, `prioridade: "entrar_ja"` e `injetado: true`. Respeita teto de fila (`fila.cheia`) e anti-starvation.
- **Pergunta estruturada (`CONV-50`):** eventos `pergunta.pedida` e `pergunta.respondida` + comando `pergunta.responder` (escolha única, múltipla ou texto livre, distinta de `permissao.pedida`, com ID único anti-replay e erros `pergunta.nao_encontrada` e `pergunta.invalida`).
- **Troca de perfil em sessão aberta (`CONV-30`):** comando `sessao.trocar_perfil` e evento `sessao.perfil_trocado` — reinicia apenas o processo filho do agente com o novo perfil, preservando histórico local e sem vazar credenciais.
- **Trabalho em 2º plano e atividade espontânea (`CONV-88, 90`):** comando `sessao.segundo_plano` e evento `sessao.segundo_plano`, com teto duro de 6 horas (`21.600 s`, erro `sessao.segundo_plano_teto`), bloqueando ociosidade e reinício gracioso automático enquanto ativo.

Ajustes da auditoria do Lote 1 (sem mudar o fio; a revisão segue a 5):

- **Tetos da pergunta estruturada (`CONV-50`).** Título até 512 caracteres, descrição até 4.096, até 64 opções, e em cada opção identificador até 128 bytes, rótulo até 256 caracteres e descrição até 1.024. Pergunta de texto livre não leva opções. Cada sessão tem até 16 perguntas pendentes ao mesmo tempo: a que passa disso não vira `pergunta.pedida`, e sai um `aviso` (`tipo: teto_atingido`, `detalhes.pergunta`, `detalhes.teto`). Definição fora disso é descartada, com o motivo só no registro do motor.
- **`pergunta.responder`.** `opcoes` tem de ser lista de textos e `texto`, texto (ou ausente): tipo errado responde `contrato.campo_invalido` com `detalhes.campo`. O texto livre é conferido como veio e vai mascarado para o evento e para o armazenamento. Se a gravação falhar, a pergunta segue pendente e pode ser respondida de novo.
- **`sessao.segundo_plano`.** O teto de 6 horas conta também no relógio monotônico do motor: relógio de parede que volta não estica o trabalho. Na volta do motor, o que falta nunca passa de 6 horas nem do início gravado mais 6 horas. Se a gravação falhar, nada muda (nem a marca de `no.estado`).
- **`sessao.trocar_perfil`.** A política (válida, agente, pasta, modo e limites) e as credenciais das pontes são conferidas antes de derrubar o agente. Se o agente não subir com o perfil novo, a sessão fica no perfil anterior, sem processo, e sai `sessao.estado { estado: "dormindo", motivo: "troca_de_perfil_falhou" }`; o erro traz `detalhes.perfil_mantido` e `detalhes.estado`.

## 20. Revisão 6 (Anfitrião persistente por sessão e hibernação segura por ociosidade)

Mudanças exclusivamente aditivas dentro da versão 1 (ver também `docs/anfitriao.md`):

- **Presença de visualização (`sessao.presenca`, `muda_estado: false`):** comando leve de lease curto (sem entrada na tabela de idempotência do `redb`, permitindo renovação periódica pela interface).
 - Entrada: `{ sessao, observando: bool, prazo_s?: 1..=120, acordar?: bool, hibernar_se_ociosa?: bool }`.
 - Com `observando: true`, segura a sessão acordada pelo prazo pedido (padrão `30 s`, teto `120 s`) e, se `acordar: true` com a sessão em `dormindo`, acorda o agente sem perder o histórico.
 - Com `observando: false`, libera o lease imediatamente; se `hibernar_se_ociosa: true` ou o prazo de ociosidade já tiver vencido e todos os guardas de segurança permitirem, hiberna a sessão na hora.
- **Fronteira de hibernação segura:** o motor só hiberna uma sessão quando o estado é `livre`, o último turno fechou e foi confirmado no `redb` e no anfitrião, não há aprovações (`permissao.pedida`) nem perguntas (`pergunta.pedida`) pendentes, não há trabalho em 2º plano ativo, ninguém está observando (`observada_ate` vencido ou ausente), não há erro de disco/cancelamento pendente e o agente suporta retomada nativa (`session/resume` ou `session/load`). Consultas de leitura (`sessao.listar`, `sessao.historico`, `fila.listar`, `no.estado`) nunca acordam sessão hibernada.
- **Campos opcionais novos:**
 - `sessao.estado`: `hibernada_em` (RFC 3339 UTC) e `motivo: "ociosidade"` ao hibernar.
 - `sessao.listar`: `hibernada_em` (quando hibernada) e `anfitriao_persistente` (quando sob processo anfitrião vivo).
 - `no.estado` completo: `anfitriao_persistente` (indica se o modo anfitrião destacado está ativo no nó).

## 21. Revisão 7 (Perfis geridos, login conduzido, conferência, importação, credencial por pedido, identidade sem e-mail e rede do nó)

Revisão compatível dentro da versão 1 (seção 11), incorporando `EP10-01` a `EP10-07`, `EP10-17`, a parte de fio da `EP10-18` (Caderno 10 v1.5) e `EP11-06` (Caderno 11 v1.4):

- **`EP10-01` (perfis geridos e `sem_credencial`):** comandos `perfil.criar`, `perfil.gerir` e `perfil.remover`; valor `sem_credencial` acrescentado à lista `tipo_credencial` (`chave_api`, `login_no_agente`, `sem_credencial`); campos opcionais `gerido`, `em_manutencao` e `sessoes_acordadas` em `no.estado.perfis[]`. *Parte modificativa e migração:* a frase de `sessao.abrir.perfil` passa a admitir criação pelo servidor apenas quando `permitir_perfis_geridos = true` na política local (padrão `false`); `sem_credencial` só surge quando um servidor na revisão 7 envia `perfil.criar`.
- **`EP10-02` (login conduzido):** comandos `perfil.login_iniciar`, `perfil.login_ver` (somente leitura, único ponto que entrega endereço e código de dispositivo), `perfil.login_entrada` (sem segredo), `perfil.login_conferir` e `perfil.login_cancelar`; pedido `perfil.login_codigo`; evento de estado `perfil.login` (sem endereço completo e sem código).
- **`EP10-03` (conferência e prova de isolamento):** comando somente leitura `perfil.conferir` (nunca gravado no registro M-17; único ponto que devolve `rotulo` do agente).
- **`EP10-04` (importação de pasta):** comando `perfil.importar` e subcomando local `motor perfil importar <perfil> --de <pasta>`.
- **`EP10-05` (credencial de agente por pedido):** pedido `credencial_agente.obter` com `finalidade` (`sessao` | `conferir`) e erro `perfil.credencial_indisponivel`.
- **`EP10-06` (campos opcionais de verificação e cota):** `conta.estado` ganha `verificacao_pendente`, `host_verificacao` e `motivo`; `limite` ganha `grupo_cota` e `uso_pct`.
- **`EP12-03` (cota por grupo, modelo único, crédito à parte e fonte):** `anuncio.opcoes[].valores[]` (categoria `model`) ganha `grupo_cota` opcional; `limite` ganha `modelo` e `fonte` (`"erro_turno"` | `"leitura_uso"`) e documenta `tipo` em `limitado_5h`, `limitado_semanal`, `limitado`, `limitado_modelo`, `uso` e `credito_aparte`.
- **`EP12-04` (verificação volátil e sonda controlada de desbloqueio):** `perfil.conferir` ganha `ler_url_verificacao`, `confirmar_desbloqueio` (taxa `1/60 s` → `perfil.sonda_frequente`, política local `C12-20`, `--sandbox`, pasta vazia `0700`, sem MCP, recusa de ferramentas/permissões) e resposta estritamente volátil `url_verificacao` (validada por `C10-14`).
- **`EP10-07` (política local e códigos de erro):** chaves `permitir_perfis_geridos`, `permitir_login_conduzido`, `permitir_importar_perfil` (padrão `false`, expostas em `no.estado.politica`) e `pastas_importacao`; novos códigos estáveis `perfil.*`, `politica.*` e `cli.integridade_violada`. *Ordem de instalação:* como campo desconhecido invalida `politica.toml` (P-16), o motor deve ser atualizado para a revisão 7 antes de gravar as chaves novas na política (e removê-las antes de voltar de versão).
- **`EP10-17` (troca de perfil com turno aberto):** `sessao.trocar_perfil` com turno ativo responde `sessao.em_turno` (`pode_repetir: true`, `detalhes.estado`), no lugar do genérico `no.interno`.
- **`EP10-18` (identidade sem e-mail em `conta.estado`):** *parte modificativa e migração:* `conta.estado` ganha `impressao` (`HMAC-SHA-256(chave_resumo, "motor-contrato/identidade-conta\0" || agente || "\0" || rotulo_normalizado)`, 64 hex), `rotulo` leva apenas rótulo não identificador (os 8 primeiros caracteres de `impressao`, nunca e-mail), e `plano` contendo `@` é descartado pelo motor. De nó em revisão anterior à 7, o servidor descarta `rotulo` e `plano` antes de gravar.
- **Plugins §1.13 (revisor sem ferramenta):** comando somente leitura `revisor.perguntar` (nunca gravado no registro M-17), sem código de erro novo (`agente.recurso_nao_suportado` / `agente.morreu` com `detalhes.motivo`). Compatível: servidor que não o usa não muda nada.
- **`EP11-06` (contadores de rede do nó):** campo opcional `rede` em `no.estado` (`{ lido_em, interfaces: [{ nome, rx_bytes, tx_bytes, rota_padrao }] }`, até 16 interfaces lidas sem privilégio).
- **`EP12-01` (turno espontâneo):** campos opcionais `espontaneo` (`bool`) e `motivo_inicio` (`"atividade_espontanea"`) em `turno.inicio`, preservando o conjunto fechado `origem` (`"aplicativo"`, nunca `"pessoa"`).
- **`EP12-07` (saída de `parada_no_limite` e 2º plano interno):** a sessão sai de `parada_no_limite` → `livre` exclusivamente em `sessao.trocar_perfil` bem-sucedido, `sessao.definir` mudando `modelo`, `fila.soltar` e `sessao.enviar` com `origem == "pessoa"` e `fila_parada == false`; `segundo_plano_interno` (comandos promovidos após `prazo_comando_turno_s`) e `segundo_plano_externo` (comando explícito `sessao.segundo_plano`) são mantidos em slots separados sob o mesmo teto duro de `21.600 s`, e `sessao.parar` em `Ocioso` com comando promovido envia `session/cancel` (+ `M-74`) e encerra ambos os leases.

## 22. Revisão 8 (anexo gravado pelo servidor na pasta da sessão)

Só acréscimo; leitor da revisão 7 continua valendo.

- **Tetos do nó:** 10 GiB de anexos somados nas sessões abertas e 1 GiB de disco livre de reserva (constantes `ANEXO_MAX_NO_BYTES` e `ANEXO_RESERVA_LIVRE_BYTES`).
- **Comando `sessao.anexo_gravar`** (seção 4.3): o servidor entrega ao nó, em fatias, um arquivo que a pessoa anexou na conversa. O arquivo fica em `.orq-anexos/<sessao>/` dentro da pasta da sessão e entra no pedido como `arquivo_na_pasta`.
- **`no.estado.recursos`:** lista dos comandos opcionais que o nó aceita. O servidor só manda `sessao.anexo_gravar` a quem o anuncia.
- **Códigos novos:** `anexo.grande_demais`, `anexo.sem_espaco`, `anexo.pasta_indisponivel`, `anexo.nome_invalido`, `anexo.fatia_invalida`, `anexo.resumo_nao_confere`, `anexo.transferencia_desconhecida`.
- **`anexo` do tipo `arquivo_na_pasta`** aceita `nome`, `mime`, `tamanho` e `midia_id` opcionais, guardados e devolvidos como vieram.
- **Sem imagem embutida nova:** o tipo `imagem` não muda.

## 23. Revisão 9 (carga do nó para distribuição de trabalho)

- **Bloco `carga` em `no.estado`** (seção 4.6), opcional, também no sinal de vida de 30 s. Só acréscimo: servidor que não o conhece ignora; servidor na revisão 9 trata nó sem `carga` como de carga desconhecida (fica fora da redistribuição, sem mudar o que já era dele). Desenho em `docs/distribuicao-entre-nos.md`.

## 24. Revisão 11 (repasse de chave de API compartilhada — F8)

A revisão 10 está reservada à multi-instalação. Só acréscimo; nenhum comando ou evento existente muda de forma obrigatória. Desenho em `docs/contas-compartilhadas.md` (§2.9).

- **Anúncio do nó:** `no.estado` ganha `revisao_contrato` (inteiro, 11) e o recurso `repasse` em `no.estado.recursos`. O servidor só cria perfil de repasse em nó que anuncia esse suporte; nó antigo recebe recusa normal da rota (`422 conta.compartilhamento_indisponivel`, `motivo: "no_desatualizado"`), sem erro de protocolo.
- **Perfil de repasse:** `perfil.criar` aceita o booleano opcional `repasse: true` com `tipo: "sem_credencial"`. Nenhuma chave de API fica no nó; o motor abre um ouvinte local `127.0.0.1:0` por sessão com segredo aleatório de 32 bytes no caminho (`/r/<segredo>`) e passa ao agente o endereço base e a chave fictícia fixa `repasse`.
- **Pedidos do nó:**
 - `repasse.abrir` `{ sessao, perfil, id_repasse, metodo, caminho, consulta?, cabecalhos, corpo_b64? }` → `{ status, cabecalhos, fluxo, corpo_b64?, fim }`. Cabeçalhos são filtrados pela lista do provedor no motor e de novo no servidor; cabeçalho de autenticação do agente é descartado. Nó novo contra servidor antigo trata `contrato.comando_desconhecido` como repasse indisponível e devolve HTTP 503 no ouvinte local sem derrubar a conexão do nó.
 - `repasse.ler` `{ id_repasse, seq }` → `{ partes, seq, fim, erro? }` (long-poll de até 25 s, partes de até 256 KiB).
 - `repasse.cancelar` `{ id_repasse }` → `{}` (quando o agente fecha a conexão ou a sessão encerra).
- **Códigos de erro novos:** `repasse.sem_alcance`, `repasse.destino_proibido`, `repasse.grande_demais`, `repasse.tempo_esgotado`, `repasse.fornecedor_indisponivel`, `repasse.limite`, `conta.teto_pessoa_atingido`.

## 25. Lembrete da própria conversa (campo opcional, sem revisão nova)

Só acréscimo: campo opcional novo não muda a revisão (P-32), que segue a 11. A lista fechada de origens não muda.

- **`sessao.enviar.lembrete_proprio`** (booleano opcional, seção 4.3): com `origem: "rotina"` e o valor `true`, o motor aceita o pedido em agente sem `rotinas_suportadas` que tenha `lembrete_proprio_suportado = true` na tabela de agentes. Sem o campo, a recusa de rotina (`agente.recurso_nao_suportado`, `detalhes.recurso = "rotinas"`) é a mesma de antes, na abertura e no envio.
- **Tabela de agentes:** capacidade `lembrete_proprio_suportado` (padrão `false`), à parte de `rotinas_suportadas`: uma não liga a outra. Hoje só o `antigravity` a tem.
- **Compatibilidade:** motor anterior ignora o campo e recusa o pedido como rotina; servidor anterior nunca o manda. Nos dois casos o comportamento é o de antes.
