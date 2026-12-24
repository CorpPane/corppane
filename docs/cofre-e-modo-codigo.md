# Cofre e MCP em modo código: levantamento e desenho

> **Atualização (23/12/2026):** As fatias de ligação do cofre/modo código (N1–N12), **F14 (Proton Pass via `pass-cli` oficial)** — incluindo resolução ao vivo de `pass://<Cofre>/<Item>/<Campo>`, listagem de metadados (`GET /api/v1/conexoes/cofres/{id}/itens`), `orq.chave.listar()` e preenchimento seguro de senha no navegador (`orq_chrome` `preencher_cofre` na extensão Chrome `v0.5.2`) — já estão implementadas. O levantamento histórico abaixo documenta o estado original de 08/12/2026 e o desenho das fatias.

Data: 08/12/2026. Base: `main` em `2dd574c`. Começou como levantamento e desenho; o estado de cada fatia no ramo
`feat/nucleo-cofre-codemode-20261208` está em §5.1, e o desenho de F13 e F14 em §8 e §9.

Pedido do Leo: um cofre de senhas, envs e MCPs conectados, de onde os agentes **usam sem ver**; e MCP
sempre em **modo código**: o agente sabe que o conector existe e está autorizado, e quando precisa escreve um
script que chama o conector como API, filtra no sandbox e devolve à conversa só o que interessa.

A leitura do pedido feita pela coordenação (A = cofre; B = modo código como padrão) **confere** com o código, com uma
correção importante: o modo código do núcleo já está quase todo pronto no domínio, mas **não chega a nenhum
agente em produção** (§1.2, itens N1–N3). O primeiro trabalho é ligar, não construir.

---

## 1. O que existe

### 1.1 Existe e funciona de ponta a ponta

| # | O quê | Onde |
|---|---|---|
| E1 | Cifra do cofre: AES-256-GCM, chave derivada por HKDF-SHA256 por escopo (`Global`, `Time`, `Pessoa`, `Personalizado`), AAD amarrando versão e escopo, formato `v2` com sal único, leitura de `v1` legada | `crates/fundacao/src/cofre.rs:1-6`, `:24-31`, `:81-96` |
| E2 | Chave-mestra: `cfg.chave_cofre` ou `cofre.key` gerado (32 bytes aleatórios em hex, arquivo `0600`, `O_NOFOLLOW`) na pasta de dados | `crates/servico/src/nucleo_estado.rs:758-762`, `:226-251` |
| E3 | Cofres e chaves (C5) na `/api/v1`: listar cofres, chaves (só `sufixo_mascarado`) e pedidos; criar cofre `local_hkdf`; apagar cofre; testar cofre local; acessos; criar, trocar valor, mover e apagar chave; guardar/dispensar pedido. Prova: titular (pessoal) ou Nível 3 (time/restrito/app); idempotência com HMAC do corpo | `crates/servico/src/c5_cofres.rs:7-30`, rotas em `crates/servico/src/api_v1.rs:320-336` |
| E4 | Esquema: `cofres_externos` (provedor `local_hkdf`/`proton_pass`/`onepassword`, escopo `pessoal`/`restrito`/`time`), `chaves_cofre` (escopo `pessoal`/`restrito`/`time`/`app`, `tipo_valor` `secreto_local`/`referencia_externa`, `expira_em`, `rotacionado_em`, `ON DELETE RESTRICT`), `chaves_pedidos` (TTL 24 h) | `crates/fundacao/migracoes/nucleo/050-agentes-contas-e-limites.sql:16-35`, `:57-77`; `051-cadernos-backend.sql:3066-3081` |
| E5 | Resolução de chave por nome com ordem pessoal → restrita → time, 403 para restrita sem acesso, auditoria `chave/resolver` com resultado (sem valor) | `crates/arquivos-eventos/src/c5/repositorio.rs:12051-12243` |
| E6 | Conectores MCP por endereço (Streamable HTTP), com guarda SSRF R12, DNS fixado, sem redirecionamento, leitura limitada e máscara de segredo | `crates/conectores/src/mcp_cliente.rs:1-3` |
| E7 | Segredos de conector cifrados por origem (`EscopoCofre::Personalizado`), conferência de origem dentro do pacote cifrado | `crates/conectores/src/conectores.rs:1125-1178` |
| E8 | Níveis por funcionário `leitura`/`aprovar`/`livre`, lista de ferramentas permitidas, pedido S-24 com resumo preso aos argumentos, aprovação/negação na `/api/v1` | `crates/conectores/src/conectores.rs:286`, `crates/servico/src/c7_conectores.rs:1-41` |
| E9 | Sandbox do modo código: QuickJS (`rquickjs`) + transpilação TS (`oxc`), sem rede nem disco (só RPC ao host), 32 MiB, 500 ms de CPU, 45 s de prazo, 25 chamadas (4 em paralelo), 3 execuções simultâneas, 24 KB de retorno, 80 logs | `crates/codemode/src/sandbox_codigo.rs:41-54` |
| E10 | SDK dentro do sandbox: `conectores.listar/buscar/usar/pedido` e `conectores.<slug>.<ferramenta>`, com assinaturas TS compactas geradas do esquema (`esquema_para_ts`) | `crates/codemode/src/codemode.rs:30-40`, `crates/conectores/src/esquema_para_ts.rs:71`, `:208`, `crates/conectores/src/conectores.rs:3714-3855` |
| E11 | Contaminação (taint): leitura de conector/drive/wiki/chrome/servidor marca a execução; depois disso `orq.falar/abrir/mandar/entregar/...` e escrita `livre` em **outro** conector são recusadas; retorno cercado em `<resultado-de-codigo fontes=...>` com aviso de "dado, não ordem"; a marca dura 2 h por conversa | `crates/codemode/src/codemode.rs:28`, `:496`, `:735-760`, `:766-905`, `:1066-1093` |
| E12 | Resumo do excesso: retorno acima de 24 KB vira formato/amostra para o agente filtrar no código | `crates/codemode/src/codemode.rs:276`, `:704-712` |
| E13 | Auditoria de cada execução (`registro`, ação `codigo-executar`, chamadas, ms, fontes externas) | `crates/codemode/src/codemode.rs:549-566` |
| E14 | Ponte MCP do motor: para o agente, cada servidor de ferramentas vira MCP stdio `motor ponte-mcp`; credencial por sessão só na memória do motor, 600 s, renovada e revogada; servidor emite/revoga (S-25 a S-28) | `docs/contrato.md:465-495`, `src/sessao.rs:1115-1130`, `src/main.rs:159`, `crates/servico/src/ferramentas.rs:1-13` |
| E15 | MCPs do claude.ai desligados no Claude da sessão (`ENABLE_CLAUDEAI_MCP_SERVERS=false`): nada de fora injeta esquema por trás | `src/processo.rs:840-862` |

### 1.2 Existe mas não está ligado

Ordenado por gravidade para este pedido.

| # | O quê | Onde | Efeito |
|---|---|---|---|
| **N1** | **Nenhuma sessão de agente recebe o MCP `orq_*`.** `registrar_token_mcp` só é chamado em testes; `/api/orq/mcp` autentica só por esse mapa em memória. A conversa aberta pelo núcleo (`nucleo_despachante::abrir`) não manda `servidores_ferramentas`, e a tela de nova sessão também não | `crates/servico/src/nucleo_estado.rs:1341`, `:1385`; `crates/servico/src/nucleo_rotas_mcp.rs:70-74`; `crates/servico/src/nucleo_despachante.rs:451-520`; `crates/servico/web/ativos/js/lazy/novaSessao.js:2` | O modo código, os conectores e as 26 ferramentas não chegam a agente nenhum. A credencial S-25 (E14) e o token do `/api/orq/mcp` são dois mundos sem ponte |
| **N2** | **Catch-all que finge sucesso** no MCP: qualquer ferramenta sem ramo em `PortaFerramentaMcpReal` responde `{"ok":true,"ferramenta":…}` sem fazer nada. Cai aqui `usar` (conectores), `mandar`, `abrir`, `entregar`, `ler`, `parar`, `falar`, `perguntar`, `revisar`, `subida`, `escopo`… | `crates/servico/src/nucleo_estado.rs:1816-1821` (o mesmo padrão em `:1592`, no desktop) | Pior que 501: o agente acha que agiu. Tem de virar erro fechado antes de N1 ser ligado |
| **N3** | MCP `conectores` ignora `conector`, `busca` e `esquema` (só lista); o domínio que atende os três existe (`ver_pelo_chat`) | `crates/servico/src/nucleo_estado.rs:1737-1748`; `crates/conectores/src/conectores.rs:2308`; esquema da ferramenta em `crates/mcp/src/mcp.rs:1083-1100` | Sem descoberta sob demanda pelo MCP direto |
| N4 | `ServicoCodeMode` nasce com despachante `None`: `orq.*`, `memoria`, `drive`, `wiki`, `rotinas`, `fiscal`, `computador`, `chrome`, `desktop` dentro do script dão `501` | `crates/servico/src/nucleo_estado.rs:905-917`; `crates/codemode/src/codemode.rs:758-763` | Só `conectores.*` e `orq.servidor` funcionam no script |
| N5 | Máscara de segredo do modo código vazia: `com_segredos_mascarar` nunca é chamado | `crates/codemode/src/codemode.rs:544`; ausente em `nucleo_estado.rs:905-917` | `mascarar_segredos_texto` roda sobre lista vazia |
| N6 | `ServicoConectores` sem entregador nem sino (`None, None`) | `crates/servico/src/nucleo_estado.rs:894-903`; `crates/conectores/src/conectores.rs:1088-1092`, `:3225-3229` | Pedido aprovado na tela não volta à conversa (`indisponivel`); ninguém é avisado de pedido novo pelo sino do domínio |
| N7 | Domínio inteiro de cofre sem consumidor: `nucleo_conectores::c5_cofres` (resolução `orq-chave` com profundidade 2 e ciclo, `RedatorSegredos`, pedir/guardar chave, matriz C5-40) | `crates/conectores/src/c5_cofres/mod.rs:3-15`; `pedidos_e_chaves.rs:1062`, `:2024` | Só os testes do crate usam. Ao ligar, escolher **um** dos dois domínios C5 (este ou o do `arquivos-eventos`), não manter os dois |
| N8 | `resolver_chave_por_nome` (E5) sem rota nem chamador | `crates/arquivos-eventos/src/c5/repositorio.rs:12051` | Agente não tem como usar chave do cofre |
| N9 | `criar_pedido_chave` sem chamador: nenhuma ferramenta `pedir_chave` no núcleo | `crates/arquivos-eventos/src/c5/repositorio.rs:12246` | A seção "Pedidos de chave" da tela nunca enche; o texto vazio da tela diz "quando um agente pedir uma chave" (`n4t-conexoes.js:570`) |
| N10 | Tela × API divergentes nas chaves: a tela lê `agentes`, `vence_em`, `cofre`, `rotacionada_em`; a API manda `expira_em`, `cofre_id`, `rotacionado_em` e nada de agentes | `n4t-conexoes.js:620-632`; `crates/arquivos-eventos/src/c5/repositorio.rs:3134-3150` | "Vence em" nunca aparece, "Trocada em" vazio, selo do cofre vazio, "Onde é usada" sempre vazio |
| N11 | Compositor manda `POST /conexoes/chaves` com `{nome, valor, cofre?}`; a rota exige `escopo` e `cofre_id` e recusa campo desconhecido | `crates/servico/web/ativos/js/lazy/n3a-compositor.js:171-176`; `crates/servico/src/c5_cofres.rs:1066-1083` | "Guardar no cofre" a partir do texto colado falha sempre (400) |
| N12 | Botões desligados com rota pronta: **Trocar** e **Mover de cofre** (rota `PUT /chaves/{id}` ligada desde a B1); **Permitir/Negar** pedido de conector (rota `.../pedidos/{id}/responder` ligada) | `n4t-conexoes.js:631`, `:633`, `:92-93`; `c5_cofres.rs:19-21`; `c7_conectores.rs:12-13` | Pura tela |
| N13 | Tela chama rota que não existe: `POST /conexoes/conectores`, `POST /conexoes/conectores/{id}/testar`, `POST/PATCH/DELETE /conexoes/integracoes*`, `.../reconectar` | `n4t-conexoes.js:112`, `:160`, `:204`, `:225`, `:233`, `:277`; ausentes em `api_v1.rs:526-533` (anotado em `c7_conectores.rs:67-68`) | Cadastro de conector só pelo caminho antigo `/api/orq/conectores` (`nucleo_rotas_api.rs:233-244`) |
| N14 | "Em breve" por decisão do Leo: sincronizar cofre, Proton Pass, 1Password, revogar chave de agente | `n4t-conexoes.js:574`, `:653`, `:672` | Mantidos como fase posterior (§2.8) |
| N15 | Rotação da chave-mestra existe (`Cofre::com_rotacao`) e não é usada: produção usa `Cofre::novo` (versão 1 fixa) | `crates/fundacao/src/cofre.rs:128`; `nucleo_estado.rs:762` | Não há como trocar a chave-mestra sem perder tudo |
| N16 | Limiar divergente: a configuração aceita chave do cofre com ≥ 16 caracteres; o `Cofre` exige ≥ 32 e nasce **inativo** em silêncio entre 16 e 31 | `nucleo_estado.rs:758-760`; `cofre.rs:22`, `:63` | Cofre parado sem erro na subida |
| N17 | Marca de contaminação por conversa só em memória | `crates/codemode/src/codemode.rs:487-532` | Depois de reiniciar, script da conversa que já leu dado externo nasce limpo (abre, não fecha) |
| N18 | Nulos de produção vizinhos (fora deste escopo, registrados): `HostChromeNulo`, `HostReleaseNulo`, `HostNuvemNulo` | `nucleo_estado.rs:1068`, `:1083-1089`, `:1104` | — |

### 1.3 Não existe

| # | O quê |
|---|---|
| X1 | Item de cofre do tipo **env** e do tipo **conexão de MCP/OAuth**; os segredos de conector moram em `conectores.segredos`, fora de `chaves_cofre` (a tela mostra `chave_nome: null` fixo, `c7_conectores.rs:47`) |
| X2 | **Alcance por área** no cofre: `cofres_externos` e `chaves_cofre` não têm `area_id`; conector é sempre `escopo:"equipe"` |
| X3 | **Uso de chave pelo agente**: nem intermediado pelo servidor, nem injetado em comando (não há `orq-chave` no motor: nenhum resultado em `src/`) |
| X4 | Redator de segredo alimentado pela sessão (valores resolvidos + variantes base64/URL/hex) aplicado a saída de script, resultado de conector e transcrição |
| X5 | Fluxo **OAuth** de conector MCP (a tela pede; o núcleo não tem) |
| X6 | **Índice curto** pronto para o contexto (nome, uma linha, custo, autorizado) e interruptor **modo código × direto** por conector, área ou conversa |
| X7 | Classificação de ferramenta que **gasta** ou **envia** (hoje só `leitura` e `destrutiva`, `conectores.rs:630-640`) |
| X8 | Concessão por agente/funcionário para chave (o "Revogar" da tela não tem modelo por trás) |
| X9 | Sincronia com cofre externo: **Proton Pass (`pass-cli`) implementado em 23/12/2026** (F14, `cofre_externo.rs` + `GET .../cofres/{id}/itens` + `preencher_cofre` v0.5.2); 1Password (`op`), LastPass e Bitwarden seguem na fase seguinte |

---

## 2. Cofre

### 2.1 Modelo

Um item de cofre é sempre uma linha de `chaves_cofre` (não criar tabela paralela). O que falta vira colunas:

| Campo | Valores | Para quê |
|---|---|---|
| `tipo` (novo) | `senha` · `env` · `api` · `oauth` | `senha`: usuário+senha de site (navegador); `env`: variável que algum comando precisa; `api`: token de serviço HTTP; `oauth`: tokens de conexão MCP (acesso + renovação) |
| `uso` (novo) | `intermediado` (padrão) · `processo` | Ver §2.3. `processo` é escolha explícita, com aviso |
| `alvos_json` (novo) | lista de origens `https://host[:porta]` e/ou `conector:<slug>` | Onde o servidor aceita pôr o valor. Vazio = não sai do servidor |
| `area_id` (novo, nulo) | área ou nulo | Nulo = vale para todas as áreas do dono |
| `escopo` + `dono_ou_app_id` (já existem) | `pessoal` (pessoa) · `time` (instalação) · `restrito` (lista de acesso do cofre) · `app` | O "dono": pessoa, time/instalação, app |

**Dono e concessão** vêm do mesmo modelo da frente de contas compartilhadas (`feat/nucleo-contas-compartilhadas-20261208`;
`docs/contas-compartilhadas.md` ainda não existe naquele ramo, que hoje está igual à `main`). Decisão: uma tabela
única de concessões serve as duas frentes — `concessoes(recurso_tipo ['conta'|'chave'|'conector'], recurso_id,
a_quem_tipo ['pessoa'|'funcionario'|'area'], a_quem_id, area_id?, nivel, criado_por, criado_em, expira_em?,
revogada_em?)`. **Quem escrever primeiro cria; a outra frente adota.** Se a de contas criar com outro nome, este
desenho segue o dela. O "Revogar" por agente da tela (N14) é `revogada_em` numa linha dessa tabela.

Segredo de conector (hoje `conectores.segredos`, E7) passa a ser referência a item `api` ou `oauth` do cofre
(`conector_chaves(conector_id, chave_id, onde ['cabecalho'|'consulta'], nome)`), com migração preguiçosa: na primeira
abertura com sucesso do pacote antigo, grava no cofre e zera o campo. Assim a tela mostra `chave_nome` de verdade e
a rotação de uma chave vale para o conector sem redigitar.

### 2.2 Cifra em repouso e chave-mestra

- Mantém E1 (`v2`, HKDF por escopo). Nada de derivação à mão fora do `Cofre`.
- Chave-mestra hoje: arquivo `cofre.key` `0600` **na mesma pasta de dados do banco** (E2). Quem copia a pasta de
 dados leva banco e chave juntos. Padrão novo: ler da credencial do systemd (`LoadCredential=`/`$CREDENTIALS_DIRECTORY`)
 quando houver; senão, o arquivo atual. O instalador passa a gravar a chave fora da pasta de dados.
- Rotação: configuração com versão ativa + anteriores → `Cofre::com_rotacao` (N15); tarefa de manutenção re-cifra
 em lotes para a versão ativa e informa quantos faltam; a anterior sai da configuração quando o contador zera.
- Corrigir N16: recusar na subida chave entre 16 e 31 caracteres, com mensagem.

### 2.3 Como o agente usa sem ver (de frente)

Há dois jeitos, e eles **não** dão a mesma garantia.

**(a) Intermediado pelo servidor — padrão.** O valor abre só no processo do servidor e vai direto para o destino:
- conector MCP: o servidor põe o cabeçalho ao chamar o conector (já é assim, E7);
- chave `api`: no modo código, `orq.http({ chave: "NOME", url, metodo, corpo })` — o servidor confere que a origem
 da `url` está em `alvos_json`, põe `Authorization` (ou o cabeçalho configurado), chama pelo cliente SSRF R12 e
 devolve a resposta **contaminada** (fonte `http:<host>`). O script e o agente nunca têm o valor. Exfiltração exige
 que o próprio destino autorizado devolva o segredo; o redator (§2.4) cobre esse caso.

**(b) Em processo — só com `uso = processo`.** Para CLI que só aceita variável (`gh`, `aws`, um script da casa): o agente
roda `orq-chave NOME -- comando args` (subcomando novo do motor). O motor pede `chave.resolver` ao servidor (rota nova
sobre E5, auditada, só para a sessão e a área da conversa), põe `NOME=valor` **só no ambiente daquele filho**, espera e
devolve a saída pelo redator. Sem `-- comando`, recusa: não imprime o valor. Como ficou (F12): o agente recebe
`ORQ_MOTOR` e `ORQ_CHAVE_SOQUETE` no ambiente e roda `"$ORQ_MOTOR" orq-chave NOME -- comando`; `chave.resolver` é um
pedido do nó pelo canal (não rota HTTP); a saída volta inteira no fim (sem fluxo contínuo), até 1 MiB por saída, com
prazo de 10 minutos.

Sem fingir: num agente com shell, (b) **é visível ao agente se ele quiser** — `orq-chave X -- sh -c 'echo $X | base64'`,
gravar num arquivo, ler `/proc/<pid>/environ` do filho (mesmo usuário), mandar para um servidor qualquer. O redator pega
as formas óbvias, não todas. Por isso: (b) é opt-in por item, a tela avisa "o agente consegue ler este valor", cada
resolução é auditada com sessão, comando (só o nome do executável) e área, e chave `processo` nunca é concedida a conversa
contaminada. Na F12 a conversa que leu dado de fora dentro do prazo da marca do modo código é recusada, sem caminho de ok
da pessoa por ora (fica para quando a tela de aprovação existir). Chave que não pode vazar fica em (a).

`senha` (login de site) segue o caminho do navegador conduzido: o navegador recebe o valor do servidor
(`preencher <campo> <CHAVE>`), o agente só o nome. Fica para a frente do navegador; aqui só o tipo.

### 2.4 Redator

Um redator por sessão, alimentado pelo servidor com cada valor que abriu para ela (segredo de conector, chave
resolvida, token OAuth) e as variantes: texto puro, base64 (padrão e URL), URL-encoding e hex. Reaproveita
`RedatorSegredos` (`pedidos_e_chaves.rs:2024`, mínimo de 8 bytes) e alimenta `com_segredos_mascarar` (N5). Aplica em:
retorno, logs e erros do script; resultado de conector (antes de ir para a conversa ou para a entrega do pedido);
saída do `orq-chave`; e, pelo motor, na transcrição (o motor já mascara a credencial dele, M-38). Valor nunca vai a
evento, auditoria ou idempotência (já é a regra do C5, `c5_cofres.rs:60-63`).

### 2.5 Auditoria

Toda abertura de valor gera linha de auditoria sem valor: quem (pessoa, agente, sessão, conversa, área), o quê (chave
id/nome, conector), como (`intermediado:<host>`, `processo:<executavel>`, `conector:<slug>`), resultado. E5 já grava
`chave/resolver`; o resto usa o mesmo `registrar_auditoria_c5`. A tela "Onde é usada" (N10) passa a ler isso
(agentes que usaram nos últimos 30 dias) mais as concessões.

### 2.6 Rotação e revogação

- Trocar valor: `PUT /chaves/{id}` já existe; só ligar o botão (N12). O conector que referencia a chave usa o valor
 novo na próxima chamada.
- Vencimento: `expira_em` já existe; aviso no sino 14 dias antes (a tela já tem o texto).
- Revogar acesso de um agente: `concessoes.revogada_em`; a sessão aberta perde o acesso na próxima resolução.
- Apagar: já existe, com `409` se uma conta de agente depende (`c5_cofres.rs:79-80`).

### 2.7 Pedir chave

Ferramenta `pedir_chave` no MCP `orq_*` sobre `criar_pedido_chave` (N9): o agente diz nome, serviço e para quê; a
pessoa guarda na tela (fluxo já ligado, E3); o agente recebe só "guardada". Nunca pedir valor no chat.

### 2.8 Cofres externos (fase posterior, opcional)

Proton Pass e 1Password ficam "Em breve" (decisão do Leo). Quando entrarem: só **referência** (`op://…`, `pass://…`,
`tipo_valor = referencia_externa`, já previsto em E4), resolvida no servidor na hora do uso, sem cópia local; teste
real contra o provedor antes de salvar a credencial do cofre (`C5-40.2`). Sincronia nos dois sentidos fica fora.

---

## 3. MCP em modo código como padrão

### 3.1 O que entra no contexto do agente

Só um servidor MCP, `orq`, pela ponte do motor (E14). No `tools/list` dele, no modo padrão:

- `orq_codigo` (script), `orq_conectores` (índice e descoberta), `orq_usar` (chamada única), `pedir_chave` e as
 ferramentas `orq_*` de coordenação que já existem;
- **nenhuma** ferramenta de conector de fora.

O índice vem de `orq_conectores` sem argumentos (e, curto, nas instruções da sessão): por conector, uma linha
`slug · nome · o que faz (≤ 80 caracteres) · N ferramentas liberadas · nível · autorizado? · custo`. Custo = média de
bytes do resultado nas últimas chamadas daquele conector, em faixas (`baixo` < 2 KB, `médio` < 20 KB, `alto`), ou
`?` sem histórico. Nada de esquema.

### 3.2 Descoberta sob demanda

Já existe no domínio: `conectores.buscar(busca, conector)` devolve assinaturas TS compactas (E10, até 60 por busca) e
`orq_conectores {conector, esquema}` devolve o esquema completo de uma ferramenta (`ver_pelo_chat`, falta ligar: N3).
A própria busca marca contaminação (descrição de ferramenta é texto de terceiro).

### 3.3 Onde o script roda

No servidor, no sandbox do `codemode` (E9): JS/TS, sem rede, sem disco, sem cofre. Todo efeito sai por RPC ao host,
que aplica titularidade, nível, contaminação e auditoria. "Rede só para os conectores autorizados" sai de graça: a
única saída é `conectores.*` (e `orq.http` com `alvos_json`, §2.3a). Limites: os de E9, que bastam; o único a rever
é `MAX_CPU_MS = 500` para filtragem de listas grandes (medir antes de mudar).

### 3.4 Como o resultado volta

Até 24 KB (E12), mascarado (§2.4), e, se leu qualquer coisa de fora, cercado e marcado como dado de terceiro (E11).
Texto de conector nunca vira instrução e nunca aprova nada: aprovação é só o clique na tela (S-24, E8). Corrigir
N17: persistir a marca (ou, no mínimo, tratar toda conversa como contaminada nas 2 h depois de reiniciar).

### 3.5 Ação que escreve, gasta ou envia

- Nível `aprovar`: a chamada vira pedido pendente; o script recebe `{pendente: true, pedido: N}` e segue; a pessoa
 decide na tela; o resultado chega à conversa (precisa de N6) ou por `conectores.pedido(N)`.
- Contaminação: escrita `livre` em outro conector depois de leitura externa é recusada na mesma execução (E11).
- Novo (X7): ferramenta marcada `gasta` ou `envia` (pela pessoa na tela, com sugestão por nome/descrição: `send`,
 `pay`, `charge`, `post`, `publish`, `delete`) vira `aprovar` mesmo em conector `livre`. Padrão: sim.

### 3.6 Cada agente

A ponte é a mesma para todos: `session/new` com `mcpServers` stdio `motor ponte-mcp` (`src/sessao.rs:1115-1130`,
`crates/motor-acp/src/cliente.rs:659-668`). O agente não precisa saber de conector nenhum.

| Agente | MCP próprio pela ACP | Situação |
|---|---|---|
| Claude Code (adaptador ACP) | sim; config vai pela entrada padrão; MCPs do claude.ai desligados (E15) | pronto para receber `orq` |
| OpenCode | sim (`docs/agentes.md:50`) | pronto |
| Antigravity | sim, ponte MCP stdio medida (`docs/agentes.md:87`) | pronto |
| Grok | ACP sim; desligado até medir permissões (`docs/agentes.md:59-75`) | segue a decisão de lá |
| Codex | fora da tabela; só com o adaptador `codex-acp` (`docs/agentes.md:77-79`) | quando entrar, mesma ponte |

Agente sem MCP (ou sem permissão de ferramenta MCP): não recebe conectores. Não há atalho por shell — o `orq-chave`
de §2.3b não chama conector.

### 3.7 Ganho estimado

Conjunto realista: 5 MCPs, 120 ferramentas. Uma definição de ferramenta MCP (nome + descrição + `inputSchema`) fica
entre ~250 e ~500 tokens; para comparação, só o texto das 26 definições `orq_*` ocupa ~23 KB de fonte
(`crates/mcp/src/mcp.rs:701-1240`), ~5–6 mil tokens.

| | Hoje (injetar tudo) | Com índice |
|---|---|---|
| Definições no contexto, por turno | 120 × 250–500 ≈ **30–60 mil tokens** | 3 ferramentas (~600) + índice 5 × ~35 (~175) + guia (~300) ≈ **~1,1 mil tokens** |
| Descoberta | já paga acima | sob demanda: ~60 tokens por assinatura TS, só das que o agente busca |
| Resultado de uma listagem grande (ex.: 200 itens de 1 KB) | ~50 mil tokens na conversa | o script filtra e devolve ≤ 24 KB, tipicamente 1–3 mil tokens |

Redução das definições: ~96–98 %. Com cache de prompt o custo por token cai, mas o espaço da janela e o ruído
continuam; e o resultado filtrado é ganho que o cache não dá.

---

## 4. Quando não usar modo código

- **Ferramenta única, barata e muito usada** (ex.: "buscar cliente por e-mail", resultado < 2 KB): uma chamada direta
 custa menos que escrever um script. Para isso já existe `orq_usar` (um passo, sem esquema no contexto).
- **Modo direto**: o conector expõe até 8 ferramentas próprias no `tools/list` (`c_<slug>_<ferramenta>`), para quem
 insiste num conector pequeno e central. Teto fixo; acima disso, recusa.
- **Agente sem MCP**: nada a fazer (§3.6).

Interruptor: `modo` = `codigo` (padrão) | `direto`, em três níveis, o mais específico ganha: conversa > área > conector.
Mudar para `direto` é ação de administrador; a tela mostra o custo estimado (nº de ferramentas × ~400 tokens).

---

## 5. Fatias

Ordem pensada para cada uma entregar algo verificável sozinha. Migrações: **3** (M-a, M-b, M-c); **2** se a tabela de
concessões vier da frente de contas. Numeração com a coordenação.

| Fatia | O quê | Critério verificável | Testes | Migração |
|---|---|---|---|---|
| F1 | Fechar N2: catch-all do `PortaFerramentaMcpReal` (e do desktop) vira `501 ferramenta.nao_ligada`; ligar `usar` a `usar_pelo_chat` e `conectores` a `ver_pelo_chat` (N3) | `tools/call orq_mandar` sem ramo → erro MCP, nunca `ok`; `orq_conectores {conector, esquema}` devolve esquema | integração em `crates/servico/tests` com conector falso: nível `leitura`/`aprovar`/`livre` pelo MCP | — |
| F2 | Ligar N1: a abertura de conversa pelo núcleo inclui `orq` em `servidores_ferramentas`; `/api/orq/mcp` aceita a credencial S-25 da sessão (vinculando sessão → conversa) além do token atual | agente falso abre sessão, lista `orq_*` pela ponte e chama `orq_conectores` | `agente-falso` + `aceite`: credencial vencida → 401; conversa de outra pessoa → 403; revogada no fechar | — |
| F3 | N4 e N6: despachante real do modo código (`orq.*`, `memoria`, `drive`, `wiki`, `rotinas`) e entregador + sino dos conectores | script `orq.equipe` responde; pedido aprovado chega à conversa com a marca do app | testes existentes do `codemode` com despachante real; entrega com conversa viva e morta | — |
| F4 | Índice curto: `orq_conectores` sem args devolve o índice de §3.1 com custo; instrução de sessão com o índice; tópico "modo código" no material do agente | `tools/list` do `orq` sem nenhuma ferramenta de conector; índice ≤ 60 tokens por conector | teto de bytes do `tools/list` e do índice em teste | — |
| F5 | Redator por sessão (§2.4) ligado ao `codemode` (N5) e ao resultado de conector | script que devolve o segredo de um conector (cru, base64, URL) → mascarado | unitário das variantes + integração | — |
| F6 | Tela do cofre: corrigir N10 e N11; "Nova chave" (rota já existe); ligar Trocar/Mover/Permitir/Negar (N12); esconder botões de N13 sem rota | tela mostra vencimento, cofre e data de troca; compositor guarda chave | teste de tela da aba Conexões | — |
| F7 | Modelo do cofre: `tipo`, `uso`, `alvos_json`, `area_id` em `chaves_cofre`; concessões (se a frente de contas ainda não criou) | criar chave `env` de área; listar só na área; concessão revogada nega resolução | domínio C5 + rota | **M-a** |
| F8 | Conector usa chave do cofre: `conector_chaves` + migração preguiçosa de `conectores.segredos` | conector antigo continua funcionando e passa a mostrar `chave_nome`; trocar a chave muda o que o conector usa | conector falso com segredo antigo e novo | **M-b** |
| F9 | `pedir_chave` no MCP (N9) e `orq.http` intermediado (§2.3a) com `alvos_json` | pedido aparece na tela; `orq.http` para host fora da lista → 403; resposta contaminada; valor nunca no retorno | integração com servidor HTTP local de teste | — |
| F10 | Interruptor `modo` por conector/área/conversa e modo direto com teto 8 | conector `direto` aparece no `tools/list`; nono → recusado | unitário de precedência + `tools/list` | **M-c** |
| F11 | Chave-mestra: N16, `com_rotacao` pela configuração (N15), credencial do systemd, re-cifra em lotes; N17 (contaminação persistida/fail-closed) | subida com chave de 20 caracteres falha com mensagem; troca de versão sem perder item | unitário do `Cofre` + teste de re-cifra | — |
| F12 | `orq-chave NOME -- comando` no motor, só para `uso = processo` | valor só no ambiente do filho; saída redigida; sem `--` recusa; auditado | teste do motor com filho que imprime o valor | — |
| F13 | OAuth de conector MCP (tipo `oauth`, renovação no servidor) | conector OAuth de teste conecta e renova | servidor OAuth falso local | — (usa M-a) |
| F14 | Cofres externos por referência (Proton Pass, 1Password) | — | — | — |

F1–F5 não precisam de migração e já entregam o pedido do Leo para conectores: modo código como padrão, chegando
de fato aos agentes. F7–F12 são o cofre. F13–F14 são fase posterior.

### 5.1 Estado no ramo

Migrações numeradas pela coordenação: **084 = M-a, 085 = M-b, 086 = M-c**. A junção na `main` é em duas vezes: F1–F5
primeiro, F7–F12 depois. Build e testes com `cargo` são no PC; aqui cada fatia foi tipada com `rustc` (os caixotes
de domínio e os testes de integração deles); o caixote `servico` e o do motor não tipam fora do `cargo` e foram
conferidos por leitura, salvo o módulo `orq_chave` do motor, tipado e passado no `clippy` com um caixote de apoio.

| Fatia | Commit | Decisões registradas |
|---|---|---|
| F1 | `38d4e91` | — |
| F2 | `6344f12` | Em produção falta a configuração `[[servidor_ferramentas]] nome = "orq"` para a sessão receber o `orq` |
| F3 | `76c3acb` | — |
| F4 | `449d4b5` | P3: mantém as 26 `orq_*`; o catálogo `indice` (configuração) reduz a um índice |
| F5 | `52817e7` | — |
| F6 | — | Telas: não são desta frente; os blocos foram mandados ao a coordenação |
| F7 | `a9202b0` | 084 cria `cofre_concessoes` própria, com a forma genérica da 075 (decisão da coordenação): uma viva por item e pessoa, imutável salvo a revogação única, quem revoga conforme o motivo, pessoa suspensa perde o que deu e recebeu, administrador rebaixado perde o que deu de chave que não é pessoal dele. Sem varredura de prazo: o prazo é conferido a cada abertura |
| F8 | `82c19e7` | Pendente: a migração preguiçosa de `conectores.segredos` para o cofre (o conector antigo segue pelo caminho antigo) |
| F9 | `e4c4275` | `orq.chave.pedir` entra no prelúdio do modo código, não como ferramenta MCP nova (as 26 ficam fixas) |
| F10 | `620a21f` | Ferramenta que muda coisa some do modo direto quando o nível do vínculo é `leitura` |
| F11 | `bd18d9c` | Re-cifra cobre `chaves_cofre`, `cofres_externos` e `conectores.segredos` (`v2`). As outras tabelas cifradas pelo `Cofre` (2FA, passkey, push, sessão/DPoP, backup R2, nuvem, gatilhos, agentes, servidores SSH, fila offline, C4) **não**: não tirar versão anterior da configuração antes de cobri-las. N17 sem migração: a marca vem do `registro` (`codigo-executar` com `ext:`) |
| F12 | `74f4cbc` | Pedido do nó `chave.resolver` = revisão 11 do contrato (8 a 10 são de outras frentes); a constante sobe na junção. Funcionário da conversa pelos tokens MCP vivos dela (um só; nenhum ou mais de um = só a regra da pessoa). Conversa contaminada é recusada |
| F13 | — | Só desenho (§8) |
| F14 | — | Só desenho (§9) |

---

### 5.2 Rebase sobre a `main` f462b04f e

- **F1 × C1:** uma recusa só para ferramenta anunciada sem execução: `ferramenta_nao_ligada` chama
 `recusa_nao_implementada` (501, `ferramenta.nao_implementada`, "nada foi feito").
- **F2 × C2:** vale a injeção da `main` (servidor `orquestrador` na lista branca, credencial `mcf_…` da sessão).
 A trava por nome de ferramenta da F2 saiu: a lista da credencial é o catálogo estático, e as ferramentas
 diretas `c_<slug>_<ferramenta>` (F10) e a recusa educativa do catálogo `Indice` são da conversa; quem barra
 é o domínio.
- **F3 × item 4:** um despachante só no modo código (`DespachanteCodeModeMcp`): todo `orq.*` vai à
 ferramenta MCP do mesmo nome, com as conferências dela (área, freio, ciclo). `orq.wiki.salvarPagina` e
 `orq.wiki.escrever` vão à ação `escrever` da `orq_wiki` (no catálogo `Indice` a escrita na Wiki é pelo script).
- **Identidade no cofre:** o agente chega com o e-mail da conversa; o cofre grava `auth_contas.pessoa`
 (`chaves_cofre.dono_ou_app_id`, `cofre_concessoes.a_quem_id`, `chaves_pedidos.pessoa_alvo`). `orq.http`,
 `orq.chave.pedir` e `orq-chave` resolvem a conta pelo e-mail antes de abrir ou pedir.
- **`orq-chave`:** o funcionário vem de `conversas.funcionario_id` (a sessão da ponte não tem token MCP em
 memória); sessão `fechada`/`erro` e conversa arquivada recusam. O cliente usa a mesma `PonteLocal` das
 pontes (compila no Windows).
- **Desafio Z2 do `PUT …/chaves/{id}/modelo`:** o `alvo` do desafio é
 `{chave_id, tipo, uso, alvos (ordenados, sem repetição), area_id}`; a tela pede o desafio com esse mesmo alvo.
 O do `POST …/chaves/{id}/concessoes` é `{chave_id, a_quem, area_id, expira_em}`.
- **Redator do modo código:** abre as chaves ligadas a conectores só para mascarar, sem auditar
 `usar_conector` (essa auditoria fica para quando o conector usa a chave).
- Migrações renumeradas 076–078 → **084–086**; contagens 207 tabelas / 351 gatilhos.

## 6. Perguntas abertas (decididas pelo padrão; o Leo pode mudar)

| # | Pergunta | Recomendação | Padrão adotado |
|---|---|---|---|
| P1 | Permitir chave injetada em processo (`uso = processo`), sabendo que o agente consegue ler o valor? | Sim, opt-in por item, com aviso na tela | Intermediado; `processo` só marcado à mão (F12 opt-in por item, decidido pela coordenação) |
| P2 | Tirar a chave-mestra da pasta de dados (credencial do systemd)? | Sim | Usa a credencial do systemd quando existir; senão o arquivo atual |
| P3 | As 26 ferramentas `orq_*` também viram índice (poucas no `tools/list`, o resto pelo `orq_codigo`)? | Sim, depois de F4, medindo | Mantém as 26; a configuração `catalogo = "indice"` reduz a um índice (F4) |
| P4 | Ferramenta que gasta/envia força aprovação mesmo em conector `livre`? | Sim | Sim |
| P5 | Teto do modo direto | 8 ferramentas por conector | 8 |
| P6 | Mudar permissão de conector exige prova (Nível 3)? | Não por ora (igual ao Orquestrador de hoje) | Administrador sem prova |
| P7 | Cofre externo: só referência ou sincronia? | Só referência | Só referência, fase posterior |
| P8 | Qual domínio C5 fica: `arquivos-eventos::c5` (ligado às rotas) ou `conectores::c5_cofres` (N7, sem uso)? | O ligado; trazer dele só o `RedatorSegredos` e a resolução com profundidade | `arquivos-eventos::c5` |

## 7. Paridade mínima com o Orquestrador de hoje

`orq_codigo`, `orq_conectores` (sem args = lista; `conector` = ferramentas; `esquema` = esquema completo) e `orq_usar`,
com a trava de contaminação e o cerco do retorno. No núcleo, o domínio cobre os três (E9–E13); o que falta para a
paridade é F1–F3. Depois de F4, o núcleo passa o de hoje (índice com custo e autorização, modo por conector).

---

## 8. F13: OAuth de conector MCP (só desenho)

Para conector remoto que exige OAuth (a especificação de autorização do MCP: metadados do recurso protegido, metadados
do servidor de autorização, PKCE com `S256`, parâmetro `resource`, registro dinâmico de cliente quando o servidor
oferece). Usa o tipo `oauth` da 084; **sem migração nova**.

- **Guarda:** um item `oauth` em `chaves_cofre` cujo valor (cifrado no escopo do item, como os outros) é um pacote JSON
 `{ access_token, refresh_token?, expira_em, token_endpoint, client_id, client_secret?, escopo }`. O vínculo com o
 conector é o da 085 (`conector_chaves`, cabeçalho `Authorization`, prefixo `Bearer `). Para a tela, o item mostra só
 "conectado como …, vence em …".
- **Conectar:** `POST /api/v1/conexoes/conectores/{id}/oauth/iniciar` (dono do conector: administrador no do time,
 a pessoa no pessoal). O servidor descobre os metadados pela URL do conector, registra o cliente se preciso, gera
 `state` e `code_verifier` (memória, 10 minutos, presos à pessoa e ao conector) e devolve a URL de autorização. A volta
 é `GET /api/v1/conexoes/conectores/oauth/retorno?state&code`: confere `state` e pessoa, troca o código no
 `token_endpoint` com o `verifier`, grava o item e liga ao conector. Reinício do servidor perde só o login em andamento.
- **Renovar:** na chamada ao conector, se faltar menos de 60 s, renova com o `refresh_token` antes; uma renovação por
 item de cada vez (trava por item) e gravação por comparação do valor anterior, como a re-cifra. Falhou a renovação
 (`invalid_grant`): o conector vai a `reautorizar`, sai do índice e do modo direto e o dono recebe aviso no sino.
- **Rede:** todas as chamadas pelo cliente seguro (`requisitar_http_seguro_com`): só `https`, sem seguir
 redirecionamento, DNS fixado; o `token_endpoint` tem de vir dos metadados descobertos, nunca do conector.
- **Redator e auditoria:** `access_token` e `refresh_token` entram no redator da sessão como os outros valores; conectar,
 renovar e falhar vão à auditoria do C5 sem valor (`como = oauth:<host>`).
- **Testes:** servidor OAuth falso local (metadados, registro, token, renovação): conecta, renova antes de vencer,
 `state` trocado → 400, `verifier` errado recusado pelo servidor falso, renovação negada → `reautorizar` e aviso.

## 9. F14: cofres externos por referência (só desenho)

Decisão do Leo: "Em breve". Quando entrar, só **referência**; sincronia fica fora.

- **Modelo:** já existe — `cofres_externos` (provedor, credencial cifrada da conta de serviço, estado) e
 `tipo_valor = referencia_externa` em `chaves_cofre`, com a referência (`op://cofre/item/campo` e o equivalente do
 outro provedor) no lugar do valor. **Sem migração nova.**
- **Resolver:** uma interface por provedor, `testar` e `resolver(referencia) -> valor`, no servidor. O ramo de
 `abrir_item_para_saida` que hoje responde `501 chave.referencia_externa` passa a chamar o provedor do item, com prazo
 de 5 s, sem cache além da chamada. Falha → `502 chave.cofre_externo_indisponivel`, auditada como as outras.
- **Credencial do provedor:** só conta de serviço com leitura restrita aos cofres escolhidos (`cofres_visiveis_json`);
 testada contra o provedor antes de salvar (`C5-40.2`); estado `ok`/`falhou` na tela. 1Password pela API de conta de
 serviço ou por um Connect da instalação; o outro provedor só quando tiver interface estável para conta de serviço
 (até lá fica "Em breve").
- **Regras iguais às do item local:** `uso`, `alvos`, área e concessão valem do mesmo jeito; o valor resolvido entra no
 redator; nada de valor em log, evento ou auditoria.
- **Testes:** provedor falso local: referência boa abre, referência fora dos cofres visíveis nega, provedor fora do ar
 → 502 auditado, credencial do provedor recusada no teste não salva.

## 10. Um cliente de saída e um `Segredo` para `orq.http` e o repasse das contas

Pergunta da coordenação: o repasse de chave de API das contas (F8 de lá, §2.9 de `docs/contas-compartilhadas.md`)
e o `orq.http` (F9 daqui) podem usar o mesmo cliente HTTP de saída e o mesmo tipo `Segredo`? **Sim**, e o lugar é o
cliente que o `orq.http` já usa: `nucleo_fundacao::ssrf::requisitar_http_seguro_com`. Ele já tem o que o §2.9 pede para
o caminho de ida: só `https` (o chamador decide), DNS fixado e bloqueio de endereço interno, TLS pelo
`ConectorTransporte` (raízes do sistema em produção, raiz injetável em teste), sem seguir redirecionamento, lista de
métodos e teto de resposta. Um cliente HTTP/1.1 novo no `servico` seria o segundo.

O que falta nele para servir aos dois (uma fatia só, de quem chegar primeiro; a outra frente só usa):

1. **O tipo comum de segredo**: já existe, `nucleo_segredo::Segredo` (caixote `crates/segredo`, ramo
 `feat/nucleo-http-saida-segredo-20261208`, junto da saída `RequisicaoSaida`). Este ramo não cria outro invólucro;
 a troca do cofre para ele (valor aberto do item, cabeçalho do `orq.http`, valor do `orq-chave` no servidor) fica
 para depois que aquele ramo entrar na `main`, a pedido da coordenação. O cabeçalho com o segredo vai escrito
 direto num buffer zerado. Hoje o `orq.http` passa o valor em `cabecalhos_extras` (`String`, zerada depois da chamada), e
 o cabeçalho é montado com `format!` num `String` comum: isso sai. O `Segredo` do motor (`src/segredos.rs`) fica: é
 outro processo, do lado do nó.
2. **Erro com código fixo**: `conexao`, `tls`, `tempo`, `resposta_invalida`, `grande_demais`, só com o `ErrorKind`, sem
 o `Display` do erro de origem (hoje vai `{e}` do I/O na mensagem).
3. **Prazos por fase**: conectar, primeiro byte, intervalo sem dados e total (hoje é um prazo só).
4. **Resposta em partes**: modo que entrega o corpo em pedaços (para SSE e corpo grande do repasse, 256 KiB por parte,
 teto total configurável); o modo atual, corpo inteiro, continua para o `orq.http`.
5. **Eco do segredo na resposta**: os dois já redigem pelo `RedatorSegredos`; o repasse só soma o código de auditoria
 `repasse.eco_de_segredo`.

Fica em cada frente: a lista de destinos (alvos do item aqui; `repasse_destinos` do catálogo lá), a lista de
cabeçalhos aceitos e a auditoria. Não mexi no cliente neste ramo para não brigar com a F8 das contas no mesmo arquivo:
a fatia acima entra uma vez, antes da F8 de lá, e o `orq.http` passa a usá-la na mesma junção.
