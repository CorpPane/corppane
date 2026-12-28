# Servidor do contrato (`servico`)

Cadernos: `CADERNO-1-servidor-do-contrato.md`, `CADERNO-2` (casca web `/api/v1/*`), `CADERNO-3` §7.1 (esquema canônico de contas, sessões web e áreas) e `CADERNO-9` (`CM-2`, `CM-3`, `CM-28`, `CM-29`, `CM-31` — banco único SQLite em `N2c-0`).

## Subir

```
cargo build --release -p servico
servico token # imprime um token novo de serviço e a linha `resumo =...`
servico conferir --config servico.toml # só confere a configuração, sem escutar (P-36)
servico importar-redb --config servico.toml # migra estado.redb/eventos.redb e nucleo-n2/bancos para bancos/ (CM-2)
servico executar --config servico.toml
```

`servico.toml` (as chaves soltas vêm antes das tabelas `[...]`):

```toml
pasta_dados = "/caminho/dados-servico" # criada 0700; recusa pasta que outros leem
# raiz_areas = "/srv/corppane/areas" # raiz das pastas de áreas (padrão: <pasta_dados>/nucleo-n2/areas)
endereco_nos = "127.0.0.1:8443" # canal dos nós, sempre WebSocket sobre TLS 1.3
endereco_api = "127.0.0.1:4190" # interface de consumo (ou 127.0.0.1:8080; scripts/atualizar-da-fonte.sh lê esta porta)
nome_publico = "localhost" # nome do certificado, vai no endereço do pareamento
certificado = "/caminho/cert.pem" # canal dos nós
chave_tls = "/caminho/chave.pem" # 0600, senão o servidor não sobe
# endereco_publico = "wss://exemplo:8443/contrato" # se o nó chega por outro caminho
# validade_conexao_s = 600 # S-16, máximo 900
# validade_codigo_s = 600 # S-12
# prazo_comando_s = 30 # S-31
# prazo_abrir_s = 60
# validade_credencial_s = 600 # S-26, máximo 900
origens_permitidas = ["https://tela.exemplo"] # S-6, comparação exata
# introspeccao_resumo = "sha256:<64 hex>" # S-27: resumo do segredo dos servidores de ferramentas

[tls_consumo] # P-36: obrigatório fora de 127.0.0.1/::1
certificado = "/caminho/consumo.pem" # próprio; não pode ser o dos nós
chave = "/caminho/consumo.key" # 0600

[limites] # S-45; estes são os padrões
corpo_bytes = 2097152 # 2 MiB
corpo_anexos_bytes = 16777216 # 16 MiB em abrir e enviar
texto_bytes = 200000
aberturas_por_minuto = 30 # por pessoa
escritas_por_minuto = 120 # por pessoa
fluxos_por_pessoa = 16
comandos_em_voo_por_no = 64
fila_fluxo = 1024 # S-42, por assinante
# contas_pessoais_por_provedor # contas de IA por pessoa e provedor; padrão = teto do banco (o catálogo só baixa)
# contas_time_por_provedor # contas de IA do time por provedor; padrão = teto do banco
uploads_ocupacao_max_pct = 85 #: ocupação máxima do volume dos uploads (50..98); suba se ele é o disco inteiro da máquina

[retencao] # S-38; padrões
volume_s = 7776000 # 90 dias
teto_eventos_bytes = 4294967296 # 4 GiB
segredos_s = 86400 # códigos e credenciais, 24 h depois
idempotencia_s = 604800 # 7 dias
intervalo_s = 3600

# [proxy_confiavel] # S-5, item 2: desligado por padrão
# chave = "/caminho/proxy.chave" # 0600, pelo menos 32 bytes

# [instalacao] # docs/multi-instalacao.md; tudo opcional
# instancia = "acme" # [a-z0-9-]{1,32}, sem - na ponta; vai ao registro e a enderecos.json
# raiz_tls_nos = "/caminho/raiz-nos.pem" # autoridade própria do canal dos nós: vai no convite

[[servidor_ferramentas]] # S-25: lista branca, só https://
nome = "docs"
url = "https://ferramentas.exemplo/mcp"

[[servidor_ferramentas]] # nome reservado: o MCP orq_* deste servidor (C2)
nome = "orquestrador" # com ele, toda abertura de sessão leva as orq_* e o
url = "https://orq.exemplo/api/orq/mcp" # motor autentica com a credencial da sessão (mcf_…)

[cadernos.mcp]
catalogo = "completo" # ou "indice": o tools/list do orq fica só com o que
 # o modo código não alcança (orq_codigo, orq_conectores,
 # orq_atualizar, orq_perguntar, orq_escopo, orq_nuvem);
 # o resto segue pelo script (orq.*, conectores.*)

[cadernos.c5_cofres] # chave-mestra do cofre: cofre.key (v1), cofre-v<N>.key;
versao_ativa = 1 # procurada em $CREDENTIALS_DIRECTORY (LoadCredential=)
versoes_anteriores = [] # e depois em <pasta_dados>/nucleo-n2; menos de 32
lote_recifra = 50 # caracteres recusa a subida. Trocar: grava cofre-v2.key,
 # versao_ativa = 2, versoes_anteriores = [1]; a manutenção
 # re-cifra e registra c5_cofres.recifra_faltam; com zero,
 # tira a 1 das anteriores.

# [cadernos.c8_instalacao] # opcional: habilita atualização 1-clique pela tela (x86_64/ARM64, qualquer Git)
# repo_dir = "/opt/corppane/src"
# repo_remoto = "origin"
# repo_branch = "main"
# gatilho_atualizacao = "/var/lib/corppane/prod/atualizar-pedido.json"

# [distribuicao] # recomendado quando houver 2+ nós (docs/distribuicao-entre-nos.md)
# ligada = true # hidrata no.estado ao conectar, vincula áreas padrão e avisa se faltar login em nó extra
# max_nos_por_abertura = 3 # tenta até 3 nós em recusa antes de criar sessão
# balancear_ocupado = true # (padrão true) redistribui novas sessões quando a Casa está ocupada e outro nó está livre

[[token]]
resumo = "sha256:<64 hex>" # só o resumo; CM-3.1: apenas tipo_ator = "servico" em produção
pessoa = "robo-ci"
nome = "Robô CI"
papel = "usuario" # ou "administrador"
tipo_ator = "servico"
escopos = ["avisos:emitir"] # opcional; sem ele o token de serviço não emite aviso
```

**Laço local e TLS (P-36).** Só `127.0.0.1` e `::1` contam como laço local; `0.0.0.0`, `::` e qualquer outro endereço exigem `tls_consumo`. Sem isso o servidor sai com erro antes de escutar, e não há ouvinte em claro para redirecionar. O canal dos nós é sempre TLS 1.3. O TLS da interface de consumo também pode ser ligado no laço local. O proxy confiável só liga com os dois ouvintes no laço local, com ou sem TLS.

Na pasta de dados (`0700`) ficam:

- `identidade/servidor.chave`: a semente Ed25519, com permissão `0600`;
- `bancos/nucleo.db`, `bancos/eventos.db` e `bancos/busca.db` (arquivos `0600`, `WAL`, `busy_timeout = 15 s`, `PRAGMA foreign_keys = ON`, `PRAGMA recursive_triggers = ON`; substitui a decisão `P-33` de `.redb`);
- `enderecos.json`: os endereços em uso e o nome da instância, sem nenhum segredo;
- `trava`: `servico executar` segura `flock` exclusivo nela enquanto roda, com o pid dentro. Um segundo `servico` com a mesma pasta, mesmo com outras portas, sai antes de abrir banco ou porta, com `pasta de dados em uso por outro servico (pid N)`. A trava cai com o processo (inclusive num `kill -9`); não há arquivo para apagar à mão.

## Banco único, outbox transacional e tabelas de N2c-0 (`CM-2`, `CM-29`)

O `servico` e o domínio N2 compartilham o mesmo `ConjuntoBancos` em `<pasta_dados>/bancos/{nucleo.db, eventos.db, busca.db}` (`nucleo.db` v49, `eventos.db` v3, `busca.db` v1). Nenhum arquivo `.redb` é aberto ou gravado em execução normal.

- **Migração única (`servico importar-redb --config <arquivo.toml>`):** consolida `<pasta_dados>/nucleo-n2/bancos/` em `<pasta_dados>/bancos/` via `VACUUM INTO` (quando aplicável), abre `estado.redb` e `eventos.redb` exclusivamente em modo somente leitura (`redb::ReadOnlyDatabase`), promove contas em `auth_contas` via `ON CONFLICT(pessoa) DO UPDATE` preservando e-mails mapeados, importa nós, sessões, permissões, credenciais, idempotência não vencida, eventos (`eventos_consumo` em ordem de `evento_id`, avançando a sequência de `eventos_outbox`) e auditoria (`registro`). **Não** migra `sessoes_web`, códigos de pareamento nem tentativas. Renomeia os `.redb` (e `nucleo-n2/bancos`, se consolidado) com `.migrado-<UTC>.guardar-7d`, lista todas as contas em `convite_pendente` sem apagar nenhuma, e registra a marca `servico_migracao_redb (id = 1)` (repetir é no-op com saída `0`).
- **Outbox transacional (`CM-2.4`):** cada lote de eventos do nó atualiza `servico_nos`, projeções (`servico_sessoes`, `servico_permissoes`), `servico_eventos_dedup`, `eventos_outbox` e `servico_auditoria_outbox` na **mesma transação `BEGIN IMMEDIATE`** em `nucleo.db`. Logo após o `COMMIT` (e na inicialização após queda), o repassador copia os itens pendentes em ordem estrita para `eventos_consumo` e `registro` em `eventos.db` (`ON CONFLICT(seq_global) DO NOTHING`) e remove os copiados do outbox.
- **Tabelas introduzidas em N2c-0 fora de DDL explícito nos cadernos (migrações `049-banco-unico.sql` e `003-eventos-consumo.sql`):**
 - Em `nucleo.db`:
 - `eventos_outbox`: fila transacional de saída com `seq_global INTEGER PRIMARY KEY AUTOINCREMENT` para ordenação global única (`CM-2.4`, `CM-29`).
 - `push_inscricoes`, `push_preferencias`: base multi-cliente de notificações push por aparelho/pessoa (`CM-2`).
 - `estados_leitura`: marcador de leitura por `(pessoa, recurso_tipo, recurso_id)` com `ate_seq_global` (`CM-2`).
 - `servico_meta`: metadados internos do `servico` (`servidor`, `chave_publica`, `ultimo_evento_id`, `saude`, falhas de pareamento).
 - `servico_nos`, `servico_pareamento_codigos`, `servico_pareamento_tentativas`: registro de nós e fluxo de pareamento.
 - `servico_sessoes`, `servico_sessoes_filhas`, `servico_permissoes`: projeção de sessões, árvore multi-agente e permissões ACP pendentes.
 - `servico_ferramentas_credenciais`: resumos SHA-256 de credenciais de servidores de ferramentas (`S-26`).
 - `servico_eventos_dedup`: índice de deduplicação `(no_id, epoca, seq) -> (evento_id, seq_global)`.
 - `servico_auditoria_outbox`: outbox transacional de registros de auditoria para `registro` em `eventos.db`.
 - `servico_migracao_redb`: marca singleton (`id = 1`) de conclusão idempotente de `servico importar-redb`.
 - Em `eventos.db`:
 - `eventos_consumo`: linha do tempo pública ordenada por `seq_global INTEGER PRIMARY KEY`, com índice por `(sessao_id, evento_id)` e `(sessao_id, seq_global)`.
 - `eventos_consumo_meta`: contador O(1) (`id = 1`, `total_linhas`, `total_bytes`) mantido por gatilhos `AFTER INSERT` / `AFTER DELETE` em `eventos_consumo` (sem `COUNT(*)`/`SUM` na tabela).
 - `push_entregas`: histórico append-only de entregas de push (`CM-2`).

## Parear um nó

1. A pessoa pede o código: `POST /v1/pareamentos/codigo`. Vem `{codigo, expira_em, endereco, convite}` (em `/api/v1/nos/pareamento`, também `comando` e `comando_convite`).
2. Na máquina: `motor parear wss://<nome>:<porta> <codigo>`, ou `motor parear --convite -` com o convite pela entrada padrão (o código não fica na lista de processos).
3. A pessoa confere a tentativa em `GET /v1/pareamentos`, que mostra a impressão digital, a máquina e o usuário.
4. Ela confirma com `POST /v1/pareamentos/{tentativa}/confirmar {"impressao_digital": "..."}` ou recusa com `/recusar`.

**Convite** (`docs/multi-instalacao.md`, I3): `corppane-convite:1.<endereço>.<código>.<chave do servidor>[.<raiz TLS>]`, com endereço, chave e raiz em base64url. Só leva valores públicos e o código de uso único. Com ele, o motor recusa um servidor cuja chave não seja a do convite, sem guardar nada. Com `[instalacao] raiz_tls_nos`, o convite leva o certificado da autoridade própria, e o motor confia **só** nela para esse servidor, no pareamento e depois (fica em `raiz_tls` no `pareamento.json`), sem mexer nas raízes do sistema. A confirmação da impressão do nó na tela continua obrigatória. Limite: a chave do servidor só chega no `pareado`, depois da confirmação; com chave divergente, o nó não guarda nada, mas a tela já registrou o nó, que nunca conecta e pode ser revogado.

## Interface de consumo

**Autenticação (S-5, CM-3).** Sessão web (`__Host-motor_web` sob TLS, `motor_web` apenas no laço local HTTP), `Authorization: Bearer <token>` (em produção apenas `tipo_ator = "servico"`, `CM-3.1`; `[[token]]` de `pessoa` impede a subida fora de testes locais com `ORQ_TESTE_TOKEN_PESSOA=1`) ou, com o proxy confiável ligado, `X-Motor-Identidade: <carga>.<assinatura>`. O cookie legado `motor_sessao` foi desativado (`401`, `CM-3.2`). A `carga` é o JSON `{pessoa, nome, papel, tipo_ator, expira_em}` em base64url sem preenchimento; a `assinatura` é o HMAC-SHA256 da `carga` com a chave do proxy. `expira_em` é RFC 3339 e no máximo 60 s à frente. Assinatura errada, vencida, longa demais, de fora do laço local, ou misturada com `Bearer`: `401`.

**Aviso emitido por serviço (`C6-14.3`, escopo `avisos:emitir`).** `POST /api/v1/avisos/emitir` aceita `Authorization: Bearer` de um `[[token]]` com `tipo_ator = "servico"` e `escopos = ["avisos:emitir"]` (igualdade exata; identidade do proxy e token `avisos:ler` de aparelho não valem). O destinatário é sempre a conta dona do token (`[[token]].pessoa`), que tem de estar `ativa` e com acesso `completo`: `destinatario` ausente ou igual à dona passa, qualquer outro nome dá `403 acesso.proibido` sem consulta ao cadastro, e o papel `administrador` do token não amplia. Não há lista de destinatários por token na configuração. `categoria` é a origem do aviso: `rotina` ou `script` (ausente vale `script`); `sistema`, `seguranca` e `app` dão `403` (`C6-14.2`) e o resto `400`. O aviso nasce com `origem_id = "servico/<pessoa>"`, separado dos avisos que a própria pessoa emite (a `/` não existe em nome de conta, então nenhuma conta divide esse teto com o token), e passa pela mesma redação de segredos, pela dedupe de 6 h por `chave_dedupe` ou `Idempotency-Key` e pelo teto de 60 por hora da origem (`429 aviso.limite_taxa`). Este caminho dispensa `X-Nucleo-Acao` (o `Bearer` não é credencial que o navegador manda sozinho) e tem balde próprio de 30 pedidos por minuto por conta dona, contado antes de qualquer recusa (`429 acesso.taxa_excedida` com `Retry-After`). A auditoria registra `aviso.servico_emitido` (aviso novo) e `aviso.servico_recusado` (com `motivo`), sempre com a conta e o nome do token e nunca com título, detalhe ou chave. Sem o escopo, o serviço segue recusado com `403`.

**Cursor SSE versionado e proteção de fila (`CM-28`, `CM-29`, `CM-31`).** Todo evento SSE carrega `id: g1:<seq_global>`, preservando o JSON S-41 em `data`. Retomada por `Last-Event-ID: g1:<n>` ou `?desde_seq=g1:<n>`; cursor sem versão (ex.: `42`) ou versão desconhecida devolve imediatamente `event: reconectar` com `{"motivo":"ressincronizar","seq_atual":"g1:<n>"}` e encerra a corrente. Mutações de mensagem/confirmação aceitam `visto_ate_evento_id` opcional no formato `g1:<n>` (sem versão ou adiante do último entregue → `409`; com `origem_entrada: "fila_offline"` e evento há mais de 24 h → `409 fila.vencida`). Chaves `Idempotency-Key` persistem na tabela unificada `idempotencia_http` (`409 contrato.conflito_idempotencia` em divergência de corpo).

**Origem (S-6).** Mutação (`POST`, `PUT`, `PATCH`, `DELETE`) e upgrade WebSocket com `Origin` fora de `origens_permitidas`: `403`. Com cookie ou proxy (credenciais que o navegador manda sozinho), mutação sem `Origin` também dá `403`. No `GET /v1/fluxo` com cookie ou proxy e sem `Origin`, passa só com `Sec-Fetch-Site: same-origin` ou `Referer` de origem permitida.

**Cabeçalhos (S-7).** Toda resposta leva `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, a `Content-Security-Policy` estrita do caderno e `Referrer-Policy: no-referrer`.

**Erros (S-44).** Sempre `{ "ok": false, "erro": { codigo, mensagem, pode_repetir, regra?, detalhes? } }`, também nos que nascem fora das rotas (`404`, `405`, `413`). Taxa estourada: `429 acesso.taxa_excedida` com `pode_repetir: true`.

| Rota | O que faz | Quem pode |
|---|---|---|
| `GET /saude` | `200 {"ok": true}` depois de ler e gravar nos dois bancos; `503 {"ok": false}` se falhar | qualquer um |
| `GET /v1/eu` | a identidade autenticada | autenticado |
| `POST /v1/pareamentos/codigo` | código de pareamento | pessoa |
| `GET /v1/pareamentos` | tentativas aguardando | criador ou administrador |
| `POST /v1/pareamentos/{t}/confirmar`, `/recusar` | decide a tentativa | criador ou administrador, como pessoa |
| `GET /v1/nos` | nós visíveis, com `estado_conexao` (`conectado`, `desconectado`, `versao_incompativel`, `revogado`) | dono e autorizados (detalhe); administrador (metadados) |
| `POST /v1/nos/{no}/revogar` | revoga o nó e as credenciais de ferramentas das sessões dele | dono ou administrador |
| `PUT /v1/nos/{no}/autorizados` | `{"autorizados": [...]}` | dono ou administrador |
| `PATCH /v1/nos/{no}` | `{"nome": "kvm-1"}` (1 a 40 caracteres, sem controle nem invisível); `null` ou vazio volta ao hostname; auditoria `no.renomeado` (Leo) | dono ou administrador, como pessoa |
| `GET /v1/nos/{no}/estado`, `POST /v1/nos/{no}/sondar` | `no.estado` e `agente.sondar` ao vivo | dono ou autorizado |
| `POST /v1/nos/{no}/sessoes` | `sessao.abrir`, com `servidores_ferramentas` opcional (lista branca, só `https://`) | dono ou autorizado (o administrador também precisa estar em `autorizados`) |
| `GET /v1/sessoes` | da projeção; filtros `no`, `estados`, `agente`, `pasta` | as do dono da sessão |
| `GET /v1/sessoes/{s}` | detalhe | dono da sessão |
| `GET /v1/sessoes/{s}/eventos` | histórico (`desde_evento`, `limite` de 1 a 5000); `saida_de` vai ao nó | dono da sessão |
| `POST /v1/sessoes/{s}/enviar`, `parar`, `definir`, `fechar` | comandos (`fechar` revoga as credenciais de ferramentas da sessão) | dono da sessão |
| `GET /v1/sessoes/{s}/fila`, `POST.../fila/editar`, `tirar`, `soltar` | fila | dono da sessão |
| `GET /v1/permissoes` | pendentes, com `sinais_texto` e `mascarado` | as do dono da sessão |
| `POST /v1/permissoes/{pedido}/responder` | `{sessao, turno, resumo, opcao}`; o `quem` vem da identidade | dono da sessão, só como pessoa |
| `GET /v1/fluxo` | SSE; `?sessao=`, `Last-Event-ID` ou `?desde_evento=`; cliente lento cai com o evento `reconectar {desde_evento}` | dono da sessão |
| `POST /v1/admin/limpeza` | roda a limpeza agora e devolve as contagens | administrador, como pessoa |
| `POST /interno/credenciais/introspeccao` | `{credencial, url, ferramenta}` → `{valida: true, sessao, pessoa, no, expira_em}` ou `{valida: false}` | servidores de ferramentas, com `Authorization: Bearer <segredo de introspecção>` (nunca token de pessoa) |

Comandos que mudam estado aceitam `Idempotency-Key`. Com o nó desconectado a resposta é `503 no_desconectado`. Quando o nó já recebeu o comando e o prazo estourou, a resposta é `202 {"situacao": "em_andamento", "chave"}`.

## Credenciais de servidores de ferramentas (S-25 a S-28)

- A abertura com `servidores_ferramentas` é conferida antes de ir ao nó (`400 ferramentas.url_invalida` sem `https://`, `403 ferramentas.nao_permitido` fora da lista branca, `400` sem ferramentas) e fica registrada como a abertura em voo do nó (uma por nó, P-37).
- `credencial.emitir` só passa na abertura em voo (vínculo provisório com a sessão) ou numa sessão ativa que gravou aquela lista na abertura (renovação), e só para as ferramentas da lista. Fora disso, `retorno` com `ferramentas.credencial_indisponivel` e registro na auditoria.
- O segredo tem 256 bits (`mcf_...`) e só o SHA-256 dele vai ao banco. O valor em claro só sai no `retorno` ao nó.
- Revogação imediata: `credencial.revogar` do nó, abertura que falhou ou ficou sem resposta, `sessao.estado` `fechada` ou `erro`, `sessao.fechar` e nó revogado. As provisórias que ficaram caem num reinício do servidor.

## Lote de eventos (S-32, S-33, P-48)

- O lote de um nó fica em memória e fecha **10 ms** depois do primeiro evento (`canal::PRAZO_LOTE`; teto da S-33: 20 ms), ao chegar a **64 eventos** (`canal::TETO_LOTE`) ou antes de qualquer outra mensagem do nó.
- A gravação são duas transações `Durability::Immediate` (`eventos.redb`, depois `estado.redb`), num fio de bloqueio (`spawn_blocking`), fora dos fios do tokio. Nada de `Durability::None` (P-33).
- `confirmacao`, fluxo ao vivo e respostas só saem depois dos dois `commit`.
- Teste de queda: `queda_do_servidor_com_lote_aberto` (`SIGKILL` três vezes no meio de uma rajada). A cada queda, com o servidor fora do ar, ele lê os dois bancos direto do arquivo e confere que tudo o que o fluxo ao vivo mostrou está gravado, com o mesmo `evento_id` e o mesmo conteúdo, e que o `ultimo_seq` do nó alcança o maior `seq` mostrado.
- **Prova por mutação (entrega 9).** Em `gravar_e_publicar`, publique os envelopes no `ao_vivo` antes de `srv.banco.gravar_eventos`, com os `evento_id` previstos (o último da tabela `eventos` + 1), e tire a publicação de depois do `commit`. O teste falha na primeira queda, nas 3 rodadas feitas ("o evento N saiu no fluxo e não está gravado").

## Retenção (S-38)

A limpeza roda a cada `retencao.intervalo_s` e por `POST /v1/admin/limpeza`. Apaga eventos de volume (`mensagem.pedaco`, `ferramenta`, `plano`, `uso`) de sessões fechadas sem permissão pendente, depois de `volume_s` pela hora de gravação no servidor; acima de `teto_eventos_bytes` (o que está guardado), os de volume da sessão fechada mais antiga, em bloco, até caber; códigos e credenciais `segredos_s` depois de vencidos ou revogados; chaves de idempotência depois de `idempotencia_s`. Eventos de estado, metadados de sessão e auditoria ficam (P-40).

## Testes

```
cargo test -p servico # T-21, T-1 a T-19 (menos o T-20) e o P-36
cargo test -p servico --test aceite -- --ignored t20 --nocapture # T-20, carga de 60 s
cargo fmt -p servico -p motor-contrato -- --check
cargo clippy -p servico -p motor-contrato --all-targets -- -D warnings
```

## Casca web, login de navegador e `/api/v1/*` (Caderno 2)

O esquema das rotas `/api/v1/*` é `docs/api-v1.schema.json` (gerado por `node scripts/esquema-api-v1.mjs docs/api-v1.schema.json`). Abaixo, só o que não está no esquema.

**Contas (C-10).** `servico conta definir --config srv.toml --pessoa ana --nome Ana --papel usuario --senha-stdin` (ou `--senha-arquivo <arquivo 0600>`; `--senha` é recusado). Roda **com o servidor parado** (B-2). Definir de novo uma conta existente (troca de senha ou de papel) **revoga todas as sessões de navegador ativas da pessoa**; o cookie anterior passa a receber `401`.

**Entrada (C-11, C-14, C-33).** Argon2id `m=19456,t=2,p=1`, também contra o resumo de enfeite quando a conta não existe. No máximo **2 derivações ao mesmo tempo** (`sessao_web::ARGON_VAGAS`, `tokio::sync::Semaphore`); sem vaga em 200 ms, `429 acesso.taxa_excedida` com `Retry-After: 1`, sem derivar e sem contar falha. A memória de cada derivação (19 MiB) é reusada por vaga: o RSS cresce no máximo ~38 MiB com logins, qualquer que seja a rajada. Força bruta: 5 falhas por `(pessoa, IP)` e 30 por IP em 15 min, `429` com `Retry-After`. Com o mapa de contagem no teto (10.000 chaves) saem primeiro as entradas vencidas, depois as não bloqueadas mais antigas (em lote de 1/16), e um bloqueio ativo só sai se 100% do mapa estiver bloqueado.

**Sessão de navegador (C-11 a C-13, C-17).** Vale 14 dias sem uso e no máximo 30 dias desde a entrada; recusa no instante seguinte ao vencimento. Vencidas ou revogadas saem do banco pela rotina de retenção 24 h depois. `sair` grava a revogação e derruba na hora os fluxos SSE daquela sessão; um fluxo aberto em corrida com `sair` relê a sessão no banco depois de se inscrever para a derrubada e recebe `401` se ela já caiu.

**Parâmetros de URL (S-5).** `token`, `access_token`, `bearer`, `auth`, `authorization`, `motor_sessao`, `motor_web` e `__Host-motor_web` (sem caixa, também com `%XX`) na consulta: `401` antes de olhar cookie, proxy ou `Bearer`, mesmo válidos.

**Fluxos SSE (C-21, S-42, S-45).** A tarefa de cada fluxo sai assim que o cliente fecha a conexão (sem esperar evento novo); a vaga de `limites.fluxos_por_pessoa` só volta quando a tarefa e a corrente saem.

**Lista de sessões (C-19).** `GET /api/v1/sessoes` em ordem `(ultima_atividade, sessao)` decrescente (a hora RFC 3339 comparada como instante); `proximo_cursor` é opaco e marca a posição nessa ordem.

**`202` (C-25).** Nó que confirmou `recebido` e não respondeu dentro de `prazo_comando_s` (ou `prazo_abrir_s` na abertura): `202 {"ok": true, "em_andamento": true, "chave": "<chave>"}`. O acompanhamento é pelo fluxo da sessão; repetir o pedido com a mesma `Idempotency-Key` manda ao nó a mesma `chave` (o nó não executa de novo) e devolve o resultado com `"repetida": true`.

### Decisões B-1 a B-7 (respostas oficiais; deixaram de ser pergunta)

| Id | Decisão |
|---|---|
| B-1 | `cargo fmt -p servico -p motor-contrato --check` e `cargo clippy -p servico -p motor-contrato --all-targets -- -D warnings` limpos são obrigatórios; os arquivos antigos do `motor` ficam como estão (o `fmt`/`clippy` do espaço de trabalho inteiro não é exigido). |
| B-2 | `servico conta definir` opera só com o servidor parado neste marco (sem rota de administração nova). |
| B-3 | `/api/v1/*` (e `/v1/*`) com `Referrer-Policy: no-referrer`; `same-origin` só nas respostas HTML e nos ativos. |
| B-4 | O fluxo global `GET /api/v1/fluxo` entrega também `turno.inicio`, `turno.fim` e `fila.mudou`. Avisos sem `id:`: `no.conexao`, `no.estado`, `pareamento.aguardando_confirmacao`, `pareamento.confirmado`, `pareamento.recusado`, `pareamento.vencido`. `no.conexao` sai com `"estado_conexao": "revogado"` quando o nó que cai já está revogado no banco. |
| B-5 | Ativos embutidos por `build.rs` (Base-3), sem dependência nova; `rust-embed` (MIT) só se o `build.rs` não der conta. |
| B-6 | `--pasta-ativos` (desenvolvimento): `Cache-Control: no-cache` + `ETag` nos ativos; produção: `public, max-age=31536000, immutable`. |
| B-7 | `autorizados` em `GET /api/v1/nos` só para o `dono` e o `administrador`; omitido para os demais. |

### Portal web embutido (Base-3)

- **De onde:** `crates/servico/web/` é a árvore `web/` do portal N1 (commit `eabeb54` do bundle `tela-20261127-174359Z.bundle`), com quatro ajustes: `ativos/js/main.js` (ícone pelo caminho do módulo) e `ativos/js/estado.js` (autorizado sem a lista), na Base-3; `ativos/js/conversa.js` (o fim de um envio só limpa da caixa o texto e os anexos que foram mandados, W-24, C-22) e `ativos/js/nos.js` (só o comentário de `rotuloRelacao`, B-10), na Base-3b. O teste `base3_tabela_embutida_bate_com_o_portal` lista os ajustados à parte, com o SHA-256 de cada um. Ver `PROVENANCE.md`.
- **Embutir (C-4, B-5):** `crates/servico/build.rs` percorre `web/` e gera a tabela `web::EMBUTIDOS` (caminho, tipo, SHA-256 de origem, bytes) e `web::VERSAO_ATIVOS` (SHA-256 truncado em 16 hex de nome + tamanho + bytes). Mudar qualquer arquivo de `web/` refaz a compilação (`cargo:rerun-if-changed=web`). Sem crate nova (`rust-embed` não foi preciso).
- **Caminho versionado (C-5):** todo ativo sai em `/ativos/<versao_ativos>/…` com `public, max-age=31536000, immutable`; `/`, `/index.html` e `/manifest.webmanifest` com `no-cache` + `ETag`. As referências absolutas `"/ativos/…` do `index.html` e do manifesto (preload, ícones, CSS, `<script>` e `<script type="module">`) são reescritas **no `build.rs`**. Módulos (`./x.js`) e fontes do CSS (`./fontes/…`) são relativos e herdam a versão. `/ativos/<outra versão>/…` e `/ativos/…` sem versão: `404`.
- **`--pasta-ativos` (C-7, B-6):** serve a mesma árvore do disco **no mesmo caminho versionado** (versão dos embutidos), com `no-cache` + `ETag`; o `index.html` e o manifesto do disco recebem **na leitura** a mesma reescrita do `build.rs`. Guarda de escape inalterada (segmentos `..`/`.`/ocultos/vazios, `%00`, `\`, e caminho canônico dentro da pasta: link simbólico para fora é `404`).
- **CSP (C-8):** nenhuma diretiva mudou. O portal não usa estilo nem script inline (`style-src 'self'`, `script-src 'self'` bastam), carrega só fontes locais (`font-src 'self'`), abre SSE e `fetch` na mesma origem (`connect-src 'self'`), o manifesto cai em `default-src 'self'`, e `<canvas>` não depende de CSP.
- **`/v1/fluxo` com cookie (C-13, S-42):** como em `/api/v1/*/fluxo`, assina a derrubada da sessão de navegador e a revalida depois de assinar; `sair` derruba as duas correntes. Com `Bearer` e proxy, nada muda.

#### Dono do portal (Base-3c)

- **Decisão:** a fonte do portal web é a árvore embutida neste repositório, `crates/servico/web/`. A cópia do repositório do portal (commit `eabeb54`) deixa de ser a fonte e fica só como origem histórica, registrada no `PROVENANCE.md`.
- **Uma sala por vez:** toda mudança de tela nova feita na outra sala (a do portal) parte de um export desta árvore, e as duas salas não editam o portal ao mesmo tempo.
- **Ida:** export de `crates/servico/web/` para a outra sala, por exemplo `git archive HEAD crates/servico/web`.
- **Volta:** entra aqui como mudança revisada. No mesmo commit vão:
 - a tabela de arquivos ajustados de `crates/servico/tests/casca.rs` (`AJUSTADOS`, usada por `base3_tabela_embutida_bate_com_o_portal`), com o SHA-256 novo de cada arquivo mudado;
 - o `PROVENANCE.md` atualizado (arquivo, SHA-256, porquê e entrega).

### Pilha local e roteiro de ponta a ponta (Base-3)

```
cargo build --release
scripts/pilha-local.sh --endereco 127.0.0.1:8080 --origem http://127.0.0.1:8080 > pilha.json # fica de pé; SIGINT/SIGTERM encerra
NODE_PATH="$(npm root -g)" node portal-testes/e2e-n1.mjs --pilha pilha.json --saida /tmp/e2e-n1
```

A linha JSON da pilha traz `alvo`, `origem`, `pessoas` (com `senha_arquivo`, `0600`), `no`, `pasta_trabalho` e `pids`.

**TLS fora do laço local (P-36; B-9, Base-3b).** Com `--endereco` fora de `127.0.0.1`/`::1` (por exemplo `0.0.0.0:8443`), a pilha liga TLS 1.3 na interface de consumo. Uma autoridade gerada na hora (`tls/ca.pem`) assina **dois pares**:
- `tls/nos.pem`/`tls/nos.key`: só o canal dos nós (`localhost`, `127.0.0.1`);
- `tls/consumo.pem`/`tls/consumo.key`: só `[tls_consumo]`, com o nome alternativo cobrindo `localhost`, `127.0.0.1`, o host de `--endereco` (fora os curingas `0.0.0.0`/`::`) e o de cada `--origem`.

O `servico` recusa o mesmo par nos dois lados. A linha JSON traz `ca`, `certificado_consumo` e `san_consumo`. O `e2e-n1.mjs` exige `--ca` (ou o `ca` da linha JSON) com alvo `https`. As chamadas que ele faz por Node conferem o certificado contra essa autoridade. No navegador, ele lê a chave pública do certificado de consumo por uma conexão TLS também conferida contra a autoridade e abre o Chromium com `--ignore-certificate-errors-spki-list=<SHA-256 dessa chave>`, sem `ignoreHTTPSErrors`. Assim, só o certificado da pilha tem o erro ignorado; qualquer outro segue a verificação normal.

```
scripts/pilha-local.sh --endereco 0.0.0.0:8443 --origem https://localhost:8443 > pilha.json
NODE_PATH="$(npm root -g)" node portal-testes/e2e-n1.mjs --pilha pilha.json --saida /tmp/e2e-n1
scripts/fumaca-pilha.sh # prova de fumaça no laço local, sem TLS
scripts/fumaca-pilha.sh --tls # a mesma prova em 0.0.0.0 com TLS: https com --cacert, par próprio, cookie __Host- com Secure
```

O agente falso escolhe o roteiro pelo texto do pedido: "permissão", "lento", "rápido" ou qualquer outro (texto em pedaços); `--roteiro <arquivo.toml>` ou `PILHA_ROTEIRO` trocam o roteiro.

### Testes do Caderno 2

```
cargo test -p servico --test casca -- --nocapture # CT-1..CT-9, CT-12..CT-14, CT-17 e Base-2, com as linhas MEDICAO
cargo test -p servico --lib sessao_web # limitador, vagas do Argon2id, relógio 14/30 dias e limpeza 24 h
```

## Publicados de página: cópia (`foto`) e ao vivo (`aovivo`) (Caderno 4)

O servidor de conteúdo (`c4_estatico.rs`) responde no host isolado do publicado (Domínio 2, domínio próprio liberado ou `https://<host>/<slug>/` na hospedagem por caminho) as páginas em `estado = 'ativo'`. As duas formas usam a mesma moldura: só `GET`/`HEAD`, visibilidade conferida a cada pedido (`time` pela sessão `__Host-pub_<slug>` que o lançador `/publicados/{slug}/abrir` e o bilhete dão; `senha` e `publico` só liberados, `PUB-15`), CSP fechada, `nosniff`, `X-Robots-Tag: noindex, nofollow`, `Range` de intervalo único com ETag forte (`If-Range`, `If-None-Match`, `416`) e `404` igual para tudo que não existe ou não pode sair.

- **Cópia (`foto`, `C4-27.2`):** `origem_rel` é o arquivo principal; a cópia imutável fica em `<pasta_dados>/publicados/<slug>/<sha>` (teto de 200 arquivos e 50 MiB). Mudar a pasta não muda o servido: é `republicar`.
- **Ao vivo (`aovivo`, `C4-27.3`):** `origem_rel` é a pasta (subpasta real da área, nunca a raiz) e o principal é o `index.html` dela. Cada pedido abre o arquivo na pasta da área: raiz da área sem seguir link, pasta e arquivo por `openat2` confinado (`RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV`, `O_NOFOLLOW`), com a queda para `openat` componente a componente quando o kernel dá `ENOSYS` (`RestrictSUIDSGID`). Pasta pedida sem a barra: `308` para `<nome>/`; com a barra: o `index.html` dela (sem ele `404`, nunca listagem). Arquivo que o processo do núcleo não lê: `403 publicado.sem_leitura` com o conserto (`chmod g+r`). Sem teto de tamanho (vídeo de GB sai por `Range`). `republicar` responde `422 publicado.republicar_so_foto`.
- **Alcance do ao vivo (`arquivos_permitidos`):** guarda regras, não a lista de arquivos. `["*"]` é a pasta inteira; qualquer outra lista vale por segmento: a entrada `e` libera `e` e tudo abaixo de `e/` (arquivo ou pasta), como o `junto` da Ratoeira, em que cada nome vale pelo primeiro segmento. O `index.html` sai sempre. `"*"` só vale sozinho (`400` misturado). Por cima de qualquer regra, oculto, `.git`, trancados (`C5-07.3`), `nucleo-play.json` e `ratoeira-play.json` dão `404`. Porquê: listar arquivo por arquivo congelaria a página no dia da criação (arquivo novo daria `404`), incharia o JSON que entra no `config_hash_sha256` e faria toda mudança de conteúdo pedir nova liberação `PUB-15`; com regras, o hash muda só quando muda o alcance, que é o que quem administra aprova.
- **Ligar/desligar (`POST /api/v1/publicados/{slug}/ligar`):** página (`foto` e `aovivo`) com CAS por `etag`; desligar revoga sessões e bilhetes e tira do ar na hora (a pasta e a cópia ficam). Religar o que é `publico` ou tem domínio próprio pede Nível 3 `publicados.ligar`. `docker`/`porta`: `501 publicado.modo_exige_ajudante`.
- **Operador local:** `servico operar publicado criar --area <id> --slug <s> --titulo <t> --modo aovivo --origem-rel <pasta> [--junto a,b,pasta]` (sem `--junto`, a pasta inteira). Com `--de-ratoeira playground/<nome>/ratoeira-play.json`: página sem `modo` vira `aovivo` da pasta inteira (o que a Ratoeira serve hoje), `modo: "aovivo"` leva o `junto`, `modo: "foto"` copia. No ao vivo a entrada tem de ser o `index.html`. `--ensaiar` diz modo, origem, alcance e o que sairia hoje, sem gravar.

## Operador local (`servico operar`) e infraestrutura conectada

Com o `servico` rodando, administradores locais operam recursos sem abrir a tela pelo soquete `<pasta_dados>/operador.sock` (`0600`, validado por `SO_PEERCRED` para o mesmo `uid` do serviço), sempre passando pelas mesmas regras e auditoria da API:

```bash
servico operar <grupo> <acao> --config servico.toml --pessoa <admin> [--ensaiar] [--json]
```

Grupos principais: `servidor` (`listar`, `criar`, `atualizar`, `remover`, `sondar-host-key`, `confirmar-chave`, `sondar`, `permissoes`), `proxy` (`listar`, `criar`, `atualizar`, `remover`, `testar`, `testar-todos`), `no` (`renomear`), `cofre` (`gravar`), `mcp-token` (`criar`, `listar`, `revogar`), `rotina`, `scripts`, `conta`, `hospedagem`, `app` e `publicado`. Segredos nunca entram em `argv` (usam `stdin`, Cofre ou arquivo `.env` autorizado).

Documentação complementar:

- [`docs/servidores-nos-e-proxies.md`](servidores-nos-e-proxies.md) — servidores SSH multi-transporte, múltiplos nós, pools de proxies e túneis;
- [`docs/distribuicao-entre-nos.md`](distribuicao-entre-nos.md) — distribuição automática de sessões entre nós (`[distribuicao]`);
- [`docs/rede-e-borda.md`](rede-e-borda.md) — firewall, Cloudflare Tunnel/Access/WAF/Turnstile e WARP;
- [`docs/controle-admin-chat-roadmap.md`](controle-admin-chat-roadmap.md) — aprovação S-24 pelo chat (`admin_chat`) e `operador_local`.
