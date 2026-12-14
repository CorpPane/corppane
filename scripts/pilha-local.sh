#!/usr/bin/env bash
# Pilha local completa do N1 (Base-3, item 4.1): `servico` com o portal
# embutido, duas contas de navegador, um `motor` pareado de verdade e o
# agente falso com roteiros escolhidos pelo pedido. Tudo numa pasta
# temporária, a partir dos executáveis de lançamento (`target/release`).
# Não usa internet nem credencial de fornecedor nenhum.
#
# Uso:
#   cargo build --release
#   scripts/pilha-local.sh [--endereco 127.0.0.1:8080] [--origem http://localhost:8080]...
#                          [--pasta <dir>] [--alvo-dir <target/release>] [--roteiro <arquivo.toml>]
#                          [--tls]
#
# --endereco  onde o `servico` escuta a interface de consumo (padrão:
#             127.0.0.1 numa porta livre). Fora do laço local, o `servico`
#             exige TLS 1.3 (P-36): o script liga `tls_consumo` com um par
#             próprio (`consumo.pem`/`consumo.key`), assinado pela mesma
#             autoridade gerada na hora que assina o par do canal dos nós
#             (`nos.pem`/`nos.key`); o nome alternativo cobre localhost,
#             127.0.0.1, o host de --endereco e o de cada --origem. Na linha
#             JSON saem `ca`, `certificado_consumo` e `san_consumo` (B-9).
# --origem    origem pública aceita na conferência de `Origin` (S-6, C-15);
#             pode repetir. Padrão: http(s)://<endereco> e, no laço local,
#             também http(s)://localhost:<porta>.
# --roteiro   roteiro TOML do agente falso (também PILHA_ROTEIRO). Padrão:
#             o roteiro abaixo, escolhido pelo texto do pedido.
# --tls       liga TLS na interface de consumo mesmo no laço local.
#
# Roteiros do agente falso (pelo texto do pedido; o primeiro que casa):
#   "permissão"  duas edições fora da pasta, com título e conteúdo trazendo
#                caracteres de direção de texto e de largura zero (M-73,
#                `fora_da_pasta`): aprove uma e negue a outra;
#   "lento"      turno lento (texto, 8 s de espera, texto), para fila e parar;
#   "rápido"     um pedaço de texto e fim;
#   qualquer outro texto: resposta em vários pedaços.
#
# Ao subir, imprime UMA linha JSON na saída padrão (o resto vai à saída de
# erro) e fica de pé até SIGINT ou SIGTERM, quando encerra tudo e confere
# que nenhum processo da pilha sobrou.
set -euo pipefail

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENDERECO=""
ORIGENS=()
PASTA=""
ALVO_DIR="$RAIZ/target/release"
ROTEIRO="${PILHA_ROTEIRO:-}"
TLS=0

while [ $# -gt 0 ]; do
  case "$1" in
    --endereco) ENDERECO="$2"; shift 2 ;;
    --origem) ORIGENS+=("$2"); shift 2 ;;
    --pasta) PASTA="$2"; shift 2 ;;
    --alvo-dir) ALVO_DIR="$2"; shift 2 ;;
    --roteiro) ROTEIRO="$2"; shift 2 ;;
    --tls) TLS=1; shift ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "pilha-local: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
done

log() { echo "pilha-local: $*" >&2; }
falhar() { log "ERRO: $*"; exit 1; }

for exe in servico motor motor-agente-falso; do
  [ -x "$ALVO_DIR/$exe" ] || falhar "$ALVO_DIR/$exe não existe; rode 'cargo build --release' antes"
done
for f in openssl curl jq node; do
  command -v "$f" >/dev/null || falhar "falta '$f' no PATH"
done

porta_livre() {
  node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close();});'
}

if [ -z "$PASTA" ]; then
  PASTA="$(mktemp -d "${TMPDIR:-/tmp}/pilha-n1.XXXXXX")"
else
  mkdir -p "$PASTA"
fi
PASTA="$(cd "$PASTA" && pwd -P)"
chmod 700 "$PASTA"
umask 077

if [ -z "$ENDERECO" ]; then
  ENDERECO="127.0.0.1:$(porta_livre)"
fi
HOST="${ENDERECO%:*}"
PORTA="${ENDERECO##*:}"
HOST_URL="$HOST"
case "$HOST" in
  127.*|localhost|"[::1]"|::1) LOCAL=1 ;;
  *) LOCAL=0; TLS=1 ;;
esac
case "$HOST" in *:*) HOST_URL="[$HOST]" ;; esac
case "$HOST" in \[*) HOST_URL="$HOST" ;; esac
ESQUEMA=http
[ "$TLS" = 1 ] && ESQUEMA=https
if [ "$HOST" = "0.0.0.0" ] || [ "$HOST" = "[::]" ]; then
  ALVO="$ESQUEMA://localhost:$PORTA"
else
  ALVO="$ESQUEMA://$HOST_URL:$PORTA"
fi
if [ ${#ORIGENS[@]} -eq 0 ]; then
  ORIGENS=("$ALVO")
  [ "$LOCAL" = 1 ] && ORIGENS+=("$ESQUEMA://localhost:$PORTA")
fi
ORIGEM="${ORIGENS[0]}"

BIN="$PASTA/bin"
mkdir -p "$BIN"
# Ligações com o nome da pasta: todo processo da pilha leva "$PASTA/" na
# linha de comando, e é assim que o encerramento confere que nada sobrou.
for exe in servico motor motor-agente-falso; do
  ln -sf "$ALVO_DIR/$exe" "$BIN/$exe"
done

PIDS=()
SONO=""
# Estado de um PID em /proc: "<estado> <ppid> <início>" (campos 3, 4 e 22 de
# /proc/<pid>/stat; o nome do processo pode ter espaço e parêntese, por isso
# corta depois do último ") "). Vazio se o PID não existe.
stat_de() {
  local s
  { s="$(< "/proc/$1/stat")"; } 2>/dev/null || return 1
  s="${s##*) }"
  set -- $s
  echo "$1 $2 ${20}"
}
# Árvore viva dos PIDs dados (eles e todos os descendentes), como "pid:início".
# O motor solta um `motor anfitriao` por sessão em sessão Unix própria
# (`setsid`, ADR-001), feito para sobreviver ao SIGTERM do motor, e o
# anfitrião segura o agente falso: eles não estão em PIDS nem no grupo do
# motor, mas são filhos dele enquanto ele vive. Por isso a árvore é lida
# ANTES de sinalizar qualquer um, pelo PPID, a partir dos PIDs que esta
# pilha criou; nunca pelo nome ou pela linha de comando.
arvore() {
  local -A filhos=()
  local f p st pp
  for f in /proc/[0-9]*/stat; do
    p="${f#/proc/}"; p="${p%/stat}"
    st="$(stat_de "$p")" || continue
    pp="${st#* }"; pp="${pp%% *}"
    filhos[$pp]+=" $p"
  done
  local fila=("$@") out=()
  while [ ${#fila[@]} -gt 0 ]; do
    p="${fila[0]}"; fila=("${fila[@]:1}")
    st="$(stat_de "$p")" || continue
    [ "${st%% *}" = Z ] && continue
    out+=("$p:${st##* }")
    # shellcheck disable=SC2206
    fila+=(${filhos[$p]:-})
  done
  echo "${out[@]:-}"
}
# Vivo = mesmo PID, mesmo instante de início (PID não reaproveitado) e não zumbi.
vivo() {
  local st
  st="$(stat_de "${1%%:*}")" || return 1
  [ "${st%% *}" != Z ] && [ "${st##* }" = "${1##*:}" ]
}
encerrar() {
  local cod=$?
  trap - INT TERM EXIT
  # O `sleep` do laço de espera lá embaixo é filho deste script, não da pilha.
  if [ -n "${SONO:-}" ]; then kill "$SONO" 2>/dev/null || true; wait "$SONO" 2>/dev/null || true; fi
  log "encerrando a pilha em $PASTA"
  local membros m vivos forcados=() sobra
  read -r -a membros <<<"$(arvore "${PIDS[@]}")"
  log "árvore da pilha: ${#membros[@]} processo(s) (${#PIDS[@]} criados aqui e os descendentes deles)"
  # SIGTERM a todos: primeiro os criados aqui, do último ao primeiro (motor
  # antes do servico), depois os descendentes que eles deixariam para trás.
  for ((i=${#PIDS[@]}-1; i>=0; i--)); do
    kill -TERM "${PIDS[$i]}" 2>/dev/null || true
  done
  for m in "${membros[@]}"; do
    vivo "$m" && kill -TERM "${m%%:*}" 2>/dev/null || true
  done
  # Até 10 s para tudo cair; os filhos diretos são colhidos com `wait`.
  for _ in $(seq 1 200); do
    vivos=0
    for m in "${membros[@]}"; do vivo "$m" && vivos=$((vivos + 1)); done
    [ "$vivos" = 0 ] && break
    sleep 0.05
  done
  for m in "${membros[@]}"; do
    if vivo "$m"; then
      forcados+=("${m%%:*}")
      kill -KILL "${m%%:*}" 2>/dev/null || true
    fi
  done
  for p in "${PIDS[@]}"; do wait "$p" 2>/dev/null || true; done
  if [ ${#forcados[@]} -gt 0 ]; then
    log "não caíram com SIGTERM em 10 s (morte forçada por PID): ${forcados[*]}"
    cod=1
  fi
  # Conferência só de leitura: processo com a pasta na linha de comando que
  # não estava na árvore. Não se mata por nome; aparece no log e falha.
  sobra="$(pgrep -f "$PASTA/" || true)"
  if [ -n "$sobra" ]; then
    log "processos fora da árvore da pilha ainda com $PASTA/ na linha de comando:"
    ps -o pid=,ppid=,args= -p "$(echo $sobra | tr ' ' ,)" >&2 || true
    cod=1
  elif [ ${#forcados[@]} -eq 0 ]; then
    log "nenhum processo da pilha sobrou"
  fi
  exit "$cod"
}
trap encerrar EXIT
trap 'exit 0' INT TERM

# ---------------------------------------------------------------- TLS
# Uma autoridade gerada na hora e dois pares assinados por ela (P-36: o
# canal dos nós e a interface de consumo não dividem certificado nem chave):
#   nos.pem/nos.key          canal dos nós (127.0.0.1, wss://localhost);
#   consumo.pem/consumo.key  interface de consumo (`[tls_consumo]`), com o
#                            nome alternativo cobrindo localhost, 127.0.0.1,
#                            o host de --endereco e o de cada --origem.
TLSD="$PASTA/tls"
mkdir -p "$TLSD"

# "DNS:<nome>" ou "IP:<endereço>" de um host (sem colchetes); nada para os
# curingas de escuta (0.0.0.0, ::) e para vazio.
san_de() {
  local h="${1#[}"
  h="${h%]}"
  case "$h" in
    ""|0.0.0.0|::) return 0 ;;
  esac
  if [[ "$h" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$h" == *:* ]]; then
    echo "IP:$h"
  else
    echo "DNS:$h"
  fi
}
# Host de uma origem esquema://host[:porta].
host_da_origem() {
  local o="${1#*://}"
  o="${o%%/*}"
  if [ "${o#[}" != "$o" ]; then
    echo "${o%%]*}]"
  else
    echo "${o%%:*}"
  fi
}
SAN_CONSUMO=("DNS:localhost" "IP:127.0.0.1")
for h in "$HOST" $(for o in "${ORIGENS[@]}"; do host_da_origem "$o"; done); do
  s="$(san_de "$h")"
  [ -n "$s" ] || continue
  case " ${SAN_CONSUMO[*]} " in *" $s "*) ;; *) SAN_CONSUMO+=("$s") ;; esac
done
SAN_CONSUMO_TXT="$(IFS=,; echo "${SAN_CONSUMO[*]}")"

par_tls() { # <nome> <subjectAltName>
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$2" > "$1.ext"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$1.key" -out "$1.csr" -subj "/CN=localhost" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out "$1.pem" -days 2 -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr"
}
(
  cd "$TLSD"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout ca.key -out ca.pem -days 2 -subj "/CN=pilha-n1-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  par_tls nos "DNS:localhost,IP:127.0.0.1"
  if [ "$TLS" = 1 ]; then
    par_tls consumo "$SAN_CONSUMO_TXT"
  fi
)
CA="$TLSD/ca.pem"
CERT_CONSUMO=""
[ "$TLS" = 1 ] && CERT_CONSUMO="$TLSD/consumo.pem"

# ---------------------------------------------------------------- servico
PORTA_NOS="$(porta_livre)"
ORIGENS_TOML="$(printf '"%s",' "${ORIGENS[@]}")"
ORIGENS_TOML="[${ORIGENS_TOML%,}]"
CFG="$PASTA/servico.toml"
{
  echo "pasta_dados = \"$PASTA/srv\""
  echo "endereco_nos = \"127.0.0.1:$PORTA_NOS\""
  echo "endereco_api = \"$ENDERECO\""
  echo "endereco_publico = \"wss://localhost:$PORTA_NOS/contrato\""
  echo "certificado = \"$TLSD/nos.pem\""
  echo "chave_tls = \"$TLSD/nos.key\""
  echo "origens_permitidas = $ORIGENS_TOML"
  if [ "$TLS" = 1 ]; then
    echo "[tls_consumo]"
    echo "certificado = \"$TLSD/consumo.pem\""
    echo "chave = \"$TLSD/consumo.key\""
  fi
  # Terminal PTY (Onda 3, PS-C1..C5) ligado SÓ nesta pilha de teste: o padrão
  # do servico é desligado (config.rs, TerminalConfig) e sem isto o
  # e2e-onda3 (passos 3 e 7) leva 503 `terminal.desabilitado`. O shell é do
  # usuário que roda a pilha, com cwd na área padrão `trabalho`
  # ($PASTA/srv/areas/trabalho); `exigir_admin` fica no padrão (só a conta
  # administradora abre). `/bin/sh` em vez do bash padrão: o e2e conta com
  # ele e não lê o ~/.bashrc de quem roda o teste.
  echo "[terminal]"
  echo "habilitado = true"
  echo "exigir_admin = true"
  if [ -x /bin/sh ]; then echo "shell = \"/bin/sh\""; fi
} > "$CFG"
chmod 600 "$CFG"

# Duas contas (C-10), senhas aleatórias em arquivo 0600.
ADM=ana
COMUM=bia
SENHA_ADM="$PASTA/senha-$ADM"
SENHA_COMUM="$PASTA/senha-$COMUM"
openssl rand -base64 24 | tr -d '\n' > "$SENHA_ADM"
openssl rand -base64 24 | tr -d '\n' > "$SENHA_COMUM"
chmod 600 "$SENHA_ADM" "$SENHA_COMUM"
"$BIN/servico" conta definir --config "$CFG" --pessoa "$ADM" --nome "Ana" --papel administrador --senha-arquivo "$SENHA_ADM" >&2
"$BIN/servico" conta definir --config "$CFG" --pessoa "$COMUM" --nome "Bia" --papel usuario --senha-arquivo "$SENHA_COMUM" >&2

"$BIN/servico" executar --config "$CFG" > "$PASTA/servico.log" 2>&1 < /dev/null &
PIDS+=($!)

CURL=(curl -sS --max-time 10)
[ "$TLS" = 1 ] && CURL+=(--cacert "$CA")
BASE_LOCAL="$ESQUEMA://127.0.0.1:$PORTA"
[ "$TLS" = 1 ] && BASE_LOCAL="https://localhost:$PORTA" && CURL+=(--resolve "localhost:$PORTA:127.0.0.1")
[ "$LOCAL" = 1 ] && [ "$HOST" != "127.0.0.1" ] && [ "$TLS" = 0 ] && BASE_LOCAL="http://$HOST_URL:$PORTA"
for _ in $(seq 1 200); do
  if "${CURL[@]}" -o /dev/null -w '%{http_code}' "$BASE_LOCAL/saude" 2>/dev/null | grep -q 200; then
    break
  fi
  kill -0 "${PIDS[0]}" 2>/dev/null || { cat "$PASTA/servico.log" >&2; falhar "o servico não subiu"; }
  sleep 0.05
done

# ---------------------------------------------------------------- motor
HOME_M="$PASTA/motor/home"
CONF_M="$HOME_M/.config"
mkdir -p "$CONF_M/motor" "$HOME_M/.local/share" "$PASTA/motor/run"
chmod 700 "$HOME_M" "$CONF_M" "$CONF_M/motor" "$HOME_M/.local/share" "$PASTA/motor/run"
PROJETO="$PASTA/projeto"
FORA="$PASTA/fora-da-pasta"
mkdir -p "$PROJETO" "$FORA"
echo "# Projeto da pilha local" > "$PROJETO/LEIA-ME.md"

if [ -z "$ROTEIRO" ]; then
  ROTEIRO="$PASTA/roteiro.toml"
  # M-73: U+202E (direção da direita para a esquerda), U+2066/U+2069
  # (isolamento), U+200B (largura zero) e U+FEFF, no caminho (título) e no
  # conteúdo; os dois caminhos ficam fora da pasta de trabalho.
  cat > "$ROTEIRO" <<EOF
[[passo]]
quando = "permissão"
acoes = [
  { tipo = "texto", pedacos = 1, texto = "Vou pedir duas edições fora da pasta." },
  { tipo = "editar_arquivo", caminho = "$FORA/aprovar‮txt.md", conteudo = "linha com largura​zero e ⁦isolado⁩ e ﻿marca\n" },
  { tipo = "editar_arquivo", caminho = "$FORA/negar​‮exe.txt", conteudo = "conteúdo ‮invertido‬ com​zero\n" },
  { tipo = "texto", pedacos = 1, texto = "Fim das edições." },
]

[[passo]]
quando = "lento"
acoes = [
  { tipo = "texto", pedacos = 2, intervalo_ms = 200 },
  { tipo = "esperar", ms = 8000 },
  { tipo = "texto", pedacos = 1, texto = "Turno lento terminado." },
]

[[passo]]
quando = "rápido"
acoes = [ { tipo = "texto", pedacos = 1, texto = "Resposta rápida." } ]

[[passo]]
acoes = [
  { tipo = "texto", pedacos = 6, intervalo_ms = 120 },
  { tipo = "texto", pedacos = 1, texto = "Fim da resposta em pedaços." },
]
EOF
fi

cat > "$CONF_M/motor/politica.toml" <<EOF
pastas_permitidas = ["$PROJETO"]
agentes_permitidos = ["falso"]
modos_permitidos = ["pergunta_sempre", "aceita_edicoes"]
abrir_sem_limites_impostos = true
teto_sessoes_acordadas = 4
EOF
cat > "$CONF_M/motor/config.toml" <<EOF
prazo_permissao_s = 600
prazo_parada_apos_cancelar_s = 1
reconexao_inicial_s = 0.2
reconexao_teto_s = 2
EOF
cat > "$CONF_M/motor/agentes.toml" <<EOF
versao_tabela = 1
[[agente]]
id = "falso"
nome = "Agente falso (testes)"
fornecedor = "testes"
pacote = "local"
executavel = "$BIN/motor-agente-falso"
versao_minima = "0.0.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1
[agente.credenciais]
tipos = ["chave_api"]
login_no_agente_permitido = false
chave_api_variavel = "CHAVE_FALSA"
pasta_config_variavel = "FALSO_CONFIG_DIR"
[agente.ambiente]
remover = ["CHAVE_FALSA"]
[agente.ambiente.fixar]
AGENTE_FALSO_ROTEIRO = "$ROTEIRO"
AGENTE_FALSO_REGISTRO = "$PASTA/agente.jsonl"
[agente.sessao]
opcoes_meta = "falso.options"
campo_fontes_config = "settingSources"
fontes_config_pessoal = ["user"]
fontes_config_do_projeto = ["project", "local"]
opcoes_sem_modo_sem_permissao = { allowDangerouslySkipPermissions = false }
uso_modelo_meta = "_falso/model"
[agente.modos]
ask = "pergunta_sempre"
edits = "aceita_edicoes"
yolo = "sem_permissao"
EOF
chmod 600 "$CONF_M/motor/"*.toml

# Um vetor, não uma função: em segundo plano, `$!` é o próprio motor (uma
# função viraria um subshell, e o SIGTERM não chegaria ao motor).
MOTOR=(env -i HOME="$HOME_M" XDG_CONFIG_HOME="$CONF_M" XDG_DATA_HOME="$HOME_M/.local/share"
  XDG_RUNTIME_DIR="$PASTA/motor/run" SSL_CERT_FILE="$CA" PATH="$PATH" USER=pilha "$BIN/motor")
# Chave falsa (não é de fornecedor nenhum): o agente falso só a exige presente.
openssl rand -hex 16 | sed 's/^/sk-falsa-/' | "${MOTOR[@]}" perfil criar teste --agente falso >&2

# ---------------------------------------------------------------- pareamento
# Pareamento de verdade (S-12 a S-14): a administradora entra pelo cookie,
# gera o código de uso único, o motor pareia e ela confirma a impressão.
JAR="$PASTA/cookies-script"
api() {
  local metodo="$1" caminho="$2" corpo="${3:-}"
  local a=("${CURL[@]}" -b "$JAR" -c "$JAR" -X "$metodo" -H "Origin: $ORIGEM" -H "Accept: application/json")
  if [ -n "$corpo" ]; then a+=(-H "Content-Type: application/json" --data-binary "$corpo"); fi
  "${a[@]}" "$BASE_LOCAL$caminho"
}
CORPO="$(jq -cn --arg p "$ADM" --rawfile s "$SENHA_ADM" '{pessoa: $p, senha: $s}')"
api POST /api/v1/sessao-web/entrar "$CORPO" | jq -e '.ok == true' >/dev/null || falhar "a administradora não entrou"
COD="$(api POST /api/v1/nos/pareamento '{}')"
CODIGO="$(jq -r .codigo <<<"$COD")"
END_NOS="$(jq -r .endereco <<<"$COD")"
[ -n "$CODIGO" ] && [ "$CODIGO" != null ] || falhar "sem código de pareamento: $COD"
"${MOTOR[@]}" parear "$END_NOS" "$CODIGO" > "$PASTA/parear.log" 2>&1 < /dev/null &
P_PAREAR=$!
PIDS+=($P_PAREAR)
TENT=""
for _ in $(seq 1 200); do
  TENT="$(api GET /api/v1/nos/pareamentos | jq -c '.pareamentos[0] // empty')"
  [ -n "$TENT" ] && break
  sleep 0.05
done
[ -n "$TENT" ] || { cat "$PASTA/parear.log" >&2; falhar "nenhuma tentativa de pareamento"; }
ID_T="$(jq -r .id <<<"$TENT")"
IMP="$(jq -c '{impressao_digital: .impressao_digital}' <<<"$TENT")"
NO="$(api POST "/api/v1/nos/pareamentos/$ID_T/confirmar" "$IMP" | jq -r .no)"
[ -n "$NO" ] && [ "$NO" != null ] || falhar "confirmação recusada"
wait "$P_PAREAR" || { cat "$PASTA/parear.log" >&2; falhar "motor parear falhou"; }
unset 'PIDS[-1]'

"${MOTOR[@]}" executar > "$PASTA/motor.log" 2>&1 < /dev/null &
PIDS+=($!)
for _ in $(seq 1 200); do
  EST="$(api GET /api/v1/nos | jq -r --arg n "$NO" '.nos[] | select(.no == $n) | .estado_conexao')"
  [ "$EST" = conectado ] && break
  sleep 0.1
done
[ "$EST" = conectado ] || { cat "$PASTA/motor.log" >&2; falhar "o nó não conectou ($EST)"; }
# O script sai da conta da administradora: o roteiro entra pelo formulário.
api POST /api/v1/sessao-web/sair '{}' >/dev/null || true
rm -f "$JAR"

jq -cn --arg alvo "$ALVO" --arg endereco "$ENDERECO" --arg origem "$ORIGEM" \
  --argjson origens "$(printf '%s\n' "${ORIGENS[@]}" | jq -R . | jq -sc .)" \
  --arg adm "$ADM" --arg comum "$COMUM" --arg sadm "$SENHA_ADM" --arg scomum "$SENHA_COMUM" \
  --arg no "$NO" --arg pasta "$PASTA" --arg projeto "$PROJETO" --arg fora "$FORA" \
  --arg ca "$CA" --argjson tls "$([ "$TLS" = 1 ] && echo true || echo false)" \
  --arg cert "$CERT_CONSUMO" --arg san "$SAN_CONSUMO_TXT" \
  --argjson pids "$(printf '%s\n' "${PIDS[@]}" | jq -sc .)" \
  '{alvo: $alvo, endereco: $endereco, origem: $origem, origens: $origens, tls: $tls, ca: (if $tls then $ca else null end),
    certificado_consumo: (if $tls then $cert else null end), san_consumo: (if $tls then ($san | split(",")) else null end),
    pessoas: [{pessoa: $adm, papel: "administrador", senha_arquivo: $sadm}, {pessoa: $comum, papel: "usuario", senha_arquivo: $scomum}],
    no: $no, agente: "falso", perfil: "teste", pasta_trabalho: $projeto, pasta_fora: $fora, pasta: $pasta, pids: $pids}'

# De pé até SIGINT/SIGTERM (ou até um dos processos cair).
while true; do
  for p in "${PIDS[@]}"; do
    kill -0 "$p" 2>/dev/null || falhar "processo $p caiu; veja $PASTA/*.log"
  done
  sleep 0.5 &
  SONO=$!
  wait "$SONO" || true
done
