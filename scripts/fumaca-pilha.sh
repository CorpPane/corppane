#!/usr/bin/env bash
# Prova de fumaça sem navegador da pilha local (Base-3, item 4.3).
# Sobe scripts/pilha-local.sh, confere com curl e derruba com SIGTERM.
#
#   cargo build --release && scripts/fumaca-pilha.sh
#   scripts/fumaca-pilha.sh --tls   # fora do laço local (0.0.0.0), com TLS
#                                   # na interface de consumo (P-36; Base-3b, item 3)
#
# Os demais argumentos vão para scripts/pilha-local.sh.
set -euo pipefail
RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/fumaca-n1.XXXXXX")"
chmod 700 "$TMP"
PASSOU=0
FALHOU=0
ok() { echo "ok   - $*"; PASSOU=$((PASSOU+1)); }
nao() { echo "FALHA - $*"; FALHOU=$((FALHOU+1)); }
conf() { local d="$1"; shift; if "$@"; then ok "$d"; else nao "$d"; fi; }

MODO_TLS=0
ARGS=()
for a in "$@"; do
  if [ "$a" = --tls ]; then MODO_TLS=1; else ARGS+=("$a"); fi
done
if [ "$MODO_TLS" = 1 ]; then
  P="$(node -e 'const s=require("net").createServer();s.listen(0,"0.0.0.0",()=>{console.log(s.address().port);s.close();});')"
  ARGS=(--endereco "0.0.0.0:$P" --origem "https://localhost:$P" ${ARGS[@]+"${ARGS[@]}"})
fi

"$RAIZ/scripts/pilha-local.sh" --pasta "$TMP/pilha" ${ARGS[@]+"${ARGS[@]}"} > "$TMP/pilha.json" 2> "$TMP/pilha.err" &
PILHA=$!
for _ in $(seq 1 600); do
  [ -s "$TMP/pilha.json" ] && break
  kill -0 "$PILHA" 2>/dev/null || { cat "$TMP/pilha.err"; echo "a pilha não subiu"; exit 1; }
  sleep 0.1
done
J="$(head -1 "$TMP/pilha.json")"
echo "pilha: $J"
ALVO="$(jq -r .alvo <<<"$J")"
ORIGEM="$(jq -r .origem <<<"$J")"
NO="$(jq -r .no <<<"$J")"
PROJ="$(jq -r .pasta_trabalho <<<"$J")"
PASTA="$(jq -r .pasta <<<"$J")"
ADM="$(jq -r '.pessoas[0].pessoa' <<<"$J")"; SADM="$(jq -r '.pessoas[0].senha_arquivo' <<<"$J")"
COM="$(jq -r '.pessoas[1].pessoa' <<<"$J")"; SCOM="$(jq -r '.pessoas[1].senha_arquivo' <<<"$J")"
C=(curl -sS --max-time 10)
[ "$(jq -r .tls <<<"$J")" = true ] && C+=(--cacert "$(jq -r .ca <<<"$J")")

# 0. (só --tls) fora do laço local, https conferido contra a autoridade da
# pilha, com um par próprio na interface de consumo (P-36, B-9)
if [ "$MODO_TLS" = 1 ]; then
  CA_PEM="$(jq -r .ca <<<"$J")"
  TLSD="$(dirname "$CA_PEM")"
  END="$(jq -r .endereco <<<"$J")"
  PORTA="${END##*:}"
  conf "a pilha escuta fora do laço local ($END) com TLS (alvo $ALVO)" bash -c "[ '${END%:*}' = 0.0.0.0 ] && [ \"\$(jq -r .tls <<<'$J')\" = true ] && [ '${ALVO%%://*}' = https ]"
  conf "servico.toml: [tls_consumo] com consumo.pem/consumo.key, canal dos nós com nos.pem/nos.key" bash -c "grep -q '^certificado = \"$TLSD/nos.pem\"' '$PASTA/servico.toml' && grep -A2 '^\[tls_consumo\]' '$PASTA/servico.toml' | grep -q 'consumo.pem' && grep -A2 '^\[tls_consumo\]' '$PASTA/servico.toml' | grep -q 'consumo.key'"
  spki() { openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}'; }
  conf "o par de consumo e o dos nós têm chaves diferentes" bash -c "[ '$(spki "$TLSD/consumo.pem")' != '$(spki "$TLSD/nos.pem")' ]"
  conf "os dois pares são assinados pela autoridade da pilha" bash -c "openssl verify -CAfile '$CA_PEM' '$TLSD/consumo.pem' '$TLSD/nos.pem' >/dev/null"
  SAN_TXT="$(openssl x509 -in "$TLSD/consumo.pem" -noout -ext subjectAltName | tail -n +2 | tr -d ' ')"
  echo "     subjectAltName do par de consumo: $SAN_TXT"
  conf "nome alternativo do par de consumo cobre localhost e 127.0.0.1" bash -c "grep -q 'DNS:localhost' <<<'$SAN_TXT' && grep -q 'IPAddress:127.0.0.1' <<<'$SAN_TXT'"
  "${C[@]}" -D "$TMP/h0" -o /dev/null "https://localhost:$PORTA/" || true
  conf "GET / por https://localhost:$PORTA com --cacert dá 200" grep -q '^HTTP/1.1 200' "$TMP/h0"
  IP_FORA="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.' | grep -v '^127\.' | head -1 || true)"
  if [ -n "$IP_FORA" ]; then
    "${C[@]}" -D "$TMP/h0b" -o /dev/null --resolve "localhost:$PORTA:$IP_FORA" "https://localhost:$PORTA/" || true
    conf "GET / chega também pelo endereço fora do laço local ($IP_FORA), por https com --cacert" grep -q '^HTTP/1.1 200' "$TMP/h0b"
  fi
  COD_SEM_CA="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "https://localhost:$PORTA/" 2>/dev/null || true)"
  conf "sem a autoridade da pilha, o certificado é recusado (curl $COD_SEM_CA)" test "$COD_SEM_CA" = 000
  COD_HTTP="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://localhost:$PORTA/" 2>/dev/null || true)"
  conf "http em texto puro na mesma porta não é servido (curl $COD_HTTP)" bash -c "[ '$COD_HTTP' != 200 ]"
  TLS_VER="$(openssl s_client -connect "127.0.0.1:$PORTA" -servername localhost -CAfile "$CA_PEM" -verify_return_error </dev/null 2>/dev/null | grep -m1 -E '^ *Protocol *:|^New, TLSv' || true)"
  echo "     $TLS_VER"
  conf "TLS 1.3 na interface de consumo" grep -q 'TLSv1.3' <<<"$TLS_VER"
fi

# 1. GET / com referências versionadas
"${C[@]}" -D "$TMP/h1" -o "$TMP/index.html" "$ALVO/"
V="$(grep -o '/ativos/[0-9a-f]\{16\}/' "$TMP/index.html" | head -1 | cut -d/ -f3)"
conf "GET / dá 200" grep -q '^HTTP/1.1 200' "$TMP/h1"
conf "GET / com referências versionadas (/ativos/$V/...)" bash -c "[ -n '$V' ] && grep -q '/ativos/$V/js/main.js' '$TMP/index.html' && ! grep -Eq '\"/ativos/[^0-9]' '$TMP/index.html'"
echo "     $(grep -o '"/ativos/[^"]*"' "$TMP/index.html" | sort -u | tr '\n' ' ')"

# 2. ativo versionado imutável
"${C[@]}" -D "$TMP/h2" -o /dev/null -H 'Accept-Encoding: gzip' "$ALVO/ativos/$V/js/main.js"
conf "GET /ativos/$V/js/main.js dá 200" grep -q '^HTTP/1.1 200' "$TMP/h2"
conf "ativo com Cache-Control immutable" grep -qi '^cache-control: public, max-age=31536000, immutable' "$TMP/h2"
grep -i '^\(cache-control\|content-type\|content-encoding\|content-security-policy\):' "$TMP/h2" | sed 's/^/     /'

# 3. entrar com a conta comum (e a administradora autoriza a comum no nó)
entrar() { jq -cn --arg p "$1" --rawfile s "$2" '{pessoa:$p, senha:$s}' | "${C[@]}" -D "$3" -o /dev/null -c "$4" -H "Origin: $ORIGEM" -H 'Content-Type: application/json' --data-binary @- "$ALVO/api/v1/sessao-web/entrar"; }
entrar "$ADM" "$SADM" "$TMP/h3a" "$TMP/jar-adm"
"${C[@]}" -b "$TMP/jar-adm" -H "Origin: $ORIGEM" -H 'Content-Type: application/json' -X PUT --data "{\"autorizados\":[\"$COM\"]}" "$ALVO/api/v1/nos/$NO/autorizados" > "$TMP/aut.json"
conf "administradora autoriza $COM no nó" jq -e ".autorizados == [\"$COM\"]" "$TMP/aut.json"
entrar "$COM" "$SCOM" "$TMP/h3" "$TMP/jar"
conf "entrar com a conta comum dá 200" grep -q '^HTTP/1.1 200' "$TMP/h3"
conf "entrar devolve o cookie HttpOnly; SameSite=Strict" grep -qi '^set-cookie: .*HttpOnly.*SameSite=Strict' "$TMP/h3"
grep -i '^set-cookie:' "$TMP/h3" | sed -E 's/=[^;]+;/=<valor>;/' | sed 's/^/     /'
if [ "$MODO_TLS" = 1 ]; then
  conf "com TLS, o cookie sai com Secure e o prefixo __Host-" grep -qiE '^set-cookie: __Host-motor_web=[^;]+;.*Secure' "$TMP/h3"
fi

# 4. SSE com o cookie
ABRE="$("${C[@]}" -b "$TMP/jar" -H "Origin: $ORIGEM" -H 'Content-Type: application/json' \
  --data "{\"no\":\"$NO\",\"agente\":\"falso\",\"perfil\":\"teste\",\"pasta\":\"$PROJ\",\"modo\":{\"classe\":\"pergunta_sempre\"}}" "$ALVO/api/v1/sessoes")"
S="$(jq -r '.sessao // .resultado.sessao // empty' <<<"$ABRE")"
conf "$COM abre sessão no nó autorizado" test -n "$S"
# SSE com o cookie: um leitor em Node que grava cada pedaço ao chegar (o
# curl em segundo plano só esvazia o arquivo ao sair).
CK="$(awk '$6 ~ /motor_web$/ {print $6"="$7}' "$TMP/jar" | tail -1)"
CA_ARQ="$(jq -r '.ca // ""' <<<"$J")"
sse() {
  node -e '
    const [u, ck, out, ca] = process.argv.slice(1);
    const fs = require("fs");
    const mod = require(u.startsWith("https") ? "https" : "http");
    mod.get(u, { headers: { Cookie: ck, "Sec-Fetch-Site": "same-origin", Accept: "text/event-stream" }, ca: ca ? fs.readFileSync(ca) : undefined }, (r) => {
      fs.appendFileSync(out, `HTTP/1.1 ${r.statusCode}\ncontent-type: ${r.headers["content-type"]}\n\n`);
      r.on("data", (c) => fs.appendFileSync(out, c));
      r.on("close", () => process.exit(0));
    }).on("error", () => process.exit(1));
  ' "$1" "$CK" "$2" "$CA_ARQ" &
}
sse "$ALVO/api/v1/sessoes/$S/fluxo" "$TMP/fluxo-sessao.txt"
F1=$!
sse "$ALVO/api/v1/fluxo" "$TMP/fluxo-global.txt"
F2=$!
sse "$ALVO/v1/fluxo" "$TMP/fluxo-v1.txt"
F3=$!
sleep 0.5
conf "SSE da sessão abre com o cookie (200, text/event-stream)" bash -c "grep -q '^HTTP/1.1 200' '$TMP/fluxo-sessao.txt' && grep -qi '^content-type: text/event-stream' '$TMP/fluxo-sessao.txt'"
conf "SSE global /api/v1/fluxo abre com o cookie" grep -q '^HTTP/1.1 200' "$TMP/fluxo-global.txt"
conf "SSE /v1/fluxo abre com o cookie" grep -q '^HTTP/1.1 200' "$TMP/fluxo-v1.txt"

# 5. pedido ao agente falso → eventos no fluxo
"${C[@]}" -b "$TMP/jar" -H "Origin: $ORIGEM" -H 'Content-Type: application/json' --data '{"texto":"Conte em pedaços."}' "$ALVO/api/v1/sessoes/$S/mensagens" > "$TMP/msg.json"
conf "POST mensagens dá ok" jq -e '.ok == true' "$TMP/msg.json"
for _ in $(seq 1 100); do grep -q '^event: *turno.fim' "$TMP/fluxo-sessao.txt" && break; sleep 0.1; done
conf "o pedido produz eventos no fluxo (turno.inicio, mensagem.pedaco, turno.fim)" bash -c "grep -q '^event: *turno.inicio' '$TMP/fluxo-sessao.txt' && grep -q '^event: *mensagem.pedaco' '$TMP/fluxo-sessao.txt' && grep -q '^event: *turno.fim' '$TMP/fluxo-sessao.txt'"
echo "     eventos: $(grep '^event:' "$TMP/fluxo-sessao.txt" | sed 's/^event: *//' | tr -d '\r' | uniq -c | tr -s ' ' | tr '\n' ',')"
conf "fluxo global recebe turno.inicio/turno.fim" grep -q '^event: *turno.fim' "$TMP/fluxo-global.txt"

# 6. sair derruba o SSE
T0=$(date +%s%N)
"${C[@]}" -b "$TMP/jar" -H "Origin: $ORIGEM" -H 'Content-Type: application/json' --data '{}' -o /dev/null -w '%{http_code}' "$ALVO/api/v1/sessao-web/sair" > "$TMP/sair.code"
conf "sair dá 200" grep -q 200 "$TMP/sair.code"
caiu() { for _ in $(seq 1 200); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.005; done; return 1; }
for p in $F1 $F2 $F3; do caiu "$p" || true; done
T1=$(date +%s%N)
MS=$(( (T1 - T0) / 1000000 ))
conf "sair derruba os 3 SSE do cookie (sessão, /api/v1/fluxo, /v1/fluxo) em ${MS} ms (≤ 1 s)" bash -c "! kill -0 $F1 2>/dev/null && ! kill -0 $F2 2>/dev/null && ! kill -0 $F3 2>/dev/null && [ $MS -le 1000 ]"
COD="$("${C[@]}" -b "$TMP/jar" -H 'Sec-Fetch-Site: same-origin' -o /dev/null -w '%{http_code}' "$ALVO/api/v1/fluxo")"
conf "reabrir o SSE com o mesmo cookie dá 401 ($COD)" test "$COD" = 401

# 7. SIGTERM encerra a pilha sem sobra
kill -TERM "$PILHA"
for _ in $(seq 1 200); do kill -0 "$PILHA" 2>/dev/null || break; sleep 0.05; done
wait "$PILHA" && FIM=0 || FIM=$?
tail -2 "$TMP/pilha.err" | sed 's/^/     /'
SOBRA="$(pgrep -f "$PASTA/" || true)"
conf "SIGTERM encerra a pilha (saída $FIM) sem processo que sobre" bash -c "[ $FIM -eq 0 ] && [ -z '$SOBRA' ]"

echo "resultado: $PASSOU ok, $FALHOU falhas (pasta $TMP)"
[ "$FALHOU" -eq 0 ]
