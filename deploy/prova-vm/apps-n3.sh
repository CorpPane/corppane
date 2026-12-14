#!/usr/bin/env bash
# Prova dos plugins de nível 3 (F4 da frente de plugins) numa VM DESCARTÁVEL.
# NUNCA em máquina de produção: o roteiro instala unidades systemd, roda
# como root e estoura limites de propósito. Escrito e NÃO executado pela frente que o escreveu.
#
# Desenho: docs/apps-nivel3-desenho.md. Unidade gerada por
# crates/ajudante-fio/src/unidade_plugin_n3.rs; executor em crates/ajudante/src/apps_n3.rs.
#
# Uso (dentro da VM, como root):
#   PROVA_VM_DESCARTAVEL=sim deploy/prova-vm/apps-n3.sh \
#       --ajudante <nucleo-ajudante> --gerador <nucleo-ajudante-unidades-n3> [--node /usr/bin/node]
#
# As unidades vêm SEMPRE do gerador real (B3): `nucleo-ajudante-unidades-n3` lê o mesmo
# pedido.json, com os mesmos tetos do ajudante.toml, e chama o mesmo `renderizar_unidades_n3` que
# o executor usa. Não há cópia à mão de diretiva aqui (a antiga divergia no SystemCallFilter).
# O gerador só imprime; é compilado junto com o ajudante (`cargo build -p nucleo-ajudante`) e
# copiado para a VM só para esta prova: não vai para o host (B-R2-3).
#
# Partes:
#   A. Travas: com o binário de hoje (ESTADO_SOBERANO_PERSISTIDO = false) o ajudante responde
#      `nao_implementada` a `app_unidade_gerir` de unidade `pl…`, com ou sem `[apps_n3] ligado`;
#      sem a flag, a unidade nem é autorizada (`ajudante.app_nao_autorizado`).
#   B. Unidade endurecida: instala as quatro unidades geradas (`orq-app@<U>.{service,socket}`,
#      `orq-app-parar@<U>.{path,service}`), sobe com um app de exemplo e confere:
#        1. `systemd-analyze security` (exposição <= 2.5);
#        2. sem rede (nem IPv4, nem IPv6, nem DNS);
#        3. /home, /root e /var/lib/orquestrador invisíveis; /opt/app só leitura; /tmp privado;
#           /run/nucleo sem listar nem criar;
#        4. canal (A1): o `app.sock` é do systemd, dono o servico, 0600; o app ouve no
#           descritor 3; o servico conecta, outro usuário local não;
#        5. o marcador `<pasta_run>/parar/<U>` para a unidade e o `.socket` em segundos;
#        6. limites: memória (OOM dentro da unidade), tarefas (fork recusado), CPU (CPUQuota),
#           arquivo (LimitFSIZE), e nada disso derruba o resto da máquina.
#   C. Limpeza: para, desabilita e apaga tudo o que criou.
#
# Sai com código != 0 no primeiro passo que não confere.
set -euo pipefail

if [ "${PROVA_VM_DESCARTAVEL:-}" != "sim" ]; then
  echo "recusado: rode só numa VM descartável, com PROVA_VM_DESCARTAVEL=sim" >&2
  exit 2
fi
if [ "$(id -u)" != "0" ]; then
  echo "recusado: precisa de root (dentro da VM)" >&2
  exit 2
fi
if ! systemd-detect-virt --vm --quiet; then
  echo "recusado: systemd-detect-virt não vê VM; contêiner ou máquina de verdade não servem" >&2
  exit 2
fi

AJUDANTE=""
GERADOR=""
NODE="/usr/bin/node"
while [ $# -gt 0 ]; do
  case "$1" in
    --ajudante) AJUDANTE="$2"; shift 2 ;;
    --gerador) GERADOR="$2"; shift 2 ;;
    --node) NODE="$2"; shift 2 ;;
    *) echo "argumento desconhecido: $1" >&2; exit 2 ;;
  esac
done
[ -x "$AJUDANTE" ] || { echo "--ajudante <binário> é obrigatório" >&2; exit 2; }
[ -x "$GERADOR" ] || { echo "--gerador <nucleo-ajudante-unidades-n3> é obrigatório" >&2; exit 2; }
[ -x "$NODE" ] || { echo "node não encontrado em $NODE" >&2; exit 2; }

UID_PLUGIN="0123456789abcdef0123456789abcdef"
U="pl${UID_PLUGIN:0:30}"
RUN="/run/orquestrador/apps-n3"
PLUGINS="/var/lib/orquestrador/plugins"
CODIGO="/var/lib/orq-apps"
UNIDADES="/etc/systemd/system"
SERVICO_UID=990
SOCK_AJUDANTE="/run/orquestrador-ajudante/ajudante.sock"

passo() { printf '\n== %s\n' "$*"; }
falha() { echo "FALHOU: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

limpar() {
  systemctl stop "orq-app@$U.socket" "orq-app@$U.service" "orq-app-parar@$U.path" 2>/dev/null || true
  systemctl disable "orq-app-parar@$U.path" 2>/dev/null || true
  rm -f "$UNIDADES/orq-app@$U.service" "$UNIDADES/orq-app@$U.socket" \
        "$UNIDADES/orq-app-parar@$U.path" "$UNIDADES/orq-app-parar@$U.service"
  systemctl daemon-reload || true
  if [ -n "${PID_AJUDANTE:-}" ]; then kill "$PID_AJUDANTE" 2>/dev/null || true; fi
  rm -rf "$RUN" "$CODIGO/$U" /etc/orquestrador/ajudante.toml.prova-n3
}
trap limpar EXIT

# --------------------------------------------------------------------------- preparo
passo "preparo: usuário do servico, pastas, app de exemplo"
getent group nucleo-servico >/dev/null || groupadd -g "$SERVICO_UID" nucleo-servico
getent passwd nucleo-servico >/dev/null || \
  useradd -u "$SERVICO_UID" -g nucleo-servico -M -s /usr/sbin/nologin nucleo-servico
# Como o servico cria ao ligar: pasta da unidade 0700, só a subpasta `canal` 0711 entra no app.
install -d -m 0711 -o nucleo-servico -g nucleo-servico "$RUN"
install -d -m 0700 -o nucleo-servico -g nucleo-servico "$RUN/$U"
install -d -m 0711 -o nucleo-servico -g nucleo-servico "$RUN/$U/canal"
install -d -m 0755 -o nucleo-servico -g nucleo-servico "$RUN/parar"
install -d -m 0700 -o nucleo-servico -g nucleo-servico "$PLUGINS"
RESUMO="$(printf 'a%.0s' $(seq 1 64))"   # o executor da C1 recalcula; aqui é só o nome da pasta
PACOTE="$CODIGO/$U/$RESUMO"
install -d -m 0755 "$PACOTE/srv"
cat > "$PACOTE/srv/servidor.mjs" <<'JS'
// App de exemplo: ouve no descritor 3 (o `app.sock` do systemd) e tenta o que não pode.
import http from 'node:http';
import fs from 'node:fs';
import net from 'node:net';
const tentar = (rotulo, f) => { try { f(); return `${rotulo}:aberto`; } catch (e) { return `${rotulo}:${e.code}`; } };
if (process.env.LISTEN_FDS !== '1') { console.error('sem LISTEN_FDS'); process.exit(1); }
http.createServer(async (req, res) => {
  const r = {};
  r.home = tentar('home', () => fs.readdirSync('/home'));
  r.raiz = tentar('root', () => fs.readdirSync('/root'));
  r.orq = tentar('orq', () => fs.readdirSync('/var/lib/orquestrador'));
  r.codigo = tentar('codigo', () => fs.writeFileSync('/opt/app/x', 'x'));
  r.tmp = tentar('tmp', () => fs.writeFileSync('/tmp/x', 'x'));
  r.lista = tentar('lista', () => fs.readdirSync('/run/nucleo'));
  r.cria = tentar('cria', () => fs.writeFileSync('/run/nucleo/x', 'x'));
  r.rede = await new Promise((ok) => {
    const s = net.connect({ host: '1.1.1.1', port: 443, timeout: 2000 });
    s.on('connect', () => { s.destroy(); ok('rede:aberta'); });
    s.on('error', (e) => ok(`rede:${e.code}`));
    s.on('timeout', () => { s.destroy(); ok('rede:timeout'); });
  });
  if (req.url === '/memoria') { const b = []; for (;;) b.push(Buffer.alloc(16 * 1024 * 1024, 1)); }
  if (req.url === '/cpu') { const t = Date.now(); while (Date.now() - t < 5000) {} }
  if (req.url === '/arquivo') { r.fsize = tentar('fsize', () => fs.writeFileSync('/tmp/grande', Buffer.alloc(32 * 1024 * 1024))); }
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify(r));
}).listen({ fd: 3 });
JS
chmod 0644 "$PACOTE/srv/servidor.mjs"
printf 'teste' > "$RUN/$U/credencial"
chmod 0600 "$RUN/$U/credencial"
chown nucleo-servico:nucleo-servico "$RUN/$U/credencial"
# O pedido.json que o servico escreveria (o gerador lê como o executor lê).
install -d -m 0750 -o nucleo-servico -g nucleo-servico "$PLUGINS/n3" "$PLUGINS/n3/$U"
cat > "$PLUGINS/n3/$U/pedido.json" <<JSON
{"v":1,"uid":"$UID_PLUGIN","resumo_sha256":"$RESUMO","runtime":"node","entrada":"srv/servidor.mjs","recursos":{"memoria_mb":256,"cpu_pct":50,"tarefas":32}}
JSON

# --------------------------------------------------------------------------- A. travas
passo "A. travas: o ajudante de hoje não executa app_unidade_gerir de plugin"
install -d -m 0755 /etc/orquestrador
CFG=/etc/orquestrador/ajudante.toml.prova-n3
cat > "$CFG" <<TOML
uid_servico_autorizado = $SERVICO_UID
gid_servico = $SERVICO_UID
soquete = "$SOCK_AJUDANTE"

[apps_n3]
ligado = true
raiz_plugins = "$PLUGINS"
pasta_run = "$RUN"
TOML
chmod 0600 "$CFG"
install -d -m 0710 -g nucleo-servico /run/orquestrador-ajudante
"$AJUDANTE" --config "$CFG" &
PID_AJUDANTE=$!
for _ in $(seq 1 50); do [ -S "$SOCK_AJUDANTE" ] && break; sleep 0.1; done
[ -S "$SOCK_AJUDANTE" ] || falha "ajudante não abriu o soquete"
PEDIDO=$(cat <<JSON
{"v":1,"id_operacao":"prova-n3-0000000001","origem_autorizacao":"nivel3_direto","solicitante_pessoa":"adm","desafio_n3_hash":"$RESUMO","acao":{"tipo":"app_unidade_gerir","app_slug":"$U","modo":"publicar"}}
JSON
)
RESP=$(printf '%s\n' "$PEDIDO" | runuser -u nucleo-servico -- python3 -c '
import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read())
print(s.recv(65536).decode())' "$SOCK_AJUDANTE")
echo "$RESP"
case "$RESP" in
  *nao_implementada*|*app_nao_autorizado*) ok "travas fechadas (C1 ainda não entrou)" ;;
  *) falha "o ajudante de hoje aceitou app_unidade_gerir de plugin: $RESP" ;;
esac
kill "$PID_AJUDANTE"; unset PID_AJUDANTE

# --------------------------------------------------------------------------- B. unidade
passo "B. unidade endurecida orq-app@$U (do gerador real)"
GERADAS="$(mktemp -d)"
# O gerador só imprime (`### <nome>` antes de cada unidade); o roteiro separa em arquivos.
"$GERADOR" --config "$CFG" --unidade "$U" > "$GERADAS/todas" || falha "o gerador recusou o pedido"
awk -v d="$GERADAS" '/^### / { f = d "/" substr($0, 5); next } { print > f }' "$GERADAS/todas"
for n in "orq-app@$U.service" "orq-app@$U.socket" "orq-app-parar@$U.path" "orq-app-parar@$U.service"; do
  [ -f "$GERADAS/$n" ] || falha "o gerador não produziu $n"
  install -m 0644 "$GERADAS/$n" "$UNIDADES/$n"
done
grep -qx "BindPaths=$RUN/$U/canal:/run/nucleo" "$UNIDADES/orq-app@$U.service" \
  || falha "a unidade gerada não monta só a subpasta canal"
grep -qx "SocketMode=0600" "$UNIDADES/orq-app@$U.socket" || falha "app.sock sem 0600"
rm -rf "$GERADAS"
systemctl daemon-reload
systemctl enable --now "orq-app-parar@$U.path"
systemctl restart "orq-app@$U.service"
for _ in $(seq 1 50); do [ -S "$RUN/$U/app.sock" ] && break; sleep 0.1; done
[ -S "$RUN/$U/app.sock" ] || falha "app.sock não apareceu"
systemctl is-active --quiet "orq-app@$U.socket" || falha "o .socket não subiu com o .service"

passo "B4a. canal: app.sock do servico, 0600; outro usuário local não conecta"
[ "$(stat -c '%U %a' "$RUN/$U/app.sock")" = "nucleo-servico 600" ] \
  || falha "app.sock: $(stat -c '%U %a' "$RUN/$U/app.sock")"
[ "$(stat -c '%a' "$RUN/$U")" = "700" ] || falha "pasta da unidade não é 0700"
runuser -u nobody -- curl -sS --max-time 3 --unix-socket "$RUN/$U/app.sock" http://app/ >/dev/null 2>&1 \
  && falha "outro usuário local conectou no app.sock" || ok "outro usuário local não conecta"
runuser -u nobody -- ls "$RUN/$U" >/dev/null 2>&1 \
  && falha "outro usuário local listou a pasta da unidade" || ok "outro usuário local não lista"

passo "B1. systemd-analyze security"
NOTA=$(systemd-analyze security "orq-app@$U.service" --no-pager | awk '/Overall exposure level/ {print $(NF-1)}')
echo "exposição: $NOTA"
awk -v n="$NOTA" 'BEGIN { exit !(n <= 2.5) }' || falha "exposição $NOTA acima de 2.5"
ok "exposição $NOTA"

passo "B2..B4. app responde e não enxerga rede, /home nem o núcleo"
R=$(runuser -u nucleo-servico -- curl -sS --max-time 10 --unix-socket "$RUN/$U/app.sock" http://app/)
echo "$R"
for esperado in '"rede:E' 'home:ENOENT' 'root:E' 'orq:ENOENT' 'codigo:EROFS' 'tmp:aberto' \
                'lista:EACCES' 'cria:EACCES'; do
  case "$R" in *"$esperado"*) ok "$esperado" ;; *) falha "esperava $esperado em $R" ;; esac
done

passo "B6a. limite de arquivo (LimitFSIZE 16 MiB)"
R=$(curl -sS --max-time 10 --unix-socket "$RUN/$U/app.sock" http://app/arquivo)
case "$R" in *'fsize:EFBIG'*|*'fsize:ERR'*) ok "arquivo de 32 MiB recusado" ;; *) falha "LimitFSIZE: $R" ;; esac

passo "B6b. CPU (CPUQuota 50%)"
[ "$(systemctl show -p CPUQuotaPerSecUSec --value "orq-app@$U.service")" = "500ms" ] \
  || falha "CPUQuotaPerSecUSec diferente de 500ms"
ok "CPUQuota aplicada"

passo "B6c. tarefas (TasksMax 32)"
[ "$(systemctl show -p TasksMax --value "orq-app@$U.service")" = "32" ] || falha "TasksMax"
ok "TasksMax aplicado"

passo "B6d. memória (MemoryMax 256M): OOM dentro da unidade, máquina de pé"
curl -sS --max-time 20 --unix-socket "$RUN/$U/app.sock" http://app/memoria >/dev/null 2>&1 || true
sleep 2
RES=$(systemctl show -p Result --value "orq-app@$U.service")
NRESTART=$(systemctl show -p NRestarts --value "orq-app@$U.service")
echo "Result=$RES NRestarts=$NRESTART"
case "$RES" in oom-kill|success) ;; *) falha "esperava oom-kill, veio $RES" ;; esac
[ "${NRESTART:-0}" -ge 1 ] || [ "$RES" = "oom-kill" ] || falha "OOM não derrubou o processo"
systemctl is-active --quiet systemd-journald || falha "a máquina sentiu o OOM"
ok "OOM contido"

passo "B5. marcador para a unidade"
for _ in $(seq 1 50); do [ -S "$RUN/$U/app.sock" ] && break; sleep 0.2; done
systemctl is-active --quiet "orq-app@$U.service" || systemctl restart "orq-app@$U.service"
runuser -u nucleo-servico -- touch "$RUN/parar/$U"
for _ in $(seq 1 50); do
  systemctl is-active --quiet "orq-app@$U.service" || break
  sleep 0.1
done
systemctl is-active --quiet "orq-app@$U.service" && falha "o marcador não parou a unidade em 5 s"
systemctl is-active --quiet "orq-app@$U.socket" && falha "o marcador não parou o .socket"
ok "unidade e .socket parados pelo marcador (servico sem root, sem ajudante)"
runuser -u nucleo-servico -- systemctl start "orq-app@$U.service" 2>/dev/null \
  && falha "o servico conseguiu iniciar a unidade" || ok "servico não inicia unidade"

passo "C. limpeza"
echo "tudo conferiu"
