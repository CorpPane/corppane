#!/usr/bin/env bash
# Prova de ponta a ponta do ajudante privilegiado, fatia C0 (CADERNO-3 C3-28..C3-33), num
# contêiner descartável: NUNCA na máquina de produção. Só leitura (`rede_ler` e
# `isolamento_conferir { verificar }`); a única escrita é a tabela `inet orq_rede` de teste,
# dentro da rede própria do contêiner.
#
# Uso:
#   cargo build --release -p nucleo-ajudante
#   cargo test --release -p servico --test c0_ajudante --no-run   # anota o caminho do executável
#   scripts/ajudante-prova-conteiner.sh --teste target/release/deps/c0_ajudante-<hash> \
#       [--ajudante target/release/nucleo-ajudante] [--motor podman|docker] [--imagem ubuntu:24.04]
#
# O que acontece:
#   1. monta uma imagem pequena (`--imagem` + nftables + python3); só este passo usa rede;
#   2. roda o contêiner com `--network none` (rede própria só com `lo`, nenhuma porta publicada),
#      `--cap-drop ALL` + as poucas capacidades que o roteiro de dentro precisa, e
#      `no-new-privileges`; prefere `podman` sem root;
#   3. dentro: cria `nucleo-servico` (uid 990), a configuração `root 0600`, a pasta do soquete
#      `0710 root:990`, uma tabela `inet orq_rede` de teste e sobe o `nucleo-ajudante` como root
#      com grupo 990 (o `Group=` da unidade);
#   4. como uid 990, um cliente Python fala o protocolo cru (estado, os quatro escopos de
#      `rede_ler`, `isolamento_conferir`, recusas, grande demais, operação não ligada);
#   5. como root (par errado), confere que o ajudante fecha sem responder;
#   6. como uid 990, roda o teste ignorado `ponta_a_ponta_com_ajudante_real` do servico: rota de
#      estado + cliente + trilha `ajudante_operacoes` contra o ajudante de verdade;
#   7. confere o registro do ajudante (só `chave=valor` limpos).
#
# Os executáveis são os do anfitrião: a imagem padrão é a mesma base (glibc) da máquina de
# compilação; troque `--imagem` se compilar noutra.
set -euo pipefail

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AJUDANTE="$RAIZ/target/release/nucleo-ajudante"
TESTE=""
MOTOR=""
IMAGEM_BASE="ubuntu:24.04"
TAG="nucleo-ajudante-prova:c0"

while [ $# -gt 0 ]; do
  case "$1" in
    --ajudante) AJUDANTE="$2"; shift 2 ;;
    --teste) TESTE="$2"; shift 2 ;;
    --motor) MOTOR="$2"; shift 2 ;;
    --imagem) IMAGEM_BASE="$2"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "ajudante-prova: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
done

log() { echo "ajudante-prova: $*" >&2; }
falhar() { log "ERRO: $*"; exit 1; }

[ "$(id -u)" -ne 0 ] || falhar "rode como usuário comum (o contêiner é que tem root)"
[ -x "$AJUDANTE" ] || falhar "$AJUDANTE não existe; rode 'cargo build --release -p nucleo-ajudante'"
[ -n "$TESTE" ] && [ -x "$TESTE" ] || falhar "passe --teste <executável do teste c0_ajudante do servico>"
if [ -z "$MOTOR" ]; then
  if command -v podman >/dev/null; then MOTOR=podman
  elif command -v docker >/dev/null; then MOTOR=docker
  else falhar "falta podman ou docker"; fi
fi
command -v "$MOTOR" >/dev/null || falhar "falta $MOTOR"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/ajudante-prova.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
install -m 0755 "$AJUDANTE" "$TMP/nucleo-ajudante"
install -m 0755 "$TESTE" "$TMP/teste-c0"

# ------------------------------------------------------------------ imagem
cat > "$TMP/Containerfile" <<EOF
FROM $IMAGEM_BASE
RUN apt-get update \\
 && apt-get install -y --no-install-recommends nftables python3 \\
 && rm -rf /var/lib/apt/lists/*
EOF
log "montando a imagem $TAG a partir de $IMAGEM_BASE ($MOTOR)"
"$MOTOR" build -q -t "$TAG" -f "$TMP/Containerfile" "$TMP" >/dev/null

# ------------------------------------------------------------------ cliente cru (uid 990)
cat > "$TMP/cliente.py" <<'PY'
import json, socket, sys

SOCK = "/run/orquestrador-ajudante/ajudante.sock"
HASH = "ab" * 32
falhas = []

def trocar(cru, prazo=10):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(prazo)
    s.connect(SOCK)
    try:
        s.sendall(cru)
    except OSError:
        pass
    partes = []
    while True:
        try:
            b = s.recv(65536)
        except OSError:
            break
        if not b:
            break
        partes.append(b)
    s.close()
    return b"".join(partes)

def pedir(obj):
    out = trocar(json.dumps(obj, separators=(",", ":")).encode() + b"\n")
    if not out.endswith(b"\n") or out.count(b"\n") != 1:
        raise SystemExit("resposta sem exatamente um \\n: %r" % out[:200])
    return json.loads(out)

def req(n, origem, acao, **cab):
    r = {"v": 1, "id_operacao": "op_prova_c0_%06d" % n, "origem_autorizacao": origem, "acao": acao}
    r.update(cab)
    return r

def confere(nome, cond, r):
    print(("ok    " if cond else "FALHA ") + nome)
    if not cond:
        falhas.append(nome)
        print("      " + json.dumps(r)[:600])

if len(sys.argv) > 1 and sys.argv[1] == "intruso":
    out = trocar(b'{"v":1,"consulta":"estado"}\n', prazo=5)
    print(("ok    " if out == b"" else "FALHA ") + "par errado: fecha sem responder")
    sys.exit(0 if out == b"" else 1)

adm = {"solicitante_pessoa": "adm"}
n3 = {"solicitante_pessoa": "adm", "desafio_n3_hash": HASH}

r = pedir({"v": 1, "consulta": "estado"})
confere("estado: versão e duas operações", r.get("resultado") == "estado"
        and [o["verbo"] for o in r["operacoes"]] == ["rede_ler", "isolamento_conferir"], r)

r = pedir(req(1, "admin_sessao", {"tipo": "rede_ler", "escopo": "estado"}, **adm))
v = r.get("dados", {}).get("valor", {})
confere("rede_ler estado: tabela, cadeia com 1 regra, conjunto com 1 elemento",
        r.get("resultado") == "concluida" and v.get("tabela_orq_presente") is True
        and any(c["nome"] == "entrada" and c["regras"] == 1 and c["gancho"] == "input" for c in v["cadeias"])
        and any(c["nome"] == "bloqueio_v4" and c["elementos"] == 1 for c in v["conjuntos"]), r)

r = pedir(req(2, "coleta_rede", {"tipo": "rede_ler", "escopo": "contadores"}))
nomes = [i["nome"] for i in r.get("dados", {}).get("valor", {}).get("itens", [])]
confere("rede_ler contadores (coleta_rede): orq:ssh e wan_in", r.get("resultado") == "concluida"
        and "orq:ssh" in nomes and "wan_in" in nomes, r)

r = pedir(req(3, "admin_sessao", {"tipo": "rede_ler", "escopo": "exposicao"}, **adm))
itens = r.get("dados", {}).get("valor", {}).get("itens", [])
confere("rede_ler exposicao: 127.0.0.1:8099 no laço", r.get("resultado") == "concluida"
        and any(i["porta"] == 8099 and i["alcance"] == "laco" and i["proto"] == "tcp" for i in itens), r)

r = pedir(req(4, "nivel3_direto", {"tipo": "rede_ler", "escopo": "conexoes"}, **n3))
confere("rede_ler conexoes: estrutura sem pid/uid", r.get("resultado") == "concluida"
        and all(set(i) == {"proto", "local_porta", "remoto", "remoto_porta", "estado"}
                for i in r["dados"]["valor"]["itens"]), r)

r = pedir(req(5, "nivel3_direto", {"tipo": "isolamento_conferir", "modo": "verificar"}, **n3))
v = r.get("dados", {}).get("valor", {})
confere("isolamento verificar: config, soquete e pasta conformes; sem grupo privilegiado",
        r.get("resultado") == "concluida" and v.get("config_conforme") and v.get("soquete_conforme")
        and v.get("diretorio_soquete_conforme") and v.get("servico_conta_encontrada")
        and v.get("servico_grupos_privilegiados") == [], r)

r = pedir(req(6, "admin_sessao", {"tipo": "isolamento_conferir", "modo": "verificar"}, **adm))
confere("isolamento com admin_sessao: recusada pela matriz",
        r.get("resultado") == "recusada" and r.get("codigo") == "ajudante.origem_incompativel_acao", r)

r = pedir(req(7, "nivel3_direto", {"tipo": "isolamento_conferir", "modo": "aplicar_hidepid"}, **n3))
confere("aplicar_hidepid: nao_implementada", r.get("resultado") == "nao_implementada", r)

r = pedir(req(8, "nivel3_direto", {"tipo": "app_unidade_gerir", "app_slug": "x", "modo": "parar"}, **n3))
confere("app_unidade_gerir fora da pasta autorizada: recusada antes do registro",
        r.get("resultado") == "recusada", r)

r = json.loads(trocar(b"lixo\n"))
confere("quadro inválido: esquema_invalido sem eco",
        r.get("codigo") == "ajudante.esquema_invalido" and "lixo" not in json.dumps(r), r)

r = json.loads(trocar(b"a" * (64 * 1024 + 1)))
confere("grande demais", r.get("codigo") == "ajudante.quadro_grande_demais", r)

sys.exit(1 if falhas else 0)
PY

# ------------------------------------------------------------------ roteiro de dentro (root)
cat > "$TMP/dentro.sh" <<'SH'
#!/bin/bash
set -euo pipefail
SOCK=/run/orquestrador-ajudante/ajudante.sock
groupadd -g 990 nucleo-servico
useradd -u 990 -g 990 -M -d /tmp -s /usr/sbin/nologin nucleo-servico
install -d -m 0755 -o root -g root /etc/orquestrador
umask 077
printf 'uid_servico_autorizado = 990\ngid_servico = 990\nsoquete = "%s"\n' "$SOCK" \
  > /etc/orquestrador/ajudante.toml
chmod 0600 /etc/orquestrador/ajudante.toml
install -d -m 0710 -o root -g 990 /run/orquestrador-ajudante

/usr/sbin/nft -f - <<'NFT'
table inet orq_rede {
  set bloqueio_v4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }
  counter wan_in { }
  chain entrada { type filter hook input priority 0; policy accept; tcp dport 22 counter accept comment "orq:ssh"; }
}
NFT

# Uma porta escutando no laço para `exposicao`.
setpriv --reuid=990 --regid=990 --clear-groups python3 -I -c '
import socket, time
s = socket.socket(); s.bind(("127.0.0.1", 8099)); s.listen(1); time.sleep(600)' &

# Ajudante como root com o grupo do servico (o `Group=` da unidade).
setpriv --regid=990 --clear-groups /prova/nucleo-ajudante --config /etc/orquestrador/ajudante.toml \
  2> /tmp/ajudante.log &
for _ in $(seq 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { echo "ajudante não subiu"; cat /tmp/ajudante.log; exit 1; }
stat -c 'soquete %a %U:%G' "$SOCK"
stat -c 'pasta   %a %U:%G' /run/orquestrador-ajudante

rc=0
echo "== protocolo cru como uid 990"
setpriv --reuid=990 --regid=990 --clear-groups python3 -I /prova/cliente.py || rc=1
echo "== par errado (root)"
python3 -I /prova/cliente.py intruso || rc=1
echo "== servico (teste ignorado) como uid 990"
setpriv --reuid=990 --regid=990 --clear-groups env -i HOME=/tmp TMPDIR=/tmp \
  AJUDANTE_SOQUETE="$SOCK" /prova/teste-c0 --ignored --exact ponta_a_ponta_com_ajudante_real \
  --nocapture --test-threads=1 || rc=1
echo "== registro do ajudante"
cat /tmp/ajudante.log
if grep -vqE '^<[46]>ajudante evento=[A-Za-z0-9_.:@#?-]+( [A-Za-z0-9_.:@#?-]+=[A-Za-z0-9_.:@#?-]*)*$' /tmp/ajudante.log; then
  echo "FALHA linha de registro fora da forma"; rc=1
fi
grep -q 'evento=peer_recusado uid=0' /tmp/ajudante.log || { echo "FALHA sem aviso de par recusado"; rc=1; }
exit $rc
SH
chmod 0755 "$TMP/dentro.sh"

# ------------------------------------------------------------------ rodar
OPCOES=(--rm --network none --cap-drop ALL
  --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID --cap-add CHOWN
  --cap-add DAC_OVERRIDE --cap-add FOWNER
  --security-opt no-new-privileges
  -v "$TMP:/prova:ro")
log "rodando a prova ($MOTOR, sem rede, sem porta publicada)"
if "$MOTOR" run "${OPCOES[@]}" "$TAG" /prova/dentro.sh; then
  log "PROVA OK"
else
  falhar "a prova reprovou (ver a saída acima)"
fi
