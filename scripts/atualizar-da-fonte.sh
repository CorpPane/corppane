#!/usr/bin/env bash
# Atualizador seguro do CorpPane compilado do código-fonte (Linux x86_64 e aarch64/ARM64).
#
# Fluxo:
#   1. Atualiza o repositório Git (se não usar --sem-pull) e verifica se há commits novos.
#   2. Compila `servico` (e `motor`, salvo --sem-motor) em modo release SEM tirar o serviço do ar.
#   3. Faz backup com timestamp dos binários atuais e dos bancos SQLite (`.backup` quando `sqlite3` existe).
#   4. Troca os binários de forma atômica, reinicia o(s) serviço(s) systemd e confere `/saude`.
#   5. Se o `/saude` não responder HTTP 200 dentro do prazo, restaura binários + bancos e sobe a versão anterior.
#
# Uso:
#   bash scripts/atualizar-da-fonte.sh [opções]
#
# Opções:
#   --repo <dir>           Pasta do clone Git (padrão: raiz deste script)
#   --branch <nome>        Branch a acompanhar (padrão: main)
#   --bin-dir <dir>        Pasta onde ficam os binários instalados (padrão: /usr/local/bin)
#   --dados <dir>          Pasta de dados do servidor com `bancos/*.db` (padrão: /var/lib/corppane/prod)
#   --servico <unidade>    Unidade systemd do servidor (padrão: corppane-servico@prod)
#   --servico-motor <un>   Unidade systemd opcional do motor (ex.: motor.service; vazio = não reinicia)
#   --motor-user           Usa `systemctl --user` para --servico-motor
#   --saude-url <url>      Endpoint de saúde para conferir após subida (padrão: http://127.0.0.1:4190/saude)
#   --timeout-saude <s>    Tempo máximo aguardando /saude em segundos (padrão: 120)
#   --sem-pull             Não faz git fetch/pull (compila o HEAD atual)
#   --sem-motor            Compila e troca apenas `servico`
#   --forcar               Recompila e aplica mesmo que o HEAD já esteja atualizado
#   --seco | --dry-run     Mostra o plano exato sem alterar arquivos nem reiniciar serviços
#   -h | --help            Mostra esta ajuda

set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BRANCH="main"
BIN_DIR="/usr/local/bin"
DADOS_DIR="/var/lib/corppane/prod"
SERVICO_UNIT="corppane-servico@prod"
MOTOR_UNIT=""
MOTOR_USER=0
SAUDE_URL="http://127.0.0.1:4190/saude"
TIMEOUT_SAUDE=120
SEM_PULL=0
SEM_MOTOR=0
FORCAR=0
SECO=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo) REPO="${2:?--repo exige valor}"; shift 2 ;;
    --branch) BRANCH="${2:?--branch exige valor}"; shift 2 ;;
    --bin-dir) BIN_DIR="${2:?--bin-dir exige valor}"; shift 2 ;;
    --dados) DADOS_DIR="${2:?--dados exige valor}"; shift 2 ;;
    --servico) SERVICO_UNIT="${2:?--servico exige valor}"; shift 2 ;;
    --servico-motor) MOTOR_UNIT="${2:?--servico-motor exige valor}"; shift 2 ;;
    --motor-user) MOTOR_USER=1; shift ;;
    --saude-url) SAUDE_URL="${2:?--saude-url exige valor}"; shift 2 ;;
    --timeout-saude) TIMEOUT_SAUDE="${2:?--timeout-saude exige valor}"; shift 2 ;;
    --sem-pull) SEM_PULL=1; shift ;;
    --sem-motor) SEM_MOTOR=1; shift ;;
    --forcar) FORCAR=1; shift ;;
    --seco|--dry-run) SECO=1; shift ;;
    -h|--help)
      sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Opção desconhecida: $1 (use --help)" >&2
      exit 2
      ;;
  esac
done

log() { printf '[atualizar-da-fonte] %s\n' "$1"; }

if [ ! -d "$REPO/.git" ] && [ ! -f "$REPO/.git" ]; then
  echo "Erro: $REPO não é um repositório Git." >&2
  exit 1
fi

for cmd in git cargo curl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Erro: comando obrigatório ausente: $cmd" >&2
    exit 1
  fi
done

ARQ="$(uname -m)"
if [ -z "${CARGO_BUILD_JOBS:-}" ] && [ -r /proc/meminfo ]; then
  MEM_MB="$(awk '/^MemTotal:/ { printf "%d", $2/1024 }' /proc/meminfo)"
  if [ "$MEM_MB" -lt 6144 ]; then
    export CARGO_BUILD_JOBS=2
    log "RAM ${MEM_MB} MiB (< 6 GiB): ajustando CARGO_BUILD_JOBS=2 para evitar OOM."
  fi
fi

HEAD_ANTES="$(git -C "$REPO" rev-parse --short HEAD)"
log "Arquitetura: $ARQ · Repo: $REPO ($HEAD_ANTES) · Branch: $BRANCH"

if [ "$SEM_PULL" -eq 0 ]; then
  if [ "$SECO" -eq 1 ]; then
    log "[seco] git -C \"$REPO\" fetch origin \"$BRANCH\" && merge --ff-only"
  else
    if [ -n "$(git -C "$REPO" status --porcelain)" ]; then
      echo "Erro: árvore Git em $REPO tem alterações locais não commitadas. Limpe ou use --sem-pull." >&2
      exit 1
    fi
    git -C "$REPO" fetch --quiet origin "$BRANCH"
    ALVO_SHA="$(git -C "$REPO" rev-parse --short "origin/$BRANCH")"
    if [ "$HEAD_ANTES" = "$ALVO_SHA" ] && [ "$FORCAR" -eq 0 ]; then
      log "Já está na versão mais recente ($HEAD_ANTES). Use --forcar para recompilar mesmo assim."
      exit 0
    fi
    git -C "$REPO" checkout --quiet "$BRANCH"
    git -C "$REPO" merge --ff-only --quiet "origin/$BRANCH"
  fi
fi

HEAD_NOVO="$(git -C "$REPO" rev-parse --short HEAD)"
BINS_ARGS=(--bin servico)
if [ "$SEM_MOTOR" -eq 0 ]; then
  BINS_ARGS+=(--bin motor)
fi

log "Etapa 1/4: compilando release ($HEAD_NOVO) com o serviço atual ainda no ar..."
if [ "$SECO" -eq 1 ]; then
  log "[seco] (cd \"$REPO\" && cargo build --release --locked ${BINS_ARGS[*]})"
else
  (cd "$REPO" && cargo build --release --locked "${BINS_ARGS[@]}")
  if [ ! -x "$REPO/target/release/servico" ]; then
    echo "Erro: binário $REPO/target/release/servico não encontrado após compilação." >&2
    exit 1
  fi
  "$REPO/target/release/servico" --help >/dev/null
  if [ "$SEM_MOTOR" -eq 0 ]; then
    if [ ! -x "$REPO/target/release/motor" ]; then
      echo "Erro: binário $REPO/target/release/motor não encontrado após compilação." >&2
      exit 1
    fi
    "$REPO/target/release/motor" --help >/dev/null
  fi
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="$DADOS_DIR/backups-atualizacao/$TS-$HEAD_ANTES"
log "Etapa 2/4: backup de binários e bancos SQLite em $BACKUP_DIR..."
if [ "$SECO" -eq 1 ]; then
  log "[seco] mkdir -p \"$BACKUP_DIR\" && backup de $BIN_DIR/servico e $DADOS_DIR/bancos/*.db"
else
  umask 077
  mkdir -p "$BACKUP_DIR/bin" "$BACKUP_DIR/bancos"
  if [ -f "$BIN_DIR/servico" ]; then
    cp -a "$BIN_DIR/servico" "$BACKUP_DIR/bin/servico"
  fi
  if [ "$SEM_MOTOR" -eq 0 ] && [ -f "$BIN_DIR/motor" ]; then
    cp -a "$BIN_DIR/motor" "$BACKUP_DIR/bin/motor"
  fi
  if [ -d "$DADOS_DIR/bancos" ]; then
    for db in "$DADOS_DIR/bancos"/*.db; do
      [ -f "$db" ] || continue
      nome="$(basename "$db")"
      if command -v sqlite3 >/dev/null 2>&1; then
        sqlite3 "$db" ".timeout 10000" ".backup '$BACKUP_DIR/bancos/$nome'"
      else
        cp -a "$db" "$BACKUP_DIR/bancos/$nome"
        [ -f "${db}-wal" ] && cp -a "${db}-wal" "$BACKUP_DIR/bancos/${nome}-wal"
        [ -f "${db}-shm" ] && cp -a "${db}-shm" "$BACKUP_DIR/bancos/${nome}-shm"
      fi
    done
  fi
fi

log "Etapa 3/4: trocando binários e reiniciando $SERVICO_UNIT..."
if [ "$SECO" -eq 1 ]; then
  log "[seco] install -m 0755 \"$REPO/target/release/servico\" \"$BIN_DIR/servico.novo\" && mv -f \"$BIN_DIR/servico.novo\" \"$BIN_DIR/servico\""
  if [ "$SEM_MOTOR" -eq 0 ]; then
    log "[seco] install -m 0755 \"$REPO/target/release/motor\" \"$BIN_DIR/motor.novo\" && mv -f \"$BIN_DIR/motor.novo\" \"$BIN_DIR/motor\""
  fi
  log "[seco] systemctl restart \"$SERVICO_UNIT\""
  [ -n "$MOTOR_UNIT" ] && log "[seco] reiniciar motor ($MOTOR_UNIT)"
  log "[seco] conferir $SAUDE_URL (timeout ${TIMEOUT_SAUDE}s) com rollback automático em falha"
  exit 0
fi

install -m 0755 "$REPO/target/release/servico" "$BIN_DIR/servico.novo"
mv -f "$BIN_DIR/servico.novo" "$BIN_DIR/servico"
if [ "$SEM_MOTOR" -eq 0 ]; then
  install -m 0755 "$REPO/target/release/motor" "$BIN_DIR/motor.novo"
  mv -f "$BIN_DIR/motor.novo" "$BIN_DIR/motor"
fi

systemctl restart "$SERVICO_UNIT"

log "Etapa 4/4: aguardando $SAUDE_URL (até ${TIMEOUT_SAUDE}s)..."
OK_SAUDE=0
for _ in $(seq 1 "$TIMEOUT_SAUDE"); do
  if curl -fsS --max-time 3 "$SAUDE_URL" >/dev/null 2>&1; then
    OK_SAUDE=1
    break
  fi
  sleep 1
done

if [ "$OK_SAUDE" -eq 1 ]; then
  if [ -n "$MOTOR_UNIT" ]; then
    if [ "$MOTOR_USER" -eq 1 ]; then
      systemctl --user restart "$MOTOR_UNIT"
    else
      systemctl restart "$MOTOR_UNIT"
    fi
  fi
  log "Atualização concluída com sucesso ($HEAD_ANTES -> $HEAD_NOVO). Backup mantido em $BACKUP_DIR."
  exit 0
fi

echo "ERRO: $SAUDE_URL não respondeu HTTP 200 em ${TIMEOUT_SAUDE}s. Iniciando rollback automático..." >&2
systemctl stop "$SERVICO_UNIT" || true

if [ -f "$BACKUP_DIR/bin/servico" ]; then
  install -m 0755 "$BACKUP_DIR/bin/servico" "$BIN_DIR/servico.rollback"
  mv -f "$BIN_DIR/servico.rollback" "$BIN_DIR/servico"
fi
if [ "$SEM_MOTOR" -eq 0 ] && [ -f "$BACKUP_DIR/bin/motor" ]; then
  install -m 0755 "$BACKUP_DIR/bin/motor" "$BIN_DIR/motor.rollback"
  mv -f "$BIN_DIR/motor.rollback" "$BIN_DIR/motor"
fi
# Restaura também o retrato dos bancos de antes da troca, para o binário anterior não tentar
# abrir esquema já migrado pela versão nova.
if [ -d "$BACKUP_DIR/bancos" ] && [ -d "$DADOS_DIR/bancos" ]; then
  for bk in "$BACKUP_DIR/bancos"/*.db; do
    [ -f "$bk" ] || continue
    nome="$(basename "$bk")"
    dono_ref="$DADOS_DIR/bancos/$nome"
    rm -f "$DADOS_DIR/bancos/${nome}-wal" "$DADOS_DIR/bancos/${nome}-shm"
    if [ -f "$dono_ref" ]; then
      cp --attributes-only --preserve=ownership,mode "$dono_ref" "$bk.meta" 2>/dev/null || true
      cp -f "$bk" "$dono_ref"
      [ -f "$bk.meta" ] && cp --attributes-only --preserve=ownership,mode "$bk.meta" "$dono_ref" 2>/dev/null || true
      rm -f "$bk.meta"
    else
      cp -a "$bk" "$dono_ref"
    fi
  done
fi

systemctl start "$SERVICO_UNIT" || true
echo "Rollback aplicado a partir de $BACKUP_DIR. Verifique: journalctl -u $SERVICO_UNIT -n 80 --no-pager" >&2
exit 1
