#!/usr/bin/env bash
# Diagnóstico rápido de pré-requisitos e saúde da instalação do CorpPane
# (Linux x86_64 e aarch64/ARM64). Somente leitura: não modifica nada.
#
# Uso:
#   bash scripts/diagnostico-instalacao.sh [--politica <caminho>] [--saude-url <url>]

set -euo pipefail

RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
POLITICA="${CORPPANE_POLITICA:-$HOME/.config/motor/politica.toml}"
SAUDE_URL=""
AVISOS=0
ERROS=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --politica) POLITICA="${2:?--politica exige um caminho}"; shift 2 ;;
    --saude-url) SAUDE_URL="${2:?--saude-url exige uma URL}"; shift 2 ;;
    -h|--help)
      sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Opção desconhecida: $1 (use --help)" >&2
      exit 2
      ;;
  esac
done

ok()    { printf '  [OK]    %s\n' "$1"; }
aviso() { printf '  [AVISO] %s\n' "$1"; AVISOS=$((AVISOS + 1)); }
erro()  { printf '  [ERRO]  %s\n' "$1"; ERROS=$((ERROS + 1)); }

echo "=== Diagnóstico do CorpPane ==="
echo "Repositório: $RAIZ"
echo

echo "1. Sistema e recursos"
SO="$(uname -s 2>/dev/null || echo desconhecido)"
ARQ="$(uname -m 2>/dev/null || echo desconhecido)"
if [ "$SO" = "Linux" ]; then
  case "$ARQ" in
    x86_64|aarch64|arm64) ok "Linux $ARQ suportado (compilação nativa do código-fonte)" ;;
    *) aviso "Linux $ARQ não testado oficialmente; compilação pode exigir ajustes" ;;
  esac
else
  aviso "Sistema $SO detectado: servidor/motor nativo rodam em Linux (no Windows use Docker Desktop + WSL2)"
fi

if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  ok "cgroup v2 unificado disponível"
else
  aviso "cgroup v2 não detectado em /sys/fs/cgroup/cgroup.controllers"
fi

if command -v systemctl >/dev/null 2>&1; then
  ok "systemd disponível"
else
  aviso "systemctl não encontrado (serviço pode rodar via Docker ou supervisão própria)"
fi

if [ -r /proc/meminfo ]; then
  MEM_MB="$(awk '/^MemTotal:/ { printf "%d", $2/1024 }' /proc/meminfo)"
  SWAP_MB="$(awk '/^SwapTotal:/ { printf "%d", $2/1024 }' /proc/meminfo)"
  if [ "$MEM_MB" -ge 6144 ]; then
    ok "Memória: ${MEM_MB} MiB RAM · ${SWAP_MB} MiB swap"
  elif [ "$((MEM_MB + SWAP_MB))" -ge 6144 ]; then
    aviso "Memória: ${MEM_MB} MiB RAM · ${SWAP_MB} MiB swap — use CARGO_BUILD_JOBS=2 ao compilar"
  else
    aviso "Memória baixa (${MEM_MB} MiB RAM, ${SWAP_MB} MiB swap): crie >= 4 GiB de swap e use CARGO_BUILD_JOBS=2"
  fi
fi

echo
echo "2. Ferramentas de build e operação"
RUST_ESPERADO="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$RAIZ/rust-toolchain.toml" 2>/dev/null || true)"
if command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
  RUST_ATUAL="$(rustc --version 2>/dev/null | awk '{print $2}')"
  if [ -n "$RUST_ESPERADO" ] && [ "$RUST_ATUAL" = "$RUST_ESPERADO" ]; then
    ok "Rust $RUST_ATUAL (bate com rust-toolchain.toml)"
  else
    aviso "Rust $RUST_ATUAL encontrado (rust-toolchain.toml fixa ${RUST_ESPERADO:-desconhecido}; rustup ajusta automaticamente)"
  fi
else
  erro "rustc/cargo não encontrados (instale via rustup)"
fi

if command -v node >/dev/null 2>&1; then
  NODE_V="$(node -v 2>/dev/null || echo v0)"
  NODE_MAJOR="${NODE_V#v}"
  NODE_MAJOR="${NODE_MAJOR%%.*}"
  if [ "${NODE_MAJOR:-0}" -ge 22 ]; then
    ok "Node.js $NODE_V"
  else
    erro "Node.js $NODE_V (exige >= 22)"
  fi
else
  erro "Node.js não encontrado (exige >= 22 para scripts e adaptadores ACP)"
fi

for cmd in git openssl curl jq; do
  if command -v "$cmd" >/dev/null 2>&1; then
    ok "$cmd encontrado"
  else
    erro "$cmd ausente no PATH"
  fi
done

for opc in sqlite3 pass-cli cloudflared; do
  if command -v "$opc" >/dev/null 2>&1; then
    ok "$opc disponível (opcional)"
  else
    printf '  [INFO]  %s não instalado (opcional)\n' "$opc"
  fi
done

echo
echo "3. Política local do motor ($POLITICA)"
if [ -f "$POLITICA" ]; then
  PERM="$(stat -c '%a' "$POLITICA" 2>/dev/null || stat -f '%Lp' "$POLITICA" 2>/dev/null || echo '?')"
  if [ "$PERM" = "600" ] || [ "$PERM" = "400" ]; then
    ok "politica.toml existe com permissão segura ($PERM)"
  else
    erro "politica.toml tem permissão $PERM (exige 600: chmod 600 \"$POLITICA\")"
  fi
  if grep -Eq '^[[:space:]]*pastas_permitidas[[:space:]]*=' "$POLITICA"; then
    ok "pastas_permitidas declarada"
  else
    erro "pastas_permitidas ausente em politica.toml"
  fi
  if grep -Eq '^[[:space:]]*permitir_perfis_geridos[[:space:]]*=[[:space:]]*true' "$POLITICA"; then
    ok "perfis geridos liberados (permitir_perfis_geridos = true)"
  else
    aviso "falta permitir_perfis_geridos = true em politica.toml (obrigatório para conectar contas de IA pelo portal web)"
  fi
  if grep -Eq '^[[:space:]]*permitir_login_no_agente[[:space:]]*=[[:space:]]*true' "$POLITICA"; then
    if grep -Eq '^[[:space:]]*permitir_login_conduzido[[:space:]]*=[[:space:]]*true' "$POLITICA"; then
      ok "login por assinatura conduzido liberado (permitir_login_no_agente + permitir_login_conduzido)"
    else
      aviso "permitir_login_no_agente = true, mas falta permitir_login_conduzido = true para conectar assinatura pelo portal web"
    fi
  else
    printf '  [INFO]  login por assinatura desligado na política (use chave de API ou habilite permitir_login_no_agente + permitir_login_conduzido)\n'
  fi
else
  printf '  [INFO]  %s ainda não criado (normal antes do Passo 3 do onboarding)\n' "$POLITICA"
fi

echo
echo "4. Adaptadores e CLIs de IA (PATH e pastas padrão do CorpPane)"
ACHOU_AGENTE=0
for bin in claude-agent-acp claude opencode codex-acp gemini antigravity dsh; do
  CAMINHO_BIN="$(command -v "$bin" 2>/dev/null || true)"
  if [ -z "$CAMINHO_BIN" ]; then
    for cand in \
      "$HOME/.local/bin/$bin" \
      "$HOME/.npm-global/bin/$bin" \
      "$HOME/.opencode/bin/$bin" \
      "$HOME/.antigravity/bin/$bin" \
      "/usr/local/lib/motor-clis/bin/$bin" \
      "/opt/corppane/adaptadores/bin/$bin" \
      "/opt/corppane/adaptadores/$bin/$bin"; do
      if [ -x "$cand" ] && [ -f "$cand" ]; then
        CAMINHO_BIN="$cand"
        break
      fi
    done
  fi
  if [ -n "$CAMINHO_BIN" ]; then
    ACHOU_AGENTE=1
    VER="$("$CAMINHO_BIN" --version 2>/dev/null | head -n 1 || true)"
    ok "$bin encontrado ($CAMINHO_BIN${VER:+ · $VER})"
  fi
done
if [ "$ACHOU_AGENTE" -eq 0 ]; then
  aviso "Nenhum adaptador/CLI de IA no PATH ainda (instale ex.: @agentclientprotocol/claude-agent-acp@0.120.1 e claude CLI)"
elif [ -f "$HOME/.config/systemd/user/motor.service" ]; then
  if ! grep -Eq '^[[:space:]]*Environment=.*PATH=.*\.npm-global/bin' "$HOME/.config/systemd/user/motor.service"; then
    if [ -d "$HOME/.npm-global/bin" ]; then
      aviso "motor.service não inclui ~/.npm-global/bin no PATH — reinstale a unidade com scripts/instalar-servico.sh ou ajuste Environment=PATH"
    fi
  fi
fi

if [ -n "$SAUDE_URL" ]; then
  echo
  echo "5. Saúde do servidor ($SAUDE_URL)"
  if curl -fsS --max-time 5 "$SAUDE_URL" >/dev/null 2>&1; then
    ok "Servidor respondendo HTTP 200 em $SAUDE_URL"
  else
    erro "Falha ao consultar $SAUDE_URL"
  fi
fi

echo
echo "Resumo: $ERROS erro(s), $AVISOS aviso(s)."
[ "$ERROS" -eq 0 ]
