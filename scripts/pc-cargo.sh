#!/usr/bin/env sh
# Executor de build e testes Rust do CorpPane dentro de contêiner Docker Linux no PC.
#
# Projetado para ser invocado sem aspas duplas a partir do `cmd.exe` no Windows (via
# `orq_desktop` `rodar` com `categoria: "pesado"`), eliminando problemas de escaping de shell,
# preservando caminho curto (`/r`, evitando estouro de `SUN_LEN` nos testes de soquete Unix do
# motor) e isolando o `CARGO_TARGET_DIR` por worktree (`/t` em volume nomeado `nck-tgt-<slug>`).
#
# Variáveis de ambiente suportadas:
#   PC_BUILD_EXTRAIR=1      Hidrata /r antes de rodar (de /in/src.tar.gz ou /git + /in/delta.*)
#   PC_BASE_COMMIT=<sha>    Commit base para checkout read-only a partir de /git
#   PC_SRC_SHA256=<hex>     SHA-256 esperado de /in/src.tar.gz (fail-closed)
#   PC_DELTA_SHA256=<hex>   SHA-256 esperado do delta (.tar.gz após decodificar /in/delta.b64)
#   PC_BUILD_SLUG=<slug>    Identificador do worktree (apenas log/resumo)
#   PC_BUILD_JOBS=<N>       Paralelismo do Cargo (padrão: 8)
#   PC_CLIPPY_SEM_D_WARNINGS=1  Não acrescenta `-- -D warnings` automaticamente no modo clippy
#   PC_BINARIOS="..."       Lista de binários em target/release a copiar para /o/bin no modo release
#   CARGO_TARGET_DIR=/t     Diretório de target (padrão: /t)
#
# Modos suportados:
#   test [args...]          cargo test --locked [args...]
#   check [args...]         cargo check --locked [args...]
#   clippy [args...]        cargo clippy --locked [args...] [-- -D warnings]
#   fmt [args...]           cargo fmt --all --check (ou cargo fmt [args...])
#   build [args...]         cargo build --locked [args...]
#   release [args...]       cargo build --release --locked [args...] (+ cópia e SHA256SUMS em /o)
#   cargo <subcmd...>       passthrough direto para `cargo`
#   info                    imprime toolchain, glibc, CPU/RAM e cache de volumes
set -eu

MODO="${1:-}"
if [ -z "$MODO" ]; then
  echo "Uso: sh pc-cargo.sh <test|check|clippy|fmt|build|release|cargo|info> [args...]" >&2
  exit 2
fi
shift

SLUG="${PC_BUILD_SLUG:-padrao}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/t}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/xr}"
export TMPDIR="${TMPDIR:-/tmp/t}"
export CARGO_TERM_COLOR=never
export RUST_BACKTRACE="${RUST_BACKTRACE:-1}"
export CARGO_BUILD_JOBS="${PC_BUILD_JOBS:-${CARGO_BUILD_JOBS:-8}}"

mkdir -p "$CARGO_TARGET_DIR" "$XDG_RUNTIME_DIR" "$TMPDIR"
chmod 700 "$XDG_RUNTIME_DIR" "$TMPDIR"

agora_ms() {
  raw=$(date +%s%3N 2>/dev/null || true)
  case "$raw" in
    ''|*[!0-9]*)
      sec=$(date +%s)
      printf '%s000\n' "$sec"
      ;;
    *)
      printf '%s\n' "$raw"
      ;;
  esac
}

validar_sha256() {
  arq="$1"
  esperado="$2"
  rotulo="$3"
  [ -n "$esperado" ] || return 0
  obtido=$(sha256sum "$arq" | awk '{print $1}')
  if [ "$obtido" != "$esperado" ]; then
    echo "ERRO: SHA-256 divergente em $rotulo (esperado=$esperado obtido=$obtido)" >&2
    exit 1
  fi
}

hidratar_codigo() {
  if [ "${PC_BUILD_EXTRAIR:-0}" != "1" ]; then
    if [ -d /r ] && [ -f /r/Cargo.toml ]; then
      cd /r
    fi
    return 0
  fi

  rm -rf /r
  mkdir -p /r

  if [ -f /in/src.tar.gz ]; then
    validar_sha256 /in/src.tar.gz "${PC_SRC_SHA256:-}" "/in/src.tar.gz"
    tar -xzf /in/src.tar.gz -C /r
  elif [ -d /git ] && [ -n "${PC_BASE_COMMIT:-}" ]; then
    git -c safe.directory=/git --git-dir=/git rev-parse --verify "${PC_BASE_COMMIT}^{commit}" >/dev/null
    rm -f /tmp/pc-git-index
    GIT_DIR=/git GIT_INDEX_FILE=/tmp/pc-git-index GIT_WORK_TREE=/r \
      git -c safe.directory=/git read-tree "$PC_BASE_COMMIT"
    GIT_DIR=/git GIT_INDEX_FILE=/tmp/pc-git-index GIT_WORK_TREE=/r \
      git -c safe.directory=/git checkout-index -a -f
    rm -f /tmp/pc-git-index

    # Timestamp determinístico no commit base: preserva cache incremental do Cargo entre rodadas.
    BASE_TS=$(git -c safe.directory=/git --git-dir=/git show -s --format=%ct "$PC_BASE_COMMIT")
    find /r -mindepth 1 -exec touch -h -d "@$BASE_TS" {} +

    DELTA_TGZ=""
    if [ -f /in/delta.001.b64 ]; then
      cat /in/delta.*.b64 | tr -d '\r\n ' | base64 -d > /tmp/pc-delta.tar.gz
      DELTA_TGZ="/tmp/pc-delta.tar.gz"
    elif [ -f /in/delta.b64 ]; then
      tr -d '\r\n ' < /in/delta.b64 | base64 -d > /tmp/pc-delta.tar.gz
      DELTA_TGZ="/tmp/pc-delta.tar.gz"
    elif [ -f /in/delta.tar.gz ]; then
      DELTA_TGZ="/in/delta.tar.gz"
    fi

    if [ -n "$DELTA_TGZ" ]; then
      validar_sha256 "$DELTA_TGZ" "${PC_DELTA_SHA256:-}" "delta.tar.gz"
      tar -xzf "$DELTA_TGZ" -C /r
      rm -f /tmp/pc-delta.tar.gz
    elif [ -n "${PC_DELTA_SHA256:-}" ]; then
      echo "ERRO: PC_DELTA_SHA256 definido, mas /in/delta.b64 ou /in/delta.tar.gz não foi encontrado." >&2
      exit 1
    fi

    if [ -f /r/.pc-build-deletados.txt ]; then
      while IFS= read -r rel || [ -n "$rel" ]; do
        [ -z "$rel" ] && continue
        case "$rel" in
          /*|..|../*|*/..|*/../*)
            echo "ERRO: caminho inválido em .pc-build-deletados.txt: $rel" >&2
            exit 1
            ;;
        esac
        rm -f -- "/r/$rel"
      done < /r/.pc-build-deletados.txt
      rm -f /r/.pc-build-deletados.txt
    fi
  else
    echo "ERRO: PC_BUILD_EXTRAIR=1 exige /in/src.tar.gz ou /git + PC_BASE_COMMIT." >&2
    exit 1
  fi

  cd /r
}

verificar_caminho_curto() {
  atual=$(pwd)
  tam=$(printf '%s' "$atual" | wc -c | tr -d ' ')
  if [ "$tam" -gt 32 ]; then
    echo "AVISO: diretório de trabalho longo ($atual, $tam bytes); prefira /r para evitar estouro de SUN_LEN." >&2
  fi
}

coletar_release() {
  [ -d /o ] && [ -w /o ] || return 0
  mkdir -p /o/bin
  rm -f /o/SHA256SUMS
  lista="${PC_BINARIOS:-servico motor motor-agente-falso nucleo-ajudante nucleo-ajudante-unidades-n3 nucleo-navegador shell-rapido-worker libfalha_disco.so}"
  copiados=0
  for bin in $lista; do
    if [ -f "$CARGO_TARGET_DIR/release/$bin" ]; then
      cp -f "$CARGO_TARGET_DIR/release/$bin" "/o/bin/$bin"
      copiados=$((copiados + 1))
    fi
  done
  if [ "$copiados" -gt 0 ]; then
    (
      cd /o/bin
      sha256sum -- * > /o/SHA256SUMS
    )
    echo "=== ARTEFATOS RELEASE ($copiados em /o/bin) ==="
    cat /o/SHA256SUMS
  fi
}

executar_modo() {
  case "$MODO" in
    info)
      echo "=== AMBIENTE CONTEINER ==="
      uname -a
      ldd --version 2>&1 | head -n 1 || true
      echo "CARGO_HOME=${CARGO_HOME:-}"
      echo "RUSTUP_HOME=${RUSTUP_HOME:-}"
      echo "CARGO_TARGET_DIR=$CARGO_TARGET_DIR"
      echo "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS"
      echo "PWD=$(pwd)"
      rustc --version
      cargo --version
      cargo clippy --version 2>&1 || echo "clippy: ausente"
      rustfmt --version 2>&1 || echo "rustfmt: ausente"
      echo "CPUS=$(nproc 2>/dev/null || echo ?)"
      free -h 2>/dev/null || true
      du -sh "$CARGO_TARGET_DIR" "${CARGO_HOME:-/usr/local/cargo}/registry" 2>/dev/null || true
      ;;
    test)
      cargo test --locked "$@"
      ;;
    check)
      cargo check --locked "$@"
      ;;
    clippy)
      if ! cargo clippy --version >/dev/null 2>&1; then
        echo "ERRO: cargo-clippy não está instalado nesta imagem. Use corppane-ci-local:1.99." >&2
        exit 1
      fi
      tem_sep=0
      for a in "$@"; do
        if [ "$a" = "--" ]; then
          tem_sep=1
          break
        fi
      done
      if [ "$tem_sep" -eq 1 ] || [ "${PC_CLIPPY_SEM_D_WARNINGS:-0}" = "1" ]; then
        cargo clippy --locked "$@"
      else
        cargo clippy --locked "$@" -- -D warnings
      fi
      ;;
    fmt)
      if ! rustfmt --version >/dev/null 2>&1; then
        echo "ERRO: rustfmt não está instalado nesta imagem. Use corppane-ci-local:1.99." >&2
        exit 1
      fi
      if [ "$#" -eq 0 ]; then
        cargo fmt --all --check
      else
        cargo fmt "$@"
      fi
      ;;
    build)
      cargo build --locked "$@"
      ;;
    release)
      cargo build --release --locked "$@"
      coletar_release
      ;;
    cargo)
      if [ "$#" -eq 0 ]; then
        echo "ERRO: informe o subcomando do cargo (ex.: cargo metadata)." >&2
        exit 2
      fi
      cargo "$@"
      ;;
    *)
      echo "ERRO: modo desconhecido: $MODO (use test, check, clippy, fmt, build, release, cargo ou info)." >&2
      exit 2
      ;;
  esac
}

if [ "$MODO" != "info" ]; then
  hidratar_codigo
  verificar_caminho_curto
fi

T0_MS=$(agora_ms)
RC=0
if [ -d /o ] && [ -w /o ]; then
  rm -f /tmp/pc-rc
  (
    set +e
    executar_modo "$@"
    printf '%s\n' "$?" > /tmp/pc-rc
  ) 2>&1 | tee /o/build.log
  RC=$(cat /tmp/pc-rc 2>/dev/null || echo 1)
  rm -f /tmp/pc-rc
else
  set +e
  executar_modo "$@"
  RC=$?
  set -e
fi
T1_MS=$(agora_ms)

DUR_MS=$((T1_MS - T0_MS))
[ "$DUR_MS" -lt 0 ] && DUR_MS=0
DUR_S=$((DUR_MS / 1000))
DUR_REM=$((DUR_MS % 1000))
DUR_FMT=$(printf '%d.%03d' "$DUR_S" "$DUR_REM")
RUSTC_VER=$(rustc --version 2>/dev/null | tr '"' "'" || echo "desconhecido")

if [ -d /o ] && [ -w /o ]; then
  printf '{"modo":"%s","exit":%d,"duracao_ms":%d,"duracao_s":"%s","slug":"%s","jobs":%s,"target":"%s","cargo_home":"%s","rustc":"%s"}\n' \
    "$MODO" "$RC" "$DUR_MS" "$DUR_FMT" "$SLUG" "$CARGO_BUILD_JOBS" "$CARGO_TARGET_DIR" "${CARGO_HOME:-}" "$RUSTC_VER" \
    > /o/resumo.json
fi

echo "PC_BUILD_RESUMO modo=$MODO exit=$RC duracao_s=$DUR_FMT jobs=$CARGO_BUILD_JOBS slug=$SLUG target=$CARGO_TARGET_DIR cargo_home=${CARGO_HOME:-}"
exit "$RC"
