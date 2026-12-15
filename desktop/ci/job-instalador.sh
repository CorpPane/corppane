#!/bin/bash
# uso: job-instalador.sh <sha curto>  — em /in/nucleo-<sha>.tar.gz (árvore do repo), dentro da
# imagem do Dockerfile.instalador. Clippy da casca no alvo Windows GNU e instalador NSIS sem
# assinatura. Saída em /work/out: rc.txt, logs, o setup .exe e o sha256 dele.
# Rede: crates.io e o plugin nsis_tauri_utils (GitHub, sha256 conferido pelo tauri-bundler).
set -u
shopt -s nullglob

SHA="${1:-}"
if [ -z "$SHA" ] || ! [[ "$SHA" =~ ^[0-9a-fA-F]+$ ]]; then
  echo "uso: job-instalador.sh <sha hexadecimal>" >&2
  exit 2
fi

O="${O:-/work/out}"
J="${J:-8}"
ALVO="x86_64-pc-windows-gnu"
mkdir -p "$O"

export CARGO_BUILD_JOBS="$J" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
rm -rf /work/src && mkdir -p /work/src
if ! tar -xzmf "/in/nucleo-$SHA.tar.gz" -C /work/src; then
  echo "tar falhou" > "$O/rc.txt"
  exit 1
fi
cd /work/src/desktop || { echo "sem desktop/" > "$O/rc.txt"; exit 1; }

echo "inicio $SHA $(date -u +%T) nproc=$(nproc) $(rustc --version) $(makensis -VERSION)" > "$O/rc.txt"
LOCKED=""
[ -f Cargo.lock ] && LOCKED="--locked"

cargo clippy $LOCKED --target "$ALVO" --all-targets -- -D warnings > "$O/clippy.log" 2>&1
CLIPPY_RC=$?
echo "clippy-$ALVO $CLIPPY_RC $(date -u +%T)" >> "$O/rc.txt"
if [ "$CLIPPY_RC" -ne 0 ]; then
  grep -h "^error\|^warning: unused\|Error \|failed" "$O/clippy.log" | head -40 >> "$O/rc.txt"
  exit "$CLIPPY_RC"
fi

# Sem CORPPANE_VERSAO_SEQ e sem chaves: o atualizador nasce fechado.
unset CORPPANE_VERSAO_SEQ TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD
cargo tauri build --ci --target "$ALVO" --bundles nsis > "$O/build.log" 2>&1
RC=$?
echo "tauri-build $RC $(date -u +%T)" >> "$O/rc.txt"
if [ "$RC" -ne 0 ]; then
  grep -h "^error\|^warning: unused\|Error \|failed" "$O/build.log" | head -40 >> "$O/rc.txt"
  exit "$RC"
fi

B="/target/$ALVO/release/bundle/nsis"
ls -la "$B" >> "$O/rc.txt"
exes=("$B"/*-setup.exe)
if [ "${#exes[@]}" -eq 0 ]; then
  echo "nenhum *-setup.exe em $B" >> "$O/rc.txt"
  exit 1
fi

: > "$O/sha256.txt"
for exe in "${exes[@]}"; do
  cp "$exe" "$O/" && (cd "$O" && sha256sum "$(basename "$exe")" >> sha256.txt)
  echo "tamanho $(basename "$exe") $(stat -c %s "$exe") B" >> "$O/rc.txt"
done
# O loader da WebView2 tem que ir junto no alvo -gnu.
ls -la "/target/$ALVO/release/WebView2Loader.dll" "/target/$ALVO/release/"*.exe >> "$O/rc.txt" 2>&1
exit 0
