#!/bin/sh
# Instala o motor como serviço de usuário do systemd (regra P-11).
# Entregue, não executado no ambiente de desenvolvimento. Roda como o
# próprio usuário, sem administrador; só o `loginctl enable-linger` do fim
# normalmente pede administrador.
#
# Uso: scripts/instalar-servico.sh [caminho-do-executavel]
#      (padrão: target/release/motor)
set -eu

raiz=$(cd "$(dirname "$0")/.." && pwd)
exe=${1:-"$raiz/target/release/motor"}

if [ "$(id -u)" = "0" ]; then
    echo "instalar-servico: rode como o usuário dono do nó, não como administrador." >&2
    exit 1
fi
if [ ! -x "$exe" ]; then
    echo "instalar-servico: executável não encontrado: $exe (rode: cargo build --release --bin motor)" >&2
    exit 1
fi

umask 077
mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user" "$HOME/.local/share/doc/motor"
install -m 0700 "$exe" "$HOME/.local/bin/motor"
install -m 0600 "$raiz/dist/systemd/motor.service" "$HOME/.config/systemd/user/motor.service"
install -m 0600 "$raiz/docs/instalar.md" "$HOME/.local/share/doc/motor/instalar.md"

systemctl --user daemon-reload
systemctl --user enable --now motor.service
systemctl --user --no-pager status motor.service || true

echo
echo "Para o motor seguir de pé sem sessão aberta (normalmente pede administrador):"
echo "    sudo loginctl enable-linger $(id -un)"
echo "Conferir a delegação do cgroup: $raiz/scripts/conferir-delegacao.sh"
