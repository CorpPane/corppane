#!/bin/sh
# Instala o motor como serviço de usuário do systemd (regra P-11), prepara a pasta
# padrão do CorpPane (ou uma pasta existente escolhida) e cria politica.toml mínima
# se ainda não existir.
#
# Roda como o próprio usuário, sem administrador; só o `loginctl enable-linger` do fim
# normalmente pede administrador.
#
# Uso:
#   scripts/instalar-servico.sh [opções] [caminho-do-executavel]
#
# Opções:
#   --pasta <caminho>     Usa uma pasta existente (ou cria se não existir) em vez da padrão
#   --area <slug>         Nome da área na pasta padrão (padrão: trabalho → ~/corppane/areas/trabalho)
#   --agentes <lista>     Agentes separados por vírgula para politica.toml nova
#   --sem-politica        Não cria ~/.config/motor/politica.toml automaticamente
#   -h, --help            Mostra esta ajuda
set -eu

raiz=$(cd "$(dirname "$0")/.." && pwd)
exe=""
pasta_escolhida=""
area_padrao="trabalho"
agentes_csv="claude,opencode,codex,gemini,grok,antigravity,deepseek"
criar_politica=1

ajuda() {
    cat <<'EOF'
Uso: scripts/instalar-servico.sh [opções] [caminho-do-executavel]

Prepara a pasta de trabalho do nó, grava ~/.config/motor/politica.toml (se não existir)
e instala o motor como serviço de usuário do systemd.

Opções:
  --pasta <caminho>     Usa uma pasta que você já tem (em vez de ~/corppane/areas/<area>)
  --area <slug>         Slug da área padrão (padrão: trabalho)
  --agentes <lista>     Lista separada por vírgula para politica.toml nova
  --sem-politica        Mantém apenas a instalação do serviço, sem gerar politica.toml
  -h, --help            Exibe esta ajuda
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --pasta)
            [ $# -ge 2 ] || { echo "instalar-servico: falta valor para --pasta" >&2; exit 1; }
            pasta_escolhida=$2
            shift 2
            ;;
        --area)
            [ $# -ge 2 ] || { echo "instalar-servico: falta valor para --area" >&2; exit 1; }
            area_padrao=$2
            shift 2
            ;;
        --agentes)
            [ $# -ge 2 ] || { echo "instalar-servico: falta valor para --agentes" >&2; exit 1; }
            agentes_csv=$2
            shift 2
            ;;
        --sem-politica)
            criar_politica=0
            shift
            ;;
        -h|--help)
            ajuda
            exit 0
            ;;
        -*)
            echo "instalar-servico: opção desconhecida: $1" >&2
            exit 1
            ;;
        *)
            exe=$1
            shift
            ;;
    esac
done

[ -n "$exe" ] || exe="$raiz/target/release/motor"

if [ "$(id -u)" = "0" ]; then
    echo "instalar-servico: rode como o usuário dono do nó, não como administrador." >&2
    exit 1
fi
if [ ! -x "$exe" ]; then
    echo "instalar-servico: executável não encontrado: $exe (rode: cargo build --release --bin motor)" >&2
    exit 1
fi

case "$area_padrao" in
    ""|*/*|*..*|*[!a-z0-9-]*)
        echo "instalar-servico: --area inválida (use letras minúsculas, dígitos e hífen): $area_padrao" >&2
        exit 1
        ;;
esac

if [ -n "$pasta_escolhida" ]; then
    pasta_alvo=$pasta_escolhida
    origem_pasta="existente/escolhida"
else
    pasta_alvo="$HOME/corppane/areas/$area_padrao"
    origem_pasta="padrão do CorpPane"
fi

mkdir -p "$pasta_alvo"
pasta_real=$(cd "$pasta_alvo" && pwd -P)

umask 077
mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user" "$HOME/.local/share/doc/motor" "$HOME/.config/motor"
chmod 700 "$HOME/.config/motor"
install -m 0700 "$exe" "$HOME/.local/bin/motor"
install -m 0600 "$raiz/dist/systemd/motor.service" "$HOME/.config/systemd/user/motor.service"
install -m 0600 "$raiz/docs/instalar.md" "$HOME/.local/share/doc/motor/instalar.md"

politica="$HOME/.config/motor/politica.toml"
if [ "$criar_politica" = "1" ] && [ ! -f "$politica" ]; then
    agentes_toml=$(printf '%s' "$agentes_csv" | awk -F',' '
        {
            out = ""
            for (i = 1; i <= NF; i++) {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", $i)
                if ($i != "") {
                    gsub(/\\/, "\\\\", $i)
                    gsub(/"/, "\\\"", $i)
                    out = out (out ? ", " : "") "\"" $i "\""
                }
            }
            print "[" out "]"
        }')
    pasta_esc=$(printf '%s' "$pasta_real" | sed 's/\\/\\\\/g; s/"/\\"/g')
    teto_mem_mb=8192
    if [ -r /proc/meminfo ]; then
        mem_kb=$(awk '/^MemTotal:/ { print $2; exit }' /proc/meminfo 2>/dev/null || echo 0)
        case "$mem_kb" in
            ''|*[!0-9]*) mem_kb=0 ;;
        esac
        if [ "$mem_kb" -gt 0 ]; then
            calc_mb=$(( (mem_kb / 1024) * 3 / 4 ))
            if [ "$calc_mb" -gt 262144 ]; then
                teto_mem_mb=262144
            elif [ "$calc_mb" -gt 8192 ]; then
                teto_mem_mb=$calc_mb
            fi
        fi
    fi
    cat > "$politica" <<EOF
# Gerado por scripts/instalar-servico.sh (edite para liberar mais pastas ou restringir modos).
pastas_permitidas = ["$pasta_esc"]
agentes_permitidos = $agentes_toml
modos_permitidos = ["planejamento", "pergunta_sempre", "aceita_edicoes", "sem_permissao", "automatico"]
teto_sessoes_acordadas = 0
teto_memoria_no_mb = $teto_mem_mb
abrir_sem_limites_impostos = true
permitir_perfis_geridos = true
permitir_login_no_agente = true
permitir_login_conduzido = true
EOF
    chmod 600 "$politica"
    echo "Política criada em $politica (pasta $origem_pasta: $pasta_real)."
elif [ -f "$politica" ]; then
    echo "Política existente preservada em $politica (pasta preparada: $pasta_real)."
fi

systemctl --user daemon-reload
pareamento="${XDG_DATA_HOME:-$HOME/.local/share}/motor/pareamento.json"
if [ -f "$pareamento" ]; then
    systemctl --user enable --now motor.service
    systemctl --user --no-pager status motor.service || true
else
    systemctl --user enable motor.service
    echo "Serviço habilitado (aguardando pareamento antes de iniciar para evitar reinícios em loop)."
fi

echo
echo "Pasta de trabalho pronta ($origem_pasta): $pasta_real"
echo "Ao parear e conectar este nó, o servidor vincula automaticamente a área correspondente."
echo "Para parear e iniciar o motor:"
echo "    $HOME/.local/bin/motor parear --convite - && systemctl --user start motor.service"
echo
echo "Para o motor seguir de pé sem sessão aberta (normalmente pede administrador):"
echo "    sudo loginctl enable-linger $(id -un)"
echo "Conferir a delegação do cgroup: $raiz/scripts/conferir-delegacao.sh"
