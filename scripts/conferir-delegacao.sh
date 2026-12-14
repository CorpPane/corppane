#!/bin/sh
# Confere se o serviço de usuário do motor tem a subárvore do cgroup v2
# delegada (Delegate=yes, regra P-11), com os controladores de memória,
# processador e número de processos (M-53, M-76). Só lê; não muda nada.
# Saída 0: delegação em ordem. Saída 1: falta algo (o motor cai no M-77).
set -eu

unidade=${1:-motor.service}
falta=0

if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
    echo "sem cgroup v2 unificado nesta máquina"
    exit 1
fi

delegate=$(systemctl --user show "$unidade" -p Delegate --value 2>/dev/null || true)
grupo=$(systemctl --user show "$unidade" -p ControlGroup --value 2>/dev/null || true)
echo "Delegate=$delegate"
echo "ControlGroup=$grupo"
if [ "$delegate" != "yes" ]; then
    echo "a unidade $unidade não tem Delegate=yes (está instalada e carregada?)"
    exit 1
fi
if [ -z "$grupo" ]; then
    echo "a unidade $unidade não está rodando (sem grupo)"
    exit 1
fi

pasta="/sys/fs/cgroup$grupo"
controladores=$(cat "$pasta/cgroup.controllers" 2>/dev/null || true)
echo "controladores disponíveis no grupo: $controladores"
for c in memory cpu pids; do
    case " $controladores " in
        *" $c "*) ;;
        *) echo "falta o controlador $c (o gerenciador de usuário não o recebeu do sistema)"; falta=1 ;;
    esac
done
for arq in cgroup.subtree_control cgroup.procs; do
    if [ -w "$pasta/$arq" ]; then
        echo "$arq: gravável pelo usuário"
    else
        echo "$arq: NÃO gravável pelo usuário"
        falta=1
    fi
done

if [ "$falta" = 0 ]; then
    echo "delegação em ordem"
fi
exit "$falta"
