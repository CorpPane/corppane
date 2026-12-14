//! Filtro seccomp do executor confinado: fecha o que o Landlock do kernel 6.8 (ABI v4) não
//! fecha. Instalado depois do Landlock e antes do `exec`, vale para o comando e para todo
//! processo que ele criar (o filtro é herdado e não sai mais).
//!
//! É uma lista de **negação** (o resto passa, com `EPERM` no que casa): o comando continua
//! livre para usar o que um shell comum usa, e cada linha abaixo tem um motivo.
//!
//! - `socket()`: sempre negado. Comando externo **nunca** tem rede (nem TCP para
//!   `127.0.0.1`, nem `169.254.169.254`, nem `bind`/`listen`), nem soquete UNIX (barramento
//!   do usuário, `systemd/private`, soquete do ajudante, abstratos), nem netlink, nem pacote.
//!   A permissão de rede da política vale só para o `fetch` interno, que roda no `servico`
//!   atrás da guarda SSRF. `socketpair` fica liberado: só cria um par ligado entre si.
//! - `io_uring_setup`/`io_uring_enter`/`io_uring_register`: as operações `SOCKET`/`CONNECT` do
//!   io_uring abririam soquete sem passar pela chamada `socket()` filtrada.
//! - Mexer em **outro** processo do mesmo usuário (o executor tem o uid do `servico`, e o
//!   pid do pai sai de `getppid()` sem `/proc`): `prlimit64` só com pid `0` (o próprio: é o
//!   que `ulimit`/`setrlimit` usam); `sched_setaffinity`, `sched_setparam`,
//!   `sched_setscheduler`, `sched_setattr`, `migrate_pages` e `move_pages` só com pid `0`;
//!   `setpriority` só para `PRIO_PROCESS` com quem `0`; `ioprio_set` só para
//!   `IOPRIO_WHO_PROCESS` com quem `0`. Sem isso, `prlimit64(getppid(), RLIMIT_NOFILE, 16)`
//!   derrubaria o `servico`.
//! - Chaveiro do kernel (`keyctl`, `add_key`, `request_key`) e IPC System V (`shm*`, `msg*`,
//!   `sem*`): compartilhados por usuário, fora do alcance do Landlock v4.
//! - `memfd_create`: memória anônima compartilhada que o `RLIMIT_DATA` não conta.
//! - Sinal, de forma grosseira: o executor é o líder da própria sessão e do próprio grupo
//!   (pid `P`, depois do `setsid`). Passa sinal para `0` (o próprio grupo), para `-P` (o grupo
//!   inteiro) e para pid **maior ou igual a `P`** (o próprio executor e o que ele criou depois,
//!   o que cobre `kill $!`). É negado sinal para pid positivo menor que `P` (o `servico`, os
//!   outros processos que já existiam) e para qualquer grupo negativo que não seja `-P`
//!   (inclusive `-1`, todos). Vale para `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`,
//!   `rt_tgsigqueueinfo` e `pidfd_open` (sem `pidfd` de processo de fora, `pidfd_send_signal`
//!   não alcança ninguém de fora). Limite conhecido: processo de fora criado **depois** de `P`
//!   (outro executor, de outra área) ainda recebe sinal, e com a volta da numeração de pid um
//!   filho do comando pode ganhar pid menor que `P` (aí `kill` nele é negado). O fechamento
//!   real é um usuário por área ou o escopo de sinal do Landlock ABI v6 (kernel 6.12+), que o
//!   executor já pede em melhor esforço.
//! - x32 (só x86_64): a chamada x32 chega ao filtro com o mesmo `AUDIT_ARCH_X86_64` e número
//!   `nr | 0x40000000`, que uma lista de negação por número não enxerga. Cada número negado é
//!   repetido com esse bit (e os números próprios do x32 para `rt_sigqueueinfo`, 524,
//!   `rt_tgsigqueueinfo`, 536, e `move_pages`, 533). A sonda de capacidade confere de verdade
//!   que `socket()` pelo x32 fica negado (ou que o kernel não tem x32).
//! - Arquitetura diferente (i386 por `int 0x80` num x86_64): o `seccompiler` 0.5.0 gera, antes
//!   de tudo, a checagem da arquitetura, e nela a diferença devolve `SECCOMP_RET_KILL_PROCESS`
//!   fixo (não a ação de "não casou"): o processo morre. Lido na fonte do `seccompiler` 0.5.0
//!   (`build_arch_validation_sequence` em `src/backend/bpf.rs`), não testado aqui.
//!
//! `ptrace`, `process_vm_*` e `kcmp` não entram: o Landlock (desde a ABI v1) já nega o acesso
//! de depuração a processo fora do domínio.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

/// Bit das chamadas x32 no número da chamada.
pub(crate) const BIT_X32: i64 = 0x4000_0000;

#[cfg(target_arch = "x86_64")]
const ARQUITETURA: Option<TargetArch> = Some(TargetArch::x86_64);
#[cfg(target_arch = "aarch64")]
const ARQUITETURA: Option<TargetArch> = Some(TargetArch::aarch64);
#[cfg(target_arch = "riscv64")]
const ARQUITETURA: Option<TargetArch> = Some(TargetArch::riscv64);
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
)))]
const ARQUITETURA: Option<TargetArch> = None;

fn cond(arg: u8, op: SeccompCmpOp, valor: u64) -> Result<SeccompCondition, String> {
    SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, valor)
        .map_err(|e| format!("seccomp condição: {e:?}"))
}

fn regra(conds: Vec<SeccompCondition>) -> Result<SeccompRule, String> {
    SeccompRule::new(conds).map_err(|e| format!("seccomp regra: {e:?}"))
}

/// Negação de sinal para fora do próprio grupo (`p` = pid do executor = grupo = sessão).
fn regras_sinal(p: u32) -> Result<Vec<SeccompRule>, String> {
    // `-P` como os 32 bits baixos do argumento (o `pid_t` é `int`).
    let menos_p = u64::from(0u32.wrapping_sub(p));
    Ok(vec![
        // 0 < pid < P (comparação sem sinal: negativo, visto como u32, é >= 0x8000_0000 > P).
        regra(vec![
            cond(0, SeccompCmpOp::Gt, 0)?,
            cond(0, SeccompCmpOp::Lt, u64::from(p))?,
        ])?,
        // pid negativo (grupo) que não seja o próprio grupo; inclui -1 (todos).
        regra(vec![
            cond(0, SeccompCmpOp::Ge, 0x8000_0000)?,
            cond(0, SeccompCmpOp::Ne, menos_p)?,
        ])?,
    ])
}

/// Nega quando o pid (`arg0`) não é `0` (o próprio processo).
fn regras_so_o_proprio() -> Result<Vec<SeccompRule>, String> {
    Ok(vec![regra(vec![cond(0, SeccompCmpOp::Ne, 0)?])?])
}

/// Nega quando o tipo (`arg0`) não é `tipo_proprio` ou quem (`arg1`) não é `0`.
fn regras_tipo_e_quem(tipo_proprio: u64) -> Result<Vec<SeccompRule>, String> {
    Ok(vec![
        regra(vec![cond(0, SeccompCmpOp::Ne, tipo_proprio)?])?,
        regra(vec![cond(1, SeccompCmpOp::Ne, 0)?])?,
    ])
}

/// `IOPRIO_WHO_PROCESS` (não está na `libc`).
const IOPRIO_WHO_PROCESS: u64 = 1;
/// `PRIO_PROCESS` (na `libc` o tipo muda entre glibc e musl).
const PRIO_PROCESS: u64 = 0;

/// Monta o programa BPF para o executor de pid `p`.
pub(crate) fn montar(p: u32) -> Result<BpfProgram, String> {
    let arq = ARQUITETURA.ok_or("seccomp: arquitetura sem suporte no filtro")?;
    let sinal = regras_sinal(p)?;
    let so_o_proprio = regras_so_o_proprio()?;
    let mut regras: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    // Lista vazia: casa sempre (negado sem olhar argumento).
    for nr in [
        libc::SYS_socket,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_shmget,
        libc::SYS_shmat,
        libc::SYS_shmctl,
        libc::SYS_shmdt,
        libc::SYS_msgget,
        libc::SYS_msgsnd,
        libc::SYS_msgrcv,
        libc::SYS_msgctl,
        libc::SYS_semget,
        libc::SYS_semop,
        libc::SYS_semtimedop,
        libc::SYS_semctl,
        libc::SYS_memfd_create,
    ] {
        regras.insert(nr, Vec::new());
    }
    for nr in [
        libc::SYS_prlimit64,
        libc::SYS_sched_setaffinity,
        libc::SYS_sched_setparam,
        libc::SYS_sched_setscheduler,
        libc::SYS_sched_setattr,
        libc::SYS_migrate_pages,
        libc::SYS_move_pages,
    ] {
        regras.insert(nr, so_o_proprio.clone());
    }
    regras.insert(libc::SYS_setpriority, regras_tipo_e_quem(PRIO_PROCESS)?);
    regras.insert(
        libc::SYS_ioprio_set,
        regras_tipo_e_quem(IOPRIO_WHO_PROCESS)?,
    );
    for nr in [
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_tgkill,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_rt_tgsigqueueinfo,
        libc::SYS_pidfd_open,
    ] {
        regras.insert(nr, sinal.clone());
    }
    if cfg!(target_arch = "x86_64") {
        let nativas: Vec<(i64, Vec<SeccompRule>)> =
            regras.iter().map(|(k, v)| (*k, v.clone())).collect();
        for (nr, r) in nativas {
            regras.insert(nr | BIT_X32, r);
        }
        // Números próprios do x32 (a tabela x32 não reaproveita 129, 297 e 279).
        regras.insert(524 | BIT_X32, sinal.clone());
        regras.insert(536 | BIT_X32, sinal);
        regras.insert(533 | BIT_X32, so_o_proprio);
    }
    let errno = u32::try_from(libc::EPERM).map_err(|_| "EPERM")?;
    let filtro = SeccompFilter::new(
        regras,
        SeccompAction::Allow,
        SeccompAction::Errno(errno),
        arq,
    )
    .map_err(|e| format!("seccomp filtro: {e:?}"))?;
    BpfProgram::try_from(filtro).map_err(|e| format!("seccomp compilação: {e:?}"))
}

/// Monta e instala o filtro na thread atual (o executor só tem uma antes do `exec`).
pub(crate) fn instalar(p: u32) -> Result<(), String> {
    let prog = montar(p)?;
    seccompiler::apply_filter(&prog).map_err(|e| format!("seccomp instalar: {e:?}"))
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn monta() {
        assert!(!montar(1234).unwrap().is_empty());
    }
}
