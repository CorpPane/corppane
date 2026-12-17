//! Simulação de disco cheio sem administrador (M-72, variante do teste 20).
//!
//! Carregada no motor por `LD_PRELOAD`. Enquanto o arquivo-gatilho
//! (`FALHA_DISCO_GATILHO`) existir, toda escrita, mudança de tamanho, reserva
//! de espaço ou sincronização num arquivo cujo caminho termina com
//! `FALHA_DISCO_ARQUIVO` (padrão `armazenamento.redb`) falha com `ENOSPC`,
//! como num disco sem espaço. Os demais arquivos (registro, soquetes,
//! segredos) seguem normais. Apagar o gatilho é "liberar espaço".
//!
//! As funções reais vêm de `dlsym(RTLD_NEXT, ...)`. Fontes: documentação do
//! `libc` 0.2.191 e as páginas de manual `ld.so(8)` (LD_PRELOAD),
//! `dlsym(3)` (RTLD_NEXT) e as de escrita (ENOSPC). Essas páginas não foram
//! relidas nesta entrega: o comportamento foi conferido pelo próprio teste.
//!
//! Só Linux: `LD_PRELOAD` e `dlsym` não existem no Windows. Em outro sistema
//! a biblioteca compila vazia (ela não entra no motor; o teste do disco cheio
//! que a usa só roda no Linux, sem condição nova). O equivalente no Windows
//! está no mapa da entrega 5 (`docs/windows.md`).
#![cfg(target_os = "linux")]
#![allow(clippy::missing_safety_doc)]

use std::os::unix::ffi::OsStrExt;
use std::sync::OnceLock;

use libc::{c_int, c_void, iovec, off_t, off64_t, size_t, ssize_t};

fn em_falha(fd: c_int) -> bool {
    let Some(gatilho) = std::env::var_os("FALHA_DISCO_GATILHO") else {
        return false;
    };
    if std::fs::symlink_metadata(&gatilho).is_err() {
        return false;
    }
    let sufixo =
        std::env::var_os("FALHA_DISCO_ARQUIVO").unwrap_or_else(|| "armazenamento.redb".into());
    std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .is_ok_and(|p| p.as_os_str().as_bytes().ends_with(sufixo.as_bytes()))
}

unsafe fn sem_espaco<T: From<i8>>() -> T {
    // SAFETY: errno da thread atual.
    unsafe { *libc::__errno_location() = libc::ENOSPC };
    T::from(-1)
}

/// Endereço da função real (próxima na ordem de carga).
unsafe fn real(nome: &'static [u8], celula: &'static OnceLock<usize>) -> usize {
    *celula.get_or_init(|| {
        // SAFETY: nome terminado em nulo; RTLD_NEXT procura depois desta biblioteca.
        let p = unsafe { libc::dlsym(libc::RTLD_NEXT, nome.as_ptr().cast()) };
        assert!(!p.is_null(), "falha-disco: função real não encontrada");
        p as usize
    })
}

macro_rules! interceptar {
    ($nome:ident, $cnome:literal, ($($a:ident: $t:ty),*) -> $r:ty) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $nome(fd: c_int, $($a: $t),*) -> $r {
            static C: OnceLock<usize> = OnceLock::new();
            if em_falha(fd) {
                return unsafe { sem_espaco() };
            }
            // SAFETY: mesma assinatura da função da libc.
            let f: unsafe extern "C" fn(c_int, $($t),*) -> $r = unsafe { std::mem::transmute(real($cnome, &C)) };
            unsafe { f(fd, $($a),*) }
        }
    };
}

interceptar!(write, b"write\0", (buf: *const c_void, n: size_t) -> ssize_t);
interceptar!(pwrite, b"pwrite\0", (buf: *const c_void, n: size_t, off: off_t) -> ssize_t);
interceptar!(pwrite64, b"pwrite64\0", (buf: *const c_void, n: size_t, off: off64_t) -> ssize_t);
interceptar!(writev, b"writev\0", (iov: *const iovec, n: c_int) -> ssize_t);
interceptar!(pwritev, b"pwritev\0", (iov: *const iovec, n: c_int, off: off_t) -> ssize_t);
interceptar!(pwritev64, b"pwritev64\0", (iov: *const iovec, n: c_int, off: off64_t) -> ssize_t);
interceptar!(ftruncate, b"ftruncate\0", (len: off_t) -> c_int);
interceptar!(ftruncate64, b"ftruncate64\0", (len: off64_t) -> c_int);
interceptar!(fallocate, b"fallocate\0", (modo: c_int, off: off_t, len: off_t) -> c_int);
interceptar!(fallocate64, b"fallocate64\0", (modo: c_int, off: off64_t, len: off64_t) -> c_int);
interceptar!(fsync, b"fsync\0", () -> c_int);
interceptar!(fdatasync, b"fdatasync\0", () -> c_int);

/// `posix_fallocate` devolve o código de erro em vez de usar `errno`.
macro_rules! interceptar_posix {
    ($nome:ident, $cnome:literal, $o:ty) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $nome(fd: c_int, off: $o, len: $o) -> c_int {
            static C: OnceLock<usize> = OnceLock::new();
            if em_falha(fd) {
                return libc::ENOSPC;
            }
            // SAFETY: mesma assinatura da função da libc.
            let f: unsafe extern "C" fn(c_int, $o, $o) -> c_int =
                unsafe { std::mem::transmute(real($cnome, &C)) };
            unsafe { f(fd, off, len) }
        }
    };
}

interceptar_posix!(posix_fallocate, b"posix_fallocate\0", off_t);
interceptar_posix!(posix_fallocate64, b"posix_fallocate64\0", off64_t);
