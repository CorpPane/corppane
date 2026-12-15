//! Abertura confinada à raiz (`openat2`) com queda para `openat` componente a componente.
//!
//! Em produção, a unidade `corppane-servico@.service` tem `RestrictSUIDSGID=yes`. O filtro
//! seccomp do systemd não consegue olhar o modo dentro do `struct open_how` e responde `ENOSYS`
//! (os error 38) a todo `openat2` (prova da com `systemd-run`). A unidade continua
//! assim; o código cai para um caminho que o filtro deixa passar (`openat`, cujo modo vai em
//! registrador) e mantém o mesmo confinamento:
//!
//! - a primeira tentativa é sempre o `openat2` com as flags de quem chama;
//! - só `ENOSYS` liga a queda (memorizada num atômico, aviso no `stderr` uma vez só): `EPERM`,
//!   `EXDEV`, `ELOOP` e o resto voltam como erro, sem queda;
//! - na queda, o caminho é andado a partir do fd da raiz, um componente por vez:
//!   `O_PATH | O_NOFOLLOW | O_CLOEXEC` nos diretórios do meio, conferidos por `fstat` (link
//!   simbólico, inclusive o "mágico" do `/proc`, vira `ELOOP`; não-diretório vira `ENOTDIR`), e
//!   as flags de quem chama `| O_NOFOLLOW | O_CLOEXEC` no último;
//! - caminho absoluto e `..` dão `EXDEV` (o mesmo erro do `RESOLVE_BENEATH`; a queda é mais
//!   estrita: recusa até o `..` que não sairia da raiz, que o kernel aceita); caminho vazio e
//!   componente vazio (`a//b`, barra no fim) dão `ENOENT`; `.` é ignorado, como no kernel;
//! - com `RESOLVE_NO_XDEV`, cada passo confere `st_dev` (e o `mnt_id` do `statx`, quando o
//!   kernel informa) contra a raiz: troca de montagem dá `EXDEV`;
//! - a queda só emula `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` (com ou sem `NO_MAGICLINKS` e
//!   `NO_XDEV`). Outra combinação devolve o `ENOSYS` original (falha fechada).
//!
//! Nenhuma das duas vias segue link simbólico; a queda é estritamente andada a partir do fd
//! recebido, sem `..`, então não sai da raiz (a mesma garantia do `RESOLVE_BENEATH` contra troca
//! de componente por link durante a abertura).

use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxFlags, fstat, openat, statat, statx,
};
use rustix::io::{Errno, Result};
use rustix::path::Arg;

/// Ainda não houve `ENOSYS`: tenta `openat2` primeiro.
const NATIVO: u8 = 0;
/// O kernel (ou o filtro seccomp) respondeu `ENOSYS`: vai direto para a queda.
const QUEDA: u8 = 1;

static ESTADO: AtomicU8 = AtomicU8::new(NATIVO);
static AVISADO: AtomicBool = AtomicBool::new(false);

/// Flags que a queda sabe emular. Qualquer outra (`IN_ROOT`, `CACHED`, `NO_MAGICLINKS` sozinho)
/// faz a queda devolver o `ENOSYS` original.
const EMULAVEIS: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);
/// Mínimo para a queda valer: confinado abaixo da raiz e sem seguir nenhum link.
const EXIGIDAS: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);

fn avisar(motivo: &str) {
    if !AVISADO.swap(true, Ordering::Relaxed) {
        eprintln!(
            "aviso: confinado: openat2 indisponível ({motivo}); abrindo por openat componente a \
             componente (O_NOFOLLOW, sem '..', NO_XDEV por st_dev/mnt_id) daqui em diante"
        );
    }
}

/// Liga a queda sem esperar o `ENOSYS`. Gancho de teste: o `servico` só chama isto em modo de
/// teste no laço local (`NUCLEO_TESTE_QUEDA_OPENAT2=1`); a queda continua confinada, então ligar
/// por engano custa só desempenho.
pub fn forcar_queda_openat2() {
    ESTADO.store(QUEDA, Ordering::Relaxed);
    avisar("queda forçada por teste");
}

/// `true` depois do primeiro `ENOSYS` (ou de [`forcar_queda_openat2`]).
pub fn queda_ativa() -> bool {
    ESTADO.load(Ordering::Relaxed) == QUEDA
}

/// Mesmo contrato de [`rustix::fs::openat2`]; em `ENOSYS` (só nele) cai para a abertura
/// componente a componente descrita no módulo.
pub fn openat2_confinado<Fd: AsFd, P: Arg>(
    dirfd: Fd,
    path: P,
    oflags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<OwnedFd> {
    let dir = dirfd.as_fd();
    path.into_with_c_str(|caminho| {
        if ESTADO.load(Ordering::Relaxed) == NATIVO {
            match rustix::fs::openat2(dir, caminho, oflags, mode, resolve) {
                Err(Errno::NOSYS) => {
                    ESTADO.store(QUEDA, Ordering::Relaxed);
                    avisar("ENOSYS; provável RestrictSUIDSGID do systemd");
                }
                outro => return outro,
            }
        }
        abrir_por_componentes(dir, caminho, oflags, mode, resolve)
    })
}

/// Identidade de montagem: `st_dev` e, se o kernel informa, o `mnt_id`.
fn montagem(fd: BorrowedFd<'_>) -> Result<(u64, Option<u64>)> {
    let st = fstat(fd)?;
    let mnt = statx(fd, c"", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .ok()
        .filter(|s| StatxFlags::from_bits_retain(s.stx_mask).contains(StatxFlags::MNT_ID))
        .map(|s| s.stx_mnt_id);
    Ok((st.st_dev, mnt))
}

fn mesma_montagem(raiz: (u64, Option<u64>), outro: (u64, Option<u64>)) -> bool {
    raiz.0 == outro.0
        && match (raiz.1, outro.1) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
}

/// A queda em si. Público só dentro do caixote para os testes chamarem sem depender do estado
/// global.
pub(crate) fn abrir_por_componentes(
    dir: BorrowedFd<'_>,
    caminho: &CStr,
    oflags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<OwnedFd> {
    if !resolve.contains(EXIGIDAS) || !EMULAVEIS.contains(resolve) {
        return Err(Errno::NOSYS);
    }
    // O kernel recusa modo sem criação (`open_how.mode` só vale com `O_CREAT`/`O_TMPFILE`).
    if !mode.is_empty() && !oflags.intersects(OFlags::CREATE | OFlags::TMPFILE) {
        return Err(Errno::INVAL);
    }
    let bytes = caminho.to_bytes();
    if bytes.is_empty() {
        return Err(Errno::NOENT);
    }
    if bytes.first() == Some(&b'/') {
        return Err(Errno::XDEV);
    }
    let mut comps: Vec<&[u8]> = Vec::new();
    for c in bytes.split(|b| *b == b'/') {
        match c {
            b"" => return Err(Errno::NOENT),
            b".." => return Err(Errno::XDEV),
            b"." => {}
            outro => comps.push(outro),
        }
    }
    let raiz = if resolve.contains(ResolveFlags::NO_XDEV) {
        Some(montagem(dir)?)
    } else {
        None
    };
    let conferir_montagem = |fd: BorrowedFd<'_>| -> Result<()> {
        match raiz {
            Some(r) if !mesma_montagem(r, montagem(fd)?) => Err(Errno::XDEV),
            _ => Ok(()),
        }
    };

    let Some((ultimo, meio)) = comps.split_last() else {
        // Só `.`: reabre a própria raiz com as flags de quem chama.
        let fd = openat(dir, c".", oflags | OFlags::CLOEXEC, mode)?;
        conferir_montagem(fd.as_fd())?;
        return Ok(fd);
    };

    let mut atual: Option<OwnedFd> = None;
    for comp in meio {
        let base = atual.as_ref().map_or(dir, |f| f.as_fd());
        let fd = openat(
            base,
            *comp,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        match FileType::from_raw_mode(fstat(&fd)?.st_mode) {
            FileType::Directory => {}
            FileType::Symlink => return Err(Errno::LOOP),
            _ => return Err(Errno::NOTDIR),
        }
        conferir_montagem(fd.as_fd())?;
        atual = Some(fd);
    }

    let base = atual.as_ref().map_or(dir, |f| f.as_fd());
    let fd = openat(
        base,
        *ultimo,
        oflags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|e| {
        // `O_DIRECTORY | O_NOFOLLOW` sobre link dá `ENOTDIR`; o `openat2` com `NO_SYMLINKS` dá
        // `ELOOP`, que é o que quem chama trata como "link não seguido".
        if e == Errno::NOTDIR
            && statat(base, *ultimo, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink)
        {
            Errno::LOOP
        } else {
            e
        }
    })?;
    // Com `O_PATH`, `O_NOFOLLOW` abre o próprio link em vez de falhar: confere o tipo.
    if oflags.contains(OFlags::PATH)
        && FileType::from_raw_mode(fstat(&fd)?.st_mode) == FileType::Symlink
    {
        return Err(Errno::LOOP);
    }
    conferir_montagem(fd.as_fd())?;
    Ok(fd)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::fs::symlink;

    const CONF: ResolveFlags = ResolveFlags::BENEATH
        .union(ResolveFlags::NO_SYMLINKS)
        .union(ResolveFlags::NO_MAGICLINKS)
        .union(ResolveFlags::NO_XDEV);
    const LER: OFlags = OFlags::RDONLY
        .union(OFlags::CLOEXEC)
        .union(OFlags::NOCTTY)
        .union(OFlags::NONBLOCK);
    const PASTA: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK);

    #[allow(clippy::unwrap_used)]
    fn arvore() -> (tempfile::TempDir, OwnedFd) {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("a/b")).unwrap();
        std::fs::write(r.join("a/b/f.txt"), b"ok").unwrap();
        std::fs::write(r.join("arq"), b"x").unwrap();
        symlink(r.join("a"), r.join("link_pasta")).unwrap();
        symlink("f.txt", r.join("a/b/link_fim")).unwrap();
        symlink("/etc", r.join("a/fora")).unwrap();
        let fd = openat(
            rustix::fs::CWD,
            r,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        (t, fd)
    }

    #[allow(clippy::unwrap_used)]
    fn queda(fd: &OwnedFd, cam: &str, fl: OFlags) -> Result<OwnedFd> {
        let c = CString::new(cam).unwrap();
        abrir_por_componentes(fd.as_fd(), &c, fl, modo(fl), CONF)
    }

    fn modo(fl: OFlags) -> Mode {
        if fl.contains(OFlags::CREATE) {
            Mode::from_raw_mode(0o600)
        } else {
            Mode::empty()
        }
    }

    fn nativo(fd: &OwnedFd, cam: &str, fl: OFlags) -> Result<OwnedFd> {
        rustix::fs::openat2(fd, cam, fl, modo(fl), CONF)
    }

    #[allow(clippy::unwrap_used)]
    fn tipo(fd: &OwnedFd) -> FileType {
        FileType::from_raw_mode(fstat(fd).unwrap().st_mode)
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn queda_abre_arquivo_e_pasta() {
        let (_t, raiz) = arvore();
        assert_eq!(
            tipo(&queda(&raiz, "a/b/f.txt", LER).unwrap()),
            FileType::RegularFile
        );
        assert_eq!(
            tipo(&queda(&raiz, "./a/./b/f.txt", LER).unwrap()),
            FileType::RegularFile
        );
        assert_eq!(
            tipo(&queda(&raiz, "arq", LER).unwrap()),
            FileType::RegularFile
        );
        assert_eq!(
            tipo(&queda(&raiz, "a/b", PASTA).unwrap()),
            FileType::Directory
        );
        assert_eq!(
            tipo(&queda(&raiz, ".", PASTA).unwrap()),
            FileType::Directory
        );
        let p = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        assert_eq!(tipo(&queda(&raiz, "a", p).unwrap()), FileType::Directory);
    }

    #[test]
    fn queda_recusa_link_no_meio_e_no_fim() {
        let (_t, raiz) = arvore();
        assert_eq!(
            queda(&raiz, "link_pasta/b/f.txt", LER).err(),
            Some(Errno::LOOP)
        );
        assert_eq!(queda(&raiz, "a/fora/passwd", LER).err(), Some(Errno::LOOP));
        assert_eq!(queda(&raiz, "a/b/link_fim", LER).err(), Some(Errno::LOOP));
        assert_eq!(queda(&raiz, "link_pasta", PASTA).err(), Some(Errno::LOOP));
        let p = OFlags::PATH | OFlags::CLOEXEC;
        assert_eq!(queda(&raiz, "a/b/link_fim", p).err(), Some(Errno::LOOP));
        assert_eq!(
            queda(&raiz, "link_pasta", p | OFlags::DIRECTORY).err(),
            Some(Errno::LOOP)
        );
    }

    #[test]
    fn queda_recusa_ponto_ponto_absoluto_e_vazio() {
        let (_t, raiz) = arvore();
        assert_eq!(queda(&raiz, "..", PASTA).err(), Some(Errno::XDEV));
        assert_eq!(queda(&raiz, "a/../arq", LER).err(), Some(Errno::XDEV));
        assert_eq!(queda(&raiz, "a/b/../../..", PASTA).err(), Some(Errno::XDEV));
        assert_eq!(queda(&raiz, "/etc/passwd", LER).err(), Some(Errno::XDEV));
        assert_eq!(queda(&raiz, "", LER).err(), Some(Errno::NOENT));
        assert_eq!(queda(&raiz, "a//b", PASTA).err(), Some(Errno::NOENT));
        assert_eq!(queda(&raiz, "a/b/", PASTA).err(), Some(Errno::NOENT));
    }

    #[test]
    fn queda_erros_comuns_e_criacao() {
        let (t, raiz) = arvore();
        assert_eq!(queda(&raiz, "nao/existe", LER).err(), Some(Errno::NOENT));
        assert_eq!(queda(&raiz, "arq/x", LER).err(), Some(Errno::NOTDIR));
        assert_eq!(queda(&raiz, "arq", PASTA).err(), Some(Errno::NOTDIR));
        let criar = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        assert!(queda(&raiz, "a/b/novo.tmp", criar).is_ok());
        assert!(t.path().join("a/b/novo.tmp").is_file());
        assert_eq!(
            queda(&raiz, "a/b/novo.tmp", criar).err(),
            Some(Errno::EXIST)
        );
        // Criar por cima de link: o kernel não segue (EEXIST), nem cria o alvo.
        assert_eq!(
            queda(&raiz, "a/b/link_fim", criar).err(),
            Some(Errno::EXIST)
        );
        assert_eq!(
            queda(&raiz, "link_pasta/novo", criar).err(),
            Some(Errno::LOOP)
        );
        assert!(!t.path().join("a/novo").exists());
    }

    #[test]
    fn queda_no_xdev_e_proc_magico() {
        let raiz = openat(
            rustix::fs::CWD,
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        // `/proc` é outra montagem: NO_XDEV recusa já no primeiro passo.
        assert_eq!(
            queda(&raiz, "proc/self/status", LER).err(),
            Some(Errno::XDEV)
        );
        // Sem NO_XDEV, o link mágico `/proc/self` é recusado como qualquer link.
        let c = CString::new("proc/self/status").unwrap();
        let sem_xdev = ResolveFlags::BENEATH
            .union(ResolveFlags::NO_SYMLINKS)
            .union(ResolveFlags::NO_MAGICLINKS);
        assert_eq!(
            abrir_por_componentes(raiz.as_fd(), &c, LER, Mode::empty(), sem_xdev).err(),
            Some(Errno::LOOP)
        );
        let proc_ = openat(
            rustix::fs::CWD,
            "/proc",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let c = CString::new("thread-self/root").unwrap();
        assert_eq!(
            abrir_por_componentes(proc_.as_fd(), &c, PASTA, Mode::empty(), sem_xdev).err(),
            Some(Errno::LOOP)
        );
    }

    #[test]
    fn queda_recusa_flags_que_nao_emula() {
        let (_t, raiz) = arvore();
        // Modo sem O_CREAT: EINVAL, como no kernel.
        assert_eq!(
            abrir_por_componentes(raiz.as_fd(), c"arq", LER, Mode::from_raw_mode(0o600), CONF)
                .err(),
            Some(Errno::INVAL)
        );
        for r in [
            ResolveFlags::BENEATH,
            ResolveFlags::NO_SYMLINKS,
            ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS,
            CONF | ResolveFlags::CACHED,
        ] {
            assert_eq!(
                abrir_por_componentes(raiz.as_fd(), c"arq", LER, Mode::empty(), r).err(),
                Some(Errno::NOSYS)
            );
        }
    }

    /// Mesmos erros que o `openat2` nativo, onde o kernel deixa comparar. Fica de fora `a/../arq`:
    /// o `RESOLVE_BENEATH` aceita `..` que não sai da raiz; a queda recusa todo `..` (`EXDEV`).
    /// Também `a//b`: o kernel junta as barras; a queda recusa componente vazio (`ENOENT`).
    #[test]
    fn queda_concorda_com_o_nativo() {
        let (_t, raiz) = arvore();
        let criar = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let p = OFlags::PATH | OFlags::CLOEXEC;
        let casos: &[(&str, OFlags)] = &[
            ("a/b/f.txt", LER),
            ("arq", LER),
            ("a/b", PASTA),
            (".", PASTA),
            ("link_pasta/b/f.txt", LER),
            ("a/fora/passwd", LER),
            ("a/b/link_fim", LER),
            ("a/b/link_fim", p),
            ("link_pasta", PASTA),
            ("..", PASTA),
            ("/etc/passwd", LER),
            ("nao/existe", LER),
            ("arq/x", LER),
            ("arq", PASTA),
            ("a/b/link_fim", criar),
            ("link_pasta/novo", criar),
            ("link_pasta", p | OFlags::DIRECTORY),
            ("arq", OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW),
        ];
        for (cam, fl) in casos {
            let n = nativo(&raiz, cam, *fl).err();
            if n == Some(Errno::NOSYS) {
                return; // kernel sem openat2: nada a comparar
            }
            assert_eq!(queda(&raiz, cam, *fl).err(), n, "{cam} {fl:?}");
        }
    }

    #[test]
    fn publico_usa_a_queda_quando_forcada() {
        let (_t, raiz) = arvore();
        forcar_queda_openat2();
        assert!(queda_ativa());
        assert!(openat2_confinado(&raiz, "a/b/f.txt", LER, Mode::empty(), CONF).is_ok());
        assert_eq!(
            openat2_confinado(&raiz, "link_pasta/b/f.txt", LER, Mode::empty(), CONF).err(),
            Some(Errno::LOOP)
        );
        assert_eq!(
            openat2_confinado(&raiz, "a/../arq", LER, Mode::empty(), CONF).err(),
            Some(Errno::XDEV)
        );
    }
}
