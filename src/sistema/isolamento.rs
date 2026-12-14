//! Tetos de recurso: o que o motor consegue impor nesta máquina (M-53,
//! M-76, M-77).
//!
//! Linux: nesta versão o motor ainda não cria o grupo do sistema com teto
//! (cgroup v2 delegado); ele diz isso, e a política pode liberar abrir
//! sessão assim (M-77).
//!
//! Windows (esqueleto): recusa, e a recusa **não** pode ser liberada pela
//! política. Liberar só faz sentido onde o resto do isolamento existe; no
//! esqueleto não existe nada.

/// Por que os tetos não são impostos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemTetos {
    pub motivo: String,
    /// A política pode liberar abrir sessão mesmo assim (M-77)?
    pub liberavel: bool,
}

/// A interface por sistema.
pub trait Tetos {
    /// `Ok` só quando o motor impõe os tetos por sessão e do nó.
    fn conferir() -> Result<(), SemTetos>;
}

#[cfg(target_os = "linux")]
pub type Atual = linux::Linux;
#[cfg(windows)]
pub type Atual = windows::Windows;

#[cfg(target_os = "linux")]
pub mod linux {
    use std::path::Path;

    use super::SemTetos;

    pub struct Linux;

    impl super::Tetos for Linux {
        fn conferir() -> Result<(), SemTetos> {
            let cg = Path::new("/sys/fs/cgroup/cgroup.controllers");
            let detalhe = if cg.exists() {
                "há cgroup v2, mas o motor ainda não cria grupo de processos com teto por sessão (M-53, entrega futura)"
            } else {
                "sem cgroup v2 unificado nesta máquina"
            };
            Err(SemTetos {
                motivo: format!("limites de recurso não impostos: {detalhe}"),
                liberavel: true,
            })
        }
    }
}

/// Esqueleto do Windows: recusa sem liberação. Rust puro, compilado também
/// nos testes do Linux.
#[cfg(any(windows, test))]
pub mod windows {
    use super::SemTetos;
    use crate::sistema::recusa_windows;

    pub struct Windows;

    pub(crate) fn motivo() -> String {
        recusa_windows(
            "os tetos de memória, processador e processos (objeto de tarefa)",
            "M-53, M-76, M-77",
        )
    }

    impl super::Tetos for Windows {
        fn conferir() -> Result<(), SemTetos> {
            Err(SemTetos {
                motivo: motivo(),
                liberavel: false,
            })
        }
    }
}

#[cfg(test)]
mod testes {
    use super::Tetos;
    use super::windows::Windows;
    use crate::processo::{Isolamento, SemIsolamento, abrir_permitido};

    /// Esqueleto do Windows: os tetos recusam, `no.estado` diz por quê, e
    /// nem a política liberando abre sessão (M-77).
    #[test]
    fn esqueleto_windows_recusa_tetos() {
        let r = Windows::conferir().unwrap_err();
        assert!(!r.liberavel);
        assert!(
            r.motivo.contains("Windows") && r.motivo.contains("M-77"),
            "{}",
            r.motivo
        );
        let iso = SemIsolamento::de(Windows::conferir());
        assert!(!iso.por_sessao() && !iso.no());
        let v = crate::processo::limites_para_no_estado(&iso);
        assert_eq!(v["por_sessao"], false);
        assert!(v["motivo"].as_str().unwrap().contains("recusa"));
        assert!(!abrir_permitido(&iso, false));
        assert!(
            !abrir_permitido(&iso, true),
            "a política não libera o esqueleto"
        );
    }

    /// Linux, sem mudança: sem tetos, só com a liberação da política.
    #[test]
    fn linux_libera_so_pela_politica() {
        let iso = SemIsolamento::conferir();
        assert!(!iso.por_sessao());
        assert!(!abrir_permitido(&iso, false));
        assert!(abrir_permitido(&iso, true));
    }
}
