//! Camada por sistema operacional (entrega 5, exceção autorizada à seção 10).
//!
//! Tudo o que depende do sistema fica atrás de uma interface por assunto,
//! um módulo cada:
//!
//! - `arquivos`: dono e permissão de arquivo e pasta (M-66, M-69, M-43);
//! - `processos`: grupo e sessão de processos, encerramento da árvore,
//!   ganho de privilégio e memória (M-53, M-70, M-74, M-43);
//! - `isolamento`: tetos de recurso (M-53, M-76, M-77);
//! - `ponte`: soquete local e conferência do processo do outro lado (M-50);
//! - `diversos`: espaço livre em disco, trava do armazenamento, nome da
//!   máquina e sinal de término (M-72, M-17, M-9).
//!
//! Cada assunto tem a implementação do Linux (a de sempre, sem mudança de
//! comportamento) e o **esqueleto do Windows**, que recusa tudo: toda
//! função de conferência devolve erro, nunca "ok" nem "sem restrição". O
//! esqueleto é Rust puro, sem chamada ao sistema, e por isso também é
//! compilado nos testes do Linux, que provam a recusa de cada função.
//!
//! Sistema que não seja Linux nem Windows não compila: não há ramo
//! "qualquer outro sistema" com valor permissivo.

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!(
    "o motor só compila para Linux (implementação) e Windows (esqueleto que recusa tudo)"
);

pub mod arquivos;
pub mod diversos;
pub mod isolamento;
pub mod ponte;
pub mod processos;

use serde_json::{Value, json};

/// Nome do sistema desta compilação.
#[cfg(target_os = "linux")]
pub const NOME: &str = "linux";
#[cfg(windows)]
pub const NOME: &str = "windows";

/// Frase única de recusa do esqueleto do Windows.
#[cfg(any(windows, test))]
pub(crate) fn recusa_windows(o_que: &str, requisito: &str) -> String {
    format!(
        "Windows: {o_que} ainda não existe neste sistema (esqueleto da entrega 5, {requisito}); o motor recusa"
    )
}

/// `no.estado.sistema`: o sistema e, no esqueleto, por que nada abre.
pub fn para_no_estado() -> Value {
    descrever(NOME, suportado())
}

#[cfg(target_os = "linux")]
fn suportado() -> Result<(), Vec<String>> {
    Ok(())
}

#[cfg(windows)]
fn suportado() -> Result<(), Vec<String>> {
    Err(windows::recusas())
}

fn descrever(nome: &str, s: Result<(), Vec<String>>) -> Value {
    match s {
        Ok(()) => json!({"nome": nome, "suportado": true}),
        Err(motivos) => json!({"nome": nome, "suportado": false, "motivos": motivos}),
    }
}

/// O que o esqueleto do Windows recusa, para `no.estado`.
#[cfg(any(windows, test))]
pub(crate) mod windows {
    pub fn recusas() -> Vec<String> {
        vec![
            crate::sistema::arquivos::windows::motivo(),
            crate::sistema::processos::windows::motivo(),
            crate::sistema::isolamento::windows::motivo(),
            crate::sistema::ponte::windows::motivo(),
            crate::sistema::diversos::windows::motivo(),
        ]
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn esqueleto_do_windows_se_declara_sem_suporte() {
        let v = descrever("windows", Err(windows::recusas()));
        assert_eq!(v["suportado"], false);
        assert!(!v["motivos"].as_array().unwrap().is_empty());
        assert!(
            v["motivos"]
                .as_array()
                .unwrap()
                .iter()
                .all(|m| m.as_str().unwrap().contains("recusa"))
        );
    }

    #[test]
    fn linux_se_declara_com_suporte() {
        assert_eq!(
            para_no_estado(),
            json!({"nome": "linux", "suportado": true})
        );
    }
}
