//! `nucleo-ajudante --config <caminho absoluto>`.
//!
//! Sem outro argumento, sem variável de ambiente: o que muda o comportamento está no
//! `ajudante.toml` (`root:root 0600`, `C3-28.3`).

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use nucleo_ajudante::config::{self, CONFIG_PADRAO};
use nucleo_ajudante::diario::{Prioridade, registrar};
use nucleo_ajudante::registro::Ambiente;
use nucleo_ajudante::servidor::Servidor;

fn caminho_da_config(args: &[OsString]) -> Option<PathBuf> {
    match args {
        [] => Some(PathBuf::from(CONFIG_PADRAO)),
        [chave, valor] if chave == "--config" => Some(PathBuf::from(valor)),
        _ => None,
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some(caminho) = caminho_da_config(&args) else {
        registrar(
            Prioridade::Aviso,
            "uso",
            &[("esperado", "--config:caminho")],
        );
        return ExitCode::from(2);
    };
    let cfg = match config::carregar(&caminho) {
        Ok(c) => c,
        Err(e) => {
            registrar(
                Prioridade::Aviso,
                "config_recusada",
                &[("codigo", e.codigo())],
            );
            return ExitCode::from(2);
        }
    };
    if config::uid_efetivo() != 0 {
        registrar(Prioridade::Aviso, "sem_root", &[("uso", "so_teste")]);
    }
    let amb = Ambiente::novo(Arc::new(cfg), caminho);
    let servidor = match Servidor::preparar(amb) {
        Ok(s) => s,
        Err(e) => {
            registrar(
                Prioridade::Aviso,
                "subida_recusada",
                &[("codigo", e.codigo())],
            );
            return ExitCode::from(1);
        }
    };
    servidor.servir();
    ExitCode::from(1)
}
