//! `nucleo-ajudante-unidades-n3 --config <ajudante.toml> --unidade <pl…>`.
//!
//! **Só imprime** (B-R2-3): escreve na saída padrão as quatro unidades que o executor de
//! `app_unidade_gerir` escreveria para a unidade (`orq-app@<u>.{service,socket}`,
//! `orq-app-parar@<u>.{path,service}`), cada uma depois de uma linha `### <nome>`, lendo o mesmo
//! `pedido.json` com os mesmos tetos e o mesmo gerador
//! ([`nucleo_ajudante::apps_n3::unidades_para_prova`]). Não grava arquivo, não recebe caminho de
//! saída e não fala com o systemd. Existe só para o roteiro de VM (`deploy/prova-vm/apps-n3.sh`,
//!  B3) provar a unidade real; não é instalado pelo drop-in nem entra no pacote.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use nucleo_ajudante::apps_n3::unidades_para_prova;
use nucleo_ajudante::config;
use nucleo_ajudante_fio::unidade_plugin_n3::eh_unidade_n3;

fn argumentos(args: &[OsString]) -> Option<(PathBuf, String)> {
    let mut cfg = None;
    let mut unidade = None;
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let v = it.next()?;
        match k.to_str()? {
            "--config" => cfg = Some(PathBuf::from(v)),
            "--unidade" => unidade = Some(v.to_str()?.to_owned()),
            _ => return None,
        }
    }
    Some((cfg?, unidade.filter(|u| eh_unidade_n3(u))?))
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some((caminho, unidade)) = argumentos(&args) else {
        eprintln!("uso: --config <ajudante.toml> --unidade <pl + 30 hex>");
        return ExitCode::from(2);
    };
    let cfg = match config::carregar(&caminho) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config recusada: {}", e.codigo());
            return ExitCode::from(2);
        }
    };
    let unidades = match unidades_para_prova(&cfg, &unidade) {
        Ok(v) => v,
        Err(f) => {
            eprintln!("unidades recusadas: {}", f.codigo());
            return ExitCode::from(1);
        }
    };
    let mut saida = std::io::stdout().lock();
    for (nome, texto) in unidades {
        if writeln!(saida, "### {nome}").is_err() || saida.write_all(texto.as_bytes()).is_err() {
            return ExitCode::from(1);
        }
    }
    if saida.flush().is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
