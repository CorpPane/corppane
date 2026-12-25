//! `servico`: o servidor do contrato do motor (Caderno 1).
//!
//! - `servico executar --config <arquivo>`: sobe o servidor.
//! - `servico conferir --config <arquivo>`: só confere a configuração, sem
//!   abrir nada na rede (P-36).
//! - `servico token`: gera um token de 256 bits. O token sai uma vez na
//!   saída padrão; a linha `resumo = ...` é o que vai à configuração (S-5).
//! - `servico executar --config <arquivo> --pasta-ativos <dir>`: modo de
//!   desenvolvimento que serve os ativos web da pasta (C-4, C-7).
//! - `servico operar <grupo> <ação> ...`: operador local sem tela, pelo servidor rodando e o
//!   soquete `<pasta_dados>/operador.sock`; `servico agentes importar...` é apelido de
//!   `servico operar conta importar ...`.
//! - `servico conta definir ...`: cria ou atualiza conta local de navegador
//!   com senha pela entrada padrão ou arquivo `0600` (C-10).

use std::process::ExitCode;

const USO: &str = "uso:
  servico executar --config <arquivo.toml> [--pasta-ativos <dir>]
  servico conta definir --config <arquivo.toml> --pessoa <id> --nome <nome> --papel <papel> [--email <email>] (--senha-stdin | --senha-arquivo <arquivo 0600>)
  servico chaves importar --config <arquivo.toml> --escopo <pessoal|time|restrito|app> [--pessoa <id> | --app <slug>] [--cofre <id>] (--arquivo <0600> | --stdin | --stdin-nulo | --leitor-comando <bin>) [--ensaio]
  servico agenda importar (--config <arquivo.toml> | --destino <pasta>) [--origem <manifesto.json|banco.db|pasta>] [--db <banco.db>] [--crontab <arquivo>] [--rotinas-dir <dir>] [--lotes <lotes.json>] [--lote <0..3>] [--pessoa <id>] [--area <area_id>] [--mapear-pessoa <origem>=<pessoa>]... [--ensaiar] [--json]
  servico operar <hospedagem configurar|publicado criar|rotina pausar|rotina ligar|rotina webhook|app publicar|conta importar|conta adotar|conta pausar|conta ligar|conta remover|perfil remover|scripts aprovar|scripts chaves|lote virar|provedor provar|conversa arquivar|legado sincronizar|consumo importar> (--config <arquivo.toml> | --soquete <caminho>) --pessoa <id> [campos] [--ensaiar] [--json]
  servico agentes importar (--config <arquivo.toml> | --soquete <caminho>) --pessoa <id> --provedor <claude|antigravity> --no <no_id> --caminho <pasta> --apelido <apelido> --escopo <pessoal|time> [--risco-aceito] [--ensaiar] [--json]
  servico importar-redb --config <arquivo.toml>
  servico migrar-legado --origem <orquestrador.db> --destino <pasta> [--copiar-midia <dir>] [--mapear-pessoa <casca>=<email>]...
  servico conferir --config <arquivo.toml>
  servico token";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        // P-36: confere a configuração sem escutar na rede.
        Some("conferir") => {
            let Some(caminho) = args
                .iter()
                .position(|a| a == "--config")
                .and_then(|i| args.get(i + 1))
            else {
                eprintln!("{USO}");
                return ExitCode::from(2);
            };
            match servico::config::Config::ler(std::path::Path::new(caminho)) {
                Ok(c) => {
                    for a in c.gasto.avisos() {
                        eprintln!("servico: {a}");
                    }
                    println!("{}", c.gasto.resumo());
                    println!("configuração válida");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("servico: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("executar") => {
            let Some(caminho) = args
                .iter()
                .position(|a| a == "--config")
                .and_then(|i| args.get(i + 1))
            else {
                eprintln!("{USO}");
                return ExitCode::from(2);
            };
            let mut cfg = match servico::config::Config::ler(std::path::Path::new(caminho)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("servico: {e}");
                    return ExitCode::from(2);
                }
            };
            for a in cfg.gasto.avisos() {
                eprintln!("servico: {a}");
            }
            if let Some(i) = args.iter().position(|a| a == "--pasta-ativos") {
                let Some(p) = args.get(i + 1) else {
                    eprintln!("{USO}");
                    return ExitCode::from(2);
                };
                cfg.pasta_ativos = Some(std::path::PathBuf::from(p));
            }
            // Cliente único do navegador (R1): o segredo do daemon vive só na memória deste
            // processo. Não-"dumpable", o mesmo uid (agente, shell do terminal) não lê
            // /proc/<pid>/{mem,environ,fd} nem faz ptrace nele. Antes do runtime: vale para
            // todas as threads. Falhou, não sobe (falha fechada).
            if cfg.navegador.cliente_unico {
                #[cfg(target_os = "linux")]
                let feito = rustix::process::set_dumpable_behavior(
                    rustix::process::DumpableBehavior::NotDumpable,
                )
                .map_err(|e| e.to_string());
                #[cfg(not(target_os = "linux"))]
                let feito: Result<(), String> = Err("só existe no Linux".to_owned());
                if let Err(e) = feito {
                    eprintln!(
                        "servico: PR_SET_DUMPABLE 0 falhou ({e}); recuso subir com navegador.cliente_unico"
                    );
                    return ExitCode::FAILURE;
                }
            }
            // Ativação por soquete do systemd (religada sem porta fechada): lida aqui, com o
            // processo ainda numa thread só, porque tira `LISTEN_*` do ambiente.
            let herdados = servico::soquete_herdado::Herdados::do_ambiente();
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("servico: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(servico::executar_herdando(cfg, herdados)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("servico: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("conta") if args.get(1).map(String::as_str) == Some("definir") => {
            match servico::sessao_web::cli_definir(&args[2..]) {
                Ok(m) => {
                    println!("{m}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("servico: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("chaves") if args.get(1).map(String::as_str) == Some("importar") => {
            match servico::chaves_importar::cli_importar(&args[2..]) {
                Ok(json_resumo) => {
                    println!("{json_resumo}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("servico: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("agenda") if args.get(1).map(String::as_str) == Some("importar") => {
            match servico::c6_importar::cli_agenda_importar(&args[2..]) {
                Ok(json_resumo) => {
                    println!("{json_resumo}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("servico: {e}");
                    ExitCode::from(2)
                }
            }
        }
        // : operador local sem tela (pelo servidor rodando, soquete local).
        Some("operar") => saida_operar(servico::operador_local::cli_operar(&args[1..])),
        Some("agentes") if args.get(1).map(String::as_str) == Some("importar") => {
            saida_operar(servico::operador_local::cli_agentes_importar(&args[2..]))
        }
        Some("backup") => match servico::backup_r2_exec::cli_backup(&args[1..]) {
            Ok(m) => {
                println!("{m}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("servico backup: {e}");
                ExitCode::FAILURE
            }
        },
        Some("importar-redb") => match servico::importar_redb::cli_importar_redb(&args[1..]) {
            Ok(json_resumo) => {
                println!("{json_resumo}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("servico: {e}");
                ExitCode::from(2)
            }
        },
        Some("migrar-legado") => match servico::nucleo_migracao::cli_migrar_legado(&args[1..]) {
            Ok(json_resumo) => {
                println!("{json_resumo}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("servico: {e}");
                ExitCode::from(2)
            }
        },
        Some("token") => match servico::autenticacao::gerar_token() {
            Ok((t, r)) => {
                println!("token = {t}");
                println!("resumo = \"{r}\"");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("servico: {e}");
                ExitCode::FAILURE
            }
        },
        Some("pdf-raster-worker") => servico::arquivos_pdf::pdf_worker_main(&args[1..]),
        Some("img-mini-worker") => servico::arquivos_mini::mini_worker_main(&args[1..]),
        Some("git-leitor-worker") => servico::arquivos::git_worker_main(&args[1..]),
        // Executor confinado do shell rápido (Landlock, sem ambiente do servico).
        Some(nucleo_shell_rapido::SUBCOMANDO_WORKER) => {
            nucleo_shell_rapido::worker_main(&args[1..])
        }
        _ => {
            eprintln!("{USO}");
            ExitCode::from(2)
        }
    }
}

/// Saída do operador local: o texto na saída padrão; 0 se deu certo, 1 se o servidor recusou,
/// 2 se o comando nem chegou a ele.
fn saida_operar(r: Result<(String, bool), String>) -> ExitCode {
    match r {
        Ok((saida, ok)) => {
            println!("{saida}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("servico: {e}");
            ExitCode::from(2)
        }
    }
}
