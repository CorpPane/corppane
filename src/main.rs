//! Executável `motor` (nome provisório).

use std::io::Read;
use std::process::ExitCode;
use std::sync::Arc;

use motor::agentes::{Tabela, TipoCredencial};
use motor::armazenamento::Armazenamento;
use motor::caminhos::Pastas;
use motor::mascara::Mascara;
use motor::nucleo::Motor;
use motor::politica::{Config, Politica};
use motor::processo::SemIsolamento;
use motor::segredos::Segredos;
use motor::{VERSAO_MOTOR, conexao, contrato, ponte, sessao};

const AJUDA: &str = "\
uso: motor <comando>

comandos:
  executar                         roda o motor (conecta ao servidor pareado)
  parear <endereço> <código> [--sim]
                                   pareia com um servidor (M-2); --sim troca um pareamento existente
  parear --convite <convite>|- [--sim]
                                   pareia pelo convite da tela (com -, lido da entrada padrão):
                                   fixa a chave do servidor e, se vier, a raiz TLS
  perfil criar <nome> --agente <id> [--tipo chave_api|login_no_agente]
                                   cria perfil; chave de API (padrão) vem pela entrada padrão;
                                   login_no_agente só com permitir_login_no_agente na política
  perfil login <nome>              abre no terminal o login do próprio agente, na pasta do perfil
  perfil importar <nome> --agente <id> --de <pasta>
                                   importa pasta de perfil já logado com as travas de segurança
  perfil listar                    perfis (só nome, agente, tipo e estado)
  estado                           estado local: pareamento, política, desparelhado
  ponte-mcp --sessao <s> --servidor <n>
                                   ponte local de servidor de ferramentas (usada pelo agente)
  orq-chave NOME -- comando [args...]
                                   roda o comando com o item NOME do cofre no ambiente (uso processo)
  anfitriao --sessao <s> [--teto-diario <bytes>]
                                   anfitrião destacado de um agente (uso interno do motor)
  versao                           versões do motor, do contrato e do protocolo dos agentes
  agentes                          agentes que o motor conhece (tabela de particularidades)
  ajuda                            esta mensagem
";

fn pastas() -> Result<Pastas, String> {
    Pastas::do_ambiente()
}

fn opcao(args: &[String], nome: &str) -> Option<String> {
    args.iter()
        .position(|a| a == nome)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn falhar(m: impl std::fmt::Display) -> ExitCode {
    eprintln!("motor: {m}");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("versao") | Some("--version") | Some("-V") => {
            println!("motor {VERSAO_MOTOR}");
            println!(
                "contrato {:?} (revisão {})",
                contrato::VERSOES_CONTRATO,
                contrato::REVISAO_CONTRATO
            );
            println!("acp {}", motor_acp::VERSAO_ACP);
            ExitCode::SUCCESS
        }
        Some("agentes") => {
            let p = match pastas() {
                Ok(p) => p,
                Err(e) => return falhar(e),
            };
            let (t, aviso) = Tabela::com_local(&p.agentes_local());
            if let Some(a) = aviso {
                eprintln!("motor: tabela local ignorada: {a}");
            }
            for e in &t.agentes {
                println!(
                    "{}\t{}\t{} >= {} < {}\tACP {}",
                    e.id,
                    e.nome,
                    e.executavel,
                    e.versao_minima,
                    e.versao_maxima_exclusiva,
                    e.protocolo_acp
                );
            }
            ExitCode::SUCCESS
        }
        Some("executar") => executar(),
        Some("parear") => {
            let (end, cod, fixos) = match args.iter().position(|a| a == "--convite") {
                Some(i) => {
                    let Some(valor) = args.get(i + 1) else {
                        return falhar("uso: motor parear --convite <convite>|-");
                    };
                    let texto = if valor == "-" {
                        let mut t = String::new();
                        if std::io::stdin().read_line(&mut t).is_err() {
                            return falhar("não consegui ler o convite da entrada padrão");
                        }
                        t
                    } else {
                        valor.clone()
                    };
                    match motor::convite::ler(&texto) {
                        Ok(c) => (
                            c.endereco,
                            c.codigo,
                            conexao::Fixos {
                                chave_servidor: Some(c.chave_servidor),
                                raiz_tls: c.raiz_tls,
                            },
                        ),
                        Err(e) => return falhar(e),
                    }
                }
                None => {
                    let (Some(end), Some(cod)) = (args.get(1), args.get(2)) else {
                        return falhar("uso: motor parear <endereço> <código>");
                    };
                    (end.clone(), cod.clone(), conexao::Fixos::default())
                }
            };
            let p = match pastas() {
                Ok(p) => p,
                Err(e) => return falhar(e),
            };
            let s = match Segredos::novo(&p) {
                Ok(s) => s,
                Err(e) => return falhar(e),
            };
            if let Some(atual) = s.pareamento()
                && !args.iter().any(|a| a == "--sim")
            {
                eprint!(
                    "Este nó já está pareado com {} ({}). Trocar? [s/N] ",
                    atual.servidor, atual.endereco
                );
                let mut r = String::new();
                let _ = std::io::stdin().read_line(&mut r);
                if !r.trim().eq_ignore_ascii_case("s") {
                    return falhar("pareamento mantido");
                }
            }
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            match rt.block_on(conexao::parear(&s, &end, &cod, &fixos)) {
                Ok(par) => {
                    println!("pareado com {} como nó {}", par.servidor, par.no);
                    ExitCode::SUCCESS
                }
                Err(e) => falhar(e),
            }
        }
        Some("perfil") => perfil(&args[1..]),
        Some("estado") => {
            let p = match pastas() {
                Ok(p) => p,
                Err(e) => return falhar(e),
            };
            let s = match Segredos::novo(&p) {
                Ok(s) => s,
                Err(e) => return falhar(e),
            };
            match s.pareamento() {
                Some(par) => println!(
                    "pareado: {} ({}) como nó {}",
                    par.servidor, par.endereco, par.no
                ),
                None => println!("pareado: não"),
            }
            if let Some(d) = s.desparelhado() {
                println!(
                    "DESPARELHADO: o servidor recusou a identidade deste nó ({d}). Pareie de novo."
                );
            }
            let pol = Politica::carregar(&p.politica());
            match &pol.motivo_invalida {
                None => println!("política: válida ({})", p.politica().display()),
                Some(m) => println!("política: ausente ou inválida, vale o padrão fechado: {m}"),
            }
            ExitCode::SUCCESS
        }
        Some("ponte-mcp") => {
            let (Some(s), Some(n)) = (opcao(&args, "--sessao"), opcao(&args, "--servidor")) else {
                return falhar("uso: motor ponte-mcp --sessao <s> --servidor <n>");
            };
            let p = match pastas() {
                Ok(p) => p,
                Err(e) => return falhar(e),
            };
            match ponte::rodar_cliente(&p, &s, &n) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => falhar(format!("ponte: {e}")),
            }
        }
        Some("orq-chave") => match motor::orq_chave::rodar_cliente(&args[1..]) {
            Ok(c) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
            Err(e) => {
                eprintln!("orq-chave: {e}");
                ExitCode::from(125)
            }
        },
        Some("anfitriao") => {
            let Some(s) = opcao(&args, "--sessao") else {
                return falhar("uso: motor anfitriao --sessao <s> [--teto-diario <bytes>]");
            };
            let p = match (
                opcao(&args, "--config"),
                opcao(&args, "--dados"),
                opcao(&args, "--execucao"),
            ) {
                (Some(c), Some(d), Some(e)) => Pastas {
                    config: std::path::PathBuf::from(c),
                    dados: std::path::PathBuf::from(d),
                    execucao: std::path::PathBuf::from(e),
                },
                _ => match pastas() {
                    Ok(p) => p,
                    Err(e) => return falhar(e),
                },
            };
            let teto = opcao(&args, "--teto-diario")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(motor::padroes::TETO_DIARIO_ANFITRIAO_BYTES);
            let prazo_orfao = opcao(&args, "--prazo-orfao-s")
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|n| n.is_finite() && *n > 0.0)
                .map(std::time::Duration::from_secs_f64)
                .unwrap_or(motor::padroes::PRAZO_ORFAO_ANFITRIAO);
            match motor::anfitriao::rodar_anfitriao(p, s, teto, prazo_orfao) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => falhar(format!("anfitriao: {e}")),
            }
        }
        None | Some("ajuda") | Some("--help") | Some("-h") => {
            print!("{AJUDA}");
            ExitCode::SUCCESS
        }
        Some(outro) => {
            eprintln!("motor: comando desconhecido: {outro}");
            eprint!("{AJUDA}");
            ExitCode::from(2)
        }
    }
}

fn perfil(args: &[String]) -> ExitCode {
    let p = match pastas() {
        Ok(p) => p,
        Err(e) => return falhar(e),
    };
    let s = match Segredos::novo(&p) {
        Ok(s) => s,
        Err(e) => return falhar(e),
    };
    match args.first().map(String::as_str) {
        Some("criar") => {
            let (Some(nome), Some(agente)) = (args.get(1), opcao(args, "--agente")) else {
                return falhar(
                    "uso: motor perfil criar <nome> --agente <id> [--tipo chave_api|login_no_agente] (chave pela entrada padrão)",
                );
            };
            let (t, _) = Tabela::com_local(&p.agentes_local());
            if !t.conhece(&agente) {
                return falhar(format!("agente desconhecido: {agente}"));
            }
            // M-40: o tipo padrão é chave de API.
            match opcao(args, "--tipo").as_deref() {
                None | Some("chave_api") => {}
                Some("login_no_agente") => {
                    let e = t
                        .agentes
                        .iter()
                        .find(|e| e.id == agente)
                        .expect("conhecido");
                    if !e.aceita(TipoCredencial::LoginNoAgente) {
                        return falhar(format!(
                            "o agente {agente} não aceita login no próprio agente (tabela de agentes)"
                        ));
                    }
                    if !Politica::carregar(&p.politica())
                        .regras
                        .permitir_login_no_agente
                    {
                        return falhar(
                            "login no próprio agente: a política local não libera (permitir_login_no_agente = false)",
                        );
                    }
                    // Sem chave nenhuma: o login é feito pela pessoa no
                    // agente, com `motor perfil login <nome>`.
                    return match s.criar_perfil(nome, &agente, TipoCredencial::LoginNoAgente, None)
                    {
                        Ok(()) => {
                            println!(
                                "perfil {nome} criado; entre pelo agente com: motor perfil login {nome}"
                            );
                            ExitCode::SUCCESS
                        }
                        Err(e) => falhar(e),
                    };
                }
                Some(outro) => return falhar(format!("tipo de perfil desconhecido: {outro}")),
            }
            // M-43: a chave nunca vai pela linha de comando.
            let mut chave = String::new();
            if std::io::stdin().read_to_string(&mut chave).is_err() || chave.trim().is_empty() {
                return falhar("a chave de API vem pela entrada padrão");
            }
            match s.criar_perfil(nome, &agente, TipoCredencial::ChaveApi, Some(&chave)) {
                Ok(()) => {
                    println!("perfil {nome} criado");
                    ExitCode::SUCCESS
                }
                Err(e) => falhar(e),
            }
        }
        Some("listar") => {
            println!("{}", s.perfis_para_no_estado());
            ExitCode::SUCCESS
        }
        Some("login") => {
            // Nona entrega (P-26 (a)): o fluxo de login do agente oficial, no
            // terminal desta pessoa, apontado para a pasta do perfil. Só por
            // aqui: não é comando do contrato (ver src/login.rs).
            let Some(nome) = args.get(1) else {
                return falhar("uso: motor perfil login <nome>");
            };
            let Some(perfil) = s.perfil(nome) else {
                return falhar(format!("perfil não encontrado: {nome}"));
            };
            if perfil.tipo != TipoCredencial::LoginNoAgente {
                return falhar(format!("o perfil {nome} não é de login no próprio agente"));
            }
            if !Politica::carregar(&p.politica())
                .regras
                .permitir_login_no_agente
            {
                return falhar(
                    "login no próprio agente: a política local não libera (permitir_login_no_agente = false)",
                );
            }
            let (t, _) = Tabela::com_local(&p.agentes_local());
            let Some(e) = t.entrada_para_instalada(&perfil.agente) else {
                return falhar(format!("agente desconhecido: {}", perfil.agente));
            };
            let pasta_login = (!e.credenciais.pastas_novas.is_empty())
                .then(|| p.pastas_da_sessao(&format!("login-{}", uuid::Uuid::new_v4())));
            if pasta_login.is_some()
                && let Err(x) = motor::caminhos::criar_pasta_privada(&p.execucao)
                    .and_then(|_| motor::processo::garantir_pasta_privada(&p.execucao.join("a")))
            {
                return falhar(format!("a pasta isolada do login não ficou pronta: {x}"));
            }
            if let Err(e) = s.conferir_permissoes_raiz_perfil(nome) {
                return falhar(format!("{} ({})", e.mensagem, e.codigo));
            }
            let mut c = match motor::login::preparar(
                e,
                &s.pasta_config_do_perfil(nome),
                pasta_login.as_deref(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    if let Some(pl) = &pasta_login {
                        motor::processo::limpar_pastas_da_sessao(pl);
                    }
                    return falhar(e);
                }
            };
            eprintln!(
                "motor: abrindo o login do próprio agente ({}) para o perfil {nome}; o motor não vê o que passa aqui",
                e.nome
            );
            let saida = c.status();
            if let Some(pl) = &pasta_login {
                motor::processo::limpar_pastas_da_sessao(pl);
            }
            match saida {
                Ok(st) if st.success() => ExitCode::SUCCESS,
                Ok(st) => falhar(format!("o login do agente terminou com {st}")),
                Err(e) => falhar(format!("o login do agente não subiu: {e}")),
            }
        }
        Some("importar") => {
            // C10-17.6: importação local sem servidor, com as mesmas conferências de C10-17.4.
            let (Some(nome), Some(de), Some(agente)) =
                (args.get(1), opcao(args, "--de"), opcao(args, "--agente"))
            else {
                return falhar("uso: motor perfil importar <nome> --agente <id> --de <pasta>");
            };
            let (t, _) = Tabela::com_local(&p.agentes_local());
            let Some(entrada) = t.entrada_para_instalada(&agente) else {
                return falhar(format!("agente desconhecido: {agente}"));
            };
            if !entrada.aceita(TipoCredencial::LoginNoAgente) {
                return falhar(format!(
                    "o agente {agente} não aceita perfil de login no próprio agente"
                ));
            }
            let cfg = Config::carregar(&p.config_local());
            match motor::importar::importar_pasta(
                &s,
                &p,
                None,
                &cfg,
                nome,
                &agente,
                std::path::Path::new(&de),
                false,
            ) {
                Ok(res) => {
                    println!(
                        "perfil {nome} importado ({} arquivos, {} bytes)",
                        res.arquivos, res.bytes
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => falhar(format!("{} ({})", e.mensagem, e.codigo)),
            }
        }
        _ => falhar("uso: motor perfil criar|listar|login|importar"),
    }
}

fn executar() -> ExitCode {
    let p = match pastas() {
        Ok(p) => p,
        Err(e) => return falhar(e),
    };
    let mascara = Arc::new(Mascara::nova());
    let cfg = Config::carregar(&p.config_local());
    if let Some(a) = &cfg.aviso {
        eprintln!("motor: configuração local ignorada, valem os padrões: {a}");
    }
    let pol = Politica::carregar(&p.politica());
    if let Some(m) = &pol.motivo_invalida {
        eprintln!("motor: sem política válida, vale o padrão fechado (nenhuma sessão abre): {m}");
    }
    let (tabela, aviso) = Tabela::com_local(&p.agentes_local());
    if let Some(a) = aviso {
        eprintln!("motor: tabela de agentes local ignorada: {a}");
    }
    let segredos = match Segredos::novo(&p) {
        Ok(s) => s,
        Err(e) => return falhar(e),
    };
    let chave_resumo = match segredos.chave_resumo() {
        Ok(c) => c,
        Err(e) => return falhar(e),
    };
    if let Err(e) = segredos.par_do_no() {
        return falhar(e);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let codigo = rt.block_on(async move {
        let arm = match Armazenamento::abrir(&p, mascara.clone(), cfg.clone()) {
            Ok(a) => a,
            Err(e) => return falhar(e),
        };
        let _ = arm.arrumar_comandos();
        let iso = Box::new(SemIsolamento::conferir());
        let m = Motor::novo(p, arm, mascara, cfg, tabela, segredos, chave_resumo, iso);
        sessao::restaurar(&m).await;
        m.gravar_estado_vivo();
        let t_con = tokio::spawn(conexao::manter(m.clone()));
        let t_dis = tokio::spawn(m.clone().vigiar_disco());
        let t_lot = tokio::spawn(m.clone().fechar_lotes());
        let m_est = m.clone();
        let t_est = tokio::spawn(async move {
            let mut pulso = tokio::time::interval(motor::padroes::SINAL_DE_VIDA);
            pulso.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            pulso.tick().await;
            while !m_est.saindo() {
                pulso.tick().await;
                if m_est.saindo() {
                    break;
                }
                m_est.gravar_estado_vivo();
            }
        });
        {
            use motor::sistema::diversos::{Atual, Diversos};
            Atual::esperar_termino().await;
        }
        let t0_saida = std::time::Instant::now();
        // Antes de qualquer tarefa acabar: conexão que cai agora não é agente morto.
        m.sair();
        t_con.abort();
        t_dis.abort();
        t_lot.abort();
        t_est.abort();
        // Fecha o último lote (sem podar), lê as sessões e solta o `Database` do redb
        // antes de limpar processos e pastas: mesmo que a saída seja cortada depois,
        // o arquivo já está fechado limpo em disco.
        let saida = m.arm.encerrar();
        if let Some(e) = &saida.erro_lote {
            eprintln!("motor: falha ao fechar o último lote: {e}");
        }
        if let Some(e) = &saida.erro_fechar {
            eprintln!("motor: falha ao fechar o armazenamento: {e}");
        }
        let t_limp = std::time::Instant::now();
        let tratadas = Motor::encerrar_sessoes_diretas(&m.pastas, &saida.sessoes);
        let limpar_ms = t_limp.elapsed().as_millis();
        eprintln!(
            "motor: saída limpa em {}ms (lote={}ms, sessoes={}ms, fechar_db={}ms, limpar={}ms; sessoes={}, tratadas={})",
            t0_saida.elapsed().as_millis(),
            saida.lote_ms,
            saida.sessoes_ms,
            saida.fechar_db_ms,
            limpar_ms,
            saida.sessoes.len(),
            tratadas
        );
        ExitCode::SUCCESS
    });
    rt.shutdown_timeout(std::time::Duration::from_secs(2));
    codigo
}
