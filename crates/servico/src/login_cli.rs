//! Leo: aviso de login de CLI pendente nos nós (GitHub e Cloudflare Wrangler).
//!
//! O motor confere o login das CLIs como o usuário que roda os agentes e põe o resultado no
//! bloco `logins_cli` do `no.estado` (inclusive no sinal de vida de 30 s; ver `src/login_cli.rs`
//! do motor). Aqui, de minuto em minuto, o servidor lê esse bloco no retrato guardado de cada nó
//! ativo e:
//!
//! - CLI `pendente`: põe no sino do dono do nó e dos administradores um aviso "login do GitHub
//!   pendente no nó X" (ou "Cloudflare (wrangler)", "token sem escopo repo", "git sem credencial"),
//!   com o botão para Config › Agentes. Um aviso por episódio: a chave é `<motivo>:<desde>`, e
//!   enquanto houver um não lido do mesmo motivo nada nasce de novo (o nó que reinicia muda o
//!   `desde`, não o motivo). Motivo que muda troca o aviso (o antigo é marcado lido).
//! - CLI `ok` ou `nao_instalada`: o aviso não lido daquele nó e CLI some (marcado lido).
//! - `indeterminado` (rede fora, prazo) e nó sem o bloco (motor antigo): nada muda.
//!
//! Nenhum token passa por aqui: o retrato só traz estado, motivo, conta pública e hora.
//!
//! Desliga com `ORQ_LOGINS_CLI=0` (ou `nao`, `desligado`).
//!
//! **Entrar com o token do cofre** (`POST /api/v1/nos/{no}/logins-cli/github` e
//! `POST /api/v1/nos/{no}/logins-cli/wrangler`, dono do nó ou administrador, `{ item }`): o
//! servidor abre o item do cofre para a pessoa que clicou (dono de item pessoal `api`/`env` ou
//! admin em `time`/`restrito` usa mesmo em `intermediado`; terceiros exigem `uso = processo`;
//! auditado sem valor em `login_cli`), guarda o valor num bilhete de uso único em memória (2 min,
//! preso ao nó e à CLI) e manda `cli.login { cli, bilhete }`. O nó puxa o valor por
//! `credencial_cli.obter` (o mesmo canal autenticado da credencial de conta), valida/configura a
//! CLI (`gh auth login --with-token` + `gh auth setup-git`, ou `wrangler whoami` + gravação `0600`
//! para `CLOUDFLARE_API_TOKEN` nas sessões) e responde o estado novo. O token nunca passa por chat,
//! corpo/resposta da rota, comando ao nó, registro M-17, argumento de linha de comando, log,
//! auditoria ou evento.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::agentes_contas::{emitir_aviso_dedup, encaminhar_no, listar_admins_ativos};
use crate::api::ErroApi;
use crate::banco::{self, NOS};
use crate::canal::No;
use crate::comandos::Resultado;
use crate::projecao;
use crate::seguranca::Identidade;
use crate::{Publico, Srv, util};

/// `origem_tipo` dos avisos.
pub const ORIGEM_TIPO: &str = "sistema";
/// Prefixo do `origem_id`: `login-cli:<no>:<cli>`.
pub const PREFIXO_ORIGEM: &str = "login-cli:";
/// Para onde o botão do aviso leva (os blocos de CLI ficam em Config › Agentes).
pub const ROTA_DESTINO: &str = "/config/agentes";

/// Rota interna do aviso já destacando a CLI pendente em Config › Agentes.
pub fn rota_destino_cli(cli: &str) -> String {
    match cli {
        "github" => "/config/agentes?cli=github".to_owned(),
        "wrangler" => "/config/agentes?cli=wrangler".to_owned(),
        _ => ROTA_DESTINO.to_owned(),
    }
}
/// Janela do dedupe do `emitir_aviso_dedup`: longa, o episódio é que manda.
const JANELA_DEDUP_S: i64 = 30 * 86_400;
/// Primeira rodada depois da partida (os nós voltam e mandam o retrato).
const PRIMEIRA_RODADA: Duration = Duration::from_secs(90);
/// Intervalo entre rodadas.
const INTERVALO: Duration = Duration::from_secs(60);

/// Estado de uma CLI num nó, lido do retrato.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EstadoCli {
    Ok,
    Pendente {
        motivo: String,
        desde: u64,
        conta: Option<String>,
    },
    /// Indeterminado ou desconhecido: não mexe em aviso.
    Nada,
}

/// Lê `logins_cli.clis` do retrato do nó: `(cli, estado)`. Sem o bloco, lista vazia.
pub fn ler_retrato(retrato: &Value) -> Vec<(String, EstadoCli)> {
    let Some(clis) = retrato
        .get("logins_cli")
        .and_then(|b| b.get("clis"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    clis.iter()
        .filter_map(|c| {
            let cli = c["cli"].as_str().filter(|s| nome_valido(s))?.to_owned();
            let estado = match c["estado"].as_str().unwrap_or_default() {
                "ok" | "nao_instalada" => EstadoCli::Ok,
                "pendente" => {
                    let motivo = c["motivo"].as_str().filter(|s| nome_valido(s))?.to_owned();
                    EstadoCli::Pendente {
                        motivo,
                        desde: c["desde"].as_u64().unwrap_or(0),
                        conta: c["conta"]
                            .as_str()
                            .filter(|s| conta_valida(s))
                            .map(|s| s.trim().to_owned()),
                    }
                }
                _ => EstadoCli::Nada,
            };
            Some((cli, estado))
        })
        .collect()
}

fn nome_valido(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Conta pública ou e-mail da CLI exibida na tela: apenas ASCII simples (sem HTML nem controle).
fn conta_valida(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 80
        && t.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '@' | ' '))
}

/// `origem_id` do aviso de um nó e CLI.
pub fn origem_id(no: &str, cli: &str) -> String {
    format!("{PREFIXO_ORIGEM}{no}:{cli}")
}

/// Chave do episódio: `<motivo>:<desde>`.
pub fn chave_episodio(motivo: &str, desde: u64) -> String {
    format!("{motivo}:{desde}")
}

/// Nome da CLI para a pessoa.
fn nome_cli(cli: &str) -> &str {
    match cli {
        "github" => "GitHub",
        "wrangler" => "Cloudflare (wrangler)",
        outro => outro,
    }
}

/// Título e detalhe do aviso.
pub fn texto_aviso(
    cli: &str,
    motivo: &str,
    nome_no: &str,
    conta: Option<&str>,
) -> (String, String) {
    let n = nome_cli(cli);
    let como = conta.map(|c| format!(" como {c}")).unwrap_or_default();
    match (cli, motivo) {
        ("github", "sem_escopo_repo") => (
            format!("Token do GitHub sem escopo repo no nó {nome_no}"),
            format!(
                "O gh de {nome_no} está logado{como}, mas o token não tem o escopo repo: clone e push de repositório privado falham. Refaça o login com o escopo repo em Config › Agentes."
            ),
        ),
        ("github", "git_sem_credencial") => (
            format!("Git sem credencial do GitHub no nó {nome_no}"),
            format!(
                "O gh de {nome_no} está logado{como}, mas o git não usa esse login (falta o credential helper): push e clone por https pedem usuário e falham. Resolva em Config › Agentes (roda gh auth setup-git como o usuário dos agentes)."
            ),
        ),
        ("github", "sem_login") => (
            format!("Login do GitHub pendente no nó {nome_no}"),
            format!(
                "Os agentes de {nome_no} não têm login no GitHub: clone, fetch e push falham até conectar. Resolva em Config › Agentes pelo assistente do cofre."
            ),
        ),
        ("wrangler", _) => (
            format!("Login da Cloudflare (wrangler) pendente no nó {nome_no}"),
            format!(
                "Os agentes de {nome_no} não têm CLOUDFLARE_API_TOKEN válido: deploys de Workers, Pages e D1 falham até conectar. Resolva em Config › Agentes pelo assistente do cofre."
            ),
        ),
        _ => (
            format!("Login do {n} pendente no nó {nome_no}"),
            format!(
                "Os agentes de {nome_no} não têm login no {n}: o que depende dele para até alguém entrar. Resolva em Config › Agentes."
            ),
        ),
    }
}

/// O que fazer com os avisos de um nó e CLI, dado o estado e os avisos não lidos de lá.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plano {
    /// Avisos (id, destinatário) a marcar lidos.
    pub retirar: Vec<(String, String)>,
    /// Emitir aviso novo do episódio (para quem ainda não tem).
    pub emitir: bool,
}

/// Decide, sem banco, o que muda. `abertos`: (id, destinatário, chave_dedupe) dos não lidos.
pub fn planejar(estado: &EstadoCli, abertos: &[(String, String, String)]) -> Plano {
    match estado {
        EstadoCli::Nada => Plano {
            retirar: Vec::new(),
            emitir: false,
        },
        EstadoCli::Ok => Plano {
            retirar: abertos
                .iter()
                .map(|(id, d, _)| (id.clone(), d.clone()))
                .collect(),
            emitir: false,
        },
        EstadoCli::Pendente { motivo, .. } => {
            let mesmo = |c: &str| c.split_once(':').map(|(m, _)| m) == Some(motivo.as_str());
            Plano {
                retirar: abertos
                    .iter()
                    .filter(|(_, _, c)| !mesmo(c))
                    .map(|(id, d, _)| (id.clone(), d.clone()))
                    .collect(),
                emitir: true,
            }
        }
    }
}

/// Liga o laço de fundo. `None` quando desligado por ambiente.
pub fn iniciar(srv: Arc<Srv>, mut parar: watch::Receiver<bool>) -> Option<JoinHandle<()>> {
    let desligado = std::env::var("ORQ_LOGINS_CLI")
        .map(|v| matches!(v.trim(), "0" | "nao" | "não" | "desligado"))
        .unwrap_or(false);
    if desligado {
        util::registrar("logins de CLI: desligado");
        return None;
    }
    Some(tokio::spawn(async move {
        let mut espera = PRIMEIRA_RODADA;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(espera) => {}
                _ = parar.changed() => break,
            }
            if *parar.borrow() || srv.desligando.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            rodada(&srv).await;
            espera = INTERVALO;
        }
    }))
}

/// Uma passada por todos os nós ativos.
pub async fn rodada(srv: &Arc<Srv>) {
    let nos: Vec<(String, No)> = match srv.banco.listar(NOS) {
        Ok(n) => n,
        Err(e) => {
            util::registrar(&format!("logins de CLI: nós ilegíveis ({e})"));
            return;
        }
    };
    let mut admins: Option<Vec<String>> = None;
    for (_, n) in nos {
        reconciliar_no(srv, &n, &mut admins).await;
    }
}

/// Reconcilia os avisos de CLI de um único nó (chamado na rodada periódica e logo após login/conferir).
async fn reconciliar_no(srv: &Arc<Srv>, n: &No, admins: &mut Option<Vec<String>>) {
    if n.estado != "ativo" {
        return;
    }
    let Some(retrato) = n.ultimo_no_estado.as_ref() else {
        return;
    };
    let clis = ler_retrato(retrato);
    if clis.is_empty() {
        return;
    }
    let pool = srv.banco.pool_nucleo();
    let nome_no = n
        .nome
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| n.maquina.clone());
    for (cli, estado) in clis {
        let origem = origem_id(&n.no, &cli);
        let abertos: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT id, destinatario, chave_dedupe FROM avisos_central \
             WHERE origem_tipo = ?1 AND origem_id = ?2 AND lido_em IS NULL \
             ORDER BY criado_em ASC LIMIT 200",
        )
        .bind(ORIGEM_TIPO)
        .bind(&origem)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        let plano = planejar(&estado, &abertos);
        retirar(srv, &plano.retirar).await;
        let EstadoCli::Pendente {
            motivo,
            desde,
            conta,
        } = &estado
        else {
            continue;
        };
        if !plano.emitir {
            continue;
        }
        // Quem já tem aviso não lido do mesmo motivo (o que não foi retirado) não recebe outro.
        let retirados: HashSet<&str> = plano.retirar.iter().map(|(id, _)| id.as_str()).collect();
        let com_aberto: HashSet<&str> = abertos
            .iter()
            .filter(|(id, _, _)| !retirados.contains(id.as_str()))
            .map(|(_, d, _)| d.as_str())
            .collect();
        if admins.is_none() {
            *admins = Some(listar_admins_ativos(pool).await);
        }
        let mut dests: Vec<String> = vec![n.dono.clone()];
        for a in admins.iter().flatten() {
            if !dests.contains(a) {
                dests.push(a.clone());
            }
        }
        let chave = chave_episodio(motivo, *desde);
        // Episódio já avisado a esta pessoa (lido ou não): não volta nem conta ocorrência.
        let ja_avisados: Vec<String> = sqlx::query_scalar(
            "SELECT destinatario FROM avisos_central \
             WHERE origem_tipo = ?1 AND origem_id = ?2 AND chave_dedupe = ?3",
        )
        .bind(ORIGEM_TIPO)
        .bind(&origem)
        .bind(&chave)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        let (titulo, detalhe) = texto_aviso(&cli, motivo, &nome_no, conta.as_deref());
        let rota = rota_destino_cli(&cli);
        for d in dests
            .iter()
            .filter(|d| !com_aberto.contains(d.as_str()) && !ja_avisados.contains(d))
        {
            emitir_aviso_cli(srv, d, &origem, &chave, &titulo, &detalhe, &rota).await;
        }
    }
}

/// Emite o aviso pelo pipeline C6 (sino, contadores, `eventos_outbox` -> push neutro no celular e
/// tempo real via `por_ti.aviso` + `aviso.criado`), filtrando contas ativas com acesso completo.
async fn emitir_aviso_cli(
    srv: &Srv,
    destinatario: &str,
    origem: &str,
    chave: &str,
    titulo: &str,
    detalhe: &str,
    rota_destino: &str,
) {
    let pool = srv.banco.pool_nucleo();
    let acesso_ok: Option<String> = sqlx::query_scalar(
        "SELECT pessoa FROM auth_contas WHERE pessoa = ?1 AND estado = 'ativa' AND escopo_acesso = 'completo'",
    )
    .bind(destinatario)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    if acesso_ok.is_none() {
        return;
    }
    if let Some(nucleo) = srv.nucleo() {
        use nucleo_agenda::c6::avisos::GravidadeAviso;
        use nucleo_agenda::c6::redacao::RedatorSegredos;
        use nucleo_agenda::c6::repositorio::{NovoAvisoC6, ResultadoEmissaoAvisoC6};
        let req = NovoAvisoC6 {
            destinatario: destinatario.to_owned(),
            area_id: None,
            origem_tipo: ORIGEM_TIPO.to_owned(),
            origem_id: origem.chars().take(128).collect(),
            categoria_push: "aviso".to_owned(),
            gravidade: GravidadeAviso::Atencao,
            chave_dedupe: chave.chars().take(128).collect(),
            titulo: titulo.chars().take(140).collect(),
            detalhe: detalhe.chars().take(300).collect(),
            rota_destino: Some(rota_destino.to_owned()),
            silencioso: false,
            origem_taxa: None,
            agora_s: util::agora_unix(),
        };
        match nucleo.c6.emitir_aviso(&req, &RedatorSegredos::novo()).await {
            Ok(ResultadoEmissaoAvisoC6::Aceito {
                aviso,
                deduplicado,
                contadores,
                ..
            }) => {
                crate::i2_manutencao::cutucar_dreno(srv);
                srv.avisar(
                    "por_ti.aviso",
                    json!({
                        "tipo": if deduplicado { "atualizado" } else { "novo" },
                        "aviso_id": aviso.id,
                        "ref": aviso.ref_push,
                        "gravidade": aviso.gravidade.as_str(),
                        "nao_lidos_total": contadores.nao_lidos_total,
                    }),
                    Publico::Pessoa(destinatario.to_owned()),
                );
                srv.avisar(
                    "aviso.criado",
                    json!({
                        "id": aviso.id,
                        "origem_tipo": ORIGEM_TIPO,
                        "origem_id": origem,
                        "gravidade": "atencao",
                        "titulo": aviso.titulo,
                        "rota_destino": aviso.rota_destino,
                    }),
                    Publico::Pessoa(destinatario.to_owned()),
                );
                return;
            }
            Ok(ResultadoEmissaoAvisoC6::Limitado { .. }) => return,
            Err(e) => {
                util::registrar(&format!(
                    "logins de CLI: aviso C6 não gravado ({}); caindo no fallback",
                    e.codigo
                ));
            }
        }
    }
    emitir_aviso_dedup(
        srv,
        destinatario,
        ORIGEM_TIPO,
        origem,
        chave,
        "atencao",
        titulo,
        detalhe,
        rota_destino,
        JANELA_DEDUP_S,
    )
    .await;
}

async fn retirar(srv: &Srv, avisos: &[(String, String)]) {
    if avisos.is_empty() {
        return;
    }
    let Some(nucleo) = srv.nucleo.get() else {
        return;
    };
    let agora = util::agora_unix();
    let mut retirou_algum = false;
    for (id, dest) in avisos {
        match nucleo.c6.marcar_aviso_lido(dest, id, agora).await {
            Ok(_) => {
                retirou_algum = true;
                srv.avisar(
                    "por_ti.aviso",
                    json!({ "tipo": "lido", "aviso_id": id }),
                    Publico::Pessoa(dest.clone()),
                );
            }
            Err(e) => {
                util::registrar(&format!(
                    "logins de CLI: aviso {id} não retirado ({})",
                    e.codigo
                ));
            }
        }
    }
    if retirou_algum {
        crate::i2_manutencao::cutucar_dreno(srv);
    }
}

// ---------------------------------------------------------------------------
// Entrar com o token do cofre
// ---------------------------------------------------------------------------

/// Rota do passo GitHub (Config › Agentes e primeiros passos).
pub const ROTA_ENTRAR_GITHUB: &str = "/api/v1/nos/{no}/logins-cli/github";
/// Rota do passo Cloudflare Wrangler (Config › Agentes).
pub const ROTA_ENTRAR_WRANGLER: &str = "/api/v1/nos/{no}/logins-cli/wrangler";
/// Rota de conferência imediata de todas as CLIs monitoradas no nó.
pub const ROTA_CONFERIR: &str = "/api/v1/nos/{no}/logins-cli/conferir";
/// Rotas `/api/v1` deste módulo (entram em `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("POST", "/api/v1/nos/{no}/logins-cli/github"),
    ("POST", "/api/v1/nos/{no}/logins-cli/wrangler"),
    ("POST", "/api/v1/nos/{no}/logins-cli/conferir"),
];
/// Validade do bilhete: o nó puxa logo depois do comando.
const VALIDADE_BILHETE: Duration = Duration::from_secs(120);
/// Teto de bilhetes guardados ao mesmo tempo (um por nó, na prática).
const TETO_BILHETES: usize = 64;
/// Prazo do `cli.login` no nó (login com validação na rede, `setup-git` e conferência).
const PRAZO_LOGIN: Duration = Duration::from_secs(75);
/// Nome do item do cofre quando a tela não manda outro (GitHub).
pub const ITEM_PADRAO: &str = "GITHUB_TOKEN";
/// Nome do item do cofre quando a tela não manda outro (Cloudflare Wrangler).
pub const ITEM_PADRAO_WRANGLER: &str = "CLOUDFLARE_API_TOKEN";

struct Bilhete {
    no: String,
    cli: String,
    token: Zeroizing<String>,
    vence: Instant,
}

static BILHETES: OnceLock<Mutex<HashMap<String, Bilhete>>> = OnceLock::new();

fn bilhetes() -> std::sync::MutexGuard<'static, HashMap<String, Bilhete>> {
    BILHETES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Guarda o token num bilhete de uso único preso ao nó e à CLI. `None`: guarda cheia ou sem aleatório.
fn separar_bilhete(
    no: &str,
    cli: &str,
    token: Zeroizing<String>,
    agora: Instant,
) -> Option<String> {
    let id = util::novo_id("lc").ok()?;
    let mut b = bilhetes();
    b.retain(|_, x| x.vence > agora);
    if b.len() >= TETO_BILHETES {
        return None;
    }
    b.insert(
        id.clone(),
        Bilhete {
            no: no.to_owned(),
            cli: cli.to_owned(),
            token,
            vence: agora + VALIDADE_BILHETE,
        },
    );
    Some(id)
}

/// Tira o bilhete (uma vez só). Bilhete de outro nó ou outra CLI não sai nem é gasto.
fn retirar_bilhete(no: &str, cli: &str, id: &str, agora: Instant) -> Option<Zeroizing<String>> {
    let mut b = bilhetes();
    let bom = b
        .get(id)
        .is_some_and(|x| x.no == no && x.cli == cli && x.vence > agora);
    if !bom {
        if b.get(id).is_some_and(|x| x.vence <= agora) {
            b.remove(id);
        }
        return None;
    }
    b.remove(id).map(|x| x.token)
}

fn descartar_bilhete(id: &str) {
    bilhetes().remove(id);
}

/// Nome de item do cofre aceito aqui (`[A-Z_][A-Z0-9_]*`, até 64), como no `orq-chave`.
pub fn item_valido(nome: &str) -> bool {
    let mut b = nome.bytes();
    (1..=64).contains(&nome.len())
        && b.next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == b'_')
        && b.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

fn bilhete_valido(b: &str) -> bool {
    (16..=128).contains(&b.len())
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// `credencial_cli.obter` do nó: devolve o token do bilhete que o servidor separou para ele.
pub fn pedido_credencial_cli(no: &str, v: &Value) -> Value {
    let id = &v["id"];
    let d = &v["dados"];
    let recusa = |m: &str| {
        json!({"v": 1, "tipo": "retorno", "id": id, "ok": false,
            "erro": {"codigo": "perfil.credencial_indisponivel", "mensagem": m, "pode_repetir": false}})
    };
    let Some(bilhete) = d["bilhete"].as_str().filter(|b| bilhete_valido(b)) else {
        return recusa("Bilhete ausente ou inválido.");
    };
    let Some(cli) = d["cli"]
        .as_str()
        .filter(|c| matches!(*c, "github" | "wrangler"))
    else {
        return recusa("CLI desconhecida.");
    };
    match retirar_bilhete(no, cli, bilhete, Instant::now()) {
        Some(token) => json!({"v": 1, "tipo": "retorno", "id": id, "ok": true,
            "resultado": {"segredo": token.as_str()}}),
        None => recusa("Bilhete vencido, já usado ou de outro nó."),
    }
}

pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/nos/{no}/logins-cli/github", post(entrar_github))
        .route(
            "/api/v1/nos/{no}/logins-cli/wrangler",
            post(entrar_wrangler),
        )
        .route("/api/v1/nos/{no}/logins-cli/conferir", post(conferir_clis))
}

/// `POST /api/v1/nos/{no}/logins-cli/conferir`: manda `cli.conferir` ao nó, atualiza o bloco
/// `logins_cli` guardado e reconcilia os avisos do sino na hora (sem esperar a rodada de 60 s).
async fn conferir_clis(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let (ator, _) = crate::i2_comum::exigir_humano(&srv, &ident)?;
    crate::i2_comum::exigir_acao(&cab)?;
    if !util::id_valido(&no) {
        return Err(ErroApi::invalido("Nó inválido."));
    }
    let n = crate::api::ler_no(&srv, &no)?;
    if n.dono != ator.pessoa && !ator.admin() {
        return Err(ErroApi::proibido(
            "Só o dono do nó ou um administrador confere os logins de CLI dele.",
        ));
    }
    if n.estado != "ativo" {
        return Err(ErroApi::novo(
            409,
            "no.revogado",
            "O nó foi revogado.",
            false,
        ));
    }
    if !srv.conectado(&no) {
        return Err(ErroApi::novo(
            409,
            "no.desconectado",
            "O nó está desconectado agora.",
            true,
        ));
    }
    match encaminhar_no(&srv, &no, "cli.conferir", json!({}), PRAZO_LOGIN).await {
        Ok(Resultado::Resposta(v)) if v["ok"] == true => {
            let logins_cli = sanitizar_retrato_cli(&v["resultado"]);
            if let Some(n_atual) = gravar_logins_cli_no(&srv, &no, &logins_cli) {
                let mut admins = None;
                reconciliar_no(&srv, &n_atual, &mut admins).await;
            }
            Ok((
                StatusCode::OK,
                axum::Json(json!({ "ok": true, "logins_cli": logins_cli })),
            )
                .into_response())
        }
        Ok(Resultado::Resposta(v)) => {
            let codigo = v["erro"]["codigo"].as_str().unwrap_or("no.erro");
            if codigo == "contrato.comando_desconhecido" {
                return Err(ErroApi::novo(
                    409,
                    "login_cli.motor_antigo",
                    "O motor deste nó ainda não tem conferência sob demanda: atualize o nó.",
                    false,
                ));
            }
            Err(ErroApi::novo(
                502,
                "login_cli.no_recusou",
                "O nó não concluiu a conferência das CLIs.",
                true,
            ))
        }
        Ok(Resultado::EmAndamento { .. }) => Err(ErroApi::novo(
            504,
            "login_cli.prazo",
            "O nó não respondeu a tempo; tente de novo em instantes.",
            true,
        )),
        Err(e) => Err(e),
    }
}

/// `POST /api/v1/nos/{no}/logins-cli/github` `{ item? }`: entra no GitHub do nó com o item do
/// cofre (padrão `GITHUB_TOKEN`). Responde `{ ok, cli, feito, estado, motivo?, falha?, conta? }`.
async fn entrar_github(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    entrar_cli(&srv, &ident, &no, &cab, &corpo, "github", ITEM_PADRAO, "gh").await
}

/// `POST /api/v1/nos/{no}/logins-cli/wrangler` `{ item? }`: valida e ativa `CLOUDFLARE_API_TOKEN`
/// do cofre (padrão `CLOUDFLARE_API_TOKEN`) para o Wrangler do nó.
async fn entrar_wrangler(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    entrar_cli(
        &srv,
        &ident,
        &no,
        &cab,
        &corpo,
        "wrangler",
        ITEM_PADRAO_WRANGLER,
        "wrangler",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn entrar_cli(
    srv: &Arc<Srv>,
    ident: &Identidade,
    no: &str,
    cab: &HeaderMap,
    corpo: &Bytes,
    cli: &str,
    item_padrao: &str,
    executavel: &str,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = crate::i2_comum::exigir_humano(srv, ident)?;
    crate::i2_comum::exigir_acao(cab)?;
    let d: Value = crate::i2_comum::json_corpo(corpo)?;
    let item = d["item"].as_str().map(str::trim).unwrap_or(item_padrao);
    if !item_valido(item) {
        return Err(ErroApi::invalido(
            "item deve ser o nome do item do cofre (letras maiúsculas, números e _).",
        ));
    }
    if !util::id_valido(no) {
        return Err(ErroApi::invalido("Nó inválido."));
    }
    let n = crate::api::ler_no(srv, no)?;
    if n.dono != ator.pessoa && !ator.admin() {
        return Err(ErroApi::proibido(&format!(
            "Só o dono do nó ou um administrador liga o {} dele.",
            nome_cli(cli)
        )));
    }
    if n.estado != "ativo" {
        return Err(ErroApi::novo(
            409,
            "no.revogado",
            "O nó foi revogado.",
            false,
        ));
    }
    if !srv.conectado(no) {
        return Err(ErroApi::novo(
            409,
            "no.desconectado",
            "O nó está desconectado agora.",
            true,
        ));
    }
    let token = nucleo
        .conectores
        .abrir_para_cli(&ator.pessoa, ator.admin(), item, executavel)
        .await
        .map_err(|e| {
            ErroApi::novo(
                e.status.max(400),
                "login_cli.cofre_recusou",
                &e.mensagem,
                false,
            )
        })?;
    let Some(bilhete) = separar_bilhete(no, cli, token, Instant::now()) else {
        return Err(ErroApi::novo(
            503,
            "login_cli.ocupado",
            "Muitos logins em andamento; tente de novo em instantes.",
            true,
        ));
    };
    let r = encaminhar_no(
        srv,
        no,
        "cli.login",
        json!({"cli": cli, "bilhete": bilhete}),
        PRAZO_LOGIN,
    )
    .await;
    descartar_bilhete(&bilhete);
    let auditar = |resultado: &str| {
        srv.banco
            .auditar(json!({"tipo": "login_cli.entrar", "no": no, "cli": cli,
            "pessoa": ator.pessoa, "item": item, "resultado": resultado}));
    };
    match r {
        Ok(Resultado::Resposta(v)) if v["ok"] == true => {
            let res = resposta_do_no_cli(cli, &v["resultado"]);
            auditar(if res["feito"] == true {
                "feito"
            } else {
                "nao_feito"
            });
            if let Some(n_atual) = atualizar_item_cli_no(srv, no, cli, &res) {
                let mut admins = None;
                reconciliar_no(srv, &n_atual, &mut admins).await;
            }
            Ok((StatusCode::OK, axum::Json(res)).into_response())
        }
        Ok(Resultado::Resposta(v)) => {
            let codigo = v["erro"]["codigo"].as_str().unwrap_or("no.erro");
            auditar(codigo);
            if codigo == "contrato.comando_desconhecido" {
                return Err(ErroApi::novo(
                    409,
                    "login_cli.motor_antigo",
                    "O motor deste nó ainda não sabe fazer este login: atualize o nó.",
                    false,
                ));
            }
            if codigo == "contrato.campo_invalido" {
                return Err(ErroApi::novo(
                    409,
                    "login_cli.motor_antigo",
                    "O motor deste nó ainda não suporta esta CLI: atualize o nó.",
                    false,
                ));
            }
            Err(ErroApi::novo(
                502,
                "login_cli.no_recusou",
                "O nó não concluiu o login.",
                true,
            ))
        }
        Ok(Resultado::EmAndamento { .. }) => {
            auditar("em_andamento");
            Err(ErroApi::novo(
                504,
                "login_cli.prazo",
                "O nó não respondeu a tempo; confira o estado em instantes.",
                true,
            ))
        }
        Err(e) => {
            auditar("erro");
            Err(e)
        }
    }
}

/// Só os campos conhecidos da resposta do nó vão à tela (padrão `github`).
pub fn resposta_do_no(r: &Value) -> Value {
    resposta_do_no_cli("github", r)
}

/// Só os campos conhecidos da resposta do nó vão à tela, para a `cli` pedida.
pub fn resposta_do_no_cli(cli: &str, r: &Value) -> Value {
    let curto = |c: &str| {
        r[c].as_str()
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 40
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
            .map(|s| json!(s))
            .unwrap_or(Value::Null)
    };
    let mut v = json!({"ok": true, "cli": cli, "feito": r["feito"] == true});
    for c in ["estado", "motivo", "falha"] {
        let x = curto(c);
        if !x.is_null() {
            v[c] = x;
        }
    }
    if let Some(conta) = r["conta"].as_str().filter(|s| conta_valida(s)) {
        v["conta"] = json!(conta.trim());
    }
    v
}

/// Sanitiza o bloco `logins_cli` devolvido por `cli.conferir`, mantendo só campos seguros.
pub fn sanitizar_retrato_cli(r: &Value) -> Value {
    let conferido_em = r
        .get("conferido_em")
        .and_then(Value::as_u64)
        .map(Value::from)
        .unwrap_or(Value::Null);
    let clis: Vec<Value> = r
        .get("clis")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let cli = c["cli"].as_str().filter(|s| nome_valido(s))?;
            let estado = c["estado"]
                .as_str()
                .filter(|s| matches!(*s, "ok" | "pendente" | "nao_instalada" | "indeterminado"))?;
            let desde = c["desde"].as_u64().unwrap_or(0);
            let mut item = json!({ "cli": cli, "estado": estado, "desde": desde });
            if let Some(m) = c["motivo"].as_str().filter(|s| nome_valido(s)) {
                item["motivo"] = json!(m);
            }
            if let Some(conta) = c["conta"].as_str().filter(|s| conta_valida(s)) {
                item["conta"] = json!(conta.trim());
            }
            Some(item)
        })
        .collect();
    json!({ "conferido_em": conferido_em, "clis": clis })
}

fn gravar_logins_cli_no(srv: &Srv, no: &str, logins_cli: &Value) -> Option<No> {
    let no_tx = no.to_owned();
    let patch = json!({ "logins_cli": logins_cli });
    match srv.banco.transacao(move |tx| {
        let Some(mut n) = banco::ler::<No>(tx, NOS, &no_tx)? else {
            return Ok(None);
        };
        n.ultimo_no_estado = Some(projecao::mesclar_retrato_no(
            n.ultimo_no_estado.as_ref(),
            &patch,
        ));
        banco::gravar(tx, NOS, &no_tx, &n)?;
        Ok(Some(n))
    }) {
        Ok(n) => n,
        Err(e) => {
            util::registrar(&format!(
                "logins de CLI: falha ao atualizar retrato de {no} ({e})"
            ));
            None
        }
    }
}

fn atualizar_item_cli_no(srv: &Srv, no: &str, cli: &str, res: &Value) -> Option<No> {
    let estado = res["estado"].as_str()?;
    if !matches!(
        estado,
        "ok" | "pendente" | "nao_instalada" | "indeterminado"
    ) {
        return None;
    }
    let agora = u64::try_from(util::agora_unix()).unwrap_or(0);
    let no_tx = no.to_owned();
    let cli_tx = cli.to_owned();
    let estado_tx = estado.to_owned();
    let motivo_tx = res["motivo"].as_str().map(str::to_owned);
    let conta_tx = res["conta"].as_str().map(str::to_owned);
    match srv.banco.transacao(move |tx| {
        let Some(mut n) = banco::ler::<No>(tx, NOS, &no_tx)? else {
            return Ok(None);
        };
        let mut clis_atual: Vec<Value> = n
            .ultimo_no_estado
            .as_ref()
            .and_then(|u| u.get("logins_cli"))
            .and_then(|b| b.get("clis"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut novo = json!({ "cli": cli_tx, "estado": estado_tx, "desde": agora });
        if let Some(m) = &motivo_tx {
            novo["motivo"] = json!(m);
        }
        if let Some(c) = &conta_tx {
            novo["conta"] = json!(c);
        }
        if let Some(pos) = clis_atual
            .iter()
            .position(|x| x["cli"].as_str() == Some(cli_tx.as_str()))
        {
            clis_atual[pos] = novo;
        } else {
            clis_atual.push(novo);
        }
        let patch = json!({ "logins_cli": { "conferido_em": agora, "clis": clis_atual } });
        n.ultimo_no_estado = Some(projecao::mesclar_retrato_no(
            n.ultimo_no_estado.as_ref(),
            &patch,
        ));
        banco::gravar(tx, NOS, &no_tx, &n)?;
        Ok(Some(n))
    }) {
        Ok(n) => n,
        Err(e) => {
            util::registrar(&format!(
                "logins de CLI: falha ao atualizar item {cli} de {no} ({e})"
            ));
            None
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use serde_json::json;

    fn aberto(id: &str, d: &str, c: &str) -> (String, String, String) {
        (id.into(), d.into(), c.into())
    }

    #[test]
    fn le_o_bloco_do_retrato() {
        let r = json!({"motor": "x", "logins_cli": {"conferido_em": 5, "clis": [
            {"cli": "github", "estado": "pendente", "motivo": "git_sem_credencial", "desde": 3, "conta": "robo"},
            {"cli": "wrangler", "estado": "ok", "desde": 1},
            {"cli": "outra", "estado": "indeterminado", "desde": 1},
            {"cli": "../x", "estado": "pendente", "motivo": "sem_login"},
            {"cli": "y", "estado": "pendente"}
        ]}});
        let l = ler_retrato(&r);
        assert_eq!(l.len(), 3);
        assert_eq!(
            l[0],
            (
                "github".into(),
                EstadoCli::Pendente {
                    motivo: "git_sem_credencial".into(),
                    desde: 3,
                    conta: Some("robo".into())
                }
            )
        );
        assert_eq!(l[1].1, EstadoCli::Ok);
        assert_eq!(l[2].1, EstadoCli::Nada);
        assert!(ler_retrato(&json!({"motor": "antigo"})).is_empty());
    }

    #[test]
    fn conta_estranha_nao_entra_no_texto() {
        let r = json!({"logins_cli": {"clis": [
            {"cli": "github", "estado": "pendente", "motivo": "sem_escopo_repo", "desde": 1, "conta": "<b>x</b>"}
        ]}});
        match &ler_retrato(&r)[0].1 {
            EstadoCli::Pendente { conta, .. } => assert!(conta.is_none()),
            outro => panic!("{outro:?}"),
        }
    }

    #[test]
    fn ok_retira_todos_os_abertos() {
        let p = planejar(
            &EstadoCli::Ok,
            &[
                aberto("a1", "p1", "sem_login:1"),
                aberto("a2", "p2", "sem_login:1"),
            ],
        );
        assert_eq!(p.retirar.len(), 2);
        assert!(!p.emitir);
    }

    #[test]
    fn indeterminado_nao_mexe() {
        let p = planejar(&EstadoCli::Nada, &[aberto("a1", "p1", "sem_login:1")]);
        assert!(p.retirar.is_empty());
        assert!(!p.emitir);
    }

    #[test]
    fn pendente_mesmo_motivo_nao_repete_e_motivo_novo_troca() {
        let est = EstadoCli::Pendente {
            motivo: "git_sem_credencial".into(),
            desde: 9,
            conta: None,
        };
        // Mesmo motivo, outro `desde` (nó reiniciou): o aberto fica.
        let p = planejar(&est, &[aberto("a1", "p1", "git_sem_credencial:3")]);
        assert!(p.retirar.is_empty());
        // Motivo mudou: o antigo sai.
        let p = planejar(&est, &[aberto("a1", "p1", "sem_login:3")]);
        assert_eq!(p.retirar, vec![("a1".to_owned(), "p1".to_owned())]);
        assert!(p.emitir);
    }

    #[test]
    fn textos_por_motivo() {
        let (t, d) = texto_aviso("github", "sem_login", "prod", None);
        assert_eq!(t, "Login do GitHub pendente no nó prod");
        assert!(d.contains("Config › Agentes"));
        let (t, d) = texto_aviso("github", "git_sem_credencial", "prod", Some("robo"));
        assert_eq!(t, "Git sem credencial do GitHub no nó prod");
        assert!(d.contains("como robo"));
        assert!(d.contains("gh auth setup-git"));
        let (t, _) = texto_aviso("github", "sem_escopo_repo", "prod", None);
        assert!(t.contains("escopo repo"));
        let (t, d) = texto_aviso("wrangler", "sem_login", "prod", None);
        assert_eq!(t, "Login da Cloudflare (wrangler) pendente no nó prod");
        assert!(d.contains("CLOUDFLARE_API_TOKEN"));
        assert!(d.contains("Config › Agentes"));
        assert_eq!(rota_destino_cli("github"), "/config/agentes?cli=github");
        assert_eq!(rota_destino_cli("wrangler"), "/config/agentes?cli=wrangler");
        assert_eq!(rota_destino_cli("outra"), "/config/agentes");
        for (t, d) in [
            texto_aviso("github", "sem_login", "prod", None),
            texto_aviso("github", "git_sem_credencial", "prod", Some("robo")),
            texto_aviso("wrangler", "sem_login", "prod", None),
        ] {
            assert!(t.chars().count() <= 140, "{t}");
            assert!(d.chars().count() <= 300, "{d}");
        }
    }

    fn tk() -> Zeroizing<String> {
        Zeroizing::new("ghp_TOKENDETESTE1234567890".to_owned())
    }

    #[test]
    fn bilhete_e_de_uso_unico_e_preso_ao_no() {
        let agora = Instant::now();
        let b = separar_bilhete("no-a", "github", tk(), agora).unwrap();
        assert!(bilhete_valido(&b), "{b}");
        // Outro nó ou outra CLI não leva nem gasta.
        assert!(retirar_bilhete("no-b", "github", &b, agora).is_none());
        assert!(retirar_bilhete("no-a", "wrangler", &b, agora).is_none());
        assert_eq!(
            retirar_bilhete("no-a", "github", &b, agora)
                .unwrap()
                .as_str(),
            "ghp_TOKENDETESTE1234567890"
        );
        assert!(retirar_bilhete("no-a", "github", &b, agora).is_none());
    }

    #[test]
    fn bilhete_vence() {
        let agora = Instant::now();
        let b = separar_bilhete("no-v", "github", tk(), agora).unwrap();
        assert!(retirar_bilhete("no-v", "github", &b, agora + VALIDADE_BILHETE).is_none());
        let b2 = separar_bilhete("no-v", "wrangler", tk(), agora).unwrap();
        descartar_bilhete(&b2);
        assert!(retirar_bilhete("no-v", "wrangler", &b2, agora).is_none());
    }

    #[test]
    fn pedido_do_no_devolve_segredo_uma_vez() {
        let b = separar_bilhete("no-p", "github", tk(), Instant::now()).unwrap();
        let v = json!({"id": "p1", "nome": "credencial_cli.obter", "dados": {"cli": "github", "bilhete": b}});
        let r = pedido_credencial_cli("no-p", &v);
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["resultado"]["segredo"], "ghp_TOKENDETESTE1234567890");
        let r = pedido_credencial_cli("no-p", &v);
        assert_eq!(r["ok"], false);
        assert_eq!(r["erro"]["codigo"], "perfil.credencial_indisponivel");
        assert!(!r.to_string().contains("ghp_"));
        let r = pedido_credencial_cli(
            "no-p",
            &json!({"id": "p2", "dados": {"cli": "github", "bilhete": "../x"}}),
        );
        assert_eq!(r["ok"], false);

        // Wrangler: bilhete só sai para cli = "wrangler" e uma única vez.
        let bw = separar_bilhete(
            "no-w",
            "wrangler",
            Zeroizing::new("cfut_TOKENDETESTE1234567890".to_owned()),
            Instant::now(),
        )
        .unwrap();
        let r_errado = pedido_credencial_cli(
            "no-w",
            &json!({"id": "p3", "nome": "credencial_cli.obter", "dados": {"cli": "github", "bilhete": bw}}),
        );
        assert_eq!(r_errado["ok"], false);
        let vw = json!({"id": "p4", "nome": "credencial_cli.obter", "dados": {"cli": "wrangler", "bilhete": bw}});
        let rw = pedido_credencial_cli("no-w", &vw);
        assert_eq!(rw["ok"], true, "{rw}");
        assert_eq!(rw["resultado"]["segredo"], "cfut_TOKENDETESTE1234567890");
        assert_eq!(pedido_credencial_cli("no-w", &vw)["ok"], false);
    }

    #[test]
    fn itens_do_cofre() {
        assert!(item_valido("GITHUB_TOKEN"));
        assert!(item_valido("CLOUDFLARE_API_TOKEN"));
        assert!(item_valido("_GH"));
        assert!(!item_valido("github_token"));
        assert!(!item_valido("GH-TOKEN"));
        assert!(!item_valido(""));
    }

    #[test]
    fn resposta_do_no_so_leva_campos_conhecidos() {
        let r = resposta_do_no(
            &json!({"feito": true, "estado": "ok", "conta": "robo", "saida": "gho_x", "falha": "x y"}),
        );
        assert_eq!(
            r,
            json!({"ok": true, "cli": "github", "feito": true, "estado": "ok", "conta": "robo"})
        );
        let rw = resposta_do_no_cli(
            "wrangler",
            &json!({"feito": true, "estado": "ok", "conta": "Conta Exemplo", "saida": "cfut_segredo"}),
        );
        assert_eq!(
            rw,
            json!({"ok": true, "cli": "wrangler", "feito": true, "estado": "ok", "conta": "Conta Exemplo"})
        );
    }

    #[test]
    fn sanitizar_retrato_cli_filtra_campos_desconhecidos() {
        let s = sanitizar_retrato_cli(&json!({
            "conferido_em": 123,
            "clis": [
                {"cli": "github", "estado": "ok", "conta": "robo", "desde": 10, "token": "ghp_x"},
                {"cli": "wrangler", "estado": "pendente", "motivo": "sem_login", "desde": 20, "conta": "<b>x</b>"},
                {"cli": "../mal", "estado": "ok", "desde": 1}
            ]
        }));
        assert_eq!(s["conferido_em"], 123);
        let clis = s["clis"].as_array().unwrap();
        assert_eq!(clis.len(), 2);
        assert_eq!(
            clis[0],
            json!({"cli": "github", "estado": "ok", "conta": "robo", "desde": 10})
        );
        assert_eq!(
            clis[1],
            json!({"cli": "wrangler", "estado": "pendente", "motivo": "sem_login", "desde": 20})
        );
        assert!(!s.to_string().contains("ghp_x"));
    }

    #[test]
    fn rota_no_catalogo() {
        assert_eq!(
            ROTAS,
            &[
                ("POST", "/api/v1/nos/{no}/logins-cli/github"),
                ("POST", "/api/v1/nos/{no}/logins-cli/wrangler"),
                ("POST", "/api/v1/nos/{no}/logins-cli/conferir"),
            ]
        );
        assert_eq!(ROTAS[0].1, ROTA_ENTRAR_GITHUB);
        assert_eq!(ROTAS[1].1, ROTA_ENTRAR_WRANGLER);
        assert_eq!(ROTAS[2].1, ROTA_CONFERIR);
        for rota in ROTAS {
            assert!(crate::api_v1::ROTAS.contains(rota), "{rota:?}");
        }
    }

    #[test]
    fn chaves() {
        assert_eq!(origem_id("no1", "github"), "login-cli:no1:github");
        assert_eq!(chave_episodio("sem_login", 7), "sem_login:7");
    }
}
