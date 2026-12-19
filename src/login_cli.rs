//! Leo: login das CLIs que os agentes usam (GitHub e Cloudflare Wrangler), conferido no nó.
//!
//! Os agentes rodam com o usuário e o ambiente do motor (`HOME`, `XDG_CONFIG_HOME`; agentes que
//! isolam `HOME`/`XDG_CONFIG_HOME` no perfil ou na sessão preservam `GH_CONFIG_DIR` e
//! `GIT_CONFIG_GLOBAL` do motor em `src/processo.rs`). Em produção o `gh` estava logado, mas o
//! git não usava o login (faltava o credential helper) e a rotina parou com "could not read
//! Username". Aqui o motor confere, como ele mesmo, o que o agente vai achar:
//!
//! - GitHub (`gh` + `git`): `gh auth status` (`--json hosts` ou texto) com escopo `repo` quando
//!   listado + `git config --get-all credential.https://github.com.helper` (ou `credential.helper`).
//! - Cloudflare (`wrangler`): `wrangler whoami` (`--json` ou texto), usando o token guardado em
//!   `<dados>/segredos/cli-wrangler.token` (`0600`) quando configurado pelo cofre, ou o ambiente
//!   do motor.
//!
//! Nada de token sai daqui: o retrato leva só estado, motivo (`sem_login`, `sem_escopo_repo`,
//! `git_sem_credencial`), a conta pública e desde quando. A saída dos comandos não é guardada nem
//! registrada.
//!
//! A checagem roda num fio próprio, de 10 em 10 min, e antes disso quando a saída de um comando
//! do agente bate num erro de login (`could not read Username`, `gh auth login`, `authentication
//! required`, `wrangler login`), com no máximo uma checagem por minuto. O `no.estado` só lê o
//! último retrato (`logins_cli`), inclusive no sinal de vida de 30 s: o servidor vê a mudança em
//! seguida.
//!
//! `cli.login`: o servidor separa o token de um item do cofre num bilhete de uso único e manda o
//! comando; o motor puxa o valor por `credencial_cli.obter`, guarda só em memória (e na máscara):
//! - `github`: entra com `gh auth login --with-token` pela entrada padrão, roda `gh auth setup-git`
//!   e confere de novo na hora.
//! - `wrangler`: valida com `wrangler whoami --json` passando `CLOUDFLARE_API_TOKEN` só no ambiente
//!   do filho; se válido, grava em `<dados>/segredos/cli-wrangler.token` (`0600`), registra na
//!   máscara e as sessões dos agentes recebem `CLOUDFLARE_API_TOKEN` (zerado no `Drop`).

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::caminhos::Pastas;
use crate::mascara::Mascara;

/// Intervalo da checagem periódica.
pub const INTERVALO: Duration = Duration::from_secs(600);
/// Menor intervalo entre duas checagens (a pedida por erro respeita este piso).
pub const PISO_ENTRE_CHECAGENS: Duration = Duration::from_secs(60);
/// Prazo de cada comando (`gh`, `git`): passou, mata e conta como indeterminado.
const PRAZO_COMANDO: Duration = Duration::from_secs(15);
/// Teto lido da saída de cada comando.
const TETO_SAIDA: u64 = 64 * 1024;
/// Variável que desliga a checagem (`0`, `nao`, `desligado`).
pub const VAR_DESLIGAR: &str = "MOTOR_LOGINS_CLI";

/// Estado de uma CLI no nó.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Estado {
    /// Pronta para o agente usar.
    Ok,
    /// Falta algo que a pessoa resolve (ver [`Motivo`]).
    Pendente(Motivo),
    /// A CLI não está instalada: nada a avisar.
    NaoInstalada,
    /// Não deu para saber (rede fora, prazo estourado): não avisa nem retira aviso.
    Indeterminado,
}

/// Por que o login está pendente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Motivo {
    SemLogin,
    SemEscopoRepo,
    GitSemCredencial,
}

impl Motivo {
    pub const fn como_str(self) -> &'static str {
        match self {
            Motivo::SemLogin => "sem_login",
            Motivo::SemEscopoRepo => "sem_escopo_repo",
            Motivo::GitSemCredencial => "git_sem_credencial",
        }
    }
}

impl Estado {
    pub const fn como_str(self) -> &'static str {
        match self {
            Estado::Ok => "ok",
            Estado::Pendente(_) => "pendente",
            Estado::NaoInstalada => "nao_instalada",
            Estado::Indeterminado => "indeterminado",
        }
    }
    pub const fn motivo(self) -> Option<Motivo> {
        match self {
            Estado::Pendente(m) => Some(m),
            _ => None,
        }
    }
}

/// O que um comando devolveu. `None` em [`Rodar`] quer dizer que o executável não existe.
#[derive(Debug, Clone, Default)]
pub struct Saida {
    /// Código de saída; `None` quando o processo foi morto (prazo) ou por sinal.
    pub codigo: Option<i32>,
    /// Saída padrão e de erro juntas (o `gh` antigo escreve o estado na de erro).
    pub texto: String,
}

/// Roda um programa com argumentos. `None`: não achou o executável.
pub type Rodar<'a> = dyn Fn(&str, &[&str]) -> Option<Saida> + 'a;

/// Leitura de uma CLI: estado e, quando há, a conta (login público, nunca segredo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leitura {
    pub estado: Estado,
    pub conta: Option<String>,
}

/// Função que lê o estado de uma CLI.
pub type Ler = fn(&Rodar<'_>) -> Leitura;

/// As CLIs conferidas: nome no retrato e função de leitura.
pub const CLIS: &[(&str, Ler)] = &[("github", ler_github), ("wrangler", ler_wrangler)];

// ---------------------------------------------------------------------------
// GitHub
// ---------------------------------------------------------------------------

/// Confere o `gh` e o git do GitHub.
pub fn ler_github(rodar: &Rodar<'_>) -> Leitura {
    let Some(json_saida) = rodar("gh", &["auth", "status", "--json", "hosts"]) else {
        return Leitura {
            estado: Estado::NaoInstalada,
            conta: None,
        };
    };
    let gh = match interpretar_gh_json(&json_saida) {
        Some(l) => l,
        // `gh` sem `--json` (anterior a 2.6x): lê o texto.
        None => match rodar("gh", &["auth", "status", "--hostname", "github.com"]) {
            Some(s) => interpretar_gh_texto(&s),
            None => Leitura {
                estado: Estado::NaoInstalada,
                conta: None,
            },
        },
    };
    if gh.estado != Estado::Ok {
        return gh;
    }
    match git_tem_credencial(rodar) {
        Some(true) => gh,
        Some(false) => Leitura {
            estado: Estado::Pendente(Motivo::GitSemCredencial),
            conta: gh.conta,
        },
        None => Leitura {
            estado: Estado::Indeterminado,
            conta: gh.conta,
        },
    }
}

/// `gh auth status --json hosts`. `None`: o `gh` não entende `--json` (cai no texto).
pub fn interpretar_gh_json(s: &Saida) -> Option<Leitura> {
    let v: Value =
        serde_json::from_str(s.texto.lines().find(|l| l.trim_start().starts_with('{'))?).ok()?;
    let hosts = v.get("hosts")?.as_object()?;
    let contas = hosts.get("github.com").and_then(Value::as_array);
    let Some(contas) = contas.filter(|c| !c.is_empty()) else {
        return Some(Leitura {
            estado: Estado::Pendente(Motivo::SemLogin),
            conta: None,
        });
    };
    let ativa = contas
        .iter()
        .find(|c| c["active"].as_bool() == Some(true))
        .unwrap_or(&contas[0]);
    let conta = ativa["login"]
        .as_str()
        .map(login_limpo)
        .filter(|l| !l.is_empty());
    let estado = match ativa["state"].as_str().unwrap_or_default() {
        "success" => escopo_para_estado(ativa["scopes"].as_str()),
        "timeout" => Estado::Indeterminado,
        _ => Estado::Pendente(Motivo::SemLogin),
    };
    Some(Leitura { estado, conta })
}

/// Texto de `gh auth status` (versões sem `--json`).
pub fn interpretar_gh_texto(s: &Saida) -> Leitura {
    let t = &s.texto;
    let tem = |agulha: &str| contem_sem_caixa(t, agulha);
    if tem("timeout") || tem("could not connect") || tem("dial tcp") {
        return Leitura {
            estado: Estado::Indeterminado,
            conta: None,
        };
    }
    let conta = t.lines().find_map(|l| {
        let i = l.find(" account ").map(|i| i + " account ".len())?;
        let resto = &l[i..];
        let fim = resto.find([' ', '(']).unwrap_or(resto.len());
        Some(login_limpo(&resto[..fim])).filter(|c| !c.is_empty())
    });
    if s.codigo != Some(0) || !(tem("logged in to") || tem("logged in as")) {
        return Leitura {
            estado: Estado::Pendente(Motivo::SemLogin),
            conta: None,
        };
    }
    let escopos = t.lines().find_map(|l| {
        let i = l.find("Token scopes:")?;
        Some(l[i + "Token scopes:".len()..].to_owned())
    });
    Leitura {
        estado: escopo_para_estado(escopos.as_deref()),
        conta,
    }
}

/// `repo` entre os escopos listados. Sem lista (token de granularidade fina, `GH_TOKEN`), o `gh`
/// não diz os escopos: não dá pra afirmar que falta, então fica ok.
pub fn escopo_para_estado(escopos: Option<&str>) -> Estado {
    let Some(lista) = escopos
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "none")
    else {
        return Estado::Ok;
    };
    let tem_repo = lista
        .split(',')
        .map(|e| e.trim().trim_matches(['\'', '"']))
        .any(|e| e == "repo");
    if tem_repo {
        Estado::Ok
    } else {
        Estado::Pendente(Motivo::SemEscopoRepo)
    }
}

/// O git tem credential helper para o GitHub (o específico ou o geral). `None`: git ausente ou
/// falha inesperada.
pub fn git_tem_credencial(rodar: &Rodar<'_>) -> Option<bool> {
    for chave in ["credential.https://github.com.helper", "credential.helper"] {
        let s = rodar("git", &["config", "--get-all", chave])?;
        match s.codigo {
            // `--get-all` devolve as linhas; `gh auth setup-git` grava uma vazia antes da dele.
            Some(0) if s.texto.lines().any(|l| !l.trim().is_empty()) => return Some(true),
            Some(0) | Some(1) => {}
            _ => return None,
        }
    }
    Some(false)
}

/// Login público do GitHub: só letras, números e `-` (nada que pareça outra coisa).
fn login_limpo(l: &str) -> String {
    l.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(39)
        .collect()
}

// ---------------------------------------------------------------------------
// Cloudflare (wrangler)
// ---------------------------------------------------------------------------

/// Roda um programa com variáveis extras de ambiente (ex.: `CLOUDFLARE_API_TOKEN` só no filho).
pub type RodarComEnv<'a> = dyn Fn(&str, &[&str], &[(&str, &str)]) -> Option<Saida> + 'a;

/// Confere o `wrangler` (Cloudflare) via `wrangler whoami --json` (com fallback para texto).
pub fn ler_wrangler(rodar: &Rodar<'_>) -> Leitura {
    let Some(json_saida) = rodar("wrangler", &["whoami", "--json"]) else {
        return Leitura {
            estado: Estado::NaoInstalada,
            conta: None,
        };
    };
    if let Some(l) = interpretar_wrangler_json(&json_saida) {
        return l;
    }
    match rodar("wrangler", &["whoami"]) {
        Some(s) => interpretar_wrangler_texto(&s),
        None => Leitura {
            estado: Estado::NaoInstalada,
            conta: None,
        },
    }
}

/// Interpreta `wrangler whoami --json`. `None`: versão antiga sem `--json` (cai no texto).
pub fn interpretar_wrangler_json(s: &Saida) -> Option<Leitura> {
    if s.codigo.is_none() || parece_erro_de_rede(&s.texto) {
        return Some(Leitura {
            estado: Estado::Indeterminado,
            conta: None,
        });
    }
    if let Some(v) = parsear_objeto_json(&s.texto)
        && let Some(logado) = v.get("loggedIn").and_then(Value::as_bool)
    {
        if logado {
            let conta = v
                .get("accounts")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|acc| acc.get("name"))
                .and_then(Value::as_str)
                .or_else(|| v.get("email").and_then(Value::as_str))
                .map(conta_wrangler_limpa)
                .filter(|c| !c.is_empty());
            return Some(Leitura {
                estado: Estado::Ok,
                conta,
            });
        }
        return Some(Leitura {
            estado: Estado::Pendente(Motivo::SemLogin),
            conta: None,
        });
    }
    if contem_sem_caixa(&s.texto, "unknown argument")
        || contem_sem_caixa(&s.texto, "unknown option")
        || contem_sem_caixa(&s.texto, "unexpected argument")
    {
        return None;
    }
    if parece_erro_auth_wrangler(&s.texto) {
        return Some(Leitura {
            estado: Estado::Pendente(Motivo::SemLogin),
            conta: None,
        });
    }
    None
}

/// Interpreta a saída em texto de `wrangler whoami` (versões sem `--json`).
pub fn interpretar_wrangler_texto(s: &Saida) -> Leitura {
    let t = &s.texto;
    if s.codigo.is_none() || parece_erro_de_rede(t) {
        return Leitura {
            estado: Estado::Indeterminado,
            conta: None,
        };
    }
    if s.codigo != Some(0) || !contem_sem_caixa(t, "you are logged in with") {
        return Leitura {
            estado: Estado::Pendente(Motivo::SemLogin),
            conta: None,
        };
    }
    let conta = t.lines().find_map(|l| {
        for marcador in ["associated with the account ", "associated with the email "] {
            if let Some(i) = l.find(marcador) {
                let resto = l[i + marcador.len()..].trim().trim_end_matches('.');
                let limpa = conta_wrangler_limpa(resto);
                if !limpa.is_empty() {
                    return Some(limpa);
                }
            }
        }
        None
    });
    Leitura {
        estado: Estado::Ok,
        conta,
    }
}

/// Valida um `CLOUDFLARE_API_TOKEN` rodando `wrangler whoami` com o token só no ambiente do filho.
pub fn validar_token_wrangler(
    rodar: &RodarComEnv<'_>,
    token: &str,
) -> Result<Leitura, &'static str> {
    let l = ler_wrangler(&|p, a| rodar(p, a, &[("CLOUDFLARE_API_TOKEN", token)]));
    match l.estado {
        Estado::Ok => Ok(l),
        Estado::NaoInstalada => Err("wrangler_ausente"),
        Estado::Pendente(_) => Err("wrangler_recusou_token"),
        Estado::Indeterminado => Err("wrangler_indisponivel"),
    }
}

fn parsear_objeto_json(texto: &str) -> Option<Value> {
    for linha in texto.lines() {
        let t = linha.trim();
        if t.starts_with('{')
            && let Ok(v) = serde_json::from_str::<Value>(t)
            && v.is_object()
        {
            return Some(v);
        }
    }
    let inicio = texto.find('{')?;
    let fim = texto.rfind('}')?;
    if fim <= inicio {
        return None;
    }
    serde_json::from_str::<Value>(&texto[inicio..=fim])
        .ok()
        .filter(Value::is_object)
}

fn parece_erro_de_rede(t: &str) -> bool {
    [
        "timeout",
        "etimedout",
        "enotfound",
        "eai_again",
        "econnrefused",
        "econnreset",
        "fetch failed",
        "could not connect",
        "dial tcp",
        "socket hang up",
    ]
    .iter()
    .any(|a| contem_sem_caixa(t, a))
}

fn parece_erro_auth_wrangler(t: &str) -> bool {
    [
        "not authenticated",
        "wrangler login",
        "authentication error",
        "invalid access token",
        "invalid api token",
        "unable to authenticate",
        "code: 10000",
        "invalid request headers",
    ]
    .iter()
    .any(|a| contem_sem_caixa(t, a))
}

/// Nome público ou e-mail da conta Cloudflare: apenas ASCII imprimível simples, sem controle nem
/// caracteres HTML, até 80 bytes.
fn conta_wrangler_limpa(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.' | '@' | ' '))
        .collect::<String>()
        .trim()
        .chars()
        .take(80)
        .collect()
}

// ---------------------------------------------------------------------------
// Login pelo token do cofre (`cli.login`)
// ---------------------------------------------------------------------------

/// Roda um programa com entrada opcional (o token vai só por ela, nunca em argumento).
pub type RodarComEntrada<'a> = dyn Fn(&str, &[&str], Option<&str>) -> Option<Saida> + 'a;

/// Teto do token aceito do servidor.
pub const TETO_TOKEN: usize = 512;

/// Token com cara de token: sem espaço nem controle, de 20 a [`TETO_TOKEN`] bytes.
pub fn token_valido(t: &str) -> bool {
    (20..=TETO_TOKEN).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic())
}

/// Bilhete de uso único do servidor (`[A-Za-z0-9_-]`, 16 a 128).
pub fn bilhete_valido(b: &str) -> bool {
    (16..=128).contains(&b.len())
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Entra no GitHub com o token pela entrada padrão e liga o git ao login do `gh`.
/// Devolve o motivo da falha (sem a saída dos comandos, que fica no nó).
pub fn entrar_github(rodar: &RodarComEntrada<'_>, token: &str) -> Result<(), &'static str> {
    let login = rodar(
        "gh",
        &[
            "auth",
            "login",
            "--hostname",
            "github.com",
            "--git-protocol",
            "https",
            "--with-token",
        ],
        Some(token),
    )
    .ok_or("gh_ausente")?;
    if login.codigo != Some(0) {
        return Err(
            if contem_sem_caixa(&login.texto, "missing required scope") {
                "token_sem_escopo"
            } else {
                "gh_recusou_token"
            },
        );
    }
    let setup = rodar(
        "gh",
        &["auth", "setup-git", "--hostname", "github.com"],
        None,
    )
    .ok_or("gh_ausente")?;
    if setup.codigo != Some(0) {
        return Err("setup_git_falhou");
    }
    Ok(())
}

/// `cli.login` `{cli: "github" | "wrangler", bilhete}`: pede o token ao servidor
/// (`credencial_cli.obter`), guarda só em memória (e na máscara), autentica a CLI no nó e confere
/// de novo na hora. O resultado traz o estado novo, nunca o token nem a saída da CLI.
pub async fn comando_login(
    m: Arc<crate::nucleo::Motor>,
    d: &Value,
) -> Result<Value, motor_contrato::contrato::Erro> {
    use motor_contrato::contrato::{self, Erro};
    let invalido = |campo: &str| {
        Erro::novo(
            contrato::CAMPO_INVALIDO,
            format!("Campo ausente ou inválido: {campo}."),
        )
    };
    let cli: &'static str = match d["cli"].as_str() {
        Some("github") => "github",
        Some("wrangler") => "wrangler",
        _ => return Err(invalido("cli")),
    };
    let bilhete = d["bilhete"]
        .as_str()
        .filter(|b| bilhete_valido(b))
        .ok_or_else(|| invalido("bilhete"))?;
    let (exe_cli, falha_ausente) = match cli {
        "github" => ("gh", "gh_ausente"),
        _ => ("wrangler", "wrangler_ausente"),
    };
    if crate::processo::achar_executavel(exe_cli).is_none() {
        return Ok(json!({"cli": cli, "feito": false, "falha": falha_ausente}));
    }
    let ret = m
        .pedir_ao_servidor_com_erro(
            "credencial_cli.obter",
            json!({"cli": cli, "bilhete": bilhete}),
            Duration::from_secs(15),
            contrato::PERFIL_CREDENCIAL_INDISPONIVEL,
        )
        .await?;
    let token = zeroize::Zeroizing::new(
        ret.get("segredo")
            .and_then(Value::as_str)
            .filter(|t| token_valido(t))
            .ok_or_else(|| {
                Erro::novo(
                    contrato::PERFIL_CREDENCIAL_INDISPONIVEL,
                    "O servidor devolveu o token ausente ou mal formado.",
                )
            })?
            .to_owned(),
    );
    m.mascara.registrar(&token);
    let m_bloq = m.clone();
    let feito = tokio::task::spawn_blocking(move || match cli {
        "github" => {
            let r = entrar_github(&rodar_de_verdade, &token);
            drop(token);
            let leitura = ler_github(&rodar_sem_entrada);
            guardar(gestor(), vec![("github", leitura.clone())]);
            (r, leitura)
        }
        _ => match validar_token_wrangler(&rodar_com_env, &token) {
            Ok(leitura) => {
                let r = m_bloq
                    .segredos
                    .guardar_token_cli("wrangler", &token)
                    .map_err(|_| "interno");
                drop(token);
                if r.is_ok() {
                    guardar(gestor(), vec![("wrangler", leitura.clone())]);
                    (Ok(()), leitura)
                } else {
                    let atual = ler_wrangler_do_no(Some(&m_bloq.pastas), Some(&m_bloq.mascara));
                    guardar(gestor(), vec![("wrangler", atual.clone())]);
                    (r, atual)
                }
            }
            Err(falha) => {
                drop(token);
                let atual = ler_wrangler_do_no(Some(&m_bloq.pastas), Some(&m_bloq.mascara));
                guardar(gestor(), vec![("wrangler", atual.clone())]);
                (Err(falha), atual)
            }
        },
    })
    .await;
    let Ok((r, leitura)) = feito else {
        return Ok(json!({"cli": cli, "feito": false, "falha": "interno"}));
    };
    let mut v = json!({
        "cli": cli,
        "feito": r.is_ok() && leitura.estado == Estado::Ok,
        "estado": leitura.estado.como_str(),
    });
    if let Err(f) = r {
        v["falha"] = json!(f);
    }
    if let Some(mo) = leitura.estado.motivo() {
        v["motivo"] = json!(mo.como_str());
    }
    if let Some(c) = leitura.conta {
        v["conta"] = json!(c);
    }
    Ok(v)
}

/// `cli.conferir`: reconfere agora todas as CLIs monitoradas no nó (`github`, `wrangler`) sem
/// esperar o intervalo de 10 min e devolve o retrato `logins_cli` atualizado.
pub async fn comando_conferir(
    m: Arc<crate::nucleo::Motor>,
) -> Result<Value, motor_contrato::contrato::Erro> {
    let res = tokio::task::spawn_blocking(move || {
        let leituras = ler_todas_do_no(Some(&m.pastas), Some(&m.mascara));
        guardar(gestor(), leituras);
        retrato()
    })
    .await;
    Ok(res.unwrap_or_else(|_| retrato()))
}

// ---------------------------------------------------------------------------
// Erro visto na saída de um comando do agente
// ---------------------------------------------------------------------------

/// Trechos de erro de login de CLI na saída de um comando.
pub const ERROS_DE_LOGIN: &[&str] = &[
    "could not read username",
    "gh auth login",
    "not logged into any github hosts",
    "to authenticate, please run",
    "authentication required",
    "authentication failed for 'https://github.com",
    "terminal prompts disabled",
    "wrangler login",
    "please run `wrangler login`",
    "you are not authenticated. please run",
    "set a cloudflare_api_token",
    "authentication error [code: 10000]",
];

/// A saída tem cara de login de CLI faltando.
pub fn parece_erro_de_login(texto: &str) -> bool {
    ERROS_DE_LOGIN.iter().any(|a| contem_sem_caixa(texto, a))
}

/// Chamado com cada pedaço de saída de comando do agente: se parece erro de login, pede uma
/// checagem (o fio respeita o piso de 1 min).
pub fn ao_ver_saida(texto: &str) {
    if parece_erro_de_login(texto) {
        pedir_checagem();
    }
}

fn contem_sem_caixa(palheiro: &str, agulha: &str) -> bool {
    let (p, a) = (palheiro.as_bytes(), agulha.as_bytes());
    !a.is_empty() && p.windows(a.len()).any(|j| j.eq_ignore_ascii_case(a))
}

// ---------------------------------------------------------------------------
// Retrato e fio de checagem
// ---------------------------------------------------------------------------

/// Último estado guardado de uma CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstadoGuardado {
    pub cli: &'static str,
    pub leitura: Leitura,
    /// Desde quando (unix s) o par estado/motivo vale.
    pub desde: u64,
}

/// Junta a leitura nova à guardada: `desde` só muda quando estado ou motivo mudam (o servidor usa
/// `desde` para não repetir o aviso do mesmo episódio).
pub fn juntar(
    anterior: Option<&EstadoGuardado>,
    cli: &'static str,
    nova: Leitura,
    agora: u64,
) -> EstadoGuardado {
    match anterior {
        Some(a) if a.leitura.estado == nova.estado => EstadoGuardado {
            cli,
            leitura: Leitura {
                estado: nova.estado,
                conta: nova.conta.or_else(|| a.leitura.conta.clone()),
            },
            desde: a.desde,
        },
        _ => EstadoGuardado {
            cli,
            leitura: nova,
            desde: agora,
        },
    }
}

/// Bloco `logins_cli` do `no.estado`.
pub fn para_no_estado(conferido_em: Option<u64>, estados: &[EstadoGuardado]) -> Value {
    let clis: Vec<Value> = estados
        .iter()
        .map(|e| {
            let mut v =
                json!({"cli": e.cli, "estado": e.leitura.estado.como_str(), "desde": e.desde});
            if let Some(m) = e.leitura.estado.motivo() {
                v["motivo"] = json!(m.como_str());
            }
            if let Some(c) = &e.leitura.conta {
                v["conta"] = json!(c);
            }
            v
        })
        .collect();
    json!({"conferido_em": conferido_em, "clis": clis})
}

struct ContextoNo {
    pastas: Pastas,
    mascara: Arc<Mascara>,
}

static CONTEXTO_NO: OnceLock<Mutex<Option<ContextoNo>>> = OnceLock::new();

fn contexto_no() -> &'static Mutex<Option<ContextoNo>> {
    CONTEXTO_NO.get_or_init(|| Mutex::new(None))
}

/// Registra as pastas e a máscara do motor para que a checagem de CLI encontre tokens guardados
/// (`cli-wrangler.token`) e mascare eventuais tokens já presentes no arranque. Não sobe o fio de
/// checagem antes de `retrato()`/`pedir_checagem()`.
pub fn configurar(pastas: &Pastas, mascara: &Arc<Mascara>) {
    if let Some(tok) =
        crate::segredos::ler_token_cli_em(&pastas.segredos().join("cli-wrangler.token"))
    {
        mascara.registrar(tok.expor());
    }
    *contexto_no().lock().unwrap_or_else(|e| e.into_inner()) = Some(ContextoNo {
        pastas: pastas.clone(),
        mascara: mascara.clone(),
    });
}

fn ler_wrangler_do_no(pastas_opt: Option<&Pastas>, mascara_opt: Option<&Arc<Mascara>>) -> Leitura {
    let pastas_res = pastas_opt
        .cloned()
        .or_else(|| {
            contexto_no()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|c| c.pastas.clone())
        })
        .or_else(|| Pastas::do_ambiente().ok());
    let token = pastas_res
        .as_ref()
        .and_then(|p| crate::segredos::ler_token_cli_em(&p.segredos().join("cli-wrangler.token")));
    if let Some(tok) = token {
        if let Some(m) = mascara_opt {
            m.registrar(tok.expor());
        } else if let Some(c) = contexto_no()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            c.mascara.registrar(tok.expor());
        }
        return ler_wrangler(&|p, a| rodar_com_env(p, a, &[("CLOUDFLARE_API_TOKEN", tok.expor())]));
    }
    ler_wrangler(&rodar_sem_entrada)
}

#[derive(Default)]
struct Interno {
    estados: Vec<EstadoGuardado>,
    conferido_em: Option<u64>,
    pedido: bool,
}

struct Gestor {
    interno: Mutex<Interno>,
    acordar: Condvar,
}

static GESTOR: OnceLock<Gestor> = OnceLock::new();

fn desligado() -> bool {
    std::env::var(VAR_DESLIGAR)
        .map(|v| matches!(v.trim(), "0" | "nao" | "não" | "desligado"))
        .unwrap_or(false)
}

fn gestor() -> &'static Gestor {
    GESTOR.get_or_init(|| {
        let g = Gestor {
            interno: Mutex::new(Interno {
                pedido: true,
                ..Interno::default()
            }),
            acordar: Condvar::new(),
        };
        if !desligado() {
            let _ = std::thread::Builder::new()
                .name("logins-cli".into())
                .spawn(laco);
        }
        g
    })
}

fn agora_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Pede uma checagem fora do intervalo (erro de login visto num turno).
pub fn pedir_checagem() {
    let g = gestor();
    let mut i = g.interno.lock().unwrap_or_else(|e| e.into_inner());
    i.pedido = true;
    g.acordar.notify_one();
}

/// Último retrato (`no.estado.logins_cli`). A primeira chamada liga o fio de checagem.
pub fn retrato() -> Value {
    let g = gestor();
    let i = g.interno.lock().unwrap_or_else(|e| e.into_inner());
    para_no_estado(i.conferido_em, &i.estados)
}

fn ler_todas_do_no(
    pastas_opt: Option<&Pastas>,
    mascara_opt: Option<&Arc<Mascara>>,
) -> Vec<(&'static str, Leitura)> {
    CLIS.iter()
        .map(|(nome, ler)| {
            let l = match *nome {
                "wrangler" => ler_wrangler_do_no(pastas_opt, mascara_opt),
                _ => ler(&rodar_sem_entrada),
            };
            (*nome, l)
        })
        .collect()
}

fn laco() {
    let Some(g) = GESTOR.get() else { return };
    let mut ultima: Option<Instant> = None;
    loop {
        {
            let mut i = g.interno.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let desde_ultima = ultima.map(|u| u.elapsed());
                let venceu = desde_ultima.is_none_or(|d| d >= INTERVALO);
                let pode_pedida = desde_ultima.is_none_or(|d| d >= PISO_ENTRE_CHECAGENS);
                if venceu || (i.pedido && pode_pedida) {
                    i.pedido = false;
                    break;
                }
                let espera = if i.pedido {
                    PISO_ENTRE_CHECAGENS.saturating_sub(desde_ultima.unwrap_or_default())
                } else {
                    INTERVALO.saturating_sub(desde_ultima.unwrap_or_default())
                };
                i = g
                    .acordar
                    .wait_timeout(i, espera.max(Duration::from_secs(1)))
                    .map(|(i, _)| i)
                    .unwrap_or_else(|e| e.into_inner().0);
            }
        }
        ultima = Some(Instant::now());
        guardar(g, ler_todas_do_no(None, None));
    }
}

/// Junta leituras novas ao retrato guardado (as CLIs que não vieram ficam como estavam).
fn guardar(g: &Gestor, leituras: Vec<(&'static str, Leitura)>) {
    let agora = agora_s();
    let mut i = g.interno.lock().unwrap_or_else(|e| e.into_inner());
    for (cli, l) in leituras {
        let novo = juntar(i.estados.iter().find(|e| e.cli == cli), cli, l, agora);
        match i.estados.iter_mut().find(|e| e.cli == cli) {
            Some(e) => *e = novo,
            None => i.estados.push(novo),
        }
    }
    i.conferido_em = Some(agora);
}

fn rodar_sem_entrada(programa: &str, args: &[&str]) -> Option<Saida> {
    rodar_de_verdade_com_env(programa, args, None, &[])
}

fn rodar_de_verdade(programa: &str, args: &[&str], entrada: Option<&str>) -> Option<Saida> {
    rodar_de_verdade_com_env(programa, args, entrada, &[])
}

fn rodar_com_env(programa: &str, args: &[&str], env_extra: &[(&str, &str)]) -> Option<Saida> {
    rodar_de_verdade_com_env(programa, args, None, env_extra)
}

/// Roda de verdade, como o motor, sem terminal e sem pergunta, com prazo. `entrada` vai pela
/// entrada padrão (fechada logo depois); sem ela, a entrada é nula. `env_extra` só entra no filho.
fn rodar_de_verdade_com_env(
    programa: &str,
    args: &[&str],
    entrada: Option<&str>,
    env_extra: &[(&str, &str)],
) -> Option<Saida> {
    let exe = crate::processo::achar_executavel(programa)?;
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(if entrada.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("WRANGLER_SEND_METRICS", "false")
        .env("WRANGLER_NO_SKILLS_UPDATE_PROMPTS", "true")
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C");
    for (k, v) in env_extra {
        cmd.env(k, v);
    }
    let mut filho = cmd.spawn().ok()?;
    if let Some(e) = entrada {
        // O valor só passa pelo cano; `stdin` cai (fecha) ao fim do bloco.
        if let Some(mut stdin) = filho.stdin.take() {
            let _ = stdin.write_all(e.as_bytes());
            let _ = stdin.write_all(b"\n");
        }
    }
    let ler = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(r) = r {
                let _ = r.take(TETO_SAIDA).read_to_string(&mut s);
            }
            s
        })
    };
    let fio_saida = ler(filho
        .stdout
        .take()
        .map(|o| Box::new(o) as Box<dyn Read + Send>));
    let fio_erro = ler(filho
        .stderr
        .take()
        .map(|o| Box::new(o) as Box<dyn Read + Send>));
    let inicio = Instant::now();
    let codigo = loop {
        match filho.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) if inicio.elapsed() < PRAZO_COMANDO => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = filho.kill();
                let _ = filho.wait();
                break None;
            }
        }
    };
    let mut texto = fio_saida.join().unwrap_or_default();
    let erro = fio_erro.join().unwrap_or_default();
    if !erro.is_empty() {
        texto.push('\n');
        texto.push_str(&erro);
    }
    Some(Saida { codigo, texto })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use std::collections::HashMap;

    fn saida(codigo: i32, texto: &str) -> Option<Saida> {
        Some(Saida {
            codigo: Some(codigo),
            texto: texto.to_owned(),
        })
    }

    /// Roda falso: responde pelo primeiro argumento que casar (programa + args juntos).
    fn falso(
        mapa: HashMap<&'static str, Option<Saida>>,
    ) -> impl Fn(&str, &[&str]) -> Option<Saida> {
        move |p, a| {
            let k = format!("{p} {}", a.join(" "));
            mapa.get(k.as_str()).cloned().unwrap_or(None)
        }
    }

    const JSON_OK: &str = r#"{"hosts":{"github.com":[{"state":"success","active":true,"host":"github.com","login":"robo-time","tokenSource":"/x/hosts.yml","scopes":"gist, read:org, repo","gitProtocol":"https"}]}}"#;
    const JSON_SEM_REPO: &str = r#"{"hosts":{"github.com":[{"state":"success","active":true,"login":"robo","scopes":"gist, read:org, public_repo"}]}}"#;
    const JSON_VAZIO: &str = r#"{"hosts":{}}"#;
    const JSON_INVALIDO: &str = r#"{"hosts":{"github.com":[{"state":"error","active":true,"login":"robo","error":"token inválido"}]}}"#;
    const HELPER: &str = "\n!/usr/bin/gh auth git-credential\n";

    #[test]
    fn github_tudo_certo_e_conta_publica() {
        let r = falso(HashMap::from([
            ("gh auth status --json hosts", saida(0, JSON_OK)),
            (
                "git config --get-all credential.https://github.com.helper",
                saida(0, HELPER),
            ),
        ]));
        let l = ler_github(&r);
        assert_eq!(l.estado, Estado::Ok);
        assert_eq!(l.conta.as_deref(), Some("robo-time"));
    }

    #[test]
    fn github_sem_helper_e_git_sem_credencial() {
        // O caso de produção: gh logado, git sem helper.
        let r = falso(HashMap::from([
            ("gh auth status --json hosts", saida(0, JSON_OK)),
            (
                "git config --get-all credential.https://github.com.helper",
                saida(1, ""),
            ),
            ("git config --get-all credential.helper", saida(1, "")),
        ]));
        assert_eq!(
            ler_github(&r).estado,
            Estado::Pendente(Motivo::GitSemCredencial)
        );
    }

    #[test]
    fn helper_geral_tambem_serve() {
        let r = falso(HashMap::from([
            (
                "git config --get-all credential.https://github.com.helper",
                saida(1, ""),
            ),
            (
                "git config --get-all credential.helper",
                saida(0, "store\n"),
            ),
        ]));
        assert_eq!(git_tem_credencial(&r), Some(true));
    }

    #[test]
    fn helper_so_com_linha_vazia_nao_conta() {
        let r = falso(HashMap::from([
            (
                "git config --get-all credential.https://github.com.helper",
                saida(0, "\n"),
            ),
            ("git config --get-all credential.helper", saida(1, "")),
        ]));
        assert_eq!(git_tem_credencial(&r), Some(false));
    }

    #[test]
    fn git_ausente_e_indeterminado() {
        let r = falso(HashMap::from([(
            "gh auth status --json hosts",
            saida(0, JSON_OK),
        )]));
        assert_eq!(ler_github(&r).estado, Estado::Indeterminado);
    }

    #[test]
    fn github_sem_login_vazio_e_token_invalido() {
        for j in [JSON_VAZIO, JSON_INVALIDO] {
            let r = falso(HashMap::from([(
                "gh auth status --json hosts",
                saida(0, j),
            )]));
            assert_eq!(
                ler_github(&r).estado,
                Estado::Pendente(Motivo::SemLogin),
                "{j}"
            );
        }
    }

    #[test]
    fn github_sem_escopo_repo() {
        let r = falso(HashMap::from([(
            "gh auth status --json hosts",
            saida(0, JSON_SEM_REPO),
        )]));
        assert_eq!(
            ler_github(&r).estado,
            Estado::Pendente(Motivo::SemEscopoRepo)
        );
    }

    #[test]
    fn gh_ausente_nao_avisa() {
        let r = falso(HashMap::new());
        assert_eq!(ler_github(&r).estado, Estado::NaoInstalada);
    }

    #[test]
    fn json_timeout_e_indeterminado() {
        let j = r#"{"hosts":{"github.com":[{"state":"timeout","active":true,"login":"robo"}]}}"#;
        let r = falso(HashMap::from([(
            "gh auth status --json hosts",
            saida(0, j),
        )]));
        assert_eq!(ler_github(&r).estado, Estado::Indeterminado);
    }

    #[test]
    fn gh_antigo_cai_no_texto() {
        let texto = "github.com\n  ✓ Logged in to github.com account robo (/x/hosts.yml)\n  - Active account: true\n  - Token: gho_************\n  - Token scopes: 'gist', 'read:org', 'repo'\n";
        let r = falso(HashMap::from([
            (
                "gh auth status --json hosts",
                saida(1, "unknown flag: --json\n"),
            ),
            ("gh auth status --hostname github.com", saida(0, texto)),
            (
                "git config --get-all credential.https://github.com.helper",
                saida(0, HELPER),
            ),
        ]));
        let l = ler_github(&r);
        assert_eq!(l.estado, Estado::Ok);
        assert_eq!(l.conta.as_deref(), Some("robo"));
    }

    #[test]
    fn texto_sem_login_e_sem_repo() {
        let sem = Saida {
            codigo: Some(1),
            texto: "You are not logged into any GitHub hosts. To log in, run: gh auth login".into(),
        };
        assert_eq!(
            interpretar_gh_texto(&sem).estado,
            Estado::Pendente(Motivo::SemLogin)
        );
        let sem_repo = Saida {
            codigo: Some(0),
            texto: "  ✓ Logged in to github.com as robo (oauth_token)\n  ✓ Token scopes: gist, read:org\n".into(),
        };
        assert_eq!(
            interpretar_gh_texto(&sem_repo).estado,
            Estado::Pendente(Motivo::SemEscopoRepo)
        );
    }

    #[test]
    fn escopo_ausente_nao_acusa() {
        assert_eq!(escopo_para_estado(None), Estado::Ok);
        assert_eq!(escopo_para_estado(Some("")), Estado::Ok);
        assert_eq!(escopo_para_estado(Some("'repo'")), Estado::Ok);
        assert_eq!(
            escopo_para_estado(Some("public_repo, repo:status")),
            Estado::Pendente(Motivo::SemEscopoRepo)
        );
    }

    #[test]
    fn retrato_nao_leva_token_nem_saida() {
        let texto =
            "Logged in to github.com account robo\nToken: gho_SEGREDO123\nToken scopes: 'repo'";
        let l = interpretar_gh_texto(&Saida {
            codigo: Some(0),
            texto: texto.into(),
        });
        let e = juntar(None, "github", l, 10);
        let v = para_no_estado(Some(10), &[e]).to_string();
        assert!(!v.contains("gho_"), "{v}");
        assert!(!v.contains("SEGREDO"), "{v}");
    }

    #[test]
    fn login_limpo_corta_o_que_nao_e_login() {
        assert_eq!(login_limpo("robo-1\"><x"), "robo-1x");
    }

    #[test]
    fn desde_so_muda_quando_o_estado_muda() {
        let pend = Leitura {
            estado: Estado::Pendente(Motivo::GitSemCredencial),
            conta: Some("robo".into()),
        };
        let a = juntar(None, "github", pend.clone(), 100);
        let b = juntar(Some(&a), "github", pend, 200);
        assert_eq!(b.desde, 100);
        let c = juntar(
            Some(&b),
            "github",
            Leitura {
                estado: Estado::Ok,
                conta: None,
            },
            300,
        );
        assert_eq!(c.desde, 300);
        let v = para_no_estado(Some(300), &[b]);
        assert_eq!(v["clis"][0]["estado"], "pendente");
        assert_eq!(v["clis"][0]["motivo"], "git_sem_credencial");
        assert_eq!(v["clis"][0]["desde"], 100);
    }

    #[test]
    fn entrar_github_manda_o_token_so_pela_entrada() {
        use std::sync::Mutex;
        let vistos: Mutex<Vec<(String, Option<String>)>> = Mutex::new(Vec::new());
        let rodar = |p: &str, a: &[&str], e: Option<&str>| {
            vistos
                .lock()
                .unwrap()
                .push((format!("{p} {}", a.join(" ")), e.map(str::to_owned)));
            saida(0, "")
        };
        let token = "ghp_TOKENDETESTE1234567890";
        assert_eq!(entrar_github(&rodar, token), Ok(()));
        let v = vistos.lock().unwrap();
        assert_eq!(v.len(), 2);
        assert!(v[0].0.ends_with("--with-token"), "{}", v[0].0);
        assert_eq!(v[0].1.as_deref(), Some(token));
        assert_eq!(v[1].0, "gh auth setup-git --hostname github.com");
        assert!(v[1].1.is_none());
        assert!(v.iter().all(|(args, _)| !args.contains(token)));
    }

    #[test]
    fn entrar_github_falhas() {
        let recusa = |_: &str, a: &[&str], _: Option<&str>| {
            if a.contains(&"login") {
                saida(
                    1,
                    "error validating token: missing required scope 'read:org'",
                )
            } else {
                saida(0, "")
            }
        };
        assert_eq!(entrar_github(&recusa, "x"), Err("token_sem_escopo"));
        let setup = |_: &str, a: &[&str], _: Option<&str>| {
            if a.contains(&"setup-git") {
                saida(1, "")
            } else {
                saida(0, "")
            }
        };
        assert_eq!(entrar_github(&setup, "x"), Err("setup_git_falhou"));
        let sem = |_: &str, _: &[&str], _: Option<&str>| None;
        assert_eq!(entrar_github(&sem, "x"), Err("gh_ausente"));
    }

    #[test]
    fn token_e_bilhete() {
        assert!(token_valido("ghp_abcdefghijklmnopqrstu"));
        assert!(!token_valido("curto"));
        assert!(!token_valido("ghp_abcdefghij klmnopqrstu"));
        assert!(!token_valido("ghp_abcdefghijklmnopqrstu\n"));
        assert!(bilhete_valido("lc-0123456789abcdef"));
        assert!(!bilhete_valido("curto"));
        assert!(!bilhete_valido("lc-0123456789abcdef/../x"));
    }

    #[test]
    fn erros_de_login_na_saida() {
        assert!(parece_erro_de_login(
            "fatal: could not read Username for 'https://github.com': No such device or address"
        ));
        assert!(parece_erro_de_login(
            "To get started with GitHub CLI, please run:  gh auth login"
        ));
        assert!(parece_erro_de_login("remote: Authentication required."));
        assert!(parece_erro_de_login(
            "You are not authenticated. Please run `wrangler login`."
        ));
        assert!(parece_erro_de_login(
            "You are not logged into any GitHub hosts. To log in, run: gh auth login"
        ));
        assert!(parece_erro_de_login(
            "In a non-interactive environment, it's necessary to set a CLOUDFLARE_API_TOKEN environment variable"
        ));
        assert!(parece_erro_de_login("Authentication error [code: 10000]"));
        assert!(!parece_erro_de_login("Everything up-to-date"));
        assert!(!parece_erro_de_login(""));
    }

    #[test]
    fn wrangler_json_logado_deslogado_e_rede() {
        let ok_multiline = "{\n  \"loggedIn\": true,\n  \"authType\": \"User API Token\",\n  \"email\": \"dev@exemplo.com\",\n  \"accounts\": [{\"name\": \"Conta Exemplo\", \"id\": \"abc123\"}]\n}\n";
        let r_ok = falso(HashMap::from([(
            "wrangler whoami --json",
            saida(0, ok_multiline),
        )]));
        let l_ok = ler_wrangler(&r_ok);
        assert_eq!(l_ok.estado, Estado::Ok);
        assert_eq!(l_ok.conta.as_deref(), Some("Conta Exemplo"));

        // Sem nome de conta, cai no e-mail sanitizado.
        let ok_email = r#"{"loggedIn":true,"authType":"User API Token","email":"dev@exemplo.com","accounts":[]}"#;
        let r_email = falso(HashMap::from([(
            "wrangler whoami --json",
            saida(0, ok_email),
        )]));
        assert_eq!(
            ler_wrangler(&r_email).conta.as_deref(),
            Some("dev@exemplo.com")
        );

        let r_deslogado = falso(HashMap::from([(
            "wrangler whoami --json",
            saida(1, "\n{\"loggedIn\":false}\n"),
        )]));
        assert_eq!(
            ler_wrangler(&r_deslogado).estado,
            Estado::Pendente(Motivo::SemLogin)
        );

        let r_ausente = falso(HashMap::new());
        assert_eq!(ler_wrangler(&r_ausente).estado, Estado::NaoInstalada);

        let r_rede = falso(HashMap::from([(
            "wrangler whoami --json",
            saida(1, "TypeError: fetch failed (ENOTFOUND api.cloudflare.com)"),
        )]));
        assert_eq!(ler_wrangler(&r_rede).estado, Estado::Indeterminado);
    }

    #[test]
    fn wrangler_antigo_cai_no_texto() {
        let texto = "Getting User settings...\n👋 You are logged in with an User API Token, associated with the email dev@exemplo.com.\n";
        let r = falso(HashMap::from([
            (
                "wrangler whoami --json",
                saida(1, "Unknown argument: json\n"),
            ),
            ("wrangler whoami", saida(0, texto)),
        ]));
        let l = ler_wrangler(&r);
        assert_eq!(l.estado, Estado::Ok);
        assert_eq!(l.conta.as_deref(), Some("dev@exemplo.com"));
    }

    #[test]
    fn validar_token_wrangler_passa_so_no_ambiente() {
        use std::sync::Mutex;
        type ChamadaEnv = (String, Vec<(String, String)>);
        let vistos: Mutex<Vec<ChamadaEnv>> = Mutex::new(Vec::new());
        let token = "cfut_TOKENDETESTE1234567890abcdef";
        let rodar = |p: &str, a: &[&str], env: &[(&str, &str)]| {
            vistos.lock().unwrap().push((
                format!("{p} {}", a.join(" ")),
                env.iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            ));
            saida(
                0,
                r#"{"loggedIn":true,"authType":"User API Token","accounts":[{"name":"Conta Exemplo","id":"1"}]}"#,
            )
        };
        let l = validar_token_wrangler(&rodar, token).unwrap();
        assert_eq!(l.estado, Estado::Ok);
        assert_eq!(l.conta.as_deref(), Some("Conta Exemplo"));
        let v = vistos.lock().unwrap();
        assert_eq!(v.len(), 1);
        assert!(!v[0].0.contains(token));
        assert_eq!(
            v[0].1,
            vec![("CLOUDFLARE_API_TOKEN".to_owned(), token.to_owned())]
        );

        let recusa = |_: &str, _: &[&str], _: &[(&str, &str)]| {
            saida(1, "Authentication error [code: 10000]")
        };
        assert_eq!(
            validar_token_wrangler(&recusa, token),
            Err("wrangler_recusou_token")
        );

        let rede = |_: &str, _: &[&str], _: &[(&str, &str)]| {
            saida(1, "Error: ETIMEDOUT connecting to api.cloudflare.com")
        };
        assert_eq!(
            validar_token_wrangler(&rede, token),
            Err("wrangler_indisponivel")
        );

        let ausente = |_: &str, _: &[&str], _: &[(&str, &str)]| None;
        assert_eq!(
            validar_token_wrangler(&ausente, token),
            Err("wrangler_ausente")
        );
    }
}
