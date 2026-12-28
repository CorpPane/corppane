//! Processo do agente: ambiente, grupo de processos e encerramento
//! (M-43, M-44, M-45, M-51, M-53, M-70, M-74, M-77).
//!
//! Cada sessão sobe o agente numa sessão Unix nova (`setsid`): o processo
//! do agente é o líder do grupo e da sessão, e todos os filhos herdam isso.
//! "Matar" (M-74) manda SIGKILL ao grupo e a todo processo cuja sessão Unix
//! é a do agente, o que pega também os filhos que mudaram de grupo. Quem
//! chama `setsid` de novo escapa: isso só o grupo do sistema com teto
//! (cgroup, M-53) resolve, e ele cai no M-77 nesta entrega.
//!
//! M-70: por padrão o processo nasce com `no_new_privs`, salvo liberação
//! explícita na política.
//!
//! Ponto de encaixe do M-53/M-76: o trait `Isolamento`. Nesta entrega só
//! existe `SemIsolamento`, que diz em `no.estado` que não impõe limites.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::agentes::Entrada;
use crate::segredos::Segredo;
use crate::sistema::processos::{Atual, Processos};

/// M-53, M-76, M-77: o que o motor consegue impor nesta máquina.
pub trait Isolamento: Send + Sync {
    /// Teto por sessão (memória, processador, processos).
    fn por_sessao(&self) -> bool;
    /// Teto do nó inteiro.
    fn no(&self) -> bool;
    fn motivo(&self) -> Option<String>;
    /// Sem os tetos, a política pode liberar abrir sessão mesmo assim
    /// (M-77)? No esqueleto do Windows, não.
    fn liberavel(&self) -> bool {
        true
    }
}

/// Sem grupo de processos com teto (cgroup delegado). O motor só abre
/// sessão com liberação explícita na política (M-77).
pub struct SemIsolamento {
    motivo: String,
    liberavel: bool,
}

impl SemIsolamento {
    /// O que o sistema desta compilação diz (`sistema::isolamento`).
    pub fn conferir() -> Self {
        use crate::sistema::isolamento::{Atual, Tetos};
        Self::de(Atual::conferir())
    }

    pub fn de(r: Result<(), crate::sistema::isolamento::SemTetos>) -> Self {
        match r {
            Err(s) => SemIsolamento {
                motivo: s.motivo,
                liberavel: s.liberavel,
            },
            // O sistema teria os tetos, mas o motor ainda não os aplica.
            Ok(()) => SemIsolamento {
                motivo: "limites de recurso não impostos: o motor ainda não os aplica (M-53)"
                    .into(),
                liberavel: true,
            },
        }
    }
}

impl Isolamento for SemIsolamento {
    fn por_sessao(&self) -> bool {
        false
    }
    fn no(&self) -> bool {
        false
    }
    fn motivo(&self) -> Option<String> {
        Some(self.motivo.clone())
    }
    fn liberavel(&self) -> bool {
        self.liberavel
    }
}

pub fn limites_para_no_estado(i: &dyn Isolamento) -> Value {
    json!({"por_sessao": i.por_sessao(), "no": i.no(), "motivo": i.motivo()})
}

/// M-77: abre sessão? Com os tetos, sim; sem eles, só com a liberação da
/// política, e só onde a falta é liberável.
pub fn abrir_permitido(i: &dyn Isolamento, liberado_pela_politica: bool) -> bool {
    i.por_sessao() || (liberado_pela_politica && i.liberavel())
}

#[cfg(unix)]
fn eh_executavel(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata()
        .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

#[cfg(not(unix))]
fn eh_executavel(p: &Path) -> bool {
    p.is_file()
}

/// Procura o executável em `path` e, se não achar, nas pastas padrão de adaptadores do CorpPane
/// (`XDG_DATA_HOME`, diretório irmão `adaptadores/`, `/usr/local/lib/motor-clis/bin`,
/// `/opt/corppane/adaptadores` e diretórios padrão de usuário sob `HOME`).
fn achar_executavel_em(
    nome: &str,
    path: Option<&OsStr>,
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if nome.contains('/') {
        let p = PathBuf::from(nome);
        return p.is_file().then_some(p);
    }
    if nome.is_empty() || nome == "." || nome == ".." || nome.contains('\\') {
        return None;
    }
    if let Some(p) = path
        && let Some(achado) = std::env::split_paths(p)
            .map(|d| d.join(nome))
            .find(|cand| cand.is_file())
    {
        return Some(achado);
    }
    let mut extras: Vec<PathBuf> = Vec::new();
    if let Some(xdg) = xdg_data_home
        && !xdg.is_empty()
    {
        let base = Path::new(xdg);
        extras.push(base.join("adaptadores").join("bin").join(nome));
        extras.push(base.join("adaptadores").join(nome).join(nome));
        if let Some(pai) = base.parent() {
            extras.push(pai.join("adaptadores").join("bin").join(nome));
            extras.push(pai.join("adaptadores").join(nome).join(nome));
        }
    }
    extras.push(PathBuf::from("/usr/local/lib/motor-clis/bin").join(nome));
    extras.push(PathBuf::from("/opt/corppane/adaptadores/bin").join(nome));
    extras.push(
        PathBuf::from("/opt/corppane/adaptadores")
            .join(nome)
            .join(nome),
    );
    if let Some(h) = home
        && !h.is_empty()
    {
        let base = Path::new(h);
        extras.push(base.join(".local/bin").join(nome));
        extras.push(base.join(".npm-global/bin").join(nome));
        extras.push(base.join(".opencode/bin").join(nome));
        extras.push(base.join(".antigravity/bin").join(nome));
        extras.push(base.join(".antigravity").join(nome));
    }
    extras.into_iter().find(|cand| eh_executavel(cand))
}

/// Acha o executável: caminho com `/` vale como está; senão procura no PATH e nas pastas padrão
/// de adaptadores do CorpPane.
pub fn achar_executavel(nome: &str) -> Option<PathBuf> {
    achar_executavel_em(
        nome,
        std::env::var_os("PATH").as_deref(),
        std::env::var_os("XDG_DATA_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

/// O que vai no ambiente do agente. Não tem `Debug`: a chave do perfil vai
/// à parte (`segredo`) e só vira texto no ambiente do processo filho.
/// Ao sair de escopo, os valores de `vars` (incluindo eventuais senhas de
/// servidor interno por sessão) são zerados em memória.
pub struct AmbienteAgente {
    pub vars: BTreeMap<OsString, OsString>,
    /// Variável e valor da chave de API do perfil (M-43).
    pub segredo: Option<(OsString, Segredo)>,
}

impl Drop for AmbienteAgente {
    fn drop(&mut self) {
        for (_, v) in std::mem::take(&mut self.vars) {
            crate::segredos::apagar_bytes(v.into_encoded_bytes());
        }
    }
}

/// P0: gera senha aleatória CSPRNG (256 bits em base64url sem padding) protegida
/// por `Zeroizing` para autenticar servidores HTTP internos de agentes (ex.:
/// `OPENCODE_SERVER_PASSWORD` no `opencode acp`). Nunca deve ir para log, SQLite ou SSE.
pub fn gerar_senha_servidor_sessao() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    if getrandom::fill(&mut *bytes).is_err() {
        let u1 = uuid::Uuid::new_v4();
        let u2 = uuid::Uuid::new_v4();
        bytes[..16].copy_from_slice(u1.as_bytes());
        bytes[16..].copy_from_slice(u2.as_bytes());
    }
    Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(*bytes))
}

/// P0: gera usuário aleatório por sessão protegido por `Zeroizing` para
/// acompanhar a senha do servidor interno do agente (ex.: `OPENCODE_SERVER_USERNAME`).
pub fn gerar_usuario_servidor_sessao() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 12]);
    if getrandom::fill(&mut *bytes).is_err() {
        let u = uuid::Uuid::new_v4();
        bytes.copy_from_slice(&u.as_bytes()[..12]);
    }
    let sufixo = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(*bytes);
    Zeroizing::new(format!("corppane-{sufixo}"))
}

fn e_pasta_nova(e: &Entrada, var: &str) -> bool {
    e.credenciais.pastas_novas.iter().any(|v| v == var)
}

fn sobrescreve_casa_ou_xdg(e: &Entrada) -> bool {
    matches!(
        e.credenciais.pasta_config_variavel.as_deref(),
        Some("HOME" | "XDG_CONFIG_HOME")
    ) || e.credenciais.pastas_extras.contains_key("HOME")
        || e.credenciais.pastas_extras.contains_key("XDG_CONFIG_HOME")
}

fn var_nao_vazia(vars: &BTreeMap<OsString, OsString>, chave: &str) -> bool {
    vars.get(&OsString::from(chave))
        .is_some_and(|v| !v.is_empty())
}

fn var_caminho_absoluto(vars: &BTreeMap<OsString, OsString>, chave: &str) -> Option<PathBuf> {
    let v = vars.get(&OsString::from(chave))?;
    if v.is_empty() {
        return None;
    }
    let p = PathBuf::from(v);
    p.is_absolute().then_some(p)
}

/// Resolve os caminhos de configuração global do `gh` e do `git` no ambiente do motor,
/// antes que agentes que isolam `HOME`/`XDG_CONFIG_HOME` (ex.: `antigravity`, `gemini`,
/// `opencode`) sobrescrevam essas variáveis para a pasta do perfil ou da sessão.
fn preservar_config_gh_e_git_do_motor(e: &Entrada, vars: &mut BTreeMap<OsString, OsString>) {
    if !sobrescreve_casa_ou_xdg(e) {
        return;
    }
    let permitido = |nome: &str| {
        let k = OsString::from(nome);
        !e.ambiente.remover.iter().any(|r| casa_remocao_env(&k, r))
    };
    #[cfg(windows)]
    let home =
        var_caminho_absoluto(vars, "HOME").or_else(|| var_caminho_absoluto(vars, "USERPROFILE"));
    #[cfg(not(windows))]
    let home = var_caminho_absoluto(vars, "HOME");
    let xdg = var_caminho_absoluto(vars, "XDG_CONFIG_HOME");

    if permitido("GH_CONFIG_DIR") && !var_nao_vazia(vars, "GH_CONFIG_DIR") {
        let gh_dir = xdg.as_ref().map(|p| p.join("gh")).or_else(|| {
            #[cfg(windows)]
            {
                var_caminho_absoluto(vars, "AppData")
                    .or_else(|| var_caminho_absoluto(vars, "APPDATA"))
                    .map(|p| p.join("GitHub CLI"))
                    .or_else(|| home.as_ref().map(|h| h.join(".config").join("gh")))
            }
            #[cfg(not(windows))]
            {
                home.as_ref().map(|h| h.join(".config").join("gh"))
            }
        });
        if let Some(dir) = gh_dir {
            vars.insert(OsString::from("GH_CONFIG_DIR"), dir.into_os_string());
        }
    }

    if permitido("GIT_CONFIG_GLOBAL") && !var_nao_vazia(vars, "GIT_CONFIG_GLOBAL") {
        // Mesma precedência do `git config --global` / `gh auth setup-git`:
        // `$HOME/.gitconfig` quando existe; senão `$XDG_CONFIG_HOME/git/config` quando existe;
        // se nenhum existe ainda, `$HOME/.gitconfig` (onde `gh auth setup-git` vai gravar).
        let home_cfg = home.as_ref().map(|h| h.join(".gitconfig"));
        let xdg_cfg = xdg.as_ref().map(|x| x.join("git").join("config"));
        let git_cfg = if home_cfg.as_ref().is_some_and(|p| p.is_file()) {
            home_cfg
        } else if xdg_cfg.as_ref().is_some_and(|p| p.is_file()) {
            xdg_cfg
        } else {
            home_cfg.or(xdg_cfg)
        };
        if let Some(arq) = git_cfg {
            vars.insert(OsString::from("GIT_CONFIG_GLOBAL"), arq.into_os_string());
        }
    }
}

/// Confere se uma variável de ambiente casa uma regra de `ambiente.remover`
/// (igualdade exata ou prefixo com sufixo curinga `*`, ex.: `CLOUDSDK_*`).
pub fn casa_remocao_env(chave: &std::ffi::OsStr, regra: &str) -> bool {
    if let Some(prefixo) = regra.strip_suffix('*') {
        !prefixo.is_empty() && chave.to_string_lossy().starts_with(prefixo)
    } else {
        chave == regra
    }
}

/// Cache único de pacotes do nó (tarefa 10, 23/12/2026). Os caches do `npm`
/// (`_cacache`) e o store do `pnpm` são endereçados por hash de conteúdo e
/// conferidos na leitura (sha512 / `verify-store-integrity`); não guardam
/// token nem `.npmrc` (esses ficam no `HOME` do perfil, que segue isolado).
/// Em vez de repetir GBs por perfil, as sessões de todos os perfis **deste
/// nó** apontam para `<dados do motor>/cache-pacotes/{npm,pnpm/store}`.
///
/// Fronteira: o nó roda com um só usuário do SO e todos os perfis já são do
/// mesmo uid (`0700` do motor), então dividir o cache por perfil não isolaria
/// nada a mais; pessoas diferentes ficam em nós (usuários do SO) diferentes, e
/// cada nó tem a própria pasta de dados, logo o próprio cache. A pasta comum é
/// recusada se for link simbólico, arquivo ou de outro dono.
///
/// Não mexe quando o ambiente do motor ou a tabela (`ambiente.fixar`) já
/// trazem a variável (em qualquer caixa), quando a tabela manda tirá-la
/// (`ambiente.remover`), quando `MOTOR_CACHE_PACOTES` é `0`/`desligado`, ou
/// quando a pasta comum não está pronta (falha fechada: o agente usa o cache
/// do próprio perfil, como antes).
pub const VAR_CACHE_NPM: &str = "npm_config_cache";
/// `pnpm` até a 9 lê `npm_config_store_dir`; da 10 em diante, `pnpm_config_store_dir`.
pub const VARS_STORE_PNPM: [&str; 2] = ["npm_config_store_dir", "pnpm_config_store_dir"];

/// `<dados do motor>/cache-pacotes` a partir de `<dados do motor>/perfis/<perfil>/config`.
/// `None` se a pasta do perfil não tem essa forma.
pub fn raiz_cache_pacotes(pasta_config: &Path) -> Option<PathBuf> {
    if pasta_config.file_name()? != "config" {
        return None;
    }
    let perfis = pasta_config.parent()?.parent()?;
    if perfis.file_name()? != "perfis" {
        return None;
    }
    Some(perfis.parent()?.join("cache-pacotes"))
}

pub fn cache_pacotes_desligado(vars: &BTreeMap<OsString, OsString>) -> bool {
    vars.get(&OsString::from("MOTOR_CACHE_PACOTES"))
        .map(|v| v.to_string_lossy().trim().to_ascii_lowercase())
        .is_some_and(|v| {
            matches!(
                v.as_str(),
                "0" | "nao" | "não" | "desligado" | "false" | "off"
            )
        })
}

/// Pasta que existe, é pasta de verdade (não link) e é do uid do motor.
fn pasta_comum_pronta(p: &Path) -> bool {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                // SAFETY: `geteuid` não falha nem tem pré-condição.
                m.uid() == unsafe { libc::geteuid() }
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
        _ => false,
    }
}

/// Os pares `variável -> caminho` do cache comum que entram no ambiente `vars`
/// (já com `fixar` e o ambiente do motor aplicados). Vazio quando não se aplica.
/// Quem chama confere antes `cache_pacotes_desligado` no ambiente do motor.
pub fn cache_pacotes_para(
    e: &Entrada,
    vars: &BTreeMap<OsString, OsString>,
    pasta_config: &Path,
) -> Vec<(&'static str, PathBuf)> {
    let Some(raiz) = raiz_cache_pacotes(pasta_config) else {
        return Vec::new();
    };
    let explicita = |nome: &str| {
        vars.iter()
            .any(|(k, v)| !v.is_empty() && k.to_string_lossy().eq_ignore_ascii_case(nome))
    };
    let removida = |nome: &str| {
        let k = OsString::from(nome);
        e.ambiente.remover.iter().any(|r| casa_remocao_env(&k, r))
    };
    let mut v = Vec::new();
    let npm = raiz.join("npm");
    if !explicita(VAR_CACHE_NPM) && !removida(VAR_CACHE_NPM) && pasta_comum_pronta(&npm) {
        v.push((VAR_CACHE_NPM, npm));
    }
    let store = raiz.join("pnpm").join("store");
    if !VARS_STORE_PNPM.iter().any(|n| explicita(n) || removida(n)) && pasta_comum_pronta(&store) {
        for n in VARS_STORE_PNPM {
            v.push((n, store.clone()));
        }
    }
    v
}

/// Cria (best-effort) `cache-pacotes/{npm,pnpm/store}` com `0o700`, recusando
/// link simbólico, arquivo no lugar ou pasta de outro dono.
pub fn preparar_cache_pacotes(pasta_config: &Path) -> std::io::Result<()> {
    let Some(raiz) = raiz_cache_pacotes(pasta_config) else {
        return Ok(());
    };
    for p in [
        raiz.clone(),
        raiz.join("npm"),
        raiz.join("pnpm"),
        raiz.join("pnpm").join("store"),
    ] {
        pasta_privada(&p)?;
        if !pasta_comum_pronta(&p) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} não é do dono do motor", p.display()),
            ));
        }
    }
    Ok(())
}

impl AmbienteAgente {
    /// Parte do ambiente do motor, tira as variáveis da tabela (M-51, M-43),
    /// fixa as da tabela e põe a chave, a pasta do perfil (M-43, M-44) e as
    /// pastas efêmeras da sessão (`pastas_novas`, M-47).
    /// Monta o ambiente limpo de uma sessão do agente (`variante = None`).
    pub fn montar(
        e: &Entrada,
        chave: Option<&Segredo>,
        pasta_config: &Path,
        pasta_sessao: Option<&Path>,
        marca_sessao: &str,
    ) -> Self {
        Self::montar_com_variante(e, chave, None, pasta_config, pasta_sessao, marca_sessao)
    }

    /// Monta o ambiente limpo de uma sessão do agente, escolhendo a variável de chave
    /// de API conforme `variante` (ex.: `gemini` -> `GEMINI_API_KEY` no OpenCode V2).
    pub fn montar_com_variante(
        e: &Entrada,
        chave: Option<&Segredo>,
        variante: Option<&str>,
        pasta_config: &Path,
        pasta_sessao: Option<&Path>,
        marca_sessao: &str,
    ) -> Self {
        Self::montar_de_ambiente(
            e,
            std::env::vars_os(),
            chave,
            variante,
            pasta_config,
            pasta_sessao,
            marca_sessao,
        )
    }

    /// O mesmo que `montar_com_variante`, partindo do ambiente `de` em vez do ambiente do
    /// motor (Leo: o teste prova que a chave que vem de fora não passa ao agente).
    pub fn montar_de_ambiente(
        e: &Entrada,
        de: impl IntoIterator<Item = (OsString, OsString)>,
        chave: Option<&Segredo>,
        variante: Option<&str>,
        pasta_config: &Path,
        pasta_sessao: Option<&Path>,
        marca_sessao: &str,
    ) -> Self {
        let mut vars: BTreeMap<OsString, OsString> = de.into_iter().collect();
        vars.retain(|k, _| !e.ambiente.remover.iter().any(|r| casa_remocao_env(k, r)));
        // Variáveis do próprio motor que não são do agente.
        let cache_desligado = cache_pacotes_desligado(&vars);
        vars.retain(|k, _| !k.to_string_lossy().starts_with("MOTOR_"));
        // REC-23 (revisão 02/12/2026): retenção longa de histórico (3650 dias),
        // limpeza automática desligada e janela configurável de auto-compactação
        // (padrão 400k tokens em vez de desligar toda auto-compactação).
        // Vai por cima do ambiente herdado do motor e antes do `fixar` da tabela.
        vars.insert(
            OsString::from("CLAUDE_CODE_CLEANUP_PERIOD_DAYS"),
            OsString::from(e.retencao.dias.to_string()),
        );
        if e.retencao.desligar_auto_compactacao {
            vars.remove(&OsString::from("CLAUDE_CODE_AUTO_COMPACT_WINDOW"));
            vars.insert(
                OsString::from("CLAUDE_CODE_DISABLE_AUTO_COMPACT"),
                OsString::from("1"),
            );
            vars.insert(OsString::from("DISABLE_AUTO_COMPACT"), OsString::from("1"));
        } else {
            vars.remove(&OsString::from("CLAUDE_CODE_DISABLE_AUTO_COMPACT"));
            vars.remove(&OsString::from("DISABLE_AUTO_COMPACT"));
            if let Some(janela) = e.retencao.janela_auto_compactacao_tokens.filter(|&n| n > 0) {
                vars.insert(
                    OsString::from("CLAUDE_CODE_AUTO_COMPACT_WINDOW"),
                    OsString::from(janela.to_string()),
                );
            }
        }
        if e.retencao.desligar_limpeza_automatica {
            vars.insert(
                OsString::from("DISABLE_HISTORY_CLEANUP"),
                OsString::from("1"),
            );
        }
        for (k, v) in &e.ambiente.fixar {
            vars.insert(k.into(), v.into());
        }
        // C10-07.8: opções que forçam guarda em arquivo em vez do cofre do SO.
        for (k, v) in &e.credenciais.guarda_em_arquivo {
            vars.insert(k.into(), v.into());
        }
        let dbus_fixado = e.ambiente.fixar.contains_key("DBUS_SESSION_BUS_ADDRESS")
            || e.credenciais
                .guarda_em_arquivo
                .contains_key("DBUS_SESSION_BUS_ADDRESS");
        if chave.is_none() && e.credenciais.login_no_agente_permitido && !dbus_fixado {
            vars.insert(
                OsString::from("DBUS_SESSION_BUS_ADDRESS"),
                OsString::from("unix:path=/nonexistent"),
            );
        }
        for var_v in e.credenciais.chave_api_variaveis_por_variante.values() {
            vars.remove(&OsString::from(var_v));
        }
        let segredo = match (e.variavel_chave_api(variante), chave) {
            (Some(var), Some(c)) => {
                vars.remove(&OsString::from(var));
                Some((OsString::from(var), Segredo::novo(c.expor().to_owned())))
            }
            _ => None,
        };
        // Antes de isolar `HOME`/`XDG_CONFIG_HOME` no perfil ou na sessão, preserva o acesso
        // do agente ao login de CLI do nó (`gh` e `git`, gravados no ambiente do motor).
        preservar_config_gh_e_git_do_motor(e, &mut vars);
        if let Some(var) = &e.credenciais.pasta_config_variavel {
            vars.insert(var.into(), pasta_config.as_os_str().to_owned());
        }
        // M-44 / M-47: pastas extras persistentes ficam na pasta do perfil;
        // as de `pastas_novas` ficam isoladas na pasta da sessão (sem tocar no
        // perfil compartilhado). Sem `pasta_sessao`, falha fechada removendo a
        // variável para não herdar a do ambiente do motor nem usar o perfil.
        for (var, sub) in &e.credenciais.pastas_extras {
            if e_pasta_nova(e, var) {
                match pasta_sessao {
                    Some(ps) => {
                        vars.insert(var.into(), ps.join(sub).into_os_string());
                    }
                    None => {
                        vars.remove(&OsString::from(var));
                    }
                }
            } else {
                vars.insert(var.into(), pasta_config.join(sub).into_os_string());
            }
        }
        // P0: agentes que sobem servidor HTTP interno (ex.: `opencode acp`) recebem
        // senha (e usuário, se declarado na tabela) aleatória por sessão em `Zeroizing`,
        // somente no ambiente do processo do agente (nunca em log, SQLite ou SSE).
        if let Some(var_senha) = e
            .fatos_medidos
            .get("servidor_http_interno_senha_var")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let senha = gerar_senha_servidor_sessao();
            vars.insert(OsString::from(var_senha), OsString::from(senha.as_str()));
            if let Some(var_usuario) = e
                .fatos_medidos
                .get("servidor_http_interno_usuario_var")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let usuario = gerar_usuario_servidor_sessao();
                vars.insert(
                    OsString::from(var_usuario),
                    OsString::from(usuario.as_str()),
                );
            }
        }
        // Tarefa 10: caches de pacotes (npm/pnpm) comuns a todos os perfis do nó;
        // `HOME`, `XDG_*` e `.npmrc` seguem no perfil/sessão.
        for (k, p) in (!cache_desligado)
            .then(|| cache_pacotes_para(e, &vars, pasta_config))
            .unwrap_or_default()
        {
            vars.insert(k.into(), p.into_os_string());
        }
        // Marca sem segredo que identifica os processos da sessão.
        vars.insert("MOTOR_SESSAO".into(), marca_sessao.into());
        AmbienteAgente { vars, segredo }
    }

    /// F8 (§2.9): configura o ambiente do processo para falar com o ouvinte local de repasse.
    /// Escreve o endereço base e a chave fictícia fixa (`repasse`) nas variáveis do fornecedor
    /// e garante que nenhum segredo real do cofre vai para o processo do agente.
    pub fn aplicar_repasse(&mut self, e: &Entrada, url_base: &str) {
        self.segredo = None;
        if let Some(rep) = &e.repasse {
            self.vars.insert(
                OsString::from(&rep.base_url_variavel),
                OsString::from(url_base),
            );
        }
        if let Some(var_chave) = &e.credenciais.chave_api_variavel {
            self.vars.insert(
                OsString::from(var_chave),
                OsString::from(crate::contrato::REPASSE_CHAVE_FICTICIA),
            );
        }
    }
}

/// Pasta privada do perfil: criada 0o700 se falta (com as de cima), posta
/// em 0o700 se existe com outro modo. Já privada, o motor não toca nela (a
/// pasta do login da pessoa, P-26). Link simbólico ou arquivo no lugar é
/// recusado.
fn pasta_privada(p: &Path) -> std::io::Result<()> {
    let recusa = |o_que: &str| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} {o_que}", p.display()),
        )
    };
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => Err(recusa("é link simbólico")),
        Ok(m) if !m.is_dir() => Err(recusa("não é pasta")),
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if m.permissions().mode() & 0o7777 != 0o700 {
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
                }
            }
            #[cfg(not(unix))]
            let _ = m;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(p)
        }
        Err(e) => Err(e),
    }
}

/// Apaga o que houver em `p` (link simbólico sai sem ser seguido).
fn esvaziar(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => std::fs::remove_file(p),
        Ok(_) => std::fs::remove_dir_all(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Garante que `p` existe como pasta privada (0o700) e recusa link simbólico
/// ou arquivo no lugar.
pub fn garantir_pasta_privada(p: &Path) -> std::io::Result<()> {
    pasta_privada(p)
}

/// M-44 / M-47 / EP12-02: antes de o agente (ou o login dele) subir, a pasta do perfil,
/// as `pastas_extras` persistentes e as subpastas de `pasta_config_flags` existem e são
/// privadas (`0o700`). Aplica também eventual `sessao.config_perfil_json` (ex.: `useG1Credits: false`,
/// `C12-16.1`) com permissão `0o600` e sem seguir links simbólicos.
pub fn preparar_pastas_do_perfil(e: &Entrada, pasta_config: &Path) -> std::io::Result<()> {
    if !e.tem_pasta_perfil() {
        return Ok(());
    }
    pasta_privada(pasta_config)?;
    for (var, sub) in &e.credenciais.pastas_extras {
        if e_pasta_nova(e, var) {
            continue;
        }
        pasta_privada(&pasta_config.join(sub))?;
    }
    for sub in e.credenciais.pasta_config_flags.values() {
        pasta_privada(&pasta_config.join(sub))?;
    }
    if let Some(cfg_json) = &e.sessao.config_perfil_json {
        aplicar_config_perfil_json(pasta_config, cfg_json)?;
    }
    // Tarefa 10: falhar aqui não impede a sessão; sem a pasta comum pronta,
    // `cache_pacotes_para` não aponta nada e o agente usa o cache do perfil.
    let _ = preparar_cache_pacotes(pasta_config);
    Ok(())
}

/// EP12-02 / C12-18.2: expande `credenciais.pasta_config_flags` em pares `[flag, caminho]`
/// apontando para subpastas `0700` validadas dentro da pasta do perfil (sem symlink/travessia).
pub fn argumentos_de_pasta_perfil(
    e: &Entrada,
    pasta_config: &Path,
) -> std::io::Result<Vec<String>> {
    if e.credenciais.pasta_config_flags.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = Vec::with_capacity(e.credenciais.pasta_config_flags.len() * 2);
    for (flag, sub) in &e.credenciais.pasta_config_flags {
        if sub.is_empty() || sub == "." || sub == ".." || sub.contains(['/', '\\', '\0']) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("subpasta inválida em pasta_config_flags: {sub}"),
            ));
        }
        let alvo = pasta_config.join(sub);
        pasta_privada(&alvo)?;
        args.push(flag.clone());
        args.push(alvo.to_string_lossy().into_owned());
    }
    Ok(args)
}

/// C12-16.1: grava/mescla valores obrigatórios em arquivo JSON relativo à pasta do perfil
/// (ex.: `.gemini/antigravity-cli/settings.json` com `{"useG1Credits": false}`), recusando
/// qualquer link simbólico ao longo do caminho e mantendo permissões `0700`/`0600`.
fn aplicar_config_perfil_json(
    pasta_config: &Path,
    cfg: &crate::agentes::ConfigPerfilJson,
) -> std::io::Result<()> {
    let partes: Vec<&str> = cfg.caminho.split('/').collect();
    if partes.is_empty()
        || partes.iter().any(|s| {
            s.is_empty() || *s == "." || *s == ".." || s.contains('\\') || s.contains('\0')
        })
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("caminho inseguro em config_perfil_json: {}", cfg.caminho),
        ));
    }
    let mut atual = pasta_config.to_path_buf();
    for dir in &partes[..partes.len() - 1] {
        atual.push(dir);
        pasta_privada(&atual)?;
    }
    let Some(nome_arq) = partes.last() else {
        return Ok(());
    };
    let alvo = atual.join(nome_arq);

    let mut ja_igual = false;
    let mut obj = match std::fs::symlink_metadata(&alvo) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} é link simbólico", alvo.display()),
            ));
        }
        Ok(m) if !m.is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} não é arquivo regular", alvo.display()),
            ));
        }
        Ok(m) => {
            let txt = std::fs::read_to_string(&alvo).unwrap_or_default();
            let parsed =
                serde_json::from_str::<serde_json::Map<String, Value>>(&txt).unwrap_or_default();
            #[cfg(unix)]
            let modo_ok = {
                use std::os::unix::fs::PermissionsExt;
                m.permissions().mode() & 0o777 == 0o600
            };
            #[cfg(not(unix))]
            let modo_ok = {
                let _ = m;
                true
            };
            if modo_ok
                && let Ok(Value::Object(ref novos)) = serde_json::to_value(&cfg.valores)
                && novos.iter().all(|(k, v)| parsed.get(k) == Some(v))
            {
                ja_igual = true;
            }
            parsed
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::Map::new(),
        Err(e) => return Err(e),
    };
    if ja_igual {
        return Ok(());
    }

    if let Ok(Value::Object(novos)) = serde_json::to_value(&cfg.valores) {
        for (k, v) in novos {
            obj.insert(k, v);
        }
    }
    let bytes = serde_json::to_vec_pretty(&Value::Object(obj))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    // Arquivo temporário único por gravação para ser seguro sob partidas concorrentes (`M12-12`).
    let tmp = atual.join(format!(
        ".{nome_arq}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut f = opts.open(&tmp)?;
    use std::io::Write as _;
    if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = std::fs::rename(&tmp, &alvo) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// M-47: prepara as `pastas_novas` do agente (ex.: `configuracao` e `casa`)
/// isoladas dentro da pasta de execução da sessão (0o700), sempre vazias a
/// cada subida e sem tocar no perfil compartilhado. Link simbólico não é
/// seguido; link no lugar de `pasta_sessao` é recusado.
pub fn preparar_pastas_da_sessao(e: &Entrada, pasta_sessao: &Path) -> std::io::Result<()> {
    if e.credenciais.pastas_novas.is_empty() {
        return Ok(());
    }
    pasta_privada(pasta_sessao)?;
    for var in &e.credenciais.pastas_novas {
        let Some(sub) = e.credenciais.pastas_extras.get(var) else {
            continue;
        };
        let p = pasta_sessao.join(sub);
        esvaziar(&p)?;
        pasta_privada(&p)?;
    }
    Ok(())
}

/// Apaga a pasta efêmera de uma sessão ao encerrar (link simbólico não é seguido).
pub fn limpar_pastas_da_sessao(pasta_sessao: &Path) {
    let _ = esvaziar(pasta_sessao);
}

/// Prepara o processo do agente num grupo próprio, sem subir. No Linux,
/// sessão Unix nova, `no_new_privs` salvo liberação (M-70), e o ambiente
/// fora do `Command` (M-43). No esqueleto do Windows, recusa.
pub fn preparar(
    exe: &Path,
    args: &[String],
    pasta: &Path,
    amb: AmbienteAgente,
    privilegio_liberado: bool,
) -> std::io::Result<tokio::process::Command> {
    Atual::preparar(exe, args, pasta, amb, privilegio_liberado)
}

/// Sobe o processo do agente num grupo próprio, cedendo CPU ao motor.
pub fn subir(
    exe: &Path,
    args: &[String],
    pasta: &Path,
    amb: AmbienteAgente,
    privilegio_liberado: bool,
) -> std::io::Result<tokio::process::Child> {
    let mut c = preparar(exe, args, pasta, amb, privilegio_liberado)?;
    #[cfg(target_os = "linux")]
    crate::sistema::processos::linux::ceder_cpu(c.as_std_mut());
    c.spawn()
}

/// C10-25.4: sobe uma CLI de login conduzido ligada a um pseudoterminal próprio.
#[cfg(target_os = "linux")]
pub fn subir_em_pty(
    exe: &Path,
    args: &[String],
    pasta: &Path,
    amb: AmbienteAgente,
    privilegio_liberado: bool,
) -> std::io::Result<(tokio::process::Child, std::fs::File)> {
    crate::sistema::processos::linux::subir_em_pty(exe, args, pasta, amb, privilegio_liberado)
}

#[cfg(not(target_os = "linux"))]
pub fn subir_em_pty(
    _exe: &Path,
    _args: &[String],
    _pasta: &Path,
    amb: AmbienteAgente,
    _privilegio_liberado: bool,
) -> std::io::Result<(tokio::process::Child, std::fs::File)> {
    drop(amb);
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pseudoterminal de login conduzido não suportado nesta plataforma",
    ))
}

/// Processos do grupo da sessão (no Linux, a sessão Unix `sid`).
pub fn processos_da_sessao(sid: i32) -> Vec<i32> {
    Atual::processos_da_sessao(sid).unwrap_or_default()
}

/// M-74: encerra a árvore de processos inteira da sessão.
pub fn matar_arvore(lider: i32) {
    let _ = Atual::matar_arvore(lider);
}

/// O processo `pid` é o agente da sessão `sessao`? Sem como conferir, não é.
pub fn e_da_sessao(pid: i32, sessao: &str) -> bool {
    Atual::e_da_sessao(pid, sessao).unwrap_or(false)
}

/// Memória (RSS) dos processos de uma sessão, em bytes.
pub fn memoria_da_sessao(sid: i32) -> u64 {
    processos_da_sessao(sid).into_iter().map(rss).sum()
}

pub fn rss(pid: i32) -> u64 {
    Atual::rss(pid).unwrap_or(0)
}

/// SEG-06: lê `oom_score_adj` de um processo (no Linux via `/proc/<pid>/oom_score_adj`).
pub fn ler_oom_score_adj(pid: i32) -> std::io::Result<i32> {
    Atual::ler_oom_score_adj(pid)
}

/// SEG-06: ajusta `/proc/<pid>/oom_score_adj` de um filho auxiliar (login/conferência).
pub fn definir_oom_score_adj(pid: i32, score: i32) -> std::io::Result<()> {
    Atual::definir_oom_score_adj(pid, score)
}

/// `pid` é o próprio motor? Ele nunca recebe ajuste de `oom_score_adj` daqui.
fn e_o_motor(pid: i32) -> bool {
    u32::try_from(pid).is_ok_and(|p| p == std::process::id())
}

/// Recusa do kernel ou do contêiner, ou processo que já sumiu: degrada.
fn recusa_graciosa(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::Unsupported
    )
}

/// SEG-06: aplica `oom_score_adj` com degradação graciosa se o kernel/contêiner
/// recusar (`PermissionDenied`/`NotFound`/`Unsupported`). Retorna `Ok(true)` se
/// gravado, `Ok(false)` se degradado graciosamente, e `Err` em entrada inválida
/// (inclusive o PID do próprio motor).
pub fn aplicar_oom_score_adj_gracioso(pid: i32, score: i32) -> std::io::Result<bool> {
    if pid <= 1 || !(-1000..=1000).contains(&score) || e_o_motor(pid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "pid ou oom_score_adj inválido",
        ));
    }
    match Atual::definir_oom_score_adj(pid, score) {
        Ok(()) => Ok(true),
        Err(e) if recusa_graciosa(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// SEG-06: como `aplicar_oom_score_adj_gracioso`, mas só grava se o processo
/// tiver a marca da sessão (`MOTOR_SESSAO=<sessao>`), conferida no mesmo
/// processo que recebe o ajuste. `Ok(false)`: não é da sessão, ou o kernel
/// recusou.
pub fn aplicar_oom_score_adj_da_sessao(
    pid: i32,
    sessao: &str,
    score: i32,
) -> std::io::Result<bool> {
    if pid <= 1 || !(-1000..=1000).contains(&score) || e_o_motor(pid) || sessao.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "pid, sessão ou oom_score_adj inválido",
        ));
    }
    match Atual::definir_oom_score_adj_da_sessao(pid, sessao, score) {
        Ok(gravou) => Ok(gravou),
        Err(e) if recusa_graciosa(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// SEG-06: aplica a hierarquia explícita de `oom_score_adj` na árvore da sessão:
/// - motor base mantém `<= 0` (nunca é ajustado aqui);
/// - líder do agente recebe `OOM_ADJ_AGENTE` (`+200`);
/// - filhos/comandos/builds na mesma sessão Unix recebem `OOM_ADJ_FILHO_COMANDO` (`+600`).
///
/// Só mexe em processo que é comprovadamente da sessão `sessao`: o líder e
/// cada filho precisam ter a marca `MOTOR_SESSAO=<sessao>` no ambiente
/// (PID reaproveitado por processo alheio fica como está). Filho que limpou
/// o próprio ambiente também fica como está.
///
/// Degrada graciosamente em caso de `EPERM`/`EACCES` do kernel.
pub fn aplicar_oom_hierarquia(pid_agente: i32, sessao: &str) -> (bool, usize) {
    if pid_agente <= 1 || e_o_motor(pid_agente) || sessao.is_empty() {
        return (false, 0);
    }
    let lider_ok =
        aplicar_oom_score_adj_da_sessao(pid_agente, sessao, crate::padroes::OOM_ADJ_AGENTE)
            .unwrap_or(false);
    if !lider_ok && !e_da_sessao(pid_agente, sessao) {
        // O líder não é desta sessão (PID reaproveitado): a árvore dele também não.
        return (false, 0);
    }
    let mut filhos_ajustados = 0usize;
    for p in processos_da_sessao(pid_agente) {
        if p != pid_agente
            && !e_o_motor(p)
            && aplicar_oom_score_adj_da_sessao(p, sessao, crate::padroes::OOM_ADJ_FILHO_COMANDO)
                .unwrap_or(false)
        {
            filhos_ajustados += 1;
        }
    }
    (lider_ok, filhos_ajustados)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn achar_executavel_encontra_adaptador_padrao_fora_do_path() {
        let raiz = std::env::temp_dir().join(format!(
            "corppane-achar-exec-{}",
            uuid::Uuid::new_v4()
        ));
        let xdg = raiz.join("dados");
        let adapt_dir = raiz.join("adaptadores").join("antigravity");
        let home = raiz.join("home");
        let opencode_dir = home.join(".opencode/bin");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&adapt_dir).unwrap();
        std::fs::create_dir_all(&opencode_dir).unwrap();

        let bin_ag = adapt_dir.join("antigravity");
        std::fs::write(&bin_ag, "#!/bin/sh\necho ok\n").unwrap();
        let bin_oc = opencode_dir.join("opencode");
        std::fs::write(&bin_oc, "#!/bin/sh\necho ok\n").unwrap();
        let nao_exec = adapt_dir.join("somente-texto");
        std::fs::write(&nao_exec, "nao executavel\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin_ag, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&bin_oc, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&nao_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        let vazio = OsStr::new("");
        assert_eq!(
            achar_executavel_em("antigravity", Some(vazio), Some(xdg.as_os_str()), Some(home.as_os_str())),
            Some(bin_ag)
        );
        assert_eq!(
            achar_executavel_em("opencode", Some(vazio), Some(xdg.as_os_str()), Some(home.as_os_str())),
            Some(bin_oc)
        );
        #[cfg(unix)]
        assert_eq!(
            achar_executavel_em("somente-texto", Some(vazio), Some(xdg.as_os_str()), Some(home.as_os_str())),
            None
        );
        assert_eq!(
            achar_executavel_em("../escape", Some(vazio), Some(xdg.as_os_str()), Some(home.as_os_str())),
            None
        );

        let _ = std::fs::remove_dir_all(&raiz);
    }

    /// M-43: a chave chega ao ambiente do filho, mas não aparece no `Debug`
    /// do `Command` (nem no normal, nem no alternativo).
    #[tokio::test]
    async fn chave_fora_do_debug_do_command() {
        let chave = format!("sk-teste-{}", std::process::id());
        let mut vars = BTreeMap::new();
        vars.insert(OsString::from("PATH"), OsString::from("/usr/bin:/bin"));
        let amb = AmbienteAgente {
            vars,
            segredo: Some(("CHAVE_X".into(), Segredo::novo(chave.clone()))),
        };
        let mut c = preparar(
            Path::new("/bin/sh"),
            &["-c".into(), "sleep 5".into()],
            Path::new("/"),
            amb,
            false,
        )
        .unwrap();
        let dbg = format!("{c:?} {c:#?}");
        assert!(
            !dbg.contains(&chave),
            "a chave apareceu no Debug do Command"
        );
        let mut f = c.spawn().unwrap();
        let pid = f.id().unwrap() as i32;
        let env = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
        assert!(
            env.split(|b| *b == 0)
                .any(|v| v == format!("CHAVE_X={chave}").as_bytes())
        );
        assert!(env.split(|b| *b == 0).any(|v| v == b"PATH=/usr/bin:/bin"));
        // Só o que o motor montou: nada herdado do processo de teste.
        assert!(!env.split(|b| *b == 0).any(|v| v.starts_with(b"CARGO")));
        matar_arvore(pid);
        let _ = f.wait().await;
    }

    #[tokio::test]
    async fn matar_pega_filho_em_outro_grupo() {
        let amb = AmbienteAgente {
            vars: std::env::vars_os().collect(),
            segredo: None,
        };
        // O filho muda de grupo (setpgid via `set -m`?) — usamos um sh que
        // sobe um sleep em segundo plano e espera.
        let mut f = subir(
            Path::new("/bin/sh"),
            &["-c".into(), "sleep 30 & sleep 30".into()],
            Path::new("/"),
            amb,
            false,
        )
        .unwrap();
        let pid = f.id().unwrap() as i32;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(processos_da_sessao(pid).len() >= 2);
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        assert!(
            status
                .lines()
                .any(|l| l.starts_with("NoNewPrivs:") && l.ends_with('1'))
        );
        matar_arvore(pid);
        let _ = f.wait().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(processos_da_sessao(pid).iter().all(|p| {
            std::fs::read_to_string(format!("/proc/{p}/stat")).map_or(true, |s| s.contains(") Z"))
        }));
    }

    /// O agente e o que ele abre cedem CPU ao motor; o anfitrião (`preparar`) fica como o motor.
    #[tokio::test]
    async fn agente_cede_cpu_e_o_anfitriao_nao() {
        let args = ["-c".to_owned(), "nice; sh -c nice".to_owned()];
        let amb = || AmbienteAgente {
            vars: std::env::vars_os().collect(),
            segredo: None,
        };
        let (sh, raiz) = (Path::new("/bin/sh"), Path::new("/"));
        let anfitriao = preparar(sh, &args, raiz, amb(), false).unwrap().spawn();
        let agente = subir(sh, &args, raiz, amb(), false);
        let mut nices = Vec::new();
        for filho in [anfitriao, agente] {
            let saida = filho.unwrap().wait_with_output().await.unwrap();
            let texto = String::from_utf8(saida.stdout).unwrap();
            let linhas: Vec<i32> = texto.lines().map(|l| l.parse().unwrap()).collect();
            nices.push(linhas);
        }
        // `nice` é o campo 19 de `stat`: o 17º depois do nome, que vem entre parênteses.
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        let depois_do_nome = stat.rsplit(')').next().unwrap();
        let motor = depois_do_nome.split_whitespace().nth(16).unwrap();
        let motor: i32 = motor.parse().unwrap();
        let cede = motor.max(crate::padroes::NICE_AGENTE);
        assert_eq!(nices, [vec![motor, motor], vec![cede, cede]]);
    }

    /// Tarefa 10: dois perfis do mesmo nó recebem o mesmo cache de `npm` e store de
    /// `pnpm`, enquanto `HOME`, `XDG_CONFIG_HOME` e o `.npmrc` (credencial) seguem
    /// isolados por perfil. Outro nó (outra pasta de dados, outro usuário do SO)
    /// tem outro cache. Variável explícita, `remover`, desligar e link simbólico
    /// são respeitados (falha fechada no cache do perfil).
    #[test]
    fn cache_pacotes_comum_entre_perfis_e_credenciais_isoladas() {
        use std::os::unix::fs::PermissionsExt;
        let t = crate::agentes::Tabela::embutida();
        let ag = t.entrada("antigravity", "1.5.17").expect("antigravity");
        let cl = t.entrada("claude", "0.112.0").expect("claude");
        let raiz = std::env::temp_dir().join(format!("motor-cachepkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let no1 = raiz.join("no1/motor");
        let perfil_a = no1.join("perfis/c10-ct_a/config");
        let perfil_b = no1.join("perfis/c10-ct_b/config");
        let motor_home = raiz.join("home-motor");
        std::fs::create_dir_all(&motor_home).unwrap();
        let base = |extra: &[(&str, &str)]| {
            let mut v = vec![
                (OsString::from("HOME"), motor_home.as_os_str().to_owned()),
                (OsString::from("PATH"), OsString::from("/usr/bin")),
            ];
            v.extend(
                extra
                    .iter()
                    .map(|(k, x)| (OsString::from(k), OsString::from(x))),
            );
            v
        };
        let var = |a: &AmbienteAgente, k: &str| a.vars.get(&OsString::from(k)).cloned();

        preparar_pastas_do_perfil(ag, &perfil_a).unwrap();
        preparar_pastas_do_perfil(ag, &perfil_b).unwrap();
        let comum = no1.join("cache-pacotes");
        assert_eq!(
            raiz_cache_pacotes(&perfil_a).as_deref(),
            Some(comum.as_path())
        );
        for sub in ["", "npm", "pnpm", "pnpm/store"] {
            let m = std::fs::metadata(comum.join(sub))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(m, 0o700, "{sub}");
        }
        // Credencial do npm no perfil A (fica no HOME do perfil).
        std::fs::write(
            perfil_a.join(".npmrc"),
            "//registry.npmjs.org/:_authToken=npm_falso_a\n",
        )
        .unwrap();

        let a =
            AmbienteAgente::montar_de_ambiente(ag, base(&[]), None, None, &perfil_a, None, "s-a");
        let b =
            AmbienteAgente::montar_de_ambiente(ag, base(&[]), None, None, &perfil_b, None, "s-b");
        let npm = Some(comum.join("npm").into_os_string());
        let store = Some(comum.join("pnpm/store").into_os_string());
        for amb in [&a, &b] {
            assert_eq!(var(amb, "npm_config_cache"), npm);
            assert_eq!(var(amb, "npm_config_store_dir"), store);
            assert_eq!(var(amb, "pnpm_config_store_dir"), store);
            // Nada de credencial nem `.npmrc` apontado para fora do perfil.
            assert!(var(amb, "npm_config_userconfig").is_none());
            assert!(var(amb, "NPM_CONFIG_USERCONFIG").is_none());
        }
        assert_eq!(var(&a, "HOME"), Some(perfil_a.as_os_str().to_owned()));
        assert_eq!(var(&b, "HOME"), Some(perfil_b.as_os_str().to_owned()));
        assert_eq!(
            var(&b, "XDG_CONFIG_HOME"),
            Some(perfil_b.join("xdg_config").into_os_string())
        );
        let perfil_a_txt = perfil_a.to_string_lossy().into_owned();
        assert!(
            b.vars
                .values()
                .all(|v| !v.to_string_lossy().contains(&perfil_a_txt)),
            "o ambiente do perfil B aponta para o perfil A"
        );
        // O cache comum não fica dentro de perfil nenhum (nem herda o `.npmrc`).
        assert!(!comum.starts_with(no1.join("perfis")));
        assert!(!comum.join("npm/.npmrc").exists());

        // Outro agente (Claude, pasta por `CLAUDE_CONFIG_DIR`) no mesmo nó: mesmo cache.
        let c =
            AmbienteAgente::montar_de_ambiente(cl, base(&[]), None, None, &perfil_a, None, "s-c");
        assert_eq!(var(&c, "npm_config_cache"), npm);

        // Outro nó (outra pasta de dados = outro usuário do SO): outro cache.
        let perfil_x = raiz.join("no2/motor/perfis/c10-ct_x/config");
        preparar_pastas_do_perfil(ag, &perfil_x).unwrap();
        let x =
            AmbienteAgente::montar_de_ambiente(ag, base(&[]), None, None, &perfil_x, None, "s-x");
        assert_eq!(
            var(&x, "npm_config_cache"),
            Some(raiz.join("no2/motor/cache-pacotes/npm").into_os_string())
        );
        assert_ne!(var(&x, "npm_config_cache"), npm);

        // Variável explícita do motor (em qualquer caixa) vence.
        let exp = AmbienteAgente::montar_de_ambiente(
            ag,
            base(&[
                ("NPM_CONFIG_CACHE", "/cache/escolhido"),
                ("pnpm_config_store_dir", "/st"),
            ]),
            None,
            None,
            &perfil_a,
            None,
            "s-exp",
        );
        assert!(var(&exp, "npm_config_cache").is_none());
        assert_eq!(
            var(&exp, "NPM_CONFIG_CACHE"),
            Some("/cache/escolhido".into())
        );
        assert!(var(&exp, "npm_config_store_dir").is_none());
        assert_eq!(var(&exp, "pnpm_config_store_dir"), Some("/st".into()));

        // Desligado pelo motor: nada muda (e a marca não vaza ao agente).
        let off = AmbienteAgente::montar_de_ambiente(
            ag,
            base(&[("MOTOR_CACHE_PACOTES", "desligado")]),
            None,
            None,
            &perfil_a,
            None,
            "s-off",
        );
        assert!(var(&off, "npm_config_cache").is_none());
        assert!(var(&off, "pnpm_config_store_dir").is_none());
        assert!(var(&off, "MOTOR_CACHE_PACOTES").is_none());

        // `ambiente.remover` da tabela também vence.
        let mut ag_rem = ag.clone();
        ag_rem.ambiente.remover.push("npm_config_*".into());
        let rem = AmbienteAgente::montar_de_ambiente(
            &ag_rem,
            base(&[]),
            None,
            None,
            &perfil_a,
            None,
            "s-rem",
        );
        assert!(var(&rem, "npm_config_cache").is_none());
        assert!(var(&rem, "npm_config_store_dir").is_none());

        // Pasta fora da forma `<dados>/perfis/<p>/config`: sem cache comum.
        assert!(raiz_cache_pacotes(Path::new("/tmp/cfg")).is_none());
        assert!(raiz_cache_pacotes(Path::new("/x/outros/p/config")).is_none());

        // Link simbólico no lugar do cache comum: recusado, volta ao cache do perfil.
        let no3 = raiz.join("no3/motor");
        let perfil_l = no3.join("perfis/c10-ct_l/config");
        std::fs::create_dir_all(no3.join("cache-pacotes")).unwrap();
        let alvo = raiz.join("alvo-alheio");
        std::fs::create_dir_all(&alvo).unwrap();
        std::os::unix::fs::symlink(&alvo, no3.join("cache-pacotes/npm")).unwrap();
        assert!(preparar_cache_pacotes(&perfil_l).is_err());
        preparar_pastas_do_perfil(ag, &perfil_l).expect("perfil segue pronto");
        let l =
            AmbienteAgente::montar_de_ambiente(ag, base(&[]), None, None, &perfil_l, None, "s-l");
        assert!(var(&l, "npm_config_cache").is_none());

        let _ = std::fs::remove_dir_all(&raiz);
    }

    /// M-44 / M-47 (auditoria): a pasta do perfil e as extras persistentes
    /// (`estado`, `cache`) nascem 0o700 sem nunca criar/apagar `pastas_novas`
    /// (`configuracao`, `casa`) no perfil compartilhado; `pastas_novas` ficam
    /// isoladas por sessão, vazias a cada subida, sem seguir link simbólico e
    /// apagadas ao encerrar sem afetar o perfil nem outra sessão viva.
    #[test]
    fn pastas_do_perfil_privadas_e_novas_isoladas_por_sessao() {
        use std::os::unix::fs::PermissionsExt;
        let t = crate::agentes::Tabela::embutida();
        let e = t.entrada("opencode", "1.19.6").expect("opencode");
        let raiz = std::env::temp_dir().join(format!("motor-pastas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let pasta_perfil = raiz.join("perfis/p/config");
        let sessao1 = raiz.join("execucao/a/sessao-1");
        let sessao2 = raiz.join("execucao/a/sessao-2");
        let modo = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        preparar_pastas_do_perfil(e, &pasta_perfil).unwrap();
        for sub in ["", "estado", "cache"] {
            assert_eq!(modo(&pasta_perfil.join(sub)), 0o700, "{sub}");
        }
        assert!(
            !pasta_perfil.join("configuracao").exists(),
            "pastas_novas não nascem no perfil compartilhado"
        );
        assert!(
            !pasta_perfil.join("casa").exists(),
            "pastas_novas não nascem no perfil compartilhado"
        );
        std::fs::write(pasta_perfil.join("estado/fica.txt"), "fica").unwrap();

        // Sessão 1 sobe e grava arquivos na sua própria `configuracao` e `casa`.
        preparar_pastas_da_sessao(e, &sessao1).unwrap();
        for sub in ["", "configuracao", "casa"] {
            assert_eq!(modo(&sessao1.join(sub)), 0o700, "s1/{sub}");
        }
        std::fs::write(sessao1.join("configuracao/viva.txt"), "s1-cfg").unwrap();
        std::fs::write(sessao1.join("casa/viva.txt"), "s1-casa").unwrap();

        // Sessão 2 sobe no MESMO perfil: perfil e sessão 1 ficam intactos!
        preparar_pastas_do_perfil(e, &pasta_perfil).unwrap();
        preparar_pastas_da_sessao(e, &sessao2).unwrap();
        assert_eq!(
            std::fs::read_to_string(sessao1.join("configuracao/viva.txt")).unwrap(),
            "s1-cfg"
        );
        assert_eq!(
            std::fs::read_to_string(sessao1.join("casa/viva.txt")).unwrap(),
            "s1-casa"
        );
        assert_eq!(
            std::fs::read_dir(sessao2.join("configuracao"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(std::fs::read_dir(sessao2.join("casa")).unwrap().count(), 0);

        // Ambiente montado aponta persistentes pro perfil e novas pra sessão.
        let amb1 = AmbienteAgente::montar(e, None, &pasta_perfil, Some(&sessao1), "sessao-1");
        let var = |a: &AmbienteAgente, k: &str| a.vars.get(&OsString::from(k)).cloned();
        assert_eq!(
            var(&amb1, "XDG_DATA_HOME"),
            Some(pasta_perfil.as_os_str().to_owned())
        );
        assert_eq!(
            var(&amb1, "XDG_STATE_HOME"),
            Some(pasta_perfil.join("estado").into_os_string())
        );
        assert_eq!(
            var(&amb1, "XDG_CACHE_HOME"),
            Some(pasta_perfil.join("cache").into_os_string())
        );
        assert_eq!(
            var(&amb1, "XDG_CONFIG_HOME"),
            Some(sessao1.join("configuracao").into_os_string())
        );
        assert_eq!(
            var(&amb1, "HOME"),
            Some(sessao1.join("casa").into_os_string())
        );
        // Sem pasta_sessao: falha fechada (remove XDG_CONFIG_HOME e HOME).
        let amb_sem = AmbienteAgente::montar(e, None, &pasta_perfil, None, "sem");
        assert!(var(&amb_sem, "XDG_CONFIG_HOME").is_none());
        assert!(var(&amb_sem, "HOME").is_none());

        // Links simbólicos: recusado no lugar de pasta que fica (cache/sessao),
        // e não seguido ao esvaziar pasta nova ou limpar a sessão.
        let fora = raiz.join("fora");
        std::fs::create_dir_all(&fora).unwrap();
        std::fs::write(fora.join("nao-apagar.txt"), "x").unwrap();
        std::fs::remove_dir_all(pasta_perfil.join("cache")).unwrap();
        std::os::unix::fs::symlink(&fora, pasta_perfil.join("cache")).unwrap();
        assert!(
            preparar_pastas_do_perfil(e, &pasta_perfil).is_err(),
            "link no lugar da pasta de cache"
        );
        std::fs::remove_file(pasta_perfil.join("cache")).unwrap();
        preparar_pastas_do_perfil(e, &pasta_perfil).unwrap();

        std::fs::remove_dir_all(sessao2.join("casa")).unwrap();
        std::os::unix::fs::symlink(&fora, sessao2.join("casa")).unwrap();
        preparar_pastas_da_sessao(e, &sessao2).unwrap();
        assert_eq!(std::fs::read_dir(sessao2.join("casa")).unwrap().count(), 0);
        assert!(
            !std::fs::symlink_metadata(sessao2.join("casa"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(fora.join("nao-apagar.txt").exists(), "o link foi seguido");

        // Limpar sessão 1 apaga só sessão 1; sessão 2 e perfil ficam intactos.
        limpar_pastas_da_sessao(&sessao1);
        assert!(!sessao1.exists());
        assert!(sessao2.join("casa").is_dir());
        assert_eq!(
            std::fs::read_to_string(pasta_perfil.join("estado/fica.txt")).unwrap(),
            "fica"
        );
        assert_eq!(modo(&pasta_perfil.join("cache")), 0o700);
        limpar_pastas_da_sessao(&sessao2);
        assert!(!sessao2.exists());
        let _ = std::fs::remove_dir_all(&raiz);
    }

    /// Garante que o ambiente montado para o adaptador `claude` aplica o entrypoint
    /// próprio (`CLAUDE_CODE_ENTRYPOINT`) e desliga servidores MCP externos do claude.ai
    /// (`ENABLE_CLAUDEAI_MCP_SERVERS=false`), propagando ambos até o processo filho.
    #[tokio::test]
    async fn ambiente_claude_fixa_entrypoint_e_desliga_mcp_externo() {
        let t = crate::agentes::Tabela::embutida();
        let e = t.entrada("claude", "0.112.0").expect("claude");
        let raiz = std::env::temp_dir().join(format!("motor-claude-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let pasta_perfil = raiz.join("perfis/c/config");
        std::fs::create_dir_all(&pasta_perfil).unwrap();

        let amb = AmbienteAgente::montar(e, None, &pasta_perfil, None, "sessao-claude-env");
        let var = |k: &str| amb.vars.get(&OsString::from(k)).cloned();
        assert_eq!(
            var("CLAUDE_CODE_ENTRYPOINT"),
            Some(OsString::from("orquestrador"))
        );
        assert_eq!(
            var("ENABLE_CLAUDEAI_MCP_SERVERS"),
            Some(OsString::from("false"))
        );
        assert_eq!(
            var("CLAUDE_CODE_AUTO_COMPACT_WINDOW"),
            Some(OsString::from("400000"))
        );

        let saida = preparar(
            Path::new("/bin/sh"),
            &[
                "-c".into(),
                "printf '%s|%s' \"$CLAUDE_CODE_ENTRYPOINT\" \"$ENABLE_CLAUDEAI_MCP_SERVERS\""
                    .into(),
            ],
            Path::new("/"),
            amb,
            false,
        )
        .unwrap()
        .output()
        .await
        .unwrap();
        assert!(saida.status.success());
        assert_eq!(String::from_utf8_lossy(&saida.stdout), "orquestrador|false");

        let _ = std::fs::remove_dir_all(&raiz);
    }

    #[test]
    fn aplicar_repasse_poe_url_base_e_chave_ficticia_sem_segredo() {
        let t = crate::agentes::Tabela::embutida();
        let Some(e) = t.entrada("claude", "0.112.0") else {
            return;
        };
        let mut amb = AmbienteAgente::montar(e, None, Path::new("/tmp/cfg"), None, "sess-rep");
        assert!(!amb.vars.contains_key(&OsString::from("ANTHROPIC_BASE_URL")));
        amb.aplicar_repasse(e, "http://127.0.0.1:43210/r/segredo-local");
        assert_eq!(
            amb.vars.get(&OsString::from("ANTHROPIC_BASE_URL")),
            Some(&OsString::from("http://127.0.0.1:43210/r/segredo-local"))
        );
        assert_eq!(
            amb.vars.get(&OsString::from("ANTHROPIC_API_KEY")),
            Some(&OsString::from(crate::contrato::REPASSE_CHAVE_FICTICIA))
        );
        assert!(amb.segredo.is_none());
    }

    #[test]
    fn agentes_que_isolam_home_preservam_gh_e_git_do_motor() {
        let t = crate::agentes::Tabela::embutida();
        let raiz = std::env::temp_dir().join(format!("motor-cli-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let motor_home = raiz.join("motor-home");
        let motor_xdg = raiz.join("motor-xdg");
        let perfil = raiz.join("perfil/config");
        let sessao = raiz.join("sessao");
        std::fs::create_dir_all(&motor_home).unwrap();
        std::fs::create_dir_all(&motor_xdg).unwrap();
        let base_env = || {
            vec![
                (OsString::from("HOME"), motor_home.as_os_str().to_owned()),
                (
                    OsString::from("XDG_CONFIG_HOME"),
                    motor_xdg.as_os_str().to_owned(),
                ),
            ]
        };
        let var = |a: &AmbienteAgente, k: &str| a.vars.get(&OsString::from(k)).cloned();

        // Antigravity: isola HOME e XDG_CONFIG_HOME no perfil, mas preserva GH_CONFIG_DIR e GIT_CONFIG_GLOBAL do motor.
        let ag = t.entrada("antigravity", "1.5.17").expect("antigravity");
        let amb_ag =
            AmbienteAgente::montar_de_ambiente(ag, base_env(), None, None, &perfil, None, "s-ag");
        assert_eq!(var(&amb_ag, "HOME"), Some(perfil.as_os_str().to_owned()));
        assert_eq!(
            var(&amb_ag, "XDG_CONFIG_HOME"),
            Some(perfil.join("xdg_config").into_os_string())
        );
        assert_eq!(
            var(&amb_ag, "GH_CONFIG_DIR"),
            Some(motor_xdg.join("gh").into_os_string())
        );
        assert_eq!(
            var(&amb_ag, "GIT_CONFIG_GLOBAL"),
            Some(motor_home.join(".gitconfig").into_os_string())
        );

        // Quando só XDG_CONFIG_HOME/git/config existe (sem HOME/.gitconfig), GIT_CONFIG_GLOBAL aponta para ele.
        std::fs::create_dir_all(motor_xdg.join("git")).unwrap();
        std::fs::write(motor_xdg.join("git/config"), "[user]\n\tname = X\n").unwrap();
        let amb_xdg_git =
            AmbienteAgente::montar_de_ambiente(ag, base_env(), None, None, &perfil, None, "s-xdg");
        assert_eq!(
            var(&amb_xdg_git, "GIT_CONFIG_GLOBAL"),
            Some(motor_xdg.join("git/config").into_os_string())
        );

        // Quando ambos existem, HOME/.gitconfig vence (mesma precedência do git config --global / gh auth setup-git).
        std::fs::write(motor_home.join(".gitconfig"), "[user]\n\tname = H\n").unwrap();
        let amb_both =
            AmbienteAgente::montar_de_ambiente(ag, base_env(), None, None, &perfil, None, "s-both");
        assert_eq!(
            var(&amb_both, "GIT_CONFIG_GLOBAL"),
            Some(motor_home.join(".gitconfig").into_os_string())
        );

        // Sem XDG_CONFIG_HOME, GH_CONFIG_DIR cai em HOME/.config/gh.
        let so_home = vec![(OsString::from("HOME"), motor_home.as_os_str().to_owned())];
        let amb_so_home =
            AmbienteAgente::montar_de_ambiente(ag, so_home, None, None, &perfil, None, "s-home");
        assert_eq!(
            var(&amb_so_home, "GH_CONFIG_DIR"),
            Some(motor_home.join(".config/gh").into_os_string())
        );

        // Se GH_CONFIG_DIR e GIT_CONFIG_GLOBAL já vieram explícitos no ambiente do motor, são mantidos.
        let mut explicito = base_env();
        let gh_custom = raiz.join("gh-custom");
        let git_custom = raiz.join("git-custom");
        explicito.push((
            OsString::from("GH_CONFIG_DIR"),
            gh_custom.as_os_str().to_owned(),
        ));
        explicito.push((
            OsString::from("GIT_CONFIG_GLOBAL"),
            git_custom.as_os_str().to_owned(),
        ));
        let amb_exp =
            AmbienteAgente::montar_de_ambiente(ag, explicito, None, None, &perfil, None, "s-exp");
        assert_eq!(
            var(&amb_exp, "GH_CONFIG_DIR"),
            Some(gh_custom.into_os_string())
        );
        assert_eq!(
            var(&amb_exp, "GIT_CONFIG_GLOBAL"),
            Some(git_custom.into_os_string())
        );

        // OpenCode e Gemini também isolam HOME/XDG e preservam GH_CONFIG_DIR + GIT_CONFIG_GLOBAL.
        let oc = t.entrada("opencode", "1.19.6").expect("opencode");
        let amb_oc = AmbienteAgente::montar_de_ambiente(
            oc,
            base_env(),
            None,
            None,
            &perfil,
            Some(&sessao),
            "s-oc",
        );
        assert_eq!(
            var(&amb_oc, "HOME"),
            Some(sessao.join("casa").into_os_string())
        );
        assert_eq!(
            var(&amb_oc, "GH_CONFIG_DIR"),
            Some(motor_xdg.join("gh").into_os_string())
        );
        assert_eq!(
            var(&amb_oc, "GIT_CONFIG_GLOBAL"),
            Some(motor_home.join(".gitconfig").into_os_string())
        );

        let gm = t.entrada("gemini", "0.71.1").expect("gemini");
        let amb_gm =
            AmbienteAgente::montar_de_ambiente(gm, base_env(), None, None, &perfil, None, "s-gm");
        assert_eq!(
            var(&amb_gm, "GH_CONFIG_DIR"),
            Some(motor_xdg.join("gh").into_os_string())
        );
        assert_eq!(
            var(&amb_gm, "GIT_CONFIG_GLOBAL"),
            Some(motor_home.join(".gitconfig").into_os_string())
        );

        // Claude não sobrescreve HOME nem XDG_CONFIG_HOME: herda o ambiente do motor sem precisar fixar extras.
        let cl = t.entrada("claude", "0.112.0").expect("claude");
        let amb_cl =
            AmbienteAgente::montar_de_ambiente(cl, base_env(), None, None, &perfil, None, "s-cl");
        assert_eq!(var(&amb_cl, "HOME"), Some(motor_home.into_os_string()));
        assert_eq!(
            var(&amb_cl, "XDG_CONFIG_HOME"),
            Some(motor_xdg.into_os_string())
        );
        assert!(var(&amb_cl, "GH_CONFIG_DIR").is_none());
        assert!(var(&amb_cl, "GIT_CONFIG_GLOBAL").is_none());

        let _ = std::fs::remove_dir_all(&raiz);
    }
}
