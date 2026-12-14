//! Revisão por risco, contrato de achado e gatilho automático de revisão cross-model
//! (porte de `risco.ts`, `revisao-risco.ts` e `E23` de `empresa.ts`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_agenda::agendados::{AvisoSinoAgenda, FutAgenda, PessoaAgenda, corta_utf8};
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const MODOS_REVISAO: &[&str] = &["", "migracao", "risco"];
pub const LIMITE_ARQUIVOS: usize = 15;
pub const MAX_ARQUIVOS_DIFF: usize = 2_000;
pub const ESPERA_DIFF_MS: i64 = 3 * 60_000;
pub const ESPERA_BASE_MS: i64 = 25_000;
pub const MAX_RODADAS_REVISAO: i64 = 2;
pub const MAX_PEDIDOS_DIFF_RAM: usize = 2_048;

pub const CONTRATO_DA_REVISAO: &[&str] = &[
    "Como revisar:",
    "- Somente leitura: não edite, não faça commit, não dê deploy e não mexa em branch nenhum.",
    "- Leia o diff inteiro e também os chamadores e os testes ligados ao que mudou: o defeito costuma estar em quem usa, não na linha trocada.",
    "- Cada achado diz arquivo, linha, gravidade (critico, alto, medio ou baixo), a afirmação e o cenário de falha: a entrada ou o estado concreto que faz quebrar. Achado sem cenário de falha não entra.",
    "- Lista vazia de crítico e alto é resultado válido: não invente achado pra justificar a revisão.",
];

// ── Regra de risco pura (paridade 100% com risco.ts) ────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoRevisao {
    Desligada,
    Migracao,
    Risco,
}

impl ModoRevisao {
    pub fn parse(s: &str) -> Self {
        match s {
            "migracao" => Self::Migracao,
            "risco" => Self::Risco,
            _ => Self::Desligada,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiscoAvaliado {
    pub motivos: Vec<String>,
    pub arquivos: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub erro: Option<String>,
}

fn eh_sem_risco(caminho: &str) -> bool {
    let low = caminho.to_ascii_lowercase();
    for dir in [
        "test/",
        "tests/",
        "teste/",
        "testes/",
        "__tests__/",
        "__mocks__/",
        "fixture/",
        "fixtures/",
        "doc/",
        "docs/",
        "exemplo/",
        "exemplos/",
        "example/",
        "examples/",
    ] {
        if low.starts_with(dir) || low.contains(&format!("/{dir}")) {
            return true;
        }
    }
    if low == "package-lock.json" || low.ends_with("/package-lock.json") {
        return true;
    }
    for ext in [
        ".md", ".mdx", ".txt", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif", ".ico", ".lock",
    ] {
        if low.ends_with(ext) {
            return true;
        }
    }
    // `.(test|spec|e2e).[a-z]+$`
    if let Some((antes, ext)) = low.rsplit_once('.')
        && !ext.is_empty()
        && ext.bytes().all(|b| b.is_ascii_lowercase())
        && (antes.ends_with(".test") || antes.ends_with(".spec") || antes.ends_with(".e2e"))
    {
        return true;
    }
    false
}

fn eh_migration_sql(caminho: &str) -> bool {
    let low = caminho.to_ascii_lowercase();
    if !low.ends_with(".sql") {
        return false;
    }
    for pasta in ["migration/", "migrations/", "migracoes/", "drizzle/"] {
        if let Some(rest) = low.strip_prefix(pasta)
            && !rest.contains('/')
            && rest.len() > 4
        {
            return true;
        }
        let pat = format!("/{pasta}");
        if let Some(pos) = low.rfind(&pat) {
            let rest = &low[pos + pat.len()..];
            if !rest.contains('/') && rest.len() > 4 {
                return true;
            }
        }
    }
    false
}

fn contem_pedaco(caminho: &str, tokens: &[&str]) -> bool {
    let low = caminho.to_ascii_lowercase();
    for seg in low.split(['/', '.', '_', '-']) {
        if seg.is_empty() {
            continue;
        }
        for &tok in tokens {
            if seg == tok || (seg.ends_with('s') && &seg[..seg.len() - 1] == tok) {
                return true;
            }
        }
    }
    false
}

const ASSUNTOS_LOGIN: &[&str] = &[
    "auth",
    "autenticacao",
    "login",
    "logout",
    "session",
    "sessao",
    "sessoes",
    "oauth",
    "senha",
    "password",
    "passkey",
    "jwt",
    "cookie",
    "identidade",
];

const ASSUNTOS_COBRANCA: &[&str] = &[
    "stripe",
    "billing",
    "cobranca",
    "checkout",
    "pagamento",
    "payment",
    "assinatura",
    "subscription",
    "invoice",
    "fatura",
    "pricing",
    "recusa",
];

const ASSUNTOS_PERMISSAO: &[&str] = &[
    "permissao",
    "permissoes",
    "permission",
    "papel",
    "papeis",
    "role",
    "acl",
    "rbac",
    "policy",
    "policie",
    "middleware",
    "admin",
];

pub fn risco_da_entrega(
    migracao: &str,
    arquivos: Option<&[String]>,
    modo: ModoRevisao,
) -> RiscoAvaliado {
    let mut motivos = Vec::new();
    if modo == ModoRevisao::Desligada {
        return RiscoAvaliado {
            motivos,
            arquivos: arquivos.map(<[String]>::len),
            erro: None,
        };
    }
    if !migracao.trim().is_empty() {
        motivos.push("migration de banco".to_owned());
    }
    if modo == ModoRevisao::Risco
        && let Some(lista) = arquivos
    {
        let codigo: Vec<&String> = lista.iter().filter(|a| !eh_sem_risco(a)).collect();
        if migracao.trim().is_empty()
            && let Some(mig) = lista.iter().find(|a| eh_migration_sql(a))
        {
            motivos.push(format!("migration no diff, sem declarar ({mig})"));
        }
        if let Some(a) = codigo.iter().find(|a| contem_pedaco(a, ASSUNTOS_LOGIN)) {
            motivos.push(format!("toca login ou sessão ({a})"));
        }
        if let Some(a) = codigo.iter().find(|a| contem_pedaco(a, ASSUNTOS_COBRANCA)) {
            motivos.push(format!("toca cobrança ({a})"));
        }
        if let Some(a) = codigo
            .iter()
            .find(|a| a.to_ascii_lowercase().contains("webhook"))
        {
            motivos.push(format!("toca webhook ({a})"));
        }
        if let Some(a) = codigo.iter().find(|a| contem_pedaco(a, ASSUNTOS_PERMISSAO)) {
            motivos.push(format!("toca permissão ({a})"));
        }
        if lista.len() > LIMITE_ARQUIVOS {
            motivos.push(format!("diff grande ({} arquivos)", lista.len()));
        }
    }
    RiscoAvaliado {
        motivos,
        arquivos: arquivos.map(<[String]>::len),
        erro: None,
    }
}

// ── Contrato do achado (paridade 100% com risco.ts) ─────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GravidadeAchado {
    Critico,
    Alto,
    Medio,
    Baixo,
}

impl GravidadeAchado {
    pub fn ordem(self) -> usize {
        match self {
            Self::Critico => 0,
            Self::Alto => 1,
            Self::Medio => 2,
            Self::Baixo => 3,
        }
    }

    pub fn rotulo(self) -> &'static str {
        match self {
            Self::Critico => "crítico",
            Self::Alto => "alto",
            Self::Medio => "médio",
            Self::Baixo => "baixo",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AchadoEstruturado {
    pub arquivo: String,
    pub linha: Option<i64>,
    pub gravidade: GravidadeAchado,
    pub afirmacao: String,
    #[serde(default)]
    pub cenario: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AchadoEntrada {
    Estruturado(AchadoEstruturado),
    Texto(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AchadoGuardado {
    Estruturado(AchadoEstruturado),
    Texto { texto: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoLerAchados {
    pub achados: Vec<AchadoGuardado>,
    pub falta: Vec<String>,
}

pub fn ler_achados(
    parecer: &str,
    entradas: &[AchadoEntrada],
) -> Result<ResultadoLerAchados, Recusa> {
    let exige = parecer == "ajustes" || parecer == "bloqueado";
    let mut saida: Vec<AchadoGuardado> = Vec::with_capacity(entradas.len());
    let mut falta: Vec<String> = Vec::new();
    for item in entradas {
        match item {
            AchadoEntrada::Texto(raw) => {
                let t = raw.trim();
                if t.is_empty() || t.chars().count() > 400 {
                    return Err(Recusa::entrada_invalida(
                        "Achado em texto deve ter entre 1 e 400 caracteres.",
                    ));
                }
                saida.push(AchadoGuardado::Texto {
                    texto: t.to_owned(),
                });
            }
            AchadoEntrada::Estruturado(a) => {
                let arq = a.arquivo.trim();
                let af = a.afirmacao.trim();
                let cen = a.cenario.trim();
                if arq.is_empty() || arq.chars().count() > 300 {
                    return Err(Recusa::entrada_invalida(
                        "Campo \"arquivo\" do achado deve ter entre 1 e 300 caracteres.",
                    ));
                }
                if af.is_empty() || af.chars().count() > 500 {
                    return Err(Recusa::entrada_invalida(
                        "Campo \"afirmacao\" do achado deve ter entre 1 e 500 caracteres.",
                    ));
                }
                if cen.chars().count() > 700 {
                    return Err(Recusa::entrada_invalida(
                        "Campo \"cenario\" do achado excede 700 caracteres.",
                    ));
                }
                if let Some(l) = a.linha
                    && !(1..=10_000_000).contains(&l)
                {
                    return Err(Recusa::entrada_invalida(
                        "Campo \"linha\" do achado inválido.",
                    ));
                }
                if exige && cen.is_empty() {
                    let loc = match a.linha {
                        Some(l) => format!("{arq}:{l}"),
                        None => arq.to_owned(),
                    };
                    falta.push(loc);
                }
                saida.push(AchadoGuardado::Estruturado(AchadoEstruturado {
                    arquivo: arq.to_owned(),
                    linha: a.linha,
                    gravidade: a.gravidade,
                    afirmacao: af.to_owned(),
                    cenario: cen.to_owned(),
                }));
            }
        }
    }
    saida.sort_by_key(|x| match x {
        AchadoGuardado::Estruturado(a) => a.gravidade.ordem(),
        AchadoGuardado::Texto { .. } => 4,
    });
    Ok(ResultadoLerAchados {
        achados: saida,
        falta,
    })
}

pub fn linha_do_achado(a: &AchadoGuardado) -> String {
    match a {
        AchadoGuardado::Texto { texto } => format!("- {texto}"),
        AchadoGuardado::Estruturado(e) => {
            let loc = match e.linha {
                Some(l) => format!("{}:{l}", e.arquivo),
                None => e.arquivo.clone(),
            };
            let cen = if e.cenario.is_empty() {
                String::new()
            } else {
                format!(" Cenário de falha: {}", e.cenario)
            };
            format!("- [{}] {loc}: {}{cen}", e.gravidade.rotulo(), e.afirmacao)
        }
    }
}

pub fn ler_achados_guardados(json_raw: &str) -> Vec<AchadoGuardado> {
    let Ok(Value::Array(arr)) =
        serde_json::from_str::<Value>(if json_raw.is_empty() { "[]" } else { json_raw })
    else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|v| serde_json::from_value::<AchadoGuardado>(v).ok())
        .take(20)
        .collect()
}

pub fn chave_do_diff(entrega_id: i64, sha: &str) -> String {
    let low: String = sha.to_ascii_lowercase().chars().take(9).collect();
    format!("{entrega_id}-{low}")
}

fn mesmo_commit(a: &str, b: &str) -> bool {
    let x = a.to_ascii_lowercase();
    let y = b.to_ascii_lowercase();
    !x.is_empty() && !y.is_empty() && (x.starts_with(&y) || y.starts_with(&x))
}

fn usuario_seguro(u: &str) -> Result<(), Recusa> {
    if u.is_empty()
        || u.len() > 64
        || u.starts_with('.')
        || !u
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Recusa::entrada_invalida(
            "Usuário Linux inválido para fila de diff.",
        ));
    }
    Ok(())
}

// ── Serviço de Revisão por Risco e Revisão Cross-Model (E23) ────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReciboDiff {
    pub chave: String,
    pub entrega: i64,
    pub ok: bool,
    pub sha: Option<String>,
    pub base: Option<String>,
    pub total: Option<usize>,
    pub arquivos: Option<Vec<String>>,
    pub erro: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoPassoRisco {
    pub pedidos: usize,
    pub soltas: usize,
    pub abertas: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PedidoDespachoRevisao {
    pub email: String,
    pub revisor_id: i64,
    pub revisor_slug: String,
    pub titulo: String,
    pub texto: String,
    pub entrega_id: i64,
    pub rodada: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetornoDespachoRevisao {
    pub conversa_id: i64,
    pub modelo: String,
    pub enfileirada: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntradaRevisarChat {
    pub entrega: i64,
    pub parecer: String,
    pub resumo: String,
    #[serde(default)]
    pub achados: Vec<AchadoEntrada>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoRevisarChat {
    pub entrega: i64,
    pub parecer: String,
    pub rodada: i64,
    pub devolvido: bool,
}

pub trait HostRevisaoRisco: Send + Sync {
    fn pasta_da_area(&self, _cwd: &str) -> String {
        String::new()
    }

    fn despachar_revisao<'a>(
        &'a self,
        pedido: PedidoDespachoRevisao,
    ) -> FutAgenda<'a, RetornoDespachoRevisao>;

    fn enviar_devolucao_ajustes<'a>(
        &'a self,
        _email: &'a str,
        _conversa_id: i64,
        _texto: String,
    ) -> FutAgenda<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    fn avisar_sino(&self, _aviso: AvisoSinoAgenda) {}
}

struct GuardaPassoRisco(Arc<AtomicBool>);

impl Drop for GuardaPassoRisco {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub struct ServicoRevisaoRisco {
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
    dados_dir: PathBuf,
    host: Arc<dyn HostRevisaoRisco>,
    pedidos: Arc<Mutex<HashMap<String, i64>>>,
    passando: Arc<AtomicBool>,
}

impl ServicoRevisaoRisco {
    pub fn novo(
        pool_nucleo: SqlitePool,
        pool_eventos: SqlitePool,
        dados_dir: PathBuf,
        host: Arc<dyn HostRevisaoRisco>,
    ) -> Self {
        Self {
            pool_nucleo,
            pool_eventos,
            dados_dir,
            host,
            pedidos: Arc::new(Mutex::new(HashMap::new())),
            passando: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn anotar(
        &self,
        email: &str,
        via: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        agora_ms: i64,
    ) {
        let _ = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(email)
        .bind(via)
        .bind(acao)
        .bind(alvo)
        .bind(detalhe)
        .bind(agora_ms)
        .execute(&self.pool_eventos)
        .await;
    }

    pub fn pedir_diff_fila(
        &self,
        usuario: &str,
        entrega_id: i64,
        sha: &str,
        repo: &str,
        produto: &str,
        cwd: &str,
    ) -> Result<bool, Recusa> {
        if usuario.trim().is_empty() {
            return Ok(false);
        }
        usuario_seguro(usuario)?;
        let meta_base = fs::symlink_metadata(&self.dados_dir).map_err(|_| {
            Recusa::proibido("Pasta raiz de dados do serviço é inacessível ou inválida.")
        })?;
        if !meta_base.file_type().is_dir() || meta_base.file_type().is_symlink() {
            return Err(Recusa::proibido(
                "Pasta raiz de dados do serviço é symlink ou não é diretório.",
            ));
        }
        let chave = chave_do_diff(entrega_id, sha);
        let dir_fila = self.dados_dir.join("fila");
        let dir_usr = dir_fila.join(usuario);
        for d in [&dir_fila, &dir_usr] {
            if !d.exists() {
                fs::create_dir_all(d).map_err(|e| Recusa::erro_interno(e.to_string()))?;
            }
            let meta = fs::symlink_metadata(d).map_err(|e| Recusa::erro_interno(e.to_string()))?;
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return Err(Recusa::proibido("Pasta da fila de diff é symlink."));
            }
            #[cfg(unix)]
            {
                fs::set_permissions(d, fs::Permissions::from_mode(0o750))
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            }
        }
        let arq = dir_usr.join(format!("diff-{chave}.json"));
        if let Ok(m) = fs::symlink_metadata(&arq)
            && m.file_type().is_symlink()
        {
            return Err(Recusa::proibido("Arquivo destino de diff é symlink."));
        }

        let mut pastas: Vec<String> = Vec::new();
        for p in [cwd.to_owned(), self.host.pasta_da_area(cwd)] {
            if p.starts_with('/') && !pastas.contains(&p) {
                pastas.push(p);
            }
        }
        let payload = json!({
            "tipo": "diff",
            "chave": chave,
            "entrega": entrega_id,
            "sha": sha.to_ascii_lowercase(),
            "repo": repo,
            "produto": produto,
            "pastas": pastas,
        });
        let bytes =
            serde_json::to_vec(&payload).map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let mut rnd = [0u8; 4];
        let _ = getrandom::fill(&mut rnd);
        let tmp = dir_usr.join(format!(
            ".tmp-{}-{:02x}{:02x}{:02x}{:02x}-diff-{chave}.json",
            std::process::id(),
            rnd[0],
            rnd[1],
            rnd[2],
            rnd[3]
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        f.write_all(&bytes).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            Recusa::erro_interno(e.to_string())
        })?;
        drop(f);
        // Publicação anti-TOCTOU via hard_link + remoção do temporário (nunca sobrescreve symlink)
        match fs::hard_link(&tmp, &arq) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                let meta_arq = fs::symlink_metadata(&arq)
                    .map_err(|err| Recusa::erro_interno(err.to_string()))?;
                if meta_arq.file_type().is_symlink() || !meta_arq.file_type().is_file() {
                    return Err(Recusa::proibido(
                        "Arquivo destino de diff existente é symlink ou inválido.",
                    ));
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(Recusa::erro_interno(e.to_string()));
            }
        }
        Ok(true)
    }

    /// Inicia revisão cross-model de uma entrega (`E23`): ordem `revisor_slug_ou_id` →
    /// `func_autor.revisor_id` → 1º revisor ativo; cria troca `revisao`, calcula `rodada` e
    /// marca `revisao_estado = 'em_revisao'`.
    pub async fn iniciar_revisao_entrega(
        &self,
        email: &str,
        entrega_id: i64,
        revisor_slug: Option<&str>,
        revisor_id: Option<i64>,
        agora_ms: i64,
    ) -> Result<(i64, String, i64, i64), Recusa> {
        let e_row = sqlx::query(
            "SELECT id, email, conversa_id, produto, repo, branch, sha, muda, alvo, testes, \
                    migracao, risco, revisao_base \
             FROM entregas WHERE id = ?",
        )
        .bind(entrega_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?
        .ok_or_else(|| Recusa::nao_encontrado("Entrega não encontrada."))?;
        let e_email: String = e_row
            .try_get("email")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if e_email != email {
            return Err(Recusa::proibido("Esta entrega pertence a outra pessoa."));
        }
        let conv_id: i64 = e_row
            .try_get("conversa_id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let produto: String = e_row
            .try_get("produto")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let repo: String = e_row
            .try_get("repo")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let branch: String = e_row
            .try_get("branch")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let sha: String = e_row
            .try_get("sha")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let muda: String = e_row
            .try_get("muda")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let alvo: String = e_row
            .try_get("alvo")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let testes: String = e_row
            .try_get("testes")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let migracao: String = e_row
            .try_get("migracao")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let risco_json: String = e_row
            .try_get("risco")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let rev_base: String = e_row
            .try_get("revisao_base")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let autor_func_id: Option<i64> =
            sqlx::query_scalar("SELECT funcionario_id FROM conversas WHERE id = ?")
                .bind(conv_id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
                .flatten();
        let (autor_slug, autor_revisor_id): (Option<String>, Option<i64>) = if let Some(afid) =
            autor_func_id
        {
            if let Some(fr) = sqlx::query("SELECT slug, revisor_id FROM funcionarios WHERE id = ?")
                .bind(afid)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
            {
                (
                    fr.try_get::<String, _>("slug").ok(),
                    fr.try_get::<Option<i64>, _>("revisor_id").ok().flatten(),
                )
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let rev_row = if let Some(rid) = revisor_id {
            sqlx::query("SELECT id, slug FROM funcionarios WHERE id = ? AND ativo != 0 LIMIT 1")
                .bind(rid)
                .fetch_optional(&self.pool_nucleo)
                .await
        } else if let Some(slug) = revisor_slug.filter(|s| !s.trim().is_empty()) {
            let limpo = slug.trim().trim_start_matches('@');
            sqlx::query("SELECT id, slug FROM funcionarios WHERE slug = ? AND ativo != 0 LIMIT 1")
                .bind(limpo)
                .fetch_optional(&self.pool_nucleo)
                .await
        } else if let Some(arid) = autor_revisor_id {
            sqlx::query("SELECT id, slug FROM funcionarios WHERE id = ? AND ativo != 0 LIMIT 1")
                .bind(arid)
                .fetch_optional(&self.pool_nucleo)
                .await
        } else {
            sqlx::query(
                "SELECT id, slug FROM funcionarios WHERE papel = 'revisor' AND ativo != 0 ORDER BY id ASC LIMIT 1",
            )
            .fetch_optional(&self.pool_nucleo)
            .await
        }
        .map_err(|e| Recusa::erro_interno(e.to_string()))?
        .ok_or_else(|| Recusa::nao_encontrado("Nenhum funcionário revisor ativo encontrado."))?;

        let rev_id: i64 = rev_row
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let rev_slug: String = rev_row
            .try_get("slug")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if autor_func_id == Some(rev_id) {
            return Err(Recusa::proibido(
                "O funcionário autor da entrega não pode ser designado como revisor dela.",
            ));
        }

        let anteriores: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM trocas WHERE entrega_id = ? AND tipo = 'revisao'",
        )
        .bind(entrega_id)
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let rodada = anteriores + 1;

        let cadeia = serde_json::to_string(&vec![
            autor_slug.unwrap_or_else(|| format!("conv-{conv_id}")),
            rev_slug.clone(),
        ])
        .unwrap_or_else(|_| "[]".to_owned());

        let troca_id: i64 = sqlx::query_scalar(
            "INSERT INTO trocas \
             (email, tipo, origem_conversa_id, origem_funcionario_id, destino_funcionario_id, \
              entrega_id, rodada, cadeia, assunto, mensagem, estado, criado_em, atualizado_em) \
             VALUES (?, 'revisao', ?, ?, ?, ?, ?, ?, ?, ?, 'aberta', ?, ?) \
             RETURNING id",
        )
        .bind(email)
        .bind(conv_id)
        .bind(autor_func_id)
        .bind(rev_id)
        .bind(entrega_id)
        .bind(rodada)
        .bind(&cadeia)
        .bind(format!("Revisão #{entrega_id} · {produto} ({branch})"))
        .bind(format!(
            "Revisar entrega #{entrega_id} ({produto} @ {branch} {})",
            corta_utf8(&sha, 10)
        ))
        .bind(agora_ms)
        .bind(agora_ms)
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let motivos_str: Vec<String> = serde_json::from_str::<Value>(&risco_json)
            .ok()
            .and_then(|v| v.get("motivos").and_then(Value::as_array).cloned())
            .map(|arr| {
                arr.into_iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .take(8)
                    .collect()
            })
            .unwrap_or_default();

        let sha12 = corta_utf8(&sha, 12);
        let linha_base = if !rev_base.is_empty() {
            format!(
                "- Base do diff: {rev_base} (merge-base com a main do produto). O que revisar: `git diff {}..{sha12}`",
                corta_utf8(&rev_base, 12)
            )
        } else {
            format!(
                "- Base do diff: calcule com `git merge-base {sha12} origin/main` e revise `git diff <base>..{sha12}`"
            )
        };
        let mut linhas = vec![
            format!(
                "Revisão técnica cross-model (rodada {rodada}/{MAX_RODADAS_REVISAO}) da entrega #{entrega_id}:"
            ),
            format!("- Produto: {produto}"),
            format!("- Repositório: {repo}"),
            format!("- Branch: {branch} @ {sha}"),
            linha_base,
            format!("- Alvo: {alvo}"),
            format!("- O que muda: {muda}"),
        ];
        if !testes.is_empty() {
            linhas.push(format!("- Testes declarados: {testes}"));
        }
        if !migracao.is_empty() {
            linhas.push(format!("- Migration: {migracao}"));
        }
        if !motivos_str.is_empty() {
            linhas.push(format!(
                "- Por que esta revisão saiu sozinha: {}",
                motivos_str.join("; ")
            ));
        }
        linhas.push(String::new());
        for c in CONTRATO_DA_REVISAO {
            linhas.push((*c).to_owned());
        }
        linhas.push(String::new());
        linhas.push(format!(
            "Ao concluir, registre o parecer da entrega #{entrega_id} (\"aprovado\" | \"ajustes\" | \"bloqueado\"), resumo curto e achados[]. Não dê deploy."
        ));

        let titulo_rev = format!("Revisão #{entrega_id} · {produto}");
        match self
            .host
            .despachar_revisao(PedidoDespachoRevisao {
                email: email.to_owned(),
                revisor_id: rev_id,
                revisor_slug: rev_slug.clone(),
                titulo: titulo_rev,
                texto: linhas.join("\n"),
                entrega_id,
                rodada,
            })
            .await
        {
            Ok(desp) => {
                let estado_troca = if desp.enfileirada {
                    "enfileirada"
                } else {
                    "entregue"
                };
                sqlx::query(
                    "UPDATE trocas SET destino_conversa_id = ?, estado = ?, atualizado_em = ? WHERE id = ?",
                )
                .bind(if desp.enfileirada {
                    None
                } else {
                    Some(desp.conversa_id)
                })
                .bind(estado_troca)
                .bind(agora_ms)
                .bind(troca_id)
                .execute(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                let resumo_rev = if desp.enfileirada {
                    format!(
                        "Na fila de revisão (rodada {rodada}) com @{rev_slug} — aguardando vaga"
                    )
                } else {
                    format!("Em revisão (rodada {rodada}) com @{rev_slug}")
                };
                sqlx::query(
                    "UPDATE entregas \
                     SET revisao_estado = 'em_revisao', revisao_resumo = ?, revisor_id = ?, atualizado_em = ? \
                     WHERE id = ?",
                )
                .bind(&resumo_rev)
                .bind(rev_id)
                .bind(agora_ms)
                .bind(entrega_id)
                .execute(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                self.anotar(
                    email,
                    "app",
                    if desp.enfileirada {
                        "revisao-fila"
                    } else {
                        "revisao-iniciar"
                    },
                    &entrega_id.to_string(),
                    &format!("@{rev_slug} rodada {rodada}"),
                    agora_ms,
                )
                .await;
                Ok((troca_id, rev_slug, rodada, desp.conversa_id))
            }
            Err(err) => {
                let _ = sqlx::query(
                    "UPDATE trocas SET estado = 'erro', resposta = ?, fim_em = ?, atualizado_em = ? WHERE id = ?",
                )
                .bind(corta_utf8(&err.mensagem, 400))
                .bind(agora_ms)
                .bind(agora_ms)
                .bind(troca_id)
                .execute(&self.pool_nucleo)
                .await;
                Err(err)
            }
        }
    }

    /// Fecha revisão pelo chat (`E23`): exige identidade da conversa chamadora (`conversa_id`),
    /// bloqueia auto-aprovação pela conversa/funcionário autor (`403`), valida revisão aberta
    /// (`em_revisao`) destinada ao revisor, exige cenário em `ajustes`/`bloqueado`, promove
    /// `ajustes` na rodada `>= 2` para `bloqueado`, dispara sino e devolve ajustes ao autor.
    pub async fn revisar_pelo_chat(
        &self,
        p: &PessoaAgenda,
        conversa_chamadora_id: i64,
        d: &EntradaRevisarChat,
        agora_ms: i64,
    ) -> Result<ResultadoRevisarChat, Recusa> {
        if !matches!(d.parecer.as_str(), "aprovado" | "ajustes" | "bloqueado") {
            return Err(Recusa::entrada_invalida(
                "Parecer inválido: use aprovado, ajustes ou bloqueado.",
            ));
        }
        let resumo_limpo = d.resumo.trim();
        if resumo_limpo.is_empty() || resumo_limpo.chars().count() > 1_000 {
            return Err(Recusa::entrada_invalida(
                "Resumo da revisão deve ter entre 1 e 1.000 caracteres.",
            ));
        }
        let lidos = ler_achados(&d.parecer, &d.achados)?;
        if !lidos.falta.is_empty() {
            let amostra: Vec<&str> = lidos.falta.iter().take(5).map(String::as_str).collect();
            return Err(Recusa::entrada_invalida(format!(
                "Achado sem cenário de falha não entra num parecer \"{}\": diga em \"cenario\" a entrada ou o estado concreto que faz quebrar ({}).",
                d.parecer,
                amostra.join(", ")
            )));
        }

        let conv_cham_row =
            sqlx::query("SELECT id, email, funcionario_id FROM conversas WHERE id = ? LIMIT 1")
                .bind(conversa_chamadora_id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
                .ok_or_else(|| Recusa::nao_encontrado("Conversa revisora não encontrada."))?;
        let conv_cham_email: String = conv_cham_row
            .try_get("email")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if conv_cham_email != p.email {
            return Err(Recusa::proibido("Essa conversa pertence a outra pessoa."));
        }
        let conv_cham_func_id: Option<i64> = conv_cham_row.try_get("funcionario_id").ok().flatten();

        let e_row = sqlx::query(
            "SELECT id, email, conversa_id, produto, revisao_estado, revisor_id \
             FROM entregas WHERE id = ?",
        )
        .bind(d.entrega)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?
        .ok_or_else(|| Recusa::nao_encontrado("Entrega não encontrada."))?;
        let e_email: String = e_row
            .try_get("email")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if e_email != p.email {
            return Err(Recusa::proibido("Esta entrega pertence a outra pessoa."));
        }
        let conv_autor_id: i64 = e_row
            .try_get("conversa_id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if conversa_chamadora_id == conv_autor_id {
            return Err(Recusa::proibido(
                "A conversa autora não pode revisar nem aprovar a própria entrega.",
            ));
        }
        let produto: String = e_row
            .try_get("produto")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let revisao_estado_atual: String = e_row
            .try_get("revisao_estado")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let entrega_revisor_id: Option<i64> = e_row.try_get("revisor_id").ok().flatten();
        if revisao_estado_atual != "em_revisao" {
            return Err(Recusa::conflito(format!(
                "A entrega #{} não está em revisão aberta (estado atual: \"{}\").",
                d.entrega, revisao_estado_atual
            )));
        }

        let tr_row = sqlx::query(
            "SELECT id, rodada, origem_funcionario_id, destino_funcionario_id, destino_conversa_id \
             FROM trocas \
             WHERE entrega_id = ? AND tipo = 'revisao' \
               AND estado IN ('aberta', 'enfileirada', 'abrindo', 'entregue') \
             ORDER BY id DESC LIMIT 1",
        )
        .bind(d.entrega)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?
        .ok_or_else(|| {
            Recusa::conflito(format!(
                "Não há solicitação de revisão aberta para a entrega #{}.",
                d.entrega
            ))
        })?;
        let troca_id: Option<i64> = Some(
            tr_row
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        );
        let rodada: i64 = tr_row.try_get("rodada").unwrap_or(1);
        let origem_func_id: Option<i64> = tr_row.try_get("origem_funcionario_id").ok().flatten();
        let destino_func_id: Option<i64> = tr_row.try_get("destino_funcionario_id").ok().flatten();
        let destino_conv_id: Option<i64> = tr_row.try_get("destino_conversa_id").ok().flatten();

        if origem_func_id.is_some() && conv_cham_func_id == origem_func_id {
            return Err(Recusa::proibido(
                "O funcionário autor não pode revisar a própria entrega.",
            ));
        }
        let revisor_esperado = destino_func_id.or(entrega_revisor_id);
        let bate_destino = match destino_conv_id {
            Some(dcid) => dcid == conversa_chamadora_id,
            None => revisor_esperado.is_some() && conv_cham_func_id == revisor_esperado,
        };
        if !bate_destino {
            return Err(Recusa::proibido(
                "Somente a conversa revisora designada pode registrar parecer nesta revisão.",
            ));
        }

        let estado_final = if d.parecer == "ajustes" && rodada >= MAX_RODADAS_REVISAO {
            "bloqueado"
        } else {
            d.parecer.as_str()
        };

        let texto_achados = if lidos.achados.is_empty() {
            String::new()
        } else {
            let ls: Vec<String> = lidos.achados.iter().map(linha_do_achado).collect();
            format!("\nAchados:\n{}", ls.join("\n"))
        };
        let resumo_completo = format!("{resumo_limpo}{texto_achados}");
        let achados_json =
            serde_json::to_string(&lidos.achados).unwrap_or_else(|_| "[]".to_owned());

        let mut tx = self
            .pool_nucleo
            .begin()
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        sqlx::query(
            "UPDATE entregas \
             SET revisao_estado = ?, revisao_resumo = ?, revisao_achados = ?, atualizado_em = ? \
             WHERE id = ? AND email = ?",
        )
        .bind(estado_final)
        .bind(corta_utf8(resumo_limpo, 400))
        .bind(&achados_json)
        .bind(agora_ms)
        .bind(d.entrega)
        .bind(&p.email)
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        if let Some(tid) = troca_id {
            sqlx::query(
                "UPDATE trocas \
                 SET estado = 'devolvida', parecer = ?, resposta = ?, fim_em = ?, atualizado_em = ? \
                 WHERE id = ?",
            )
            .bind(estado_final)
            .bind(corta_utf8(&resumo_completo, 4_000))
            .bind(agora_ms)
            .bind(agora_ms)
            .bind(tid)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut devolvido = false;
        if estado_final == "ajustes" {
            let msg = format!(
                "[REVISÃO #{} · AJUSTES (rodada {rodada}/{MAX_RODADAS_REVISAO})]\n\n{resumo_completo}\n\nCorrija os pontos acima no mesmo branch, rode os testes e declare novamente.",
                d.entrega
            );
            if let Ok(ok) = self
                .host
                .enviar_devolucao_ajustes(&p.email, conv_autor_id, msg)
                .await
            {
                devolvido = ok;
            }
        }

        if estado_final == "bloqueado" {
            self.host.avisar_sino(AvisoSinoAgenda {
                email: p.email.clone(),
                texto: format!(
                    "Revisão bloqueou {} (#{})",
                    corta_utf8(&produto, 50),
                    d.entrega
                ),
                detalhe: resumo_limpo.to_owned(),
                grave: true,
                caminho: "/#subir".to_owned(),
                chave: format!("rev-bloq-{}", d.entrega),
            });
        } else if estado_final == "aprovado" {
            self.host.avisar_sino(AvisoSinoAgenda {
                email: p.email.clone(),
                texto: format!(
                    "Revisão aprovou {} (#{})",
                    corta_utf8(&produto, 50),
                    d.entrega
                ),
                detalhe: resumo_limpo.to_owned(),
                grave: false,
                caminho: "/#subir".to_owned(),
                chave: format!("rev-ok-{}", d.entrega),
            });
        }

        self.anotar(
            &p.email,
            "chat",
            &format!("revisao-{estado_final}"),
            &d.entrega.to_string(),
            &corta_utf8(resumo_limpo, 200),
            agora_ms,
        )
        .await;

        Ok(ResultadoRevisarChat {
            entrega: d.entrega,
            parecer: estado_final.to_owned(),
            rodada,
            devolvido,
        })
    }

    /// Importa recibo de diff devolvido pelo roteador (`revisao-risco.ts:importar`).
    pub async fn importar_recibo_diff(
        &self,
        email: &str,
        r: &ReciboDiff,
        agora_ms: i64,
    ) -> Result<bool, Recusa> {
        if let Some(ref arqs) = r.arquivos
            && arqs.len() > MAX_ARQUIVOS_DIFF
        {
            return Err(Recusa::entrada_invalida(
                "Recibo de diff excede o limite de arquivos.",
            ));
        }
        let e_row = sqlx::query(
            "SELECT id, email, sha, migracao, revisao_estado FROM entregas WHERE id = ? AND email = ?",
        )
        .bind(r.entrega)
        .bind(email)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let Some(e) = e_row else {
            return Ok(true);
        };
        let sha: String = e
            .try_get("sha")
            .map_err(|err| Recusa::erro_interno(err.to_string()))?;
        let migracao: String = e
            .try_get("migracao")
            .map_err(|err| Recusa::erro_interno(err.to_string()))?;
        let rev_estado: String = e
            .try_get("revisao_estado")
            .map_err(|err| Recusa::erro_interno(err.to_string()))?;
        if r.chave != chave_do_diff(r.entrega, &sha)
            || r.sha.as_deref().is_some_and(|s| !mesmo_commit(s, &sha))
            || !matches!(rev_estado.as_str(), "avaliando" | "revisar")
        {
            return Ok(true);
        }

        let modo_str: String =
            sqlx::query_scalar("SELECT revisao_auto FROM pessoas WHERE email = ?")
                .bind(email)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|err| Recusa::erro_interno(err.to_string()))?
                .unwrap_or_default();
        let modo = ModoRevisao::parse(&modo_str);

        if !r.ok {
            let mut pela = risco_da_entrega(&migracao, None, modo);
            pela.erro = Some(format!(
                "risco não avaliado pelo diff: {}",
                r.erro
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("o roteador não conseguiu ler o repositório")
            ));
            let novo_estado = if rev_estado == "avaliando" {
                if pela.motivos.is_empty() {
                    ""
                } else {
                    "revisar"
                }
            } else {
                rev_estado.as_str()
            };
            sqlx::query(
                "UPDATE entregas SET risco = ?, revisao_estado = ?, atualizado_em = ? WHERE id = ?",
            )
            .bind(serde_json::to_string(&pela).unwrap_or_else(|_| "{}".to_owned()))
            .bind(novo_estado)
            .bind(agora_ms)
            .bind(r.entrega)
            .execute(&self.pool_nucleo)
            .await
            .map_err(|err| Recusa::erro_interno(err.to_string()))?;
            if let Ok(mut g) = self.pedidos.lock() {
                g.insert(r.chave.clone(), agora_ms - ESPERA_DIFF_MS);
            }
            return Ok(true);
        }

        let arqs = r.arquivos.as_deref().unwrap_or(&[]);
        let mut risco = risco_da_entrega(&migracao, Some(arqs), modo);
        let total = r.total.unwrap_or(arqs.len());
        risco.arquivos = Some(total);
        let novo_estado = if rev_estado == "avaliando" {
            if risco.motivos.is_empty() {
                ""
            } else {
                "revisar"
            }
        } else {
            rev_estado.as_str()
        };
        let base_sha = r.base.as_deref().unwrap_or("");
        sqlx::query(
            "UPDATE entregas SET risco = ?, revisao_base = ?, revisao_estado = ?, atualizado_em = ? WHERE id = ?",
        )
        .bind(serde_json::to_string(&risco).unwrap_or_else(|_| "{}".to_owned()))
        .bind(base_sha)
        .bind(novo_estado)
        .bind(agora_ms)
        .bind(r.entrega)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|err| Recusa::erro_interno(err.to_string()))?;

        if rev_estado == "avaliando" {
            let acao = if risco.motivos.is_empty() {
                "risco-sem-revisao"
            } else {
                "risco-pede-revisao"
            };
            let det = if risco.motivos.is_empty() {
                format!("{total} arquivos, nada sensível")
            } else {
                corta_utf8(&risco.motivos.join("; "), 300)
            };
            self.anotar(
                email,
                "servidor",
                acao,
                &r.entrega.to_string(),
                &det,
                agora_ms,
            )
            .await;
        }
        Ok(true)
    }

    /// Passada periódica de revisão por risco (`revisao-risco.ts:passoAgora`), com guarda RAII.
    pub async fn passo_agora(&self, agora_ms: i64) -> Result<ResultadoPassoRisco, Recusa> {
        if self
            .passando
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Ok(ResultadoPassoRisco::default());
        }
        let _guarda = GuardaPassoRisco(Arc::clone(&self.passando));

        let mut saida = ResultadoPassoRisco::default();
        let rows = sqlx::query(
            "SELECT id, email, conversa_id, produto, repo, sha, risco, revisao_estado, revisao_base \
             FROM entregas \
             WHERE revisao_estado IN ('avaliando', 'revisar') AND estado IN ('pronta', 'falhou')",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut vivas: HashSet<String> = HashSet::with_capacity(rows.len());

        for r in &rows {
            let id: i64 = r
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let email: String = r
                .try_get("email")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let conv_id: i64 = r
                .try_get("conversa_id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let produto: String = r
                .try_get("produto")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let repo: String = r
                .try_get("repo")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let sha: String = r
                .try_get("sha")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let risco_json: String = r
                .try_get("risco")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let rev_estado: String = r
                .try_get("revisao_estado")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let rev_base: String = r
                .try_get("revisao_base")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            let usuario_opt: Option<Option<String>> =
                sqlx::query_scalar("SELECT usuario FROM pessoas WHERE email = ?")
                    .bind(&email)
                    .fetch_optional(&self.pool_nucleo)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let Some(usuario_inner) = usuario_opt else {
                continue;
            };
            let usuario = usuario_inner.unwrap_or_default();

            let chave = chave_do_diff(id, &sha);
            vivas.insert(chave.clone());

            let mut pediu_em = self
                .pedidos
                .lock()
                .ok()
                .and_then(|g| g.get(&chave).copied());
            if pediu_em.is_none() && rev_base.is_empty() {
                let cwd: String = sqlx::query_scalar("SELECT cwd FROM conversas WHERE id = ?")
                    .bind(conv_id)
                    .fetch_optional(&self.pool_nucleo)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?
                    .unwrap_or_default();
                let enviado = self
                    .pedir_diff_fila(&usuario, id, &sha, &repo, &produto, &cwd)
                    .unwrap_or(false);
                let ts = if enviado {
                    saida.pedidos += 1;
                    agora_ms
                } else {
                    agora_ms - ESPERA_DIFF_MS
                };
                pediu_em = Some(ts);
                if let Ok(mut g) = self.pedidos.lock() {
                    if g.len() >= MAX_PEDIDOS_DIFF_RAM {
                        g.clear();
                    }
                    g.insert(chave.clone(), ts);
                }
            }

            let esperou = agora_ms - pediu_em.unwrap_or(agora_ms);
            if rev_estado == "avaliando" && esperou >= ESPERA_DIFF_MS {
                let r_sem = RiscoAvaliado {
                    motivos: Vec::new(),
                    arquivos: None,
                    erro: Some(
                        "o roteador não respondeu: o diff não foi lido e o risco não foi avaliado"
                            .to_owned(),
                    ),
                };
                sqlx::query(
                    "UPDATE entregas SET risco = ?, revisao_estado = '', atualizado_em = ? WHERE id = ?",
                )
                .bind(serde_json::to_string(&r_sem).unwrap_or_else(|_| "{}".to_owned()))
                .bind(agora_ms)
                .bind(id)
                .execute(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                self.anotar(
                    &email,
                    "servidor",
                    "risco-sem-diff",
                    &id.to_string(),
                    "o roteador não respondeu",
                    agora_ms,
                )
                .await;
                saida.soltas += 1;
            } else if rev_estado == "revisar" && (!rev_base.is_empty() || esperou >= ESPERA_BASE_MS)
            {
                match self
                    .iniciar_revisao_entrega(&email, id, None, None, agora_ms)
                    .await
                {
                    Ok(_) => {
                        let motivos: Vec<String> = serde_json::from_str::<Value>(&risco_json)
                            .ok()
                            .and_then(|v| v.get("motivos").and_then(Value::as_array).cloned())
                            .map(|arr| {
                                arr.into_iter()
                                    .filter_map(|x| x.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        self.anotar(
                            &email,
                            "servidor",
                            "revisao-auto",
                            &id.to_string(),
                            &corta_utf8(&motivos.join("; "), 300),
                            agora_ms,
                        )
                        .await;
                        saida.abertas += 1;
                    }
                    Err(err) => {
                        let motivo = corta_utf8(&err.mensagem, 160);
                        let mut prev: RiscoAvaliado =
                            serde_json::from_str(&risco_json).unwrap_or(RiscoAvaliado {
                                motivos: Vec::new(),
                                arquivos: None,
                                erro: None,
                            });
                        prev.erro = Some(format!("a revisão não abriu: {motivo}"));
                        sqlx::query(
                            "UPDATE entregas SET risco = ?, revisao_estado = '', atualizado_em = ? WHERE id = ?",
                        )
                        .bind(serde_json::to_string(&prev).unwrap_or_else(|_| "{}".to_owned()))
                        .bind(agora_ms)
                        .bind(id)
                        .execute(&self.pool_nucleo)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        self.anotar(
                            &email,
                            "servidor",
                            "revisao-auto-falhou",
                            &id.to_string(),
                            &motivo,
                            agora_ms,
                        )
                        .await;
                    }
                }
            }
        }

        if let Ok(mut g) = self.pedidos.lock() {
            g.retain(|k, _| vivas.contains(k));
        }
        Ok(saida)
    }
}
