//! Prova em git somente-leitura do Fiscal de Subidas (porte de `fiscal-git.ts`).
//!
//! Toda interação com `git` passa pelo trait plugável [`RunnerGit`] — zero execução real em
//! produção durante testes, com validação estrita anti-flag-injection (`sha` hex, `repo` sem `..`
//! nem prefixo `-`, raízes absolutas confiáveis sem symlink escapando da raiz).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::release::ViaSubida;

pub const TIMEOUT_GIT_MS: u64 = 8_000;
pub const TIMEOUT_EXISTE_MS: u64 = 4_000;
pub const ORCAMENTO_GIT_MS: i64 = 45_000;
pub const MAX_CANDIDATAS_GIT: usize = 10;

const MAIN_REFS: &[&str] = &[
    "refs/remotes/origin/main",
    "refs/heads/main",
    "refs/remotes/origin/master",
    "refs/heads/master",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaidaGit {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timeout: bool,
}

/// Interface plugável para execução de comandos `git` somente-leitura.
pub trait RunnerGit: Send + Sync {
    fn rodar(&self, repo_dir: &Path, args: &[&str], timeout_ms: u64) -> SaidaGit;
}

/// Runner inerte padrão que devolve indisponibilidade sem tocar no sistema operacional.
#[derive(Debug, Default, Clone, Copy)]
pub struct RunnerGitInerte;

impl RunnerGit for RunnerGitInerte {
    fn rodar(&self, _repo_dir: &Path, _args: &[&str], _timeout_ms: u64) -> SaidaGit {
        SaidaGit {
            status: None,
            stdout: String::new(),
            stderr: "runner git não configurado".to_owned(),
            timeout: false,
        }
    }
}

pub fn sha_git_valido(s: &str) -> bool {
    (7..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn eh_hex_arvore(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn corta_utf8(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn normalizar_caminho_lexico(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn dentro_de_raiz(abs: &Path, raiz: &Path) -> bool {
    abs == raiz || abs.starts_with(raiz)
}

fn tem_symlink_no_caminho(raiz: &Path, alvo: &Path) -> bool {
    if let Ok(m) = fs::symlink_metadata(raiz)
        && m.file_type().is_symlink()
    {
        return true;
    }
    let Ok(rel) = alvo.strip_prefix(raiz) else {
        return true;
    };
    let mut cur = raiz.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        if let Ok(m) = fs::symlink_metadata(&cur)
            && m.file_type().is_symlink()
        {
            return true;
        }
    }
    false
}

/// Resolve a pasta local do repositório de uma entrega dentro das raízes autorizadas
/// (`area_raiz`, `raizes_extras` como `~/wt` ou diretório temporário), recusando travessias `..`,
/// prefixo `-` e symlinks escapando das raízes.
pub fn resolver_pasta_repo(
    repo: &str,
    conv_cwds: &[String],
    area_raiz: &Path,
    raizes_extras: &[PathBuf],
    runner: &dyn RunnerGit,
) -> Option<PathBuf> {
    let r = repo.trim();
    if r.starts_with('-') || r.contains('\0') || r.contains('\\') {
        return None;
    }
    let base = normalizar_caminho_lexico(area_raiz);
    let mut raizes: Vec<PathBuf> = vec![base.clone()];
    for extra in raizes_extras {
        raizes.push(normalizar_caminho_lexico(extra));
    }

    let mut candidatos: Vec<PathBuf> = Vec::new();
    let r_path = Path::new(r);
    if !r.is_empty() && r_path.is_absolute() {
        let abs = normalizar_caminho_lexico(r_path);
        if raizes.iter().any(|rz| dentro_de_raiz(&abs, rz)) {
            candidatos.push(abs);
        }
    }
    let r_low = r.to_ascii_lowercase();
    if r.is_empty() || matches!(r_low.as_str(), "trabalho" | "orquestrador" | "so-infra") {
        candidatos.push(base.clone());
    }
    if !r.is_empty() && !r_path.is_absolute() && !r.contains("..") {
        candidatos.push(normalizar_caminho_lexico(&base.join(r)));
    }
    let curto = r.rsplit('/').next().unwrap_or(r);
    if !curto.is_empty() && !curto.contains("..") && !curto.starts_with('-') {
        candidatos.push(base.join("produtos").join(curto));
        candidatos.push(base.join("apps").join(curto));
        candidatos.push(base.join(curto));
    }

    for cwd in conv_cwds {
        if cwd.is_empty() || cwd.contains('\0') || cwd.starts_with('-') {
            continue;
        }
        let cp = Path::new(cwd);
        if !cp.is_absolute() {
            continue;
        }
        let abs_cwd = normalizar_caminho_lexico(cp);
        let Some(rz_cwd) = raizes.iter().find(|rz| dentro_de_raiz(&abs_cwd, rz)) else {
            continue;
        };
        if tem_symlink_no_caminho(rz_cwd, &abs_cwd) {
            continue;
        }
        let Ok(meta_cwd) = fs::symlink_metadata(&abs_cwd) else {
            continue;
        };
        if !meta_cwd.file_type().is_dir() || meta_cwd.file_type().is_symlink() {
            continue;
        }
        let topo = runner.rodar(
            &abs_cwd,
            &["rev-parse", "--show-toplevel"],
            TIMEOUT_EXISTE_MS,
        );
        if topo.status == Some(0) && !topo.stdout.is_empty() {
            let tp = normalizar_caminho_lexico(Path::new(&topo.stdout));
            if raizes.iter().any(|rz| dentro_de_raiz(&tp, rz)) {
                candidatos.push(tp);
            }
        }
    }

    for c in candidatos {
        let Some(rz) = raizes.iter().find(|rz| dentro_de_raiz(&c, rz)) else {
            continue;
        };
        if tem_symlink_no_caminho(rz, &c) {
            continue;
        }
        let Ok(meta_c) = fs::symlink_metadata(&c) else {
            continue;
        };
        if !meta_c.file_type().is_dir() || meta_c.file_type().is_symlink() {
            continue;
        }
        let Ok(meta_git) = fs::symlink_metadata(c.join(".git")) else {
            continue;
        };
        if meta_git.file_type().is_symlink() {
            continue;
        }
        return Some(c);
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum ResultadoMerge {
    Limpo,
    Conflito { arquivos: Vec<String> },
    Indeterminado { motivo: String },
}

pub fn classificar_merge_tree(s: &SaidaGit) -> ResultadoMerge {
    if s.timeout {
        return ResultadoMerge::Indeterminado {
            motivo: "o git não respondeu no prazo".to_owned(),
        };
    }
    let linhas: Vec<&str> = s.stdout.split('\n').collect();
    let primeira = linhas.first().copied().unwrap_or("");
    let tem_arvore = eh_hex_arvore(primeira);
    if s.status == Some(0) && tem_arvore {
        return ResultadoMerge::Limpo;
    }
    if s.status == Some(1) && tem_arvore {
        let mut arquivos: Vec<String> = Vec::new();
        let mut vistos: HashSet<String> = HashSet::new();
        for l in linhas.iter().skip(1) {
            let t = l.trim();
            if t.is_empty() {
                break;
            }
            if vistos.insert(t.to_owned()) {
                arquivos.push(t.to_owned());
                if arquivos.len() >= 40 {
                    break;
                }
            }
        }
        return ResultadoMerge::Conflito { arquivos };
    }
    let fonte = if !s.stderr.is_empty() {
        s.stderr.as_str()
    } else {
        s.stdout.as_str()
    };
    let motivo = fonte
        .split('\n')
        .find(|l| !l.trim().is_empty())
        .map(|l| corta_utf8(l.trim(), 160))
        .unwrap_or_else(|| match s.status {
            Some(c) => format!("o git saiu com {c}"),
            None => "o git saiu com null".to_owned(),
        });
    ResultadoMerge::Indeterminado { motivo }
}

/// Extrai o prefixo numérico de migração (`(?:migracoes|migrations|drizzle)/(\d{3,4})[-_]`).
pub fn extrair_prefixo_migracao(arquivo: &str) -> Option<String> {
    let low = arquivo.to_ascii_lowercase();
    for pasta in ["migracoes/", "migrations/", "drizzle/"] {
        let mut busca_inicio = 0usize;
        while let Some(rel) = low[busca_inicio..].find(pasta) {
            let pos = busca_inicio + rel;
            let apos = pos + pasta.len();
            let resto = &low[apos..];
            let dig: String = resto.chars().take_while(|c| c.is_ascii_digit()).collect();
            if (3..=4).contains(&dig.len()) {
                let prox = resto.as_bytes().get(dig.len()).copied();
                if matches!(prox, Some(b'-') | Some(b'_')) {
                    return Some(dig);
                }
            }
            busca_inicio = apos;
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidataGit {
    pub id: i64,
    pub branch: String,
    pub sha: String,
    pub estado: String,
    pub via: ViaSubida,
    pub migracao: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntregaGitInfo {
    pub id: i64,
    pub branch: String,
    pub sha: String,
    pub estado: String,
    pub via: ViaSubida,
    pub migracao: String,
    pub situacao: String,
    pub commit_existe: bool,
    pub ja_na_main: bool,
    pub ahead: Option<i64>,
    pub arquivos: Vec<String>,
    pub arquivos_migracao: Vec<String>,
    pub depende_de: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflitoGit {
    pub entrega_a: i64,
    pub entrega_b: i64,
    pub branch_a: String,
    pub branch_b: String,
    pub arquivos: Vec<String>,
    pub tipo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParIndeterminado {
    pub entrega_a: i64,
    pub entrega_b: i64,
    pub motivo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioGitRepo {
    pub produto: String,
    pub repo: String,
    pub repo_dir: Option<String>,
    pub main_ref: String,
    pub erro_repo: Option<String>,
    pub entregas: Vec<EntregaGitInfo>,
    pub lotes_limpos: Vec<Vec<i64>>,
    pub conflitos: Vec<ConflitoGit>,
    pub indeterminados: Vec<ParIndeterminado>,
    pub parcial: bool,
    pub omitidas: Vec<i64>,
    pub pares_verificados: usize,
    pub pares_total: usize,
}

pub struct OpcoesInspecaoGit<'a> {
    pub produto: &'a str,
    pub repo: &'a str,
    pub repo_dir: Option<&'a Path>,
    pub candidatas: &'a [CandidataGit],
    pub runner: &'a dyn RunnerGit,
    pub relogio: &'a dyn Fn() -> i64,
    pub orcamento_ms: i64,
    pub max_candidatas: usize,
}

fn par_key(a: i64, b: i64) -> (i64, i64) {
    if a < b { (a, b) } else { (b, a) }
}

pub fn inspecionar_git_repo(op: &OpcoesInspecaoGit<'_>) -> RelatorioGitRepo {
    let prazo = (op.relogio)() + op.orcamento_ms;
    let estourou = || (op.relogio)() >= prazo;

    let mut vazio = RelatorioGitRepo {
        produto: op.produto.to_owned(),
        repo: op.repo.to_owned(),
        repo_dir: op.repo_dir.map(|p| p.to_string_lossy().to_string()),
        main_ref: String::new(),
        erro_repo: None,
        entregas: Vec::new(),
        lotes_limpos: Vec::new(),
        conflitos: Vec::new(),
        indeterminados: Vec::new(),
        parcial: false,
        omitidas: Vec::new(),
        pares_verificados: 0,
        pares_total: 0,
    };

    let Some(dir) = op.repo_dir else {
        vazio.erro_repo = Some("Pasta local do repositório não encontrada.".to_owned());
        return vazio;
    };

    let mut main_ref = String::new();
    for &cand in MAIN_REFS {
        let arg = format!("{cand}^{{commit}}");
        if op
            .runner
            .rodar(
                dir,
                &["rev-parse", "--verify", "--quiet", &arg],
                TIMEOUT_EXISTE_MS,
            )
            .status
            == Some(0)
        {
            main_ref = cand.to_owned();
            break;
        }
    }
    if main_ref.is_empty() {
        vazio.erro_repo = Some("Referência main/master não encontrada no git local.".to_owned());
        return vazio;
    }

    let cap = op.max_candidatas.max(1);
    let olhadas = &op.candidatas[..op.candidatas.len().min(cap)];
    let omitidas: Vec<i64> = op.candidatas.iter().skip(cap).map(|c| c.id).collect();
    let mut parcial = !omitidas.is_empty();

    let mut infos: Vec<EntregaGitInfo> = Vec::with_capacity(olhadas.len());
    let mut completo: HashMap<i64, String> = HashMap::new();

    for c in olhadas {
        let mut base = EntregaGitInfo {
            id: c.id,
            branch: c.branch.clone(),
            sha: c.sha.clone(),
            estado: c.estado.clone(),
            via: c.via,
            migracao: c.migracao.clone(),
            situacao: "nao_verificada".to_owned(),
            commit_existe: false,
            ja_na_main: false,
            ahead: None,
            arquivos: Vec::new(),
            arquivos_migracao: Vec::new(),
            depende_de: Vec::new(),
        };
        if estourou() {
            parcial = true;
            infos.push(base);
            continue;
        }
        let sha = c.sha.trim().to_ascii_lowercase();
        if !sha_git_valido(&sha) {
            base.situacao = "sem_commit".to_owned();
            infos.push(base);
            continue;
        }
        let rev_arg = format!("{sha}^{{commit}}");
        let ex = op.runner.rodar(
            dir,
            &["rev-parse", "--verify", "--quiet", &rev_arg],
            TIMEOUT_EXISTE_MS,
        );
        if ex.status != Some(0) || !sha_git_valido(&ex.stdout) {
            base.situacao = "sem_commit".to_owned();
            infos.push(base);
            continue;
        }
        let full = ex.stdout.clone();
        completo.insert(c.id, full.clone());

        let ja_na_main = op
            .runner
            .rodar(
                dir,
                &["merge-base", "--is-ancestor", &full, &main_ref],
                TIMEOUT_GIT_MS,
            )
            .status
            == Some(0);
        let mut ahead = None;
        let mut arquivos: Vec<String> = Vec::new();
        if !ja_na_main {
            let range2 = format!("{main_ref}..{full}");
            let n = op
                .runner
                .rodar(dir, &["rev-list", "--count", &range2], TIMEOUT_GIT_MS);
            if n.status == Some(0) && n.stdout.bytes().all(|b| b.is_ascii_digit()) {
                ahead = n.stdout.parse::<i64>().ok();
            }
            let range3 = format!("{main_ref}...{full}");
            let d = op
                .runner
                .rodar(dir, &["diff", "--name-only", &range3], TIMEOUT_GIT_MS);
            if d.status == Some(0) && !d.stdout.is_empty() {
                arquivos = d
                    .stdout
                    .split('\n')
                    .filter(|l| !l.is_empty())
                    .take(250)
                    .map(str::to_owned)
                    .collect();
            }
        }
        let arquivos_migracao: Vec<String> = arquivos
            .iter()
            .filter(|a| extrair_prefixo_migracao(a).is_some())
            .cloned()
            .collect();
        base.situacao = "ok".to_owned();
        base.commit_existe = true;
        base.ja_na_main = ja_na_main;
        base.ahead = ahead;
        base.arquivos = arquivos;
        base.arquivos_migracao = arquivos_migracao;
        infos.push(base);
    }

    let ativas_indices: Vec<usize> = infos
        .iter()
        .enumerate()
        .filter(|(_, i)| i.situacao == "ok" && !i.ja_na_main)
        .map(|(idx, _)| idx)
        .collect();

    let mut conflitos: Vec<ConflitoGit> = Vec::new();
    let mut indeterminados: Vec<ParIndeterminado> = Vec::new();
    let mut limpo_par: HashSet<(i64, i64)> = HashSet::new();

    // Empilhamento (`depende_de`)
    let mut distintos: Vec<String> = Vec::new();
    for &idx in &ativas_indices {
        if let Some(sha) = completo.get(&infos[idx].id)
            && !distintos.contains(sha)
        {
            distintos.push(sha.clone());
        }
    }
    let mut procurar_empilhados = distintos.len() >= 2;
    if procurar_empilhados {
        let mut args: Vec<&str> = Vec::with_capacity(distintos.len() + 2);
        args.push("merge-base");
        args.push("--independent");
        for s in &distintos {
            args.push(s.as_str());
        }
        let ind = op.runner.rodar(dir, &args, TIMEOUT_GIT_MS);
        let cnt = ind.stdout.split('\n').filter(|l| !l.is_empty()).count();
        if ind.status == Some(0) && cnt == distintos.len() {
            procurar_empilhados = false;
        }
    }
    if procurar_empilhados {
        for &ib in &ativas_indices {
            let id_b = infos[ib].id;
            let Some(sha_b) = completo.get(&id_b).cloned() else {
                continue;
            };
            for &ia in &ativas_indices {
                let id_a = infos[ia].id;
                let Some(sha_a) = completo.get(&id_a) else {
                    continue;
                };
                if id_a == id_b || sha_a == &sha_b {
                    continue;
                }
                if estourou() {
                    parcial = true;
                    break;
                }
                if op
                    .runner
                    .rodar(
                        dir,
                        &["merge-base", "--is-ancestor", sha_a, &sha_b],
                        TIMEOUT_GIT_MS,
                    )
                    .status
                    == Some(0)
                {
                    infos[ib].depende_de.push(id_a);
                }
            }
        }
    }

    // Colisão de prefixo numérico de migração
    let mut por_prefixo: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for &idx in &ativas_indices {
        for arq in &infos[idx].arquivos_migracao {
            if let Some(pref) = extrair_prefixo_migracao(arq) {
                let pasta = arq.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                let k = format!("{pasta}:{pref}");
                por_prefixo
                    .entry(k)
                    .or_default()
                    .entry(arq.clone())
                    .or_default()
                    .push(idx);
            }
        }
    }
    let mut colisao_migracao: HashSet<(i64, i64)> = HashSet::new();
    for arquivos_map in por_prefixo.values() {
        let nomes: Vec<&String> = arquivos_map.keys().collect();
        for i in 0..nomes.len() {
            for j in (i + 1)..nomes.len() {
                let Some(xs) = arquivos_map.get(nomes[i]) else {
                    continue;
                };
                let Some(ys) = arquivos_map.get(nomes[j]) else {
                    continue;
                };
                for &ix in xs {
                    for &iy in ys {
                        if ix == iy {
                            continue;
                        }
                        let pk = par_key(infos[ix].id, infos[iy].id);
                        if !colisao_migracao.insert(pk) {
                            continue;
                        }
                        let (ia, ib) = if infos[ix].id < infos[iy].id {
                            (ix, iy)
                        } else {
                            (iy, ix)
                        };
                        let mut arqs = infos[ia].arquivos_migracao.clone();
                        for a in &infos[ib].arquivos_migracao {
                            if !arqs.contains(a) {
                                arqs.push(a.clone());
                            }
                        }
                        conflitos.push(ConflitoGit {
                            entrega_a: infos[ia].id,
                            entrega_b: infos[ib].id,
                            branch_a: infos[ia].branch.clone(),
                            branch_b: infos[ib].branch.clone(),
                            arquivos: arqs,
                            tipo: "migracao".to_owned(),
                        });
                    }
                }
            }
        }
    }

    // merge-tree par a par
    let mut pares_total = 0usize;
    let mut pares_verificados = 0usize;
    for i in 0..ativas_indices.len() {
        for j in (i + 1)..ativas_indices.len() {
            let a = &infos[ativas_indices[i]];
            let b = &infos[ativas_indices[j]];
            pares_total += 1;
            let pk = par_key(a.id, b.id);
            if colisao_migracao.contains(&pk) {
                pares_verificados += 1;
                continue;
            }
            let sha_a = completo.get(&a.id);
            let sha_b = completo.get(&b.id);
            if sha_a == sha_b || a.depende_de.contains(&b.id) || b.depende_de.contains(&a.id) {
                limpo_par.insert(pk);
                pares_verificados += 1;
                continue;
            }
            if estourou() {
                parcial = true;
                continue;
            }
            let (Some(sa), Some(sb)) = (sha_a, sha_b) else {
                continue;
            };
            let res = classificar_merge_tree(&op.runner.rodar(
                dir,
                &["merge-tree", "--write-tree", "--name-only", sa, sb],
                TIMEOUT_GIT_MS,
            ));
            pares_verificados += 1;
            match res {
                ResultadoMerge::Limpo => {
                    limpo_par.insert(pk);
                }
                ResultadoMerge::Conflito { arquivos } => {
                    conflitos.push(ConflitoGit {
                        entrega_a: a.id,
                        entrega_b: b.id,
                        branch_a: a.branch.clone(),
                        branch_b: b.branch.clone(),
                        arquivos,
                        tipo: "merge_tree".to_owned(),
                    });
                }
                ResultadoMerge::Indeterminado { motivo } => {
                    indeterminados.push(ParIndeterminado {
                        entrega_a: a.id,
                        entrega_b: b.id,
                        motivo,
                    });
                }
            }
        }
    }

    // Cliques limpos par a par
    let mut grupos: Vec<Vec<i64>> = Vec::new();
    for &idx in &ativas_indices {
        let id = infos[idx].id;
        if let Some(g) = grupos
            .iter_mut()
            .find(|grp| grp.iter().all(|&m| limpo_par.contains(&par_key(m, id))))
        {
            g.push(id);
        } else {
            grupos.push(vec![id]);
        }
    }
    let lotes_limpos: Vec<Vec<i64>> = grupos.into_iter().filter(|g| g.len() >= 2).collect();

    RelatorioGitRepo {
        produto: op.produto.to_owned(),
        repo: op.repo.to_owned(),
        repo_dir: Some(dir.to_string_lossy().to_string()),
        main_ref,
        erro_repo: None,
        entregas: infos,
        lotes_limpos,
        conflitos,
        indeterminados,
        parcial,
        omitidas,
        pares_verificados,
        pares_total,
    }
}

pub fn resumir_relatorio_git(r: &RelatorioGitRepo) -> String {
    let cab = format!(
        "{} ({}{}{})",
        r.produto,
        r.repo,
        r.repo_dir
            .as_deref()
            .map(|d| format!(" → {d}"))
            .unwrap_or_default(),
        if r.main_ref.is_empty() {
            String::new()
        } else {
            format!(", main = {}", r.main_ref)
        }
    );
    if let Some(ref erro) = r.erro_repo {
        return format!("{cab}: {erro}");
    }
    let mut linhas = vec![cab];
    let ja: Vec<String> = r
        .entregas
        .iter()
        .filter(|e| e.ja_na_main)
        .map(|e| format!("#{}", e.id))
        .collect();
    if !ja.is_empty() {
        linhas.push(format!(
            "  já na main (a entrega pode ser retirada): {}",
            ja.join(", ")
        ));
    }
    let sem: Vec<String> = r
        .entregas
        .iter()
        .filter(|e| e.situacao == "sem_commit")
        .map(|e| format!("#{}", e.id))
        .collect();
    if !sem.is_empty() {
        linhas.push(format!(
            "  commit ausente neste repositório (ou o git não respondeu): {}",
            sem.join(", ")
        ));
    }
    let emp: Vec<String> = r
        .entregas
        .iter()
        .filter(|e| !e.depende_de.is_empty())
        .map(|e| {
            let deps: Vec<String> = e.depende_de.iter().map(|d| format!("#{d}")).collect();
            format!("#{} sobre {}", e.id, deps.join(" e "))
        })
        .collect();
    if !emp.is_empty() {
        linhas.push(format!("  empilhadas: {}", emp.join("; ")));
    }
    if !r.lotes_limpos.is_empty() {
        let fmt_lotes: Vec<String> = r
            .lotes_limpos
            .iter()
            .map(|l| {
                let ids: Vec<String> = l.iter().map(|i| format!("#{i}")).collect();
                format!("[{}]", ids.join(", "))
            })
            .collect();
        linhas.push(format!(
            "  juntam limpos (par a par): {}",
            fmt_lotes.join(" ")
        ));
    }
    for c in &r.conflitos {
        let tipo = if c.tipo == "migracao" {
            "prefixo de migração"
        } else {
            "merge-tree"
        };
        let arqs = if c.arquivos.is_empty() {
            "sem arquivo listado".to_owned()
        } else {
            let mut s = c
                .arquivos
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            if c.arquivos.len() > 4 {
                s.push_str(&format!(" +{}", c.arquivos.len() - 4));
            }
            s
        };
        linhas.push(format!(
            "  conflito ({tipo}) #{} × #{}: {arqs}",
            c.entrega_a, c.entrega_b
        ));
    }
    for p in &r.indeterminados {
        linhas.push(format!(
            "  sem julgamento #{} × #{}: {}",
            p.entrega_a, p.entrega_b, p.motivo
        ));
    }
    if r.parcial {
        let extra = if r.omitidas.is_empty() {
            String::new()
        } else {
            let ids: Vec<String> = r.omitidas.iter().map(|i| format!("#{i}")).collect();
            format!(
                ", {} entrega(s) além do teto ({})",
                r.omitidas.len(),
                ids.join(", ")
            )
        };
        linhas.push(format!(
            "  PROVA PARCIAL: {}/{} pares{extra}",
            r.pares_verificados, r.pares_total
        ));
    }
    linhas.join("\n")
}
