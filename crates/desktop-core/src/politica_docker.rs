//! Política portável de blindagem de `docker run` e `dockerImagem` em nós Desktop.
//!
//! Garante que nenhum `docker run` disparado via `orq_desktop rodar` (direto, encadeado em
//! `cmd /c`, subshell `sh -c`/`bash -c`, `powershell -Command`/`-EncodedCommand` ou campo
//! `dockerImagem`) rode sem limites de CPU/RAM nem acima do teto seguro do nó (`--cpus=8`,
//! `--memory=9g`, `CARGO_BUILD_JOBS<=8`), preservando intactos comandos `docker run` legítimos
//! dentro do teto (como `scripts/pc-build.mjs`) e comandos somente leitura (`docker ps`,
//! `docker inspect`, `docker logs`, `docker exec`, `docker info`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_PADRAO;

use crate::ErroDesktop;

/// Teto padrão (e máximo de fábrica) de CPUs por container efêmero no nó Desktop.
pub const DOCKER_RUN_CPUS_TETO_PADRAO: f64 = 8.0;
/// Teto padrão (e máximo de fábrica) de memória em MiB (`9g`) por container efêmero no nó Desktop.
pub const DOCKER_RUN_MEMORIA_TETO_PADRAO_MIB: u64 = 9 * 1024;
/// Teto padrão de `CARGO_BUILD_JOBS` para compilações Rust dentro de `docker run`.
pub const DOCKER_RUN_CARGO_JOBS_TETO_PADRAO: u32 = 8;
/// Piso mínimo de memória em MiB quando um nó reporta RAM reduzida.
pub const DOCKER_RUN_MEMORIA_MIN_MIB: u64 = 512;

const MAX_PROFUNDIDADE_RECURSAO: usize = 4;

/// Tetos efetivos de recursos aplicáveis a um `docker run` num nó Desktop específico.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TetosDockerNo {
    pub max_cpus: f64,
    pub max_memoria_mib: u64,
    pub max_cargo_jobs: u32,
}

impl Default for TetosDockerNo {
    fn default() -> Self {
        Self {
            max_cpus: DOCKER_RUN_CPUS_TETO_PADRAO,
            max_memoria_mib: DOCKER_RUN_MEMORIA_TETO_PADRAO_MIB,
            max_cargo_jobs: DOCKER_RUN_CARGO_JOBS_TETO_PADRAO,
        }
    }
}

impl TetosDockerNo {
    /// Calcula tetos seguros para um nó a partir das capacidades reportadas no heartbeat.
    ///
    /// Nunca ultrapassa o teto de fábrica (`8` CPUs, `9g`, `8` jobs) e reduz proporcionalmente
    /// se o nó reportar menos CPUs ou menos RAM total (`<= 50%` da RAM total, piso `512m`).
    pub fn para_capacidades(cpus_logicos: Option<i64>, ram_total_mb: Option<i64>) -> Self {
        let max_cpus = match cpus_logicos {
            Some(c) if c > 0 => (c as f64).clamp(1.0, DOCKER_RUN_CPUS_TETO_PADRAO),
            _ => DOCKER_RUN_CPUS_TETO_PADRAO,
        };
        let max_memoria_mib = match ram_total_mb {
            Some(r) if r > 0 => ((r as u64) / 2).clamp(
                DOCKER_RUN_MEMORIA_MIN_MIB,
                DOCKER_RUN_MEMORIA_TETO_PADRAO_MIB,
            ),
            _ => DOCKER_RUN_MEMORIA_TETO_PADRAO_MIB,
        };
        let max_cargo_jobs = (max_cpus.floor() as u32).clamp(1, DOCKER_RUN_CARGO_JOBS_TETO_PADRAO);
        Self {
            max_cpus,
            max_memoria_mib,
            max_cargo_jobs,
        }
    }

    pub fn max_memoria_bytes(&self) -> u128 {
        u128::from(self.max_memoria_mib) * 1024 * 1024
    }

    pub fn cpus_formatado(&self) -> String {
        formatar_cpus(self.max_cpus)
    }

    pub fn memoria_formatada(&self) -> String {
        if self.max_memoria_mib.is_multiple_of(1024) {
            format!("{}g", self.max_memoria_mib / 1024)
        } else {
            format!("{}m", self.max_memoria_mib)
        }
    }
}

/// Resultado da inspeção e blindagem de um comando ou tarefa `dockerImagem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoBlindagemDocker {
    /// Comando final pronto para execução (inalterado se já cumpria os tetos ou não usa `docker run`).
    pub comando: String,
    /// `true` quando o job executa `docker run` (ou `dockerImagem` não vazia ou `corppane-build-pc.mjs`).
    pub usa_docker_run: bool,
    /// `true` quando o comando foi reescrito para injetar ou limitar flags de recurso.
    pub alterado: bool,
    /// `true` quando o comando já gerencia explicitamente a trava `C:\wt\_vez\dono.txt` (ex.: `pc-build.mjs`).
    pub gerencia_trava_externa: bool,
    /// Limite `--cpus` efetivo aplicado quando `docker_imagem` é informada.
    pub docker_cpus: Option<String>,
    /// Limite `--memory` efetivo aplicado quando `docker_imagem` é informada.
    pub docker_memory: Option<String>,
    /// Variáveis de ambiente saneadas (`CARGO_BUILD_JOBS` limitado/injetado quando aplicável).
    pub env: Option<BTreeMap<String, String>>,
}

/// Verifica rapidamente se um comando invoca `docker run` (ou wrapper conhecido que dispara `docker run`).
pub fn comando_usa_docker_run(comando: &str) -> bool {
    match blindar_comando_docker_run(comando, TetosDockerNo::default()) {
        Ok(res) => res.usa_docker_run,
        // Se foi bloqueado por tentativa ofuscada/dinâmica de `docker run`, ainda exige serialização.
        Err(_) => true,
    }
}

/// Blinda comando + campo `docker_imagem` + mapa `env` de um job do nó Desktop.
pub fn blindar_processamento_docker(
    comando: &str,
    docker_imagem: &str,
    mut env: Option<BTreeMap<String, String>>,
    tetos: TetosDockerNo,
) -> Result<ResultadoBlindagemDocker, ErroDesktop> {
    let imagem_limpa = docker_imagem.trim();
    let mut res = blindar_comando_docker_run(comando, tetos)?;
    if !imagem_limpa.is_empty() {
        res.usa_docker_run = true;
        res.docker_cpus = Some(tetos.cpus_formatado());
        res.docker_memory = Some(tetos.memoria_formatada());
    }

    let invoca_cargo_no_cmd = texto_invoca_cargo(&res.comando);
    if res.usa_docker_run {
        if let Some(mapa) = env.as_mut() {
            if let Some(valor_jobs) = mapa.get("CARGO_BUILD_JOBS").cloned() {
                let limitado = validar_ou_limitar_jobs(&valor_jobs, tetos.max_cargo_jobs)?;
                if limitado != valor_jobs {
                    mapa.insert("CARGO_BUILD_JOBS".to_owned(), limitado);
                }
            } else if !imagem_limpa.is_empty() && invoca_cargo_no_cmd {
                mapa.insert(
                    "CARGO_BUILD_JOBS".to_owned(),
                    tetos.max_cargo_jobs.to_string(),
                );
            }
        } else if !imagem_limpa.is_empty() && invoca_cargo_no_cmd {
            let mut novo = BTreeMap::new();
            novo.insert(
                "CARGO_BUILD_JOBS".to_owned(),
                tetos.max_cargo_jobs.to_string(),
            );
            env = Some(novo);
        }
    }

    res.env = env;
    Ok(res)
}

/// Inspeciona e blinda todas as invocações de `docker run` presentes em `comando`.
pub fn blindar_comando_docker_run(
    comando: &str,
    tetos: TetosDockerNo,
) -> Result<ResultadoBlindagemDocker, ErroDesktop> {
    let gerencia_trava_externa = comando_gerencia_trava_externa(comando);
    let mut invoca_script_build = comando_invoca_corppane_build_pc(comando);
    let analise = analisar_e_blindar(comando, tetos, 0)?;
    if analise.gerencia_trava_externa {
        // Propaga caso a trava esteja dentro de um subshell ou EncodedCommand.
    }
    if comando_invoca_corppane_build_pc(&analise.comando) {
        invoca_script_build = true;
    }
    Ok(ResultadoBlindagemDocker {
        comando: analise.comando,
        usa_docker_run: analise.usa_docker_run || invoca_script_build,
        alterado: analise.alterado,
        gerencia_trava_externa: gerencia_trava_externa || analise.gerencia_trava_externa,
        docker_cpus: None,
        docker_memory: None,
        env: None,
    })
}

fn erro_bloqueado(msg: impl Into<String>) -> ErroDesktop {
    ErroDesktop::entrada_invalida("desktop.docker_run_bloqueado", msg)
}

fn formatar_cpus(v: f64) -> String {
    let arred = (v * 100.0).round() / 100.0;
    if (arred - arred.trunc()).abs() < 1e-6 {
        format!("{}", arred as u64)
    } else {
        let mut s = format!("{arred:.2}");
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
        s
    }
}

fn comando_gerencia_trava_externa(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("_vez\\dono.txt")
        || lower.contains("_vez/dono.txt")
        || lower.contains("corppane-build-pc.mjs")
}

fn comando_invoca_corppane_build_pc(s: &str) -> bool {
    s.to_ascii_lowercase().contains("corppane-build-pc.mjs")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EstiloAspas {
    Nenhuma,
    Simples,
    Duplas,
}

#[derive(Debug, Clone)]
enum Token {
    Separador {
        start: usize,
        end: usize,
    },
    Palavra {
        start: usize,
        end: usize,
        inner_start: usize,
        inner_end: usize,
        texto: String,
        aspas: EstiloAspas,
    },
}

impl Token {
    fn span(&self) -> (usize, usize) {
        match self {
            Token::Separador { start, end } => (*start, *end),
            Token::Palavra { start, end, .. } => (*start, *end),
        }
    }
}

#[derive(Debug, Clone)]
struct Edicao {
    start: usize,
    end: usize,
    texto: String,
}

#[derive(Debug, Clone)]
struct AnaliseInterna {
    comando: String,
    usa_docker_run: bool,
    alterado: bool,
    gerencia_trava_externa: bool,
}

fn tokenizar(s: &str) -> Vec<Token> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < n {
        let b = bytes[i];
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        if b == b'\r' || b == b'\n' {
            let start = i;
            i += 1;
            if b == b'\r' && i < n && bytes[i] == b'\n' {
                i += 1;
            }
            out.push(Token::Separador { start, end: i });
            continue;
        }
        // Escape cmd.exe `^|` ou `^&` fora de aspas atua como separador em argumentos de PowerShell/cmd.
        if b == b'^' && i + 1 < n && matches!(bytes[i + 1], b'|' | b'&') {
            let start = i;
            i += 2;
            out.push(Token::Separador { start, end: i });
            continue;
        }
        if matches!(b, b';' | b'(' | b')') {
            out.push(Token::Separador {
                start: i,
                end: i + 1,
            });
            i += 1;
            continue;
        }
        if b == b'&' || b == b'|' {
            let start = i;
            i += 1;
            if i < n && bytes[i] == b {
                i += 1;
            }
            out.push(Token::Separador { start, end: i });
            continue;
        }

        // Palavra (com ou sem aspas).
        let start = i;
        if b == b'"' || b == b'\'' {
            let quote = b;
            let aspas = if quote == b'"' {
                EstiloAspas::Duplas
            } else {
                EstiloAspas::Simples
            };
            i += 1;
            let inner_start = i;
            let mut texto = String::new();
            let mut inner_end = n;
            while i < n {
                let c = bytes[i];
                if quote == b'"'
                    && c == b'\\'
                    && i + 1 < n
                    && (bytes[i + 1] == b'"' || bytes[i + 1] == b'\\')
                {
                    texto.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if c == quote {
                    // Em PowerShell, '' dentro de aspas simples representa aspa literal.
                    if quote == b'\'' && i + 1 < n && bytes[i + 1] == b'\'' {
                        texto.push('\'');
                        i += 2;
                        continue;
                    }
                    inner_end = i;
                    i += 1;
                    break;
                }
                if let Some(ch) = s[i..].chars().next() {
                    texto.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            // Se não fechou aspas, mantém conteúdo até o fim.
            if inner_end == n {
                inner_end = i;
            }
            out.push(Token::Palavra {
                start,
                end: i,
                inner_start,
                inner_end,
                texto,
                aspas,
            });
            continue;
        }

        let mut texto = String::new();
        let mut em_aspas: Option<u8> = None;
        while i < n {
            let c = bytes[i];
            if let Some(q) = em_aspas {
                if q == b'"'
                    && c == b'\\'
                    && i + 1 < n
                    && (bytes[i + 1] == b'"' || bytes[i + 1] == b'\\')
                {
                    texto.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if c == q {
                    if q == b'\'' && i + 1 < n && bytes[i + 1] == b'\'' {
                        texto.push('\'');
                        i += 2;
                        continue;
                    }
                    em_aspas = None;
                    i += 1;
                    continue;
                }
                if let Some(ch) = s[i..].chars().next() {
                    texto.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
                continue;
            }
            if matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(' | b')' | b'|') {
                break;
            }
            if c == b'&' {
                // Preserva redirecionamentos como `2>&1` ou `>&2`.
                let apos_redir = i > start && bytes[i - 1] == b'>';
                if !apos_redir {
                    break;
                }
            }
            if c == b'^' && i + 1 < n && matches!(bytes[i + 1], b'|' | b'&') {
                break;
            }
            if c == b'"' || c == b'\'' {
                em_aspas = Some(c);
                i += 1;
                continue;
            }
            if let Some(ch) = s[i..].chars().next() {
                texto.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        out.push(Token::Palavra {
            start,
            end: i,
            inner_start: start,
            inner_end: i,
            texto,
            aspas: EstiloAspas::Nenhuma,
        });
    }

    out
}

fn aplicar_edicoes(original: &str, mut edicoes: Vec<Edicao>) -> String {
    if edicoes.is_empty() {
        return original.to_owned();
    }
    edicoes.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    let mut out = String::with_capacity(original.len() + 64);
    let mut cursor = 0usize;
    for ed in edicoes {
        if ed.start < cursor || ed.end > original.len() || ed.start > ed.end {
            continue;
        }
        out.push_str(&original[cursor..ed.start]);
        out.push_str(&ed.texto);
        cursor = ed.end;
    }
    out.push_str(&original[cursor..]);
    out
}

fn nome_executavel(tok: &str) -> String {
    let sem_aspas = tok.trim().trim_matches(|c| c == '"' || c == '\'');
    let folha = sem_aspas
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(sem_aspas)
        .to_ascii_lowercase();
    folha
        .strip_suffix(".exe")
        .or_else(|| folha.strip_suffix(".cmd"))
        .or_else(|| folha.strip_suffix(".bat"))
        .unwrap_or(&folha)
        .to_owned()
}

fn desofuscar_escapes(tok: &str) -> String {
    tok.chars().filter(|&c| c != '^' && c != '`').collect()
}

fn eh_atribuicao_env(tok: &str) -> bool {
    if let Some((chave, _)) = tok.split_once('=') {
        !chave.is_empty()
            && !chave.starts_with('-')
            && chave.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    } else {
        false
    }
}

fn eh_redirecionamento_simples(tok: &str) -> bool {
    tok.starts_with('>') || tok.starts_with('<') || tok.starts_with("2>") || tok.starts_with("1>")
}

fn eh_flag_encoded_command(flag_lower: &str) -> bool {
    let limpo = flag_lower.trim_start_matches(['-', '/']);
    if limpo.is_empty() || limpo.starts_with("ex") || limpo.starts_with("ep") {
        return false;
    }
    "encodedcommand".starts_with(limpo) || limpo == "ec"
}

fn eh_flag_ps_command(flag_lower: &str) -> bool {
    let limpo = flag_lower.trim_start_matches(['-', '/']);
    !limpo.is_empty() && "command".starts_with(limpo)
}

fn eh_flag_ps_file(flag_lower: &str) -> bool {
    let limpo = flag_lower.trim_start_matches(['-', '/']);
    !limpo.is_empty() && "file".starts_with(limpo)
}

fn eh_flag_ps_com_arg(flag_lower: &str) -> bool {
    let limpo = flag_lower.trim_start_matches(['-', '/']);
    matches!(
        limpo,
        "executionpolicy"
            | "ep"
            | "ex"
            | "windowstyle"
            | "w"
            | "outputformat"
            | "of"
            | "inputformat"
            | "if"
            | "workingdirectory"
            | "wd"
            | "configurationname"
            | "settingsfile"
            | "custompipename"
    )
}

fn decodificar_ps_encoded_command(b64: &str) -> Result<String, ErroDesktop> {
    let limpo: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if limpo.is_empty() {
        return Err(erro_bloqueado(
            "Parâmetro -EncodedCommand vazio não é permitido no nó Desktop.",
        ));
    }
    let bytes = BASE64_PADRAO.decode(limpo.as_bytes()).map_err(|_| {
        erro_bloqueado(
            "Parâmetro -EncodedCommand com Base64 inválido recusado pela política de docker run.",
        )
    })?;
    if !bytes.len().is_multiple_of(2) {
        return Err(erro_bloqueado(
            "Parâmetro -EncodedCommand com UTF-16LE inválido recusado pela política de docker run.",
        ));
    }
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for &[lo, hi] in bytes.as_chunks::<2>().0 {
        u16s.push(u16::from_le_bytes([lo, hi]));
    }
    let texto = String::from_utf16(&u16s).map_err(|_| {
        erro_bloqueado(
            "Parâmetro -EncodedCommand com texto UTF-16 inválido recusado pela política de docker run.",
        )
    })?;
    Ok(texto.strip_prefix('\u{feff}').unwrap_or(&texto).to_owned())
}

fn codificar_ps_encoded_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    BASE64_PADRAO.encode(bytes)
}

fn checar_ofuscacao_docker(texto: &str) -> Result<(), ErroDesktop> {
    let lower = texto.to_ascii_lowercase();
    let menciona_docker = lower.contains("docker") || desofuscar_escapes(&lower).contains("docker");
    if !menciona_docker {
        return Ok(());
    }
    if lower.contains("frombase64string") {
        return Err(erro_bloqueado(
            "Execução dinâmica de docker via FromBase64String é bloqueada no nó Desktop; use docker run direto ou dockerImagem com --cpus e --memory.",
        ));
    }
    Ok(())
}

fn analisar_e_blindar(
    s: &str,
    tetos: TetosDockerNo,
    profundidade: usize,
) -> Result<AnaliseInterna, ErroDesktop> {
    if profundidade > MAX_PROFUNDIDADE_RECURSAO {
        return Err(erro_bloqueado(
            "Encadeamento excessivo de subshells ao validar política de docker run.",
        ));
    }
    checar_ofuscacao_docker(s)?;

    let tokens = tokenizar(s);
    let mut edicoes: Vec<Edicao> = Vec::new();
    let mut usa_docker_run = false;
    let mut gerencia_trava = comando_gerencia_trava_externa(s);

    // Divide em segmentos separados por `Separador`.
    let mut seg_inicio = 0usize;
    while seg_inicio < tokens.len() {
        if matches!(tokens[seg_inicio], Token::Separador { .. }) {
            seg_inicio += 1;
            continue;
        }
        let mut seg_fim = seg_inicio;
        while seg_fim < tokens.len() && !matches!(tokens[seg_fim], Token::Separador { .. }) {
            seg_fim += 1;
        }
        let seg = &tokens[seg_inicio..seg_fim];
        let seg_res = analisar_segmento(s, seg, tetos, profundidade, &mut edicoes)?;
        if seg_res.usa_docker_run {
            usa_docker_run = true;
        }
        if seg_res.gerencia_trava_externa {
            gerencia_trava = true;
        }
        seg_inicio = seg_fim;
    }

    let alterado = !edicoes.is_empty();
    let comando = if alterado {
        aplicar_edicoes(s, edicoes)
    } else {
        s.to_owned()
    };

    Ok(AnaliseInterna {
        comando,
        usa_docker_run,
        alterado,
        gerencia_trava_externa: gerencia_trava,
    })
}

struct ResSegmento {
    usa_docker_run: bool,
    gerencia_trava_externa: bool,
}

fn palavra_ref(tok: &Token) -> Option<(usize, usize, usize, usize, &str, EstiloAspas)> {
    match tok {
        Token::Palavra {
            start,
            end,
            inner_start,
            inner_end,
            texto,
            aspas,
        } => Some((
            *start,
            *end,
            *inner_start,
            *inner_end,
            texto.as_str(),
            *aspas,
        )),
        Token::Separador { .. } => None,
    }
}

fn analisar_segmento(
    fonte: &str,
    seg: &[Token],
    tetos: TetosDockerNo,
    profundidade: usize,
    edicoes: &mut Vec<Edicao>,
) -> Result<ResSegmento, ErroDesktop> {
    let mut idx = 0usize;

    // Pula redirecionamentos iniciais, atribuições `VAR=VAL`, prefixos `call`/`env`/`if [not] exist <x>`/`else`.
    while idx < seg.len() {
        let Some((_, _, _, _, txt, aspas)) = palavra_ref(&seg[idx]) else {
            break;
        };
        if matches!(aspas, EstiloAspas::Nenhuma) && eh_redirecionamento_simples(txt) {
            idx += 1;
            continue;
        }
        if matches!(aspas, EstiloAspas::Nenhuma) && eh_atribuicao_env(txt) {
            idx += 1;
            continue;
        }
        let lower = txt.to_ascii_lowercase();
        if matches!(aspas, EstiloAspas::Nenhuma) && matches!(lower.as_str(), "call" | "else" | "do")
        {
            idx += 1;
            continue;
        }
        if matches!(aspas, EstiloAspas::Nenhuma) && lower == "env" {
            idx += 1;
            while idx < seg.len() {
                if let Some((_, _, _, _, sub, _)) = palavra_ref(&seg[idx]) {
                    if sub == "-u" || sub == "--unset" {
                        idx += 2;
                        continue;
                    }
                    if sub.starts_with('-') || eh_atribuicao_env(sub) {
                        idx += 1;
                        continue;
                    }
                }
                break;
            }
            continue;
        }
        if matches!(aspas, EstiloAspas::Nenhuma) && lower == "if" {
            // `if [not] exist <path> <cmd...>` ou `if [not] defined <var> <cmd...>`
            let mut j = idx + 1;
            if let Some((_, _, _, _, t1, _)) = seg.get(j).and_then(palavra_ref)
                && t1.eq_ignore_ascii_case("not")
            {
                j += 1;
            }
            if let Some((_, _, _, _, t2, _)) = seg.get(j).and_then(palavra_ref)
                && (t2.eq_ignore_ascii_case("exist") || t2.eq_ignore_ascii_case("defined"))
                && j + 2 <= seg.len()
            {
                idx = j + 2;
                continue;
            }
        }
        break;
    }

    if idx >= seg.len() {
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    }

    let Some((_, _, _, _, cmd_raw, _)) = palavra_ref(&seg[idx]) else {
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    };

    // Detecta ofuscação de `docker` por `^` ou `` ` `` (ex.: `doc^ker run` / `` doc`ker run ``).
    let exe_cru = nome_executavel(cmd_raw);
    let exe_desof = nome_executavel(&desofuscar_escapes(cmd_raw));
    if exe_cru != "docker" && exe_desof == "docker" {
        return Err(erro_bloqueado(
            "Invocação ofuscada de docker recusada no nó Desktop; invoque docker diretamente com --cpus e --memory.",
        ));
    }

    // 1. Execução indireta / dinâmica via `Start-Process`, `start`, `iex`, `Invoke-Expression`.
    if matches!(
        exe_cru.as_str(),
        "start-process" | "saps" | "start" | "iex" | "invoke-expression"
    ) {
        let resto_texto = seg[idx + 1..]
            .iter()
            .filter_map(palavra_ref)
            .map(|p| p.4)
            .collect::<Vec<_>>()
            .join(" ");
        let resto_lower = desofuscar_escapes(&resto_texto).to_ascii_lowercase();
        if resto_lower.contains("docker") {
            return Err(erro_bloqueado(
                "Invocação indireta ou dinâmica de docker (Start-Process/start/Invoke-Expression) é bloqueada no nó Desktop; use docker run direto ou dockerImagem.",
            ));
        }
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    }

    // 2. Subshell Windows: `cmd /c ...` ou `cmd /k ...`
    if exe_cru == "cmd" {
        let mut j = idx + 1;
        while j < seg.len() {
            let Some((_, _, _, _, arg, _)) = palavra_ref(&seg[j]) else {
                break;
            };
            let al = arg.to_ascii_lowercase();
            if al == "/c" || al == "/k" {
                return analisar_subcomando_resto(
                    fonte,
                    &seg[j + 1..],
                    tetos,
                    profundidade + 1,
                    edicoes,
                );
            }
            if al.starts_with('/') {
                j += 1;
                continue;
            }
            break;
        }
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    }

    // 3. Subshell POSIX: `sh`/`bash`/`zsh`/`dash`/`ash` com `-c`
    if matches!(exe_cru.as_str(), "sh" | "bash" | "zsh" | "dash" | "ash") {
        let mut j = idx + 1;
        while j < seg.len() {
            let Some((_, _, _, _, arg, _)) = palavra_ref(&seg[j]) else {
                break;
            };
            if arg == "-c" || (arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with('c'))
            {
                if let Some(prox) = seg.get(j + 1) {
                    return analisar_token_aninhado(prox, tetos, profundidade + 1, edicoes);
                }
                break;
            }
            if arg == "-o" || arg == "+o" {
                j += 2;
                continue;
            }
            if arg.starts_with('-') {
                j += 1;
                continue;
            }
            break;
        }
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    }

    // 4. PowerShell / pwsh (`-Command`, `-EncodedCommand`, posicional)
    if exe_cru == "powershell" || exe_cru == "pwsh" {
        let mut j = idx + 1;
        while j < seg.len() {
            let Some((_, _, _, _, arg, _)) = palavra_ref(&seg[j]) else {
                break;
            };
            let al = arg.to_ascii_lowercase();
            if al.starts_with('-') || al.starts_with('/') {
                if eh_flag_encoded_command(&al) {
                    let Some((tok_start, tok_end, _, _, b64_txt, _)) =
                        seg.get(j + 1).and_then(palavra_ref)
                    else {
                        return Err(erro_bloqueado(
                            "Parâmetro -EncodedCommand sem valor recusado pela política de docker run.",
                        ));
                    };
                    let decodificado = decodificar_ps_encoded_command(b64_txt)?;
                    let inner = analisar_e_blindar(&decodificado, tetos, profundidade + 1)?;
                    if inner.usa_docker_run && inner.alterado {
                        let novo_b64 = codificar_ps_encoded_command(&inner.comando);
                        edicoes.push(Edicao {
                            start: tok_start,
                            end: tok_end,
                            texto: novo_b64,
                        });
                    }
                    return Ok(ResSegmento {
                        usa_docker_run: inner.usa_docker_run,
                        gerencia_trava_externa: inner.gerencia_trava_externa,
                    });
                }
                if eh_flag_ps_command(&al) {
                    return analisar_subcomando_resto(
                        fonte,
                        &seg[j + 1..],
                        tetos,
                        profundidade + 1,
                        edicoes,
                    );
                }
                if eh_flag_ps_file(&al) {
                    return Ok(ResSegmento {
                        usa_docker_run: false,
                        gerencia_trava_externa: false,
                    });
                }
                if eh_flag_ps_com_arg(&al) {
                    j += 2;
                    continue;
                }
                j += 1;
                continue;
            }
            // Argumento posicional sem `-File`: PowerShell executa como comando (a menos que seja `.ps1`).
            if al.ends_with(".ps1") {
                return Ok(ResSegmento {
                    usa_docker_run: false,
                    gerencia_trava_externa: false,
                });
            }
            return analisar_subcomando_resto(fonte, &seg[j..], tetos, profundidade + 1, edicoes);
        }
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    }

    // 5. `docker` direto!
    if exe_cru == "docker" {
        return analisar_docker_direto(&seg[idx..], tetos, edicoes);
    }

    Ok(ResSegmento {
        usa_docker_run: false,
        gerencia_trava_externa: false,
    })
}

fn analisar_token_aninhado(
    tok: &Token,
    tetos: TetosDockerNo,
    profundidade: usize,
    edicoes: &mut Vec<Edicao>,
) -> Result<ResSegmento, ErroDesktop> {
    let Some((_, _, inner_start, inner_end, texto, _)) = palavra_ref(tok) else {
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    };
    let inner = analisar_e_blindar(texto, tetos, profundidade)?;
    if inner.alterado {
        edicoes.push(Edicao {
            start: inner_start,
            end: inner_end,
            texto: inner.comando,
        });
    }
    Ok(ResSegmento {
        usa_docker_run: inner.usa_docker_run,
        gerencia_trava_externa: inner.gerencia_trava_externa,
    })
}

fn analisar_subcomando_resto(
    fonte: &str,
    resto: &[Token],
    tetos: TetosDockerNo,
    profundidade: usize,
    edicoes: &mut Vec<Edicao>,
) -> Result<ResSegmento, ErroDesktop> {
    if resto.is_empty() {
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    }
    if resto.len() == 1
        && let Some((_, _, _, _, _, aspas)) = palavra_ref(&resto[0])
        && !matches!(aspas, EstiloAspas::Nenhuma)
    {
        return analisar_token_aninhado(&resto[0], tetos, profundidade, edicoes);
    }
    let inicio = resto[0].span().0;
    let fim = resto[resto.len() - 1].span().1;
    let trecho = &fonte[inicio..fim];
    let inner = analisar_e_blindar(trecho, tetos, profundidade)?;
    if inner.alterado {
        edicoes.push(Edicao {
            start: inicio,
            end: fim,
            texto: inner.comando,
        });
    }
    Ok(ResSegmento {
        usa_docker_run: inner.usa_docker_run,
        gerencia_trava_externa: inner.gerencia_trava_externa,
    })
}

fn eh_flag_docker_global_com_arg(flag: &str) -> bool {
    matches!(
        flag,
        "-H" | "--host"
            | "-c"
            | "--context"
            | "--config"
            | "-l"
            | "--log-level"
            | "--tlscacert"
            | "--tlscert"
            | "--tlskey"
    )
}

fn eh_flag_docker_run_booleana(flag: &str) -> bool {
    if matches!(
        flag,
        "--rm"
            | "--init"
            | "--detach"
            | "--interactive"
            | "--tty"
            | "--privileged"
            | "--read-only"
            | "--publish-all"
            | "--oom-kill-disable"
            | "--sig-proxy"
            | "--no-healthcheck"
            | "--quiet"
            | "--disable-content-trust"
            | "--help"
            | "--use-api-socket"
    ) {
        return true;
    }
    // Flags curtas agrupáveis sem argumento: -d, -i, -t, -P, -q (ex.: -it, -dit)
    if let Some(curtas) = flag.strip_prefix('-')
        && !curtas.is_empty()
        && !curtas.starts_with('-')
        && curtas
            .chars()
            .all(|c| matches!(c, 'd' | 'i' | 't' | 'P' | 'q'))
    {
        return true;
    }
    false
}

/// Parseia valor de `--cpus` estritamente (número decimal positivo finito; `0` retorna `Ok(0.0)`).
pub fn parsear_cpus_docker(cru: &str) -> Result<f64, ErroDesktop> {
    let s = cru.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(erro_bloqueado(format!(
            "Valor de --cpus inválido ou dinâmico em docker run: {cru}"
        )));
    }
    if s.bytes().filter(|&b| b == b'.').count() > 1 || s == "." {
        return Err(erro_bloqueado(format!(
            "Valor de --cpus inválido em docker run: {cru}"
        )));
    }
    let v = s
        .parse::<f64>()
        .map_err(|_| erro_bloqueado(format!("Valor de --cpus inválido em docker run: {cru}")))?;
    if !v.is_finite() || v < 0.0 {
        return Err(erro_bloqueado(format!(
            "Valor de --cpus inválido em docker run: {cru}"
        )));
    }
    Ok(v)
}

/// Parseia valor de `--memory`/`-m` no padrão Docker (`b`, `k`, `m`, `g`, `t`, opcionalmente `ib`/`b`).
/// `0` significa ilimitado no Docker e é devolvido como `Ok(0)` para ser limitado ao teto do nó.
pub fn parsear_memoria_docker_bytes(cru: &str) -> Result<u128, ErroDesktop> {
    let s = cru.trim();
    if s.is_empty() {
        return Err(erro_bloqueado(
            "Valor de --memory vazio em docker run não é permitido.",
        ));
    }
    let split_idx = s
        .bytes()
        .position(|b| !(b.is_ascii_digit() || b == b'.'))
        .unwrap_or(s.len());
    let num_str = &s[..split_idx];
    let suf = s[split_idx..].to_ascii_lowercase();
    if num_str.is_empty() || num_str == "." || num_str.bytes().filter(|&b| b == b'.').count() > 1 {
        return Err(erro_bloqueado(format!(
            "Valor de --memory inválido ou dinâmico em docker run: {cru}"
        )));
    }
    let mult: u128 = match suf.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024_u128 * 1024 * 1024 * 1024,
        _ => {
            return Err(erro_bloqueado(format!(
                "Unidade de --memory inválida em docker run: {cru}"
            )));
        }
    };
    let num = num_str
        .parse::<f64>()
        .map_err(|_| erro_bloqueado(format!("Valor de --memory inválido em docker run: {cru}")))?;
    if !num.is_finite() || num < 0.0 {
        return Err(erro_bloqueado(format!(
            "Valor de --memory inválido em docker run: {cru}"
        )));
    }
    let bytes = num * (mult as f64);
    if !bytes.is_finite() || bytes >= (u128::MAX as f64) {
        return Ok(u128::MAX);
    }
    Ok(bytes.round() as u128)
}

fn validar_ou_limitar_jobs(cru: &str, max_jobs: u32) -> Result<String, ErroDesktop> {
    let s = cru.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(erro_bloqueado(format!(
            "Valor de CARGO_BUILD_JOBS inválido ou dinâmico em docker run: {cru}"
        )));
    }
    let n = s.parse::<u32>().unwrap_or(u32::MAX);
    let efetivo = if n == 0 || n > max_jobs { max_jobs } else { n };
    Ok(efetivo.to_string())
}

fn texto_invoca_cargo(texto: &str) -> bool {
    let lower = texto.to_ascii_lowercase();
    if lower.contains("pc-cargo.sh") {
        return true;
    }
    for parte in lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '\\')))
    {
        if parte.is_empty() {
            continue;
        }
        let folha = parte.rsplit(['/', '\\']).next().unwrap_or(parte);
        if folha == "cargo" || folha == "cargo.exe" {
            return true;
        }
    }
    false
}

fn analisar_docker_direto(
    seg: &[Token],
    tetos: TetosDockerNo,
    edicoes: &mut Vec<Edicao>,
) -> Result<ResSegmento, ErroDesktop> {
    // 1. Pular flags globais do `docker` até o subcomando.
    let mut i = 1usize;
    while i < seg.len() {
        let Some((_, _, _, _, arg, _)) = palavra_ref(&seg[i]) else {
            break;
        };
        if !arg.starts_with('-') {
            break;
        }
        if arg.contains('=') {
            i += 1;
        } else if eh_flag_docker_global_com_arg(arg) {
            i += 2;
        } else {
            i += 1;
        }
    }

    let Some((_, sub_end, _, _, subcmd, _)) = seg.get(i).and_then(palavra_ref) else {
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    };

    let (run_pos_fim, mut opt_idx) = if subcmd.eq_ignore_ascii_case("run") {
        (sub_end, i + 1)
    } else if subcmd.eq_ignore_ascii_case("container") {
        let Some((_, run_end, _, _, sub2, _)) = seg.get(i + 1).and_then(palavra_ref) else {
            return Ok(ResSegmento {
                usa_docker_run: false,
                gerencia_trava_externa: false,
            });
        };
        if !sub2.eq_ignore_ascii_case("run") {
            return Ok(ResSegmento {
                usa_docker_run: false,
                gerencia_trava_externa: false,
            });
        }
        (run_end, i + 2)
    } else {
        // `docker ps`, `docker logs`, `docker inspect`, `docker exec`, `docker info`, etc.
        return Ok(ResSegmento {
            usa_docker_run: false,
            gerencia_trava_externa: false,
        });
    };

    let mut tem_cpus = false;
    let mut cpus_efetivo = tetos.max_cpus;
    let mut tem_memory = false;
    let mut envs_cargo_jobs: Vec<(usize, usize, Option<String>)> = Vec::new();
    let max_mem_bytes = tetos.max_memoria_bytes();
    let mem_fmt = tetos.memoria_formatada();
    let cpus_fmt = tetos.cpus_formatado();

    // 2. Ler opções do `docker run` até encontrar a imagem (1º token não-flag).
    while opt_idx < seg.len() {
        let Some((flag_start, flag_end, _, _, arg, _)) = palavra_ref(&seg[opt_idx]) else {
            break;
        };
        if arg == "--" {
            opt_idx += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            // Chegou no nome da imagem `<IMAGE>`.
            break;
        }

        // `--cpus=...` ou `--cpus N`
        if let Some(val) = arg.strip_prefix("--cpus=") {
            tem_cpus = true;
            let parsed = parsear_cpus_docker(val)?;
            if parsed <= 0.0 || parsed > tetos.max_cpus {
                edicoes.push(Edicao {
                    start: flag_start,
                    end: flag_end,
                    texto: format!("--cpus={cpus_fmt}"),
                });
                cpus_efetivo = tetos.max_cpus;
            } else {
                cpus_efetivo = parsed;
            }
            opt_idx += 1;
            continue;
        }
        if arg == "--cpus" {
            let Some((_, val_end, _, _, val, _)) = seg.get(opt_idx + 1).and_then(palavra_ref)
            else {
                return Err(erro_bloqueado("Flag --cpus sem valor em docker run."));
            };
            tem_cpus = true;
            let parsed = parsear_cpus_docker(val)?;
            if parsed <= 0.0 || parsed > tetos.max_cpus {
                edicoes.push(Edicao {
                    start: flag_start,
                    end: val_end,
                    texto: format!("--cpus={cpus_fmt}"),
                });
                cpus_efetivo = tetos.max_cpus;
            } else {
                cpus_efetivo = parsed;
            }
            opt_idx += 2;
            continue;
        }

        // `--memory=...`, `-m=...`, `-m9g`, `--memory 9g`, `-m 9g`
        if let Some(val) = arg
            .strip_prefix("--memory=")
            .or_else(|| arg.strip_prefix("-m="))
            .or_else(|| {
                if arg.starts_with("-m") && arg.len() > 2 && !arg.starts_with("--") {
                    Some(&arg[2..])
                } else {
                    None
                }
            })
        {
            tem_memory = true;
            let bytes = parsear_memoria_docker_bytes(val)?;
            if bytes == 0 || bytes > max_mem_bytes {
                edicoes.push(Edicao {
                    start: flag_start,
                    end: flag_end,
                    texto: format!("--memory={mem_fmt}"),
                });
            }
            opt_idx += 1;
            continue;
        }
        if arg == "--memory" || arg == "-m" {
            let Some((_, val_end, _, _, val, _)) = seg.get(opt_idx + 1).and_then(palavra_ref)
            else {
                return Err(erro_bloqueado("Flag --memory/-m sem valor em docker run."));
            };
            tem_memory = true;
            let bytes = parsear_memoria_docker_bytes(val)?;
            if bytes == 0 || bytes > max_mem_bytes {
                edicoes.push(Edicao {
                    start: flag_start,
                    end: val_end,
                    texto: format!("--memory={mem_fmt}"),
                });
            }
            opt_idx += 2;
            continue;
        }

        // `--memory-swap`: bloqueia swap ilimitado (`-1` ou `0`) ou acima do teto.
        if let Some(val) = arg.strip_prefix("--memory-swap=") {
            let excede = if val.trim() == "-1" {
                true
            } else {
                let bytes = parsear_memoria_docker_bytes(val)?;
                bytes == 0 || bytes > max_mem_bytes
            };
            if excede {
                edicoes.push(Edicao {
                    start: flag_start,
                    end: flag_end,
                    texto: format!("--memory-swap={mem_fmt}"),
                });
            }
            opt_idx += 1;
            continue;
        }
        if arg == "--memory-swap" {
            let Some((_, val_end, _, _, val, _)) = seg.get(opt_idx + 1).and_then(palavra_ref)
            else {
                return Err(erro_bloqueado(
                    "Flag --memory-swap sem valor em docker run.",
                ));
            };
            let excede = if val.trim() == "-1" {
                true
            } else {
                let bytes = parsear_memoria_docker_bytes(val)?;
                bytes == 0 || bytes > max_mem_bytes
            };
            if excede {
                edicoes.push(Edicao {
                    start: flag_start,
                    end: val_end,
                    texto: format!("--memory-swap={mem_fmt}"),
                });
            }
            opt_idx += 2;
            continue;
        }

        // `-e` / `--env`: rastreia `CARGO_BUILD_JOBS` para limitar conforme `cpus_efetivo`.
        if let Some(val) = arg
            .strip_prefix("--env=")
            .or_else(|| arg.strip_prefix("-e="))
            .or_else(|| {
                if arg.starts_with("-e") && arg.len() > 2 && !arg.starts_with("--") {
                    Some(&arg[2..])
                } else {
                    None
                }
            })
        {
            if let Some(rest) = val.strip_prefix("CARGO_BUILD_JOBS=") {
                envs_cargo_jobs.push((flag_start, flag_end, Some(rest.to_owned())));
            } else if val == "CARGO_BUILD_JOBS" {
                envs_cargo_jobs.push((flag_start, flag_end, None));
            }
            opt_idx += 1;
            continue;
        }
        if arg == "-e" || arg == "--env" {
            if let Some((_, val_end, _, _, val, _)) = seg.get(opt_idx + 1).and_then(palavra_ref) {
                if let Some(rest) = val.strip_prefix("CARGO_BUILD_JOBS=") {
                    envs_cargo_jobs.push((flag_start, val_end, Some(rest.to_owned())));
                } else if val == "CARGO_BUILD_JOBS" {
                    envs_cargo_jobs.push((flag_start, val_end, None));
                }
                opt_idx += 2;
            } else {
                opt_idx += 1;
            }
            continue;
        }

        // Outras flags do `docker run`.
        if arg.contains('=') || eh_flag_docker_run_booleana(arg) {
            opt_idx += 1;
        } else if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
            // Flag curta colada com valor, ex.: `-v/a:/b`, `-w/src`, `-p80:80`
            opt_idx += 1;
        } else {
            // Flag que consome próximo token como argumento (ex.: `-v a:b`, `-w /src`, `--name x`).
            opt_idx += 2;
        }
    }

    // 3. Limita `CARGO_BUILD_JOBS` existentes e verifica se o comando do container invoca `cargo`.
    let max_jobs_efetivo = (cpus_efetivo.floor() as u32).clamp(1, tetos.max_cargo_jobs);
    let mut tem_cargo_jobs = false;
    for (ed_start, ed_end, valor_opt) in envs_cargo_jobs {
        tem_cargo_jobs = true;
        match valor_opt {
            Some(v) => {
                let limitado = validar_ou_limitar_jobs(&v, max_jobs_efetivo)?;
                if limitado != v.trim() {
                    edicoes.push(Edicao {
                        start: ed_start,
                        end: ed_end,
                        texto: format!("-e CARGO_BUILD_JOBS={limitado}"),
                    });
                }
            }
            None => {
                // `-e CARGO_BUILD_JOBS` herdando do host sem limite explícito: fixa no teto.
                edicoes.push(Edicao {
                    start: ed_start,
                    end: ed_end,
                    texto: format!("-e CARGO_BUILD_JOBS={max_jobs_efetivo}"),
                });
            }
        }
    }

    // Tokens após a imagem `<IMAGE>` compõem o comando executado dentro do container.
    let container_invoca_cargo = if opt_idx + 1 < seg.len() {
        seg[opt_idx + 1..]
            .iter()
            .filter_map(palavra_ref)
            .any(|p| texto_invoca_cargo(p.4))
    } else {
        false
    };

    // 4. Injeta flags ausentes imediatamente após `run` (zero aspas duplas).
    let mut injecoes: Vec<String> = Vec::new();
    if !tem_cpus {
        injecoes.push(format!("--cpus={cpus_fmt}"));
    }
    if !tem_memory {
        injecoes.push(format!("--memory={mem_fmt}"));
    }
    if !tem_cargo_jobs && container_invoca_cargo {
        injecoes.push(format!("-e CARGO_BUILD_JOBS={max_jobs_efetivo}"));
    }
    if !injecoes.is_empty() {
        edicoes.push(Edicao {
            start: run_pos_fim,
            end: run_pos_fim,
            texto: format!(" {}", injecoes.join(" ")),
        });
    }

    Ok(ResSegmento {
        usa_docker_run: true,
        gerencia_trava_externa: false,
    })
}
