#![forbid(unsafe_code)]

//! Domínio puro de varredura segura de integrações alcançáveis e chaves soltas (`C5-43`, `INT-02`,
//! `INT-05`, `INT-14`):
//! - Classificador e parser puro de arquivos `.env*` (excluindo `.env.example`, `.env.sample`,
//!   `.env.template` e `.env.dist`) e referências `op://`, `pass://` e `orq-chave` em scripts
//!   (respeitando teto `<= 1 MiB`, pulando `.git`, `node_modules`, `target`, `.venv` e binários);
//! - Extração **exclusivamente de metadados** `{ servico_inferido, nome_variavel, tipo_sinal,
//!   locais: [{ caminho, linha }] }` limitado a no máximo `3` localizações por sinal, ignorando
//!   variáveis públicas (`PUBLIC_*`, `NEXT_PUBLIC_*`, `VITE_*`, `NODE_ENV`, `PORT`, `HOST`, `TZ`)
//!   e descartando imediatamente qualquer byte após `=` na leitura da linha (zero armazenamento
//!   ou retorno de valores em qualquer struct);
//! - Agregador de estado de integrações (`GET /api/v1/conexoes/integracoes/estado`, `INT-02`,
//!   cache de `120 s` por pessoa, rate-limit `6/min` para `?forcar=1`, zero cabeçalhos secretos
//!   nem argumentos sensíveis).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

use crate::c5_cofres::cofres::{ReferenciaChave, nome_chave_valido_lexico};
use crate::c5_cofres::{
    AtorCofre, ERRO_DESCOBERTA_ENTRADA_INVALIDA, ERRO_INTEGRACAO_RATE_LIMIT, ErroC5Cofres,
    contem_controle_ou_m73, eh_char_controle_ou_m73, exigir_ator_pessoa_completo,
};

// ── Constantes normativas C5-43 ──────────────────────────────────────────────────────────────

/// Teto máximo de tamanho de arquivo analisado na descoberta (`1 MiB`, `C5-43.2`).
pub const MAX_ARQUIVO_DESCOBERTA_BYTES: u64 = 1_048_576;

/// Número máximo de localizações retornadas por sinal descoberto (`3`, `C5-43.2`).
pub const MAX_LOCAIS_POR_SINAL: usize = 3;

/// Timeout padrão da varredura de área (`5 s`, `C5-43.2`).
pub const TIMEOUT_VARREDURA_MAX_MS: u64 = 5_000;

/// TTL do cache por pessoa em `GET /api/v1/conexoes/integracoes/estado` (`120 s` = `2 min`, `C5-43.1`).
pub const CACHE_INTEGRACOES_TTL_S: i64 = 120;

/// Limite de chamadas `?forcar=1` por minuto em `GET /api/v1/conexoes/integracoes/estado` (`6/min`, `C5-43.1`).
pub const RATE_LIMIT_FORCAR_MAX: usize = 6;

/// Janela do rate-limit de `?forcar=1` em segundos (`60 s`, `C5-43.1`).
pub const RATE_LIMIT_FORCAR_JANELA_S: i64 = 60;

/// Diretórios sempre ignorados na varredura de descoberta (`C5-43.2`).
pub const DIRETORIOS_IGNORADOS_DESCOBERTA: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    ".next",
    "dist",
    ".turbo",
    "vendor",
];

/// Nomes exatos de arquivos `.env` de exemplo excluídos da varredura (`C5-43.2`).
pub const ARQUIVOS_ENV_EXEMPLO: &[&str] =
    &[".env.example", ".env.sample", ".env.template", ".env.dist"];

/// Prefixos de variáveis públicas ignoradas pela descoberta (`C5-43.2`).
pub const PREFIXOS_VARIAVEIS_PUBLICAS: &[&str] = &["PUBLIC_", "NEXT_PUBLIC_", "VITE_"];

/// Nomes exatos de variáveis públicas/operacionais ignoradas pela descoberta (`C5-43.2`).
pub const NOMES_VARIAVEIS_PUBLICAS: &[&str] = &["NODE_ENV", "PORT", "HOST", "TZ"];

/// Limite de bytes lidos antes do `=` numa linha `.env*` (descartando o resto sem alocar).
const MAX_BYTES_NOME_ENV_LINHA: usize = 128;

// ── Classificação pura de caminhos e arquivos (`C5-43.2`) ───────────────────────────────────

/// Motivo pelo qual um arquivo foi ignorado na varredura de descoberta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoIgnoradoDescoberta {
    CaminhoInvalido,
    DiretorioIgnorado,
    ExemploEnv,
    TamanhoExcedido,
    Binario,
    Symlink,
    ExtensaoNaoSuportada,
}

/// Classificação pura de um arquivo candidato à varredura `C5-43.2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "classe", content = "motivo", rename_all = "snake_case")]
pub enum ClassificacaoArquivoDescoberta {
    EnvSecreto,
    ScriptAnalisavel,
    Ignorado(MotivoIgnoradoDescoberta),
}

/// Retorna `true` se o diretório deve ser pulado na varredura (`C5-43.2`).
pub fn deve_ignorar_diretorio(nome: &str) -> bool {
    let low = nome.to_ascii_lowercase();
    DIRETORIOS_IGNORADOS_DESCOBERTA.contains(&low.as_str())
}

/// Retorna `true` se o arquivo é um modelo `.env` de exemplo (`.env.example`, `.env.sample`,
/// `.env.template`, `.env.dist` ou sufixos equivalentes).
pub fn eh_arquivo_env_exemplo(nome_arquivo: &str) -> bool {
    let low = nome_arquivo.to_ascii_lowercase();
    ARQUIVOS_ENV_EXEMPLO.contains(&low.as_str())
        || ((low.starts_with(".env.") || low.contains(".env."))
            && (low.ends_with(".example")
                || low.ends_with(".sample")
                || low.ends_with(".template")
                || low.ends_with(".dist")))
}

/// Retorna `true` se o arquivo é um `.env*` alvo de varredura de chaves soltas (`C5-43.2`).
pub fn eh_arquivo_env_alvo(nome_arquivo: &str) -> bool {
    if eh_arquivo_env_exemplo(nome_arquivo) {
        return false;
    }
    let low = nome_arquivo.to_ascii_lowercase();
    low == ".env" || low.starts_with(".env.") || low.ends_with(".env")
}

/// Retorna `true` se o arquivo é um script ou arquivo de configuração textual analisável para
/// referências `op://`, `pass://` e `orq-chave`.
pub fn eh_arquivo_script_alvo(nome_arquivo: &str) -> bool {
    if eh_arquivo_env_alvo(nome_arquivo) || eh_arquivo_env_exemplo(nome_arquivo) {
        return false;
    }
    let low = nome_arquivo.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "makefile" | "dockerfile" | "justfile" | "procfile"
    ) {
        return true;
    }
    let Some((_, ext)) = low.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "py"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "jsx"
            | "rs"
            | "go"
            | "rb"
            | "php"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "jsonc"
            | "ps1"
            | "cmd"
            | "bat"
            | "mk"
            | "conf"
            | "ini"
            | "cfg"
    )
}

/// Retorna `true` para variáveis públicas que devem ser ignoradas pela descoberta (`C5-43.2`).
pub fn eh_variavel_publica(nome: &str) -> bool {
    let up = nome.to_ascii_uppercase();
    if NOMES_VARIAVEIS_PUBLICAS.contains(&up.as_str()) {
        return true;
    }
    PREFIXOS_VARIAVEIS_PUBLICAS
        .iter()
        .any(|p| up.starts_with(p))
}

/// Detecta conteúdo binário a partir de amostra inicial (presença de NUL ou UTF-8 inválido).
pub fn parece_binario(amostra: &[u8]) -> bool {
    let trecho = &amostra[..amostra.len().min(8_192)];
    if trecho.contains(&0) {
        return true;
    }
    match std::str::from_utf8(trecho) {
        Ok(_) => false,
        Err(err) => err.error_len().is_some(),
    }
}

/// Classifica um caminho relativo, tamanho e amostra inicial conforme `C5-43.2`.
pub fn classificar_arquivo_descoberta(
    caminho_rel: &str,
    tamanho_bytes: u64,
    amostra: &[u8],
) -> ClassificacaoArquivoDescoberta {
    if !caminho_rel_valido(caminho_rel) {
        return ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::CaminhoInvalido);
    }
    let componentes: Vec<&str> = caminho_rel.split('/').collect();
    if componentes
        .iter()
        .take(componentes.len().saturating_sub(1))
        .any(|c| deve_ignorar_diretorio(c))
    {
        return ClassificacaoArquivoDescoberta::Ignorado(
            MotivoIgnoradoDescoberta::DiretorioIgnorado,
        );
    }
    let nome_arquivo = componentes.last().copied().unwrap_or("");
    if deve_ignorar_diretorio(nome_arquivo) {
        return ClassificacaoArquivoDescoberta::Ignorado(
            MotivoIgnoradoDescoberta::DiretorioIgnorado,
        );
    }
    if eh_arquivo_env_exemplo(nome_arquivo) {
        return ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::ExemploEnv);
    }
    if tamanho_bytes > MAX_ARQUIVO_DESCOBERTA_BYTES {
        return ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::TamanhoExcedido);
    }
    if parece_binario(amostra) {
        return ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::Binario);
    }
    if eh_arquivo_env_alvo(nome_arquivo) {
        return ClassificacaoArquivoDescoberta::EnvSecreto;
    }
    if eh_arquivo_script_alvo(nome_arquivo) {
        return ClassificacaoArquivoDescoberta::ScriptAnalisavel;
    }
    ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::ExtensaoNaoSuportada)
}

fn caminho_rel_valido(caminho: &str) -> bool {
    if caminho.is_empty()
        || caminho.len() > 1_024
        || caminho != caminho.trim()
        || caminho.starts_with('/')
        || caminho.contains('\\')
        || contem_controle_ou_m73(caminho)
    {
        return false;
    }
    caminho
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

// ── Metadados exclusivos da descoberta (ZERO campo de valor!) (`C5-43.2`) ───────────────────

/// Tipo de sinal detectado na varredura (`INT-05`, `INT-14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoSinalDescoberta {
    ChaveSoltaEnv,
    ReferenciaOnepassword,
    ReferenciaProtonPass,
    ChamadaOrqChave,
}

/// Localização `{ caminho, linha }` de um sinal descoberto (`<= 3` por sinal).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LocalSinalDescoberta {
    pub caminho: String,
    pub linha: usize,
}

/// Sinal de descoberta devolvido por `integracoes/descoberta` e `chaves/soltas`.
/// Por construção, contém exclusivamente metadados (jamais armazena ou retorna valores).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SinalDescoberta {
    pub servico_inferido: String,
    pub nome_variavel: String,
    pub tipo_sinal: TipoSinalDescoberta,
    pub locais: Vec<LocalSinalDescoberta>,
}

/// Relatório consolidado da varredura pura de descoberta (`C5-43.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoDescoberta {
    pub sinais: Vec<SinalDescoberta>,
    pub arquivos_analisados: usize,
    pub arquivos_ignorados: usize,
    pub truncado_por_tempo: bool,
}

/// Acumulador determinístico de sinais garantindo no máximo `3` localizações por sinal.
#[derive(Debug, Default, Clone)]
pub struct AcumuladorDescoberta {
    sinais: BTreeMap<(String, TipoSinalDescoberta), SinalDescoberta>,
}

impl AcumuladorDescoberta {
    pub fn novo() -> Self {
        Self::default()
    }

    /// Registra uma ocorrência de sinal respeitando deduplicação e o teto estrito de `3` locais.
    pub fn registrar(
        &mut self,
        nome_variavel: String,
        servico_inferido: String,
        tipo_sinal: TipoSinalDescoberta,
        caminho: &str,
        linha: usize,
    ) {
        if eh_variavel_publica(&nome_variavel) {
            return;
        }
        let local = LocalSinalDescoberta {
            caminho: caminho.to_owned(),
            linha,
        };
        let chave = (nome_variavel.clone(), tipo_sinal);
        let entrada = self.sinais.entry(chave).or_insert_with(|| SinalDescoberta {
            servico_inferido,
            nome_variavel,
            tipo_sinal,
            locais: Vec::new(),
        });
        if !entrada.locais.contains(&local) {
            entrada.locais.push(local);
            entrada.locais.sort();
            if entrada.locais.len() > MAX_LOCAIS_POR_SINAL {
                entrada.locais.truncate(MAX_LOCAIS_POR_SINAL);
            }
        }
    }

    /// Retorna todos os sinais acumulados (`INT-05`: `GET /api/v1/areas/{area}/integracoes/descoberta`).
    pub fn finalizar_todos(&self) -> Vec<SinalDescoberta> {
        self.sinais.values().cloned().collect()
    }

    /// Retorna exclusivamente chaves soltas em `.env*` (`INT-14`: `GET /api/v1/areas/{area}/chaves/soltas`).
    pub fn finalizar_chaves_soltas(&self) -> Vec<SinalDescoberta> {
        self.sinais
            .values()
            .filter(|s| s.tipo_sinal == TipoSinalDescoberta::ChaveSoltaEnv)
            .cloned()
            .collect()
    }
}

/// Infere o identificador do serviço a partir do nome da variável ou item de referência.
pub fn inferir_servico_por_nome(nome: &str) -> String {
    let up = nome.to_ascii_uppercase();
    let regras: &[(&[&str], &str)] = &[
        (&["OPENAI_"], "openai"),
        (&["ANTHROPIC_", "CLAUDE_"], "anthropic"),
        (
            &["GEMINI_", "GOOGLE_AI_", "GOOGLE_GENERATIVE_"],
            "google_ai",
        ),
        (&["STRIPE_"], "stripe"),
        (&["GITHUB_", "GH_"], "github"),
        (&["CLOUDFLARE_", "CF_"], "cloudflare"),
        (&["SUPABASE_"], "supabase"),
        (
            &["POSTGRES_", "PG_", "PGPASSWORD", "DATABASE_URL"],
            "postgres",
        ),
        (&["REDIS_", "UPSTASH_"], "redis"),
        (&["AWS_"], "aws"),
        (&["GCP_", "GOOGLE_CLOUD_"], "gcp"),
        (&["AZURE_"], "azure"),
        (&["TELEGRAM_", "TG_"], "telegram"),
        (&["WHATSAPP_", "META_", "FACEBOOK_", "INSTAGRAM_"], "meta"),
        (&["SLACK_"], "slack"),
        (&["DISCORD_"], "discord"),
        (&["NOTION_"], "notion"),
        (&["LINEAR_"], "linear"),
        (&["SENTRY_"], "sentry"),
        (&["VERCEL_"], "vercel"),
        (&["NETLIFY_"], "netlify"),
        (&["RESEND_", "SENDGRID_", "POSTMARK_", "SMTP_"], "email"),
        (&["TWILIO_"], "twilio"),
        (&["ELEVENLABS_"], "elevenlabs"),
        (&["SHOPEE_"], "shopee"),
        (&["AMAZON_"], "amazon"),
        (&["MERCADOLIVRE_", "ML_"], "mercadolivre"),
        (&["PROTON_"], "proton_pass"),
        (&["OP_", "ONEPASSWORD_"], "onepassword"),
        (&["COMPOSIO_"], "composio"),
        (&["FIGMA_"], "figma"),
        (&["FIRECRAWL_"], "firecrawl"),
        (&["TAVILY_"], "tavily"),
        (&["EXA_"], "exa"),
        (&["BRAVE_"], "brave"),
        (&["POSTHOG_"], "posthog"),
        (&["HUBSPOT_"], "hubspot"),
        (&["NEON_"], "neon"),
        (&["CONVEX_"], "convex"),
        (&["TURSO_"], "turso"),
    ];
    for &(prefixos, servico) in regras {
        if prefixos.iter().any(|p| up.starts_with(p) || up == *p) {
            return (*servico).to_owned();
        }
    }
    "desconhecido".to_owned()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EstadoValorEnv {
    Nome,
    ComentarioLinha,
    InicioValor,
    ValorSemAspas,
    ValorAspasSimples,
    ValorAspasDuplas { escape: bool },
    ValorCrase,
    AposFecharAspas,
}

fn lhs_apenas_espacos_ou_bom(lhs: &[u8], primeira_linha: bool) -> bool {
    let resto = if primeira_linha && lhs.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &lhs[3..]
    } else {
        lhs
    };
    resto.iter().all(|&b| matches!(b, b' ' | b'\t' | b'\r'))
}

/// Lê um fluxo `.env*` descartando imediatamente todos os bytes após `=` (inclusive através de
/// valores multiline entre `"..."`, `'...'` ou `` `...` `` com escapes `\` em aspas duplas), sem
/// jamais alocar, armazenar ou retornar qualquer valor de variável (`C5-43.2`).
pub fn escanear_env_reader<R: Read>(
    caminho_rel: &str,
    tamanho_bytes: u64,
    reader: R,
    acumulador: &mut AcumuladorDescoberta,
) -> Result<bool, ErroC5Cofres> {
    if !caminho_rel_valido(caminho_rel) {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_DESCOBERTA_ENTRADA_INVALIDA,
            "Caminho relativo inválido para varredura de arquivo .env.",
        )
        .com_regra("C5-43.2"));
    }
    let nome_arq = caminho_rel.rsplit('/').next().unwrap_or(caminho_rel);
    if !eh_arquivo_env_alvo(nome_arq) || tamanho_bytes > MAX_ARQUIVO_DESCOBERTA_BYTES {
        return Ok(false);
    }

    let mut leitor = BufReader::new(reader.take(MAX_ARQUIVO_DESCOBERTA_BYTES + 1));
    let mut total_lido: u64 = 0;
    let mut linha_num: usize = 1;
    let mut nome_buf: Zeroizing<Vec<u8>> =
        Zeroizing::new(Vec::with_capacity(MAX_BYTES_NOME_ENV_LINHA));
    let mut estado = EstadoValorEnv::Nome;
    let mut linha_longa_lhs = false;
    let mut coletados: Vec<(String, usize)> = Vec::new();

    loop {
        let fatia = match leitor.fill_buf() {
            Ok([]) => break,
            Ok(b) => b,
            Err(_) => {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_DESCOBERTA_ENTRADA_INVALIDA,
                    "Falha ao ler arquivo .env durante varredura.",
                )
                .com_regra("C5-43.2"));
            }
        };
        let n = fatia.len();
        total_lido = total_lido.saturating_add(n as u64);
        if total_lido > MAX_ARQUIVO_DESCOBERTA_BYTES {
            return Ok(false);
        }

        for &byte in fatia {
            if byte == 0 {
                // Arquivo binário: aborta sem registrar nada
                return Ok(false);
            }
            match estado {
                EstadoValorEnv::Nome => {
                    if byte == b'\n' {
                        nome_buf.clear();
                        linha_longa_lhs = false;
                        linha_num += 1;
                    } else if byte == b'#'
                        && !linha_longa_lhs
                        && lhs_apenas_espacos_ou_bom(&nome_buf, linha_num == 1)
                    {
                        // Linha comentada (`# ...`): ignora até `\n` sem jamais abrir aspas
                        // quando houver `="` dentro do comentário (`R2-4`).
                        nome_buf.clear();
                        linha_longa_lhs = false;
                        estado = EstadoValorEnv::ComentarioLinha;
                    } else if matches!(byte, b' ' | b'\t' | b'\r')
                        && !linha_longa_lhs
                        && lhs_apenas_espacos_ou_bom(&nome_buf, linha_num == 1)
                    {
                        // Ignora espaços iniciais antes do nome ou de `#` sem estourar o buffer LHS.
                    } else if byte == b'=' {
                        if !linha_longa_lhs
                            && let Some(var) = extrair_nome_var_env_lhs(&nome_buf, linha_num == 1)
                        {
                            coletados.push((var, linha_num));
                        }
                        nome_buf.clear();
                        linha_longa_lhs = false;
                        estado = EstadoValorEnv::InicioValor;
                    } else if nome_buf.len() < MAX_BYTES_NOME_ENV_LINHA {
                        nome_buf.push(byte);
                    } else {
                        linha_longa_lhs = true;
                    }
                }
                EstadoValorEnv::ComentarioLinha => {
                    if byte == b'\n' {
                        estado = EstadoValorEnv::Nome;
                        linha_num += 1;
                    }
                }
                EstadoValorEnv::InicioValor => match byte {
                    b' ' | b'\t' | b'\r' => {}
                    b'\n' => {
                        estado = EstadoValorEnv::Nome;
                        linha_num += 1;
                    }
                    b'"' => {
                        estado = EstadoValorEnv::ValorAspasDuplas { escape: false };
                    }
                    b'\'' => {
                        estado = EstadoValorEnv::ValorAspasSimples;
                    }
                    b'`' => {
                        estado = EstadoValorEnv::ValorCrase;
                    }
                    _ => {
                        estado = EstadoValorEnv::ValorSemAspas;
                    }
                },
                EstadoValorEnv::ValorSemAspas => {
                    if byte == b'\n' {
                        estado = EstadoValorEnv::Nome;
                        linha_num += 1;
                    }
                }
                EstadoValorEnv::ValorAspasSimples => {
                    if byte == b'\n' {
                        linha_num += 1;
                    } else if byte == b'\'' {
                        estado = EstadoValorEnv::AposFecharAspas;
                    }
                }
                EstadoValorEnv::ValorAspasDuplas { escape } => {
                    if escape {
                        if byte == b'\n' {
                            linha_num += 1;
                        }
                        estado = EstadoValorEnv::ValorAspasDuplas { escape: false };
                    } else if byte == b'\\' {
                        estado = EstadoValorEnv::ValorAspasDuplas { escape: true };
                    } else if byte == b'"' {
                        estado = EstadoValorEnv::AposFecharAspas;
                    } else if byte == b'\n' {
                        linha_num += 1;
                    }
                }
                EstadoValorEnv::ValorCrase => {
                    if byte == b'\n' {
                        linha_num += 1;
                    } else if byte == b'`' {
                        estado = EstadoValorEnv::AposFecharAspas;
                    }
                }
                EstadoValorEnv::AposFecharAspas => {
                    if byte == b'\n' {
                        estado = EstadoValorEnv::Nome;
                        linha_num += 1;
                    }
                }
            }
        }
        leitor.consume(n);
    }

    for (var, linha) in coletados {
        let servico = inferir_servico_por_nome(&var);
        acumulador.registrar(
            var,
            servico,
            TipoSinalDescoberta::ChaveSoltaEnv,
            caminho_rel,
            linha,
        );
    }

    Ok(true)
}

/// Versão pura sobre bytes em memória para `.env*` (descarta tudo após `=` sem armazenar valor).
pub fn escanear_env_bytes(
    caminho_rel: &str,
    conteudo: &[u8],
    acumulador: &mut AcumuladorDescoberta,
) -> Result<bool, ErroC5Cofres> {
    if classificar_arquivo_descoberta(caminho_rel, conteudo.len() as u64, conteudo)
        != ClassificacaoArquivoDescoberta::EnvSecreto
    {
        return Ok(false);
    }
    escanear_env_reader(caminho_rel, conteudo.len() as u64, conteudo, acumulador)
}

fn extrair_nome_var_env_lhs(lhs_bytes: &[u8], primeira_linha: bool) -> Option<String> {
    let bytes = if primeira_linha && lhs_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &lhs_bytes[3..]
    } else {
        lhs_bytes
    };
    let texto = std::str::from_utf8(bytes).ok()?;
    let trimmed = texto.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let candidato = trimmed
        .strip_prefix("export")
        .and_then(|r| {
            let primeiro = r.chars().next()?;
            if primeiro == ' ' || primeiro == '\t' {
                Some(r.trim())
            } else {
                None
            }
        })
        .unwrap_or(trimmed);

    if !nome_var_env_valido(candidato) {
        return None;
    }
    let normalizado = candidato.to_ascii_uppercase();
    if eh_variavel_publica(&normalizado) {
        return None;
    }
    Some(normalizado)
}

fn nome_var_env_valido(s: &str) -> bool {
    let b = s.as_bytes();
    if !(2..=64).contains(&b.len()) {
        return false;
    }
    let primeiro = b[0].is_ascii_alphabetic() || b[0] == b'_';
    primeiro
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Extrai exclusivamente referências `op://`, `pass://` e chamadas `orq-chave` de um script
/// textual (`<= 1 MiB`, não-binário), sem jamais armazenar nem retornar valores secretos (`C5-43.2`).
pub fn escanear_script_bytes(
    caminho_rel: &str,
    conteudo: &[u8],
    acumulador: &mut AcumuladorDescoberta,
) -> Result<bool, ErroC5Cofres> {
    if !caminho_rel_valido(caminho_rel) {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_DESCOBERTA_ENTRADA_INVALIDA,
            "Caminho relativo inválido para varredura de script.",
        )
        .com_regra("C5-43.2"));
    }
    if classificar_arquivo_descoberta(caminho_rel, conteudo.len() as u64, conteudo)
        != ClassificacaoArquivoDescoberta::ScriptAnalisavel
    {
        return Ok(false);
    }
    let Ok(texto) = std::str::from_utf8(conteudo) else {
        return Ok(false);
    };

    for (idx, linha) in texto.lines().enumerate() {
        let num_linha = idx + 1;
        let var_atribuicao = extrair_var_esquerda_script(linha);

        // 1. Referências `op://` e `pass://`
        for (esquema, tipo) in [
            ("op://", TipoSinalDescoberta::ReferenciaOnepassword),
            ("pass://", TipoSinalDescoberta::ReferenciaProtonPass),
        ] {
            let mut offset = 0;
            while let Some(rel_pos) = linha[offset..].find(esquema) {
                let inicio = offset + rel_pos;
                let resto = &linha[inicio..];
                let aspas_abertura = if inicio > 0 {
                    linha[..inicio]
                        .chars()
                        .next_back()
                        .filter(|&c| c == '"' || c == '\'')
                } else {
                    None
                };
                let fim_rel = if let Some(aspas) = aspas_abertura {
                    resto.find([aspas, '\r', '\n']).unwrap_or(resto.len())
                } else {
                    resto
                        .find(|c: char| {
                            c.is_whitespace()
                                || matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | ',' | ';')
                        })
                        .unwrap_or(resto.len())
                };
                let candidato = &resto[..fim_rel];
                if let Ok(ref_validada) = ReferenciaChave::parsear(candidato) {
                    let (item_ou_nome, campo_opt) = match &ref_validada {
                        ReferenciaChave::Onepassword { item, campo, .. }
                        | ReferenciaChave::ProtonPass { item, campo, .. } => {
                            (item.as_str(), Some(campo.as_str()))
                        }
                        ReferenciaChave::LocalHkdf { nome, .. } => (nome.as_str(), None),
                    };
                    let nome_var = var_atribuicao.clone().unwrap_or_else(|| {
                        sintetizar_nome_var_de_referencia(item_ou_nome, campo_opt)
                    });
                    let servico = {
                        let pelo_var = inferir_servico_por_nome(&nome_var);
                        if pelo_var != "desconhecido" {
                            pelo_var
                        } else {
                            let pelo_item = inferir_servico_por_nome(&format!("{item_ou_nome}_"));
                            if pelo_item != "desconhecido" {
                                pelo_item
                            } else if tipo == TipoSinalDescoberta::ReferenciaOnepassword {
                                "onepassword".to_owned()
                            } else {
                                "proton_pass".to_owned()
                            }
                        }
                    };
                    acumulador.registrar(nome_var, servico, tipo, caminho_rel, num_linha);
                }
                offset = inicio + esquema.len();
            }
        }

        // 2. Invocações `orq-chave <NOME | referencia>`
        let mut offset = 0;
        while let Some(rel_pos) = linha[offset..].find("orq-chave") {
            let inicio = offset + rel_pos;
            let anterior_ok = inicio == 0
                || linha[..inicio]
                    .chars()
                    .next_back()
                    .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
            let fim_cmd = inicio + "orq-chave".len();
            let depois_ok = linha[fim_cmd..]
                .chars()
                .next()
                .is_some_and(|c| c == ' ' || c == '\t');
            if anterior_ok
                && depois_ok
                && let Some(arg) = extrair_alvo_orq_chave(&linha[fim_cmd..])
                && let Some(nome_var) = nome_var_de_alvo_orq_chave(arg)
            {
                let servico = inferir_servico_por_nome(&nome_var);
                acumulador.registrar(
                    nome_var,
                    servico,
                    TipoSinalDescoberta::ChamadaOrqChave,
                    caminho_rel,
                    num_linha,
                );
            }
            offset = fim_cmd;
        }
    }

    Ok(true)
}

fn extrair_var_esquerda_script(linha: &str) -> Option<String> {
    let pos_igual = linha.find('=')?;
    let esquerda = linha[..pos_igual].trim();
    let sem_prefixo = esquerda
        .strip_prefix("export ")
        .or_else(|| esquerda.strip_prefix("const "))
        .or_else(|| esquerda.strip_prefix("let "))
        .or_else(|| esquerda.strip_prefix("var "))
        .unwrap_or(esquerda)
        .trim();
    if nome_var_env_valido(sem_prefixo) {
        let up = sem_prefixo.to_ascii_uppercase();
        if !eh_variavel_publica(&up) {
            return Some(up);
        }
    }
    None
}

fn sintetizar_nome_var_de_referencia(item: &str, campo: Option<&str>) -> String {
    let combinado = match campo {
        Some(c) => format!("{item}_{c}"),
        None => item.to_owned(),
    };
    let mut out = String::with_capacity(combinado.len().min(64));
    let mut ultimo_sub = false;
    for ch in combinado.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            ultimo_sub = false;
        } else if !ultimo_sub && !out.is_empty() {
            out.push('_');
            ultimo_sub = true;
        }
    }
    let limpo = out.trim_end_matches('_');
    if limpo.len() >= 2 {
        limpo.to_owned()
    } else {
        "CHAVE_REFERENCIA".to_owned()
    }
}

fn extrair_alvo_orq_chave(apos_cmd: &str) -> Option<&str> {
    for raw in apos_cmd.split_whitespace() {
        let token = raw.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | ';' | ',' | '|')
        });
        if token.is_empty() {
            continue;
        }
        if token.starts_with('-') {
            if matches!(token, "--listar" | "--testar" | "-l" | "-t") {
                return None;
            }
            continue;
        }
        return Some(token);
    }
    None
}

fn nome_var_de_alvo_orq_chave(alvo: &str) -> Option<String> {
    if nome_chave_valido_lexico(alvo) {
        return Some(alvo.to_owned());
    }
    if let Ok(ReferenciaChave::LocalHkdf { nome, .. }) = ReferenciaChave::parsear(alvo) {
        return Some(nome);
    }
    None
}

/// Varre uma lista em memória de `(caminho_rel, conteudo_bytes)` em ordem determinística,
/// retornando o relatório de sinais (zero valores).
pub fn varrer_entradas_descoberta(entradas: &[(&str, &[u8])]) -> ResultadoDescoberta {
    let mut ordenadas: Vec<(&str, &[u8])> = entradas.to_vec();
    ordenadas.sort_by_key(|(c, _)| *c);

    let mut acumulador = AcumuladorDescoberta::novo();
    let mut analisados = 0usize;
    let mut ignorados = 0usize;

    for (caminho, conteudo) in ordenadas {
        match classificar_arquivo_descoberta(caminho, conteudo.len() as u64, conteudo) {
            ClassificacaoArquivoDescoberta::EnvSecreto => {
                if escanear_env_bytes(caminho, conteudo, &mut acumulador).unwrap_or(false) {
                    analisados += 1;
                } else {
                    ignorados += 1;
                }
            }
            ClassificacaoArquivoDescoberta::ScriptAnalisavel => {
                if escanear_script_bytes(caminho, conteudo, &mut acumulador).unwrap_or(false) {
                    analisados += 1;
                } else {
                    ignorados += 1;
                }
            }
            ClassificacaoArquivoDescoberta::Ignorado(_) => {
                ignorados += 1;
            }
        }
    }

    ResultadoDescoberta {
        sinais: acumulador.finalizar_todos(),
        arquivos_analisados: analisados,
        arquivos_ignorados: ignorados,
        truncado_por_tempo: false,
    }
}

/// Varre uma pasta de área em disco respeitando estritamente `C5-43.2`: não segue symlinks, pula
/// `.git`, `node_modules`, `target`, `.venv`, binários e arquivos `> 1 MiB`, aplica timeout
/// `<= 5 s` e nunca lê ou guarda valores de variáveis `.env*`.
pub fn varrer_diretorio_descoberta(
    raiz: &Path,
    timeout_ms: u64,
) -> Result<ResultadoDescoberta, ErroC5Cofres> {
    let meta_raiz = fs::symlink_metadata(raiz).map_err(|_| {
        ErroC5Cofres::entrada_invalida(
            ERRO_DESCOBERTA_ENTRADA_INVALIDA,
            "Diretório raiz de varredura indisponível.",
        )
        .com_regra("C5-43.2")
    })?;
    if meta_raiz.file_type().is_symlink() || !meta_raiz.is_dir() {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_DESCOBERTA_ENTRADA_INVALIDA,
            "Raiz de varredura não pode ser symlink nem arquivo comum.",
        )
        .com_regra("C5-43.2"));
    }
    #[cfg(unix)]
    let dev_raiz = meta_raiz.dev();

    let limite_ms = timeout_ms.clamp(1, TIMEOUT_VARREDURA_MAX_MS);
    let inicio = Instant::now();
    let mut acumulador = AcumuladorDescoberta::novo();
    let mut analisados = 0usize;
    let mut ignorados = 0usize;
    let mut truncado = false;

    let mut fila: VecDeque<(std::path::PathBuf, String)> = VecDeque::new();
    fila.push_back((raiz.to_path_buf(), String::new()));

    while let Some((dir_atual, prefixo_rel)) = fila.pop_front() {
        if inicio.elapsed().as_millis() as u64 >= limite_ms {
            truncado = true;
            break;
        }
        let Ok(leitura) = fs::read_dir(&dir_atual) else {
            ignorados += 1;
            continue;
        };
        let mut entradas: Vec<fs::DirEntry> = leitura.filter_map(Result::ok).collect();
        entradas.sort_by_key(|e| e.file_name());

        for ent in entradas {
            if inicio.elapsed().as_millis() as u64 >= limite_ms {
                truncado = true;
                break;
            }
            let Ok(smeta) = fs::symlink_metadata(ent.path()) else {
                ignorados += 1;
                continue;
            };
            if smeta.file_type().is_symlink() {
                ignorados += 1;
                continue;
            }
            #[cfg(unix)]
            if smeta.dev() != dev_raiz {
                // Pula pontos de montagem externos (`st_dev` diferente da raiz, `C5-43.2`).
                ignorados += 1;
                continue;
            }
            let nome = ent.file_name().to_string_lossy().into_owned();
            if smeta.is_dir() {
                if deve_ignorar_diretorio(&nome) {
                    ignorados += 1;
                    continue;
                }
                let prox_rel = if prefixo_rel.is_empty() {
                    nome
                } else {
                    format!("{prefixo_rel}/{nome}")
                };
                fila.push_back((ent.path(), prox_rel));
                continue;
            }
            if !smeta.is_file() {
                ignorados += 1;
                continue;
            }

            let caminho_rel = if prefixo_rel.is_empty() {
                nome
            } else {
                format!("{prefixo_rel}/{nome}")
            };
            let tamanho = smeta.len();
            if tamanho > MAX_ARQUIVO_DESCOBERTA_BYTES {
                ignorados += 1;
                continue;
            }
            let nome_arq = caminho_rel.rsplit('/').next().unwrap_or(&caminho_rel);
            if eh_arquivo_env_exemplo(nome_arq) {
                ignorados += 1;
                continue;
            }
            if eh_arquivo_env_alvo(nome_arq) {
                if let Ok(arq) = File::open(ent.path())
                    && escanear_env_reader(&caminho_rel, tamanho, arq, &mut acumulador)
                        .unwrap_or(false)
                {
                    analisados += 1;
                } else {
                    ignorados += 1;
                }
                continue;
            }
            if eh_arquivo_script_alvo(nome_arq) {
                if let Ok(arq) = File::open(ent.path()) {
                    let mut buf = Vec::new();
                    if arq
                        .take(MAX_ARQUIVO_DESCOBERTA_BYTES + 1)
                        .read_to_end(&mut buf)
                        .is_ok()
                        && buf.len() as u64 <= MAX_ARQUIVO_DESCOBERTA_BYTES
                        && escanear_script_bytes(&caminho_rel, &buf, &mut acumulador)
                            .unwrap_or(false)
                    {
                        analisados += 1;
                    } else {
                        ignorados += 1;
                    }
                } else {
                    ignorados += 1;
                }
            } else {
                ignorados += 1;
            }
        }
    }

    Ok(ResultadoDescoberta {
        sinais: acumulador.finalizar_todos(),
        arquivos_analisados: analisados,
        arquivos_ignorados: ignorados,
        truncado_por_tempo: truncado,
    })
}

// ── Agregador de estado de integrações (`INT-02`, `C5-43.1`) ────────────────────────────────

/// Os 5 estados fechados de integração em `GET /api/v1/conexoes/integracoes/estado` (`C5-43.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoIntegracao {
    Conectada,
    PrecisaAutorizar,
    Falhou,
    Instalada,
    Desligada,
}

/// Origem da integração agregada (`C5-43.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemIntegracao {
    ConectorMcp,
    ServidorFerramentas,
    CofreExterno,
    CliLocal,
}

/// Entrada bruta coletada antes da sanitização (nunca serializada diretamente; campos sensíveis
/// mantidos em `Zeroizing` e `Debug` redatado com `[REDACTED]`).
#[derive(Clone, PartialEq, Eq)]
pub struct EntradaIntegracaoBruta {
    pub nome: String,
    pub origem: OrigemIntegracao,
    pub destino_bruto: Zeroizing<String>,
    pub estado: EstadoIntegracao,
    pub cabecalhos_secretos: Vec<(String, Zeroizing<String>)>,
    pub argumentos_sensiveis: Vec<Zeroizing<String>>,
    pub ultima_verificacao_em: Option<i64>,
}

impl fmt::Debug for EntradaIntegracaoBruta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntradaIntegracaoBruta")
            .field("nome", &self.nome)
            .field("origem", &self.origem)
            .field("destino_bruto", &"[REDACTED]")
            .field("estado", &self.estado)
            .field("cabecalhos_secretos_qtd", &self.cabecalhos_secretos.len())
            .field("argumentos_sensiveis_qtd", &self.argumentos_sensiveis.len())
            .field("ultima_verificacao_em", &self.ultima_verificacao_em)
            .finish()
    }
}

/// Projeção segura devolvida em `GET /api/v1/conexoes/integracoes/estado` (`INT-02`, `C5-43.1`).
/// Nunca expõe cabeçalhos secretos, credenciais em URL, query strings nem argumentos sensíveis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ItemEstadoIntegracao {
    pub nome: String,
    pub origem: OrigemIntegracao,
    pub destino_resumido: String,
    pub estado: EstadoIntegracao,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultima_verificacao_em: Option<i64>,
}

/// Resposta agregada de `GET /api/v1/conexoes/integracoes/estado` (`INT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaEstadoIntegracoes {
    pub ok: bool,
    pub itens: Vec<ItemEstadoIntegracao>,
    pub do_cache: bool,
    pub atualizado_em: i64,
    pub expira_em: i64,
}

fn extrair_esquema_uri_inicial(s: &str) -> Option<&str> {
    let pos = s.find("://")?;
    let esquema = &s[..pos];
    let b = esquema.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphabetic() {
        return None;
    }
    if b[1..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'+' | b'-' | b'.'))
    {
        Some(esquema)
    } else {
        None
    }
}

fn eh_porta_numerica_valida(porta: &str) -> bool {
    !porta.is_empty()
        && porta.len() <= 5
        && !porta.starts_with('0')
        && porta.bytes().all(|b| b.is_ascii_digit())
        && porta.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn eh_hostname_uri_valido(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && !host.ends_with('-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn eh_host_porta_uri_valido(host_porta: &str) -> bool {
    if host_porta.is_empty() || host_porta.len() > 255 || host_porta.contains('@') {
        return false;
    }
    if let Some(resto_v6) = host_porta.strip_prefix('[') {
        let Some((ip_v6, sufixo)) = resto_v6.split_once(']') else {
            return false;
        };
        if ip_v6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return sufixo.is_empty()
            || sufixo
                .strip_prefix(':')
                .is_some_and(eh_porta_numerica_valida);
    }
    if host_porta.contains('[') || host_porta.contains(']') {
        return false;
    }
    if let Some((host, porta)) = host_porta.split_once(':') {
        eh_hostname_uri_valido(host) && eh_porta_numerica_valida(porta)
    } else {
        eh_hostname_uri_valido(host_porta)
    }
}

fn tokenizar_comando_seguro(s: &str) -> Option<Vec<Zeroizing<String>>> {
    let mut tokens: Vec<Zeroizing<String>> = Vec::new();
    let mut atual = Zeroizing::new(String::new());
    let mut em_token = false;
    let mut aspas: Option<char> = None;
    let mut escape = false;

    for ch in s.chars() {
        if escape {
            atual.push(ch);
            em_token = true;
            escape = false;
            continue;
        }
        match aspas {
            Some('\'') => {
                if ch == '\'' {
                    aspas = None;
                } else {
                    atual.push(ch);
                }
            }
            Some('"') => {
                if ch == '\\' {
                    escape = true;
                } else if ch == '"' {
                    aspas = None;
                } else {
                    atual.push(ch);
                }
            }
            _ => {
                if ch == '\\' {
                    escape = true;
                    em_token = true;
                } else if ch == '\'' || ch == '"' {
                    aspas = Some(ch);
                    em_token = true;
                } else if ch.is_whitespace() {
                    if em_token {
                        tokens.push(std::mem::take(&mut atual));
                        em_token = false;
                    }
                } else {
                    atual.push(ch);
                    em_token = true;
                }
            }
        }
    }
    // Aspas abertas ou escape pendente tornam o comando ambíguo — recusar para evitar vazamento.
    if aspas.is_some() || escape {
        return None;
    }
    if em_token {
        tokens.push(atual);
    }
    Some(tokens)
}

fn eh_atribuicao_env_comando(token: &str) -> bool {
    let Some((esq, _)) = token.split_once('=') else {
        return false;
    };
    let b = esq.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn nome_executavel_seguro(base: &str) -> bool {
    !base.is_empty()
        && base.len() <= 80
        && !base.starts_with('-')
        && !base.contains('=')
        && !base.contains('@')
        && !base.contains("://")
        && !segmento_parece_segredo(base)
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

/// Sanitiza qualquer destino bruto (URI de qualquer esquema `https://`, `wss://`, `redis://`,
/// `postgres://`, etc. ou comando local com atribuições `VAR=...` prefixadas), removendo userinfo,
/// query strings, fragmentos, caminhos sensíveis, cabeçalhos e argumentos de linha de comando.
pub fn sanitizar_destino_integracao(destino_bruto: &str) -> String {
    let limpo = Zeroizing::new(
        destino_bruto
            .chars()
            .filter(|&c| !eh_char_controle_ou_m73(c))
            .collect::<String>(),
    );
    let trimmed = limpo.trim();
    if trimmed.is_empty() {
        return "[sem_destino]".to_owned();
    }

    // 1. Qualquer URI iniciada por `<esquema>://`: devolve estritamente `<esquema>://<host>[:<porta>]`
    if let Some(esquema_raw) = extrair_esquema_uri_inicial(trimmed) {
        let esquema = esquema_raw.to_ascii_lowercase();
        let apos_esq = &trimmed[esquema_raw.len() + 3..];
        let fim_aut = apos_esq
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(apos_esq.len());
        let autoridade = &apos_esq[..fim_aut];
        let resto = &apos_esq[fim_aut..];

        if let Ok(url) = Url::parse(trimmed) {
            // Porta 0 é inválida em qualquer URI de integração (`1..=65535`).
            if url.port() == Some(0) {
                return format!("{esquema}://[redigido]");
            }
            // Proteção contra senha estritamente numérica seguida de `#`/`?` antes de `@`
            // (ex.: `postgres://admin:12345#frag@db.local:5432/app`), que o parser WHATWG
            // interpretaria como `host=admin, port=12345, fragment=frag@db.local...`.
            if url.username().is_empty()
                && url.password().is_none()
                && url.port().is_some()
                && resto.contains('@')
                && (resto.starts_with('#') || resto.starts_with('?') || !autoridade.contains('.'))
            {
                return format!("{esquema}://[redigido]");
            }
            return if let Some(host) = url.host_str() {
                let porta = url.port().map(|p| format!(":{p}")).unwrap_or_default();
                format!("{esquema}://{host}{porta}")
            } else {
                format!("{esquema}://[local]")
            };
        }
        // Fallback seguro quando `Url::parse` falha:
        // (a) Se o trecho após `#`/`?`/`/` contiver `@`, havia senha com caractere reservado antes
        //     de `@` (ex.: `#` ou `?` na senha) -> nunca emitir `user:SENHA` como `host:porta`.
        if resto.contains('@') {
            return format!("{esquema}://[redigido]");
        }
        let host_porta = autoridade
            .rfind('@')
            .map(|i| &autoridade[i + 1..])
            .unwrap_or(autoridade);
        // (b) Só aceitar `:` fora de IPv6 `[...]` quando o sufixo for porta estritamente numérica `1..=65535`.
        if eh_host_porta_uri_valido(host_porta) {
            return format!("{esquema}://{host_porta}");
        }
        return format!("{esquema}://[redigido]");
    }

    // 2. Comando local: tokeniza respeitando aspas/escapes, descarta atribuições `VAR=...` (e
    //    invólucro `env`) e devolve apenas o nome-base seguro do executável.
    let Some(tokens) = tokenizar_comando_seguro(trimmed) else {
        return "[comando_local]".to_owned();
    };
    let mut i = 0usize;
    while i < tokens.len() && eh_atribuicao_env_comando(tokens[i].as_str()) {
        i += 1;
    }
    if let Some(tok) = tokens.get(i) {
        let base_env = tok.rsplit(['/', '\\']).next().unwrap_or(tok.as_str());
        if base_env == "env" {
            i += 1;
            while i < tokens.len() {
                let t = tokens[i].as_str();
                if t == "-u" || t == "--unset" {
                    i += 2;
                    continue;
                }
                if t.starts_with('-') || eh_atribuicao_env_comando(t) {
                    i += 1;
                    continue;
                }
                break;
            }
        }
    }
    if let Some(exec_tok) = tokens.get(i) {
        let base = exec_tok
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(exec_tok.as_str());
        if nome_executavel_seguro(base) {
            return base.to_owned();
        }
    }

    "[comando_local]".to_owned()
}

fn segmento_parece_segredo(seg: &str) -> bool {
    let low = seg.to_ascii_lowercase();
    if low.starts_with("sk_")
        || low.starts_with("sk-")
        || low.starts_with("ghp_")
        || low.starts_with("github_pat_")
        || low.starts_with("ops_")
        || low.starts_with("pass_")
        || low.starts_with("xox")
        || low.starts_with("eyj")
    {
        return true;
    }
    seg.len() >= 28
        && seg.bytes().any(|b| b.is_ascii_digit())
        && seg.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Converte uma `EntradaIntegracaoBruta` em `ItemEstadoIntegracao` sem jamais vazar cabeçalhos
/// secretos nem argumentos sensíveis.
pub fn projetar_estado_integracao(entrada: &EntradaIntegracaoBruta) -> ItemEstadoIntegracao {
    let nome_limpo: String = entrada
        .nome
        .chars()
        .filter(|&c| !eh_char_controle_ou_m73(c))
        .take(80)
        .collect();
    ItemEstadoIntegracao {
        nome: nome_limpo.trim().to_owned(),
        origem: entrada.origem,
        destino_resumido: sanitizar_destino_integracao(entrada.destino_bruto.as_str()),
        estado: entrada.estado,
        ultima_verificacao_em: entrada.ultima_verificacao_em,
    }
}

#[derive(Debug, Clone)]
struct EntradaCacheIntegracoes {
    itens: Vec<ItemEstadoIntegracao>,
    atualizado_em: i64,
    expira_em: i64,
}

/// Agregador de estado de integrações com cache por pessoa de `120 s` e rate-limit `6/min` para
/// `?forcar=1` (`INT-02`, `C5-43.1`).
#[derive(Debug, Default)]
pub struct AgregadorEstadoIntegracoes {
    cache_por_pessoa: HashMap<String, EntradaCacheIntegracoes>,
    forcar_por_pessoa: HashMap<String, VecDeque<i64>>,
}

impl AgregadorEstadoIntegracoes {
    pub fn novo() -> Self {
        Self::default()
    }

    /// Consulta o estado das integrações alcançáveis pela pessoa aplicando autorização `C5-04`,
    /// cache de `120 s`, rate-limit de `6/min` em `forcar == true` (resistente a recuo de relógio
    /// e timestamps extremos) e projeção sanitizada.
    pub fn consultar_estado<F>(
        &mut self,
        ator: &AtorCofre,
        forcar: bool,
        agora_s: i64,
        coletar: F,
    ) -> Result<RespostaEstadoIntegracoes, ErroC5Cofres>
    where
        F: FnOnce() -> Vec<EntradaIntegracaoBruta>,
    {
        exigir_ator_pessoa_completo(ator, "C5-43.1")?;
        let chave_pessoa = ator.pessoa.to_ascii_lowercase();

        if forcar {
            let janela = self
                .forcar_por_pessoa
                .entry(chave_pessoa.clone())
                .or_default();
            // Descarta tanto entradas expiradas (>= 60 s) quanto entradas no futuro (recuo de relógio).
            janela.retain(|&ts| {
                ts <= agora_s && agora_s.saturating_sub(ts) < RATE_LIMIT_FORCAR_JANELA_S
            });
            if janela.len() >= RATE_LIMIT_FORCAR_MAX {
                let mais_antigo = janela.iter().copied().min().unwrap_or(agora_s);
                let decorrido = agora_s
                    .saturating_sub(mais_antigo)
                    .clamp(0, RATE_LIMIT_FORCAR_JANELA_S);
                let retry_after_s =
                    (RATE_LIMIT_FORCAR_JANELA_S - decorrido).clamp(1, RATE_LIMIT_FORCAR_JANELA_S);
                return Err(ErroC5Cofres::muitas_requisicoes(
                    ERRO_INTEGRACAO_RATE_LIMIT,
                    "Limite de 6 atualizações forçadas por minuto atingido para estado de integrações.",
                )
                .com_regra("C5-43.1")
                .com_detalhes(json!({
                    "limite_por_minuto": RATE_LIMIT_FORCAR_MAX,
                    "retry_after_s": retry_after_s,
                })));
            }
            janela.push_back(agora_s);
        } else if let Some(cached) = self.cache_por_pessoa.get(&chave_pessoa)
            && agora_s >= cached.atualizado_em
            && agora_s < cached.expira_em
        {
            return Ok(RespostaEstadoIntegracoes {
                ok: true,
                itens: cached.itens.clone(),
                do_cache: true,
                atualizado_em: cached.atualizado_em,
                expira_em: cached.expira_em,
            });
        }

        let brutas = coletar();
        let mut itens: Vec<ItemEstadoIntegracao> =
            brutas.iter().map(projetar_estado_integracao).collect();
        itens.sort_by(|a, b| a.nome.cmp(&b.nome).then_with(|| a.origem.cmp(&b.origem)));

        let expira_em = agora_s.saturating_add(CACHE_INTEGRACOES_TTL_S);
        self.cache_por_pessoa.insert(
            chave_pessoa,
            EntradaCacheIntegracoes {
                itens: itens.clone(),
                atualizado_em: agora_s,
                expira_em,
            },
        );

        Ok(RespostaEstadoIntegracoes {
            ok: true,
            itens,
            do_cache: false,
            atualizado_em: agora_s,
            expira_em,
        })
    }
}
