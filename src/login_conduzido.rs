#![forbid(unsafe_code)]
//! Login conduzido em caixa-preta (`EP10-02`, `C10-12`..`C10-14`, `C10-25`,
//! `C10-26.2`) e conferência de perfil com prova de isolamento (`EP10-03`,
//! `EP10-18`, `C10-07.8`, `C10-26.3`).
//!
//! Invariantes de segurança:
//! - executável e argumentos vêm só da tabela de agentes, nunca do servidor;
//! - o motor nunca vê, grava, copia nem repassa token de assinatura (`M-41`,
//!   `M-42`): na CLI conduzida só lê padrões fechados de saída (buffer limitado
//!   a 64 KiB) e só escreve o código colado de linha única;
//! - endereço de login, código de dispositivo e código colado ficam só em
//!   memória protegida (`SegredoMemoria`, zerada no `Drop`) e mascarados em
//!   `Mascara`; nunca entram em evento, registro ou armazenamento em disco;
//! - `conta.estado` nunca leva e-mail cru (`EP10-18`): leva `impressao` (HMAC
//!   local de 64 hex), `rotulo` curto (8 chars) e `plano` sem `@`;
//! - todo processo filho sobe em sessão Unix própria, com `umask 077`, sem
//!   variável de tela, com `DBUS_SESSION_BUS_ADDRESS` inválido, `OOM_ADJ_FILHO_COMANDO`
//!   e tem a árvore inteira encerrada e colhida no fim, cancelamento ou prazo.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use motor_acp::cliente::Conexao;
use motor_provedor_interno::classificador::{self, ClassificacaoTurno, EntradaClassificacao};
use motor_provedor_interno::transporte::{
    AtualizacaoInterna, BlocoPedidoInterno, ConexaoInterna, EntradaInterna, ErroRpcInterno,
    TipoOpcaoInterna,
};
use motor_provedor_interno::verificacao::UrlVolatil;
use regex::Regex;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot};

use crate::agentes::{ComandoEstado, Entrada, PadroesLogin, TipoCredencial};
use crate::armazenamento::EventoNovo;
use crate::caminhos;
use crate::contrato::{self, Erro, FinalidadeCredencialAgente, FormaLogin};
use crate::nucleo::{ChaveApiObtida, GuardaManutencaoPerfil, Motor, Resultado, id_valido, texto};
use crate::processo::{self, AmbienteAgente};
use crate::resumo;
use crate::segredos::{self, Perfil};
use crate::url_login::{self, DominioLogin};

const TETO_BUFFER_LINHA_BYTES: usize = 64 * 1024;
const TETO_SAIDA_ESTADO_BYTES: usize = 64 * 1024;
const MAX_CONFERENCIAS_TERMINAL: u32 = 5;
const MAX_HISTORICO_TERMINADOS: usize = 32;

/// Segredo efêmero em memória (`C10-05.3`, `C10-05.4`, `C10-36.3`).
/// `Debug` oculta o valor; não implementa `Display` nem `Serialize`; sobrescreve
/// com zeros ao sair de cena.
pub struct SegredoMemoria(String);

impl SegredoMemoria {
    pub fn novo(v: String) -> Self {
        Self(v)
    }

    pub fn expor(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SegredoMemoria {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SegredoMemoria {
    fn drop(&mut self) {
        segredos::apagar_bytes(std::mem::take(&mut self.0).into_bytes());
    }
}

fn hora_iso(instante: OffsetDateTime) -> String {
    instante
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

fn campo_invalido(campo: &str) -> Erro {
    let mut e = Erro::novo(
        contrato::CAMPO_INVALIDO,
        format!("Campo ausente ou inválido: {campo}."),
    );
    e.detalhes = Some(json!({ "campo": campo }));
    e
}

/// Valida o código colado recebido por `perfil.login_codigo`: linha única,
/// `1..=2048` bytes, sem `\r`, `\n`, `\0`, ESC, controles ASCII nem M-73.
pub fn validar_codigo_colado(codigo: &str) -> Result<(), Erro> {
    if codigo.is_empty() || codigo.len() > contrato::TETO_CODIGO_LOGIN_BYTES {
        return Err(campo_invalido("/codigo"));
    }
    if url_login::contem_char_proibido_m73(codigo) {
        return Err(campo_invalido("/codigo"));
    }
    if codigo.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(campo_invalido("/codigo"));
    }
    Ok(())
}

/// Remove sequências de escape ANSI (CSI / OSC) de texto cru vindo do PTY.
pub fn limpar_ansi(texto: &str) -> String {
    let bytes = texto.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                i += 1;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b']' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else if i < bytes.len() {
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Sinais reconhecidos pelo analisador de saída do PTY (C10-25.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinalLogin {
    Endereco(String),
    CodigoDispositivo(String),
    PedeCodigo,
    CodigoRecusado,
    PerguntaInesperada,
}

/// Analisador incremental com teto duro de 64 KiB por linha/buffer (`C10-36.4`).
pub struct AnalisadorSaidaLogin {
    buf: Vec<u8>,
    re_url: Option<Regex>,
    re_disp: Option<Regex>,
    re_pede: Option<Regex>,
    re_recusado: Option<Regex>,
    re_inesperada: Option<Regex>,
}

impl AnalisadorSaidaLogin {
    pub fn novo(padroes: Option<&PadroesLogin>) -> Self {
        let comp = |opt: Option<&String>, padrao: &str| {
            let expr = opt.map(String::as_str).unwrap_or(padrao);
            Regex::new(expr).ok()
        };
        Self {
            buf: Vec::new(),
            re_url: comp(
                padroes.and_then(|p| p.endereco.as_ref()),
                r#"(https?://[^\s"'<>]+)"#,
            ),
            re_disp: comp(
                padroes.and_then(|p| p.codigo_dispositivo.as_ref()),
                r"(?i)(?:enter code|user code|device code|c[óo]digo):\s*([A-Za-z0-9][A-Za-z0-9-]{3,31})",
            ),
            re_pede: comp(
                padroes.and_then(|p| p.pede_codigo.as_ref()),
                r"(?i)(?:paste\s+code|cole\s+o\s+c[óo]digo|authorization\s+code):",
            ),
            re_recusado: comp(
                padroes.and_then(|p| p.codigo_recusado.as_ref()),
                r"(?i)(?:invalid\s+code|code\s+rejected|c[óo]digo\s+inv[áa]lido)",
            ),
            re_inesperada: comp(
                padroes.and_then(|p| p.pergunta_inesperada.as_ref()),
                r"(?i)(?:choose\s+|select\s+|\[1/2\]|\[y/n\]|\[s/n\])",
            ),
        }
    }

    /// Alimenta bytes brutos do PTY e devolve os sinais encontrados. Nunca entra em pânico.
    pub fn alimentar(&mut self, pedaco: &[u8]) -> Vec<SinalLogin> {
        let mut sinais = Vec::new();
        for &b in pedaco {
            if b == b'\n' || b == b'\r' {
                if !self.buf.is_empty() {
                    let linha = String::from_utf8_lossy(&self.buf).into_owned();
                    self.buf.clear();
                    self.analisar_trecho(&linha, &mut sinais);
                }
            } else {
                if self.buf.len() >= TETO_BUFFER_LINHA_BYTES {
                    // Descarta metade mais antiga respeitando o teto duro de 64 KiB.
                    let corte = TETO_BUFFER_LINHA_BYTES / 2;
                    self.buf.drain(..corte);
                }
                self.buf.push(b);
            }
        }
        // Prompt interativo (ex.: "Paste code: ") pode vir sem `\n` no fim.
        if !self.buf.is_empty() {
            let pendente = String::from_utf8_lossy(&self.buf).into_owned();
            let limpo = limpar_ansi(&pendente);
            if self
                .re_inesperada
                .as_ref()
                .is_some_and(|r| r.is_match(&limpo))
            {
                self.buf.clear();
                sinais.push(SinalLogin::PerguntaInesperada);
            } else if self.re_pede.as_ref().is_some_and(|r| r.is_match(&limpo)) {
                self.buf.clear();
                sinais.push(SinalLogin::PedeCodigo);
            }
        }
        sinais
    }

    fn analisar_trecho(&self, cru: &str, sinais: &mut Vec<SinalLogin>) {
        let limpo = limpar_ansi(cru);
        if let Some(re) = &self.re_url
            && let Some(cap) = re.captures(&limpo)
            && let Some(m) = cap.get(1).or_else(|| cap.get(0))
        {
            let url = m.as_str().trim_end_matches(['.', ',', ';', ')', ']']);
            if !url.is_empty() {
                sinais.push(SinalLogin::Endereco(url.to_owned()));
            }
        }
        if let Some(re) = &self.re_disp
            && let Some(cap) = re.captures(&limpo)
            && let Some(m) = cap.get(1).or_else(|| cap.get(0))
        {
            let cod = m.as_str().trim();
            if !cod.is_empty() {
                sinais.push(SinalLogin::CodigoDispositivo(cod.to_owned()));
            }
        }
        if self
            .re_recusado
            .as_ref()
            .is_some_and(|r| r.is_match(&limpo))
        {
            sinais.push(SinalLogin::CodigoRecusado);
        }
        if self
            .re_inesperada
            .as_ref()
            .is_some_and(|r| r.is_match(&limpo))
        {
            sinais.push(SinalLogin::PerguntaInesperada);
        } else if self.re_pede.as_ref().is_some_and(|r| r.is_match(&limpo)) {
            sinais.push(SinalLogin::PedeCodigo);
        }
    }
}

// =========================================================================
// Conferência (`perfil.conferir`) e prova de isolamento (`C10-07.8`, `EP10-03`)
// =========================================================================

#[derive(Debug, Clone, Default)]
pub struct ResultadoConferencia {
    pub autenticado: Option<bool>,
    pub falta_login: Option<bool>,
    pub verificacao_pendente: Option<bool>,
    pub host_verificacao: Option<String>,
    pub plano: Option<String>,
    /// Rótulo cru devolvido pelo agente (em geral e-mail). Só existe na resposta
    /// de `perfil.conferir`; nunca vai a evento, log ou armazenamento (`EP10-18`).
    pub rotulo_cru: Option<String>,
    pub impressao: Option<String>,
    pub isolamento: Option<&'static str>,
    pub opcoes: Option<Value>,
    pub versao_agente: Option<String>,
    pub motivo: Option<String>,
    /// EP12-04 / C12-23.3: URL validada de verificação, estritamente volátil (`Zeroizing`),
    /// entregue apenas na resposta de `perfil.conferir`, nunca em evento/banco/log.
    pub url_verificacao_volatil: Option<UrlVolatil>,
}

fn ambiente_limpo_sem_tela(
    entrada: &Entrada,
    pasta_config: &Path,
    pasta_sessao: Option<&Path>,
) -> AmbienteAgente {
    let mut vars: BTreeMap<OsString, OsString> =
        crate::login::ambiente(entrada, pasta_config, pasta_sessao, std::env::vars_os())
            .into_iter()
            .collect();
    for tirar in ["DISPLAY", "WAYLAND_DISPLAY", "BROWSER"] {
        vars.remove(&OsString::from(tirar));
    }
    let dbus_fixado = entrada
        .ambiente
        .fixar
        .contains_key("DBUS_SESSION_BUS_ADDRESS")
        || entrada
            .credenciais
            .guarda_em_arquivo
            .contains_key("DBUS_SESSION_BUS_ADDRESS");
    if !dbus_fixado {
        vars.insert(
            OsString::from("DBUS_SESSION_BUS_ADDRESS"),
            OsString::from("unix:path=/nonexistent"),
        );
    }
    AmbienteAgente {
        vars,
        segredo: None,
    }
}

async fn ler_limitado(mut r: impl tokio::io::AsyncRead + Unpin, limite: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    while let Ok(n) = r.read(&mut tmp).await {
        if n == 0 {
            break;
        }
        let resta = limite.saturating_sub(out.len());
        if resta > 0 {
            out.extend_from_slice(&tmp[..n.min(resta)]);
        }
    }
    out
}

/// Fonte (a) de `perfil.conferir`: comando oficial de estado (`credenciais.estado`).
async fn conferir_por_comando_estado(
    m: &Motor,
    entrada: &Entrada,
    cmd_estado: &ComandoEstado,
    pasta_config: &Path,
) -> Result<ResultadoConferencia, Erro> {
    let Some(exe) = processo::achar_executavel(&cmd_estado.executavel) else {
        return Err(Erro::novo(
            contrato::AGENTE_NAO_INSTALADO,
            "O executável de conferência de estado do agente não está instalado.",
        ));
    };
    if let Err(e) = motor_provedor_interno::integridade::verificar_antes_de_subir(
        &m.pastas.dados,
        &entrada.id,
        &exe,
        entrada.sha256_binario.as_deref(),
    ) {
        return Err(Erro::novo(
            contrato::CLI_INTEGRIDADE_VIOLADA,
            format!("Integridade do executável recusada antes de subir: {e}."),
        ));
    }
    let pasta_tmp = m
        .pastas
        .execucao
        .join(format!("est-{}", uuid::Uuid::new_v4()));
    caminhos::criar_pasta_privada(&pasta_tmp).map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Falha ao preparar pasta temporária de conferência: {e}."),
        )
    })?;
    if !entrada.credenciais.pastas_novas.is_empty()
        && let Err(e) = processo::preparar_pastas_da_sessao(entrada, &pasta_tmp)
    {
        processo::limpar_pastas_da_sessao(&pasta_tmp);
        return Err(Erro::novo(
            contrato::INTERNO,
            format!("Falha ao preparar pastas isoladas de conferência: {e}."),
        ));
    }
    let mut args = cmd_estado.argumentos.clone();
    if let Ok(extra_flags) = processo::argumentos_de_pasta_perfil(entrada, pasta_config) {
        args.extend(extra_flags);
    }
    let amb = ambiente_limpo_sem_tela(entrada, pasta_config, Some(&pasta_tmp));
    let mut filho = match processo::subir(
        &exe,
        &args,
        &pasta_tmp,
        amb,
        m.politica().regras.privilegio_liberado,
    ) {
        Ok(f) => f,
        Err(e) => {
            processo::limpar_pastas_da_sessao(&pasta_tmp);
            return Err(Erro::novo(
                contrato::AGENTE_FALHOU_AO_INICIAR,
                format!("O comando de estado do agente não subiu: {e}."),
            ));
        }
    };
    let pid = filho.id().unwrap_or(0) as i32;
    if pid > 0 {
        let _ = processo::definir_oom_score_adj(pid, crate::padroes::OOM_ADJ_FILHO_COMANDO);
    }
    let stdout_opt = filho.stdout.take();
    let stdout_fut = async move {
        match stdout_opt {
            Some(s) => ler_limitado(s, TETO_SAIDA_ESTADO_BYTES).await,
            None => Vec::new(),
        }
    };
    let espera = tokio::time::timeout(Duration::from_secs(20), async {
        let (bytes, status) = tokio::join!(stdout_fut, filho.wait());
        (bytes, status)
    })
    .await;
    let (stdout_bytes, status) = match espera {
        Ok((b, Ok(st))) => (b, st),
        _ => {
            if pid > 0 {
                processo::matar_arvore(pid);
            }
            let _ = filho.wait().await;
            processo::limpar_pastas_da_sessao(&pasta_tmp);
            return Ok(ResultadoConferencia {
                autenticado: None,
                motivo: Some("prazo_estado".into()),
                ..Default::default()
            });
        }
    };
    if pid > 0 {
        processo::matar_arvore(pid);
    }
    processo::limpar_pastas_da_sessao(&pasta_tmp);

    let mut res = ResultadoConferencia::default();
    if cmd_estado.formato == "codigo_saida" {
        res.autenticado = Some(status.success());
        if !status.success() {
            res.falta_login = Some(true);
        }
        return Ok(res);
    }

    if cmd_estado.formato == "lista_integracoes_json" {
        if let Ok(v) = serde_json::from_slice::<Value>(&stdout_bytes)
            && let Some(parsed) = interpretar_lista_integracoes_json(&v, cmd_estado)
        {
            return Ok(parsed);
        }
        if !status.success() {
            res.autenticado = Some(false);
            res.falta_login = Some(true);
        }
        return Ok(res);
    }

    // Formato JSON: lê apenas a lista fechada de campos; descarta o resto.
    if let Ok(v) = serde_json::from_slice::<Value>(&stdout_bytes) {
        let campo_auth = cmd_estado
            .campo_autenticado
            .as_deref()
            .unwrap_or("loggedIn");
        if let Some(b) = ler_campo_json(&v, campo_auth).and_then(Value::as_bool) {
            res.autenticado = Some(b);
            if !b {
                res.falta_login = Some(true);
            }
        }
        let campo_rot = cmd_estado.campo_rotulo.as_deref().unwrap_or("email");
        if let Some(s) = ler_campo_json(&v, campo_rot)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            res.rotulo_cru = Some(s.to_owned());
        }
        let campo_pl = cmd_estado.campo_plano.as_deref().unwrap_or("plan");
        if let Some(s) = ler_campo_json(&v, campo_pl).and_then(Value::as_str) {
            res.plano = contrato::sanitizar_plano_conta(s).map(str::to_owned);
        }
        let campo_vp = cmd_estado
            .campo_verificacao_pendente
            .as_deref()
            .unwrap_or("verificationPending");
        if let Some(b) = ler_campo_json(&v, campo_vp).and_then(Value::as_bool) {
            res.verificacao_pendente = Some(b);
        }
        let campo_hv = cmd_estado
            .campo_host_verificacao
            .as_deref()
            .unwrap_or("verificationHost");
        if let Some(s) = ler_campo_json(&v, campo_hv).and_then(Value::as_str) {
            res.host_verificacao = url_login::extrair_host_seguro(s);
        }
    } else if !status.success() {
        res.autenticado = Some(false);
        res.falta_login = Some(true);
    }
    Ok(res)
}

fn ler_campo_json<'a>(v: &'a Value, campo: &str) -> Option<&'a Value> {
    if campo.starts_with('/') {
        v.pointer(campo)
    } else {
        v.get(campo)
    }
}

/// Interpreta a saída JSON de `opencode --standalone auth list --format json`
/// (array de integrações com `id`, `name` e `connections[{type, label, ...}]`).
/// Nunca lê tokens/segredos; devolve `None` se a raiz não for um array JSON.
pub fn interpretar_lista_integracoes_json(
    v: &Value,
    cmd_estado: &ComandoEstado,
) -> Option<ResultadoConferencia> {
    let lista = v.as_array()?;
    let alvo_id = cmd_estado.integracao_id.as_deref();
    let alvo_tipo = cmd_estado.tipo_conexao.as_deref();
    for item in lista {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        if let Some(esperado) = alvo_id
            && id != esperado
        {
            continue;
        }
        let Some(conns) = item.get("connections").and_then(Value::as_array) else {
            continue;
        };
        for conn in conns {
            let tipo = conn.get("type").and_then(Value::as_str);
            if let Some(esperado_tipo) = alvo_tipo
                && tipo != Some(esperado_tipo)
            {
                continue;
            }
            let rotulo_cru = conn
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let plano = item
                .get("name")
                .and_then(Value::as_str)
                .and_then(contrato::sanitizar_plano_conta)
                .map(str::to_owned);
            return Some(ResultadoConferencia {
                autenticado: Some(true),
                rotulo_cru,
                plano,
                ..Default::default()
            });
        }
    }
    Some(ResultadoConferencia {
        autenticado: Some(false),
        falta_login: Some(true),
        ..Default::default()
    })
}

fn versao_de_resultado(entrada: &Entrada, resultado: &Value, agente: &Value) -> String {
    match &entrada.versao_anunciada {
        Some(p) => resultado
            .pointer(p)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        None => agente["version"].as_str().unwrap_or_default().to_owned(),
    }
}

/// O agente de pé para uma conferência ou um ping de conta: processo, pid, entrada e saída
/// padrão e as pastas temporárias que quem chama apaga no fim.
struct PartidaConferencia {
    filho: tokio::process::Child,
    pid: i32,
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    pasta_tmp: PathBuf,
    pasta_sessao: PathBuf,
}

/// Sobe o agente ACP numa pasta vazia temporária com a config do perfil (fonte (b) de
/// `perfil.conferir` e ping de conta): integridade antes da subida, pastas isoladas, ambiente
/// do perfil e `oom_score_adj` de filho.
async fn subir_agente_conferencia(
    m: &Motor,
    entrada: &Entrada,
    pasta_config: &Path,
    chave: Option<&ChaveApiObtida>,
    prefixo: &str,
) -> Result<PartidaConferencia, Erro> {
    let Some(exe) = processo::achar_executavel(&entrada.executavel) else {
        return Err(Erro::novo(
            contrato::AGENTE_NAO_INSTALADO,
            "O agente não está instalado nesta máquina.",
        ));
    };
    if let Err(e) = motor_provedor_interno::integridade::verificar_antes_de_subir(
        &m.pastas.dados,
        &entrada.id,
        &exe,
        entrada.sha256_binario.as_deref(),
    ) {
        return Err(Erro::novo(
            contrato::CLI_INTEGRIDADE_VIOLADA,
            format!("Integridade do executável recusada antes de subir: {e}."),
        ));
    }
    let marca = format!("{prefixo}-{}", uuid::Uuid::new_v4());
    let pasta_tmp = m.pastas.execucao.join(&marca);
    caminhos::criar_pasta_privada(&pasta_tmp).map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Falha ao criar pasta temporária de conferência: {e}."),
        )
    })?;
    let pasta_sessao = m.pastas.pastas_da_sessao(&marca);
    if !entrada.credenciais.pastas_novas.is_empty()
        && let Err(e) = caminhos::criar_pasta_privada(&m.pastas.execucao)
            .and_then(|_| processo::garantir_pasta_privada(&m.pastas.execucao.join("a")))
            .and_then(|_| processo::preparar_pastas_da_sessao(entrada, &pasta_sessao))
    {
        processo::limpar_pastas_da_sessao(&pasta_tmp);
        return Err(Erro::novo(
            contrato::AGENTE_FALHOU_AO_INICIAR,
            format!("Falha ao preparar pastas isoladas da conferência: {e}."),
        ));
    }
    let mut args = entrada.argumentos.clone();
    match processo::argumentos_de_pasta_perfil(entrada, pasta_config) {
        Ok(extra) => args.extend(extra),
        Err(e) => {
            processo::limpar_pastas_da_sessao(&pasta_sessao);
            processo::limpar_pastas_da_sessao(&pasta_tmp);
            return Err(Erro::novo(
                contrato::PERFIL_PERMISSOES_INSEGURAS,
                format!("Subpasta do perfil inválida: {e}."),
            ));
        }
    }
    let amb = AmbienteAgente::montar_com_variante(
        entrada,
        chave.map(|c| &c.segredo),
        chave.and_then(|c| c.variante.as_deref()),
        pasta_config,
        Some(&pasta_sessao),
        &marca,
    );
    let mut filho = match processo::subir(
        &exe,
        &args,
        &pasta_tmp,
        amb,
        m.politica().regras.privilegio_liberado,
    ) {
        Ok(f) => f,
        Err(e) => {
            processo::limpar_pastas_da_sessao(&pasta_sessao);
            processo::limpar_pastas_da_sessao(&pasta_tmp);
            return Err(Erro::novo(
                contrato::AGENTE_FALHOU_AO_INICIAR,
                format!("O agente não subiu para conferência: {e}."),
            ));
        }
    };
    let pid = filho.id().unwrap_or(0) as i32;
    if pid > 0 {
        let _ = processo::definir_oom_score_adj(pid, crate::padroes::OOM_ADJ_FILHO_COMANDO);
    }
    let limpar = |pid: i32| {
        if pid > 0 {
            processo::matar_arvore(pid);
        }
        processo::limpar_pastas_da_sessao(&pasta_sessao);
        processo::limpar_pastas_da_sessao(&pasta_tmp);
    };
    let (Some(stdin), Some(stdout)) = (filho.stdin.take(), filho.stdout.take()) else {
        limpar(pid);
        let _ = filho.wait().await;
        return Err(Erro::novo(
            contrato::AGENTE_FALHOU_AO_INICIAR,
            "Sem entrada/saída padrão do agente na conferência.",
        ));
    };
    Ok(PartidaConferencia {
        filho,
        pid,
        stdin,
        stdout,
        pasta_tmp,
        pasta_sessao,
    })
}

/// Prazo total padrão de `conferir_por_sessao_acp` (`initialize` + `session/new`).
/// Alinhado a `sessao.abrir` (`prazo_abrir_s = 60 s`) para comportar agentes Node/ACP pesados
/// sob carga no nó (ex.: `dsh --profile acp` levando 10–25 s em `initialize`) sem estourar
/// prematuramente em `20 s` e devolver `autenticado: null` (`no.conferencia_indeterminada`).
pub const PRAZO_CONFERIR_ACP_PADRAO_S: u64 = 55;
pub const PRAZO_CONFERIR_ACP_MIN_S: u64 = 1;
pub const PRAZO_CONFERIR_ACP_MAX_S: u64 = 55;
const PRAZO_CONFERIR_INICIALIZAR_MAX: Duration = Duration::from_secs(40);
const PRAZO_CONFERIR_NOVA_SESSAO_MAX: Duration = Duration::from_secs(25);

fn prazos_conferencia_acp(prazo_total: Duration) -> (Duration, Duration) {
    let total = prazo_total.max(Duration::from_millis(200));
    let init = total
        .saturating_mul(4)
        .checked_div(5)
        .unwrap_or(total)
        .min(PRAZO_CONFERIR_INICIALIZAR_MAX)
        .max(Duration::from_millis(100));
    (init, total)
}

/// Fonte (b) de `perfil.conferir`: sobe o agente ACP em pasta vazia temporária,
/// executa `initialize` + `session/new` sem enviar pedido, e encerra.
async fn conferir_por_sessao_acp(
    m: &Motor,
    entrada: &Entrada,
    pasta_config: &Path,
    chave: Option<&ChaveApiObtida>,
    tipo_espera_login_em_sessao: bool,
    prazo_total: Duration,
) -> Result<ResultadoConferencia, Erro> {
    let PartidaConferencia {
        mut filho,
        pid,
        stdin,
        stdout,
        pasta_tmp,
        pasta_sessao,
    } = subir_agente_conferencia(m, entrada, pasta_config, chave, "conf").await?;
    let limpar = |pid: i32| {
        if pid > 0 {
            processo::matar_arvore(pid);
        }
        processo::limpar_pastas_da_sessao(&pasta_sessao);
        processo::limpar_pastas_da_sessao(&pasta_tmp);
    };
    let (prazo_init, total_efetivo) = prazos_conferencia_acp(prazo_total);
    let fim = tokio::time::Instant::now() + total_efetivo;
    if entrada.usa_adaptador_interno() {
        let (con, _rx) = motor_provedor_interno::transporte::ConexaoInterna::nova(stdin, stdout);
        let anuncio =
            match tokio::time::timeout(prazo_init, con.inicializar("motor", crate::VERSAO_MOTOR))
                .await
            {
                Ok(Ok(a)) => a,
                Ok(Err(_)) => {
                    drop(con);
                    limpar(pid);
                    let _ = filho.wait().await;
                    return Ok(ResultadoConferencia {
                        autenticado: None,
                        motivo: Some("initialize_falhou".into()),
                        ..Default::default()
                    });
                }
                Err(_) => {
                    drop(con);
                    limpar(pid);
                    let _ = filho.wait().await;
                    return Ok(ResultadoConferencia {
                        autenticado: None,
                        motivo: Some("initialize_prazo_esgotado".into()),
                        ..Default::default()
                    });
                }
            };
        let versao = versao_de_resultado(entrada, &anuncio.resultado, &anuncio.agente);
        let mut res = ResultadoConferencia {
            versao_agente: (!versao.is_empty()).then_some(versao),
            ..Default::default()
        };
        let prazo_sessao = fim
            .saturating_duration_since(tokio::time::Instant::now())
            .min(PRAZO_CONFERIR_NOVA_SESSAO_MAX);
        match tokio::time::timeout(
            prazo_sessao,
            con.nova_sessao(&pasta_tmp.display().to_string(), &[], &json!({}), None),
        )
        .await
        {
            Ok(Ok(sa)) => {
                if tipo_espera_login_em_sessao || entrada.credenciais.sessao_exige_login {
                    res.autenticado = Some(true);
                } else {
                    res.autenticado = None;
                }
                let modos_json: Vec<Value> = sa
                    .modos
                    .iter()
                    .map(|m| json!({"id": m.id, "nome": m.nome, "descricao": m.descricao}))
                    .collect();
                let (opcoes_contrato, _) =
                    crate::sessao::opcoes_para_contrato_de(entrada, &sa.opcoes_config);
                res.opcoes = Some(json!({
                    "modos": modos_json,
                    "config": sa.opcoes_config,
                    "opcoes": opcoes_contrato,
                }));
            }
            Ok(Err(e)) if e.exige_login() => {
                res.autenticado = Some(false);
                res.falta_login = Some(true);
            }
            Ok(Err(_)) => {
                res.autenticado = None;
                res.motivo = Some("sessao_falhou".into());
            }
            Err(_) => {
                res.autenticado = None;
                res.motivo = Some("sessao_prazo_esgotado".into());
            }
        }
        drop(con);
        limpar(pid);
        let _ = filho.wait().await;
        return Ok(res);
    }
    let (con, _rx) = Conexao::nova(stdin, stdout);
    let anuncio =
        match tokio::time::timeout(prazo_init, con.inicializar("motor", crate::VERSAO_MOTOR)).await
        {
            Ok(Ok(a)) => a,
            Ok(Err(_)) => {
                drop(con);
                limpar(pid);
                let _ = filho.wait().await;
                return Ok(ResultadoConferencia {
                    autenticado: None,
                    motivo: Some("initialize_falhou".into()),
                    ..Default::default()
                });
            }
            Err(_) => {
                drop(con);
                limpar(pid);
                let _ = filho.wait().await;
                return Ok(ResultadoConferencia {
                    autenticado: None,
                    motivo: Some("initialize_prazo_esgotado".into()),
                    ..Default::default()
                });
            }
        };
    let versao = entrada.versao_de(&anuncio);
    let mut res = ResultadoConferencia {
        versao_agente: (!versao.is_empty()).then_some(versao),
        ..Default::default()
    };
    let prazo_sessao = fim
        .saturating_duration_since(tokio::time::Instant::now())
        .min(PRAZO_CONFERIR_NOVA_SESSAO_MAX);
    match tokio::time::timeout(
        prazo_sessao,
        con.nova_sessao(&pasta_tmp.display().to_string(), &[], &json!({}), None),
    )
    .await
    {
        Ok(Ok(sa)) => {
            if tipo_espera_login_em_sessao || entrada.credenciais.sessao_exige_login {
                res.autenticado = Some(true);
            } else {
                res.autenticado = None;
            }
            let modos_json: Vec<Value> = sa
                .modos
                .iter()
                .map(|m| json!({"id": m.id, "nome": m.nome, "descricao": m.descricao}))
                .collect();
            let (opcoes_contrato, _) =
                crate::sessao::opcoes_para_contrato_de(entrada, &sa.opcoes_config);
            res.opcoes = Some(json!({
                "modos": modos_json,
                "config": sa.opcoes_config,
                "opcoes": opcoes_contrato,
            }));
        }
        Ok(Err(e)) if e.exige_login() => {
            res.autenticado = Some(false);
            res.falta_login = Some(true);
        }
        Ok(Err(_)) => {
            res.autenticado = None;
            res.motivo = Some("sessao_falhou".into());
        }
        Err(_) => {
            res.autenticado = None;
            res.motivo = Some("sessao_prazo_esgotado".into());
        }
    }
    drop(con);
    limpar(pid);
    let _ = filho.wait().await;
    Ok(res)
}

/// C10-07.8: executa a prova de isolamento num perfil vazio e temporário do
/// provedor. Só `autenticado == Some(false)` aprova (`"ok"`); qualquer outro
/// resultado reprova (`"reprovado"`).
pub async fn executar_prova_isolamento(
    m: &Motor,
    entrada: &Entrada,
) -> Result<(Option<bool>, &'static str), Erro> {
    executar_prova_isolamento_com_prazo(
        m,
        entrada,
        Duration::from_secs(PRAZO_CONFERIR_ACP_PADRAO_S),
    )
    .await
}

async fn executar_prova_isolamento_com_prazo(
    m: &Motor,
    entrada: &Entrada,
    prazo_acp: Duration,
) -> Result<(Option<bool>, &'static str), Erro> {
    let raiz = m
        .pastas
        .execucao
        .join(format!("prova-{}", uuid::Uuid::new_v4()));
    let cfg = raiz.join("config");
    caminhos::criar_pasta_privada(&raiz).map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Falha ao preparar pasta da prova de isolamento: {e}."),
        )
    })?;
    if let Err(e) = processo::preparar_pastas_do_perfil(entrada, &cfg) {
        processo::limpar_pastas_da_sessao(&raiz);
        return Err(Erro::novo(
            contrato::INTERNO,
            format!("Falha ao preparar pasta de config da prova de isolamento: {e}."),
        ));
    }
    let res = if let Some(cmd_est) = &entrada.credenciais.estado {
        conferir_por_comando_estado(m, entrada, cmd_est, &cfg).await
    } else {
        conferir_por_sessao_acp(
            m,
            entrada,
            &cfg,
            None,
            entrada.credenciais.sessao_exige_login,
            prazo_acp,
        )
        .await
    };
    processo::limpar_pastas_da_sessao(&raiz);
    let r = res?;
    let isolamento = if r.autenticado == Some(false) {
        "ok"
    } else {
        "reprovado"
    };
    Ok((r.autenticado, isolamento))
}

/// EP12-04 / C12-17.3: sonda controlada de confirmação de desbloqueio (`confirmar_desbloqueio: true`).
///
/// Regras obrigatórias:
/// - exige `capacidades.verificacao_exige_sonda_turno = true` na tabela (fail-closed -> `autenticado: null`);
/// - obedece integralmente à política local (`C12-20`, `M-14`, `P-3`);
/// - taxa máxima `1/60 s` por perfil (`perfil.sonda_frequente`);
/// - guarda de integridade pré-spawn (`cli.integridade_violada`);
/// - pasta temporária vazia `0700`, `--sandbox` (nunca `--dangerously-skip-permissions`),
///   sem servidores MCP, negação automática de qualquer permissão e aborto imediato (`session/cancel`
///   + `M-74` -> `autenticado: null`) em qualquer `tool_call`;
/// - 1 turno descartável mínimo (`"OK"`, teto `30 s`, fora do `redb` de conversas);
/// - se a sonda bater em cota esgotada, desbloqueia `verificacao_pendente` **e emite `limite`** (`fonte: "erro_turno"`).
async fn executar_sonda_confirmar_desbloqueio(
    m: &Motor,
    nome_perfil: &str,
    entrada: &Entrada,
) -> Result<ResultadoConferencia, Erro> {
    if !entrada.capacidades.verificacao_exige_sonda_turno {
        return Ok(ResultadoConferencia {
            autenticado: None,
            verificacao_pendente: m
                .cache_verificacao
                .esta_pendente(nome_perfil)
                .then_some(true),
            host_verificacao: m.cache_verificacao.host_pendente(nome_perfil),
            motivo: Some("sonda_desabilitada_na_tabela".into()),
            ..Default::default()
        });
    }

    // C12-20: política local rege a sonda controlada antes de consumir taxa ou subir processo.
    let pol = m.politica();
    pol.exigir_valida()?;
    pol.conferir_agente(&entrada.id)?;
    let classe_necessaria = if entrada.capacidades.aprovacao
        == crate::agentes::AprovacaoAgente::SomenteAutomatico
        || entrada
            .modo_da_classe(crate::agentes::ClasseModo::PerguntaSempre)
            .is_none()
    {
        crate::agentes::ClasseModo::Automatico
    } else {
        crate::agentes::ClasseModo::PerguntaSempre
    };
    pol.conferir_modo(classe_necessaria)?;

    // EP12-04: taxa máxima 1 sonda por perfil a cada 60 s.
    if let Err(restantes) = m
        .cache_verificacao
        .reservar_sonda(nome_perfil, Instant::now())
    {
        let mut e = Erro::novo(
            contrato::PERFIL_SONDA_FREQUENTE,
            format!(
                "Sonda de confirmação de desbloqueio já executada recentemente para este perfil; aguarde {restantes} s."
            ),
        );
        e.detalhes = Some(json!({"aguardar_s": restantes}));
        return Err(e);
    }

    let Some(exe) = processo::achar_executavel(&entrada.executavel) else {
        return Err(Erro::novo(
            contrato::AGENTE_NAO_INSTALADO,
            "O agente não está instalado nesta máquina.",
        ));
    };
    if let Err(e) = motor_provedor_interno::integridade::verificar_antes_de_subir(
        &m.pastas.dados,
        &entrada.id,
        &exe,
        entrada.sha256_binario.as_deref(),
    ) {
        return Err(Erro::novo(
            contrato::CLI_INTEGRIDADE_VIOLADA,
            format!("Integridade do executável recusada antes de subir: {e}."),
        ));
    }

    let pasta_config = m.segredos.pasta_config_do_perfil(nome_perfil);
    if let Err(e) = processo::preparar_pastas_do_perfil(entrada, &pasta_config) {
        return Err(Erro::novo(
            contrato::PERFIL_PERMISSOES_INSEGURAS,
            format!("Falha ao preparar pasta do perfil: {e}."),
        ));
    }

    let marca = format!("desbloq-{}", uuid::Uuid::new_v4());
    let pasta_tmp = m.pastas.execucao.join(&marca);
    caminhos::criar_pasta_privada(&pasta_tmp).map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Falha ao criar pasta temporária da sonda: {e}."),
        )
    })?;
    let pasta_sessao = m.pastas.pastas_da_sessao(&marca);
    if !entrada.credenciais.pastas_novas.is_empty()
        && let Err(e) = caminhos::criar_pasta_privada(&m.pastas.execucao)
            .and_then(|_| processo::garantir_pasta_privada(&m.pastas.execucao.join("a")))
            .and_then(|_| processo::preparar_pastas_da_sessao(entrada, &pasta_sessao))
    {
        processo::limpar_pastas_da_sessao(&pasta_tmp);
        return Err(Erro::novo(
            contrato::AGENTE_FALHOU_AO_INICIAR,
            format!("Falha ao preparar pastas isoladas da sonda: {e}."),
        ));
    }

    let mut args: Vec<String> = entrada
        .argumentos
        .iter()
        .filter(|a| a.as_str() != "--dangerously-skip-permissions")
        .cloned()
        .collect();
    match processo::argumentos_de_pasta_perfil(entrada, &pasta_config) {
        Ok(extra) => args.extend(extra),
        Err(e) => {
            processo::limpar_pastas_da_sessao(&pasta_sessao);
            processo::limpar_pastas_da_sessao(&pasta_tmp);
            return Err(Erro::novo(
                contrato::PERFIL_PERMISSOES_INSEGURAS,
                format!("Subpasta do perfil inválida: {e}."),
            ));
        }
    }
    if !args.iter().any(|a| a == "--sandbox") {
        args.push("--sandbox".into());
    }
    let log_efemero = entrada.sessao.flag_log_sessao.as_ref().map(|flag| {
        let p = pasta_tmp.join("acp.log");
        let _ = caminhos::abrir_privado(&p);
        args.push(flag.clone());
        args.push(p.to_string_lossy().into_owned());
        p
    });

    let amb = AmbienteAgente::montar(entrada, None, &pasta_config, Some(&pasta_sessao), &marca);
    let mut filho =
        match processo::subir(&exe, &args, &pasta_tmp, amb, pol.regras.privilegio_liberado) {
            Ok(f) => f,
            Err(e) => {
                processo::limpar_pastas_da_sessao(&pasta_sessao);
                processo::limpar_pastas_da_sessao(&pasta_tmp);
                return Err(Erro::novo(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    format!("O agente não subiu para sonda de desbloqueio: {e}."),
                ));
            }
        };
    let pid = filho.id().unwrap_or(0) as i32;
    if pid > 0 {
        let _ = processo::definir_oom_score_adj(pid, crate::padroes::OOM_ADJ_FILHO_COMANDO);
    }
    let limpar = |pid: i32| {
        if pid > 0 {
            processo::matar_arvore(pid);
        }
        processo::limpar_pastas_da_sessao(&pasta_sessao);
        processo::limpar_pastas_da_sessao(&pasta_tmp);
    };

    let (Some(stdin), Some(stdout)) = (filho.stdin.take(), filho.stdout.take()) else {
        limpar(pid);
        let _ = filho.wait().await;
        return Err(Erro::novo(
            contrato::AGENTE_FALHOU_AO_INICIAR,
            "Sem stdio na sonda de desbloqueio.",
        ));
    };

    let (con, mut rx_ent) = ConexaoInterna::nova(stdin, stdout);
    let anuncio = match tokio::time::timeout(
        Duration::from_secs(15),
        con.inicializar("motor", crate::VERSAO_MOTOR),
    )
    .await
    {
        Ok(Ok(a)) => a,
        _ => {
            drop(con);
            limpar(pid);
            let _ = filho.wait().await;
            return Ok(ResultadoConferencia {
                autenticado: None,
                verificacao_pendente: m
                    .cache_verificacao
                    .esta_pendente(nome_perfil)
                    .then_some(true),
                host_verificacao: m.cache_verificacao.host_pendente(nome_perfil),
                motivo: Some("initialize_falhou".into()),
                ..Default::default()
            });
        }
    };
    let versao = versao_de_resultado(entrada, &anuncio.resultado, &anuncio.agente);
    let sa = match tokio::time::timeout(
        Duration::from_secs(15),
        con.nova_sessao(&pasta_tmp.display().to_string(), &[], &json!({}), None),
    )
    .await
    {
        Ok(Ok(sa)) => sa,
        Ok(Err(e)) if e.exige_login() => {
            drop(con);
            limpar(pid);
            let _ = filho.wait().await;
            m.emitir(vec![EventoNovo::novo(
                "conta.estado",
                None,
                None,
                json!({
                    "perfil": nome_perfil,
                    "autenticado": false,
                    "falta_login": true,
                }),
            )]);
            return Ok(ResultadoConferencia {
                autenticado: Some(false),
                falta_login: Some(true),
                versao_agente: (!versao.is_empty()).then_some(versao),
                ..Default::default()
            });
        }
        _ => {
            drop(con);
            limpar(pid);
            let _ = filho.wait().await;
            return Ok(ResultadoConferencia {
                autenticado: None,
                verificacao_pendente: m
                    .cache_verificacao
                    .esta_pendente(nome_perfil)
                    .then_some(true),
                host_verificacao: m.cache_verificacao.host_pendente(nome_perfil),
                versao_agente: (!versao.is_empty()).then_some(versao),
                ..Default::default()
            });
        }
    };

    let modelo_ativo =
        motor_provedor_interno::transporte::opcao_da_categoria(&sa.opcoes_config, "model")
            .and_then(|o| o.atual);

    let blocos = vec![BlocoPedidoInterno::Texto("OK".into())];
    let meta = json!({"origem": "aplicativo"});
    let mut rx_prompt = con.pedido(&sa.id, &blocos, &meta);
    let prazo = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut texto_buf = String::new();
    let mut abortou_ferramenta = false;
    let mut resultado_prompt: Option<Result<Value, ErroRpcInterno>> = None;

    loop {
        tokio::select! {
            biased;
            ent = rx_ent.recv() => {
                match ent {
                    None | Some(EntradaInterna::Fechou) => break,
                    Some(EntradaInterna::Permissao { id, pedido }) => {
                        if let Some(op_negar) = pedido
                            .opcoes
                            .iter()
                            .find(|o| o.tipo == Some(TipoOpcaoInterna::NegarUmaVez))
                        {
                            con.responder_permissao(&id, &op_negar.id);
                        } else {
                            con.permissao_cancelada(&id);
                        }
                    }
                    Some(EntradaInterna::Atualizacao { atualizacao, .. }) => match atualizacao {
                        AtualizacaoInterna::Ferramenta(_) => {
                            abortou_ferramenta = true;
                            con.cancelar(&sa.id);
                            break;
                        }
                        AtualizacaoInterna::Pedaco {
                            de: "agente",
                            texto,
                            ..
                        } if texto_buf.len() < 4096 => {
                            let resta = 4096usize.saturating_sub(texto_buf.len());
                            if texto.len() <= resta {
                                texto_buf.push_str(&texto);
                            } else {
                                let mut corte = resta;
                                while corte > 0 && !texto.is_char_boundary(corte) {
                                    corte -= 1;
                                }
                                texto_buf.push_str(&texto[..corte]);
                            }
                        }
                        _ => {}
                    },
                    Some(EntradaInterna::LinhaInvalida(_) | EntradaInterna::PedidoNaoAtendido { .. }) => {}
                }
            }
            r = &mut rx_prompt => {
                while let Ok(ent) = rx_ent.try_recv() {
                    if let EntradaInterna::Atualizacao { atualizacao, .. } = ent {
                        match atualizacao {
                            AtualizacaoInterna::Ferramenta(_) => {
                                abortou_ferramenta = true;
                                con.cancelar(&sa.id);
                                break;
                            }
                            AtualizacaoInterna::Pedaco {
                                de: "agente",
                                texto,
                                ..
                            } if texto_buf.len() < 4096 => {
                                let resta = 4096usize.saturating_sub(texto_buf.len());
                                if texto.len() <= resta {
                                    texto_buf.push_str(&texto);
                                } else {
                                    let mut corte = resta;
                                    while corte > 0 && !texto.is_char_boundary(corte) {
                                        corte -= 1;
                                    }
                                    texto_buf.push_str(&texto[..corte]);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                resultado_prompt = r.ok();
                break;
            }
            _ = tokio::time::sleep_until(prazo) => {
                con.cancelar(&sa.id);
                break;
            }
        }
    }

    // Lê a fatia limitada (<= 64 KiB) do log efêmero antes de limpar a pasta temporária.
    let fatia_log = log_efemero
        .as_ref()
        .and_then(|p| std::fs::File::open(p).ok())
        .map(|f| {
            let mut buf = Vec::new();
            let _ = f
                .take(motor_provedor_interno::TETO_LOG_FATIA_BYTES)
                .read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
        .unwrap_or_default();

    drop(con);
    limpar(pid);
    let _ = filho.wait().await;

    if abortou_ferramenta {
        return Ok(ResultadoConferencia {
            autenticado: None,
            verificacao_pendente: m
                .cache_verificacao
                .esta_pendente(nome_perfil)
                .then_some(true),
            host_verificacao: m.cache_verificacao.host_pendente(nome_perfil),
            versao_agente: (!versao.is_empty()).then_some(versao),
            motivo: Some("sonda_abortada_ferramenta".into()),
            ..Default::default()
        });
    }

    let Some(res_p) = resultado_prompt else {
        return Ok(ResultadoConferencia {
            autenticado: None,
            verificacao_pendente: m
                .cache_verificacao
                .esta_pendente(nome_perfil)
                .then_some(true),
            host_verificacao: m.cache_verificacao.host_pendente(nome_perfil),
            versao_agente: (!versao.is_empty()).then_some(versao),
            motivo: Some("sonda_tempo_esgotado".into()),
            ..Default::default()
        });
    };

    let err_ref = res_p.as_ref().err();
    let classif = classificador::classificar(&EntradaClassificacao {
        em_replay: false,
        erro_rpc_codigo: err_ref.map(|e| e.codigo),
        erro_rpc_mensagem: err_ref.map(|e| e.mensagem.as_str()),
        erro_rpc_dados: err_ref.and_then(|e| e.dados.as_ref()),
        texto_turno: &texto_buf,
        fatia_log_turno: &fatia_log,
        ferramentas_concluidas_turno: 0,
    });

    match classif {
        ClassificacaoTurno::VerificacaoPendente { url_candidata } => {
            let mut host_verif: Option<String> = None;
            let mut url_validada: Option<String> = None;
            if let Some(cand) = url_candidata {
                match url_login::validar_url_login(
                    &cand,
                    &entrada.credenciais.login_dominios,
                    &entrada.credenciais.login_retornos,
                ) {
                    Ok(val) => {
                        host_verif = Some(val.host);
                        url_validada = Some(val.url);
                    }
                    Err(err_u) => {
                        let mut det = json!({
                            "motivo": "endereco_verificacao_recusado",
                            "causa": err_u.motivo,
                        });
                        if let Some(h) = err_u.host {
                            det["host"] = json!(h);
                        }
                        if let Some(hr) = err_u.host_retorno {
                            det["host_retorno"] = json!(hr);
                        }
                        m.emitir(vec![m.aviso(
                            None,
                            "agente",
                            "Endereço de verificação informado na sonda foi recusado pela validação de segurança.",
                            json!({"detalhes": det}),
                        )]);
                    }
                }
            }
            m.cache_verificacao.registrar_pendente(
                nome_perfil,
                host_verif.clone(),
                url_validada.clone(),
                Instant::now(),
            );
            let mut d_conta = json!({
                "perfil": nome_perfil,
                "autenticado": false,
                "falta_login": false,
                "verificacao_pendente": true,
                "motivo": "validation_required",
            });
            if let Some(ref h) = host_verif {
                d_conta["host_verificacao"] = json!(h);
            }
            m.emitir(vec![EventoNovo::novo("conta.estado", None, None, d_conta)]);
            Ok(ResultadoConferencia {
                autenticado: Some(false),
                falta_login: Some(false),
                verificacao_pendente: Some(true),
                host_verificacao: host_verif,
                versao_agente: (!versao.is_empty()).then_some(versao),
                motivo: Some("validation_required".into()),
                url_verificacao_volatil: url_validada.map(UrlVolatil::nova),
                ..Default::default()
            })
        }
        ClassificacaoTurno::FaltaLogin => {
            m.emitir(vec![EventoNovo::novo(
                "conta.estado",
                None,
                None,
                json!({
                    "perfil": nome_perfil,
                    "autenticado": false,
                    "falta_login": true,
                }),
            )]);
            Ok(ResultadoConferencia {
                autenticado: Some(false),
                falta_login: Some(true),
                versao_agente: (!versao.is_empty()).then_some(versao),
                ..Default::default()
            })
        }
        ClassificacaoTurno::LimiteGrupo {
            tipo,
            janela,
            volta_em,
            modelo_do_erro,
            grupo_nativo,
        } => {
            let modelo_ef = modelo_do_erro.or(modelo_ativo);
            let res_g = entrada.grupos_cota.resolver(
                modelo_ef.as_deref().unwrap_or_default(),
                grupo_nativo.as_deref(),
            );
            let mut d_lim = json!({
                "perfil": nome_perfil,
                "tipo": tipo,
                "grupo_cota": res_g.grupo,
                "uso_pct": 100.0,
                "fonte": "erro_turno",
            });
            if let Some(j) = janela {
                d_lim["janela"] = json!(j);
            }
            if let Some(ve) = volta_em {
                d_lim["volta_em"] = json!(ve);
            }
            if let Some(m_id) = modelo_ef {
                d_lim["modelo"] = json!(m_id);
            }
            m.cache_verificacao.desbloquear(nome_perfil);
            m.emitir(vec![
                EventoNovo::novo("limite", None, None, d_lim),
                EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({
                        "perfil": nome_perfil,
                        "autenticado": true,
                        "verificacao_pendente": false,
                    }),
                ),
            ]);
            Ok(ResultadoConferencia {
                autenticado: Some(true),
                verificacao_pendente: Some(false),
                versao_agente: (!versao.is_empty()).then_some(versao),
                ..Default::default()
            })
        }
        ClassificacaoTurno::LimiteModelo {
            modelo,
            volta_em,
            grupo_nativo,
        } => {
            let modelo_ef = modelo
                .or(modelo_ativo)
                .unwrap_or_else(|| "desconhecido".into());
            let res_g = entrada
                .grupos_cota
                .resolver(&modelo_ef, grupo_nativo.as_deref());
            let mut d_lim = json!({
                "perfil": nome_perfil,
                "tipo": "limitado_modelo",
                "grupo_cota": res_g.grupo,
                "modelo": modelo_ef,
                "fonte": "erro_turno",
            });
            if let Some(ve) = volta_em {
                d_lim["volta_em"] = json!(ve);
            }
            m.cache_verificacao.desbloquear(nome_perfil);
            m.emitir(vec![
                EventoNovo::novo("limite", None, None, d_lim),
                EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({
                        "perfil": nome_perfil,
                        "autenticado": true,
                        "verificacao_pendente": false,
                    }),
                ),
            ]);
            Ok(ResultadoConferencia {
                autenticado: Some(true),
                verificacao_pendente: Some(false),
                versao_agente: (!versao.is_empty()).then_some(versao),
                ..Default::default()
            })
        }
        ClassificacaoTurno::CreditoAparte {
            modelo,
            grupo_nativo,
        } => {
            let modelo_ef = modelo
                .or(modelo_ativo)
                .unwrap_or_else(|| "desconhecido".into());
            let res_g = entrada
                .grupos_cota
                .resolver(&modelo_ef, grupo_nativo.as_deref());
            let d_lim = json!({
                "perfil": nome_perfil,
                "tipo": "credito_aparte",
                "grupo_cota": res_g.grupo,
                "modelo": modelo_ef,
                "fonte": "erro_turno",
            });
            m.cache_verificacao.desbloquear(nome_perfil);
            m.emitir(vec![
                EventoNovo::novo("limite", None, None, d_lim),
                EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({
                        "perfil": nome_perfil,
                        "autenticado": true,
                        "verificacao_pendente": false,
                    }),
                ),
            ]);
            Ok(ResultadoConferencia {
                autenticado: Some(true),
                verificacao_pendente: Some(false),
                versao_agente: (!versao.is_empty()).then_some(versao),
                ..Default::default()
            })
        }
        // Orquestrador (13/12/2026): a conta respondeu, mas sem licença do produto
        // (Antigravity). Não é login vencido: marca a conta e não diz se está autenticada.
        ClassificacaoTurno::SemLicenca => {
            m.emitir(vec![EventoNovo::novo(
                "conta.estado",
                None,
                None,
                json!({
                    "perfil": nome_perfil,
                    "sem_licenca": true,
                    "motivo": "sem_licenca",
                }),
            )]);
            Ok(ResultadoConferencia {
                versao_agente: (!versao.is_empty()).then_some(versao),
                motivo: Some("sem_licenca".into()),
                ..Default::default()
            })
        }
        ClassificacaoTurno::Nenhuma if res_p.is_ok() => {
            m.cache_verificacao.desbloquear(nome_perfil);
            m.emitir(vec![EventoNovo::novo(
                "conta.estado",
                None,
                None,
                json!({
                    "perfil": nome_perfil,
                    "autenticado": true,
                    "verificacao_pendente": false,
                }),
            )]);
            Ok(ResultadoConferencia {
                autenticado: Some(true),
                verificacao_pendente: Some(false),
                versao_agente: (!versao.is_empty()).then_some(versao),
                ..Default::default()
            })
        }
        ClassificacaoTurno::Nenhuma => Ok(ResultadoConferencia {
            autenticado: None,
            verificacao_pendente: m
                .cache_verificacao
                .esta_pendente(nome_perfil)
                .then_some(true),
            host_verificacao: m.cache_verificacao.host_pendente(nome_perfil),
            versao_agente: (!versao.is_empty()).then_some(versao),
            motivo: Some("sonda_erro_transitorio".into()),
            ..Default::default()
        }),
    }
}

/// Prazo do ping de conta (`perfil.conferir` com `ping: true`): subida, `session/new` e a espera
/// pelo log da partida. O servidor manda o dele em `prazo_s`, dentro desta faixa.
pub const PRAZO_PING_S_PADRAO: u64 = 45;
pub const PRAZO_PING_S_MIN: u64 = 15;
pub const PRAZO_PING_S_MAX: u64 = 120;
/// Log parado por este tempo depois do `session/new`: a partida terminou de falar com o fornecedor.
const SOSSEGO_LOG_PING: Duration = Duration::from_secs(6);
/// Passo da leitura do log da partida.
const PASSO_LOG_PING: Duration = Duration::from_millis(500);
/// Quanto do fim do log da partida se lê (o mesmo teto do ping de fora do núcleo).
const TETO_LOG_PING_BYTES: u64 = 512 * 1024;
/// Voltas a mais esperando o link quando o bloqueio já está no log e o campo do link ainda não.
const ESPERAS_LINK_PING: u8 = 6;

/// O fim (até [`TETO_LOG_PING_BYTES`]) do log que a CLI gravou para o processo `pid` em
/// `pasta` (`*-<pid>.log`). Vazio quando não há log: a classificação então só vê o RPC.
fn ler_log_cli_do_pid(pasta: &Path, pid: i32) -> String {
    use std::io::{Seek, SeekFrom};
    if pid <= 0 {
        return String::new();
    }
    let sufixo = format!("-{pid}.log");
    let Ok(ler) = std::fs::read_dir(pasta) else {
        return String::new();
    };
    let Some(arq) = ler.flatten().map(|e| e.path()).find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(&sufixo))
    }) else {
        return String::new();
    };
    let Ok(mut f) = std::fs::File::open(&arq) else {
        return String::new();
    };
    let tam = f.metadata().map(|m| m.len()).unwrap_or(0);
    let n = tam.min(TETO_LOG_PING_BYTES);
    if f.seek(SeekFrom::Start(tam - n)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity(n as usize);
    let _ = f.take(n).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// T3 da virada: ping periódico de conta, pedido pelo servidor (`perfil.conferir` com `ping: true`).
///
/// Mantém o login vivo sem gastar cota: sobe o agente na config do perfil, faz `initialize` +
/// `session/new` (que carrega o login e pergunta ao fornecedor código, cota e modelos), lê o log
/// da partida e fecha. Nunca manda pedido ao modelo. Perfil com sessão de pé ou em manutenção
/// não se toca (`motivo: "em_uso"`): o processo dele já mantém o login vivo.
///
/// Desfecho, com o mesmo `conta.estado` que o turno emite:
/// - verificação: a pendência fica com o link desta partida, que troca o de antes (cada chamada
///   do fornecedor devolve um link novo); sem link no log, o de antes fica. O link mora só no
///   cache volátil do nó: nunca vai na resposta do ping, em evento ou em log;
/// - sem licença; login vencido;
/// - respondeu (inclusive com cota esgotada): tira a pendência de verificação;
/// - prazo estourado: o log ainda é lido (com a máquina cheia o `session/new` gasta o prazo
///   inteiro com o bloqueio já no log); sem nada nele, `motivo: "ping_prazo"` e nada muda.
async fn executar_ping_conta(
    m: &Motor,
    nome_perfil: &str,
    entrada: &Entrada,
    prazo: Duration,
) -> Result<ResultadoConferencia, Erro> {
    if m.perfil_com_sessao_viva(nome_perfil) || m.perfil_em_manutencao(nome_perfil) {
        return Ok(ResultadoConferencia {
            motivo: Some("em_uso".into()),
            ..Default::default()
        });
    }
    if !entrada.usa_adaptador_interno() {
        return Ok(ResultadoConferencia {
            motivo: Some("ping_sem_suporte".into()),
            ..Default::default()
        });
    }
    let _vez = m.adquirir_partida_perfil(nome_perfil, &entrada.id).await?;
    let fim = Instant::now() + prazo;
    let restante = || fim.saturating_duration_since(Instant::now());
    let pasta_cfg = m.segredos.pasta_config_do_perfil(nome_perfil);
    let PartidaConferencia {
        mut filho,
        pid,
        stdin,
        stdout,
        pasta_tmp,
        pasta_sessao,
    } = subir_agente_conferencia(m, entrada, &pasta_cfg, None, "ping").await?;
    let (con, _rx) = ConexaoInterna::nova(stdin, stdout);

    let mut versao = String::new();
    let mut sessao_ok = false;
    let mut erro_rpc: Option<ErroRpcInterno> = None;
    let mut prazo_estourou = false;
    match tokio::time::timeout(restante(), con.inicializar("motor", crate::VERSAO_MOTOR)).await {
        Ok(Ok(a)) => {
            versao = versao_de_resultado(entrada, &a.resultado, &a.agente);
            match tokio::time::timeout(
                restante(),
                con.nova_sessao(&pasta_tmp.display().to_string(), &[], &json!({}), None),
            )
            .await
            {
                Ok(Ok(_)) => sessao_ok = true,
                Ok(Err(e)) => erro_rpc = Some(e),
                Err(_) => prazo_estourou = true,
            }
        }
        Ok(Err(e)) => erro_rpc = Some(e),
        Err(_) => prazo_estourou = true,
    }

    // O desfecho da partida está no log da CLI, que segue sendo escrito depois do
    // `session/new`: lê até o bloqueio aparecer (com o link, se vier), até o log sossegar
    // ou até o prazo. Prazo estourado: uma leitura só, do que já está lá.
    let pasta_log = entrada
        .sessao
        .log_cli_pasta
        .as_deref()
        .map(|rel| pasta_cfg.join(rel));
    let mut fatia = String::new();
    let mut classif_log = ClassificacaoTurno::Nenhuma;
    if let Some(dir) = pasta_log.as_deref() {
        let mut esperas_link = 0u8;
        let mut tam_antes = usize::MAX;
        let mut parado_desde = Instant::now();
        loop {
            fatia = ler_log_cli_do_pid(dir, pid);
            classif_log = classificador::classificar_log_ping(&fatia);
            let agora = Instant::now();
            if fatia.len() != tam_antes {
                tam_antes = fatia.len();
                parado_desde = agora;
            }
            let parar = match &classif_log {
                ClassificacaoTurno::VerificacaoPendente { url_candidata } => {
                    esperas_link = esperas_link.saturating_add(1);
                    url_candidata.is_some() || esperas_link > ESPERAS_LINK_PING
                }
                ClassificacaoTurno::Nenhuma => {
                    agora.saturating_duration_since(parado_desde) >= SOSSEGO_LOG_PING
                }
                _ => true,
            };
            if parar || prazo_estourou || agora >= fim {
                break;
            }
            tokio::time::sleep(PASSO_LOG_PING).await;
        }
    }
    drop(con);
    if pid > 0 {
        processo::matar_arvore(pid);
    }
    let _ = filho.wait().await;
    processo::limpar_pastas_da_sessao(&pasta_sessao);
    processo::limpar_pastas_da_sessao(&pasta_tmp);

    // O log manda; sem nada nele, o erro estruturado do `initialize`/`session/new`.
    let classif = match (classif_log, &erro_rpc) {
        (ClassificacaoTurno::Nenhuma, Some(e)) if e.codigo != ErroRpcInterno::CONEXAO_ENCERRADA => {
            classificador::classificar(&EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: Some(e.codigo),
                erro_rpc_mensagem: Some(e.mensagem.as_str()),
                erro_rpc_dados: e.dados.as_ref(),
                texto_turno: "",
                fatia_log_turno: &fatia,
                ferramentas_concluidas_turno: 0,
            })
        }
        (outra, _) => outra,
    };
    // O log tem e-mail e o link: sai da memória aqui.
    drop(fatia);
    let versao_agente = (!versao.is_empty()).then_some(versao);

    match classif {
        ClassificacaoTurno::VerificacaoPendente { url_candidata } => {
            let mut host_verif: Option<String> = None;
            let mut url_validada: Option<String> = None;
            if let Some(cand) = url_candidata {
                match url_login::validar_url_login(
                    &cand,
                    &entrada.credenciais.login_dominios,
                    &entrada.credenciais.login_retornos,
                ) {
                    Ok(val) => {
                        host_verif = Some(val.host);
                        url_validada = Some(val.url);
                    }
                    Err(err_u) => {
                        let mut det = json!({
                            "motivo": "endereco_verificacao_recusado",
                            "causa": err_u.motivo,
                        });
                        if let Some(h) = err_u.host {
                            det["host"] = json!(h);
                        }
                        if let Some(hr) = err_u.host_retorno {
                            det["host_retorno"] = json!(hr);
                        }
                        m.emitir(vec![m.aviso(
                            None,
                            "agente",
                            "Endereço de verificação achado no ping da conta foi recusado pela validação de segurança.",
                            json!({"detalhes": det}),
                        )]);
                    }
                }
            }
            // Link novo troca o de antes; sem link nesta partida, a pendência que já havia
            // fica como estava (com o link e o prazo dela).
            if url_validada.is_some() || !m.cache_verificacao.esta_pendente(nome_perfil) {
                m.cache_verificacao.registrar_pendente(
                    nome_perfil,
                    host_verif.clone(),
                    url_validada,
                    Instant::now(),
                );
            } else if host_verif.is_none() {
                host_verif = m.cache_verificacao.host_pendente(nome_perfil);
            }
            let mut d_conta = json!({
                "perfil": nome_perfil,
                "autenticado": false,
                "falta_login": false,
                "verificacao_pendente": true,
                "motivo": "validation_required",
            });
            if let Some(ref h) = host_verif {
                d_conta["host_verificacao"] = json!(h);
            }
            m.emitir(vec![EventoNovo::novo("conta.estado", None, None, d_conta)]);
            Ok(ResultadoConferencia {
                autenticado: Some(false),
                falta_login: Some(false),
                verificacao_pendente: Some(true),
                host_verificacao: host_verif,
                versao_agente,
                motivo: Some("validation_required".into()),
                ..Default::default()
            })
        }
        ClassificacaoTurno::SemLicenca => {
            m.emitir(vec![EventoNovo::novo(
                "conta.estado",
                None,
                None,
                json!({
                    "perfil": nome_perfil,
                    "sem_licenca": true,
                    "motivo": "sem_licenca",
                }),
            )]);
            Ok(ResultadoConferencia {
                versao_agente,
                motivo: Some("sem_licenca".into()),
                ..Default::default()
            })
        }
        ClassificacaoTurno::FaltaLogin => {
            m.emitir(vec![EventoNovo::novo(
                "conta.estado",
                None,
                None,
                json!({
                    "perfil": nome_perfil,
                    "autenticado": false,
                    "falta_login": true,
                }),
            )]);
            Ok(ResultadoConferencia {
                autenticado: Some(false),
                falta_login: Some(true),
                versao_agente,
                ..Default::default()
            })
        }
        // Cota esgotada no `session/new` também prova login vivo; o limite em si é do turno.
        ClassificacaoTurno::LimiteGrupo { .. }
        | ClassificacaoTurno::LimiteModelo { .. }
        | ClassificacaoTurno::CreditoAparte { .. } => ping_respondeu(m, nome_perfil, versao_agente),
        ClassificacaoTurno::Nenhuma if sessao_ok => ping_respondeu(m, nome_perfil, versao_agente),
        ClassificacaoTurno::Nenhuma => Ok(ResultadoConferencia {
            autenticado: None,
            verificacao_pendente: m
                .cache_verificacao
                .esta_pendente(nome_perfil)
                .then_some(true),
            host_verificacao: m.cache_verificacao.host_pendente(nome_perfil),
            versao_agente,
            motivo: Some(
                if prazo_estourou {
                    "ping_prazo"
                } else {
                    "ping_sem_resposta"
                }
                .into(),
            ),
            ..Default::default()
        }),
    }
}

/// A conta respondeu ao ping: tira a pendência de verificação (e o link) e avisa.
fn ping_respondeu(
    m: &Motor,
    nome_perfil: &str,
    versao_agente: Option<String>,
) -> Result<ResultadoConferencia, Erro> {
    m.cache_verificacao.desbloquear(nome_perfil);
    m.emitir(vec![EventoNovo::novo(
        "conta.estado",
        None,
        None,
        json!({
            "perfil": nome_perfil,
            "autenticado": true,
            "verificacao_pendente": false,
        }),
    )]);
    Ok(ResultadoConferencia {
        autenticado: Some(true),
        verificacao_pendente: Some(false),
        versao_agente,
        ..Default::default()
    })
}

/// A resposta do ping de conta: o desfecho e a identidade local (sem link de verificação nem opções).
/// EP10-03: `rotulo` cru existe somente nesta resposta volátil (nunca gravada em evento/log).
fn resposta_do_ping(res: ResultadoConferencia) -> Value {
    let mut out = json!({ "autenticado": res.autenticado, "ping": true });
    if let Some(fl) = res.falta_login {
        out["falta_login"] = json!(fl);
    }
    if let Some(vp) = res.verificacao_pendente {
        out["verificacao_pendente"] = json!(vp);
    }
    if let Some(hv) = res.host_verificacao {
        out["host_verificacao"] = json!(hv);
    }
    if let Some(rot) = res.rotulo_cru {
        out["rotulo"] = json!(rot);
    }
    if let Some(imp) = res.impressao {
        out["impressao"] = json!(imp);
    }
    if let Some(mot) = res.motivo {
        match mot.as_str() {
            "sem_licenca" => out["sem_licenca"] = json!(true),
            "em_uso" => out["em_uso"] = json!(true),
            _ => {}
        }
        out["motivo"] = json!(mot);
    }
    if let Some(va) = res.versao_agente {
        out["versao_agente"] = json!(va);
    }
    out
}

/// Preenche `rotulo_cru` a partir do arquivo local de credencial (quando ausente) e calcula a
/// `impressao` HMAC-SHA256 da identidade do perfil. Nunca lê `access_token` nem `refresh_token`.
fn enriquecer_identidade_local(
    m: &Motor,
    agente: &str,
    pasta_cfg: &Path,
    res: &mut ResultadoConferencia,
) {
    if agente == "antigravity" && res.rotulo_cru.is_none() {
        res.rotulo_cru = ler_email_token_antigravity(pasta_cfg);
    }
    if agente == "claude" && res.rotulo_cru.is_none() {
        res.rotulo_cru = ler_email_config_claude(pasta_cfg);
    }
    if res.impressao.is_none()
        && let Some(ref rot) = res.rotulo_cru
    {
        res.impressao = Some(resumo::impressao_identidade_conta(
            &m.chave_resumo,
            agente,
            rot,
        ));
    }
}

/// Executa a conferência completa de um perfil, emite `conta.estado` conforme
/// `EP10-18` (sem e-mail cru) e opcionalmente roda `prova_isolamento`.
pub async fn conferir_perfil_completo(
    m: &Motor,
    nome_perfil: &str,
    perfil: &Perfil,
    entrada: &Entrada,
    ler_opcoes: bool,
    prova_isolamento: bool,
) -> Result<ResultadoConferencia, Erro> {
    conferir_perfil_completo_com_prazo(
        m,
        nome_perfil,
        perfil,
        entrada,
        ler_opcoes,
        prova_isolamento,
        Duration::from_secs(PRAZO_CONFERIR_ACP_PADRAO_S),
    )
    .await
}

async fn conferir_perfil_completo_com_prazo(
    m: &Motor,
    nome_perfil: &str,
    perfil: &Perfil,
    entrada: &Entrada,
    ler_opcoes: bool,
    prova_isolamento: bool,
    prazo_acp: Duration,
) -> Result<ResultadoConferencia, Erro> {
    let pasta_cfg = m.segredos.pasta_config_do_perfil(nome_perfil);
    let mut res = if perfil.tipo == TipoCredencial::LoginNoAgente
        && let Some(cmd_est) = &entrada.credenciais.estado
    {
        conferir_por_comando_estado(m, entrada, cmd_est, &pasta_cfg).await?
    } else {
        let chave = if perfil.tipo == TipoCredencial::ChaveApi {
            match m
                .obter_chave_api_perfil(
                    nome_perfil,
                    perfil,
                    None,
                    FinalidadeCredencialAgente::Conferir,
                )
                .await
            {
                Ok(c) => c,
                Err(e) if e.codigo == contrato::PERFIL_SEM_LOGIN.codigo => {
                    return Ok(ResultadoConferencia {
                        autenticado: Some(false),
                        falta_login: Some(true),
                        ..Default::default()
                    });
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let exige =
            perfil.tipo != TipoCredencial::LoginNoAgente || entrada.credenciais.sessao_exige_login;
        conferir_por_sessao_acp(m, entrada, &pasta_cfg, chave.as_ref(), exige, prazo_acp).await?
    };

    // C12-17.3: conferência de rotina (`confirmar_desbloqueio = false`) nunca envia geração
    // e nunca limpa `verificacao_pendente` quando `verificacao_exige_sonda_turno = true`.
    if entrada.capacidades.verificacao_exige_sonda_turno
        && m.cache_verificacao.esta_pendente(nome_perfil)
        && res.autenticado == Some(true)
    {
        res.autenticado = None;
        res.verificacao_pendente = Some(true);
        if res.host_verificacao.is_none() {
            res.host_verificacao = m.cache_verificacao.host_pendente(nome_perfil);
        }
    }

    // Com `ler_opcoes = true` e fonte (a) usada, roda também a fonte (b) para modelos/esforços.
    if ler_opcoes && res.opcoes.is_none() && res.autenticado == Some(true) {
        let chave = if perfil.tipo == TipoCredencial::ChaveApi {
            m.obter_chave_api_perfil(
                nome_perfil,
                perfil,
                None,
                FinalidadeCredencialAgente::Conferir,
            )
            .await
            .ok()
            .flatten()
        } else {
            None
        };
        if let Ok(extra) =
            conferir_por_sessao_acp(m, entrada, &pasta_cfg, chave.as_ref(), false, prazo_acp).await
        {
            res.opcoes = extra.opcoes;
            if res.versao_agente.is_none() {
                res.versao_agente = extra.versao_agente;
            }
        }
    }

    enriquecer_identidade_local(m, &perfil.agente, &pasta_cfg, &mut res);

    // Emite `conta.estado` conforme EP10-18: NUNCA envia e-mail cru nem plano com '@'.
    let mut ev_dados = json!({ "perfil": nome_perfil });
    if let Some(a) = res.autenticado {
        ev_dados["autenticado"] = json!(a);
    } else {
        ev_dados["autenticado"] = Value::Null;
    }
    if let Some(fl) = res.falta_login {
        ev_dados["falta_login"] = json!(fl);
    }
    if let Some(ref imp) = res.impressao {
        ev_dados["impressao"] = json!(imp);
        ev_dados["rotulo"] = json!(resumo::rotulo_curto_identidade(imp));
    }
    if let Some(ref pl) = res.plano
        && let Some(limpo) = contrato::sanitizar_plano_conta(pl)
    {
        ev_dados["plano"] = json!(limpo);
    }
    if let Some(vp) = res.verificacao_pendente {
        ev_dados["verificacao_pendente"] = json!(vp);
    }
    if let Some(ref hv) = res.host_verificacao {
        ev_dados["host_verificacao"] = json!(hv);
    }
    if let Some(ref mot) = res.motivo {
        ev_dados["motivo"] = json!(mot);
    }
    m.emitir(vec![EventoNovo::novo("conta.estado", None, None, ev_dados)]);

    if prova_isolamento && res.autenticado == Some(true) {
        let (_, iso) = executar_prova_isolamento_com_prazo(m, entrada, prazo_acp).await?;
        res.isolamento = Some(iso);
    }

    Ok(res)
}

/// Comando de leitura `perfil.conferir` (`EP10-03`, `EP12-04`).
pub async fn comando_conferir(m: Arc<Motor>, d: &Value) -> Resultado {
    let perfil_opt = d.get("perfil").and_then(Value::as_str);
    let agente_opt = d.get("agente").and_then(Value::as_str);
    let prova_iso = d
        .get("prova_isolamento")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ler_opcoes = d
        .get("ler_opcoes")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ler_url_verif = d
        .get("ler_url_verificacao")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let confirmar_desbloqueio = d
        .get("confirmar_desbloqueio")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ping = d.get("ping").and_then(Value::as_bool).unwrap_or(false);
    let ler_uso = d.get("ler_uso").and_then(Value::as_bool).unwrap_or(false);

    match (perfil_opt, agente_opt) {
        (Some(nome), _) => {
            if !segredos::nome_perfil_valido(nome) {
                return Err(campo_invalido("/perfil"));
            }
            let Some(p) = m.segredos.perfil(nome) else {
                return Err(Erro::novo(
                    contrato::PERFIL_NAO_ENCONTRADO,
                    "Perfil não encontrado neste nó.",
                ));
            };
            if let Err(e) = m.segredos.conferir_permissoes_raiz_perfil(nome) {
                m.emitir(vec![EventoNovo::novo(
                    "erro",
                    None,
                    None,
                    json!({
                        "codigo": e.codigo,
                        "mensagem": e.mensagem,
                        "pode_repetir": e.pode_repetir,
                        "perfil": nome,
                        "detalhes": e.detalhes,
                    }),
                )]);
                return Err(e);
            }
            let Some(entrada) = m.tabela.entrada_para_instalada(&p.agente) else {
                return Err(Erro::novo(
                    contrato::AGENTE_DESCONHECIDO,
                    "Agente fora da tabela de agentes.",
                ));
            };
            // T3 da virada: ping de conta. Exclusivo: não se combina com leitura de URL, prova,
            // opções nem sonda, e a resposta nunca leva o link de verificação.
            if ping {
                if ler_uso || ler_url_verif || confirmar_desbloqueio || prova_iso || ler_opcoes {
                    return Err(campo_invalido("/ping"));
                }
                let prazo_s = d
                    .get("prazo_s")
                    .and_then(Value::as_u64)
                    .unwrap_or(PRAZO_PING_S_PADRAO)
                    .clamp(PRAZO_PING_S_MIN, PRAZO_PING_S_MAX);
                let mut res =
                    executar_ping_conta(&m, nome, entrada, Duration::from_secs(prazo_s)).await?;
                if !matches!(
                    res.motivo.as_deref(),
                    Some("em_uso" | "ping_sem_suporte")
                ) {
                    let pasta_cfg = m.segredos.pasta_config_do_perfil(nome);
                    enriquecer_identidade_local(&m, &p.agente, &pasta_cfg, &mut res);
                }
                return Ok(resposta_do_ping(res));
            }
            // Consumo: leitura ativa de uso (/usage) sob demanda, exclusiva como o ping.
            if ler_uso {
                if ler_url_verif || confirmar_desbloqueio || prova_iso || ler_opcoes {
                    return Err(campo_invalido("/ler_uso"));
                }
                return executar_leitura_uso_conferencia(&m, nome, entrada).await;
            }
            // EP12-04: leitura sob demanda da URL volátil em cache sem disparar CLI.
            if ler_url_verif && !confirmar_desbloqueio && !prova_iso && !ler_opcoes {
                let mut id_res = ResultadoConferencia::default();
                let pasta_cfg = m.segredos.pasta_config_do_perfil(nome);
                enriquecer_identidade_local(&m, &p.agente, &pasta_cfg, &mut id_res);
                let anexar_identidade = |out: &mut Value| {
                    if let Some(ref rot) = id_res.rotulo_cru {
                        out["rotulo"] = json!(rot);
                    }
                    if let Some(ref imp) = id_res.impressao {
                        out["impressao"] = json!(imp);
                    }
                };
                if let Some(url_vol) = m.cache_verificacao.ler_url(nome, Instant::now())
                    && let Ok(val) = url_login::validar_url_login(
                        url_vol.como_str(),
                        &entrada.credenciais.login_dominios,
                        &entrada.credenciais.login_retornos,
                    )
                {
                    let mut out = json!({
                        "autenticado": false,
                        "verificacao_pendente": true,
                        "host_verificacao": val.host,
                        "url_verificacao": val.url,
                    });
                    anexar_identidade(&mut out);
                    return Ok(out);
                }
                if m.cache_verificacao.esta_pendente(nome) {
                    let mut out = json!({
                        "autenticado": false,
                        "verificacao_pendente": true,
                    });
                    if let Some(h) = m.cache_verificacao.host_pendente(nome) {
                        out["host_verificacao"] = json!(h);
                    }
                    anexar_identidade(&mut out);
                    return Ok(out);
                }
                let mut out = json!({ "autenticado": Value::Null });
                anexar_identidade(&mut out);
                return Ok(out);
            }

            let prazo_acp = Duration::from_secs(
                d.get("prazo_s")
                    .and_then(Value::as_u64)
                    .unwrap_or(PRAZO_CONFERIR_ACP_PADRAO_S)
                    .clamp(PRAZO_CONFERIR_ACP_MIN_S, PRAZO_CONFERIR_ACP_MAX_S),
            );
            let mut res = if confirmar_desbloqueio {
                let mut r = executar_sonda_confirmar_desbloqueio(&m, nome, entrada).await?;
                let pasta_cfg = m.segredos.pasta_config_do_perfil(nome);
                enriquecer_identidade_local(&m, &p.agente, &pasta_cfg, &mut r);
                r
            } else {
                conferir_perfil_completo_com_prazo(
                    &m, nome, &p, entrada, ler_opcoes, prova_iso, prazo_acp,
                )
                .await?
            };
            if ler_url_verif
                && res.url_verificacao_volatil.is_none()
                && let Some(url_vol) = m.cache_verificacao.ler_url(nome, Instant::now())
                && let Ok(val) = url_login::validar_url_login(
                    url_vol.como_str(),
                    &entrada.credenciais.login_dominios,
                    &entrada.credenciais.login_retornos,
                )
            {
                if res.host_verificacao.is_none() {
                    res.host_verificacao = Some(val.host);
                }
                res.url_verificacao_volatil = Some(UrlVolatil::nova(val.url));
            }
            let mut out = json!({ "autenticado": res.autenticado });
            if let Some(fl) = res.falta_login {
                out["falta_login"] = json!(fl);
            }
            if let Some(vp) = res.verificacao_pendente {
                out["verificacao_pendente"] = json!(vp);
            }
            if let Some(hv) = res.host_verificacao {
                out["host_verificacao"] = json!(hv);
            }
            // EP12-04: `url_verificacao` sai somente nesta resposta volátil (nunca gravada).
            if let Some(uv) = res.url_verificacao_volatil {
                out["url_verificacao"] = json!(uv.como_str());
            }
            if let Some(iso) = res.isolamento {
                out["isolamento"] = json!(iso);
            }
            if let Some(pl) = res.plano
                && let Some(limpo) = contrato::sanitizar_plano_conta(&pl)
            {
                out["plano"] = json!(limpo);
            }
            // EP10-03: `rotulo` cru só existe nesta resposta de leitura (nunca gravada).
            if let Some(rot) = res.rotulo_cru {
                out["rotulo"] = json!(rot);
            }
            if let Some(imp) = res.impressao {
                out["impressao"] = json!(imp);
            }
            if let Some(op) = res.opcoes {
                out["opcoes"] = op;
            }
            if let Some(va) = res.versao_agente {
                out["versao_agente"] = json!(va);
            }
            if let Some(mot) = res.motivo {
                out["motivo"] = json!(mot);
            }
            Ok(out)
        }
        (None, Some(agente)) if prova_iso => {
            if !id_valido(agente) {
                return Err(campo_invalido("/agente"));
            }
            let Some(entrada) = m.tabela.entrada_para_instalada(agente) else {
                return Err(Erro::novo(
                    contrato::AGENTE_DESCONHECIDO,
                    "Agente fora da tabela de agentes.",
                ));
            };
            let prazo_acp = Duration::from_secs(
                d.get("prazo_s")
                    .and_then(Value::as_u64)
                    .unwrap_or(PRAZO_CONFERIR_ACP_PADRAO_S)
                    .clamp(PRAZO_CONFERIR_ACP_MIN_S, PRAZO_CONFERIR_ACP_MAX_S),
            );
            let (auth, iso) = executar_prova_isolamento_com_prazo(&m, entrada, prazo_acp).await?;
            Ok(json!({
                "autenticado": auth,
                "isolamento": iso,
            }))
        }
        _ => Err(campo_invalido("/perfil")),
    }
}

/// Prazo para leitura ativa de `/usage` em `perfil.conferir` (o `claude -p /usage` leva ~16–27 s).
const PRAZO_LEITURA_USO_S: u64 = 45;

/// Executa `comando_uso` para um perfil parado em `perfil.conferir { ler_uso: true }`.
/// Nunca toca perfil em uso, respeita a taxa `1/30 s` por perfil e em caso de falha não
/// altera estado, devolvendo apenas `motivo` e a versão do CLI/adaptador.
async fn executar_leitura_uso_conferencia(
    m: &Motor,
    nome_perfil: &str,
    entrada: &Entrada,
) -> Resultado {
    if m.perfil_com_sessao_viva(nome_perfil) || m.perfil_em_manutencao(nome_perfil) {
        return Ok(json!({ "em_uso": true }));
    }
    let Some(cmd_uso) = entrada.sessao.comando_uso.clone() else {
        return Ok(json!({ "motivo": "uso_sem_suporte" }));
    };
    let versao = entrada
        .versoes_medidas
        .first()
        .cloned()
        .unwrap_or_else(|| cmd_uso.executavel.clone());
    if !m
        .controlador_uso
        .tentar_reservar(nome_perfil, Instant::now())
    {
        return Ok(json!({ "motivo": "taxa_uso", "versao": versao }));
    }
    let _vez = m.adquirir_partida_perfil(nome_perfil, &entrada.id).await?;
    let Some(exe) = processo::achar_executavel(&cmd_uso.executavel) else {
        return Ok(json!({ "motivo": "uso_sem_executavel", "versao": versao }));
    };
    if motor_provedor_interno::integridade::verificar_antes_de_subir(
        &m.pastas.dados,
        &entrada.id,
        &exe,
        entrada.sha256_binario.as_deref(),
    )
    .is_err()
    {
        return Ok(json!({ "motivo": "uso_integridade", "versao": versao }));
    }
    let pasta_cfg = m.segredos.pasta_config_do_perfil(nome_perfil);
    if processo::preparar_pastas_do_perfil(entrada, &pasta_cfg).is_err() {
        return Ok(json!({ "motivo": "uso_pasta_perfil", "versao": versao }));
    }
    let marca = format!("uso-conf-{}", uuid::Uuid::new_v4());
    let pasta_tmp = m.pastas.execucao.join(&marca);
    if caminhos::criar_pasta_privada(&pasta_tmp).is_err() {
        return Ok(json!({ "motivo": "uso_pasta_tmp", "versao": versao }));
    }
    let mut args = cmd_uso.argumentos.clone();
    if let Ok(extra) = processo::argumentos_de_pasta_perfil(entrada, &pasta_cfg) {
        args.extend(extra);
    }
    let amb = AmbienteAgente::montar(entrada, None, &pasta_cfg, None, &marca);
    let saida = match processo::subir(
        &exe,
        &args,
        &pasta_tmp,
        amb,
        m.politica().regras.privilegio_liberado,
    ) {
        Ok(mut filho) => {
            let pid = filho.id().unwrap_or(0) as i32;
            let mut stdout_opt = filho.stdout.take();
            let res = tokio::time::timeout(Duration::from_secs(PRAZO_LEITURA_USO_S), async {
                let mut buf = Vec::new();
                if let Some(ref mut out) = stdout_opt {
                    let _ = out.take(1024 * 1024).read_to_end(&mut buf).await;
                }
                let st = filho.wait().await;
                (st, buf)
            })
            .await;
            match res {
                Ok((Ok(st), buf)) if st.success() => Some(buf),
                _ => {
                    if pid > 0 {
                        processo::matar_arvore(pid);
                    }
                    let _ = filho.wait().await;
                    None
                }
            }
        }
        Err(_) => None,
    };
    processo::limpar_pastas_da_sessao(&pasta_tmp);
    let Some(bytes) = saida else {
        return Ok(json!({ "motivo": "uso_falha", "versao": versao }));
    };
    let texto = String::from_utf8_lossy(&bytes);
    let Ok(leituras) = motor_provedor_interno::uso::parsear_uso_resposta(
        &texto,
        &entrada.grupos_cota,
        OffsetDateTime::now_utc(),
    ) else {
        return Ok(json!({ "motivo": "uso_parse_falha", "versao": versao }));
    };
    if leituras.is_empty() {
        return Ok(json!({ "motivo": "uso_vazio", "versao": versao }));
    }
    let leituras_json: Vec<Value> = leituras
        .into_iter()
        .map(|l| {
            let mut item = json!({
                "grupo_cota": l.grupo_cota,
                "janela": l.janela,
                "uso_pct": l.uso_pct,
            });
            if let Some(ve) = l.volta_em {
                item["volta_em"] = json!(ve);
            }
            item
        })
        .collect();
    Ok(json!({
        "leituras": leituras_json,
        "versao": versao,
    }))
}

// =========================================================================
// Gestor de fluxo de login conduzido (`EP10-02`)
// =========================================================================

struct EstadoFluxo {
    login: String,
    perfil: String,
    agente: String,
    forma: FormaLogin,
    estado: String,
    endereco: Option<SegredoMemoria>,
    codigo_dispositivo: Option<SegredoMemoria>,
    pede_codigo: bool,
    expira_em: String,
    tentativas: u32,
    conferencias: u32,
    tx_codigo: Option<mpsc::Sender<SegredoMemoria>>,
    tx_cancelar: Option<oneshot::Sender<()>>,
    /// Sinalizado quando a tarefa de fundo terminou toda limpeza (árvore morta + guarda solta).
    fim_rx: Option<tokio::sync::watch::Receiver<bool>>,
}

struct EstadoGestor {
    ativo: Option<EstadoFluxo>,
    terminados: VecDeque<String>,
}

/// Gerenciador de fluxos de login conduzido do nó (máximo 1 fluxo ativo por nó).
pub struct GestorLogin {
    est: Mutex<EstadoGestor>,
}

impl Default for GestorLogin {
    fn default() -> Self {
        Self::novo()
    }
}

impl GestorLogin {
    pub fn novo() -> Self {
        Self {
            est: Mutex::new(EstadoGestor {
                ativo: None,
                terminados: VecDeque::new(),
            }),
        }
    }

    fn registrar_terminado(&self, login: &str) {
        let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        if g.ativo.as_ref().is_some_and(|a| a.login == login) {
            g.ativo = None;
        }
        if !g.terminados.iter().any(|x| x == login) {
            if g.terminados.len() >= MAX_HISTORICO_TERMINADOS {
                g.terminados.pop_front();
            }
            g.terminados.push_back(login.to_owned());
        }
    }

    /// `perfil.login_iniciar { perfil, login, prazo_s }` (`EP10-02`).
    pub async fn iniciar(&self, m: Arc<Motor>, d: &Value) -> Resultado {
        let pol = m.politica();
        pol.exigir_valida()?;
        let perfil = texto(d, "perfil")?;
        if !segredos::nome_perfil_valido(perfil) {
            return Err(campo_invalido("/perfil"));
        }
        let login = texto(d, "login")?;
        if !id_valido(login) {
            return Err(campo_invalido("/login"));
        }
        let prazo_s = d
            .get("prazo_s")
            .and_then(Value::as_u64)
            .ok_or_else(|| campo_invalido("/prazo_s"))?;
        if !(contrato::PRAZO_LOGIN_MIN_S..=contrato::PRAZO_LOGIN_MAX_S).contains(&prazo_s) {
            return Err(campo_invalido("/prazo_s"));
        }

        let Some(p) = m.segredos.perfil(perfil) else {
            return Err(Erro::novo(
                contrato::PERFIL_NAO_ENCONTRADO,
                "Perfil não encontrado neste nó.",
            ));
        };
        if p.tipo != TipoCredencial::LoginNoAgente {
            return Err(Erro::novo(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Login conduzido só se aplica a perfis do tipo login_no_agente.",
            ));
        }
        let Some(entrada) = m.tabela.entrada_para_instalada(&p.agente).cloned() else {
            return Err(Erro::novo(
                contrato::AGENTE_DESCONHECIDO,
                "Agente fora da tabela de agentes.",
            ));
        };
        let Some(forma) = entrada.credenciais.login_forma else {
            return Err(Erro::novo(
                contrato::AGENTE_RECURSO_NAO_SUPORTADO,
                "Este agente não declara forma de login conduzido na tabela.",
            ));
        };

        // C10-25.3 e C10-25.5: checagem de política e de `login_imprime_credencial = false`.
        match forma {
            FormaLogin::TerminalDaPessoa => {
                pol.exigir_perfis_geridos()?;
                if !pol.regras.permitir_login_no_agente {
                    return Err(Erro::da_politica(
                        contrato::POLITICA_LOGIN_CONDUZIDO,
                        "A política local não libera login no próprio agente (permitir_login_no_agente = false).",
                        "permitir_login_no_agente",
                    ));
                }
            }
            FormaLogin::LinkCodigoColado | FormaLogin::CodigoDispositivo => {
                pol.exigir_login_conduzido()?;
                if entrada.credenciais.login_imprime_credencial != Some(false) {
                    return Err(Erro::novo(
                        contrato::AGENTE_RECURSO_NAO_SUPORTADO,
                        "A entrada da tabela não declara login_imprime_credencial = false.",
                    ));
                }
                let Some(cmd_login) = &entrada.credenciais.login else {
                    return Err(Erro::novo(
                        contrato::AGENTE_RECURSO_NAO_SUPORTADO,
                        "A entrada da tabela não declara comando de login.",
                    ));
                };
                if processo::achar_executavel(&cmd_login.executavel).is_none() {
                    return Err(Erro::novo(
                        contrato::AGENTE_NAO_INSTALADO,
                        "O executável de login do agente não está instalado nesta máquina.",
                    ));
                }
            }
        }

        // C10-07.3: confere permissões da raiz do perfil antes de subir qualquer processo.
        if let Err(e) = m.segredos.conferir_permissoes_raiz_perfil(perfil) {
            m.emitir(vec![EventoNovo::novo(
                "erro",
                None,
                None,
                json!({
                    "codigo": e.codigo,
                    "mensagem": e.mensagem,
                    "pode_repetir": e.pode_repetir,
                    "perfil": perfil,
                    "detalhes": e.detalhes,
                }),
            )]);
            return Err(e);
        }

        // C10-13.2: no máximo 1 fluxo em execução por nó.
        {
            let g = self.est.lock().unwrap_or_else(|e| e.into_inner());
            if g.ativo.is_some() {
                return Err(Erro::novo(
                    contrato::PERFIL_LOGIN_EM_ANDAMENTO,
                    "Já há um fluxo de login em andamento neste nó.",
                ));
            }
        }

        // C10-08.2: manutenção exclusiva no perfil (hiberna ociosas, bloqueia se houver turno).
        let guarda = m.entrar_manutencao_perfil(perfil).await?;
        let expira_dt = OffsetDateTime::now_utc() + time::Duration::seconds(prazo_s as i64);
        let expira_em = hora_iso(expira_dt);
        let (tx_cancelar, rx_cancelar) = oneshot::channel();
        let (fim_tx, fim_rx) = tokio::sync::watch::channel(false);

        match forma {
            FormaLogin::TerminalDaPessoa => {
                {
                    let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
                    if g.ativo.is_some() {
                        return Err(Erro::novo(
                            contrato::PERFIL_LOGIN_EM_ANDAMENTO,
                            "Já há um fluxo de login em andamento neste nó.",
                        ));
                    }
                    g.ativo = Some(EstadoFluxo {
                        login: login.to_owned(),
                        perfil: perfil.to_owned(),
                        agente: p.agente.clone(),
                        forma,
                        estado: "aguardando_pessoa".into(),
                        endereco: None,
                        codigo_dispositivo: None,
                        pede_codigo: false,
                        expira_em: expira_em.clone(),
                        tentativas: 0,
                        conferencias: 0,
                        tx_codigo: None,
                        tx_cancelar: Some(tx_cancelar),
                        fim_rx: Some(fim_rx),
                    });
                }
                emitir_ev_login(
                    &m,
                    login,
                    perfil,
                    "aguardando_pessoa",
                    Some(forma),
                    Some(false),
                    None,
                    None,
                    None,
                );
                let m_bg = m.clone();
                let login_bg = login.to_owned();
                let perfil_bg = perfil.to_owned();
                tokio::spawn(async move {
                    let _guarda = guarda;
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(prazo_s)) => {
                            let ainda_ativo = m_bg.logins.est.lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .ativo.as_ref().is_some_and(|a| a.login == login_bg);
                            if ainda_ativo {
                                emitir_ev_login(
                                    &m_bg,
                                    &login_bg,
                                    &perfil_bg,
                                    "terminou_erro",
                                    Some(FormaLogin::TerminalDaPessoa),
                                    None,
                                    None,
                                    None,
                                    Some("prazo"),
                                );
                                m_bg.logins.registrar_terminado(&login_bg);
                            }
                        }
                        _ = rx_cancelar => {
                            m_bg.logins.registrar_terminado(&login_bg);
                        }
                    }
                    let _ = fim_tx.send(true);
                });
            }
            FormaLogin::LinkCodigoColado | FormaLogin::CodigoDispositivo => {
                let (tx_codigo, rx_codigo) = mpsc::channel::<SegredoMemoria>(4);
                {
                    let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
                    if g.ativo.is_some() {
                        return Err(Erro::novo(
                            contrato::PERFIL_LOGIN_EM_ANDAMENTO,
                            "Já há um fluxo de login em andamento neste nó.",
                        ));
                    }
                    g.ativo = Some(EstadoFluxo {
                        login: login.to_owned(),
                        perfil: perfil.to_owned(),
                        agente: p.agente.clone(),
                        forma,
                        estado: "preparando".into(),
                        endereco: None,
                        codigo_dispositivo: None,
                        pede_codigo: false,
                        expira_em: expira_em.clone(),
                        tentativas: 0,
                        conferencias: 0,
                        tx_codigo: Some(tx_codigo),
                        tx_cancelar: Some(tx_cancelar),
                        fim_rx: Some(fim_rx),
                    });
                }
                let m_bg = m.clone();
                let login_bg = login.to_owned();
                let perfil_bg = perfil.to_owned();
                tokio::spawn(async move {
                    rodar_fluxo_pty(
                        m_bg,
                        guarda,
                        login_bg,
                        perfil_bg,
                        p,
                        entrada,
                        forma,
                        Duration::from_secs(prazo_s),
                        rx_codigo,
                        rx_cancelar,
                        fim_tx,
                    )
                    .await;
                });
            }
        }

        Ok(json!({
            "login": login,
            "estado": "preparando",
            "forma": forma.nome(),
        }))
    }

    /// `perfil.login_ver { login }` (somente leitura, nunca gravado em M-17).
    pub fn ver(&self, d: &Value) -> Resultado {
        let login = texto(d, "login")?;
        let g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        let Some(a) = g.ativo.as_ref().filter(|a| a.login == login) else {
            return Err(Erro::novo(
                contrato::PERFIL_LOGIN_NAO_ENCONTRADO,
                "Fluxo de login não encontrado ou já encerrado.",
            ));
        };
        let mut out = json!({
            "estado": a.estado,
            "forma": a.forma.nome(),
            "pede_codigo": a.pede_codigo,
            "expira_em": a.expira_em,
        });
        if let Some(ref end) = a.endereco {
            out["endereco"] = json!(end.expor());
        }
        if let Some(ref cod) = a.codigo_dispositivo {
            out["codigo_dispositivo"] = json!(cod.expor());
        }
        Ok(out)
    }

    /// `perfil.login_entrada { login, tentativa }` (`EP10-02`).
    /// Busca o código colado via `pedido` `perfil.login_codigo` e entrega à CLI.
    pub async fn entrada(&self, m: Arc<Motor>, d: &Value) -> Resultado {
        let login = texto(d, "login")?;
        let tentativa = d
            .get("tentativa")
            .and_then(Value::as_u64)
            .ok_or_else(|| campo_invalido("/tentativa"))?;
        if !(1..=u64::from(contrato::MAX_TENTATIVAS_CODIGO_LOGIN)).contains(&tentativa) {
            return Err(campo_invalido("/tentativa"));
        }
        let tx_cod = {
            let g = self.est.lock().unwrap_or_else(|e| e.into_inner());
            let Some(a) = g.ativo.as_ref().filter(|a| a.login == login) else {
                return Err(Erro::novo(
                    contrato::PERFIL_LOGIN_NAO_ENCONTRADO,
                    "Fluxo de login não encontrado.",
                ));
            };
            if a.forma != FormaLogin::LinkCodigoColado {
                return Err(Erro::novo(
                    contrato::PERFIL_TIPO_NAO_ACEITO,
                    "Este fluxo de login não aceita código colado.",
                ));
            }
            a.tx_codigo.clone()
        };
        let Some(tx) = tx_cod else {
            return Err(Erro::novo(
                contrato::PERFIL_LOGIN_NAO_ENCONTRADO,
                "O fluxo de login não está mais aguardando código.",
            ));
        };

        let ret = m
            .pedir_ao_servidor_com_erro(
                "perfil.login_codigo",
                json!({ "login": login, "tentativa": tentativa }),
                Duration::from_secs(15),
                contrato::PERFIL_LOGIN_NAO_ENCONTRADO,
            )
            .await?;
        let cod_str = ret
            .get("codigo")
            .and_then(Value::as_str)
            .ok_or_else(|| campo_invalido("/codigo"))?;
        validar_codigo_colado(cod_str)?;

        let segredo = SegredoMemoria::novo(cod_str.to_owned());
        m.mascara.registrar(segredo.expor());

        {
            let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(a) = g.ativo.as_mut().filter(|a| a.login == login) {
                a.tentativas = tentativa as u32;
                a.estado = "verificando".into();
                a.pede_codigo = false;
            }
        }
        if tx.send(segredo).await.is_err() {
            return Err(Erro::novo(
                contrato::PERFIL_LOGIN_NAO_ENCONTRADO,
                "A CLI de login encerrou antes de receber o código.",
            ));
        }
        Ok(json!({ "situacao": "aceita" }))
    }

    /// `perfil.login_conferir { login }` (só em `terminal_da_pessoa`).
    pub async fn conferir(&self, m: Arc<Motor>, d: &Value) -> Resultado {
        let login = texto(d, "login")?;
        let (perfil, agente) = {
            let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
            let Some(a) = g.ativo.as_mut().filter(|a| a.login == login) else {
                return Err(Erro::novo(
                    contrato::PERFIL_LOGIN_NAO_ENCONTRADO,
                    "Fluxo de login não encontrado.",
                ));
            };
            if a.forma != FormaLogin::TerminalDaPessoa {
                return Err(Erro::novo(
                    contrato::PERFIL_TIPO_NAO_ACEITO,
                    "perfil.login_conferir só vale para a forma terminal_da_pessoa.",
                ));
            }
            a.estado = "conferindo".into();
            (a.perfil.clone(), a.agente.clone())
        };
        emitir_ev_login(
            &m,
            login,
            &perfil,
            "conferindo",
            Some(FormaLogin::TerminalDaPessoa),
            None,
            None,
            None,
            None,
        );
        let m_bg = m.clone();
        let login_bg = login.to_owned();
        tokio::spawn(async move {
            let p_opt = m_bg.segredos.perfil(&perfil);
            let e_opt = m_bg.tabela.entrada_para_instalada(&agente).cloned();
            let Some((p, entrada)) = p_opt.zip(e_opt) else {
                emitir_ev_login(
                    &m_bg,
                    &login_bg,
                    &perfil,
                    "terminou_erro",
                    Some(FormaLogin::TerminalDaPessoa),
                    None,
                    None,
                    None,
                    Some("conferencia_negativa"),
                );
                m_bg.logins.encerrar_cancelando(&login_bg);
                return;
            };
            match conferir_perfil_completo(&m_bg, &perfil, &p, &entrada, false, true).await {
                Ok(res) if res.autenticado == Some(true) && res.isolamento == Some("ok") => {
                    emitir_ev_login(
                        &m_bg,
                        &login_bg,
                        &perfil,
                        "terminou_ok",
                        Some(FormaLogin::TerminalDaPessoa),
                        None,
                        None,
                        None,
                        None,
                    );
                    m_bg.logins.encerrar_cancelando(&login_bg);
                }
                Ok(res) if res.isolamento == Some("reprovado") => {
                    let _ = m_bg.executar_logout_perfil(&entrada, &perfil).await;
                    let _ = m_bg.segredos.remover_perfil(&perfil);
                    emitir_ev_login(
                        &m_bg,
                        &login_bg,
                        &perfil,
                        "terminou_erro",
                        Some(FormaLogin::TerminalDaPessoa),
                        None,
                        None,
                        None,
                        Some("isolamento_reprovado"),
                    );
                    m_bg.logins.encerrar_cancelando(&login_bg);
                }
                _ => {
                    let esgotou = {
                        let mut g = m_bg.logins.est.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(a) = g.ativo.as_mut().filter(|a| a.login == login_bg) {
                            a.conferencias = a.conferencias.saturating_add(1);
                            if a.conferencias >= MAX_CONFERENCIAS_TERMINAL {
                                true
                            } else {
                                a.estado = "aguardando_pessoa".into();
                                false
                            }
                        } else {
                            return;
                        }
                    };
                    if esgotou {
                        emitir_ev_login(
                            &m_bg,
                            &login_bg,
                            &perfil,
                            "terminou_erro",
                            Some(FormaLogin::TerminalDaPessoa),
                            None,
                            None,
                            None,
                            Some("conferencias_esgotadas"),
                        );
                        m_bg.logins.encerrar_cancelando(&login_bg);
                    } else {
                        emitir_ev_login(
                            &m_bg,
                            &login_bg,
                            &perfil,
                            "aguardando_pessoa",
                            Some(FormaLogin::TerminalDaPessoa),
                            Some(false),
                            None,
                            None,
                            None,
                        );
                    }
                }
            }
        });
        Ok(json!({ "situacao": "conferindo" }))
    }

    fn encerrar_cancelando(&self, login: &str) {
        let tx = {
            let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
            g.ativo
                .as_mut()
                .filter(|a| a.login == login)
                .and_then(|a| a.tx_cancelar.take())
        };
        if let Some(t) = tx {
            let _ = t.send(());
        }
        self.registrar_terminado(login);
    }

    /// `perfil.login_cancelar { login }` (`EP10-02`).
    pub async fn cancelar(&self, d: &Value) -> Resultado {
        let login = texto(d, "login")?;
        let (tx, mut fim_rx, ja_terminado) = {
            let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(a) = g.ativo.as_mut().filter(|a| a.login == login) {
                (a.tx_cancelar.take(), a.fim_rx.clone(), false)
            } else {
                (None, None, true)
            }
        };
        if ja_terminado {
            return Ok(json!({ "situacao": "ja_terminado" }));
        }
        if let Some(t) = tx {
            let _ = t.send(());
        }
        if let Some(rx) = fim_rx.as_mut() {
            let _ = tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|&v| v)).await;
        }
        self.registrar_terminado(login);
        Ok(json!({ "situacao": "cancelado" }))
    }
}

#[allow(clippy::too_many_arguments)]
fn emitir_ev_login(
    m: &Motor,
    login: &str,
    perfil: &str,
    estado: &str,
    forma: Option<FormaLogin>,
    pede_codigo: Option<bool>,
    host: Option<&str>,
    tentativas: Option<u32>,
    motivo: Option<&str>,
) {
    let mut d = json!({
        "login": login,
        "perfil": perfil,
        "estado": estado,
    });
    if let Some(f) = forma {
        d["forma"] = json!(f.nome());
    }
    if let Some(pc) = pede_codigo {
        d["pede_codigo"] = json!(pc);
    }
    if let Some(h) = host {
        d["host"] = json!(h);
    }
    if let Some(t) = tentativas {
        d["tentativas"] = json!(t);
    }
    if let Some(mot) = motivo {
        d["motivo"] = json!(mot);
    }
    m.emitir(vec![EventoNovo::novo("perfil.login", None, None, d)]);
}

#[allow(clippy::too_many_arguments)]
async fn rodar_fluxo_pty(
    m: Arc<Motor>,
    _guarda: GuardaManutencaoPerfil,
    login: String,
    perfil: String,
    perfil_meta: Perfil,
    entrada: Entrada,
    forma: FormaLogin,
    prazo: Duration,
    mut rx_codigo: mpsc::Receiver<SegredoMemoria>,
    mut rx_cancelar: oneshot::Receiver<()>,
    fim_tx: tokio::sync::watch::Sender<bool>,
) {
    let Some(cmd_login) = entrada.credenciais.login.clone() else {
        emitir_ev_login(
            &m,
            &login,
            &perfil,
            "terminou_erro",
            Some(forma),
            None,
            None,
            None,
            Some("forma_desconhecida"),
        );
        m.logins.registrar_terminado(&login);
        let _ = fim_tx.send(true);
        return;
    };
    let Some(exe) = processo::achar_executavel(&cmd_login.executavel) else {
        emitir_ev_login(
            &m,
            &login,
            &perfil,
            "terminou_erro",
            Some(forma),
            None,
            None,
            None,
            Some("cli_saiu_com_erro"),
        );
        m.logins.registrar_terminado(&login);
        let _ = fim_tx.send(true);
        return;
    };

    let pasta_cfg = m.segredos.pasta_config_do_perfil(&perfil);
    let _ = processo::preparar_pastas_do_perfil(&entrada, &pasta_cfg);
    let pasta_tmp: PathBuf = m
        .pastas
        .execucao
        .join(format!("login-{}", uuid::Uuid::new_v4()));
    if caminhos::criar_pasta_privada(&pasta_tmp).is_err() {
        emitir_ev_login(
            &m,
            &login,
            &perfil,
            "terminou_erro",
            Some(forma),
            None,
            None,
            None,
            Some("cli_saiu_com_erro"),
        );
        m.logins.registrar_terminado(&login);
        let _ = fim_tx.send(true);
        return;
    }
    let pasta_sessao = m.pastas.pastas_da_sessao(&format!("login-{login}"));
    if !entrada.credenciais.pastas_novas.is_empty() {
        let _ = caminhos::criar_pasta_privada(&m.pastas.execucao)
            .and_then(|_| processo::garantir_pasta_privada(&m.pastas.execucao.join("a")))
            .and_then(|_| processo::preparar_pastas_da_sessao(&entrada, &pasta_sessao));
    }

    let amb = ambiente_limpo_sem_tela(&entrada, &pasta_cfg, Some(&pasta_sessao));
    let (mut filho, pty_master) = match processo::subir_em_pty(
        &exe,
        &cmd_login.argumentos,
        &pasta_tmp,
        amb,
        m.politica().regras.privilegio_liberado,
    ) {
        Ok(par) => par,
        Err(_) => {
            processo::limpar_pastas_da_sessao(&pasta_sessao);
            processo::limpar_pastas_da_sessao(&pasta_tmp);
            emitir_ev_login(
                &m,
                &login,
                &perfil,
                "terminou_erro",
                Some(forma),
                None,
                None,
                None,
                Some("cli_saiu_com_erro"),
            );
            m.logins.registrar_terminado(&login);
            let _ = fim_tx.send(true);
            return;
        }
    };
    let pid = filho.id().unwrap_or(0) as i32;
    if pid > 0 {
        let _ = processo::definir_oom_score_adj(pid, crate::padroes::OOM_ADJ_FILHO_COMANDO);
    }

    let Ok(mut pty_leitor) = pty_master.try_clone() else {
        if pid > 0 {
            processo::matar_arvore(pid);
        }
        let _ = filho.wait().await;
        processo::limpar_pastas_da_sessao(&pasta_sessao);
        processo::limpar_pastas_da_sessao(&pasta_tmp);
        m.logins.registrar_terminado(&login);
        let _ = fim_tx.send(true);
        return;
    };
    let mut pty_escritor = Some(pty_master);

    let (tx_bytes, mut rx_bytes) = mpsc::channel::<Vec<u8>>(32);
    let leitor_handle = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 4096];
        loop {
            match pty_leitor.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx_bytes.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut analisador = AnalisadorSaidaLogin::novo(entrada.credenciais.login_padroes.as_ref());
    let dominios: Vec<DominioLogin> = entrada.credenciais.login_dominios.clone();
    let retornos: Vec<DominioLogin> = entrada.credenciais.login_retornos.clone();
    let vencimento = tokio::time::Instant::from_std(Instant::now() + prazo);
    let mut host_atual: Option<String> = None;
    let mut anunciou_aguardando = false;
    let mut tentativas_enviadas: u32 = 0;
    let mut motivo_recusa_antecipada: Option<(&'static str, Option<String>)> = None;
    let mut cancelado = false;
    let mut saiu_com_sucesso = false;

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(vencimento) => {
                motivo_recusa_antecipada = Some(("prazo", host_atual.clone()));
                break;
            }
            _ = &mut rx_cancelar => {
                cancelado = true;
                break;
            }
            Some(cod) = rx_codigo.recv() => {
                tentativas_enviadas = tentativas_enviadas.saturating_add(1);
                if let Some(ref mut w) = pty_escritor {
                    let mut linha = Vec::with_capacity(cod.expor().len() + 1);
                    linha.extend_from_slice(cod.expor().as_bytes());
                    // CR (\r) submete tanto prompts em modo raw (ex.: clack/OpenCode V2)
                    // quanto em modo canônico (ICRNL converte \r -> \n).
                    linha.push(b'\r');
                    let _ = w.write_all(&linha);
                    let _ = w.flush();
                    segredos::apagar_bytes(linha);
                }
                drop(cod);
                emitir_ev_login(
                    &m,
                    &login,
                    &perfil,
                    "verificando",
                    Some(forma),
                    Some(false),
                    host_atual.as_deref(),
                    Some(tentativas_enviadas),
                    None,
                );
            }
            maybe_bytes = rx_bytes.recv() => {
                let Some(bytes) = maybe_bytes else {
                    break;
                };
                let sinais = analisador.alimentar(&bytes);
                for sinal in sinais {
                    match sinal {
                        SinalLogin::Endereco(url_crua) => {
                            match url_login::validar_url_login(&url_crua, &dominios, &retornos) {
                                Ok(val) => {
                                    m.mascara.registrar(&val.url);
                                    host_atual = Some(val.host.clone());
                                    let deve_anunciar = {
                                        let mut g = m.logins.est.lock().unwrap_or_else(|e| e.into_inner());
                                        if let Some(a) = g.ativo.as_mut().filter(|a| a.login == login) {
                                            a.endereco = Some(SegredoMemoria::novo(val.url));
                                            a.estado = "aguardando_pessoa".into();
                                            a.pede_codigo = forma == FormaLogin::LinkCodigoColado;
                                            match forma {
                                                FormaLogin::LinkCodigoColado => true,
                                                FormaLogin::CodigoDispositivo => a.codigo_dispositivo.is_some(),
                                                FormaLogin::TerminalDaPessoa => true,
                                            }
                                        } else {
                                            false
                                        }
                                    };
                                    if deve_anunciar && !anunciou_aguardando {
                                        anunciou_aguardando = true;
                                        emitir_ev_login(
                                            &m,
                                            &login,
                                            &perfil,
                                            "aguardando_pessoa",
                                            Some(forma),
                                            Some(forma == FormaLogin::LinkCodigoColado),
                                            host_atual.as_deref(),
                                            None,
                                            None,
                                        );
                                    }
                                }
                                Err(err) => {
                                    motivo_recusa_antecipada = Some(("endereco_fora_da_lista", err.host));
                                    break;
                                }
                            }
                        }
                        SinalLogin::CodigoDispositivo(cod_disp) => {
                            m.mascara.registrar(&cod_disp);
                            let deve_anunciar = {
                                let mut g = m.logins.est.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(a) = g.ativo.as_mut().filter(|a| a.login == login) {
                                    a.codigo_dispositivo = Some(SegredoMemoria::novo(cod_disp));
                                    if a.endereco.is_some() {
                                        a.estado = "aguardando_pessoa".into();
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            };
                            if deve_anunciar && !anunciou_aguardando {
                                anunciou_aguardando = true;
                                emitir_ev_login(
                                    &m,
                                    &login,
                                    &perfil,
                                    "aguardando_pessoa",
                                    Some(forma),
                                    Some(false),
                                    host_atual.as_deref(),
                                    None,
                                    None,
                                );
                            }
                        }
                        SinalLogin::PedeCodigo => {
                            let voltar = {
                                let mut g = m.logins.est.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(a) = g.ativo.as_mut().filter(|a| a.login == login) {
                                    if a.tentativas >= u32::from(contrato::MAX_TENTATIVAS_CODIGO_LOGIN) {
                                        motivo_recusa_antecipada = Some(("tentativas_esgotadas", host_atual.clone()));
                                        false
                                    } else {
                                        a.pede_codigo = true;
                                        a.estado = "aguardando_pessoa".into();
                                        a.endereco.is_some()
                                    }
                                } else {
                                    false
                                }
                            };
                            if motivo_recusa_antecipada.is_some() {
                                break;
                            }
                            if voltar {
                                anunciou_aguardando = true;
                                emitir_ev_login(
                                    &m,
                                    &login,
                                    &perfil,
                                    "aguardando_pessoa",
                                    Some(forma),
                                    Some(true),
                                    host_atual.as_deref(),
                                    (tentativas_enviadas > 0).then_some(tentativas_enviadas),
                                    None,
                                );
                            }
                        }
                        SinalLogin::CodigoRecusado => {
                            if tentativas_enviadas >= u32::from(contrato::MAX_TENTATIVAS_CODIGO_LOGIN) {
                                motivo_recusa_antecipada = Some(("tentativas_esgotadas", host_atual.clone()));
                                break;
                            }
                        }
                        SinalLogin::PerguntaInesperada => {
                            motivo_recusa_antecipada = Some(("forma_desconhecida", host_atual.clone()));
                            break;
                        }
                    }
                }
                if motivo_recusa_antecipada.is_some() {
                    break;
                }
            }
            st = filho.wait() => {
                saiu_com_sucesso = st.is_ok_and(|s| s.success());
                break;
            }
        }
    }

    // Encerra a árvore inteira da CLI, fecha o PTY e colhe o filho (0 órfãos, 0 zumbis, 0 fds vazados).
    drop(pty_escritor);
    if pid > 0 {
        processo::matar_arvore(pid);
    }
    if let Ok(Some(st)) = filho.try_wait() {
        if motivo_recusa_antecipada.is_none() && !cancelado {
            saiu_com_sucesso = st.success();
        }
    } else if let Ok(st) = filho.wait().await
        && motivo_recusa_antecipada.is_none()
        && !cancelado
    {
        saiu_com_sucesso = st.success();
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), leitor_handle).await;
    processo::limpar_pastas_da_sessao(&pasta_sessao);
    processo::limpar_pastas_da_sessao(&pasta_tmp);

    if cancelado {
        m.logins.registrar_terminado(&login);
        let _ = fim_tx.send(true);
        return;
    }

    if let Some((motivo, host)) = motivo_recusa_antecipada {
        emitir_ev_login(
            &m,
            &login,
            &perfil,
            "terminou_erro",
            Some(forma),
            None,
            host.as_deref(),
            (tentativas_enviadas > 0).then_some(tentativas_enviadas),
            Some(motivo),
        );
        m.logins.registrar_terminado(&login);
        let _ = fim_tx.send(true);
        return;
    }

    if !saiu_com_sucesso {
        let motivo = if tentativas_enviadas >= u32::from(contrato::MAX_TENTATIVAS_CODIGO_LOGIN) {
            "tentativas_esgotadas"
        } else if tentativas_enviadas > 0 {
            "codigo_recusado"
        } else {
            "cli_saiu_com_erro"
        };
        emitir_ev_login(
            &m,
            &login,
            &perfil,
            "terminou_erro",
            Some(forma),
            None,
            host_atual.as_deref(),
            (tentativas_enviadas > 0).then_some(tentativas_enviadas),
            Some(motivo),
        );
        m.logins.registrar_terminado(&login);
        let _ = fim_tx.send(true);
        return;
    }

    // CLI terminou com sucesso: entra em `conferindo`, roda `perfil.conferir` + prova de isolamento.
    {
        let mut g = m.logins.est.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(a) = g.ativo.as_mut().filter(|a| a.login == login) {
            a.estado = "conferindo".into();
            a.pede_codigo = false;
        }
    }
    emitir_ev_login(
        &m,
        &login,
        &perfil,
        "conferindo",
        Some(forma),
        None,
        host_atual.as_deref(),
        (tentativas_enviadas > 0).then_some(tentativas_enviadas),
        None,
    );

    match conferir_perfil_completo(&m, &perfil, &perfil_meta, &entrada, false, true).await {
        Ok(res) if res.autenticado == Some(true) && res.isolamento == Some("ok") => {
            emitir_ev_login(
                &m,
                &login,
                &perfil,
                "terminou_ok",
                Some(forma),
                None,
                host_atual.as_deref(),
                (tentativas_enviadas > 0).then_some(tentativas_enviadas),
                None,
            );
        }
        Ok(res) if res.isolamento == Some("reprovado") => {
            let _ = m.executar_logout_perfil(&entrada, &perfil).await;
            let _ = m.segredos.remover_perfil(&perfil);
            emitir_ev_login(
                &m,
                &login,
                &perfil,
                "terminou_erro",
                Some(forma),
                None,
                host_atual.as_deref(),
                (tentativas_enviadas > 0).then_some(tentativas_enviadas),
                Some("isolamento_reprovado"),
            );
        }
        _ => {
            emitir_ev_login(
                &m,
                &login,
                &perfil,
                "terminou_erro",
                Some(forma),
                None,
                host_atual.as_deref(),
                (tentativas_enviadas > 0).then_some(tentativas_enviadas),
                Some("conferencia_negativa"),
            );
        }
    }

    m.logins.registrar_terminado(&login);
    let _ = fim_tx.send(true);
}

fn ler_email_config_claude(pasta_cfg: &Path) -> Option<String> {
    for rel in [".claude.json", ".claude/.claude.json"] {
        let arq = pasta_cfg.join(rel);
        let Ok(raw) = std::fs::read_to_string(arq) else {
            continue;
        };
        if raw.len() > 128 * 1024 {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(email) = v
            .get("oauthAccount")
            .and_then(|o| o.get("emailAddress"))
            .and_then(Value::as_str)
            .map(str::trim)
        else {
            continue;
        };
        if !email.is_empty()
            && email.len() <= 120
            && email.contains('@')
            && !email.chars().any(char::is_control)
        {
            return Some(email.to_owned());
        }
    }
    None
}

fn ler_email_token_antigravity(pasta_cfg: &Path) -> Option<String> {
    let arq = pasta_cfg.join(".gemini/antigravity-cli/antigravity-oauth-token");
    let raw = std::fs::read_to_string(arq).ok()?;
    if raw.len() > 64 * 1024 {
        return None;
    }
    let v: Value = serde_json::from_str(&raw).ok()?;
    let email = v
        .get("id_token_email")
        .or_else(|| v.get("email"))?
        .as_str()?
        .trim();
    if email.is_empty()
        || email.len() > 120
        || !email.contains('@')
        || email.chars().any(char::is_control)
    {
        return None;
    }
    Some(email.to_owned())
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn tc10_13_analisador_pty_entrada_aleatoria_e_teto_64k() {
        let mut a = AnalisadorSaidaLogin::novo(None);
        // Linha acima do teto de 64 KiB sem quebra não cresce sem limite nem entra em pânico.
        let gigante = vec![b'A'; 128 * 1024];
        let _ = a.alimentar(&gigante);
        assert!(a.buf.len() <= TETO_BUFFER_LINHA_BYTES);

        // 1000 blocos pseudo-aleatórios com escapes ANSI e UTF-8 inválido.
        let mut s: u64 = 0x1234_5678_9ABC_DEF0;
        for _ in 0..1000 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = ((s >> 32) % 200) as usize;
            let mut bloco = Vec::with_capacity(n);
            for _ in 0..n {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                bloco.push((s >> 40) as u8);
            }
            let _ = a.alimentar(&bloco);
        }
    }

    #[test]
    fn codigo_colado_rejeita_quebra_de_linha_e_controle() {
        assert!(validar_codigo_colado("abc-123_XYZ").is_ok());
        assert!(validar_codigo_colado("").is_err());
        assert!(validar_codigo_colado("abc\ndef").is_err());
        assert!(validar_codigo_colado("abc\rdef").is_err());
        assert!(validar_codigo_colado("\x1b[31mabc").is_err());
        assert!(validar_codigo_colado("abc\u{202E}def").is_err());
        assert!(validar_codigo_colado(&"x".repeat(2049)).is_err());
    }

    #[test]
    fn segredo_memoria_nao_vaza_em_debug() {
        let s = SegredoMemoria::novo("codigo-super-secreto".into());
        let dbg = format!("{s:?}");
        assert_eq!(dbg, "[REDACTED]");
        assert!(!dbg.contains("super-secreto"));
    }

    #[test]
    fn lista_integracoes_json_opencode_v2_vazio_env_e_oauth() {
        let t = crate::agentes::Tabela::embutida();
        let v2 = t.entrada("opencode", "2.5.1").expect("opencode v2");
        let cmd = v2.credenciais.estado.as_ref().expect("estado");

        // Perfil vazio: [] -> não autenticado (aprova prova_isolamento).
        let vazio = interpretar_lista_integracoes_json(&json!([]), cmd).expect("vazio");
        assert_eq!(vazio.autenticado, Some(false));
        assert_eq!(vazio.falta_login, Some(true));
        assert!(vazio.rotulo_cru.is_none());

        // Só chave de ambiente (google/env): não satisfaz google-ai-plan/credential.
        let so_env = interpretar_lista_integracoes_json(
            &json!([{
                "id": "google",
                "name": "Gemini API key",
                "connections": [{"type": "env", "name": "GEMINI_API_KEY"}]
            }]),
            cmd,
        )
        .expect("so_env");
        assert_eq!(so_env.autenticado, Some(false));
        assert_eq!(so_env.falta_login, Some(true));

        // Login Google AI Ultra ativo em opencode.db.
        let oauth = interpretar_lista_integracoes_json(
            &json!([{
                "id": "google-ai-plan",
                "name": "Google AI Ultra plan",
                "connections": [{
                    "type": "credential",
                    "id": "conn-123",
                    "label": "fundador@exemplo.com",
                    "method": "oauth"
                }]
            }]),
            cmd,
        )
        .expect("oauth");
        assert_eq!(oauth.autenticado, Some(true));
        assert_eq!(oauth.falta_login, None);
        assert_eq!(oauth.rotulo_cru.as_deref(), Some("fundador@exemplo.com"));
        assert_eq!(oauth.plano.as_deref(), Some("Google AI Ultra plan"));

        // Raiz não-array devolve None (fail-closed).
        assert!(interpretar_lista_integracoes_json(&json!({"erro": 1}), cmd).is_none());
    }

    #[test]
    fn analisador_pty_reconhece_saida_real_opencode_v2_google_ai_plan() {
        let t = crate::agentes::Tabela::embutida();
        let v2 = t.entrada("opencode", "2.5.1").expect("opencode v2");
        let mut a = AnalisadorSaidaLogin::novo(v2.credenciais.login_padroes.as_ref());
        let amostra = concat!(
            "\x1b[36m┌\x1b[0m  Connect an integration\r\n",
            "◇  Authorization started\r\n",
            "●  Complete Google sign-in in your browser.\r\n",
            "●  https://accounts.google.com/o/oauth2/v2/auth?client_id=680186431664-n77kagmc2shlutibutg718vdv027dpl1.apps.googleusercontent.com&redirect_uri=http%3A%2F%2F127.0.0.1%3A40685%2Foauth2callback&response_type=code&scope=openid+email+profile+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgenerative-language.peruserquota&access_type=offline&code_challenge=abc&code_challenge_method=S256&state=xyz&nonce=123\r\n",
            "◇  Waiting for authorization...\r\n",
            "◆  If the browser can't reach this machine, paste the URL it was redirected to\r\n"
        );
        let sinais = a.alimentar(amostra.as_bytes());
        let url = sinais
            .iter()
            .find_map(|s| match s {
                SinalLogin::Endereco(u) => Some(u.as_str()),
                _ => None,
            })
            .expect("URL do Google capturada");
        let validada = url_login::validar_url_login(
            url,
            &v2.credenciais.login_dominios,
            &v2.credenciais.login_retornos,
        )
        .expect("URL do Google OAuth com callback 127.0.0.1 deve passar C10-14");
        assert_eq!(validada.host, "accounts.google.com");
        assert!(sinais.contains(&SinalLogin::PedeCodigo));
        assert!(!sinais.contains(&SinalLogin::PerguntaInesperada));

        // Recusa de URL de outro sign-in:
        let sinais_err = a.alimentar(b"This URL belongs to a different sign-in\r\n");
        assert!(sinais_err.contains(&SinalLogin::CodigoRecusado));
    }

    #[test]
    fn analisador_pty_reconhece_saida_real_claude_auth_login() {
        let t = crate::agentes::Tabela::embutida();
        let cl = t.entrada("claude", "0.119.2").expect("claude 0.119.2");
        assert_eq!(
            cl.credenciais.login_imprime_credencial,
            Some(false),
            "C10-25.5: claude precisa declarar login_imprime_credencial = false"
        );
        let mut a = AnalisadorSaidaLogin::novo(cl.credenciais.login_padroes.as_ref());
        // Saída real capturada em PTY de `claude auth login` (2.1.357), incluindo OSC-8 e prompt sem `\n`.
        let amostra = concat!(
            "Opening browser to sign in…\r\n",
            "If the browser didn't open, visit:\r\n",
            "\x1b]8;;https://claude.ai/oauth/authorize?code_challenge=abc123\x07\x1b[94mhttps://claude.ai/oauth/authorize?code_challenge=abc123\x1b[39m\x1b]8;;\x07\r\n",
            "Paste code here if prompted > "
        );
        let sinais = a.alimentar(amostra.as_bytes());
        let url = sinais
            .iter()
            .find_map(|s| match s {
                SinalLogin::Endereco(u) => Some(u.as_str()),
                _ => None,
            })
            .expect("URL do Claude OAuth capturada");
        let validada = url_login::validar_url_login(
            url,
            &cl.credenciais.login_dominios,
            &cl.credenciais.login_retornos,
        )
        .expect("URL do Claude OAuth deve passar C10-14");
        assert_eq!(validada.host, "claude.ai");
        assert!(
            sinais.contains(&SinalLogin::PedeCodigo),
            "Prompt `Paste code here if prompted > ` deve disparar PedeCodigo: {sinais:?}"
        );
        assert!(!sinais.contains(&SinalLogin::PerguntaInesperada));
    }

    #[test]
    fn extrai_id_token_email_antigravity_sem_ler_tokens() {
        let base = std::env::temp_dir().join(format!(
            "corppane-agy-email-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        let cfg = base.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&cfg).expect("mkdir");
        std::fs::write(
            cfg.join("antigravity-oauth-token"),
            r#"{"token":{"access_token":"ya29.segredo","refresh_token":"1//segredo"},"id_token_email":"Leo.Dev@Exemplo.com"}"#,
        )
        .expect("write");
        assert_eq!(
            ler_email_token_antigravity(&base).as_deref(),
            Some("Leo.Dev@Exemplo.com")
        );
        // Fallback para campo `email` quando `id_token_email` não está presente.
        std::fs::write(
            cfg.join("antigravity-oauth-token"),
            r#"{"token":{"access_token":"ya29.segredo"},"email":"fallback@exemplo.com"}"#,
        )
        .expect("write fallback");
        assert_eq!(
            ler_email_token_antigravity(&base).as_deref(),
            Some("fallback@exemplo.com")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resposta_do_ping_inclui_rotulo_e_impressao_sem_url_nem_opcoes() {
        let out = resposta_do_ping(ResultadoConferencia {
            autenticado: Some(false),
            falta_login: Some(false),
            verificacao_pendente: Some(true),
            host_verificacao: Some("accounts.google.com".into()),
            url_verificacao_volatil: Some(UrlVolatil::nova(
                "https://accounts.google.com/v?plt=SEGREDO".into(),
            )),
            rotulo_cru: Some("ultra4@exemplo.com".into()),
            impressao: Some("a".repeat(64)),
            opcoes: Some(json!({"modelos": ["gemini"]})),
            motivo: Some("validation_required".into()),
            ..Default::default()
        });
        assert_eq!(out["ping"], true);
        assert_eq!(out["verificacao_pendente"], true);
        assert_eq!(out["rotulo"], "ultra4@exemplo.com");
        assert_eq!(out["impressao"], "a".repeat(64));
        assert!(out.get("url_verificacao").is_none());
        assert!(out.get("opcoes").is_none());
    }

    #[test]
    fn extrai_oauth_email_claude_sem_ler_tokens() {
        let base = std::env::temp_dir().join(format!(
            "corppane-claude-email-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        std::fs::create_dir_all(&base).expect("mkdir");
        std::fs::write(
            base.join(".claude.json"),
            r#"{"oauthAccount":{"emailAddress":"Leo.Claude@Exemplo.com","accountUuid":"abc"}}"#,
        )
        .expect("write");
        assert_eq!(
            ler_email_config_claude(&base).as_deref(),
            Some("Leo.Claude@Exemplo.com")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prazos_conferencia_acp_respeita_teto_e_sobra_para_sessao() {
        let (init_padrao, total_padrao) =
            prazos_conferencia_acp(Duration::from_secs(PRAZO_CONFERIR_ACP_PADRAO_S));
        assert_eq!(total_padrao, Duration::from_secs(55));
        assert_eq!(init_padrao, Duration::from_secs(40));
        assert!(
            total_padrao - init_padrao >= Duration::from_secs(15),
            "precisa sobrar folga suficiente para session/new"
        );

        let (init_25, total_25) = prazos_conferencia_acp(Duration::from_secs(25));
        assert_eq!(total_25, Duration::from_secs(25));
        assert_eq!(init_25, Duration::from_secs(20));

        let (init_curto, total_curto) = prazos_conferencia_acp(Duration::from_secs(1));
        assert_eq!(total_curto, Duration::from_secs(1));
        assert_eq!(init_curto, Duration::from_millis(800));
    }
}
