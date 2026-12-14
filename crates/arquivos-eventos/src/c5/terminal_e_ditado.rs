#![forbid(unsafe_code)]
//! Domínio puro de Terminal Persistente (`C5-25..C5-29`) e Motor Local de Ditado & Glossário
//! (`C5-35..C5-38`, `DIT-04..08`, `CM-28`, `CM-33`) do `CADERNO-5` v1.2.
//!
//! - **Terminal PTY (`C5-25..C5-29`):** controle de acesso fechado (`so_apps`, `servico`,
//!   `somente_leitura`, `arquivada`, não-dono inclusive admin, `S-22` inclusive admin em nó alheio,
//!   2FA quando ativo, política `terminal_habilitado = false`), validação de `cols`/`rows`, `cwd`,
//!   entrada/WS `<= 64 KiB` e `Origin` exato; [`RingBufferTerminal`] `O(1)` limitado a `512 KiB` E
//!   `5.000` linhas lógicas com evento `Truncado { seq_inicio }`; tetos `8`/pessoa, `16`/área,
//!   `32`/nó, taxa `600 req/min` LRU `O(1)` fail-closed, ociosidade `30 min` / teto `12 h`,
//!   máquina de estados `SIGHUP (2 s) -> SIGTERM (3 s) -> SIGKILL + waitpid` / `Job Object`,
//!   construtor `env` por lista branca (`EP10-12`, somente perfil **pessoal** pronto, nunca time
//!   nem segredos) e auditoria sem teclas/saída bruta.
//! - **Ditado & Glossário (`C5-35..C5-38`):** seleção `auto | local | externo` com guarda SSRF
//!   `R12`, validação dupla MIME + magic bytes (`415`), limites `500 ms..=600_000 ms` / `<= 15 MiB`
//!   / `3` concorrentes por titular / anti-IDOR `403`, descarte imediato do temporário, motor local
//!   (`aquecer` cooldown `30 s`, ocioso `10 min`, `1` ativo + fila `4` / `60 s`, segmentação `60 s`
//!   com overlap `1 s`, spec sandbox `MemoryMax <= 2 GiB`, `CPUQuota <= 200%`, `IPAddressDeny=any`,
//!   timeout `90 s`), glossário 3 escopos (`global`/`area`/`pessoa`, teto `100`/escopo, união
//!   `pessoa -> area -> global` e substituição pós-transcrição Unicode segura) e fronteira
//!   `CM-28`/`CM-33.2` + `PUT /api/v1/config/ditado` com teste prévio da chave.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, EscopoAcessoConta, EscopoAparelho, PapelArea, RegrasCaminhoAditivas,
    TipoOperacaoC5, classificar_caminho_com_aditivas, contem_parametro_proibido_query,
    normalizar_caminho_absoluto_posix, validar_autorizacao_c5,
    validar_caminho_opcional_decodificado,
};
use crate::c5::versoes::ClassificacaoCaminho;
use crate::c5::{
    DecisaoTaxaLru, ErroC5, LimitadorTaxaLru, TipoAtor, TipoSinalTexto, contem_controle_ou_m73,
    gerar_token_csprng_hex, igualdade_tempo_constante, tipos_sinais_texto, validar_id_area,
    validar_url_https_r12,
};

// =========================================================================
// Constantes normativas — Terminal Persistente (C5-25..C5-29)
// =========================================================================

pub const TERMINAL_COLS_MIN: u16 = 20;
pub const TERMINAL_COLS_MAX: u16 = 500;
pub const TERMINAL_ROWS_MIN: u16 = 5;
pub const TERMINAL_ROWS_MAX: u16 = 200;
pub const TERMINAL_ENTRADA_MAX_BYTES: usize = 65_536; // 64 KiB
pub const TERMINAL_RING_MAX_BYTES: usize = 524_288; // 512 KiB
pub const TERMINAL_RING_MAX_LINHAS: usize = 5_000;
pub const TERMINAL_MAX_SESSOES_PESSOA: usize = 8;
pub const TERMINAL_MAX_SESSOES_AREA: usize = 16;
pub const TERMINAL_MAX_SESSOES_NO: usize = 32;
pub const TERMINAL_TAXA_ENTRADA_POR_MIN: usize = 600;
pub const TERMINAL_JANELA_TAXA_S: i64 = 60;
pub const TERMINAL_OCIOSIDADE_SEM_CLIENTE_S: i64 = 30 * 60; // 30 min
pub const TERMINAL_VIDA_MAXIMA_S: i64 = 12 * 3_600; // 12 h
pub const TERMINAL_KEEPALIVE_SSE_S: u64 = 20;
pub const TERMINAL_PING_WS_MAX_S: u64 = 30;
pub const TERMINAL_REVOGACAO_SLA_MS: u64 = 2_000;
pub const TERMINAL_SIGHUP_ESPERA_MS: u64 = 2_000;
pub const TERMINAL_SIGTERM_ESPERA_MS: u64 = 3_000;
pub const TERMINAL_OOM_SCORE_ADJ_PADRAO: i16 = 300;
pub const BYTES_ENTROPIA_SESSAO_TERM: usize = 16; // 128 bits

pub const VARIAVEIS_ENV_TERMINAL_BASE: [&str; 12] = [
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "COLORTERM",
    "LANG",
    "LC_ALL",
    "TZ",
    "PATH",
    "NUCLEO_AREA",
    "NUCLEO_TERMINAL",
];

// =========================================================================
// Constantes normativas — Ditado Local & Glossário (C5-35..C5-38)
// =========================================================================

pub const DITADO_DURACAO_MIN_MS: u64 = 500;
pub const DITADO_DURACAO_MAX_MS: u64 = 600_000; // 10 min
pub const DITADO_TAMANHO_MAX_BYTES: u64 = 15_728_640; // 15 MiB
pub const DITADO_MAX_CONCORRENTES_TITULAR: usize = 3;
pub const DITADO_AQUECER_COOLDOWN_S: i64 = 30;
pub const DITADO_OCIOSIDADE_PADRAO_MIN: u32 = 10;
pub const DITADO_OCIOSIDADE_MIN_MIN: u32 = 1;
pub const DITADO_OCIOSIDADE_MAX_MIN: u32 = 60;
pub const DITADO_LOCAL_MAX_ATIVAS: usize = 1;
pub const DITADO_LOCAL_MAX_FILA: usize = 4;
pub const DITADO_LOCAL_ESPERA_MAX_S: i64 = 60;
pub const DITADO_LOCAL_TIMEOUT_S: u64 = 90;
pub const DITADO_LOCAL_MEMORY_MAX_BYTES: u64 = 2_147_483_648; // 2 GiB
pub const DITADO_LOCAL_CPU_QUOTA_PCT: u16 = 200;
pub const DITADO_LOCAL_NICE: i32 = 10;
pub const DITADO_LOCAL_SOQUETE_MODO: u32 = 0o660;
pub const DITADO_SEGMENTO_MAX_MS: u64 = 60_000;
pub const DITADO_SEGMENTO_OVERLAP_MS: u64 = 1_000;
pub const DITADO_IDIOMA_PADRAO: &str = "pt-BR";

pub const GLOSSARIO_MAX_TERMOS_ESCOPO: usize = 100;
pub const GLOSSARIO_TERMO_MIN_CHARS: usize = 1;
pub const GLOSSARIO_TERMO_MAX_CHARS: usize = 80;
pub const GLOSSARIO_MAX_VARIACOES: usize = 10;

// =========================================================================
// 1. Terminal Persistente — Acesso fechado, dimensões, cwd e WS (C5-25..29)
// =========================================================================

/// Política local do nó para o subsistema de terminal persistente (`C5-25`, `C5-27`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliticaTerminalNo {
    pub terminal_habilitado: bool,
    #[serde(default)]
    pub pastas_permitidas: Vec<String>,
    pub max_por_pessoa: usize,
    pub max_por_area: usize,
    pub max_por_no: usize,
    pub ociosidade_s: i64,
    pub vida_maxima_s: i64,
}

impl Default for PoliticaTerminalNo {
    fn default() -> Self {
        Self {
            // C5-01.3: desligado por padrão até opt-in explícito.
            terminal_habilitado: false,
            pastas_permitidas: Vec::new(),
            max_por_pessoa: TERMINAL_MAX_SESSOES_PESSOA,
            max_por_area: TERMINAL_MAX_SESSOES_AREA,
            max_por_no: TERMINAL_MAX_SESSOES_NO,
            ociosidade_s: TERMINAL_OCIOSIDADE_SEM_CLIENTE_S,
            vida_maxima_s: TERMINAL_VIDA_MAXIMA_S,
        }
    }
}

/// Tipo de ação solicitada sobre o terminal PTY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoTerminal {
    ListarSessoes,
    AbrirSessao,
    ConectarFluxo,
    EnviarEntrada,
    Redimensionar,
    FecharSessao,
}

impl AcaoTerminal {
    pub const fn eh_mutacao(self) -> bool {
        matches!(
            self,
            Self::AbrirSessao | Self::EnviarEntrada | Self::Redimensionar | Self::FecharSessao
        )
    }
}

/// Contexto completo de controle de acesso fechado para Terminal PTY (`C5-25.4`, `C5-29.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextoAcessoTerminal {
    pub auth: ContextoAutorizacaoC5,
    pub pessoa_atual: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dono_sessao: Option<String>,
    pub terminal_habilitado: bool,
    pub dois_fatores_habilitado_instalacao: bool,
    pub dois_fatores_ativo_conta: bool,
}

/// Valida o controle de acesso fechado do Terminal PTY (`C5-25.4`, `C5-29.3`, `C5-46`):
/// recusa com `403` `so_apps`, `tipo_ator == servico`, `escopo_aparelho == leitura` em mutações,
/// `terminal_habilitado == false`, área `somente_leitura` ou `arquivada`, nó fora de `S-22`
/// (inclusive administrador), 2FA inativo quando exigido e sessão PTY de outra pessoa (inclusive
/// para administrador).
pub fn validar_acesso_terminal(
    ctx: &ContextoAcessoTerminal,
    area_id: &str,
    acao: AcaoTerminal,
) -> Result<(), ErroC5> {
    // Passos 1..5 da ordem fechada ANTES de qualquer lookup de área/sessão/política.
    if ctx.auth.parametro_proibido_na_query {
        return Err(ErroC5::nao_autenticado(
            "acesso.parametro_proibido",
            "Credenciais não são permitidas na query string (CM-18).",
        ));
    }
    if ctx.auth.cookie_legado_ou_auxiliar || !ctx.auth.autenticado {
        return Err(ErroC5::nao_autenticado(
            "acesso.nao_autenticado",
            "Autenticação válida obrigatória para operar o terminal.",
        ));
    }
    if ctx.auth.origem_nativa_com_cookie || (acao.eh_mutacao() && !ctx.auth.origem_valida) {
        return Err(ErroC5::proibido(
            "acesso.origem_negada",
            "Origem da requisição não permitida para o terminal.",
        ));
    }
    // PS-A5: rotas autenticadas por cookie web (incluindo SSE `ConectarFluxo`) exigem
    // `Sec-Fetch-Site: same-origin | none`.
    if ctx.auth.autenticado_por_cookie && !ctx.auth.fetch_site.permitido_ps_a5() {
        return Err(ErroC5::proibido(
            "acesso.fetch_metadata_negado",
            "Acesso ao terminal autenticado por cookie exige Sec-Fetch-Site same-origin ou none (PS-A5).",
        ));
    }
    if ctx.auth.tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5::proibido(
            "acesso.requer_pessoa",
            "Terminal PTY é proibido para atores de serviço.",
        ));
    }
    if ctx.auth.escopo_acesso == EscopoAcessoConta::SoApps {
        return Err(ErroC5::proibido(
            "acesso.somente_apps",
            "Contas so_apps não têm acesso ao terminal PTY.",
        ));
    }
    if acao.eh_mutacao() && ctx.auth.escopo_aparelho == EscopoAparelho::Leitura {
        return Err(ErroC5::proibido(
            "acesso.aparelho_somente_leitura",
            "Aparelho em escopo leitura não pode abrir ou operar terminal PTY.",
        ));
    }
    if !ctx.terminal_habilitado {
        return Err(ErroC5::proibido(
            "terminal.desabilitado_politica",
            "Terminal persistente está desabilitado na política local deste nó.",
        ));
    }

    // Área e S-22: terminal nunca é permitido em área somente_leitura ou arquivada (mesmo GET).
    validar_id_area(area_id)?;
    let Some(papel_area) = ctx.auth.papel_area else {
        return Err(ErroC5::proibido(
            "area.sem_acesso",
            "Sem acesso autorizado à área informada.",
        ));
    };
    if ctx.auth.area_arquivada {
        return Err(ErroC5::proibido(
            "area.arquivada",
            "Terminal PTY não pode ser usado em área arquivada.",
        ));
    }
    if !papel_area.permite_escrita() {
        return Err(ErroC5::proibido(
            "area.somente_leitura",
            "Papel somente_leitura na área não tem acesso ao terminal PTY.",
        ));
    }
    if !ctx.auth.autorizado_no_s22 {
        return Err(ErroC5::proibido(
            "no.nao_autorizado",
            "Pessoa fora de dono/autorizados do nó não pode acessar terminal PTY (S-22).",
        ));
    }

    // 2FA obrigatório quando habilitado na instalação (`PS-N3`, `C5-29.3`).
    if ctx.dois_fatores_habilitado_instalacao && !ctx.dois_fatores_ativo_conta {
        return Err(ErroC5::proibido(
            "terminal.requer_2fa",
            "A instalação exige 2FA ativo na conta para abrir ou operar terminal PTY (PS-N3).",
        ));
    }

    // Sessão PTY é estritamente pessoal: ninguém (nem administrador) acessa sessão alheia.
    if let Some(dono) = ctx.dono_sessao.as_deref()
        && !igualdade_tempo_constante(dono.as_bytes(), ctx.pessoa_atual.as_bytes())
    {
        return Err(ErroC5::proibido(
            "terminal.sessao_alheia",
            "Apenas o próprio titular pode acessar ou controlar esta sessão de terminal.",
        ));
    }

    Ok(())
}

/// Valida dimensões do terminal (`cols 20..=500`, `rows 5..=200`, `C5-26.1`).
pub fn validar_dimensoes_terminal(cols: u16, rows: u16) -> Result<(u16, u16), ErroC5> {
    if !(TERMINAL_COLS_MIN..=TERMINAL_COLS_MAX).contains(&cols)
        || !(TERMINAL_ROWS_MIN..=TERMINAL_ROWS_MAX).contains(&rows)
    {
        return Err(ErroC5::invalido(
            "terminal.dimensoes_invalidas",
            "Dimensões do terminal devem respeitar cols 20..=500 e rows 5..=200.",
        ));
    }
    Ok((cols, rows))
}

/// Valida tamanho de payload de entrada ou quadro WebSocket do terminal (`<= 64 KiB`, `C5-26`).
pub fn validar_tamanho_entrada_terminal(bytes: &[u8]) -> Result<(), ErroC5> {
    if bytes.len() > TERMINAL_ENTRADA_MAX_BYTES {
        return Err(ErroC5::grande_demais(
            "terminal.entrada_grande_demais",
            "Entrada ou quadro de terminal excede o limite de 64 KiB.",
        ));
    }
    Ok(())
}

/// Valida o `cwd` relativo do terminal dentro da raiz da área e `pastas_permitidas` do nó (`C5-25.2`).
pub fn validar_cwd_terminal(
    pasta_rel_bruta: Option<&str>,
    raiz_area: &str,
    pastas_permitidas_no: &[String],
    aditivas: &RegrasCaminhoAditivas,
) -> Result<String, ErroC5> {
    let pasta_norm = match pasta_rel_bruta.map(str::trim).filter(|s| !s.is_empty()) {
        None => String::new(),
        Some(bruta) => {
            let comps = validar_caminho_opcional_decodificado(bruta)?.unwrap_or_default();
            let norm = comps.join("/");
            let class = classificar_caminho_com_aditivas(&norm, aditivas)?;
            if matches!(
                class,
                ClassificacaoCaminho::OcultoGit | ClassificacaoCaminho::Trancado
            ) {
                return Err(ErroC5::proibido(
                    "terminal.cwd_proibido",
                    "Diretório inicial do terminal aponta para caminho oculto ou trancado.",
                ));
            }
            norm
        }
    };

    let raiz_limpa = normalizar_caminho_absoluto_posix(raiz_area).map_err(|_| {
        ErroC5::invalido(
            "terminal.raiz_invalida",
            "Raiz da área inválida para o terminal (deve ser caminho absoluto limpo sem '..').",
        )
    })?;
    if raiz_limpa == "/" {
        return Err(ErroC5::invalido(
            "terminal.raiz_invalida",
            "Raiz '/' do sistema não é permitida para o terminal.",
        ));
    }
    let caminho_abs = if pasta_norm.is_empty() {
        raiz_limpa
    } else {
        format!("{raiz_limpa}/{pasta_norm}")
    };

    if !pastas_permitidas_no.is_empty() {
        let dentro_politica = pastas_permitidas_no.iter().any(|base| {
            let Ok(b) = normalizar_caminho_absoluto_posix(base) else {
                return false;
            };
            b != "/" && (caminho_abs == b || caminho_abs.starts_with(&format!("{b}/")))
        });
        if !dentro_politica {
            return Err(ErroC5::proibido(
                "terminal.cwd_fora_politica",
                "Diretório inicial do terminal está fora de politica.pastas_permitidas do nó.",
            ));
        }
    }

    Ok(pasta_norm)
}

/// Valida upgrade WebSocket do terminal (`C5-26.2`): proíbe credencial na query (`401`),
/// exige `Origin` exatamente igual a uma entrada de `origens_permitidas` ou `Bearer` + DPoP nativo
/// sem `Origin` (`403` para `Origin: null` ou origem estranha).
pub fn validar_upgrade_ws_terminal(
    origin: Option<&str>,
    origens_permitidas: &[String],
    bearer_dpop_nativo: bool,
    query_params: &[(String, String)],
) -> Result<(), ErroC5> {
    if contem_parametro_proibido_query(query_params) {
        return Err(ErroC5::nao_autenticado(
            "acesso.credencial_na_url",
            "Credenciais ou tokens na query string do WebSocket são estritamente proibidos (CM-18).",
        ));
    }
    match origin.map(str::trim) {
        Some(orig) => {
            if orig.is_empty() || orig.eq_ignore_ascii_case("null") {
                return Err(ErroC5::proibido(
                    "terminal.origem_ws_invalida",
                    "Origin 'null' ou vazio recusado no WebSocket do terminal.",
                ));
            }
            let permitida = origens_permitidas.iter().any(|p| p.trim() == orig);
            if !permitida {
                return Err(ErroC5::proibido(
                    "terminal.origem_ws_invalida",
                    "Cabeçalho Origin fora de origens_permitidas no WebSocket do terminal.",
                ));
            }
            Ok(())
        }
        None => {
            if bearer_dpop_nativo {
                Ok(())
            } else {
                Err(ErroC5::proibido(
                    "terminal.origem_ws_obrigatoria",
                    "WebSocket sem Origin exige autenticação nativa Bearer + DPoP.",
                ))
            }
        }
    }
}

// =========================================================================
// 2. RingBufferTerminal O(1) (`512 KiB` E `5.000` linhas lógicas, C5-27.1)
// =========================================================================

/// Bloco de saída armazenado no buffer circular de uma sessão PTY (`C5-27.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocoSaidaTerminal {
    pub seq: u64,
    pub dados: Vec<u8>,
}

/// Resultado de leitura/reconexão no [`RingBufferTerminal`] (`C5-25.3`, `C5-27.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeituraRingTerminal {
    Delta {
        blocos: Vec<BlocoSaidaTerminal>,
    },
    Truncado {
        seq_inicio: u64,
        blocos: Vec<BlocoSaidaTerminal>,
    },
}

#[derive(Debug, Clone)]
struct EntradaRing {
    seq: u64,
    dados: Vec<u8>,
    quebras_lf: usize,
}

impl EntradaRing {
    fn custo_ram_bytes(&self) -> usize {
        self.dados.len().saturating_add(std::mem::size_of::<Self>())
    }
}

/// Buffer circular `O(1)` amortizado por sessão PTY, limitado simultaneamente a **`512 KiB`**
/// (incluindo sobrecarga de metadados de cada entrada, impedindo amplificação de RAM por rajadas
/// de 1 byte) e **`5.000` linhas lógicas** (o que atingir primeiro), emitindo `Truncado { seq_inicio }`
/// quando a reconexão pedir `desde_seq` já despejado (`C5-27.1`).
#[derive(Debug, Clone)]
pub struct RingBufferTerminal {
    max_bytes: usize,
    max_linhas: usize,
    blocos: VecDeque<EntradaRing>,
    total_bytes: usize,
    ram_estimada_bytes: usize,
    total_quebras_lf: usize,
    proximo_seq: u64,
    seq_despejado_ate: Option<u64>,
}

impl RingBufferTerminal {
    pub fn novo() -> Self {
        Self::com_limites(TERMINAL_RING_MAX_BYTES, TERMINAL_RING_MAX_LINHAS)
    }

    pub fn com_limites(max_bytes: usize, max_linhas: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1),
            max_linhas: max_linhas.max(1),
            blocos: VecDeque::new(),
            total_bytes: 0,
            ram_estimada_bytes: 0,
            total_quebras_lf: 0,
            proximo_seq: 1,
            seq_despejado_ate: None,
        }
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Memória estimada retida (`payload + size_of::<EntradaRing>()` por bloco), limitada a `max_bytes`.
    pub fn ram_estimada_bytes(&self) -> usize {
        self.ram_estimada_bytes
    }

    pub fn qtd_blocos(&self) -> usize {
        self.blocos.len()
    }

    /// Quantidade atual de linhas lógicas retidas (`<= max_linhas`).
    pub fn linhas_logicas(&self) -> usize {
        if self.total_bytes == 0 {
            return 0;
        }
        let termina_com_lf = self
            .blocos
            .back()
            .and_then(|b| b.dados.last())
            .is_some_and(|&b| b == b'\n');
        if termina_com_lf {
            self.total_quebras_lf
        } else {
            self.total_quebras_lf.saturating_add(1)
        }
    }

    pub fn primeiro_seq_retido(&self) -> Option<u64> {
        self.blocos.front().map(|b| b.seq)
    }

    pub fn ultimo_seq(&self) -> u64 {
        self.proximo_seq.saturating_sub(1)
    }

    /// Grava um novo bloco de saída mantendo `total_bytes <= max_bytes`, `ram_estimada_bytes <= max_bytes`
    /// (quando há múltiplos blocos) e `linhas_logicas <= max_linhas` em `O(1)` amortizado, devolvendo o `seq`.
    pub fn gravar(&mut self, dados_brutos: &[u8]) -> u64 {
        let seq = self.proximo_seq;
        self.proximo_seq = self.proximo_seq.saturating_add(1);

        if dados_brutos.is_empty() {
            return seq;
        }

        // Se o bloco sozinho excede `max_bytes` ou `max_linhas`, aparamos para reter apenas o
        // sufixo que cabe nos dois limites, registrando truncamento do prefixo descartado.
        let (fatia, cortou_bloco) =
            aparar_sufixo_para_limites(dados_brutos, self.max_bytes, self.max_linhas);
        if cortou_bloco {
            // Todo conteúdo anterior (e o prefixo deste próprio bloco) foi descartado.
            while let Some(antigo) = self.blocos.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(antigo.dados.len());
                self.ram_estimada_bytes = self
                    .ram_estimada_bytes
                    .saturating_sub(antigo.custo_ram_bytes());
                self.total_quebras_lf = self.total_quebras_lf.saturating_sub(antigo.quebras_lf);
            }
            self.seq_despejado_ate = Some(seq);
        }

        let quebras_lf = fatia.iter().filter(|&&b| b == b'\n').count();
        let entrada = EntradaRing {
            seq,
            dados: fatia.to_vec(),
            quebras_lf,
        };
        let custo_ram = entrada.custo_ram_bytes();
        self.total_bytes = self.total_bytes.saturating_add(entrada.dados.len());
        self.ram_estimada_bytes = self.ram_estimada_bytes.saturating_add(custo_ram);
        self.total_quebras_lf = self.total_quebras_lf.saturating_add(quebras_lf);
        self.blocos.push_back(entrada);

        // Despeja blocos mais antigos em O(1) por bloco até satisfazer todos os tetos (RAM real e linhas).
        while self.blocos.len() > 1
            && (self.ram_estimada_bytes > self.max_bytes
                || self.total_bytes > self.max_bytes
                || self.linhas_logicas() > self.max_linhas)
        {
            if let Some(removido) = self.blocos.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(removido.dados.len());
                self.ram_estimada_bytes = self
                    .ram_estimada_bytes
                    .saturating_sub(removido.custo_ram_bytes());
                self.total_quebras_lf = self.total_quebras_lf.saturating_sub(removido.quebras_lf);
                self.seq_despejado_ate = Some(
                    self.seq_despejado_ate
                        .map_or(removido.seq, |prev| prev.max(removido.seq)),
                );
            }
        }

        seq
    }

    /// Reconexão a partir de `desde_seq` inclusivo (`?desde_seq=`) em `O(log N + K)` via busca
    /// binária (`partition_point`): emite `Truncado { seq_inicio }` se `desde_seq` foi despejado.
    pub fn ler_desde_seq(&self, desde_seq: u64) -> LeituraRingTerminal {
        let alvo = desde_seq.max(1);
        if let Some(despejado_ate) = self.seq_despejado_ate
            && alvo <= despejado_ate
        {
            let seq_inicio = self.primeiro_seq_retido().unwrap_or(self.proximo_seq);
            let blocos = self
                .blocos
                .iter()
                .map(|b| BlocoSaidaTerminal {
                    seq: b.seq,
                    dados: b.dados.clone(),
                })
                .collect();
            return LeituraRingTerminal::Truncado { seq_inicio, blocos };
        }

        let idx = self.blocos.partition_point(|b| b.seq < alvo);
        let blocos = self
            .blocos
            .range(idx..)
            .map(|b| BlocoSaidaTerminal {
                seq: b.seq,
                dados: b.dados.clone(),
            })
            .collect();
        LeituraRingTerminal::Delta { blocos }
    }

    /// Reconexão por cabeçalho SSE `Last-Event-ID` (entrega estritamente `seq > last_event_id`).
    pub fn ler_apos_last_event_id(&self, last_event_id: u64) -> LeituraRingTerminal {
        self.ler_desde_seq(last_event_id.saturating_add(1))
    }
}

impl Default for RingBufferTerminal {
    fn default() -> Self {
        Self::novo()
    }
}

fn aparar_sufixo_para_limites(dados: &[u8], max_bytes: usize, max_linhas: usize) -> (&[u8], bool) {
    let mut cortou = false;
    let mut fatia = if dados.len() > max_bytes {
        cortou = true;
        let inicio = dados.len() - max_bytes;
        dados.get(inicio..).unwrap_or(&[])
    } else {
        dados
    };

    let termina_lf = fatia.last().is_some_and(|&b| b == b'\n');
    let max_quebras_permitidas = if termina_lf {
        max_linhas
    } else {
        max_linhas.saturating_sub(1)
    };

    let mut quebras_vistas = 0usize;
    let mut idx_corte: Option<usize> = None;
    for (idx, &b) in fatia.iter().enumerate().rev() {
        if b == b'\n' {
            quebras_vistas += 1;
            if quebras_vistas > max_quebras_permitidas {
                idx_corte = Some(idx.saturating_add(1));
                break;
            }
        }
    }
    if let Some(corte) = idx_corte {
        cortou = true;
        fatia = fatia.get(corte..).unwrap_or(&[]);
    }

    (fatia, cortou)
}

// =========================================================================
// 3. Gerenciador de sessões PTY, encerramento de árvore e env (C5-27..29)
// =========================================================================

/// Metadados seguros de auditoria de terminal (`C5-29.4`): **nunca** contém teclas nem saída bruta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroAuditoriaTerminal {
    pub sessao_term_id: String,
    pub pessoa: String,
    pub area_id: String,
    pub no_id: String,
    pub pasta_rel: String,
    pub criado_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encerrado_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duracao_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codigo_saida: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
}

/// Estado em memória de uma sessão PTY gerenciada (`C5-25..C5-29`).
#[derive(Debug, Clone)]
pub struct SessaoTerminalAtiva {
    pub sessao_term_id: String,
    pub pessoa: String,
    pub area_id: String,
    pub no_id: String,
    pub pasta_rel: String,
    pub cols: u16,
    pub rows: u16,
    pub criado_em_s: i64,
    pub ultima_atividade_em_s: i64,
    pub clientes_conectados: usize,
    pub sem_cliente_desde_s: Option<i64>,
    pub ring: RingBufferTerminal,
}

impl SessaoTerminalAtiva {
    /// Gera o registro seguro de auditoria para `terminal_sessoes` / `eventos.db` (zero teclas/saída).
    pub fn gerar_auditoria(
        &self,
        encerrado_em: Option<i64>,
        codigo_saida: Option<i32>,
        motivo: Option<String>,
    ) -> RegistroAuditoriaTerminal {
        let duracao_ms = encerrado_em.map(|fim| {
            fim.saturating_sub(self.criado_em_s)
                .max(0)
                .saturating_mul(1_000)
        });
        RegistroAuditoriaTerminal {
            sessao_term_id: self.sessao_term_id.clone(),
            pessoa: self.pessoa.clone(),
            area_id: self.area_id.clone(),
            no_id: self.no_id.clone(),
            pasta_rel: self.pasta_rel.clone(),
            criado_em: self.criado_em_s,
            encerrado_em,
            duracao_ms,
            codigo_saida,
            motivo,
        }
    }
}

/// Motivo determinístico de encerramento de sessão PTY (`C5-27.4`, `C5-26.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoEncerramentoTerminal {
    FechadoPeloUsuario,
    Ociosidade,
    LimiteVidaAbsoluta,
    Revogacao,
    AreaArquivada,
    SaidaShell,
}

impl MotivoEncerramentoTerminal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FechadoPeloUsuario => "fechado",
            Self::Ociosidade => "ociosidade",
            Self::LimiteVidaAbsoluta => "vida_maxima",
            Self::Revogacao => "revogacao",
            Self::AreaArquivada => "area_arquivada",
            Self::SaidaShell => "saida_shell",
        }
    }
}

/// Gerenciador puro de sessões PTY com tetos `8`/pessoa, `16`/área, `32`/nó, taxa `600 req/min`
/// LRU `O(1)` fail-closed, ociosidade `30 min`, teto `12 h` e revogação em lote (`C5-27`, `C5-29`).
#[derive(Debug, Clone)]
pub struct GerenciadorSessoesTerminal {
    politica: PoliticaTerminalNo,
    sessoes: BTreeMap<String, SessaoTerminalAtiva>,
    por_pessoa: HashMap<String, usize>,
    por_area: HashMap<String, usize>,
    por_no: HashMap<String, usize>,
    limitador_taxa: LimitadorTaxaLru,
}

impl GerenciadorSessoesTerminal {
    pub fn novo(politica: PoliticaTerminalNo, capacidade_lru_chaves: usize) -> Self {
        Self {
            politica,
            sessoes: BTreeMap::new(),
            por_pessoa: HashMap::new(),
            por_area: HashMap::new(),
            por_no: HashMap::new(),
            limitador_taxa: LimitadorTaxaLru::novo(
                capacidade_lru_chaves,
                TERMINAL_JANELA_TAXA_S,
                TERMINAL_TAXA_ENTRADA_POR_MIN,
            ),
        }
    }

    pub fn total_sessoes_ativas(&self) -> usize {
        self.sessoes.len()
    }

    pub fn sessao(&self, sessao_term_id: &str) -> Option<&SessaoTerminalAtiva> {
        self.sessoes.get(sessao_term_id)
    }

    pub fn sessao_mut(&mut self, sessao_term_id: &str) -> Option<&mut SessaoTerminalAtiva> {
        self.sessoes.get_mut(sessao_term_id)
    }

    /// Abre uma sessão PTY validando acesso fechado, `cwd`, dimensões e tetos `8`/`16`/`32`.
    #[allow(clippy::too_many_arguments)]
    pub fn abrir_sessao(
        &mut self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        no_id: &str,
        raiz_area: &str,
        pasta_rel_bruta: Option<&str>,
        cols: u16,
        rows: u16,
        agora_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<RegistroAuditoriaTerminal, ErroC5> {
        let mut ctx_eff = ctx.clone();
        ctx_eff.terminal_habilitado = ctx.terminal_habilitado && self.politica.terminal_habilitado;
        ctx_eff.dono_sessao = None;
        validar_acesso_terminal(&ctx_eff, area_id, AcaoTerminal::AbrirSessao)?;
        let (cols_ok, rows_ok) = validar_dimensoes_terminal(cols, rows)?;
        let pasta_rel = validar_cwd_terminal(
            pasta_rel_bruta,
            raiz_area,
            &self.politica.pastas_permitidas,
            aditivas,
        )?;
        if no_id.trim().is_empty() {
            return Err(ErroC5::invalido("terminal.no_invalido", "no_id inválido."));
        }

        let qtd_pessoa = self.por_pessoa.get(&ctx.pessoa_atual).copied().unwrap_or(0);
        if qtd_pessoa >= self.politica.max_por_pessoa {
            return Err(ErroC5::muitas_requisicoes(
                "terminal.limite_sessoes",
                format!(
                    "Teto de {} sessões de terminal por pessoa atingido.",
                    self.politica.max_por_pessoa
                ),
            )
            .com_detalhes(json!({ "escopo": "pessoa", "limite": self.politica.max_por_pessoa })));
        }
        let qtd_area = self.por_area.get(area_id).copied().unwrap_or(0);
        if qtd_area >= self.politica.max_por_area {
            return Err(ErroC5::muitas_requisicoes(
                "terminal.limite_sessoes",
                format!(
                    "Teto de {} sessões de terminal por área atingido.",
                    self.politica.max_por_area
                ),
            )
            .com_detalhes(json!({ "escopo": "area", "limite": self.politica.max_por_area })));
        }
        let qtd_no = self.por_no.get(no_id).copied().unwrap_or(0);
        if qtd_no >= self.politica.max_por_no {
            return Err(ErroC5::muitas_requisicoes(
                "terminal.limite_sessoes",
                format!(
                    "Teto de {} sessões de terminal neste nó atingido.",
                    self.politica.max_por_no
                ),
            )
            .com_detalhes(json!({ "escopo": "no", "limite": self.politica.max_por_no })));
        }

        let token = gerar_token_csprng_hex(BYTES_ENTROPIA_SESSAO_TERM)?;
        let sessao_term_id = format!("trm_{token}");
        let sessao = SessaoTerminalAtiva {
            sessao_term_id: sessao_term_id.clone(),
            pessoa: ctx.pessoa_atual.clone(),
            area_id: area_id.to_owned(),
            no_id: no_id.to_owned(),
            pasta_rel,
            cols: cols_ok,
            rows: rows_ok,
            criado_em_s: agora_s,
            ultima_atividade_em_s: agora_s,
            clientes_conectados: 0,
            sem_cliente_desde_s: Some(agora_s),
            ring: RingBufferTerminal::novo(),
        };
        let auditoria = sessao.gerar_auditoria(None, None, None);

        self.sessoes.insert(sessao_term_id, sessao);
        self.por_pessoa
            .insert(ctx.pessoa_atual.clone(), qtd_pessoa.saturating_add(1));
        self.por_area
            .insert(area_id.to_owned(), qtd_area.saturating_add(1));
        self.por_no
            .insert(no_id.to_owned(), qtd_no.saturating_add(1));

        Ok(auditoria)
    }

    /// Registra entrada ou redimensionamento aplicando `C5-29.3`, teto de `64 KiB`/`cols`/`rows`
    /// e taxa de `600 req/min` por pessoa (`LRU O(1)` + relógio fail-closed).
    pub fn registrar_entrada(
        &mut self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        payload: &[u8],
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        let dono = self.sessoes.get(sessao_term_id).map(|s| s.pessoa.clone());
        let mut ctx_eff = ctx.clone();
        ctx_eff.terminal_habilitado = ctx.terminal_habilitado && self.politica.terminal_habilitado;
        ctx_eff.dono_sessao = dono;
        validar_acesso_terminal(&ctx_eff, area_id, AcaoTerminal::EnviarEntrada)?;

        let Some(sessao) = self.sessoes.get_mut(sessao_term_id) else {
            return Err(ErroC5::nao_encontrado(
                "terminal.sessao_nao_encontrada",
                "Sessão de terminal não encontrada.",
            ));
        };
        if sessao.area_id != area_id {
            return Err(ErroC5::nao_encontrado(
                "terminal.sessao_nao_encontrada",
                "Sessão de terminal não pertence a esta área.",
            ));
        }
        validar_tamanho_entrada_terminal(payload)?;
        if let DecisaoTaxaLru::Limitado { retry_after_s } =
            self.limitador_taxa.registrar(&ctx.pessoa_atual, agora_s)
        {
            return Err(ErroC5::muitas_requisicoes(
                "terminal.limite_taxa",
                "Limite de 600 req/min por pessoa em entrada/redimensionar atingido.",
            )
            .com_detalhes(json!({ "retry_after_s": retry_after_s })));
        }
        sessao.ultima_atividade_em_s = sessao.ultima_atividade_em_s.max(agora_s);
        Ok(())
    }

    /// Redimensiona sessão PTY (`20..=500`, `5..=200`) aplicando `600 req/min` e acesso fechado.
    pub fn redimensionar(
        &mut self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        cols: u16,
        rows: u16,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        let dono = self.sessoes.get(sessao_term_id).map(|s| s.pessoa.clone());
        let mut ctx_eff = ctx.clone();
        ctx_eff.terminal_habilitado = ctx.terminal_habilitado && self.politica.terminal_habilitado;
        ctx_eff.dono_sessao = dono;
        validar_acesso_terminal(&ctx_eff, area_id, AcaoTerminal::Redimensionar)?;
        let (cols_ok, rows_ok) = validar_dimensoes_terminal(cols, rows)?;

        let Some(sessao) = self.sessoes.get_mut(sessao_term_id) else {
            return Err(ErroC5::nao_encontrado(
                "terminal.sessao_nao_encontrada",
                "Sessão de terminal não encontrada.",
            ));
        };
        if sessao.area_id != area_id {
            return Err(ErroC5::nao_encontrado(
                "terminal.sessao_nao_encontrada",
                "Sessão de terminal não pertence a esta área.",
            ));
        }
        if let DecisaoTaxaLru::Limitado { retry_after_s } =
            self.limitador_taxa.registrar(&ctx.pessoa_atual, agora_s)
        {
            return Err(ErroC5::muitas_requisicoes(
                "terminal.limite_taxa",
                "Limite de 600 req/min por pessoa em entrada/redimensionar atingido.",
            )
            .com_detalhes(json!({ "retry_after_s": retry_after_s })));
        }
        sessao.cols = cols_ok;
        sessao.rows = rows_ok;
        sessao.ultima_atividade_em_s = sessao.ultima_atividade_em_s.max(agora_s);
        Ok(())
    }

    /// Atualiza contagem de clientes SSE/WS conectados à sessão (`C5-27.4`).
    pub fn atualizar_clientes_conectados(
        &mut self,
        sessao_term_id: &str,
        delta_conectar: bool,
        agora_s: i64,
    ) {
        if let Some(s) = self.sessoes.get_mut(sessao_term_id) {
            if delta_conectar {
                s.clientes_conectados = s.clientes_conectados.saturating_add(1);
                s.sem_cliente_desde_s = None;
                s.ultima_atividade_em_s = s.ultima_atividade_em_s.max(agora_s);
            } else {
                s.clientes_conectados = s.clientes_conectados.saturating_sub(1);
                if s.clientes_conectados == 0 {
                    s.sem_cliente_desde_s = Some(agora_s);
                }
            }
        }
    }

    /// Coleta e remove sessões expiradas por ociosidade (`30 min` sem cliente) ou teto absoluto
    /// (`12 h`) com avaliação fail-closed sob recuo de relógio (`C5-27.4`).
    pub fn colher_expiradas(
        &mut self,
        agora_s: i64,
    ) -> Vec<(RegistroAuditoriaTerminal, MotivoEncerramentoTerminal)> {
        let mut a_encerrar: Vec<(String, MotivoEncerramentoTerminal)> = Vec::new();
        for (id, s) in &self.sessoes {
            // Relógio fail-closed: recuo abaixo de `criado_em_s` encerra com segurança.
            if agora_s < s.criado_em_s
                || agora_s.saturating_sub(s.criado_em_s) >= self.politica.vida_maxima_s
            {
                a_encerrar.push((id.clone(), MotivoEncerramentoTerminal::LimiteVidaAbsoluta));
                continue;
            }
            if s.clientes_conectados == 0
                && let Some(desde) = s.sem_cliente_desde_s
                && (agora_s < desde || agora_s.saturating_sub(desde) >= self.politica.ociosidade_s)
            {
                a_encerrar.push((id.clone(), MotivoEncerramentoTerminal::Ociosidade));
            }
        }
        let mut saida = Vec::with_capacity(a_encerrar.len());
        for (id, motivo) in a_encerrar {
            if let Some(aud) = self.remover_sessao_interna(&id, agora_s, None, motivo) {
                saida.push((aud, motivo));
            }
        }
        saida
    }

    /// Encerra imediatamente todas as sessões de uma pessoa (revogação de sessão/aparelho/conta, `C5-26.2`).
    pub fn revogar_pessoa(&mut self, pessoa: &str, agora_s: i64) -> Vec<RegistroAuditoriaTerminal> {
        let ids: Vec<String> = self
            .sessoes
            .iter()
            .filter(|(_, s)| s.pessoa == pessoa)
            .map(|(id, _)| id.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| {
                self.remover_sessao_interna(
                    &id,
                    agora_s,
                    None,
                    MotivoEncerramentoTerminal::Revogacao,
                )
            })
            .collect()
    }

    /// Encerra imediatamente todas as sessões de uma área (arquivamento ou remoção, `C5-26.2`).
    pub fn revogar_area(&mut self, area_id: &str, agora_s: i64) -> Vec<RegistroAuditoriaTerminal> {
        let ids: Vec<String> = self
            .sessoes
            .iter()
            .filter(|(_, s)| s.area_id == area_id)
            .map(|(id, _)| id.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| {
                self.remover_sessao_interna(
                    &id,
                    agora_s,
                    None,
                    MotivoEncerramentoTerminal::AreaArquivada,
                )
            })
            .collect()
    }

    /// Fecha sessão específica mediante autorização do próprio titular (`POST /fechar`).
    pub fn fechar_sessao(
        &mut self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        codigo_saida: Option<i32>,
        agora_s: i64,
    ) -> Result<RegistroAuditoriaTerminal, ErroC5> {
        let dono = self.sessoes.get(sessao_term_id).map(|s| s.pessoa.clone());
        let mut ctx_eff = ctx.clone();
        ctx_eff.terminal_habilitado = ctx.terminal_habilitado && self.politica.terminal_habilitado;
        ctx_eff.dono_sessao = dono;
        validar_acesso_terminal(&ctx_eff, area_id, AcaoTerminal::FecharSessao)?;

        let pertence_area = self
            .sessoes
            .get(sessao_term_id)
            .is_some_and(|s| s.area_id == area_id);
        if !pertence_area {
            return Err(ErroC5::nao_encontrado(
                "terminal.sessao_nao_encontrada",
                "Sessão de terminal não encontrada nesta área.",
            ));
        }

        self.remover_sessao_interna(
            sessao_term_id,
            agora_s,
            codigo_saida,
            MotivoEncerramentoTerminal::FechadoPeloUsuario,
        )
        .ok_or_else(|| {
            ErroC5::nao_encontrado(
                "terminal.sessao_nao_encontrada",
                "Sessão de terminal não encontrada.",
            )
        })
    }

    fn remover_sessao_interna(
        &mut self,
        sessao_term_id: &str,
        agora_s: i64,
        codigo_saida: Option<i32>,
        motivo: MotivoEncerramentoTerminal,
    ) -> Option<RegistroAuditoriaTerminal> {
        let s = self.sessoes.remove(sessao_term_id)?;
        decrementar_contador(&mut self.por_pessoa, &s.pessoa);
        decrementar_contador(&mut self.por_area, &s.area_id);
        decrementar_contador(&mut self.por_no, &s.no_id);
        Some(s.gerar_auditoria(
            Some(agora_s),
            codigo_saida,
            Some(motivo.as_str().to_owned()),
        ))
    }
}

fn decrementar_contador(mapa: &mut HashMap<String, usize>, chave: &str) {
    if let Some(qtd) = mapa.get_mut(chave) {
        if *qtd > 1 {
            *qtd -= 1;
        } else {
            mapa.remove(chave);
        }
    }
}

/// Plataforma alvo da sequência de encerramento da árvore de processos PTY (`C5-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlataformaPty {
    LinuxPosix,
    WindowsConPty,
}

/// Etapa da máquina de estados de encerramento limpo da árvore PTY (`C5-28.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtapaEncerramentoPty {
    Inicio,
    AguardandoAposSighup,
    AguardandoAposSigterm,
    AguardandoAposSigkill,
    ColhidoEFechado,
}

/// Ação emitida pela máquina de estados determinística de encerramento PTY (`C5-28.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoEncerramentoPty {
    EnviarSighupGrupo { aguardar_ms: u64 },
    EnviarSigtermGrupo { aguardar_ms: u64 },
    EnviarSigkillGrupo,
    TerminarJobObjectWindows,
    Aguardar,
    ExecutarWaitpidEFecharFds,
}

/// Avança a sequência determinística de encerramento da árvore PTY (`C5-28.2`):
/// Linux: `SIGHUP (2 s)` -> `SIGTERM (3 s)` -> `SIGKILL` -> `waitpid` + fechar mestre/escravo;
/// Windows: `TerminateJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) -> fechar handles.
pub const fn avancar_encerramento_pty(
    plataforma: PlataformaPty,
    etapa: EtapaEncerramentoPty,
    grupo_ainda_vivo: bool,
    decorrido_na_etapa_ms: u64,
) -> (EtapaEncerramentoPty, AcaoEncerramentoPty) {
    if !grupo_ainda_vivo {
        return (
            EtapaEncerramentoPty::ColhidoEFechado,
            AcaoEncerramentoPty::ExecutarWaitpidEFecharFds,
        );
    }
    match plataforma {
        PlataformaPty::WindowsConPty => match etapa {
            EtapaEncerramentoPty::Inicio => (
                EtapaEncerramentoPty::AguardandoAposSigkill,
                AcaoEncerramentoPty::TerminarJobObjectWindows,
            ),
            EtapaEncerramentoPty::AguardandoAposSighup
            | EtapaEncerramentoPty::AguardandoAposSigterm
            | EtapaEncerramentoPty::AguardandoAposSigkill
            | EtapaEncerramentoPty::ColhidoEFechado => (
                EtapaEncerramentoPty::ColhidoEFechado,
                AcaoEncerramentoPty::ExecutarWaitpidEFecharFds,
            ),
        },
        PlataformaPty::LinuxPosix => match etapa {
            EtapaEncerramentoPty::Inicio => (
                EtapaEncerramentoPty::AguardandoAposSighup,
                AcaoEncerramentoPty::EnviarSighupGrupo {
                    aguardar_ms: TERMINAL_SIGHUP_ESPERA_MS,
                },
            ),
            EtapaEncerramentoPty::AguardandoAposSighup => {
                if decorrido_na_etapa_ms >= TERMINAL_SIGHUP_ESPERA_MS {
                    (
                        EtapaEncerramentoPty::AguardandoAposSigterm,
                        AcaoEncerramentoPty::EnviarSigtermGrupo {
                            aguardar_ms: TERMINAL_SIGTERM_ESPERA_MS,
                        },
                    )
                } else {
                    (
                        EtapaEncerramentoPty::AguardandoAposSighup,
                        AcaoEncerramentoPty::Aguardar,
                    )
                }
            }
            EtapaEncerramentoPty::AguardandoAposSigterm => {
                if decorrido_na_etapa_ms >= TERMINAL_SIGTERM_ESPERA_MS {
                    (
                        EtapaEncerramentoPty::AguardandoAposSigkill,
                        AcaoEncerramentoPty::EnviarSigkillGrupo,
                    )
                } else {
                    (
                        EtapaEncerramentoPty::AguardandoAposSigterm,
                        AcaoEncerramentoPty::Aguardar,
                    )
                }
            }
            EtapaEncerramentoPty::AguardandoAposSigkill | EtapaEncerramentoPty::ColhidoEFechado => {
                (
                    EtapaEncerramentoPty::ColhidoEFechado,
                    AcaoEncerramentoPty::ExecutarWaitpidEFecharFds,
                )
            }
        },
    }
}

/// Calcula `oom_score_adj` do processo filho PTY garantindo prioridade de abate estritamente acima
/// do `motor`/`executor` (`SEG-06`, `C5-27.5`), dentro da faixa Linux `-1000..=1000`.
pub const fn calcular_oom_score_adj_pty(oom_score_nucleo: i16) -> i16 {
    let minimo_filho = oom_score_nucleo.saturating_add(100);
    let escolhido = if minimo_filho > TERMINAL_OOM_SCORE_ADJ_PADRAO {
        minimo_filho
    } else {
        TERMINAL_OOM_SCORE_ADJ_PADRAO
    };
    if escolhido > 1_000 {
        1_000
    } else if escolhido < -1_000 {
        -1_000
    } else {
        escolhido
    }
}

/// Escopo da conta de agente para injeção condicional `EP10-12` no `env` do terminal (`C5-29.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoContaAgenteTerminal {
    Pessoal,
    Time,
}

/// Perfil de agente candidato a expor pasta de configuração no terminal (`EP10-12` / `AGT-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfilAgenteTerminal {
    pub provedor: String,
    pub escopo_conta: EscopoContaAgenteTerminal,
    pub conta_padrao: bool,
    pub pronta: bool,
    pub pasta_config_variavel: String,
    pub pasta_config_caminho: String,
}

/// Entradas controladas para construção por lista branca do `env` do terminal (`C5-29.1/.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaEnvTerminal {
    pub home: String,
    pub user: String,
    pub logname: String,
    pub shell: String,
    pub lang: String,
    pub lc_all: String,
    pub tz: String,
    pub path: String,
    pub area_id: String,
    #[serde(default)]
    pub perfis_agentes: Vec<PerfilAgenteTerminal>,
}

fn validar_valor_env_limpo(nome: &str, valor: &str) -> Result<String, ErroC5> {
    if valor.is_empty()
        || valor.contains('\0')
        || valor.contains('\r')
        || valor.contains('\n')
        || contem_controle_ou_m73(valor)
    {
        return Err(ErroC5::invalido(
            "terminal.env_invalido",
            format!("Valor inválido para variável de ambiente '{nome}'."),
        ));
    }
    Ok(valor.to_owned())
}

fn nome_variavel_perfil_seguro(nome: &str) -> bool {
    let b = nome.as_bytes();
    if b.len() < 6 || b.len() > 64 || !b[0].is_ascii_uppercase() {
        return false;
    }
    if !b
        .iter()
        .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
    {
        return false;
    }
    // Exige sufixo estrito de pasta de perfil (`_CONFIG_DIR` ou `_HOME`) e prefixo não vazio.
    let prefixo_valido = nome
        .strip_suffix("_CONFIG_DIR")
        .or_else(|| nome.strip_suffix("_HOME"))
        .is_some_and(|p| !p.is_empty());
    if !prefixo_valido {
        return false;
    }
    if VARIAVEIS_ENV_TERMINAL_BASE.contains(&nome) {
        return false;
    }
    let proibidos_exatos = [
        "BASH_ENV",
        "ENV",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        "ZDOTDIR",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "JAVA_HOME",
        "PYTHONHOME",
    ];
    if proibidos_exatos.contains(&nome) {
        return false;
    }
    let proibidos_prefixo = [
        "LD_",
        "DYLD_",
        "GIT_",
        "SSH_",
        "BASH_",
        "NODE_",
        "PYTHON",
        "XDG_",
        "NUCLEO_SERVICO_",
        "ORQ_SERVICO_",
    ];
    if proibidos_prefixo.iter().any(|p| nome.starts_with(p)) {
        return false;
    }
    let proibidos_fragmento = [
        "SECRET",
        "SEGREDO",
        "TOKEN",
        "PASSWORD",
        "SENHA",
        "HKDF",
        "HMAC",
        "KEY",
        "CHAVE",
        "APNS",
        "FCM",
        "VAPID",
        "CREDENTIAL",
        "AUTH",
        "PROXY",
        "SERVICO",
        "MOTOR",
        "COOKIE",
        "SESSION",
        "SESSAO",
        "OPTIONS",
        "PRELOAD",
    ];
    if proibidos_fragmento.iter().any(|f| nome.contains(f)) {
        return false;
    }
    true
}

/// Constrói o ambiente (`env`) do PTY **exclusivamente por lista branca** (`C5-29.1`, `C5-29.2`,
/// `EP10-12`):
/// - Sempre define `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM=xterm-256color`,
///   `COLORTERM=truecolor`, `LANG`, `LC_ALL`, `TZ`, `PATH`, `NUCLEO_AREA`, `NUCLEO_TERMINAL=1`;
/// - Inclui `pasta_config_variavel` **somente** para conta padrão **pessoal** pronta (`AGT-11`);
/// - **Nunca** inclui conta do time, variáveis do `servico`, chaves HKDF/HMAC, tokens push ou
///   segredos de terceiros.
pub fn construir_env_terminal(
    entrada: &EntradaEnvTerminal,
) -> Result<BTreeMap<String, String>, ErroC5> {
    validar_id_area(&entrada.area_id)?;
    let mut env = BTreeMap::new();
    env.insert(
        "HOME".to_owned(),
        validar_valor_env_limpo("HOME", &entrada.home)?,
    );
    env.insert(
        "USER".to_owned(),
        validar_valor_env_limpo("USER", &entrada.user)?,
    );
    env.insert(
        "LOGNAME".to_owned(),
        validar_valor_env_limpo("LOGNAME", &entrada.logname)?,
    );
    env.insert(
        "SHELL".to_owned(),
        validar_valor_env_limpo("SHELL", &entrada.shell)?,
    );
    env.insert("TERM".to_owned(), "xterm-256color".to_owned());
    env.insert("COLORTERM".to_owned(), "truecolor".to_owned());
    env.insert(
        "LANG".to_owned(),
        validar_valor_env_limpo("LANG", &entrada.lang)?,
    );
    env.insert(
        "LC_ALL".to_owned(),
        validar_valor_env_limpo("LC_ALL", &entrada.lc_all)?,
    );
    env.insert("TZ".to_owned(), validar_valor_env_limpo("TZ", &entrada.tz)?);
    env.insert(
        "PATH".to_owned(),
        validar_valor_env_limpo("PATH", &entrada.path)?,
    );
    env.insert("NUCLEO_AREA".to_owned(), entrada.area_id.clone());
    env.insert("NUCLEO_TERMINAL".to_owned(), "1".to_owned());

    let mut provedores_inseridos = BTreeSet::new();
    for perfil in &entrada.perfis_agentes {
        // EP10-12: somente conta padrão PESSOAL pronta; conta do time é SEMPRE ignorada.
        if perfil.escopo_conta != EscopoContaAgenteTerminal::Pessoal
            || !perfil.conta_padrao
            || !perfil.pronta
        {
            continue;
        }
        if !nome_variavel_perfil_seguro(&perfil.pasta_config_variavel) {
            return Err(ErroC5::proibido(
                "terminal.variavel_perfil_proibida",
                format!(
                    "Variável de perfil '{}' não é permitida no ambiente do terminal.",
                    perfil.pasta_config_variavel
                ),
            ));
        }
        let caminho =
            validar_valor_env_limpo(&perfil.pasta_config_variavel, &perfil.pasta_config_caminho)?;
        if !caminho.starts_with('/') || caminho.split('/').any(|s| s == "..") {
            return Err(ErroC5::invalido(
                "terminal.caminho_perfil_invalido",
                "Pasta de perfil de agente deve ser caminho absoluto sem '..'.",
            ));
        }
        let prov_norm = perfil.provedor.trim().to_ascii_lowercase();
        if prov_norm.is_empty() || contem_controle_ou_m73(&prov_norm) {
            return Err(ErroC5::invalido(
                "terminal.provedor_invalido",
                "Provedor de perfil de agente não pode ser vazio ou conter controles.",
            ));
        }
        if provedores_inseridos.insert(prov_norm) {
            env.insert(perfil.pasta_config_variavel.clone(), caminho);
        }
    }

    Ok(env)
}

// =========================================================================
// 4. Ditado Local & Glossário (`C5-35..C5-38`, `DIT-04..08`, `CM-28`, `CM-33`)
// =========================================================================

/// Modo configurado em `ditado_config.modo` (`C5-35.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoDitado {
    #[default]
    Auto,
    Local,
    Externo,
}

/// Motor efetivo escolhido pelo servidor (`C5-35.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotorDitadoEfetivo {
    Local,
    Externo,
}

/// Seleciona o motor de transcrição (`auto | local | externo`) e valida URL externa pela guarda
/// SSRF `R12` (`nucleo_fundacao::ssrf::validar_url_sintaxe`) quando o motor efetivo for `Externo`.
pub fn selecionar_motor_ditado(
    modo: ModoDitado,
    chave_externa_configurada: bool,
    endpoint_externo: Option<&str>,
    modelo_local_disponivel: bool,
) -> Result<MotorDitadoEfetivo, ErroC5> {
    let validar_externo = || -> Result<MotorDitadoEfetivo, ErroC5> {
        let Some(url) = endpoint_externo.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(ErroC5::invalido(
                "ditado.endpoint_externo_ausente",
                "Endpoint HTTPS do provedor externo de ditado é obrigatório.",
            ));
        };
        validar_url_https_r12(url, true, "ditado.endpoint_ssrf_bloqueado")?;
        Ok(MotorDitadoEfetivo::Externo)
    };

    match modo {
        ModoDitado::Externo => {
            if !chave_externa_configurada {
                return Err(ErroC5::indisponivel(
                    "ditado.chave_externa_ausente",
                    "Modo externo exige chave de provedor externo configurada no cofre.",
                ));
            }
            validar_externo()
        }
        ModoDitado::Local => {
            if !modelo_local_disponivel {
                return Err(ErroC5::indisponivel(
                    "ditado.motor_local_indisponivel",
                    "Motor local de ditado não está instalado ou disponível.",
                ));
            }
            Ok(MotorDitadoEfetivo::Local)
        }
        ModoDitado::Auto => {
            if chave_externa_configurada {
                validar_externo()
            } else if modelo_local_disponivel {
                Ok(MotorDitadoEfetivo::Local)
            } else {
                Err(ErroC5::indisponivel(
                    "ditado.motor_indisponivel",
                    "Nenhum motor de ditado (externo ou local) está disponível.",
                ))
            }
        }
    }
}

/// Formatos de áudio aceitos com validação dupla MIME + magic bytes (`C5-35.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatoAudioDitado {
    Mp4M4a,
    Aac,
    Webm,
    Ogg,
    Wav,
    Mpeg,
}

fn magic_ftyp(b: &[u8]) -> bool {
    b.get(4..8) == Some(b"ftyp")
}

fn magic_aac(b: &[u8]) -> bool {
    b.starts_with(b"ADIF") || (b.len() >= 2 && b[0] == 0xFF && (b[1] & 0xF6) == 0xF0)
}

fn magic_mpeg(b: &[u8]) -> bool {
    b.starts_with(b"ID3")
        || (b.len() >= 2 && b[0] == 0xFF && (b[1] & 0xE0) == 0xE0 && (b[1] & 0x06) != 0)
}

/// Validação dupla obrigatória de MIME declarado + magic bytes reais (`C5-35.2`, `CM-33.1`).
/// Qualquer formato fora da lista ou divergência MIME × assinatura devolve `415 ditado.formato_invalido`.
pub fn validar_formato_audio_ditado(
    mime_declarado: &str,
    primeiros_bytes: &[u8],
) -> Result<FormatoAudioDitado, ErroC5> {
    let mime = mime_declarado
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let invalido = || {
        ErroC5::tipo_midia_nao_suportado(
            "ditado.formato_invalido",
            "Formato de áudio recusado: tipo MIME e assinatura binária devem coincidir.",
        )
    };

    match mime.as_str() {
        "audio/mp4" | "audio/x-m4a" => {
            if magic_ftyp(primeiros_bytes) {
                Ok(FormatoAudioDitado::Mp4M4a)
            } else if magic_aac(primeiros_bytes) {
                Ok(FormatoAudioDitado::Aac)
            } else {
                Err(invalido())
            }
        }
        "audio/aac" => {
            if magic_aac(primeiros_bytes) {
                Ok(FormatoAudioDitado::Aac)
            } else if magic_ftyp(primeiros_bytes) {
                Ok(FormatoAudioDitado::Mp4M4a)
            } else {
                Err(invalido())
            }
        }
        "audio/webm" => {
            if primeiros_bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
                Ok(FormatoAudioDitado::Webm)
            } else {
                Err(invalido())
            }
        }
        "audio/ogg" => {
            if primeiros_bytes.starts_with(b"OggS") {
                Ok(FormatoAudioDitado::Ogg)
            } else {
                Err(invalido())
            }
        }
        "audio/wav" | "audio/x-wav" => {
            if primeiros_bytes.len() >= 12
                && primeiros_bytes.get(0..4) == Some(b"RIFF")
                && primeiros_bytes.get(8..12) == Some(b"WAVE")
            {
                Ok(FormatoAudioDitado::Wav)
            } else {
                Err(invalido())
            }
        }
        "audio/mpeg" => {
            if magic_mpeg(primeiros_bytes) {
                Ok(FormatoAudioDitado::Mpeg)
            } else {
                Err(invalido())
            }
        }
        _ => Err(invalido()),
    }
}

/// Valida limites de duração (`500 ms..=600_000 ms`) e tamanho (`1..=15 MiB`) de ditado (`C5-35.3`).
pub fn validar_limites_audio_ditado(tamanho_bytes: u64, duracao_ms: u64) -> Result<(), ErroC5> {
    if tamanho_bytes == 0 {
        return Err(ErroC5::invalido(
            "ditado.audio_vazio",
            "Arquivo de áudio vazio.",
        ));
    }
    if tamanho_bytes > DITADO_TAMANHO_MAX_BYTES {
        return Err(ErroC5::grande_demais(
            "ditado.arquivo_grande_demais",
            "Áudio excede o teto de 15 MiB.",
        ));
    }
    if duracao_ms < DITADO_DURACAO_MIN_MS {
        return Err(ErroC5::invalido(
            "ditado.audio_curto_demais",
            "Áudio menor que 0,5 s é descartado como vazio.",
        ));
    }
    if duracao_ms > DITADO_DURACAO_MAX_MS {
        return Err(ErroC5::invalido(
            "ditado.audio_longo_demais",
            "Áudio excede a duração máxima de 10 minutos (600.000 ms).",
        ));
    }
    Ok(())
}

/// Valida anti-IDOR de consulta/entrega de resultado de ditado (`C5-35.3`, `403` para outro titular).
pub fn validar_titular_ditado(
    ctx: &ContextoAutorizacaoC5,
    titular_pedido: &str,
    pessoa_atual: &str,
) -> Result<(), ErroC5> {
    validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, false, false)?;
    if !igualdade_tempo_constante(titular_pedido.as_bytes(), pessoa_atual.as_bytes()) {
        return Err(ErroC5::proibido(
            "ditado.acesso_negado",
            "Apenas o titular do pedido de ditado pode consultar ou receber sua transcrição.",
        ));
    }
    Ok(())
}

/// Verifica se um segmento do motor local deve ser reprocessado forçando `idioma_configurado`
/// quando o idioma detectado divergir (`DIT-06`, `C5-35.4`).
pub fn deve_reprocessar_idioma_local(
    idioma_configurado: &str,
    idioma_detectado: Option<&str>,
) -> bool {
    let Some(det) = idioma_detectado.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let base_cfg = idioma_configurado
        .trim()
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let base_det = det
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    !base_cfg.is_empty() && base_cfg != base_det
}

/// Desfecho de transcrição para política de descarte imediato do áudio temporário (`C5-35.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesfechoTranscricao {
    Sucesso,
    Erro,
    Timeout,
    Cancelado,
}

/// Garantia declarativa de privacidade do arquivo temporário de áudio (`C5-35.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliticaDescarteAudio {
    pub apagar_temporario_imediatamente: bool,
    pub incluir_em_backup: bool,
    pub persistir_em_conteudo: bool,
}

/// Em **todos** os desfechos (sucesso, erro, timeout, cancelamento), o áudio temporário é apagado
/// imediatamente e nunca entra em backup nem em `conteudo/`.
pub const fn politica_descarte_audio(_desfecho: DesfechoTranscricao) -> PoliticaDescarteAudio {
    PoliticaDescarteAudio {
        apagar_temporario_imediatamente: true,
        incluir_em_backup: false,
        persistir_em_conteudo: false,
    }
}

/// Segmento de áudio para estabilidade do motor local (`60 s`, overlap `1 s`, `C5-36.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentoAudioMs {
    pub inicio_ms: u64,
    pub fim_ms: u64,
}

/// Segmenta áudios longos em blocos de até `60 s` com sobreposição de `1 s` (`C5-36.3`).
pub fn segmentar_audio_ditado_local(duracao_ms: u64) -> Vec<SegmentoAudioMs> {
    if duracao_ms == 0 {
        return Vec::new();
    }
    if duracao_ms <= DITADO_SEGMENTO_MAX_MS {
        return vec![SegmentoAudioMs {
            inicio_ms: 0,
            fim_ms: duracao_ms,
        }];
    }
    let passo = DITADO_SEGMENTO_MAX_MS.saturating_sub(DITADO_SEGMENTO_OVERLAP_MS);
    let mut segmentos = Vec::new();
    let mut inicio = 0u64;
    while inicio < duracao_ms {
        let fim = inicio
            .saturating_add(DITADO_SEGMENTO_MAX_MS)
            .min(duracao_ms);
        segmentos.push(SegmentoAudioMs {
            inicio_ms: inicio,
            fim_ms: fim,
        });
        if fim >= duracao_ms {
            break;
        }
        inicio = inicio.saturating_add(passo);
    }
    segmentos
}

/// Especificação da caixa de areia do motor local `nucleo-ditado` (`C5-36.1/.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspecificacaoSandboxDitadoLocal {
    pub memory_max_bytes: u64,
    pub cpu_quota_pct: u16,
    pub nice: i32,
    pub ip_address_deny_any: bool,
    pub protect_system_strict: bool,
    pub protect_home: bool,
    pub private_tmp: bool,
    pub no_new_privileges: bool,
    pub timeout_parede_s: u64,
    pub soquete_unix_modo: u32,
}

pub const fn especificacao_sandbox_ditado_local() -> EspecificacaoSandboxDitadoLocal {
    EspecificacaoSandboxDitadoLocal {
        memory_max_bytes: DITADO_LOCAL_MEMORY_MAX_BYTES,
        cpu_quota_pct: DITADO_LOCAL_CPU_QUOTA_PCT,
        nice: DITADO_LOCAL_NICE,
        ip_address_deny_any: true,
        protect_system_strict: true,
        protect_home: true,
        private_tmp: true,
        no_new_privileges: true,
        timeout_parede_s: DITADO_LOCAL_TIMEOUT_S,
        soquete_unix_modo: DITADO_LOCAL_SOQUETE_MODO,
    }
}

/// Estado do aquecimento sob demanda (`POST /api/v1/ditado/aquecer`, `C5-36.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoAquecimentoLocal {
    Aquecendo,
    Pronto,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ItemFilaDitado {
    pedido_id: String,
    titular: String,
    enfileirado_em_s: i64,
}

/// Decisão de admissão na fila do motor local (`1` ativa + fila `4` / `60 s`, `3`/titular).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissaoDitadoLocal {
    IniciarAgora,
    Enfileirado { posicao: usize },
}

/// Controlador de ciclo de vida e concorrência do motor local de ditado (`C5-35.3`, `C5-36`):
/// - `aquecer` com cooldown `30 s`/pessoa em LRU `O(1)` fail-closed;
/// - Desligamento por ociosidade (`10 min` padrão, configurável `1..=60 min`) devolvendo `0 MiB`;
/// - Máximo `3` pedidos concorrentes por titular (`MAX_JUNTAS`), `1` transcrição ativa na máquina
///   + fila `4` com espera máxima `60 s` (`429 ditado.ocupado` + `retry_after_s`).
#[derive(Debug, Clone)]
pub struct ControladorMotorDitadoLocal {
    modelo_carregado: bool,
    ultima_atividade_em_s: Option<i64>,
    ociosidade_s: i64,
    ativo: Option<ItemFilaDitado>,
    fila: VecDeque<ItemFilaDitado>,
    em_aberto_por_titular: HashMap<String, usize>,
    cooldown_aquecer: LimitadorTaxaLru,
}

impl ControladorMotorDitadoLocal {
    pub fn novo(ociosidade_min: u32, capacidade_lru_pessoas: usize) -> Self {
        let min_clamped =
            ociosidade_min.clamp(DITADO_OCIOSIDADE_MIN_MIN, DITADO_OCIOSIDADE_MAX_MIN);
        Self {
            modelo_carregado: false,
            ultima_atividade_em_s: None,
            ociosidade_s: i64::from(min_clamped).saturating_mul(60),
            ativo: None,
            fila: VecDeque::new(),
            em_aberto_por_titular: HashMap::new(),
            cooldown_aquecer: LimitadorTaxaLru::novo(
                capacidade_lru_pessoas,
                DITADO_AQUECER_COOLDOWN_S,
                1,
            ),
        }
    }

    pub fn modelo_carregado(&self) -> bool {
        self.modelo_carregado
    }

    pub fn marcar_modelo_pronto(&mut self, agora_s: i64) {
        self.modelo_carregado = true;
        self.ultima_atividade_em_s = Some(agora_s);
    }

    /// `POST /api/v1/ditado/aquecer` com cooldown `30 s` por pessoa (LRU `O(1)` fail-closed).
    pub fn aquecer(
        &mut self,
        ctx: &ContextoAutorizacaoC5,
        pessoa: &str,
        agora_s: i64,
    ) -> Result<EstadoAquecimentoLocal, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        if let DecisaoTaxaLru::Limitado { retry_after_s } =
            self.cooldown_aquecer.registrar(pessoa, agora_s)
        {
            return Err(ErroC5::muitas_requisicoes(
                "ditado.aquecer_cooldown",
                "Aguarde o cooldown de 30 s antes de acionar novo aquecimento.",
            )
            .com_detalhes(json!({ "retry_after_s": retry_after_s })));
        }
        self.ultima_atividade_em_s = Some(agora_s);
        if self.modelo_carregado {
            Ok(EstadoAquecimentoLocal::Pronto)
        } else {
            Ok(EstadoAquecimentoLocal::Aquecendo)
        }
    }

    /// Verifica se o motor local deve encerrar-se por ociosidade (`10 min` sem uso → `0 MiB`).
    pub fn avaliar_desligamento_ocioso(&mut self, agora_s: i64) -> bool {
        if self.ativo.is_some() || !self.fila.is_empty() {
            return false;
        }
        let Some(ultima) = self.ultima_atividade_em_s else {
            return false;
        };
        // Fail-closed sob recuo de relógio ou alcance do teto de ociosidade.
        let ocioso = agora_s < ultima || agora_s.saturating_sub(ultima) >= self.ociosidade_s;
        if ocioso {
            self.modelo_carregado = false;
            self.ultima_atividade_em_s = None;
            true
        } else {
            false
        }
    }

    /// Remove itens da fila cuja espera excedeu `60 s` (fail-closed sob recuo de relógio).
    pub fn podar_fila_expirada(&mut self, agora_s: i64) -> Vec<String> {
        let mut expirados = Vec::new();
        while let Some(frente) = self.fila.front() {
            let vencido = agora_s < frente.enfileirado_em_s
                || agora_s.saturating_sub(frente.enfileirado_em_s) >= DITADO_LOCAL_ESPERA_MAX_S;
            if vencido {
                if let Some(item) = self.fila.pop_front() {
                    decrementar_contador(&mut self.em_aberto_por_titular, &item.titular);
                    expirados.push(item.pedido_id);
                }
            } else {
                break;
            }
        }
        expirados
    }

    /// Admite um pedido de transcrição (`<= 3`/titular, `1` ativa + fila `4` / `60 s`).
    pub fn admitir_pedido(
        &mut self,
        ctx: &ContextoAutorizacaoC5,
        pedido_id: &str,
        titular: &str,
        agora_s: i64,
    ) -> Result<AdmissaoDitadoLocal, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        self.podar_fila_expirada(agora_s);

        let do_titular = self
            .em_aberto_por_titular
            .get(titular)
            .copied()
            .unwrap_or(0);
        if do_titular >= DITADO_MAX_CONCORRENTES_TITULAR {
            return Err(ErroC5::muitas_requisicoes(
                "ditado.limite_concorrentes_titular",
                "Limite máximo de 3 transcrições concorrentes por titular atingido.",
            )
            .com_detalhes(json!({ "retry_after_s": 5 })));
        }

        let item = ItemFilaDitado {
            pedido_id: pedido_id.to_owned(),
            titular: titular.to_owned(),
            enfileirado_em_s: agora_s,
        };
        self.ultima_atividade_em_s = Some(agora_s);

        if self.ativo.is_none() {
            self.ativo = Some(item);
            self.em_aberto_por_titular
                .insert(titular.to_owned(), do_titular.saturating_add(1));
            return Ok(AdmissaoDitadoLocal::IniciarAgora);
        }

        if self.fila.len() >= DITADO_LOCAL_MAX_FILA {
            return Err(ErroC5::muitas_requisicoes(
                "ditado.ocupado",
                "Motor local de ditado ocupado (1 em execução e fila de 4 cheia).",
            )
            .com_detalhes(json!({ "retry_after_s": 10 })));
        }

        self.fila.push_back(item);
        self.em_aberto_por_titular
            .insert(titular.to_owned(), do_titular.saturating_add(1));
        Ok(AdmissaoDitadoLocal::Enfileirado {
            posicao: self.fila.len(),
        })
    }

    /// Conclui a transcrição ativa e promove a próxima da fila (se houver), devolvendo o próximo `pedido_id`.
    pub fn concluir_ativo(&mut self, agora_s: i64) -> Option<String> {
        if let Some(concluido) = self.ativo.take() {
            decrementar_contador(&mut self.em_aberto_por_titular, &concluido.titular);
        }
        self.ultima_atividade_em_s = Some(agora_s);
        self.podar_fila_expirada(agora_s);
        if let Some(prox) = self.fila.pop_front() {
            let id = prox.pedido_id.clone();
            self.ativo = Some(prox);
            Some(id)
        } else {
            None
        }
    }
}

// =========================================================================
// 5. Glossário de termos em 3 escopos e pós-processamento Unicode (C5-37)
// =========================================================================

/// Escopo do glossário em `ditado_glossario` (`C5-37.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoGlossario {
    Pessoa,
    Area,
    Global,
}

/// Termo persistido no glossário de ditado (`C5-37`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermoGlossario {
    pub id: String,
    pub escopo: EscopoGlossario,
    pub escopo_id: String,
    pub termo_canonico: String,
    pub termo_normalizado: String,
    #[serde(default)]
    pub variacoes: Vec<String>,
}

/// Valida permissões de leitura/escrita no glossário segundo `C5-37.1` e matriz `C5-46`:
/// - `so_apps` e `servico` → `403`; aparelho `leitura` em escrita → `403`;
/// - `global` (escrita) → somente `administrador`;
/// - `area` (escrita) → `administrador` ou `operador` da área (não `somente_leitura`/`arquivada`);
/// - `pessoa` (escrita) → próprio titular (permitido mesmo se `somente_leitura` na área!).
pub fn validar_permissao_glossario(
    ctx: &ContextoAutorizacaoC5,
    escopo: EscopoGlossario,
    pessoa_atual: &str,
    dono_escopo_pessoa: Option<&str>,
    escrita: bool,
) -> Result<(), ErroC5> {
    let op = if escrita {
        TipoOperacaoC5::Mutacao
    } else {
        TipoOperacaoC5::Leitura
    };
    let exige_area = escopo == EscopoGlossario::Area;
    validar_autorizacao_c5(ctx, op, exige_area, false)?;

    if !escrita {
        if escopo == EscopoGlossario::Pessoa {
            let Some(dono) = dono_escopo_pessoa else {
                return Err(ErroC5::proibido(
                    "ditado.glossario_alheio",
                    "Leitura do glossário pessoal exige titular explicitamente definido.",
                ));
            };
            if !igualdade_tempo_constante(dono.as_bytes(), pessoa_atual.as_bytes()) {
                return Err(ErroC5::proibido(
                    "ditado.glossario_alheio",
                    "Não é permitido ler o glossário pessoal de outra pessoa.",
                ));
            }
        }
        return Ok(());
    }

    match escopo {
        EscopoGlossario::Global => {
            if !ctx.papel_conta.eh_administrador() {
                return Err(ErroC5::proibido(
                    "ditado.glossario_requer_admin",
                    "Glossário global só pode ser gerenciado por administrador.",
                ));
            }
            Ok(())
        }
        EscopoGlossario::Area => {
            // `validar_autorizacao_c5` já validou papel_area != somente_leitura e !arquivada.
            match ctx.papel_area {
                Some(PapelArea::Administrador | PapelArea::Operador) => Ok(()),
                _ => Err(ErroC5::proibido(
                    "ditado.glossario_area_proibido",
                    "Glossário da área exige papel administrador ou operador na área.",
                )),
            }
        }
        EscopoGlossario::Pessoa => {
            let Some(dono) = dono_escopo_pessoa else {
                return Err(ErroC5::invalido(
                    "ditado.glossario_dono_ausente",
                    "Escopo pessoa exige titular definido.",
                ));
            };
            if !igualdade_tempo_constante(dono.as_bytes(), pessoa_atual.as_bytes()) {
                return Err(ErroC5::proibido(
                    "ditado.glossario_alheio",
                    "Apenas o próprio titular pode alterar seu glossário pessoal.",
                ));
            }
            Ok(())
        }
    }
}

/// Termo validado pronto para inserção/atualização em `ditado_glossario` (`C5-37.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermoGlossarioValidado {
    pub termo_canonico: String,
    pub termo_normalizado: String,
    pub variacoes: Vec<String>,
}

fn validar_texto_termo(rotulo: &str, bruto: &str) -> Result<String, ErroC5> {
    let trimmed = bruto.trim();
    let qtd = trimmed.chars().count();
    if !(GLOSSARIO_TERMO_MIN_CHARS..=GLOSSARIO_TERMO_MAX_CHARS).contains(&qtd) {
        return Err(ErroC5::invalido(
            "ditado.glossario_termo_invalido",
            format!("{rotulo} deve ter entre 1 e 80 caracteres UTF-8."),
        ));
    }
    if contem_controle_ou_m73(trimmed) {
        return Err(ErroC5::invalido(
            "ditado.glossario_termo_invalido",
            format!("{rotulo} contém caracteres de controle ou anomalias Unicode M-73 proibidas."),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Valida um termo de glossário (`C5-37.2`): teto `100` por escopo (`422 ditado.glossario_cheio`),
/// `termo_canonico` `1..=80` chars, até `10` variações `1..=80` chars, zero controle/`M-73`.
pub fn validar_termo_glossario(
    termo_canonico: &str,
    variacoes: &[String],
    total_atual_no_escopo: usize,
    eh_insercao: bool,
) -> Result<TermoGlossarioValidado, ErroC5> {
    if eh_insercao && total_atual_no_escopo >= GLOSSARIO_MAX_TERMOS_ESCOPO {
        return Err(ErroC5::improprio(
            "ditado.glossario_cheio",
            "Teto de 100 termos por escopo atingido no glossário.",
        ));
    }
    let canon = validar_texto_termo("termo_canonico", termo_canonico)?;
    if variacoes.len() > GLOSSARIO_MAX_VARIACOES {
        return Err(ErroC5::invalido(
            "ditado.glossario_variacoes_excedidas",
            "Cada termo aceita no máximo 10 variações.",
        ));
    }
    let mut vars_limpas = Vec::with_capacity(variacoes.len());
    let mut vistas = BTreeSet::new();
    for v in variacoes {
        let limpa = validar_texto_termo("variacao", v)?;
        let norm = normalizar_chave_glossario(&limpa);
        if vistas.insert(norm) {
            vars_limpas.push(limpa);
        }
    }
    let termo_normalizado = normalizar_chave_glossario(&canon);
    Ok(TermoGlossarioValidado {
        termo_canonico: canon,
        termo_normalizado,
        variacoes: vars_limpas,
    })
}

/// Resolve a união efetiva dos 3 escopos na ordem `pessoa -> area -> global` com teto efetivo de
/// `100` termos (precedência maior vence na deduplicação por `termo_normalizado`, `C5-37.3`).
pub fn resolver_glossario_efetivo(
    termos_pessoa: &[TermoGlossario],
    termos_area: &[TermoGlossario],
    termos_global: &[TermoGlossario],
) -> Vec<TermoGlossario> {
    let mut vistos = BTreeSet::new();
    let mut resultado = Vec::new();

    for lista in [termos_pessoa, termos_area, termos_global] {
        for termo in lista {
            if resultado.len() >= GLOSSARIO_MAX_TERMOS_ESCOPO {
                return resultado;
            }
            let chave = if termo.termo_normalizado.is_empty() {
                normalizar_chave_glossario(&termo.termo_canonico)
            } else {
                normalizar_chave_glossario(&termo.termo_normalizado)
            };
            if !chave.is_empty() && vistos.insert(chave) {
                resultado.push(termo.clone());
            }
        }
    }
    resultado
}

fn eh_char_palavra_unicode(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn normalizar_chars_glossario(s: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        mapear_char_sem_acento(c, &mut out);
    }
    out
}

fn normalizar_chave_glossario(s: &str) -> String {
    normalizar_chars_glossario(s).into_iter().collect()
}

fn mapear_char_sem_acento(c: char, out: &mut Vec<char>) {
    if ('\u{0300}'..='\u{036F}').contains(&c) {
        return;
    }
    let mapped = match c {
        'Á' | 'À' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'á' | 'à' | 'â' | 'ã' | 'ä' | 'å' => 'a',
        'É' | 'È' | 'Ê' | 'Ë' | 'é' | 'è' | 'ê' | 'ë' => 'e',
        'Í' | 'Ì' | 'Î' | 'Ï' | 'í' | 'ì' | 'î' | 'ï' => 'i',
        'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'ø' => 'o',
        'Ú' | 'Ù' | 'Û' | 'Ü' | 'ú' | 'ù' | 'û' | 'ü' => 'u',
        'Ç' | 'ç' => 'c',
        'Ñ' | 'ñ' => 'n',
        'Ý' | 'Ÿ' | 'ý' | 'ÿ' => 'y',
        other => {
            for lc in other.to_lowercase() {
                if !('\u{0300}'..='\u{036F}').contains(&lc) {
                    out.push(lc);
                }
            }
            return;
        }
    };
    out.push(mapped);
}

struct CharNormalizado {
    ch: char,
    orig_ini: usize,
    orig_fim: usize,
}

fn normalizar_com_mapa_bytes(texto: &str) -> Vec<CharNormalizado> {
    let mut mapa: Vec<CharNormalizado> = Vec::with_capacity(texto.len());
    let mut tmp = Vec::with_capacity(4);
    for (byte_idx, ch) in texto.char_indices() {
        let fim = byte_idx.saturating_add(ch.len_utf8());
        if ('\u{0300}'..='\u{036F}').contains(&ch) {
            if let Some(ultimo) = mapa.last_mut() {
                ultimo.orig_fim = fim;
            }
            continue;
        }
        tmp.clear();
        mapear_char_sem_acento(ch, &mut tmp);
        for &nc in &tmp {
            mapa.push(CharNormalizado {
                ch: nc,
                orig_ini: byte_idx,
                orig_fim: fim,
            });
        }
    }
    mapa
}

/// Aplica substituição determinística pós-transcrição respeitando fronteiras de palavra Unicode e
/// capitalização canônica sem nenhum fatiamento inseguro em UTF-8 (`C5-37.3`).
pub fn aplicar_glossario_pos_transcricao(
    texto: &str,
    termos_efetivos: &[TermoGlossario],
) -> String {
    if texto.is_empty() || termos_efetivos.is_empty() {
        return texto.to_owned();
    }

    // Constrói lista de regras `(padrao_chars, termo_canonico, prioridade_termo)` ordenada por
    // comprimento decrescente (longest-match-first) e desempate por prioridade (pessoa->area->global).
    let mut regras: Vec<(Vec<char>, &str, usize)> = Vec::new();
    for (prio, termo) in termos_efetivos.iter().enumerate() {
        let mut candidatos: Vec<&str> = Vec::with_capacity(1 + termo.variacoes.len());
        candidatos.push(termo.termo_canonico.as_str());
        for v in &termo.variacoes {
            candidatos.push(v.as_str());
        }
        for cand in candidatos {
            let norm = normalizar_chars_glossario(cand);
            if !norm.is_empty() {
                regras.push((norm, termo.termo_canonico.as_str(), prio));
            }
        }
    }
    regras.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.2.cmp(&b.2)));

    let norm_texto = normalizar_com_mapa_bytes(texto);
    if norm_texto.is_empty() {
        return texto.to_owned();
    }

    let mut saida = String::with_capacity(texto.len());
    let mut cursor_orig: usize = 0;
    let mut i: usize = 0;

    while i < norm_texto.len() {
        let mut casou: Option<(usize, &str)> = None;

        // Só tenta casar quando a posição atual está em fronteira esquerda de palavra (ou início de padrão não-palavra).
        let esq_palavra_anterior = i > 0 && eh_char_palavra_unicode(norm_texto[i - 1].ch);

        for (padrao, canonico, _) in &regras {
            let plen = padrao.len();
            if i.saturating_add(plen) > norm_texto.len() {
                continue;
            }
            let padrao_inicia_palavra = eh_char_palavra_unicode(padrao[0]);
            if padrao_inicia_palavra && esq_palavra_anterior {
                continue;
            }
            let padrao_termina_palavra = eh_char_palavra_unicode(padrao[plen - 1]);
            let dir_palavra_seguinte =
                i + plen < norm_texto.len() && eh_char_palavra_unicode(norm_texto[i + plen].ch);
            if padrao_termina_palavra && dir_palavra_seguinte {
                continue;
            }
            let coincide = padrao
                .iter()
                .enumerate()
                .all(|(k, &pc)| norm_texto[i + k].ch == pc);
            if coincide {
                casou = Some((plen, *canonico));
                break;
            }
        }

        if let Some((plen, canonico)) = casou {
            let orig_ini = norm_texto[i].orig_ini;
            let orig_fim = norm_texto[i + plen - 1].orig_fim;
            if orig_ini >= cursor_orig
                && texto.is_char_boundary(cursor_orig)
                && texto.is_char_boundary(orig_ini)
                && texto.is_char_boundary(orig_fim)
            {
                if let Some(antes) = texto.get(cursor_orig..orig_ini) {
                    saida.push_str(antes);
                }
                saida.push_str(canonico);
                cursor_orig = orig_fim;
            }
            i = i.saturating_add(plen);
        } else {
            i = i.saturating_add(1);
        }
    }

    if cursor_orig <= texto.len()
        && texto.is_char_boundary(cursor_orig)
        && let Some(resto) = texto.get(cursor_orig..)
    {
        saida.push_str(resto);
    }

    saida
}

// =========================================================================
// 6. Fronteira `CM-28`/`CM-33.2` e `GET`/`PUT /api/v1/config/ditado` (C5-38)
// =========================================================================

/// Origem de entrada de uma mensagem produzida a partir de ditado (`C5-38.2`, `CM-33.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemEntradaMensagem {
    App,
    Ditado,
}

/// Metadados normativos de envio pós-transcrição (`C5-38.2`, `CM-28`, `CM-33.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadadosEnvioDitado {
    pub origem_entrada: OrigemEntradaMensagem,
    pub auxiliado_por_ditado: bool,
    pub valido_como_prova_dois_passos: bool,
    pub valido_para_nivel3: bool,
}

/// Classifica envio originado de ditado (`C5-38.2`):
/// - Revisado visualmente na tela aberta + toque explícito em `Enviar`: `origem_entrada = "app"`,
///   `auxiliado_por_ditado = true` (pode cumprir prova 2 passos, **nunca** Nível 3);
/// - Sem revisão prévia: `origem_entrada = "ditado"` (**nunca** prova 2 passos nem Nível 3).
pub const fn classificar_envio_ditado(
    revisado_visualmente_e_toque_enviar: bool,
) -> MetadadosEnvioDitado {
    if revisado_visualmente_e_toque_enviar {
        MetadadosEnvioDitado {
            origem_entrada: OrigemEntradaMensagem::App,
            auxiliado_por_ditado: true,
            valido_como_prova_dois_passos: true,
            valido_para_nivel3: false,
        }
    } else {
        MetadadosEnvioDitado {
            origem_entrada: OrigemEntradaMensagem::Ditado,
            auxiliado_por_ditado: true,
            valido_como_prova_dois_passos: false,
            valido_para_nivel3: false,
        }
    }
}

/// Resposta estruturada de `POST /api/v1/ditado/transcrever` (`C5-38.1`): inclui `M-73` e jamais
/// envia mensagem automaticamente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaTranscricaoDitado {
    pub pedido_id: String,
    pub texto: String,
    pub duracao_ms: u64,
    pub motor_usado: MotorDitadoEfetivo,
    pub idioma: String,
    pub sinais_texto: Vec<TipoSinalTexto>,
    pub envio_automatico_permitido: bool,
}

pub fn montar_resposta_transcricao_ditado(
    pedido_id: &str,
    texto_bruto: &str,
    glossario_efetivo: &[TermoGlossario],
    duracao_ms: u64,
    motor_usado: MotorDitadoEfetivo,
    idioma: &str,
) -> RespostaTranscricaoDitado {
    let texto = match motor_usado {
        MotorDitadoEfetivo::Local => {
            aplicar_glossario_pos_transcricao(texto_bruto, glossario_efetivo)
        }
        MotorDitadoEfetivo::Externo => texto_bruto.to_owned(),
    };
    let sinais_texto = tipos_sinais_texto(&texto);
    RespostaTranscricaoDitado {
        pedido_id: pedido_id.to_owned(),
        texto,
        duracao_ms,
        motor_usado,
        idioma: idioma.to_owned(),
        sinais_texto,
        envio_automatico_permitido: false,
    }
}

/// Projeção segura devolvida por `GET /api/v1/config/ditado` (`C5-38.3`): **nunca** contém o valor
/// da chave externa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaGetConfigDitado {
    pub modo: ModoDitado,
    pub motor_efetivo: Option<MotorDitadoEfetivo>,
    pub idioma_padrao: String,
    pub modelo_local_disponivel: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provedor_externo: Option<String>,
    pub chave_configurada: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origem_chave: Option<String>,
    pub ociosidade_min: u32,
    pub etag: String,
}

/// Pedido de atualização administrativa `PUT /api/v1/config/ditado` (`C5-38.3`, `DIT-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoAtualizarConfigDitado {
    pub modo: ModoDitado,
    pub idioma_padrao: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provedor_externo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_externo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nova_chave_externa: Option<String>,
    #[serde(default)]
    pub remover_chave_externa: bool,
    #[serde(default = "ociosidade_ditado_padrao")]
    pub ociosidade_min: u32,
    pub etag_base: String,
}

const fn ociosidade_ditado_padrao() -> u32 {
    DITADO_OCIOSIDADE_PADRAO_MIN
}

/// Resultado validado pronto para persistência em `ditado_config` (sem expor valor em claro).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDitadoValidada {
    pub modo: ModoDitado,
    pub idioma_padrao: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provedor_externo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_externo: Option<String>,
    pub ociosidade_min: u32,
    pub alterar_chave_cofre: bool,
    pub remover_chave_cofre: bool,
}

fn validar_tag_idioma(idioma: &str) -> Result<String, ErroC5> {
    let t = idioma.trim();
    if t.len() < 2 || t.len() > 35 || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(ErroC5::invalido(
            "ditado.idioma_invalido",
            "idioma_padrao deve ser uma tag BCP-47 simples (ex.: pt-BR).",
        ));
    }
    Ok(t.to_owned())
}

/// Valida `PUT /api/v1/config/ditado` (`C5-38.3`, `DIT-08`):
/// - Exige `administrador` + `tipo_ator == pessoa` + aparelho `admin` + confirmação Nível 3 (`403`);
/// - Confere `etag_base` em tempo constante (`409` em conflito);
/// - Valida `ociosidade_min` (`1..=60`), `idioma_padrao` e URL externa via SSRF `R12`;
/// - Exige teste prévio bem-sucedido da nova chave externa antes de salvar (`502`, sem vazar chave).
pub fn validar_atualizacao_config_ditado(
    ctx: &ContextoAutorizacaoC5,
    pedido: &PedidoAtualizarConfigDitado,
    etag_atual: &str,
    teste_chave_externa_ok: Option<bool>,
) -> Result<ConfigDitadoValidada, ErroC5> {
    validar_autorizacao_c5(ctx, TipoOperacaoC5::Nivel3Administrativa, false, false)?;

    let etag_base = pedido.etag_base.trim();
    if etag_base.is_empty() {
        return Err(ErroC5::invalido(
            "ditado.etag_obrigatorio",
            "etag_base é obrigatório para atualizar a configuração de ditado.",
        ));
    }
    if !igualdade_tempo_constante(etag_base.as_bytes(), etag_atual.trim().as_bytes()) {
        return Err(ErroC5::conflito(
            "ditado.conflito_versao",
            "Configuração de ditado foi alterada concorrentemente.",
        )
        .com_detalhes(json!({ "etag_atual": etag_atual })));
    }

    if !(DITADO_OCIOSIDADE_MIN_MIN..=DITADO_OCIOSIDADE_MAX_MIN).contains(&pedido.ociosidade_min) {
        return Err(ErroC5::invalido(
            "ditado.ociosidade_invalida",
            "ociosidade_min deve estar entre 1 e 60 minutos.",
        ));
    }
    let idioma_padrao = validar_tag_idioma(&pedido.idioma_padrao)?;

    let provedor_externo = match pedido.provedor_externo.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(p) => {
            if p.len() > 64 || contem_controle_ou_m73(p) {
                return Err(ErroC5::invalido(
                    "ditado.provedor_invalido",
                    "Nome de provedor externo inválido.",
                ));
            }
            Some(p.to_owned())
        }
    };

    let endpoint_externo = match pedido.endpoint_externo.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(url) => Some(validar_url_https_r12(
            url,
            true,
            "ditado.endpoint_ssrf_bloqueado",
        )?),
    };

    let mut alterar_chave_cofre = false;
    if let Some(chave) = pedido.nova_chave_externa.as_deref() {
        if chave.is_empty()
            || chave.len() > 8_192
            || chave.contains('\r')
            || chave.contains('\n')
            || chave.contains('\0')
        {
            return Err(ErroC5::invalido(
                "ditado.chave_invalida",
                "Chave externa deve ser linha única válida entre 1 e 8.192 bytes.",
            ));
        }
        // DIT-08: toda nova chave externa DEVE ser testada com sucesso antes de ser persistida.
        if teste_chave_externa_ok != Some(true) {
            return Err(ErroC5::gateway_ruim(
                "ditado.teste_chave_falhou",
                "Falha ao validar a chave no provedor externo de ditado; nenhuma alteração foi gravada.",
            ));
        }
        alterar_chave_cofre = true;
    }

    Ok(ConfigDitadoValidada {
        modo: pedido.modo,
        idioma_padrao,
        provedor_externo,
        endpoint_externo,
        ociosidade_min: pedido.ociosidade_min,
        alterar_chave_cofre,
        remover_chave_cofre: pedido.remover_chave_externa && !alterar_chave_cofre,
    })
}
