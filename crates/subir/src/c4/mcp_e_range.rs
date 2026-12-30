#![forbid(unsafe_code)]

//! Domínio puro do Caderno 4 — MCP de App por Sessão, Prova Criptográfica da Última Mensagem
//! Humana (`APP-32`/`APP-33`/`CM-28`), HTTP `Range 206` com ETag Forte sem `W/` (`CM-34`),
//! Prévia HTML Isolada no Domínio 2 (`ARQ-16`/`C5-15.2/.3`) e Migração Segura `VACUUM INTO` (`P9`):
//! - `C4-23`: vínculos MCP por conversa (`<= 5` ativos, TTL `12 h`, lista fechada de ferramentas);
//! - `C4-24`: prova criptográfica HMAC-SHA256 da última mensagem humana, anti-replay LRU `O(1)`
//!   e regra do turno diferente com comparação numérica de cursor `g1:<n>`;
//! - `C4-32`: parser e validador estrito `Range 206`, `If-Range` (ETag forte sem `W/`), `416`,
//!   política de navegação e controle de concorrência de streams;
//! - `C4-33`: derivação de rótulo `pv<26b32>`, bilhete efêmero `__Host-previa_*`, `CSP_PREVIA_ISOLADA`
//!   e bloqueio `C5-07`/travessia sem oráculo;
//! - `C4-35`: plano determinístico de migração via `VACUUM INTO`, verificação pós-migração e
//!   idempotência `2×`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use nucleo_arquivos_eventos::c5::validar_id_area;
use nucleo_arquivos_eventos::c5::versoes::{ClassificacaoCaminho, classificar_caminho_relativo};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::c4::ciclo_vida_e_ponte::{
    MapaExpiravelLru, SegredoZeroizado, zerar_array_anti_dse, zerar_vec_anti_dse,
};
use crate::c4::dominios_e_proxy::{
    AlvoCookieSessao, ClasseRotaCsp, formatar_set_cookie_sessao, gerar_cabecalhos_seguros,
};
use crate::c4::manifesto_e_acesso::{
    ContaAcessoApp, EscopoAcesso, MIN_SEGREDO_HMAC_BYTES, ManifestoApp, NONCE_IDENTIDADE_BYTES,
    PapelBaseApp, PapelConta, PoliticaAppAcesso, eh_pasta_privada_app_valida, resolver_papel_app,
    validar_manifesto_app,
};
use crate::c4::publicados::{
    ModoPublicado, ResultadoExposicaoPublicado, VisibilidadePublicado,
    eh_caminho_proibido_publicado,
};
use crate::c4::{
    ERRO_ACESSO_NAO_AUTENTICADO, ERRO_ACESSO_SOMENTE_APPS, ERRO_APP_ACESSO_NEGADO,
    ERRO_HOSPEDAGEM_CAMINHO_INVALIDO, ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
    ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO, ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA, ErroC4,
    codificar_base64url_sem_padding, codificar_hex, contem_segmento_ponto,
    decodificar_base64url_sem_padding, eh_hex_minusculo_exato, hmac_sha256, igual_tempo_constante,
    igual_tempo_constante_32, sha256_hex, tem_controle_c0_c1, tem_controle_ou_m73,
    validar_slug_com_max,
};

// ── Códigos canônicos de erro (`C4-23..C4-24`, `C4-32..C4-33`, `C4-35`) ─────────────────────

pub const ERRO_APP_MCP_DESABILITADO: &str = "app.mcp_desabilitado";
pub const ERRO_APP_LIMITE_MCP_CONVERSA: &str = "app.limite_mcp_conversa";
pub const ERRO_APP_MCP_FERRAMENTA_NAO_DECLARADA: &str = "app.mcp_ferramenta_nao_declarada";
pub const ERRO_APP_MCP_CONVERSA_NAO_LIBERADA: &str = "app.mcp_conversa_nao_liberada";
pub const ERRO_APP_MCP_VINCULO_INVALIDO: &str = "app.mcp_vinculo_invalido";
pub const ERRO_APP_MCP_PROVA_HUMANA_INVALIDA: &str = "app.mcp_prova_humana_invalida";
pub const ERRO_APP_MCP_PROVA_HUMANA_EXPIRADA: &str = "app.mcp_prova_humana_expirada";
pub const ERRO_APP_MCP_PROVA_HUMANA_REPLAY: &str = "app.mcp_prova_humana_replay";
pub const ERRO_APP_MCP_MESMO_TURNO: &str = "app.mcp_mesmo_turno";
pub const ERRO_APP_MCP_CURSOR_INVALIDO: &str = "app.mcp_cursor_invalido";

pub const ERRO_RANGE_NAO_SATISFAZIVEL: &str = "midia.range_nao_satisfazivel";
pub const ERRO_RANGE_LIMITE_STREAMS: &str = "midia.limite_streams";
pub const ERRO_RANGE_RLIMIT_INSUFICIENTE: &str = "midia.rlimit_insuficiente";

pub const ERRO_PREVIA_INDISPONIVEL: &str = "previa.indisponivel";
pub const ERRO_PREVIA_COLISAO_ROTULO: &str = "previa.colisao_rotulo";
pub const ERRO_PREVIA_BILHETE_INVALIDO: &str = "previa.bilhete_invalido";
pub const ERRO_PREVIA_NAO_ENCONTRADA: &str = "previa.nao_encontrada";
pub const ERRO_PREVIA_ESTADO_GRANDE: &str = "previa.estado_grande_demais";

pub const ERRO_MIGRACAO_PLANO_INVALIDO: &str = "migracao.plano_invalido";
pub const ERRO_MIGRACAO_INTEGRIDADE_FALHOU: &str = "migracao.integridade_falhou";
pub const ERRO_MIGRACAO_NAO_IDEMPOTENTE: &str = "migracao.nao_idempotente";

// ── Constantes normativas ───────────────────────────────────────────────────────────────────

/// TTL de vínculo MCP por conversa (`12 horas = 43.200 s`, `C4-23.2`).
pub const MCP_VINCULO_TTL_S: i64 = 12 * 3_600;
/// Teto rígido de apps vinculados simultaneamente por conversa (`5`, `C4-23.2`).
pub const MCP_MAX_APPS_POR_CONVERSA: usize = 5;
/// Entropia do token de sessão MCP (`256 bits`, `C4-23.3`).
pub const MCP_TOKEN_SESSAO_BYTES: usize = 32;

/// Cabeçalho exclusivo da camada MCP (`C4-24.1`).
pub const CABECALHO_MCP_CONTEXTO: &str = "x-nucleo-mcp-contexto";
/// TTL padrão e máximo da prova humana MCP (`60 s`, `C4-24.1`).
pub const TTL_PROVA_HUMANA_PADRAO_S: i64 = 60;
pub const TTL_PROVA_HUMANA_MAX_S: i64 = 60;
/// Capacidade LRU padrão do cache anti-replay de provas humanas.
pub const CAPACIDADE_PROVA_HUMANA_LRU: usize = 4_096;

/// Parâmetros normativos de streaming `Range 206` (`C4-32.1`).
pub const RANGE_BLOCO_LEITURA_BYTES: usize = 64 * 1024;
pub const RANGE_IDLE_TIMEOUT_S: u64 = 60;
pub const RANGE_MAX_STREAMS_SESSAO_OU_IP: usize = 8;
pub const RANGE_MAX_STREAMS_GLOBAIS: usize = 64;
pub const RANGE_FATOR_RLIMIT_NOFILE: usize = 4;

/// Parâmetros normativos da Prévia HTML Isolada no Domínio 2 (`C4-33`, `C5-15.2/.3`).
pub const PREVIA_PREFIXO_ROTULO: &str = "pv";
pub const PREVIA_ROTULO_BASE32_LEN: usize = 26;
pub const PREVIA_ROTULO_TOTAL_LEN: usize = 28;
pub const PREVIA_TTL_MAX_S: i64 = 12 * 3_600;
pub const PREVIA_OCIOSIDADE_MAX_S: i64 = 10 * 60;
pub const PREVIA_ESTADO_MAX_BYTES: usize = 1024 * 1024;
pub const PREVIA_BILHETE_TTL_MIN_S: i64 = 30;
pub const PREVIA_BILHETE_TTL_PADRAO_S: i64 = 45;
pub const PREVIA_BILHETE_TTL_MAX_S: i64 = 60;

/// Política `CSP_PREVIA_ISOLADA` canônica (`CADERNO-5` `C5-15.3`, `C4-33.3`).
pub const CSP_PREVIA_ISOLADA: &str = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; media-src 'self' blob:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-src 'none'; worker-src 'none'; object-src 'none'; manifest-src 'none'; frame-ancestors 'none'";

/// Política `Permissions-Policy` obrigatória na prévia isolada (`C5-15.3`).
pub const PERMISSIONS_POLICY_PREVIA_ISOLADA: &str = "camera=(), microphone=(), geolocation=(), usb=(), serial=(), hid=(), bluetooth=(), payment=(), clipboard-read=()";

/// Permissões octais de migração SQLite (`C4-35.1`) e isolamento de pastas de dados.
pub const MODO_STAGING_MIGRACAO_OCTAL: u32 = 0o700;
pub const MODO_DB_COMPARTILHADO_AREA_OCTAL: u32 = 0o660;
pub const MODO_DB_PRIVADO_OCTAL: u32 = 0o600;
pub const MODO_DIR_COMPARTILHADO_AREA_OCTAL: u32 = 0o770;
pub const MODO_ARQ_COMPARTILHADO_AREA_OCTAL: u32 = 0o660;
pub const MODO_DIR_PRIVADO_PESSOA_OCTAL: u32 = 0o700;
pub const MODO_ARQ_PRIVADO_PESSOA_OCTAL: u32 = 0o600;

// ── C4-23: MCP de App por sessão de conversa (`APP-31`, `APP-32`, `APP-35`) ─────────────────

/// Ferramenta declarada na lista fechada de um servidor MCP de app (`C4-23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct DefinicaoFerramentaMcp {
    pub nome: String,
    pub descricao: String,
    #[serde(default)]
    pub exige_prova_humana: bool,
    /// Lista fechada de papéis do app autorizados a chamar esta ferramenta (vazia = todos com acesso).
    #[serde(default)]
    pub papeis_permitidos: Vec<String>,
}

/// Vínculo ativo de um app MCP numa conversa (`apps_mcp_vinculos`, `C4-23.2/.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct VinculoMcpConversa {
    pub conversa_id: String,
    pub app_slug: String,
    pub pessoa: String,
    pub papel_no_app: String,
    pub token_sessao_hash_sha256: String,
    pub liberar_conversas_app: bool,
    pub ferramentas_declaradas: Vec<DefinicaoFerramentaMcp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instrucoes_rel: Option<String>,
    pub instrucoes_injetadas: bool,
    pub criado_em: i64,
    pub renovado_em: i64,
    pub expira_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revogado_em: Option<i64>,
}

/// Resultado de criação/renovação de vínculo MCP (token em claro em [`SegredoZeroizado`]).
#[derive(Clone, PartialEq, Eq)]
pub struct VinculoMcpEmitido {
    pub token_sessao_claro: SegredoZeroizado,
    pub vinculo: VinculoMcpConversa,
    /// As instruções de app são conteúdo de terceiro: quem consumir esta marca e injetar as
    /// instruções no turno tem de passar o texto por `nucleo_codemode::cercar_conteudo_terceiro`
    /// (F0b,; guarda em `crates/servico/tests/f0b_guarda_cerca.rs`).
    pub injetar_instrucoes_neste_turno: bool,
}

impl fmt::Debug for VinculoMcpEmitido {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VinculoMcpEmitido")
            .field("token_sessao_claro", &"[REDACTED]")
            .field("vinculo", &self.vinculo)
            .field(
                "injetar_instrucoes_neste_turno",
                &self.injetar_instrucoes_neste_turno,
            )
            .finish()
    }
}

/// Solicitação de vinculação de app MCP à conversa (`C4-23.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct SolicitacaoVinculoMcp {
    pub conversa_id: String,
    pub app_slug: String,
    pub pessoa: String,
    pub mcp_habilitado: bool,
    pub liberar_conversas_app: bool,
    pub conta: ContaAcessoApp,
    pub politica_app: PoliticaAppAcesso,
    #[serde(default)]
    pub acesso_base: Option<PapelBaseApp>,
    #[serde(default)]
    pub papel_custom: Option<String>,
    pub ferramentas_declaradas: Vec<DefinicaoFerramentaMcp>,
    #[serde(default)]
    pub instrucoes_rel: Option<String>,
}

fn eh_nome_ferramenta_mcp_valido(nome: &str) -> bool {
    (1..=64).contains(&nome.len())
        && nome
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn eh_instrucoes_rel_seguro(rel: &str) -> bool {
    if rel.is_empty()
        || rel.len() > 240
        || rel.starts_with('/')
        || rel.contains("..")
        || rel.contains('\\')
        || rel.contains("//")
        || tem_controle_ou_m73(rel)
        || eh_caminho_proibido_publicado(rel)
    {
        return false;
    }
    matches!(
        classificar_caminho_relativo(rel),
        Ok(ClassificacaoCaminho::Comum)
    )
}

/// Gerenciador puro de vínculos MCP por sessão de conversa (`C4-23`), impondo teto de `5` apps
/// ativos não vencidos por conversa (`O(1)` por conversa com poda de chaves vazias), TTL de `12 h`,
/// lista fechada de ferramentas e revogação imediata.
#[derive(Debug, Clone, Default)]
pub struct GerenciadorVinculosMcp {
    vinculos: HashMap<(String, String), VinculoMcpConversa>,
    por_conversa: HashMap<String, Vec<String>>,
}

impl GerenciadorVinculosMcp {
    pub fn novo() -> Self {
        Self::default()
    }

    pub fn conversas_indexadas(&self) -> usize {
        self.por_conversa.len()
    }

    /// Conta todos os vínculos da conversa ainda não revogados e não expirados (`agora < expira_em`),
    /// inclusive sob recuo de relógio (`agora < renovado_em`), impedindo bypass do teto de `5` apps.
    pub fn ativos_na_conversa(&self, conversa_id: &str, agora_unix_s: i64) -> usize {
        let Some(slugs) = self.por_conversa.get(conversa_id) else {
            return 0;
        };
        slugs
            .iter()
            .filter(|slug| {
                self.vinculos
                    .get(&(conversa_id.to_owned(), (*slug).clone()))
                    .is_some_and(|v| vinculo_mcp_ocupa_cota(v, agora_unix_s))
            })
            .count()
    }

    fn podar_conversa_vazios(&mut self, conversa_id: &str, agora_unix_s: i64) {
        let mut manter = Vec::new();
        if let Some(slugs) = self.por_conversa.remove(conversa_id) {
            for slug in slugs {
                let chave = (conversa_id.to_owned(), slug.clone());
                let ocupa = self
                    .vinculos
                    .get(&chave)
                    .is_some_and(|v| vinculo_mcp_ocupa_cota(v, agora_unix_s));
                if ocupa {
                    manter.push(slug);
                } else {
                    self.vinculos.remove(&chave);
                }
            }
        }
        if !manter.is_empty() {
            self.por_conversa.insert(conversa_id.to_owned(), manter);
        }
    }

    /// Cria ou renova o vínculo `(conversa_id, app_slug)` (`ON CONFLICT DO UPDATE` na 5ª vaga,
    /// vínculos vencidos não consomem cota, `C4-23.2`).
    pub fn vincular_ou_renovar(
        &mut self,
        sol: &SolicitacaoVinculoMcp,
        agora_unix_s: i64,
    ) -> Result<VinculoMcpEmitido, ErroC4> {
        // Guarda `so_apps` antes de consultar flags do app, eliminando oráculo de estado MCP.
        if sol.conta.escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroC4::proibido(
                ERRO_ACESSO_SOMENTE_APPS,
                "Conta somente_apps não pode vincular MCP em conversas.",
            )
            .com_regra("C4-37"));
        }
        if !sol.mcp_habilitado {
            return Err(ErroC4::proibido(
                ERRO_APP_MCP_DESABILITADO,
                "Servidor MCP desabilitado no manifesto deste app.",
            )
            .com_regra("C4-23.1"));
        }
        if !sol.liberar_conversas_app {
            return Err(ErroC4::proibido(
                ERRO_APP_MCP_CONVERSA_NAO_LIBERADA,
                "App não possui permissão liberar_conversas_app habilitada.",
            )
            .com_regra("C4-23.1"));
        }
        if !validar_slug_com_max(&sol.app_slug, 32)
            || sol.conversa_id.trim().is_empty()
            || sol.conversa_id.len() > 128
            || tem_controle_ou_m73(&sol.conversa_id)
            || sol.pessoa.trim().is_empty()
            || tem_controle_ou_m73(&sol.pessoa)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MCP_VINCULO_INVALIDO,
                "Parâmetros de conversa/app/pessoa inválidos para vínculo MCP.",
            )
            .com_regra("C4-23.2"));
        }

        // Valida acesso da pessoa ao app (`C4-12`).
        let papel_no_app = resolver_papel_app(
            &sol.conta,
            &sol.politica_app,
            sol.acesso_base,
            sol.papel_custom.as_deref(),
        )?;

        if sol.ferramentas_declaradas.is_empty() {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MCP_FERRAMENTA_NAO_DECLARADA,
                "Lista de ferramentas declaradas do MCP não pode ser vazia.",
            )
            .com_regra("C4-23.3"));
        }
        for f in &sol.ferramentas_declaradas {
            if !eh_nome_ferramenta_mcp_valido(&f.nome) || tem_controle_ou_m73(&f.descricao) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_MCP_FERRAMENTA_NAO_DECLARADA,
                    format!("Ferramenta MCP inválida: \"{}\".", f.nome),
                )
                .com_regra("C4-23.3"));
            }
        }
        if let Some(instr) = sol.instrucoes_rel.as_deref()
            && !eh_instrucoes_rel_seguro(instr)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MCP_VINCULO_INVALIDO,
                "mcp.instrucoes_rel inválido ou bloqueado por C5-07.",
            )
            .com_regra("C4-23.2"));
        }

        self.podar_conversa_vazios(&sol.conversa_id, agora_unix_s);
        let chave = (sol.conversa_id.clone(), sol.app_slug.clone());
        let ja_ocupa_cota_mesmo = self
            .vinculos
            .get(&chave)
            .is_some_and(|v| vinculo_mcp_ocupa_cota(v, agora_unix_s));

        if !ja_ocupa_cota_mesmo
            && self.ativos_na_conversa(&sol.conversa_id, agora_unix_s) >= MCP_MAX_APPS_POR_CONVERSA
        {
            return Err(ErroC4::entidade_improcesavel(
                ERRO_APP_LIMITE_MCP_CONVERSA,
                format!(
                    "Conversa atingiu o limite de {MCP_MAX_APPS_POR_CONVERSA} apps MCP vinculados simultaneamente."
                ),
            )
            .com_regra("C4-23.2"));
        }

        // Gera credencial efêmera de sessão (256 bits CSPRNG, salva só SHA-256).
        let mut entropia = [0u8; MCP_TOKEN_SESSAO_BYTES];
        getrandom::fill(&mut entropia).map_err(|_| {
            ErroC4::erro_interno(
                ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
                "Falha de entropia CSPRNG para token de sessão MCP.",
            )
            .com_regra("C4-23.3")
        })?;
        let token_str = codificar_base64url_sem_padding(&entropia);
        zerar_array_anti_dse(&mut entropia);
        let token_hash = sha256_hex(token_str.as_bytes());

        let anterior = self.vinculos.get(&chave);
        let injetar_instrucoes =
            sol.instrucoes_rel.is_some() && !anterior.is_some_and(|a| a.instrucoes_injetadas);
        let criado_em = anterior.map_or(agora_unix_s, |a| a.criado_em);

        let vinculo = VinculoMcpConversa {
            conversa_id: sol.conversa_id.clone(),
            app_slug: sol.app_slug.clone(),
            pessoa: sol.pessoa.clone(),
            papel_no_app,
            token_sessao_hash_sha256: token_hash,
            liberar_conversas_app: sol.liberar_conversas_app,
            ferramentas_declaradas: sol.ferramentas_declaradas.clone(),
            instrucoes_rel: sol.instrucoes_rel.clone(),
            instrucoes_injetadas: anterior.is_some_and(|a| a.instrucoes_injetadas)
                || injetar_instrucoes,
            criado_em,
            renovado_em: agora_unix_s,
            expira_em: agora_unix_s.saturating_add(MCP_VINCULO_TTL_S),
            revogado_em: None,
        };
        self.vinculos.insert(chave, vinculo.clone());
        let lista = self
            .por_conversa
            .entry(sol.conversa_id.clone())
            .or_default();
        if !lista.iter().any(|s| s == &sol.app_slug) {
            lista.push(sol.app_slug.clone());
        }

        Ok(VinculoMcpEmitido {
            token_sessao_claro: SegredoZeroizado::novo(token_str),
            vinculo,
            injetar_instrucoes_neste_turno: injetar_instrucoes,
        })
    }

    /// Filtra `tools/list` pelo papel efetivo da pessoa no app (`C4-23.3`).
    pub fn listar_ferramentas_autorizadas(
        &self,
        conversa_id: &str,
        app_slug: &str,
        pessoa: &str,
        token_sessao: &str,
        agora_unix_s: i64,
    ) -> Result<Vec<DefinicaoFerramentaMcp>, ErroC4> {
        let vinculo =
            self.validar_acesso_vinculo(conversa_id, app_slug, pessoa, token_sessao, agora_unix_s)?;
        Ok(vinculo
            .ferramentas_declaradas
            .iter()
            .filter(|f| {
                f.papeis_permitidos.is_empty()
                    || f.papeis_permitidos
                        .iter()
                        .any(|p| p == &vinculo.papel_no_app)
            })
            .cloned()
            .collect())
    }

    /// Valida chamada `tools/call` contra `(conversa_id, pessoa, app_slug, papel_no_app)`,
    /// permissão `liberar_conversas_app`, token de sessão em tempo constante e lista fechada de
    /// ferramentas declaradas (`C4-23`).
    pub fn validar_chamada_ferramenta(
        &self,
        conversa_id: &str,
        app_slug: &str,
        pessoa: &str,
        token_sessao: &str,
        ferramenta: &str,
        agora_unix_s: i64,
    ) -> Result<DefinicaoFerramentaMcp, ErroC4> {
        let vinculo =
            self.validar_acesso_vinculo(conversa_id, app_slug, pessoa, token_sessao, agora_unix_s)?;
        let Some(def) = vinculo
            .ferramentas_declaradas
            .iter()
            .find(|f| f.nome == ferramenta)
        else {
            return Err(ErroC4::proibido(
                ERRO_APP_MCP_FERRAMENTA_NAO_DECLARADA,
                format!("Ferramenta \"{ferramenta}\" não consta na lista declarada do app."),
            )
            .com_regra("C4-23.3"));
        };
        if !def.papeis_permitidos.is_empty()
            && !def
                .papeis_permitidos
                .iter()
                .any(|p| p == &vinculo.papel_no_app)
        {
            return Err(ErroC4::proibido(
                ERRO_APP_ACESSO_NEGADO,
                format!(
                    "Papel \"{}\" não tem permissão para executar ferramenta \"{ferramenta}\".",
                    vinculo.papel_no_app
                ),
            )
            .com_regra("C4-23.3"));
        }
        Ok(def.clone())
    }

    /// Revoga imediatamente todos os vínculos da conversa (`sessao.fechar`, `C4-23.3`) e poda
    /// as chaves do índice e do mapa principal.
    pub fn revogar_conversa(&mut self, conversa_id: &str, _agora_unix_s: i64) -> usize {
        let mut n = 0usize;
        if let Some(slugs) = self.por_conversa.remove(conversa_id) {
            for slug in slugs {
                if self
                    .vinculos
                    .remove(&(conversa_id.to_owned(), slug))
                    .is_some()
                {
                    n += 1;
                }
            }
        }
        n
    }

    /// Revoga imediatamente os vínculos de `(pessoa, app_slug)` (ou toda a pessoa se `app_slug`
    /// for `None`), podando entradas vazias em `por_conversa`.
    pub fn revogar_pessoa(
        &mut self,
        pessoa: &str,
        app_slug: Option<&str>,
        _agora_unix_s: i64,
    ) -> usize {
        let mut removidos = 0usize;
        let chaves_remover: Vec<(String, String)> = self
            .vinculos
            .iter()
            .filter(|(_, v)| v.pessoa == pessoa && app_slug.is_none_or(|slug| v.app_slug == slug))
            .map(|(k, _)| k.clone())
            .collect();
        for (conv, slug) in chaves_remover {
            if self
                .vinculos
                .remove(&(conv.clone(), slug.clone()))
                .is_some()
            {
                removidos += 1;
            }
            if let Some(lista) = self.por_conversa.get_mut(&conv) {
                lista.retain(|s| s != &slug);
                if lista.is_empty() {
                    self.por_conversa.remove(&conv);
                }
            }
        }
        removidos
    }

    fn validar_acesso_vinculo(
        &self,
        conversa_id: &str,
        app_slug: &str,
        pessoa: &str,
        token_sessao: &str,
        agora_unix_s: i64,
    ) -> Result<&VinculoMcpConversa, ErroC4> {
        let Some(vinculo) = self
            .vinculos
            .get(&(conversa_id.to_owned(), app_slug.to_owned()))
        else {
            return Err(ErroC4::nao_autenticado(
                ERRO_APP_MCP_VINCULO_INVALIDO,
                "Vínculo MCP inexistente para esta conversa e app.",
            )
            .com_regra("C4-23.3"));
        };
        if !vinculo.liberar_conversas_app {
            return Err(ErroC4::proibido(
                ERRO_APP_MCP_CONVERSA_NAO_LIBERADA,
                "Permissão liberar_conversas_app desabilitada para este app.",
            )
            .com_regra("C4-23.1"));
        }
        if !vinculo_mcp_vigente(vinculo, agora_unix_s) {
            return Err(ErroC4::nao_autenticado(
                ERRO_APP_MCP_VINCULO_INVALIDO,
                "Vínculo MCP expirado, revogado ou fora da janela temporal.",
            )
            .com_regra("C4-23.3"));
        }
        if vinculo.pessoa != pessoa {
            return Err(ErroC4::proibido(
                ERRO_APP_MCP_VINCULO_INVALIDO,
                "Vínculo MCP pertence a outra pessoa.",
            )
            .com_regra("C4-23.3"));
        }
        let hash_fornecido = sha256_hex(token_sessao.as_bytes());
        if !igual_tempo_constante(
            hash_fornecido.as_bytes(),
            vinculo.token_sessao_hash_sha256.as_bytes(),
        ) {
            return Err(ErroC4::nao_autenticado(
                ERRO_APP_MCP_VINCULO_INVALIDO,
                "Token de sessão MCP inválido.",
            )
            .com_regra("C4-23.3"));
        }
        Ok(vinculo)
    }
}

/// Indica se o vínculo ainda ocupa vaga no teto de `5` apps por conversa (não revogado e
/// `agora_unix_s < expira_em`, impedindo bypass da cota sob recuo de relógio).
fn vinculo_mcp_ocupa_cota(v: &VinculoMcpConversa, agora_unix_s: i64) -> bool {
    v.revogado_em.is_none() && agora_unix_s < v.expira_em
}

fn vinculo_mcp_vigente(v: &VinculoMcpConversa, agora_unix_s: i64) -> bool {
    v.revogado_em.is_none()
        && v.expira_em > v.renovado_em
        && v.expira_em.saturating_sub(v.renovado_em) <= MCP_VINCULO_TTL_S
        && agora_unix_s >= v.renovado_em
        && agora_unix_s < v.expira_em
}

// ── C4-24: Prova Criptográfica da Última Mensagem Humana (`APP-32`, `APP-33`, `CM-28`) ──────

/// Origem da mensagem avaliada sob `CM-28.4` (`C4-24.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemEntradaMensagem {
    App,
    Rotina,
    Webhook,
    Sistema,
    FilaOffline,
    Notificacao,
    Ditado,
    Compartilhar,
    /// Mensagem de ajuste enviada por botão flutuante em página publicada (`visibilidade = 'time'`).
    /// Nunca conta como confirmação humana Nível 3 / A4 (`CM-28.4`).
    PublicadoAjuste,
}

/// Tipo do ator autor da mensagem (`C4-24.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtorMensagem {
    Pessoa,
    Servico,
    Agente,
    Sistema,
}

/// Cursor versionado global `g1:<n>` com comparação estritamente numérica (`C4-24.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CursorGlobalG1 {
    pub geracao: u32,
    pub seq: u64,
}

/// Analisa estritamente `g<geracao>:<seq>` (ex.: `"g1:48210"`), impedindo comparação
/// lexicográfica onde `"g1:1000" < "g1:999"` (`C4-24.3`).
pub fn parsear_cursor_global(cursor: &str) -> Result<CursorGlobalG1, ErroC4> {
    let Some(resto) = cursor.strip_prefix('g') else {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_CURSOR_INVALIDO,
            format!("Cursor global inválido (esperado g1:<n>): \"{cursor}\"."),
        )
        .com_regra("C4-24.3"));
    };
    let Some((gen_str, seq_str)) = resto.split_once(':') else {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_CURSOR_INVALIDO,
            format!("Cursor global sem separador ':': \"{cursor}\"."),
        )
        .com_regra("C4-24.3"));
    };
    if gen_str.is_empty()
        || seq_str.is_empty()
        || (gen_str.len() > 1 && gen_str.starts_with('0'))
        || (seq_str.len() > 1 && seq_str.starts_with('0'))
        || !gen_str.bytes().all(|b| b.is_ascii_digit())
        || !seq_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_CURSOR_INVALIDO,
            format!("Componentes numéricos inválidos ou com zeros à esquerda no cursor global: \"{cursor}\"."),
        )
        .com_regra("C4-24.3"));
    }
    let geracao: u32 = gen_str.parse().map_err(|_| {
        ErroC4::entrada_invalida(
            ERRO_APP_MCP_CURSOR_INVALIDO,
            "Geração do cursor global fora da faixa u32.",
        )
        .com_regra("C4-24.3")
    })?;
    let seq: u64 = seq_str.parse().map_err(|_| {
        ErroC4::entrada_invalida(
            ERRO_APP_MCP_CURSOR_INVALIDO,
            "Sequência do cursor global fora da faixa u64.",
        )
        .com_regra("C4-24.3")
    })?;
    if geracao == 0 {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_CURSOR_INVALIDO,
            "Geração do cursor global deve ser >= 1.",
        )
        .com_regra("C4-24.3"));
    }
    Ok(CursorGlobalG1 { geracao, seq })
}

/// Bloco `ultima_mensagem_humana` incluído somente quando todas as 4 invariantes `CM-28.4` valem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct UltimaMensagemHumana {
    pub evento_seq_global: String,
    pub mensagem_humana_id: String,
    pub origem_entrada: OrigemEntradaMensagem,
    pub criado_em: i64,
    pub texto_sha256: String,
    pub texto: String,
}

/// Candidata a última mensagem humana avaliada pelo servidor antes de emitir prova ou contexto MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct EntradaMensagemHumana {
    pub tipo_ator: TipoAtorMensagem,
    pub origem_entrada: OrigemEntradaMensagem,
    pub aparelho_online_desbloqueado: bool,
    pub visto_ate_evento_id_validado: bool,
    pub entrega_sincrona: bool,
    pub evento_seq_global: String,
    pub mensagem_humana_id: String,
    pub criado_em: i64,
    pub texto: String,
}

/// Aplica rigorosamente a invariante `CM-28.4` (`C4-24.2`): devolve `Some(UltimaMensagemHumana)`
/// **somente** se `tipo_ator == pessoa`, `origem_entrada == app`, aparelho online desbloqueado,
/// `visto_ate_evento_id` validado, entrega síncrona e cursor `g1:<n>` válido. Em qualquer turno
/// de rotina, webhook, sistema, `fila_offline`, `notificacao`, `ditado`, `compartilhar` ou
/// `publicado_ajuste`, devolve `None` (`"ultima_mensagem_humana": null`).
pub fn avaliar_elegibilidade_ultima_mensagem_humana(
    entrada: &EntradaMensagemHumana,
) -> Option<UltimaMensagemHumana> {
    if entrada.tipo_ator != TipoAtorMensagem::Pessoa
        || entrada.origem_entrada != OrigemEntradaMensagem::App
        || !entrada.aparelho_online_desbloqueado
        || !entrada.visto_ate_evento_id_validado
        || !entrada.entrega_sincrona
        || entrada.mensagem_humana_id.trim().is_empty()
        || tem_controle_ou_m73(&entrada.mensagem_humana_id)
        || entrada.texto.is_empty()
    {
        return None;
    }
    if parsear_cursor_global(&entrada.evento_seq_global).is_err() {
        return None;
    }

    Some(UltimaMensagemHumana {
        evento_seq_global: entrada.evento_seq_global.clone(),
        mensagem_humana_id: entrada.mensagem_humana_id.clone(),
        origem_entrada: OrigemEntradaMensagem::App,
        criado_em: entrada.criado_em,
        texto_sha256: sha256_hex(entrada.texto.as_bytes()),
        texto: entrada.texto.clone(),
    })
}

/// Valida as invariantes `CM-28.4` sobre um bloco `ultima_mensagem_humana` presente (`Some`),
/// recusando origem diferente de `App` (como `Ditado`), cursor inválido ou `texto_sha256` falso.
fn validar_ultima_mensagem_humana_cm28(msg: &UltimaMensagemHumana) -> Result<(), ErroC4> {
    if msg.origem_entrada != OrigemEntradaMensagem::App {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "ultima_mensagem_humana exige origem_entrada == app (CM-28.4).",
        )
        .com_regra("C4-24.2"));
    }
    if msg.mensagem_humana_id.trim().is_empty()
        || tem_controle_ou_m73(&msg.mensagem_humana_id)
        || msg.texto.is_empty()
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "ultima_mensagem_humana possui mensagem_humana_id ou texto inválido (CM-28.4).",
        )
        .com_regra("C4-24.2"));
    }
    parsear_cursor_global(&msg.evento_seq_global)?;
    let hash_real = sha256_hex(msg.texto.as_bytes());
    if !eh_hex_minusculo_exato(&msg.texto_sha256, 64)
        || !igual_tempo_constante(msg.texto_sha256.as_bytes(), hash_real.as_bytes())
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "texto_sha256 de ultima_mensagem_humana é inválido ou diverge do texto (CM-28.4).",
        )
        .com_regra("C4-24.2"));
    }
    Ok(())
}

/// Regra do turno diferente (`APP-33`, `C4-24.3`): confirma que uma ação preparada no turno `T`
/// está sendo confirmada em turno distinto `T' != T` por uma `ultima_mensagem_humana` não nula
/// com `criado_em > preparado_em` e comparação **numérica estrita** de `<n>` em `"g1:<n>"`
/// (na mesma geração, garantindo `"g1:1000" > "g1:999"`).
pub fn validar_regra_turno_diferente(
    turno_preparacao: &str,
    preparado_em: i64,
    preparado_seq_global: &str,
    turno_confirmacao: &str,
    ultima_msg: Option<&UltimaMensagemHumana>,
) -> Result<(), ErroC4> {
    let Some(msg) = ultima_msg else {
        return Err(ErroC4::proibido(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Confirmação de ação em 2 passos exige ultima_mensagem_humana elegível (CM-28).",
        )
        .com_regra("C4-24.3"));
    };
    validar_ultima_mensagem_humana_cm28(msg)?;
    if turno_preparacao.trim().is_empty()
        || turno_confirmacao.trim().is_empty()
        || turno_confirmacao == turno_preparacao
    {
        return Err(ErroC4::proibido(
            ERRO_APP_MCP_MESMO_TURNO,
            "Uma mensagem no mesmo turno T da preparação nunca pode confirmar a ação (APP-33).",
        )
        .com_regra("C4-24.3"));
    }
    if msg.criado_em <= preparado_em {
        return Err(ErroC4::proibido(
            ERRO_APP_MCP_MESMO_TURNO,
            "ultima_mensagem_humana.criado_em deve ser estritamente posterior a preparado_em.",
        )
        .com_regra("C4-24.3"));
    }
    let cursor_prep = parsear_cursor_global(preparado_seq_global)?;
    let cursor_conf = parsear_cursor_global(&msg.evento_seq_global)?;
    if cursor_conf.geracao != cursor_prep.geracao || cursor_conf.seq <= cursor_prep.seq {
        return Err(ErroC4::proibido(
            ERRO_APP_MCP_MESMO_TURNO,
            "evento_seq_global da confirmação deve ser numericamente maior que preparado_seq_global na mesma geração.",
        )
        .com_regra("C4-24.3"));
    }
    Ok(())
}

/// Payload assinado do cabeçalho `x-nucleo-mcp-contexto` (`C4-24.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PayloadMcpContexto {
    pub v: u8,
    pub app: String,
    pub pessoa: String,
    pub papel: PapelConta,
    pub papel_app: String,
    pub sessao_id: String,
    pub turno_id: String,
    pub origem_turno: String,
    pub ultima_mensagem_humana: Option<UltimaMensagemHumana>,
    pub iat: i64,
    pub expira_em: i64,
    pub nonce: String,
}

/// Emite o cabeçalho `x-nucleo-mcp-contexto: <payload_b64>.<sig_b64>` assinado com o
/// `segredo_hmac` exclusivo do app (`TTL <= 60 s`, `C4-24.1`), validando `CM-28.4` sempre que
/// `ultima_mensagem_humana` estiver presente.
pub fn emitir_cabecalho_mcp_contexto(
    payload: &PayloadMcpContexto,
    segredo_hmac: &[u8],
) -> Result<SegredoZeroizado, ErroC4> {
    if segredo_hmac.len() < MIN_SEGREDO_HMAC_BYTES
        || payload.v != 1
        || !validar_slug_com_max(&payload.app, 32)
        || payload.nonce.is_empty()
        || payload.expira_em <= payload.iat
        || payload.expira_em.saturating_sub(payload.iat) > TTL_PROVA_HUMANA_MAX_S
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Payload de x-nucleo-mcp-contexto inválido ou fora do TTL de 60 s.",
        )
        .com_regra("C4-24.1"));
    }
    if let Some(ref msg) = payload.ultima_mensagem_humana {
        validar_ultima_mensagem_humana_cm28(msg)?;
    }
    let mut json_bytes = serde_json::to_vec(payload).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Falha ao serializar x-nucleo-mcp-contexto.",
        )
        .com_regra("C4-24.1")
    })?;
    let payload_b64 = codificar_base64url_sem_padding(&json_bytes);
    zerar_vec_anti_dse(&mut json_bytes);

    let mut mac = hmac_sha256(segredo_hmac, payload_b64.as_bytes());
    let sig_b64 = codificar_base64url_sem_padding(&mac);
    zerar_array_anti_dse(&mut mac);

    Ok(SegredoZeroizado::novo(format!("{payload_b64}.{sig_b64}")))
}

/// Verifica assinatura HMAC-SHA256 em tempo constante, invariantes `CM-28.4` (quando
/// `ultima_mensagem_humana` for `Some`) e validade temporal **fail-closed**
/// (inclusive sob recuo de relógio!) do cabeçalho `x-nucleo-mcp-contexto` (`C4-24.1`).
pub fn verificar_cabecalho_mcp_contexto(
    cabecalho: &str,
    slug_esperado: &str,
    segredo_hmac: &[u8],
    agora_unix_s: i64,
) -> Result<PayloadMcpContexto, ErroC4> {
    let (payload_bytes, _) = verificar_envelope_hmac_b64(cabecalho, segredo_hmac, "C4-24.1")?;
    let payload: PayloadMcpContexto = serde_json::from_slice(&payload_bytes).map_err(|_| {
        ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "JSON inválido em x-nucleo-mcp-contexto.",
        )
        .com_regra("C4-24.1")
    })?;

    if payload.v != 1
        || payload.app != slug_esperado
        || payload.nonce.is_empty()
        || payload.expira_em <= payload.iat
        || payload.expira_em.saturating_sub(payload.iat) > TTL_PROVA_HUMANA_MAX_S
        || agora_unix_s < payload.iat
        || agora_unix_s > payload.expira_em
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_EXPIRADA,
            "Contexto MCP expirado, sob recuo de relógio ou destinado a outro app.",
        )
        .com_regra("C4-24.1"));
    }

    if let Some(ref msg) = payload.ultima_mensagem_humana {
        validar_ultima_mensagem_humana_cm28(msg)
            .map_err(|e| ErroC4::nao_autenticado(e.codigo, e.mensagem).com_regra("C4-24.2"))?;
    }

    Ok(payload)
}

/// Payload da prova criptográfica de uso único vinculada à última mensagem humana (`APP-32`/`APP-33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PayloadProvaHumana {
    pub v: u8,
    pub conversa_id: String,
    pub mensagem_humana_id: String,
    pub hash_texto_humano: String,
    pub evento_seq_global: String,
    pub tipo_ator: TipoAtorMensagem,
    pub origem_entrada: OrigemEntradaMensagem,
    pub pessoa: String,
    pub app_slug: String,
    pub ferramenta: String,
    pub emitido_em: i64,
    pub expira_em: i64,
    pub nonce: String,
}

/// Prova criptográfica assinada (`Debug` redigido `[REDACTED]` + zeragem anti-DSE).
#[derive(Clone, PartialEq, Eq)]
pub struct ProvaHumanaAssinada {
    pub token: SegredoZeroizado,
    pub prova_hash_sha256: String,
    pub payload: PayloadProvaHumana,
}

impl fmt::Debug for ProvaHumanaAssinada {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvaHumanaAssinada")
            .field("token", &"[REDACTED]")
            .field("prova_hash_sha256", &self.prova_hash_sha256)
            .field("conversa_id", &self.payload.conversa_id)
            .field("app_slug", &self.payload.app_slug)
            .field("ferramenta", &self.payload.ferramenta)
            .finish()
    }
}

/// Contexto esperado para verificação estrita de [`ProvaHumanaAssinada`] (`APP-32`/`APP-33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ContextoEsperadoProvaHumana {
    pub conversa_id: String,
    pub pessoa: String,
    pub app_slug: String,
    pub ferramenta: String,
    #[serde(default)]
    pub mensagem_humana_id_esperada: Option<String>,
    #[serde(default)]
    pub hash_texto_esperado: Option<String>,
}

/// Emite prova criptográfica HMAC-SHA256 da última mensagem humana vinculada a
/// `(conversa_id, mensagem_humana_id, hash_texto_humano, pessoa, app_slug, ferramenta, emitido_em, expira_em)`.
/// Recusa fail-closed se a última mensagem não satisfizer `CM-28.4` (`tipo_ator != pessoa` ou
/// `origem_entrada != app`).
#[allow(clippy::too_many_arguments)]
pub fn emitir_prova_humana(
    entrada_msg: &EntradaMensagemHumana,
    conversa_id: &str,
    pessoa: &str,
    app_slug: &str,
    ferramenta: &str,
    segredo_hmac: &[u8],
    agora_unix_s: i64,
    ttl_s: Option<i64>,
) -> Result<ProvaHumanaAssinada, ErroC4> {
    if segredo_hmac.len() < MIN_SEGREDO_HMAC_BYTES {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Segredo HMAC deve ter ao menos 32 bytes.",
        )
        .com_regra("C4-24.1"));
    }
    let ttl = ttl_s.unwrap_or(TTL_PROVA_HUMANA_PADRAO_S);
    if !(1..=TTL_PROVA_HUMANA_MAX_S).contains(&ttl) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            format!("TTL da prova humana deve estar entre 1 e {TTL_PROVA_HUMANA_MAX_S} s."),
        )
        .com_regra("C4-24.1"));
    }
    if conversa_id.trim().is_empty()
        || tem_controle_ou_m73(conversa_id)
        || pessoa.trim().is_empty()
        || tem_controle_ou_m73(pessoa)
        || !validar_slug_com_max(app_slug, 32)
        || !eh_nome_ferramenta_mcp_valido(ferramenta)
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Parâmetros de vínculo da prova humana inválidos.",
        )
        .com_regra("C4-24.1"));
    }

    let Some(elegivel) = avaliar_elegibilidade_ultima_mensagem_humana(entrada_msg) else {
        return Err(ErroC4::proibido(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Última mensagem não é humana elegível (exige tipo_ator == pessoa e origem_entrada == app online).",
        )
        .com_regra("C4-24.2"));
    };

    let mut nonce_bytes = [0u8; NONCE_IDENTIDADE_BYTES];
    getrandom::fill(&mut nonce_bytes).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
            "Falha de entropia CSPRNG para nonce da prova humana.",
        )
        .com_regra("C4-24.1")
    })?;
    let nonce = codificar_base64url_sem_padding(&nonce_bytes);
    zerar_array_anti_dse(&mut nonce_bytes);

    let payload = PayloadProvaHumana {
        v: 1,
        conversa_id: conversa_id.to_owned(),
        mensagem_humana_id: elegivel.mensagem_humana_id,
        hash_texto_humano: elegivel.texto_sha256,
        evento_seq_global: elegivel.evento_seq_global,
        tipo_ator: TipoAtorMensagem::Pessoa,
        origem_entrada: OrigemEntradaMensagem::App,
        pessoa: pessoa.to_owned(),
        app_slug: app_slug.to_owned(),
        ferramenta: ferramenta.to_owned(),
        emitido_em: agora_unix_s,
        expira_em: agora_unix_s.saturating_add(ttl),
        nonce,
    };

    let mut json_bytes = serde_json::to_vec(&payload).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Falha ao serializar prova humana.",
        )
        .com_regra("C4-24.1")
    })?;
    let payload_b64 = codificar_base64url_sem_padding(&json_bytes);
    zerar_vec_anti_dse(&mut json_bytes);

    let mut mac = hmac_sha256(segredo_hmac, payload_b64.as_bytes());
    let sig_b64 = codificar_base64url_sem_padding(&mac);
    zerar_array_anti_dse(&mut mac);

    let token_str = format!("{payload_b64}.{sig_b64}");
    let prova_hash_sha256 = sha256_hex(token_str.as_bytes());

    Ok(ProvaHumanaAssinada {
        token: SegredoZeroizado::novo(token_str),
        prova_hash_sha256,
        payload,
    })
}

/// Verificador com consumo único (anti-replay) em LRU `O(1)` amortizado e relógio **fail-closed**
/// sob recuo de relógio (`APP-32`/`APP-33`, `C4-24`).
#[derive(Debug, Clone)]
pub struct VerificadorProvaHumanaLru {
    consumidas: MapaExpiravelLru<String, ()>,
}

impl VerificadorProvaHumanaLru {
    pub fn novo(capacidade_max: usize) -> Self {
        Self {
            consumidas: MapaExpiravelLru::novo(capacidade_max),
        }
    }

    pub fn provas_consumidas_ativas(&self) -> usize {
        self.consumidas.len()
    }

    /// Verifica e consome (uso único) uma prova criptográfica de última mensagem humana (`C4-24`):
    /// recusa fail-closed se HMAC inválido, JSON forjado, `tipo_ator != pessoa`, `origem_entrada != app`,
    /// expirada, **recuo de relógio (`agora < emitido_em`)**, divergência de `(conversa_id, pessoa,
    /// app_slug, ferramenta)` ou **replay (`409`)**.
    pub fn verificar_e_consumir(
        &mut self,
        prova_token: &str,
        esperado: &ContextoEsperadoProvaHumana,
        segredo_hmac: &[u8],
        agora_unix_s: i64,
    ) -> Result<PayloadProvaHumana, ErroC4> {
        let (payload_bytes, prova_hash) =
            verificar_envelope_hmac_b64(prova_token, segredo_hmac, "C4-24.2")?;

        let payload: PayloadProvaHumana = serde_json::from_slice(&payload_bytes).map_err(|_| {
            ErroC4::nao_autenticado(
                ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
                "Payload JSON inválido na prova criptográfica humana.",
            )
            .com_regra("C4-24.2")
        })?;

        if payload.v != 1
            || payload.tipo_ator != TipoAtorMensagem::Pessoa
            || payload.origem_entrada != OrigemEntradaMensagem::App
            || !eh_hex_minusculo_exato(&payload.hash_texto_humano, 64)
            || payload.nonce.is_empty()
            || parsear_cursor_global(&payload.evento_seq_global).is_err()
        {
            return Err(ErroC4::proibido(
                ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
                "Prova humana não satisfaz invariante CM-28 (tipo_ator == pessoa e origem_entrada == app).",
            )
            .com_regra("C4-24.2"));
        }

        // Relógio estritamente fail-closed: recuo de relógio (`agora < emitido_em`) ou expiração recusam!
        let ttl = payload.expira_em.saturating_sub(payload.emitido_em);
        if payload.expira_em <= payload.emitido_em
            || ttl > TTL_PROVA_HUMANA_MAX_S
            || agora_unix_s < payload.emitido_em
            || agora_unix_s > payload.expira_em
        {
            return Err(ErroC4::nao_autenticado(
                ERRO_APP_MCP_PROVA_HUMANA_EXPIRADA,
                "Prova humana expirada ou inválida sob recuo de relógio.",
            )
            .com_regra("C4-24.2"));
        }

        // Vínculo estrito a conversa, pessoa, app e ferramenta (+ mensagem/hash se informados).
        let msg_ok = esperado
            .mensagem_humana_id_esperada
            .as_deref()
            .is_none_or(|m| m == payload.mensagem_humana_id);
        let hash_ok = esperado.hash_texto_esperado.as_deref().is_none_or(|h| {
            igual_tempo_constante(h.as_bytes(), payload.hash_texto_humano.as_bytes())
        });

        if payload.conversa_id != esperado.conversa_id
            || payload.pessoa != esperado.pessoa
            || payload.app_slug != esperado.app_slug
            || payload.ferramenta != esperado.ferramenta
            || !msg_ok
            || !hash_ok
        {
            return Err(ErroC4::proibido(
                ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
                "Prova humana vinculada a outra conversa, pessoa, app ou ferramenta.",
            )
            .com_regra("C4-24.2"));
        }

        // Anti-replay de uso único em LRU `O(1)` (retém ao menos até `expira_em + TTL_MAX`).
        if self.consumidas.contem_ativo(&prova_hash, agora_unix_s) {
            return Err(ErroC4::conflito(
                ERRO_APP_MCP_PROVA_HUMANA_REPLAY,
                "Prova humana já consumida (replay bloqueado).",
            )
            .com_regra("C4-24.2"));
        }
        let retencao_ate = payload.expira_em.saturating_add(TTL_PROVA_HUMANA_MAX_S);
        self.consumidas.inserir(
            prova_hash,
            (),
            payload.emitido_em,
            retencao_ate,
            agora_unix_s,
        );

        Ok(payload)
    }
}

fn verificar_envelope_hmac_b64(
    token: &str,
    segredo_hmac: &[u8],
    regra: &str,
) -> Result<(Vec<u8>, String), ErroC4> {
    if segredo_hmac.len() < MIN_SEGREDO_HMAC_BYTES || token.is_empty() {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Token assinado ausente ou segredo HMAC inválido.",
        )
        .com_regra(regra));
    }
    let Some((payload_b64, sig_b64)) = token.split_once('.') else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Formato inválido de token assinado.",
        )
        .com_regra(regra));
    };
    if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Segmentos inválidos em token assinado.",
        )
        .com_regra(regra));
    }
    let Some(sig_vec) = decodificar_base64url_sem_padding(sig_b64) else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Assinatura base64url inválida.",
        )
        .com_regra(regra));
    };
    let Ok(sig_arr): Result<[u8; 32], _> = sig_vec.try_into() else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Assinatura HMAC deve conter exatamente 32 bytes.",
        )
        .com_regra(regra));
    };

    let mut esperado = hmac_sha256(segredo_hmac, payload_b64.as_bytes());
    let valido = igual_tempo_constante_32(&esperado, &sig_arr);
    zerar_array_anti_dse(&mut esperado);

    if !valido {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Assinatura HMAC-SHA256 inválida.",
        )
        .com_regra(regra));
    }
    let Some(payload_bytes) = decodificar_base64url_sem_padding(payload_b64) else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Payload base64url inválido.",
        )
        .com_regra(regra));
    };

    Ok((payload_bytes, sha256_hex(token.as_bytes())))
}

// ── C4-32: HTTP `Range 206` com ETag forte sem `W/` e política de navegação (`CM-34`) ───────

/// Metadados de `fstat(fd)` usados na geração da ETag forte sem `W/` (`C4-32.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct MetadadosArquivoFstat {
    pub dev: u64,
    pub ino: u64,
    pub tamanho: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

/// Gera a **ETag forte** (nunca com prefixo `W/`) no formato normativo `C4-32.1`:
/// `"<dev>-<ino>-<size>-<mtime_ns>-<ctime_ns>"`.
pub fn gerar_etag_forte(meta: &MetadadosArquivoFstat) -> String {
    format!(
        "\"{}-{}-{}-{}-{}\"",
        meta.dev, meta.ino, meta.tamanho, meta.mtime_ns, meta.ctime_ns
    )
}

/// Valida que a string representa estritamente uma **ETag forte** RFC 9110 (rejeitando `W/` e `w/`).
pub fn eh_etag_forte_valida(etag: &str) -> bool {
    let t = etag.trim();
    if t.starts_with("W/") || t.starts_with("w/") {
        return false;
    }
    let Some(miolo) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    !miolo.is_empty() && !miolo.contains('"') && !tem_controle_c0_c1(miolo)
}

/// Intervalo de bytes inclusivo `[inicio, fim]` validado contra o tamanho total do arquivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IntervaloBytes {
    pub inicio: u64,
    pub fim: u64,
}

impl IntervaloBytes {
    /// Quantidade exata de bytes a transmitir (`fim - inicio + 1`).
    pub const fn comprimento(self) -> u64 {
        self.fim.saturating_sub(self.inicio).saturating_add(1)
    }

    /// Formata `Content-Range: bytes <inicio>-<fim>/<total>` (`C4-32.1`).
    pub fn formatar_content_range(self, total: u64) -> String {
        format!("bytes {}-{}/{total}", self.inicio, self.fim)
    }
}

/// Resultado da análise de `Range: bytes=...` segundo RFC 9110 §14.2 e `C4-32.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoParseRange {
    /// Intervalo único sintaticamente válido e satisfazível (`206 Partial Content`).
    Intervalo(IntervaloBytes),
    /// Sintaxe inválida ou unidade desconhecida (`"bytes=abc"`, `"bytes=1-2-3"`, `"bytes=-"`,
    /// `"items=0-5"`, `"malformed"`, `"bytes=10-5"`, espaços internos `"bytes=0 - 1"`):
    /// o servidor ignora `Range` e responde `200 OK` completo (RFC 9110 §14.2 / `C4-32.1`).
    SintaxeInvalidaIgnorar,
}

/// Parser estrito de cabeçalho `Range: bytes=...` (RFC 9110 §14.2 + `C4-32.1`):
/// - suporta exclusivamente intervalo único: `bytes=start-end`, `bytes=start-` e `bytes=-suffix`;
/// - sintaxe inválida, unidade diferente de `bytes`, intervalo invertido (`start > end`) ou
///   espaços internos (`"bytes=0 - 1"`) retornam `Ok(DecisaoParseRange::SintaxeInvalidaIgnorar)`
///   para que o servidor ignore `Range` e responda `200 OK`;
/// - recusa com `Err(416 Range Not Satisfiable)` (`Content-Range: bytes */<total>`):
///   multi-range / ranges sobrepostos (`,`), arquivo de `0` bytes com `Range` sintaticamente válido,
///   `start >= total` e sufixo `-0`.
pub fn parsear_range_bytes(
    cabecalho_range: &str,
    total_bytes: u64,
) -> Result<DecisaoParseRange, ErroC4> {
    let erro_416 = |msg: &str| {
        ErroC4::nova(
            416,
            ERRO_RANGE_NAO_SATISFAZIVEL,
            format!("{msg} (Content-Range: bytes */{total_bytes})"),
            false,
            Some("C4-32.1"),
        )
    };

    let trimmed = cabecalho_range.trim();
    let Some((unidade, espec)) = trimmed.split_once('=') else {
        return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
    };
    // RFC 9110 §14.1.1: `ranges-specifier = range-unit "=" range-set` (sem espaços em `unidade`).
    if !unidade.eq_ignore_ascii_case("bytes") || espec.is_empty() {
        return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
    }

    // Multi-range / ranges sobrepostos (`C4-32.1`): sempre `416` (nunca `multipart/byteranges`).
    if espec.contains(',') {
        return Err(erro_416("Multi-range recusado em C4-32.1"));
    }

    let Some((inicio_str, fim_str)) = espec.split_once('-') else {
        return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
    };
    // Rejeita segundo hífen (`bytes=1-2-3`) sem `.trim()` em `inicio_str`/`fim_str`
    // (espaços internos como `"bytes=0 - 1"` ou `"bytes= 0-1"` caem como sintaxe inválida -> `200`).
    if fim_str.contains('-') {
        return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
    }

    match (inicio_str.is_empty(), fim_str.is_empty()) {
        // `bytes=-` -> sintaxe inválida (ignorar e devolver `200`)
        (true, true) => Ok(DecisaoParseRange::SintaxeInvalidaIgnorar),
        // `bytes=-suffix`
        (true, false) => {
            if !fim_str.bytes().all(|b| b.is_ascii_digit()) {
                return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
            }
            let Ok(sufixo) = fim_str.parse::<u64>() else {
                return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
            };
            if sufixo == 0 || total_bytes == 0 {
                return Err(erro_416(
                    "Sufixo -0 ou arquivo de 0 bytes não satisfazível em Range",
                ));
            }
            let inicio = total_bytes.saturating_sub(sufixo);
            let fim = total_bytes - 1;
            Ok(DecisaoParseRange::Intervalo(IntervaloBytes { inicio, fim }))
        }
        // `bytes=start-`
        (false, true) => {
            if !inicio_str.bytes().all(|b| b.is_ascii_digit()) {
                return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
            }
            let Ok(inicio) = inicio_str.parse::<u64>() else {
                return Err(erro_416("Início do Range excede tamanho do arquivo"));
            };
            if total_bytes == 0 || inicio >= total_bytes {
                return Err(erro_416(
                    "Início do Range >= tamanho total do arquivo (ou arquivo vazio)",
                ));
            }
            Ok(DecisaoParseRange::Intervalo(IntervaloBytes {
                inicio,
                fim: total_bytes - 1,
            }))
        }
        // `bytes=start-end`
        (false, false) => {
            if !inicio_str.bytes().all(|b| b.is_ascii_digit())
                || !fim_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
            }
            let (Ok(inicio), Ok(fim_solicitado)) =
                (inicio_str.parse::<u64>(), fim_str.parse::<u64>())
            else {
                return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
            };
            // RFC 9110 §14.1.2: int-range com last-pos < first-pos é sintaxe inválida -> `200`.
            if inicio > fim_solicitado {
                return Ok(DecisaoParseRange::SintaxeInvalidaIgnorar);
            }
            if total_bytes == 0 || inicio >= total_bytes {
                return Err(erro_416(
                    "Início do Range >= tamanho total do arquivo (ou arquivo vazio)",
                ));
            }
            let fim = fim_solicitado.min(total_bytes - 1);
            Ok(DecisaoParseRange::Intervalo(IntervaloBytes { inicio, fim }))
        }
    }
}

/// Valida `If-Range` exigindo estritamente **ETag forte** (rejeitando `W/"..."` como weak ETag)
/// idêntica à ETag atual do arquivo (`C4-32.1`, RFC 9110 §13.1.5).
pub fn if_range_aceita_parcial(if_range: Option<&str>, etag_forte_atual: &str) -> bool {
    let Some(ir) = if_range.map(str::trim) else {
        return true;
    };
    if !eh_etag_forte_valida(ir) || !eh_etag_forte_valida(etag_forte_atual) {
        return false;
    }
    igual_tempo_constante(ir.as_bytes(), etag_forte_atual.as_bytes())
}

/// Verifica se `If-None-Match` casa com a ETag forte atual (`304 Not Modified`, `C4-32.1`).
pub fn if_none_match_casa(if_none_match: Option<&str>, etag_forte_atual: &str) -> bool {
    let Some(inm) = if_none_match.map(str::trim) else {
        return false;
    };
    if inm == "*" {
        return true;
    }
    inm.split(',').any(|cand| {
        let c = cand.trim();
        let sem_weak = c.strip_prefix("W/").unwrap_or(c);
        sem_weak == etag_forte_atual
    })
}

/// Contexto HTTP de entrega de ativo em publicado ou prévia (`C4-32`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RequisicaoRangeMidia {
    pub metodo: String,
    pub nome_arquivo: String,
    pub tipo_mime: String,
    pub meta_fstat: MetadadosArquivoFstat,
    #[serde(default)]
    pub range: Option<String>,
    #[serde(default)]
    pub if_range: Option<String>,
    #[serde(default)]
    pub if_none_match: Option<String>,
    #[serde(default)]
    pub sec_fetch_site: Option<String>,
    #[serde(default)]
    pub sec_fetch_mode: Option<String>,
    pub exposicao_publicado: Option<ResultadoExposicaoPublicado>,
    #[serde(default)]
    pub forcar_download_attachment: bool,
}

/// Decisão HTTP calculada para uma entrega `Range 206` / `200` / `304` / `416` (`C4-32`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaRangePlanejada {
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intervalo: Option<IntervaloBytes>,
    pub tamanho_bloco_leitura_bytes: usize,
    pub proibir_content_encoding: bool,
    pub remover_todos_cookies: bool,
    pub cabecalhos: BTreeMap<String, String>,
}

fn sanitizar_nome_disposition(nome: &str) -> String {
    let base = nome.rsplit('/').next().unwrap_or("arquivo");
    let mut limpo = String::with_capacity(base.len());
    for c in base.chars() {
        let u = c as u32;
        if u <= 0x1f || (0x7f..=0x9f).contains(&u) || matches!(c, '"' | '\\' | ';') {
            continue;
        }
        limpo.push(c);
    }
    if limpo.is_empty() {
        "arquivo".to_owned()
    } else {
        limpo
    }
}

fn eh_midia_embeddavel(tipo_mime: &str) -> bool {
    let m = tipo_mime.trim().to_ascii_lowercase();
    m.starts_with("video/")
        || m.starts_with("audio/")
        || (m.starts_with("image/") && m != "image/svg+xml")
}

/// Planeja integralmente a resposta HTTP `Range 206` / `200` / `304` / `416` com ETag forte sem
/// `W/`, validação de `If-Range`, `Content-Disposition`, `X-Content-Type-Options: nosniff`,
/// `CORP: same-origin` (ou `cross-origin` somente em mídia pública aprovada sem cookies) e
/// liberação de navegação externa `EM-T3` (`C4-32`).
pub fn avaliar_requisicao_range(
    req: &RequisicaoRangeMidia,
) -> Result<RespostaRangePlanejada, ErroC4> {
    let metodo = req.metodo.trim().to_ascii_uppercase();
    if metodo != "GET" && metodo != "HEAD" {
        return Err(ErroC4::metodo_nao_permitido(
            ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
            "Entrega de mídia Range 206 aceita apenas GET ou HEAD.",
        )
        .com_regra("C4-32.1"));
    }

    let etag_forte = gerar_etag_forte(&req.meta_fstat);
    let total = req.meta_fstat.tamanho;

    let corp_cross_origin = req.exposicao_publicado.as_ref().is_some_and(|exp| {
        exp.visibilidade_efetiva == VisibilidadePublicado::Publico
            && exp.permitir_embed_midia_efetivo
            && eh_midia_embeddavel(&req.tipo_mime)
    });

    let mut cabecalhos = BTreeMap::new();
    cabecalhos.insert("Accept-Ranges".to_owned(), "bytes".to_owned());
    cabecalhos.insert("ETag".to_owned(), etag_forte.clone());
    cabecalhos.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
    cabecalhos.insert(
        "Cross-Origin-Opener-Policy".to_owned(),
        "same-origin".to_owned(),
    );
    cabecalhos.insert(
        "Cross-Origin-Resource-Policy".to_owned(),
        if corp_cross_origin {
            "cross-origin".to_owned()
        } else {
            "same-origin".to_owned()
        },
    );
    cabecalhos.insert(
        "Content-Security-Policy".to_owned(),
        "frame-ancestors 'none'".to_owned(),
    );
    cabecalhos.insert("X-Frame-Options".to_owned(), "DENY".to_owned());

    let nome_seguro = sanitizar_nome_disposition(&req.nome_arquivo);
    let disposition = if req.forcar_download_attachment {
        format!("attachment; filename=\"{nome_seguro}\"")
    } else {
        format!("inline; filename=\"{nome_seguro}\"")
    };
    cabecalhos.insert("Content-Disposition".to_owned(), disposition);

    // 1. `If-None-Match` -> `304 Not Modified` (RFC 9110 §13.2.2).
    if if_none_match_casa(req.if_none_match.as_deref(), &etag_forte) {
        return Ok(RespostaRangePlanejada {
            status: 304,
            intervalo: None,
            tamanho_bloco_leitura_bytes: RANGE_BLOCO_LEITURA_BYTES,
            proibir_content_encoding: false,
            remover_todos_cookies: corp_cross_origin,
            cabecalhos,
        });
    }

    // 2. Avaliação de `Range` + `If-Range` (ETag forte sem `W/`).
    if let Some(range_raw) = req.range.as_deref() {
        let if_range_ok = if_range_aceita_parcial(req.if_range.as_deref(), &etag_forte);
        if if_range_ok {
            match parsear_range_bytes(range_raw, total) {
                Ok(DecisaoParseRange::Intervalo(intervalo)) => {
                    cabecalhos.insert(
                        "Content-Range".to_owned(),
                        intervalo.formatar_content_range(total),
                    );
                    cabecalhos.insert(
                        "Content-Length".to_owned(),
                        intervalo.comprimento().to_string(),
                    );
                    return Ok(RespostaRangePlanejada {
                        status: 206,
                        intervalo: Some(intervalo),
                        tamanho_bloco_leitura_bytes: RANGE_BLOCO_LEITURA_BYTES,
                        proibir_content_encoding: true,
                        remover_todos_cookies: corp_cross_origin,
                        cabecalhos,
                    });
                }
                Ok(DecisaoParseRange::SintaxeInvalidaIgnorar) => {
                    // RFC 9110 §14.2 / C4-32.1: sintaxe inválida de `Range` é ignorada -> `200 OK`.
                }
                Err(_) => {
                    cabecalhos.insert("Content-Range".to_owned(), format!("bytes */{total}"));
                    cabecalhos.insert("Content-Length".to_owned(), "0".to_owned());
                    return Ok(RespostaRangePlanejada {
                        status: 416,
                        intervalo: None,
                        tamanho_bloco_leitura_bytes: RANGE_BLOCO_LEITURA_BYTES,
                        proibir_content_encoding: true,
                        remover_todos_cookies: corp_cross_origin,
                        cabecalhos,
                    });
                }
            }
        }
    }

    // 3. Entrega completa `200 OK` (sem Range ou `If-Range` divergente / weak `W/`).
    cabecalhos.insert("Content-Length".to_owned(), total.to_string());
    Ok(RespostaRangePlanejada {
        status: 200,
        intervalo: None,
        tamanho_bloco_leitura_bytes: RANGE_BLOCO_LEITURA_BYTES,
        proibir_content_encoding: false,
        remover_todos_cookies: corp_cross_origin,
        cabecalhos,
    })
}

/// Controlador puro de concorrência de streams `Range 206` (`8` por sessão/IP, `64` globais,
/// poda imediata de chaves vazias, `C4-32.1`).
#[derive(Debug, Clone, Default)]
pub struct ControladorStreamsRange {
    por_chave: HashMap<String, usize>,
    total_global: usize,
}

impl ControladorStreamsRange {
    pub fn novo() -> Self {
        Self::default()
    }

    pub fn total_global(&self) -> usize {
        self.total_global
    }

    pub fn chaves_ativas(&self) -> usize {
        self.por_chave.len()
    }

    pub fn adquirir(&mut self, chave_sessao_ou_ip: &str) -> Result<(), ErroC4> {
        let atual_chave = self.por_chave.get(chave_sessao_ou_ip).copied().unwrap_or(0);
        if atual_chave >= RANGE_MAX_STREAMS_SESSAO_OU_IP
            || self.total_global >= RANGE_MAX_STREAMS_GLOBAIS
        {
            return Err(ErroC4::muitas_requisicoes(
                ERRO_RANGE_LIMITE_STREAMS,
                "Limite de streams Range 206 simultâneos atingido.",
            )
            .com_regra("C4-32.1"));
        }
        *self
            .por_chave
            .entry(chave_sessao_ou_ip.to_owned())
            .or_insert(0) += 1;
        self.total_global += 1;
        Ok(())
    }

    pub fn liberar(&mut self, chave_sessao_ou_ip: &str) {
        if let Some(qtd) = self.por_chave.get_mut(chave_sessao_ou_ip) {
            if *qtd > 1 {
                *qtd -= 1;
            } else {
                self.por_chave.remove(chave_sessao_ou_ip);
            }
            self.total_global = self.total_global.saturating_sub(1);
        }
    }
}

/// Confere que `RLIMIT_NOFILE >= 4 × RANGE_MAX_STREAMS_GLOBAIS` (`256`, `C4-32.1`).
pub fn validar_rlimit_nofile_streams(rlimit_nofile: usize) -> Result<(), ErroC4> {
    let minimo = RANGE_MAX_STREAMS_GLOBAIS.saturating_mul(RANGE_FATOR_RLIMIT_NOFILE);
    if rlimit_nofile < minimo {
        return Err(ErroC4::indisponivel(
            ERRO_RANGE_RLIMIT_INSUFICIENTE,
            format!("RLIMIT_NOFILE ({rlimit_nofile}) abaixo do mínimo obrigatório ({minimo})."),
        )
        .com_regra("C4-32.1"));
    }
    Ok(())
}

// ── C4-33: Reconciliação da Prévia HTML Isolada no Domínio 2 (`ARQ-16`, `C5-15.2/.3`) ───────

const BASE32_MINUSCULO: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Codifica `16` bytes (`128 bits`) em exatamente `26` caracteres base32 minúsculos RFC 4648 sem padding.
fn codificar_128bits_base32_minusculo(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(PREVIA_ROTULO_BASE32_LEN);
    let mut buffer: u32 = 0;
    let mut bits_no_buffer: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_no_buffer += 8;
        while bits_no_buffer >= 5 {
            bits_no_buffer -= 5;
            let idx = ((buffer >> bits_no_buffer) & 0x1f) as usize;
            out.push(BASE32_MINUSCULO[idx] as char);
        }
    }
    if bits_no_buffer > 0 {
        let idx = ((buffer << (5 - bits_no_buffer)) & 0x1f) as usize;
        out.push(BASE32_MINUSCULO[idx] as char);
    }
    out
}

/// Deriva deterministicamente o rótulo opaco de prévia HTML isolada no Domínio 2 (`C4-33.1`,
/// `C5-15.2`): `"pv"` + 26 caracteres base32 minúsculos dos primeiros 128 bits de
/// `HMAC-SHA256(segredo_previa, pessoa || 0x00 || area_id || 0x00 || pasta_rel_normalizada)`.
pub fn derivar_rotulo_previa_isolada(
    segredo_previa: &[u8],
    pessoa: &str,
    area_id: &str,
    pasta_rel: &str,
) -> Result<String, ErroC4> {
    if segredo_previa.len() < MIN_SEGREDO_HMAC_BYTES {
        return Err(ErroC4::entrada_invalida(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Segredo de prévia isolada deve ter ao menos 32 bytes.",
        )
        .com_regra("C4-33.1"));
    }
    if pessoa.trim().is_empty() || tem_controle_ou_m73(pessoa) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Identificador de pessoa inválido para prévia isolada.",
        )
        .com_regra("C4-33.1"));
    }
    validar_id_area(area_id).map_err(|e| {
        ErroC4::entrada_invalida(ERRO_PREVIA_BILHETE_INVALIDO, e.mensagem).com_regra("C4-33.1")
    })?;

    let pasta_norm = pasta_rel.trim().trim_matches('/');
    if !pasta_norm.is_empty() && !caminho_previa_confinado_valido(pasta_norm) {
        return Err(ErroC4::nao_encontrado(
            ERRO_PREVIA_NAO_ENCONTRADA,
            "Pasta de prévia isolada inválida ou bloqueada por C5-07.",
        )
        .com_regra("C4-33.3"));
    }

    let mut msg = Vec::with_capacity(pessoa.len() + area_id.len() + pasta_norm.len() + 2);
    msg.extend_from_slice(pessoa.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(area_id.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(pasta_norm.as_bytes());

    let mut mac = hmac_sha256(segredo_previa, &msg);
    let mut primeiros_16 = [0u8; 16];
    primeiros_16.copy_from_slice(&mac[..16]);
    zerar_array_anti_dse(&mut mac);

    let b32 = codificar_128bits_base32_minusculo(&primeiros_16);
    zerar_array_anti_dse(&mut primeiros_16);

    Ok(format!("{PREVIA_PREFIXO_ROTULO}{b32}"))
}

/// Verifica formato do rótulo `pv<26b32>` e ausência de colisão com publicados ou apps (`C4-33.2`).
pub fn validar_rotulo_previa_sem_colisao(
    rotulo: &str,
    slugs_publicados: &[String],
    slugs_apps: &[String],
) -> Result<(), ErroC4> {
    let Some(resto) = rotulo.strip_prefix(PREVIA_PREFIXO_ROTULO) else {
        return Err(ErroC4::entrada_invalida(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Rótulo de prévia deve iniciar com prefixo reservado pv.",
        )
        .com_regra("C4-33.2"));
    };
    let ok_b32 = resto.len() == PREVIA_ROTULO_BASE32_LEN
        && resto
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b));
    if !ok_b32 {
        return Err(ErroC4::entrada_invalida(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Rótulo de prévia fora do formato pv<26 base32 minúsculos>.",
        )
        .com_regra("C4-33.2"));
    }
    if slugs_publicados.iter().any(|s| s == rotulo) || slugs_apps.iter().any(|s| s == rotulo) {
        return Err(ErroC4::conflito(
            ERRO_PREVIA_COLISAO_ROTULO,
            "Colisão de rótulo de prévia com slug de publicado ou app.",
        )
        .com_regra("C4-33.2"));
    }
    Ok(())
}

fn hex_nibble_local(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decodificar_porcento_local(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                hex_nibble_local(bytes[i + 1]),
                hex_nibble_local(bytes[i + 2]),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Retorna `true` se o caminho relativo dentro da pasta da prévia estiver estritamente confinado
/// (zero `..`, `%2e`, `%252e`, `%` residual como `%25252e`, `\`, ocultos `.`, `.git` ou trancados `C5-07`).
pub fn caminho_previa_confinado_valido(caminho: &str) -> bool {
    let limpo = caminho.strip_prefix('/').unwrap_or(caminho);
    if limpo.is_empty() || limpo.len() > 1_024 || tem_controle_ou_m73(limpo) {
        return false;
    }
    let dec1 = decodificar_porcento_local(limpo);
    let dec2 = decodificar_porcento_local(&dec1);
    if dec2.contains('%') {
        return false;
    }
    for v in [limpo, dec1.as_str(), dec2.as_str()] {
        if v.starts_with('/')
            || v.contains("..")
            || v.contains("//")
            || v.contains('\\')
            || v.contains(';')
            || tem_controle_c0_c1(v)
            || contem_segmento_ponto(v)
            || v.split('/').any(|s| s.is_empty() || s.starts_with('.'))
            || eh_caminho_proibido_publicado(v)
        {
            return false;
        }
    }
    matches!(
        classificar_caminho_relativo(limpo),
        Ok(ClassificacaoCaminho::Comum)
    ) && matches!(
        classificar_caminho_relativo(&dec2),
        Ok(ClassificacaoCaminho::Comum)
    )
}

/// Registro persistível (armazenado somente como `SHA-256`, zero segredo em claro) do bilhete
/// `One-Time POST Exchange` de prévia isolada (`30..=60 s`, padrão `45 s`, uso único CAS, `C4-33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RegistroBilhetePrevia {
    pub bilhete_hash_sha256: String,
    pub rotulo: String,
    pub host_previa: String,
    pub area_id: String,
    pub caminho_rel: String,
    pub hash_conteudo_sha256: String,
    pub pessoa: String,
    pub emitido_em: i64,
    pub expira_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumido_em: Option<i64>,
}

/// Bilhete `One-Time POST Exchange` emitido para o lançador `/previas/{rotulo}/abrir` (`C4-33.1`).
/// O cookie `__Host-previa_<rotulo>` só é emitido na troca `POST /_nucleo/entrar` via
/// [`consumir_bilhete_previa_isolada`].
#[derive(Clone, PartialEq, Eq)]
pub struct BilhetePreviaEmitido {
    pub bilhete_claro: SegredoZeroizado,
    pub host_previa: String,
    pub url_lancador: String,
    pub registro: RegistroBilhetePrevia,
}

impl fmt::Debug for BilhetePreviaEmitido {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BilhetePreviaEmitido")
            .field("bilhete_claro", &"[REDACTED]")
            .field("host_previa", &self.host_previa)
            .field("url_lancador", &self.url_lancador)
            .field("registro", &self.registro)
            .finish()
    }
}

/// Sessão ativa `__Host-previa_<rotulo>` emitida exclusivamente após consumo CAS do bilhete
/// (`<= 12 h`, ociosidade `<= 10 min`, armazenada apenas como `SHA-256`, `C4-33.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct SessaoPreviaIsolada {
    pub sessao_id_hash_sha256: String,
    pub rotulo: String,
    pub host_previa: String,
    pub area_id: String,
    pub caminho_rel: String,
    pub hash_conteudo_sha256: String,
    pub pessoa: String,
    pub criada_em: i64,
    pub ultimo_uso_em: i64,
    pub expira_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revogada_em: Option<i64>,
}

/// Resultado da troca `POST /_nucleo/entrar` que consome o bilhete único e emite o cookie
/// `__Host-previa_<rotulo>` (`C4-33`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessaoPreviaEmitida {
    pub sessao_id_claro: SegredoZeroizado,
    pub set_cookie_previa: String,
    pub sessao: SessaoPreviaIsolada,
}

impl fmt::Debug for SessaoPreviaEmitida {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessaoPreviaEmitida")
            .field("sessao_id_claro", &"[REDACTED]")
            .field("set_cookie_previa", &"[REDACTED]")
            .field("sessao", &self.sessao)
            .finish()
    }
}

/// Emite bilhete `One-Time POST Exchange` (`30..=60 s`, padrão `45 s`) vinculado estritamente a
/// `(rotulo, host_previa, area_id, caminho_rel, hash_conteudo_sha256, pessoa)`, persistindo
/// exclusivamente `bilhete_hash_sha256` para consumo de uso único via CAS (`C4-33`, `C4-03.2`).
#[allow(clippy::too_many_arguments)]
pub fn emitir_bilhete_previa_isolada(
    segredo_previa: &[u8],
    dominio_publicados: &str,
    area_id: &str,
    caminho_rel: &str,
    hash_conteudo_sha256: &str,
    pessoa: &str,
    slugs_publicados: &[String],
    slugs_apps: &[String],
    agora_unix_s: i64,
    ttl_bilhete_s: Option<i64>,
) -> Result<BilhetePreviaEmitido, ErroC4> {
    if dominio_publicados.trim().is_empty() {
        return Err(ErroC4::nao_implementado(
            ERRO_PREVIA_INDISPONIVEL,
            "Domínio de publicados não configurado para prévia isolada.",
        )
        .com_regra("C4-02.4"));
    }
    if !caminho_previa_confinado_valido(caminho_rel) {
        return Err(ErroC4::nao_encontrado(
            ERRO_PREVIA_NAO_ENCONTRADA,
            "Caminho da prévia isolada inválido ou bloqueado por C5-07.",
        )
        .com_regra("C4-33.3"));
    }
    if !eh_hex_minusculo_exato(hash_conteudo_sha256, 64) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "hash_conteudo_sha256 deve conter 64 hex minúsculos.",
        )
        .com_regra("C4-33"));
    }
    let ttl = ttl_bilhete_s.unwrap_or(PREVIA_BILHETE_TTL_PADRAO_S);
    if !(PREVIA_BILHETE_TTL_MIN_S..=PREVIA_BILHETE_TTL_MAX_S).contains(&ttl) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PREVIA_BILHETE_INVALIDO,
            format!(
                "TTL do bilhete de prévia isolada deve estar entre {PREVIA_BILHETE_TTL_MIN_S} e {PREVIA_BILHETE_TTL_MAX_S} s (One-Time POST Exchange)."
            ),
        )
        .com_regra("C4-33.1"));
    }

    let pasta_rel = caminho_rel.rsplit_once('/').map_or("", |(pasta, _)| pasta);
    let rotulo = derivar_rotulo_previa_isolada(segredo_previa, pessoa, area_id, pasta_rel)?;
    validar_rotulo_previa_sem_colisao(&rotulo, slugs_publicados, slugs_apps)?;

    let mut entropia = [0u8; 32];
    getrandom::fill(&mut entropia).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
            "Falha de entropia CSPRNG para bilhete de prévia isolada.",
        )
        .com_regra("C4-33.1")
    })?;
    let token_str = codificar_base64url_sem_padding(&entropia);
    zerar_array_anti_dse(&mut entropia);
    let bilhete_hash_sha256 = sha256_hex(token_str.as_bytes());
    let host_previa = format!("{rotulo}.{dominio_publicados}");

    let registro = RegistroBilhetePrevia {
        bilhete_hash_sha256,
        rotulo: rotulo.clone(),
        host_previa: host_previa.clone(),
        area_id: area_id.to_owned(),
        caminho_rel: caminho_rel.to_owned(),
        hash_conteudo_sha256: hash_conteudo_sha256.to_owned(),
        pessoa: pessoa.to_owned(),
        emitido_em: agora_unix_s,
        expira_em: agora_unix_s.saturating_add(ttl),
        consumido_em: None,
    };

    Ok(BilhetePreviaEmitido {
        bilhete_claro: SegredoZeroizado::novo(token_str),
        host_previa,
        url_lancador: format!("/previas/{rotulo}/abrir"),
        registro,
    })
}

/// Consome em **uso único (CAS)** o bilhete `One-Time POST Exchange` de prévia isolada
/// (`POST /_nucleo/entrar`), recusando qualquer reuso, expiração (`> 60 s`), recuo de relógio ou
/// divergência de host/área/caminho/hash/titular, e emite a sessão `__Host-previa_<rotulo>`
/// (`<= 12 h`, ociosidade `<= 10 min`, `C4-33`).
#[allow(clippy::too_many_arguments)]
pub fn consumir_bilhete_previa_isolada(
    registro: &mut RegistroBilhetePrevia,
    bilhete_apresentado: &str,
    host_destino: &str,
    area_id_esperada: &str,
    caminho_rel_esperado: &str,
    hash_conteudo_esperado: &str,
    pessoa_esperada: &str,
    agora_unix_s: i64,
    ttl_sessao_s: Option<i64>,
) -> Result<SessaoPreviaEmitida, ErroC4> {
    if registro.consumido_em.is_some() {
        return Err(ErroC4::nao_autenticado(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Bilhete de prévia isolada já foi consumido (uso único).",
        )
        .com_regra("C4-33.1"));
    }

    let ttl_bilhete = registro.expira_em.saturating_sub(registro.emitido_em);
    if registro.expira_em <= registro.emitido_em
        || !(PREVIA_BILHETE_TTL_MIN_S..=PREVIA_BILHETE_TTL_MAX_S).contains(&ttl_bilhete)
        || agora_unix_s < registro.emitido_em
        || agora_unix_s >= registro.expira_em
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Bilhete de prévia isolada expirado, fora da faixa 30..=60 s ou sob recuo de relógio.",
        )
        .com_regra("C4-33.1"));
    }

    let hash_apresentado = sha256_hex(bilhete_apresentado.as_bytes());
    if !eh_hex_minusculo_exato(&registro.bilhete_hash_sha256, 64)
        || !igual_tempo_constante(
            hash_apresentado.as_bytes(),
            registro.bilhete_hash_sha256.as_bytes(),
        )
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Bilhete de prévia isolada inválido.",
        )
        .com_regra("C4-33.1"));
    }

    if registro.host_previa != host_destino
        || registro.area_id != area_id_esperada
        || registro.caminho_rel != caminho_rel_esperado
        || registro.pessoa != pessoa_esperada
        || !eh_hex_minusculo_exato(hash_conteudo_esperado, 64)
        || !igual_tempo_constante(
            registro.hash_conteudo_sha256.as_bytes(),
            hash_conteudo_esperado.as_bytes(),
        )
    {
        return Err(ErroC4::proibido(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Bilhete de prévia não corresponde ao host, área, caminho, hash ou titular esperados.",
        )
        .com_regra("C4-33"));
    }

    let ttl_sessao = ttl_sessao_s.unwrap_or(PREVIA_TTL_MAX_S);
    if !(1..=PREVIA_TTL_MAX_S).contains(&ttl_sessao) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PREVIA_BILHETE_INVALIDO,
            format!(
                "TTL da sessão __Host-previa_* deve estar entre 1 e {PREVIA_TTL_MAX_S} s (12 h)."
            ),
        )
        .com_regra("C4-33.3"));
    }

    let mut sid_bytes = [0u8; 32];
    getrandom::fill(&mut sid_bytes).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
            "Falha de entropia CSPRNG para sessão de prévia isolada.",
        )
        .com_regra("C4-33.3")
    })?;
    let sid = codificar_base64url_sem_padding(&sid_bytes);
    zerar_array_anti_dse(&mut sid_bytes);
    let sessao_id_hash_sha256 = sha256_hex(sid.as_bytes());

    let max_age_u32 = u32::try_from(ttl_sessao).unwrap_or(PREVIA_TTL_MAX_S as u32);
    let set_cookie_previa = formatar_set_cookie_sessao(
        &AlvoCookieSessao::PreviaIsolada {
            id: registro.rotulo.clone(),
            max_age_s: Some(max_age_u32),
        },
        &sid,
    )?;

    // Consumo CAS irreversível do bilhete de uso único.
    registro.consumido_em = Some(agora_unix_s);

    let sessao = SessaoPreviaIsolada {
        sessao_id_hash_sha256,
        rotulo: registro.rotulo.clone(),
        host_previa: registro.host_previa.clone(),
        area_id: registro.area_id.clone(),
        caminho_rel: registro.caminho_rel.clone(),
        hash_conteudo_sha256: registro.hash_conteudo_sha256.clone(),
        pessoa: registro.pessoa.clone(),
        criada_em: agora_unix_s,
        ultimo_uso_em: agora_unix_s,
        expira_em: agora_unix_s.saturating_add(ttl_sessao),
        revogada_em: None,
    };

    Ok(SessaoPreviaEmitida {
        sessao_id_claro: SegredoZeroizado::novo(sid),
        set_cookie_previa,
        sessao,
    })
}

/// Valida uma sessão ativa `__Host-previa_<rotulo>` conferindo `SHA-256` do cookie em tempo
/// constante, vínculo estrito `(host, area_id, caminho_rel, hash_conteudo_sha256, pessoa)`,
/// TTL `<= 12 h`, ociosidade `<= 10 min` e relógio **fail-closed** (`C4-33.3`).
#[allow(clippy::too_many_arguments)]
pub fn validar_sessao_previa_isolada(
    sessao: &mut SessaoPreviaIsolada,
    sessao_id_cookie: &str,
    host_requisicao: &str,
    area_id_esperada: &str,
    caminho_rel_esperado: &str,
    hash_conteudo_esperado: &str,
    pessoa_esperada: &str,
    agora_unix_s: i64,
) -> Result<(), ErroC4> {
    if sessao.revogada_em.is_some() {
        return Err(ErroC4::nao_autenticado(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Sessão de prévia isolada revogada.",
        )
        .com_regra("C4-33.3"));
    }

    let hash_cookie = sha256_hex(sessao_id_cookie.as_bytes());
    if !eh_hex_minusculo_exato(&sessao.sessao_id_hash_sha256, 64)
        || !igual_tempo_constante(
            hash_cookie.as_bytes(),
            sessao.sessao_id_hash_sha256.as_bytes(),
        )
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Cookie de sessão __Host-previa_* inválido.",
        )
        .com_regra("C4-33.3"));
    }

    // Relógio fail-closed: recuo de relógio, TTL > 12 h ou ociosidade > 10 min recusam.
    let ttl = sessao.expira_em.saturating_sub(sessao.criada_em);
    let ocioso = agora_unix_s < sessao.ultimo_uso_em
        || agora_unix_s.saturating_sub(sessao.ultimo_uso_em) > PREVIA_OCIOSIDADE_MAX_S;
    if sessao.expira_em <= sessao.criada_em
        || ttl > PREVIA_TTL_MAX_S
        || agora_unix_s < sessao.criada_em
        || agora_unix_s >= sessao.expira_em
        || ocioso
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Sessão de prévia expirada, ociosa ou sob recuo de relógio.",
        )
        .com_regra("C4-33.3"));
    }

    if sessao.host_previa != host_requisicao
        || sessao.area_id != area_id_esperada
        || sessao.caminho_rel != caminho_rel_esperado
        || sessao.pessoa != pessoa_esperada
        || !eh_hex_minusculo_exato(hash_conteudo_esperado, 64)
        || !igual_tempo_constante(
            sessao.hash_conteudo_sha256.as_bytes(),
            hash_conteudo_esperado.as_bytes(),
        )
    {
        return Err(ErroC4::proibido(
            ERRO_PREVIA_BILHETE_INVALIDO,
            "Sessão de prévia não corresponde ao host, área, caminho, hash ou titular esperados.",
        )
        .com_regra("C4-33.3"));
    }

    sessao.ultimo_uso_em = agora_unix_s;
    Ok(())
}

/// Revoga imediatamente uma sessão `__Host-previa_*` (`C4-33.3`).
pub fn revogar_sessao_previa_isolada(sessao: &mut SessaoPreviaIsolada, agora_unix_s: i64) {
    if sessao.revogada_em.is_none() {
        sessao.revogada_em = Some(agora_unix_s);
    }
}

/// Decisão de roteamento e CSP no host de Prévia HTML Isolada (`C4-33.3`, `C5-15.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaRotaPreviaIsolada {
    pub tipo_rota: String,
    pub cabecalhos: BTreeMap<String, String>,
    pub proibir_cors: bool,
}

/// Avalia requisição no host `pv*.pub.*` (`C4-33.3`):
/// - `OPTIONS` → sempre `403` no topo (sem CORS em qualquer rota);
/// - `/_nucleo/ponte/*` e `/_nucleo/embutir` → sempre `404`;
/// - `/_nucleo/previa/estado` → `404` se opt-in desligado, `403` em `PUT` cross-site ou com
///   `Origin` divergente mesmo sob `Sec-Fetch-Site: same-origin`, `413` se `> 1 MiB`;
/// - demais caminhos → exige confinamento `C5-07` / zero `..` / zero `%` residual (`404` sem
///   oráculo) e aplica integralmente `CSP_PREVIA_ISOLADA` + cabeçalhos de isolamento.
#[allow(clippy::too_many_arguments)]
pub fn avaliar_rota_previa_isolada(
    metodo: &str,
    caminho: &str,
    previa_estado_habilitado: bool,
    sessao_previa_valida: bool,
    origem_propria_previa: &str,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    tamanho_corpo_bytes: usize,
) -> Result<RespostaRotaPreviaIsolada, ErroC4> {
    let m = metodo.trim().to_ascii_uppercase();
    // 0. `OPTIONS` / CORS preflight proibido em qualquer rota da prévia isolada (`C4-33.3`).
    if m == "OPTIONS" {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
            "OPTIONS/CORS proibido em prévia HTML isolada.",
        )
        .com_regra("C4-33.3"));
    }

    let sem_query = caminho.split('?').next().unwrap_or("");
    let lower = sem_query.to_ascii_lowercase();

    // 1. Ponte e embutir são sempre `404` na prévia isolada (`C4-33.3`).
    if lower == "/_nucleo/embutir"
        || lower == "/_nucleo/ponte"
        || lower.starts_with("/_nucleo/ponte/")
    {
        return Err(ErroC4::nao_encontrado(
            ERRO_PREVIA_NAO_ENCONTRADA,
            "Rota indisponível em prévia HTML isolada.",
        )
        .com_regra("C4-33.3"));
    }

    // 2. Estado opt-in `/_nucleo/previa/estado` (`<= 1 MiB`, sem CORS).
    if lower == "/_nucleo/previa/estado" {
        if !previa_estado_habilitado {
            return Err(ErroC4::nao_encontrado(
                ERRO_PREVIA_INDISPONIVEL,
                "Estado efêmero de prévia isolada desabilitado.",
            )
            .com_regra("C4-33.3"));
        }
        if !sessao_previa_valida {
            return Err(ErroC4::nao_autenticado(
                ERRO_ACESSO_NAO_AUTENTICADO,
                "Sessão __Host-previa_* válida obrigatória em /_nucleo/previa/estado.",
            )
            .com_regra("C4-33.3"));
        }
        if m == "PUT" {
            let origin_ok_se_presente = origin
                .map(str::trim)
                .is_none_or(|o| !o.is_empty() && o == origem_propria_previa);
            let sfs_ok = sec_fetch_site
                .map(str::trim)
                .is_some_and(|s| s.eq_ignore_ascii_case("same-origin"));
            let mesma_orig = origin_ok_se_presente
                && (sfs_ok
                    || (sec_fetch_site.is_none()
                        && origin.map(str::trim) == Some(origem_propria_previa)));
            if !mesma_orig {
                return Err(ErroC4::proibido(
                    ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
                    "PUT /_nucleo/previa/estado exige mesma origem estrita.",
                )
                .com_regra("C4-33.3"));
            }
            if tamanho_corpo_bytes > PREVIA_ESTADO_MAX_BYTES {
                return Err(ErroC4::payload_grande(
                    ERRO_PREVIA_ESTADO_GRANDE,
                    format!("Estado da prévia excede {PREVIA_ESTADO_MAX_BYTES} bytes (1 MiB)."),
                )
                .com_regra("C4-33.3"));
            }
        } else if m != "GET" && m != "HEAD" {
            return Err(ErroC4::metodo_nao_permitido(
                ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
                "/_nucleo/previa/estado aceita apenas GET, HEAD ou PUT.",
            )
            .com_regra("C4-33.3"));
        }

        let seg = gerar_cabecalhos_seguros(&ClasseRotaCsp::PreviaEstado)?;
        return Ok(RespostaRotaPreviaIsolada {
            tipo_rota: "previa_estado".to_owned(),
            cabecalhos: seg.cabecalhos,
            proibir_cors: true,
        });
    }

    // 3. Documento e ativos relativos da pasta da prévia (`openat2` / `C5-07` -> `404` sem oráculo).
    if !sessao_previa_valida {
        return Err(ErroC4::nao_autenticado(
            ERRO_ACESSO_NAO_AUTENTICADO,
            "Sessão __Host-previa_* válida obrigatória.",
        )
        .com_regra("C4-33.3"));
    }
    if m != "GET" && m != "HEAD" {
        return Err(ErroC4::metodo_nao_permitido(
            ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
            "Prévia isolada aceita apenas GET ou HEAD para ativos.",
        )
        .com_regra("C4-33.3"));
    }
    if !caminho_previa_confinado_valido(sem_query) {
        return Err(
            ErroC4::nao_encontrado(ERRO_PREVIA_NAO_ENCONTRADA, "Recurso não encontrado.")
                .com_regra("C4-33.3"),
        );
    }

    let mut cabecalhos = BTreeMap::new();
    cabecalhos.insert(
        "Content-Security-Policy".to_owned(),
        CSP_PREVIA_ISOLADA.to_owned(),
    );
    cabecalhos.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
    cabecalhos.insert(
        "Cross-Origin-Opener-Policy".to_owned(),
        "same-origin".to_owned(),
    );
    cabecalhos.insert(
        "Cross-Origin-Resource-Policy".to_owned(),
        "same-origin".to_owned(),
    );
    cabecalhos.insert("Referrer-Policy".to_owned(), "no-referrer".to_owned());
    cabecalhos.insert("X-DNS-Prefetch-Control".to_owned(), "off".to_owned());
    cabecalhos.insert(
        "Permissions-Policy".to_owned(),
        PERMISSIONS_POLICY_PREVIA_ISOLADA.to_owned(),
    );
    cabecalhos.insert("Cache-Control".to_owned(), "no-store".to_owned());
    cabecalhos.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());

    Ok(RespostaRotaPreviaIsolada {
        tipo_rota: "previa_documento".to_owned(),
        cabecalhos,
        proibir_cors: true,
    })
}

// ── C4-35: Plano determinístico de migração segura (`VACUUM INTO`, `P9`) ────────────────────

/// Método de extração de banco SQLite de app (`C4-35.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetodoExtracaoSqlite {
    /// Diretório de origem gravável (`-shm` mapeável): `VACUUM INTO '<destino_temp>'` direto.
    VacuumIntoDireto,
    /// Diretório `0555`/somente leitura: cópia controlada `.db`+`-wal`+`-shm` para staging `0700`
    /// (`O_NOFOLLOW`, sob app parado ou lock coordenado) → `VACUUM INTO` → limpeza do staging.
    StagingControladoEVacuumInto,
    /// Proibido: cópia crua de `.db` aberto ignora transações pendentes no `-wal`.
    CopiaCruaDbAberto,
    /// Proibido: abrir com `immutable=1` ignora transações no `-wal`.
    ImmutableSemWal,
}

/// Entrada de banco SQLite de app no plano de migração (`C4-35.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct EntradaBancoAppMigracao {
    pub app_slug: String,
    pub caminho_origem_rel: String,
    pub caminho_destino_rel: String,
    pub dir_origem_somente_leitura: bool,
    pub possui_wal: bool,
    pub app_parado_ou_lock_coordenado: bool,
    pub dados_compartilhados_area: bool,
    pub metodo_solicitado: MetodoExtracaoSqlite,
}

/// Entrada de publicado a preservar integralmente na migração (`C4-35.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct EntradaPublicadoMigracao {
    pub slug: String,
    pub modo: ModoPublicado,
    pub visibilidade: VisibilidadePublicado,
    pub config_hash_sha256: String,
    #[serde(default)]
    pub aprovacao_hash_sha256: Option<String>,
    pub origem_sha256: String,
    pub preserva_arvore_disco: bool,
    #[serde(default)]
    pub reconstruir_so_via_git_clone: bool,
}

/// Plano bruto submetido ao validador determinístico de migração (`C4-35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PlanoMigracaoC4 {
    #[serde(default)]
    pub bancos_apps: Vec<EntradaBancoAppMigracao>,
    #[serde(default)]
    pub publicados: Vec<EntradaPublicadoMigracao>,
}

/// Passo validado de migração de um banco SQLite de app (`C4-35.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PassoBancoAppValidado {
    pub app_slug: String,
    pub caminho_origem_rel: String,
    pub caminho_destino_rel: String,
    pub metodo_efetivo: MetodoExtracaoSqlite,
    pub usa_staging_privado: bool,
    pub staging_modo_octal: Option<u32>,
    pub staging_no_follow: bool,
    pub modo_arquivo_destino_octal: u32,
    pub troca_atomica_rename: bool,
}

/// Passo validado de preservação de publicado (`C4-35.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PassoPublicadoValidado {
    pub slug: String,
    pub modo: ModoPublicado,
    pub visibilidade: VisibilidadePublicado,
    pub config_hash_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aprovacao_hash_sha256: Option<String>,
    pub origem_sha256: String,
    pub revalidar_range_206: bool,
}

/// Plano determinístico e canônico de migração validado (`C4-35`), com hash `plano_sha256`
/// para comprovação de idempotência `2×`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PlanoMigracaoValidado {
    pub bancos_apps: Vec<PassoBancoAppValidado>,
    pub publicados: Vec<PassoPublicadoValidado>,
    pub plano_sha256: String,
}

/// Relatório pós-migração verificado antes da troca atômica por `rename` (`C4-35.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RelatorioValidacaoBancoMigrado {
    pub app_slug: String,
    pub integrity_check: String,
    pub foreign_key_erros: usize,
    pub user_version_origem: i64,
    pub user_version_destino: i64,
    pub contagem_tabelas_origem: BTreeMap<String, u64>,
    pub contagem_tabelas_destino: BTreeMap<String, u64>,
    pub modo_arquivo_octal: u32,
}

fn eh_caminho_migracao_seguro(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= 512
        && !rel.starts_with('/')
        && !rel.contains("..")
        && !rel.contains('\\')
        && !rel.contains("//")
        && !contem_segmento_ponto(rel)
        && !tem_controle_ou_m73(rel)
}

/// Valida o plano completo de migração de apps e publicados (`C4-35`, `P9`):
/// - proíbe cópia crua de `.db` aberto e `immutable=1`;
/// - exige `StagingControladoEVacuumInto` (`0700`, `O_NOFOLLOW`, app parado/lock coordenado)
///   quando o diretório de origem for somente leitura (`0555`);
/// - proíbe reconstrução de áreas com publicados `foto`/`aovivo` apenas via `git clone`;
/// - preserva slugs, visibilidade e hashes (`config_hash_sha256`, `aprovacao_hash_sha256`, `origem_sha256`);
/// - ordena deterministicamente e calcula `plano_sha256` para verificação de idempotência `2×`.
pub fn validar_plano_migracao_c4(plano: &PlanoMigracaoC4) -> Result<PlanoMigracaoValidado, ErroC4> {
    let mut bancos_validados = Vec::with_capacity(plano.bancos_apps.len());
    let mut slugs_bancos = Vec::with_capacity(plano.bancos_apps.len());
    let mut destinos_bancos: Vec<&str> = Vec::with_capacity(plano.bancos_apps.len());

    for b in &plano.bancos_apps {
        if !validar_slug_com_max(&b.app_slug, 32) {
            return Err(ErroC4::entrada_invalida(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                format!(
                    "Slug de app inválido no plano de migração: \"{}\".",
                    b.app_slug
                ),
            )
            .com_regra("C4-35.1"));
        }
        let chave_dup = (b.app_slug.as_str(), b.caminho_origem_rel.as_str());
        if slugs_bancos.contains(&chave_dup) {
            return Err(ErroC4::conflito(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                format!(
                    "Banco duplicado no plano de migração: {} ({}).",
                    b.app_slug, b.caminho_origem_rel
                ),
            )
            .com_regra("C4-35.1"));
        }
        slugs_bancos.push(chave_dup);

        if !eh_caminho_migracao_seguro(&b.caminho_origem_rel)
            || !eh_caminho_migracao_seguro(&b.caminho_destino_rel)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                "Caminho de origem ou destino de banco SQLite inválido no plano.",
            )
            .com_regra("C4-35.1"));
        }
        if destinos_bancos.contains(&b.caminho_destino_rel.as_str()) {
            return Err(ErroC4::conflito(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                format!(
                    "caminho_destino_rel duplicado no plano de migração: \"{}\".",
                    b.caminho_destino_rel
                ),
            )
            .com_regra("C4-35.1"));
        }
        destinos_bancos.push(b.caminho_destino_rel.as_str());

        match b.metodo_solicitado {
            MetodoExtracaoSqlite::CopiaCruaDbAberto | MetodoExtracaoSqlite::ImmutableSemWal => {
                return Err(ErroC4::entrada_invalida(
                    ERRO_MIGRACAO_PLANO_INVALIDO,
                    "Migração SQLite proíbe cópia crua de .db aberto e immutable=1; use VACUUM INTO.",
                )
                .com_regra("C4-35.1"));
            }
            MetodoExtracaoSqlite::VacuumIntoDireto => {
                if b.dir_origem_somente_leitura {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_MIGRACAO_PLANO_INVALIDO,
                        "Diretório de origem somente leitura (0555) exige staging controlado (0700 + O_NOFOLLOW) antes de VACUUM INTO.",
                    )
                    .com_regra("C4-35.1"));
                }
            }
            MetodoExtracaoSqlite::StagingControladoEVacuumInto => {
                if !b.app_parado_ou_lock_coordenado {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_MIGRACAO_PLANO_INVALIDO,
                        "Cópia controlada para staging (0700 + O_NOFOLLOW) exige app parado ou lock coordenado (mesmo sem WAL).",
                    )
                    .com_regra("C4-35.1"));
                }
            }
        }

        let usa_staging = matches!(
            b.metodo_solicitado,
            MetodoExtracaoSqlite::StagingControladoEVacuumInto
        );
        bancos_validados.push(PassoBancoAppValidado {
            app_slug: b.app_slug.clone(),
            caminho_origem_rel: b.caminho_origem_rel.clone(),
            caminho_destino_rel: b.caminho_destino_rel.clone(),
            metodo_efetivo: b.metodo_solicitado,
            usa_staging_privado: usa_staging,
            staging_modo_octal: usa_staging.then_some(MODO_STAGING_MIGRACAO_OCTAL),
            staging_no_follow: usa_staging,
            modo_arquivo_destino_octal: if b.dados_compartilhados_area {
                MODO_DB_COMPARTILHADO_AREA_OCTAL
            } else {
                MODO_DB_PRIVADO_OCTAL
            },
            troca_atomica_rename: true,
        });
    }

    let mut pubs_validados = Vec::with_capacity(plano.publicados.len());
    let mut slugs_pubs = Vec::with_capacity(plano.publicados.len());

    for p in &plano.publicados {
        if !validar_slug_com_max(&p.slug, 41) {
            return Err(ErroC4::entrada_invalida(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                format!("Slug de publicado inválido no plano: \"{}\".", p.slug),
            )
            .com_regra("C4-35.2"));
        }
        if slugs_pubs.iter().any(|s: &String| s == &p.slug) {
            return Err(ErroC4::conflito(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                format!("Slug de publicado duplicado no plano: \"{}\".", p.slug),
            )
            .com_regra("C4-35.2"));
        }
        slugs_pubs.push(p.slug.clone());

        if !eh_hex_minusculo_exato(&p.config_hash_sha256, 64) {
            return Err(ErroC4::entrada_invalida(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                "config_hash_sha256 inválido em publicado do plano de migração.",
            )
            .com_regra("C4-35.2"));
        }
        if let Some(aprov) = p.aprovacao_hash_sha256.as_deref()
            && (!eh_hex_minusculo_exato(aprov, 64)
                || !igual_tempo_constante(aprov.as_bytes(), p.config_hash_sha256.as_bytes()))
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                "aprovacao_hash_sha256 divergente de config_hash_sha256 no plano de migração.",
            )
            .com_regra("C4-35.2"));
        }
        if !p.origem_sha256.is_empty() && !eh_hex_minusculo_exato(&p.origem_sha256, 64) {
            return Err(ErroC4::entrada_invalida(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                "origem_sha256 malformado no plano de migração.",
            )
            .com_regra("C4-35.2"));
        }

        let eh_arquivo_area = matches!(p.modo, ModoPublicado::Foto | ModoPublicado::Aovivo);
        if eh_arquivo_area && (!p.preserva_arvore_disco || p.reconstruir_so_via_git_clone) {
            return Err(ErroC4::entrada_invalida(
                ERRO_MIGRACAO_PLANO_INVALIDO,
                "Publicados foto/aovivo devem preservar integralmente a árvore em disco (nunca reconstruir só via git clone).",
            )
            .com_regra("C4-35.2"));
        }

        pubs_validados.push(PassoPublicadoValidado {
            slug: p.slug.clone(),
            modo: p.modo,
            visibilidade: p.visibilidade,
            config_hash_sha256: p.config_hash_sha256.clone(),
            aprovacao_hash_sha256: p.aprovacao_hash_sha256.clone(),
            origem_sha256: p.origem_sha256.clone(),
            revalidar_range_206: eh_arquivo_area,
        });
    }

    // Ordenação canônica determinística para idempotência `2×`.
    bancos_validados.sort_by(|a, b| {
        a.app_slug
            .cmp(&b.app_slug)
            .then_with(|| a.caminho_origem_rel.cmp(&b.caminho_origem_rel))
    });
    pubs_validados.sort_by(|a, b| a.slug.cmp(&b.slug));

    let mut hasher = Sha256::new();
    hasher.update(b"migracao-c4:v1\0");
    let json_bancos = serde_json::to_vec(&bancos_validados).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_MIGRACAO_PLANO_INVALIDO,
            "Falha ao canonizar passos de bancos no plano.",
        )
        .com_regra("C4-35")
    })?;
    let json_pubs = serde_json::to_vec(&pubs_validados).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_MIGRACAO_PLANO_INVALIDO,
            "Falha ao canonizar passos de publicados no plano.",
        )
        .com_regra("C4-35")
    })?;
    hasher.update(&json_bancos);
    hasher.update(b"\0");
    hasher.update(&json_pubs);
    let plano_sha256 = codificar_hex(&hasher.finalize());

    Ok(PlanoMigracaoValidado {
        bancos_apps: bancos_validados,
        publicados: pubs_validados,
        plano_sha256,
    })
}

/// Valida o relatório pós-migração de um banco SQLite antes do `rename` atômico (`C4-35.1`):
/// exige `integrity_check == "ok"`, `foreign_key_check == 0`, `user_version` idêntico,
/// reconciliação exata de contagem de linhas por tabela e permissão `0660`/`0600`.
pub fn validar_relatorio_pos_migracao_sqlite(
    rel: &RelatorioValidacaoBancoMigrado,
    dados_compartilhados_area: bool,
) -> Result<(), ErroC4> {
    if rel.integrity_check != "ok" {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_MIGRACAO_INTEGRIDADE_FALHOU,
            format!(
                "PRAGMA integrity_check falhou para \"{}\": \"{}\".",
                rel.app_slug, rel.integrity_check
            ),
        )
        .com_regra("C4-35.1"));
    }
    if rel.foreign_key_erros != 0 {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_MIGRACAO_INTEGRIDADE_FALHOU,
            format!(
                "PRAGMA foreign_key_check encontrou {} violação(ões) em \"{}\".",
                rel.foreign_key_erros, rel.app_slug
            ),
        )
        .com_regra("C4-35.1"));
    }
    if rel.user_version_origem != rel.user_version_destino {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_MIGRACAO_INTEGRIDADE_FALHOU,
            format!(
                "PRAGMA user_version divergiu em \"{}\" ({} vs {}).",
                rel.app_slug, rel.user_version_origem, rel.user_version_destino
            ),
        )
        .com_regra("C4-35.1"));
    }
    if rel.contagem_tabelas_origem != rel.contagem_tabelas_destino {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_MIGRACAO_INTEGRIDADE_FALHOU,
            format!(
                "Reconciliação de contagem de linhas por tabela divergiu em \"{}\".",
                rel.app_slug
            ),
        )
        .com_regra("C4-35.1"));
    }
    let modo_esperado = if dados_compartilhados_area {
        MODO_DB_COMPARTILHADO_AREA_OCTAL
    } else {
        MODO_DB_PRIVADO_OCTAL
    };
    if rel.modo_arquivo_octal != modo_esperado {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_MIGRACAO_INTEGRIDADE_FALHOU,
            format!(
                "Permissão do banco migrado ({:o}) diverge do esperado ({:o}).",
                rel.modo_arquivo_octal, modo_esperado
            ),
        )
        .com_regra("C4-35.1"));
    }
    Ok(())
}

/// Comprova a idempotência `2×` do plano determinístico de migração (`C4-35`, `P9`), garantindo
/// preservação integral de slugs, visibilidade, hashes e ordem canônica.
pub fn verificar_idempotencia_migracao(
    execucao_1: &PlanoMigracaoValidado,
    execucao_2: &PlanoMigracaoValidado,
) -> Result<(), ErroC4> {
    if !igual_tempo_constante(
        execucao_1.plano_sha256.as_bytes(),
        execucao_2.plano_sha256.as_bytes(),
    ) || execucao_1 != execucao_2
    {
        return Err(ErroC4::conflito(
            ERRO_MIGRACAO_NAO_IDEMPOTENTE,
            "Execução 2x do plano de migração produziu resultado divergente.",
        )
        .com_regra("C4-35"));
    }
    Ok(())
}

// ── P1: Isolamento de pastas `"privado"` por pessoa na publicação e republicação ────────────

/// Escopo efetivo de uma pasta sob a raiz de dados de um app hospedado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoPastaDadosApp {
    CompartilhadaArea,
    PrivadaPorPessoa,
}

/// Política efetiva de permissão para uma subpasta de dados de um app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PoliticaPastaDadosApp {
    pub caminho_rel: String,
    pub escopo: EscopoPastaDadosApp,
    pub modo_dir_octal: u32,
    pub modo_arquivo_octal: u32,
    pub abrir_para_grupo_area: bool,
}

/// Relatório determinístico da aplicação de permissões na publicação/republicação de um app.
///
/// - `pastas_compartilhadas`: pastas fora de `privado` que ficaram divididas com a área;
/// - `pastas_privadas_isoladas`: as pastas declaradas em `privado` (criadas agora ou já existentes,
///   que a publicação não percorre) e, em app sem dados divididos com a área, as demais pastas,
///   fechadas só pro app;
/// - `pastas_por_pessoa`: cada `<privado>/<pessoa>` pedida que é pasta de verdade ao fim da chamada;
/// - `pastas_privadas_com_bits_de_grupo`: pastas de `privado` que já existiam e têm permissão na
///   classe do grupo. Com ACL estendida esses bits são a máscara das entradas por pessoa (a porta
///   `u:<pessoa>:--x` que o app abre); sem ACL são o acesso do grupo dono. Só pelo modo não dá pra
///   saber qual dos dois, e fechar por `chmod` derrubaria as entradas por pessoa: a publicação não
///   mexe e devolve a lista pra quem publica fechar o grupo dono com ferramenta de ACL (`g::---`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RelatorioIsolamentoDadosApp {
    pub dados_compartilhados_area: bool,
    pub republicacao: bool,
    pub pastas_compartilhadas: Vec<String>,
    pub pastas_privadas_isoladas: Vec<String>,
    pub pastas_por_pessoa: Vec<String>,
    #[serde(default)]
    pub pastas_privadas_com_bits_de_grupo: Vec<String>,
}

/// Resolve a política de permissão de uma pasta relativa sob a raiz de dados do app.
/// Mesmo com `dados_compartilhados_area == true`, qualquer caminho coberto por `manifesto.privado`
/// fica fora da divisão com a área (`abrir_para_grupo_area = false`). Os modos `0o700`/`0o600`
/// desse escopo valem pro que a publicação **cria** (a pasta privada e a subpasta da pessoa que
/// faltam): o que o app já guarda lá dentro a publicação não lê nem muda
/// ([`aplicar_isolamento_dados_app_publicacao`]).
pub fn resolver_politica_pasta_dados_app(
    manifesto: &ManifestoApp,
    caminho_rel: &str,
) -> Result<PoliticaPastaDadosApp, ErroC4> {
    validar_manifesto_app(manifesto)?;
    if !caminho_rel.is_empty() && !eh_pasta_privada_app_valida(caminho_rel) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
            format!("Caminho relativo de dados inválido: \"{caminho_rel}\"."),
        )
        .com_regra("C4-09.3"));
    }

    let compartilhada =
        manifesto.dados_compartilhados_area_efetivo() && !manifesto.caminho_e_privado(caminho_rel);
    if compartilhada {
        Ok(PoliticaPastaDadosApp {
            caminho_rel: caminho_rel.to_owned(),
            escopo: EscopoPastaDadosApp::CompartilhadaArea,
            modo_dir_octal: MODO_DIR_COMPARTILHADO_AREA_OCTAL,
            modo_arquivo_octal: MODO_ARQ_COMPARTILHADO_AREA_OCTAL,
            abrir_para_grupo_area: true,
        })
    } else {
        Ok(PoliticaPastaDadosApp {
            caminho_rel: caminho_rel.to_owned(),
            escopo: EscopoPastaDadosApp::PrivadaPorPessoa,
            modo_dir_octal: MODO_DIR_PRIVADO_PESSOA_OCTAL,
            modo_arquivo_octal: MODO_ARQ_PRIVADO_PESSOA_OCTAL,
            abrir_para_grupo_area: false,
        })
    }
}

fn eh_pessoa_pasta_isolada_valida(pessoa: &str) -> bool {
    let bytes = pessoa.as_bytes();
    (1..=64).contains(&bytes.len())
        && pessoa != "."
        && pessoa != ".."
        && !pessoa.contains("..")
        && !tem_controle_ou_m73(pessoa)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// Bit de travessia (`--x`) da classe do grupo. Em pasta com ACL estendida a classe do grupo é a
/// máscara: é esse bit que mantém de pé a entrada `u:<pessoa>:--x` que o app abre na raiz de dados
/// (e na pasta privada) pra pessoa chegar na subpasta dela sem listar as vizinhas.
const BIT_TRAVESSIA_GRUPO: u32 = 0o010;
const BITS_CLASSE_GRUPO: u32 = 0o070;
const BITS_OUTROS: u32 = 0o007;

/// Teto de níveis de subpasta que a publicação percorre na pasta de dados. Cada nível segura um
/// descritor aberto; sem teto, uma árvore funda de propósito esgota descritor ou pilha.
const PROFUNDIDADE_MAX_DADOS_APP: usize = 256;

fn erro_dados_app_recusado(mensagem: String) -> ErroC4 {
    ErroC4::entrada_invalida(ERRO_HOSPEDAGEM_CAMINHO_INVALIDO, mensagem).com_regra("C4-09.3")
}

fn erro_dados_app_falhou(mensagem: String) -> ErroC4 {
    ErroC4::erro_interno(ERRO_HOSPEDAGEM_CAMINHO_INVALIDO, mensagem).com_regra("C4-09.3")
}

/// Só o nome de uma entrada: sem barra, sem NUL e nunca `.` ou `..`. É o que impede um nome de
/// virar caminho ao ser pendurado no descritor da pasta-mãe.
fn conferir_nome_de_entrada(nome: &std::ffi::OsStr) -> std::io::Result<()> {
    let bytes = nome.as_encoded_bytes();
    let simples = !bytes.is_empty()
        && bytes != b"."
        && bytes != b".."
        && !bytes.iter().any(|b| matches!(b, b'/' | 0));
    if simples {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "nome de entrada inválido na pasta de dados do app",
        ))
    }
}

#[cfg(unix)]
fn modo_de(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    // permissão mais setuid, setgid e sticky; o tipo do arquivo fica de fora
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn modo_de(_meta: &std::fs::Metadata) -> u32 {
    0
}

/// Entradas da pasta de dados presas por descritor (`C4-09.3`).
///
/// No Linux cada entrada é aberta com `O_PATH | O_NOFOLLOW`: não segue atalho, não abre o arquivo
/// de verdade (serve pra soquete, FIFO, dispositivo e arquivo sem leitura, sem efeito colateral) e
/// devolve um descritor que fixa o inode. Tipo e modo vêm do `fstat` desse descritor, e listar,
/// abrir filho, criar filho e trocar o modo partem dele por `/proc/self/fd/<n>`. O que foi
/// conferido é o que é mudado: some a janela entre `lstat` e `chmod` por caminho em que um atalho
/// plantado na árvore gravável pelo grupo levava a permissão pra fora da pasta do app.
#[cfg(target_os = "linux")]
mod dados_presos {
    use std::ffi::{OsStr, OsString};
    use std::fs::{DirBuilder, File, Metadata, OpenOptions, Permissions};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    /// `O_PATH` (`0o10000000`) tem o mesmo valor em x86, x86_64, arm, aarch64 e riscv.
    const O_PATH: i32 = 0x200000;
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    const O_NOFOLLOW: i32 = 0x8000;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    const O_NOFOLLOW: i32 = 0x20000;

    pub(super) struct NoPreso {
        descritor: File,
        meta: Metadata,
    }

    impl NoPreso {
        pub(super) fn meta(&self) -> &Metadata {
            &self.meta
        }

        fn caminho(&self) -> PathBuf {
            PathBuf::from(format!("/proc/self/fd/{}", self.descritor.as_raw_fd()))
        }

        fn caminho_filho(&self, nome: &OsStr) -> io::Result<PathBuf> {
            super::conferir_nome_de_entrada(nome)?;
            let mut caminho = self.caminho();
            caminho.push(nome);
            Ok(caminho)
        }
    }

    fn prender(caminho: &Path) -> io::Result<NoPreso> {
        let descritor = OpenOptions::new()
            .read(true)
            .custom_flags(O_PATH | O_NOFOLLOW)
            .open(caminho)?;
        let meta = descritor.metadata()?;
        Ok(NoPreso { descritor, meta })
    }

    /// As constantes acima são números crus (o crate não tem `libc`). Antes de confiar nelas, a
    /// prova no próprio sistema: `/proc/self/cwd` é um atalho e, aberto com `O_PATH | O_NOFOLLOW`,
    /// tem de voltar como atalho. Constante errada pra arquitetura ou `/proc` ausente param aqui,
    /// fechado, em vez de seguir atalho calado.
    pub(super) fn conferir_plataforma() -> io::Result<()> {
        match prender(Path::new("/proc/self/cwd")) {
            Ok(sonda) if sonda.meta.file_type().is_symlink() => Ok(()),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a abertura O_PATH|O_NOFOLLOW seguiu o atalho /proc/self/cwd",
            )),
            Err(e) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("sem /proc/self/cwd para provar a abertura que não segue atalho: {e}"),
            )),
        }
    }

    pub(super) fn prender_raiz(caminho: &Path) -> io::Result<NoPreso> {
        prender(caminho)
    }

    pub(super) fn prender_filho(pai: &NoPreso, nome: &OsStr) -> io::Result<NoPreso> {
        prender(&pai.caminho_filho(nome)?)
    }

    pub(super) fn criar_raiz(caminho: &Path, modo: u32) -> io::Result<()> {
        DirBuilder::new().mode(modo).create(caminho)
    }

    /// `mkdir` pendurado no descritor da pasta-mãe: nunca segue atalho no último nome (atalho que
    /// já exista ali dá `EEXIST`).
    pub(super) fn criar_pasta_filha(pai: &NoPreso, nome: &OsStr, modo: u32) -> io::Result<()> {
        DirBuilder::new()
            .mode(modo)
            .create(pai.caminho_filho(nome)?)
    }

    pub(super) fn listar(pasta: &NoPreso) -> io::Result<Vec<OsString>> {
        let mut nomes = Vec::new();
        for entrada in std::fs::read_dir(pasta.caminho())? {
            nomes.push(entrada?.file_name());
        }
        nomes.sort();
        Ok(nomes)
    }

    /// `chmod` no inode preso (`/proc/self/fd/<n>` aponta pra ele, não pro nome).
    pub(super) fn definir_modo(no: &NoPreso, modo: u32) -> io::Result<()> {
        std::fs::set_permissions(no.caminho(), Permissions::from_mode(modo))
    }
}

/// Fora do Linux o núcleo não hospeda app: este ramo existe pro crate compilar nos clientes e
/// segue as mesmas regras por caminho (`symlink_metadata` antes de cada passo), sem a garantia
/// contra troca de atalho entre a conferência e a mudança.
#[cfg(not(target_os = "linux"))]
mod dados_presos {
    use std::ffi::{OsStr, OsString};
    use std::fs::Metadata;
    use std::io;
    use std::path::{Path, PathBuf};

    pub(super) struct NoPreso {
        caminho: PathBuf,
        meta: Metadata,
    }

    impl NoPreso {
        pub(super) fn meta(&self) -> &Metadata {
            &self.meta
        }

        fn caminho_filho(&self, nome: &OsStr) -> io::Result<PathBuf> {
            super::conferir_nome_de_entrada(nome)?;
            Ok(self.caminho.join(nome))
        }
    }

    fn prender(caminho: PathBuf) -> io::Result<NoPreso> {
        let meta = std::fs::symlink_metadata(&caminho)?;
        Ok(NoPreso { caminho, meta })
    }

    pub(super) fn conferir_plataforma() -> io::Result<()> {
        Ok(())
    }

    pub(super) fn prender_raiz(caminho: &Path) -> io::Result<NoPreso> {
        prender(caminho.to_path_buf())
    }

    pub(super) fn prender_filho(pai: &NoPreso, nome: &OsStr) -> io::Result<NoPreso> {
        prender(pai.caminho_filho(nome)?)
    }

    #[cfg(unix)]
    fn criar(caminho: &Path, modo: u32) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(modo).create(caminho)
    }

    #[cfg(not(unix))]
    fn criar(caminho: &Path, _modo: u32) -> io::Result<()> {
        std::fs::DirBuilder::new().create(caminho)
    }

    pub(super) fn criar_raiz(caminho: &Path, modo: u32) -> io::Result<()> {
        criar(caminho, modo)
    }

    pub(super) fn criar_pasta_filha(pai: &NoPreso, nome: &OsStr, modo: u32) -> io::Result<()> {
        criar(&pai.caminho_filho(nome)?, modo)
    }

    pub(super) fn listar(pasta: &NoPreso) -> io::Result<Vec<OsString>> {
        let mut nomes = Vec::new();
        for entrada in std::fs::read_dir(&pasta.caminho)? {
            nomes.push(entrada?.file_name());
        }
        nomes.sort();
        Ok(nomes)
    }

    #[cfg(unix)]
    pub(super) fn definir_modo(no: &NoPreso, modo: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&no.caminho, std::fs::Permissions::from_mode(modo))
    }

    #[cfg(not(unix))]
    pub(super) fn definir_modo(_no: &NoPreso, _modo: u32) -> io::Result<()> {
        Ok(())
    }
}

/// Um passe de permissões sobre a pasta de dados de um app (publicação ou republicação).
struct PasseDadosApp<'a> {
    raiz: &'a std::path::Path,
    manifesto: &'a ManifestoApp,
    compartilhada_area: bool,
    pastas_compartilhadas: Vec<String>,
    pastas_privadas_isoladas: Vec<String>,
    pastas_privadas_com_bits_de_grupo: Vec<String>,
}

impl PasseDadosApp<'_> {
    /// Caminho de uma entrada só pra mensagem de erro (nenhuma operação usa este caminho).
    fn onde(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.raiz.display().to_string()
        } else {
            self.raiz.join(rel).display().to_string()
        }
    }

    /// `rel` é a raiz de dados ou um ancestral de alguma pasta declarada em `privado`.
    fn tem_privada_abaixo(&self, rel: &str) -> bool {
        self.manifesto.privado.iter().any(|privada| {
            rel.is_empty()
                || privada
                    .strip_prefix(rel)
                    .is_some_and(|resto| resto.starts_with('/'))
        })
    }

    /// Modo de uma pasta fora de `privado`. Dividida com a área: `0o770`. Só do app: `0o700`,
    /// e no caminho até uma pasta privada a travessia do grupo que já estava lá continua
    /// (`0o710`): com ACL é a máscara da porta `u:<pessoa>:--x`, que um `0o700` zeraria a cada
    /// publicação; sem ACL deixa o grupo dono só atravessar, sem listar nem ler nada.
    fn modo_pasta_gerida(&self, rel: &str, modo_atual: u32) -> u32 {
        if self.compartilhada_area {
            MODO_DIR_COMPARTILHADO_AREA_OCTAL
        } else if self.tem_privada_abaixo(rel) {
            MODO_DIR_PRIVADO_PESSOA_OCTAL | (modo_atual & BIT_TRAVESSIA_GRUPO)
        } else {
            MODO_DIR_PRIVADO_PESSOA_OCTAL
        }
    }

    fn modo_arquivo_gerido(&self) -> u32 {
        if self.compartilhada_area {
            MODO_ARQ_COMPARTILHADO_AREA_OCTAL
        } else {
            MODO_ARQ_PRIVADO_PESSOA_OCTAL
        }
    }

    fn registrar_pasta_gerida(&mut self, rel: &str) {
        if self.compartilhada_area {
            self.pastas_compartilhadas.push(rel.to_owned());
        } else {
            self.pastas_privadas_isoladas.push(rel.to_owned());
        }
    }

    fn ajustar_modo(&self, no: &dados_presos::NoPreso, modo: u32, rel: &str) -> Result<(), ErroC4> {
        if modo_de(no.meta()) == modo {
            return Ok(());
        }
        dados_presos::definir_modo(no, modo).map_err(|e| {
            erro_dados_app_falhou(format!(
                "Falha ao ajustar permissão {modo:o} em {}: {e}",
                self.onde(rel)
            ))
        })
    }

    fn exigir_pasta(&self, no: &dados_presos::NoPreso, rel: &str) -> Result<(), ErroC4> {
        let tipo = no.meta().file_type();
        if tipo.is_symlink() {
            return Err(erro_dados_app_recusado(format!(
                "Symlink recusado em pasta de dados do app: {}.",
                self.onde(rel)
            )));
        }
        if !tipo.is_dir() {
            return Err(erro_dados_app_recusado(format!(
                "Entrada esperada como diretório não é pasta: {}.",
                self.onde(rel)
            )));
        }
        Ok(())
    }

    /// Prende a raiz de dados (criando se faltar) e exige que ela seja pasta de verdade.
    fn prender_raiz(&self) -> Result<dados_presos::NoPreso, ErroC4> {
        let falhou = |e: std::io::Error| {
            erro_dados_app_falhou(format!("Falha ao inspecionar {}: {e}", self.onde("")))
        };
        let raiz = match dados_presos::prender_raiz(self.raiz) {
            Ok(no) => no,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match dados_presos::criar_raiz(self.raiz, self.modo_pasta_gerida("", 0)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(erro_dados_app_falhou(format!(
                            "Falha ao criar pasta {}: {e}",
                            self.onde("")
                        )));
                    }
                }
                dados_presos::prender_raiz(self.raiz).map_err(falhou)?
            }
            Err(e) => return Err(falhou(e)),
        };
        self.exigir_pasta(&raiz, "")?;
        Ok(raiz)
    }

    /// Prende `nome` dentro de `pai`; se faltar, cria como pasta com `modo_novo`. Devolve o nó e se
    /// foi este passe que criou (quem perde a corrida pra outro criador trata como já existente).
    fn prender_ou_criar_filho(
        &self,
        pai: &dados_presos::NoPreso,
        nome: &str,
        modo_novo: u32,
        rel: &str,
    ) -> Result<(dados_presos::NoPreso, bool), ErroC4> {
        let nome = std::ffi::OsStr::new(nome);
        let falhou = |e: std::io::Error| {
            erro_dados_app_falhou(format!("Falha ao inspecionar {}: {e}", self.onde(rel)))
        };
        match dados_presos::prender_filho(pai, nome) {
            Ok(no) => Ok((no, false)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let criada = match dados_presos::criar_pasta_filha(pai, nome, modo_novo) {
                    Ok(()) => true,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
                    Err(e) => {
                        return Err(erro_dados_app_falhou(format!(
                            "Falha ao criar pasta {}: {e}",
                            self.onde(rel)
                        )));
                    }
                };
                let no = dados_presos::prender_filho(pai, nome).map_err(falhou)?;
                Ok((no, criada))
            }
            Err(e) => Err(falhou(e)),
        }
    }

    /// Passe sobre o que a publicação gere: tudo que está fora de `privado`. Pasta declarada em
    /// `privado` é pulada inteira (não entra, não muda a própria pasta); atalho nunca é seguido nem
    /// mudado; soquete, FIFO e dispositivo ficam como estão.
    fn percorrer_gerida(
        &mut self,
        pasta: &dados_presos::NoPreso,
        rel_pasta: &str,
        nivel: usize,
    ) -> Result<(), ErroC4> {
        if nivel > PROFUNDIDADE_MAX_DADOS_APP {
            return Err(erro_dados_app_recusado(format!(
                "Pasta de dados do app com mais de {PROFUNDIDADE_MAX_DADOS_APP} níveis de subpasta: {}.",
                self.onde(rel_pasta)
            )));
        }
        let nomes = dados_presos::listar(pasta).map_err(|e| {
            erro_dados_app_falhou(format!(
                "Falha ao listar dados do app {}: {e}",
                self.onde(rel_pasta)
            ))
        })?;
        for nome in nomes {
            let Some(nome_str) = nome.to_str() else {
                return Err(erro_dados_app_recusado(
                    "Nome de arquivo não UTF-8 em pasta de dados do app.".to_owned(),
                ));
            };
            let rel = if rel_pasta.is_empty() {
                nome_str.to_owned()
            } else {
                format!("{rel_pasta}/{nome_str}")
            };
            if self.manifesto.caminho_e_privado(&rel) {
                continue;
            }
            let filho = match dados_presos::prender_filho(pasta, &nome) {
                Ok(no) => no,
                // Sumiu entre a listagem e a abertura: nada a ajustar.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(erro_dados_app_falhou(format!(
                        "Falha ao inspecionar {}: {e}",
                        self.onde(&rel)
                    )));
                }
            };
            let tipo = filho.meta().file_type();
            if tipo.is_dir() {
                let modo = self.modo_pasta_gerida(&rel, modo_de(filho.meta()));
                self.ajustar_modo(&filho, modo, &rel)?;
                self.registrar_pasta_gerida(&rel);
                self.percorrer_gerida(&filho, &rel, nivel + 1)?;
            } else if tipo.is_file() {
                self.ajustar_modo(&filho, self.modo_arquivo_gerido(), &rel)?;
            }
        }
        Ok(())
    }

    /// Garante uma pasta declarada em `privado` sem entrar nela. Os segmentos até ela têm de ser
    /// pasta de verdade; ela mesma, se já existe e não é pasta (atalho, arquivo), recusa a
    /// publicação. Criada agora, nasce só do app (`0o700`). Já existente, o que tem dentro não é
    /// lido nem mudado, e na própria pasta só saem os bits de "outros": a classe do grupo pode ser
    /// a máscara das entradas de ACL por pessoa, e `chmod` nela derrubaria o acesso de cada uma.
    fn garantir_pasta_privada(
        &mut self,
        raiz: &dados_presos::NoPreso,
        rel: &str,
    ) -> Result<dados_presos::NoPreso, ErroC4> {
        let segmentos: Vec<&str> = rel.split('/').collect();
        let mut dono: Option<dados_presos::NoPreso> = None;
        let mut rel_parcial = String::new();
        for (idx, seg) in segmentos.iter().enumerate() {
            if !rel_parcial.is_empty() {
                rel_parcial.push('/');
            }
            rel_parcial.push_str(seg);
            let e_final = idx + 1 == segmentos.len();
            let so_do_app = e_final || self.manifesto.caminho_e_privado(&rel_parcial);
            let modo_novo = if so_do_app {
                MODO_DIR_PRIVADO_PESSOA_OCTAL
            } else {
                self.modo_pasta_gerida(&rel_parcial, 0)
            };
            let pai = dono.as_ref().unwrap_or(raiz);
            let (filho, criada) = self.prender_ou_criar_filho(pai, seg, modo_novo, &rel_parcial)?;

            if e_final {
                if !filho.meta().file_type().is_dir() {
                    return Err(erro_dados_app_recusado(format!(
                        "\"privado\": {rel} existe em {} e não é pasta. Apague ou renomeie e publique de novo.",
                        self.onde("")
                    )));
                }
                if criada {
                    self.ajustar_modo(&filho, MODO_DIR_PRIVADO_PESSOA_OCTAL, &rel_parcial)?;
                } else {
                    let modo = modo_de(filho.meta());
                    if (modo & BITS_OUTROS) != 0 {
                        self.ajustar_modo(&filho, modo & !BITS_OUTROS, &rel_parcial)?;
                    }
                    if (modo & BITS_CLASSE_GRUPO) != 0 {
                        self.pastas_privadas_com_bits_de_grupo.push(rel.to_owned());
                    }
                }
                self.pastas_privadas_isoladas.push(rel.to_owned());
            } else {
                self.exigir_pasta(&filho, &rel_parcial)?;
                if so_do_app {
                    // Segmento dentro de outra pasta privada: só ganha modo se nasceu agora.
                    if criada {
                        self.ajustar_modo(&filho, MODO_DIR_PRIVADO_PESSOA_OCTAL, &rel_parcial)?;
                    }
                } else {
                    let modo = self.modo_pasta_gerida(&rel_parcial, modo_de(filho.meta()));
                    self.ajustar_modo(&filho, modo, &rel_parcial)?;
                    self.registrar_pasta_gerida(&rel_parcial);
                }
            }
            dono = Some(filho);
        }
        dono.ok_or_else(|| {
            erro_dados_app_recusado(format!("Pasta privada sem segmento válido: \"{rel}\"."))
        })
    }

    /// Subpasta de uma pessoa dentro de uma pasta privada: criada só do app (`0o700`) se faltar.
    /// O que já existe com esse nome fica como está (é do app). Devolve se há ali uma pasta de
    /// verdade; atalho, soquete ou arquivo com o nome da pessoa não entra no relatório nem
    /// interrompe a publicação.
    fn garantir_pasta_da_pessoa(
        &self,
        privada: &dados_presos::NoPreso,
        rel_pessoa: &str,
        pessoa: &str,
    ) -> Result<bool, ErroC4> {
        let (no, criada) = self.prender_ou_criar_filho(
            privada,
            pessoa,
            MODO_DIR_PRIVADO_PESSOA_OCTAL,
            rel_pessoa,
        )?;
        if !no.meta().file_type().is_dir() {
            return Ok(false);
        }
        if criada {
            self.ajustar_modo(&no, MODO_DIR_PRIVADO_PESSOA_OCTAL, rel_pessoa)?;
        }
        Ok(true)
    }
}

/// Aplica as permissões de dados na publicação ou republicação de um app (`C4-09.3`).
///
/// O que a publicação gere é o que está **fora** de `manifesto.privado`:
/// - com `dados_compartilhados_area_efetivo()`, pastas e arquivos ficam divididos com a área
///   (`0o770`/`0o660`); sem, ficam só do app (`0o700`/`0o600`), e a raiz e os ancestrais de uma pasta
///   privada guardam a travessia do grupo que já tinham (`0o710`), que é a máscara da porta
///   `u:<pessoa>:--x` quando o app usa ACL.
///
/// As pastas de `manifesto.privado` ficam de fora, em toda publicação:
/// - a publicação cria a pasta se faltar, só do app (`0o700`), e **não entra nela**: não lista, não
///   lê e não muda nada do que o app guardou lá dentro (modo, ACL por pessoa, atalho, soquete);
/// - na própria pasta, quando já existia, só saem os bits de "outros"; a classe do grupo fica como
///   está e vai pro relatório em `pastas_privadas_com_bits_de_grupo`;
/// - `pessoas_isoladas` só cria a subpasta que falta (`0o700`); a que já existe não é tocada.
///
/// Atalho nunca é seguido: toda entrada é presa por descritor antes de ser conferida ou mudada
/// (módulo `dados_presos`). Atalho, soquete, FIFO e dispositivo fora de `privado` ficam como estão. Só é
/// recusa o que é estrutural: raiz de dados, pasta privada declarada ou segmento até ela que exista
/// e não seja pasta, identificador de pessoa inválido, nome fora de UTF-8 e árvore com mais de
/// `PROFUNDIDADE_MAX_DADOS_APP` níveis fora de `privado`.
pub fn aplicar_isolamento_dados_app_publicacao(
    raiz_dados: &std::path::Path,
    manifesto: &ManifestoApp,
    pessoas_isoladas: &[&str],
    republicacao: bool,
) -> Result<RelatorioIsolamentoDadosApp, ErroC4> {
    validar_manifesto_app(manifesto)?;
    for &pessoa in pessoas_isoladas {
        if !eh_pessoa_pasta_isolada_valida(pessoa) {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                format!("Identificador de pessoa inválido para isolamento privado: \"{pessoa}\"."),
            )
            .com_regra("C4-09.3"));
        }
    }
    dados_presos::conferir_plataforma().map_err(|e| {
        erro_dados_app_falhou(format!(
            "Sem como prender a pasta de dados do app por descritor: {e}"
        ))
    })?;

    let compartilhada_area = manifesto.dados_compartilhados_area_efetivo();
    let mut passe = PasseDadosApp {
        raiz: raiz_dados,
        manifesto,
        compartilhada_area,
        pastas_compartilhadas: Vec::new(),
        pastas_privadas_isoladas: Vec::new(),
        pastas_privadas_com_bits_de_grupo: Vec::new(),
    };

    // 1) Raiz de dados e tudo que está fora de `privado`.
    let raiz = passe.prender_raiz()?;
    let modo_raiz = passe.modo_pasta_gerida("", modo_de(raiz.meta()));
    passe.ajustar_modo(&raiz, modo_raiz, "")?;
    passe.percorrer_gerida(&raiz, "", 0)?;

    // 2) Pastas de `privado`: existir, serem pasta de verdade e nada mais.
    let mut pastas_por_pessoa = Vec::new();
    for rel in &manifesto.privado {
        let privada = passe.garantir_pasta_privada(&raiz, rel)?;
        for &pessoa in pessoas_isoladas {
            let rel_pessoa = format!("{rel}/{pessoa}");
            if passe.garantir_pasta_da_pessoa(&privada, &rel_pessoa, pessoa)? {
                pastas_por_pessoa.push(rel_pessoa);
            }
        }
    }

    let PasseDadosApp {
        mut pastas_compartilhadas,
        mut pastas_privadas_isoladas,
        mut pastas_privadas_com_bits_de_grupo,
        ..
    } = passe;
    for lista in [
        &mut pastas_compartilhadas,
        &mut pastas_privadas_isoladas,
        &mut pastas_privadas_com_bits_de_grupo,
        &mut pastas_por_pessoa,
    ] {
        lista.sort();
        lista.dedup();
    }

    Ok(RelatorioIsolamentoDadosApp {
        dados_compartilhados_area: compartilhada_area,
        republicacao,
        pastas_compartilhadas,
        pastas_privadas_isoladas,
        pastas_por_pessoa,
        pastas_privadas_com_bits_de_grupo,
    })
}
