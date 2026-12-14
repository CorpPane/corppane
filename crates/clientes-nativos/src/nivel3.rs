//! Desafios Nível 3 servidor-driven (`CM-27`, `A5`, `GET /api/v1/auth/nivel3/desafios/{id}`).
//!
//! Garante:
//! - vínculo criptográfico canônico entre `acao_codigo`, rota/método e `SHA-256` do payload
//!   ordenado de cada item do lote;
//! - TTL curto (`<= 120 s`), consumo atômico de uso único em `BEGIN IMMEDIATE` (`409` em reuso,
//!   `410` em expirado);
//! - validação de fator (`passkey`, `biometria_aparelho`, `totp`) atrás da trait
//!   [`VerificadorFatorNivel3`], proibindo TOTP isolado quando `exige_fator_forte = true`;
//! - bloqueio estrito de conta `suspensa`, `escopo_acesso = 'so_apps'`, não-administrador ou
//!   aparelho sem escopo `admin`.

use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use super::sessao_e_dpop::CODIGO_APARELHO_REVOGADO;
use super::{
    ErroClienteNativo, EventoSegurancaAparelho, anexar_campo_canonico, calcular_sha256_hex,
    escrever_json_canonico, gerar_id_hex_128bits, igual_tempo_constante_str, iniciar_tx_imediata,
    registrar_evento_seguranca, tem_controle_c0_c1,
};

/// TTL máximo permitido para um desafio Nível 3 (`120 s`, alinhado à migração `049`).
pub const TTL_NIVEL3_MAX_S: i64 = 120;

/// Máximo de tentativas antes de queimar o desafio Nível 3.
pub const MAX_TENTATIVAS_NIVEL3: i64 = 5;

/// Máximo de itens em um lote `A5` vinculado a um único desafio Nível 3.
pub const MAX_ITENS_LOTE_NIVEL3: usize = 64;

/// Método HTTP de mutação vinculável a um desafio Nível 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MetodoMutacaoHttp {
    Post,
    Put,
    Patch,
    Delete,
}

impl MetodoMutacaoHttp {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Fator de autenticação forte aceito na confirmação de um desafio Nível 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FatorNivel3 {
    Passkey,
    BiometriaAparelho,
    Totp,
}

impl FatorNivel3 {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::BiometriaAparelho => "biometria_aparelho",
            Self::Totp => "totp",
        }
    }
}

/// Material de prova enviado pelo cliente ao confirmar o desafio Nível 3.
#[derive(Clone)]
pub struct ProvaFatorNivel3 {
    pub credencial_id: String,
    pub assinatura_ou_codigo: Vec<u8>,
    pub verificacao_usuario_presente: bool,
}

impl std::fmt::Debug for ProvaFatorNivel3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvaFatorNivel3")
            .field("credencial_id", &self.credencial_id)
            .field("assinatura_ou_codigo", &"[REDACTED]")
            .field(
                "verificacao_usuario_presente",
                &self.verificacao_usuario_presente,
            )
            .finish()
    }
}

/// Resultado detalhado da verificação de um fator Nível 3, preservando o motivo exato de recusa
/// (como `passkey_clone_detectado`) para a trilha de auditoria sem pular a contagem de tentativas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoVerificacaoFator {
    Valido,
    Rejeitado { motivo: String },
}

/// Verificador plugável de fator Nível 3 (Passkey WebAuthn UV, chave de hardware do aparelho ou TOTP).
pub trait VerificadorFatorNivel3: Send + Sync {
    fn verificar_fator(
        &self,
        pessoa: &str,
        desafio_id: &str,
        acao_hash_sha256: &str,
        fator: FatorNivel3,
        prova: &ProvaFatorNivel3,
        agora_s: i64,
    ) -> Result<bool, ErroClienteNativo>;

    fn verificar_fator_detalhado(
        &self,
        pessoa: &str,
        desafio_id: &str,
        acao_hash_sha256: &str,
        fator: FatorNivel3,
        prova: &ProvaFatorNivel3,
        agora_s: i64,
    ) -> Result<ResultadoVerificacaoFator, ErroClienteNativo> {
        if self.verificar_fator(pessoa, desafio_id, acao_hash_sha256, fator, prova, agora_s)? {
            Ok(ResultadoVerificacaoFator::Valido)
        } else {
            Ok(ResultadoVerificacaoFator::Rejeitado {
                motivo: "nivel3_fator_invalido".to_owned(),
            })
        }
    }
}

/// Item individual de uma ação (ou lote `A5`) vinculada criptograficamente ao desafio Nível 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ItemAcaoNivel3 {
    pub metodo: MetodoMutacaoHttp,
    pub rota_canonica: String,
    pub payload: serde_json::Value,
    pub resumo_humano: String,
}

/// Item retornado na leitura servidor-driven `GET /api/v1/auth/nivel3/desafios/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ItemResumoNivel3 {
    pub ordem: usize,
    pub metodo: MetodoMutacaoHttp,
    pub rota_canonica: String,
    pub payload_sha256: String,
    pub resumo_humano: String,
}

/// Resumo canônico devolvido pelo servidor para a camada nativa montar o prompt biométrico (`CTM-22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResumoDesafioNivel3 {
    pub desafio_id: String,
    pub acao_codigo: String,
    pub acao_hash_sha256: String,
    pub exige_fator_forte: bool,
    pub estado: String,
    pub criado_em: i64,
    pub expira_em: i64,
    pub itens: Vec<ItemResumoNivel3>,
}

/// Pedido de criação de desafio Nível 3.
#[derive(Debug, Clone)]
pub struct PedidoCriarDesafioNivel3 {
    pub pessoa: String,
    pub aparelho_origem_id: Option<String>,
    pub origem_http: String,
    pub ip_prefixo: String,
    pub acao_codigo: String,
    pub itens: Vec<ItemAcaoNivel3>,
    /// Quando `true`, TOTP isolado é proibido (obrigatório Passkey UV ou biometria do aparelho).
    pub exige_fator_forte: bool,
    pub ttl_s: i64,
    pub agora_s: i64,
}

/// Pedido de confirmação e consumo uso único de desafio Nível 3.
#[derive(Debug, Clone)]
pub struct PedidoConfirmarDesafioNivel3 {
    pub pessoa: String,
    /// Aparelho nativo que está confirmando o desafio (`None` apenas em sessão Web com Passkey/TOTP;
    /// obrigatório quando `fator == BiometriaAparelho` ou quando o desafio foi aberto por aparelho).
    pub aparelho_confirmador_id: Option<String>,
    pub desafio_id: String,
    pub acao_codigo: String,
    pub itens_executados: Vec<ItemAcaoNivel3>,
    pub fator: FatorNivel3,
    pub prova: ProvaFatorNivel3,
    pub agora_s: i64,
}

/// Comprovante emitido após consumo atômico do desafio Nível 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ComprovanteNivel3 {
    pub desafio_id: String,
    pub acao_codigo: String,
    pub acao_hash_sha256: String,
    pub fator_usado: FatorNivel3,
    pub consumido_em: i64,
}

/// Valida rota relativa canônica sem traversal, query, fragmento, percent-encoding perigoso,
/// arroba, espaços ou controles (`M1-05`).
pub fn validar_rota_canonica_nivel3(rota: &str) -> Result<(), ErroClienteNativo> {
    let low = rota.to_ascii_lowercase();
    if rota.is_empty()
        || rota.len() > 256
        || !rota.starts_with('/')
        || rota.contains("//")
        || rota.contains("..")
        || rota.contains('\\')
        || rota.contains('?')
        || rota.contains('#')
        || rota.contains('@')
        || rota.chars().any(char::is_whitespace)
        || low.contains("%00")
        || low.contains("%2e")
        || low.contains("%2f")
        || low.contains("%5c")
        || tem_controle_c0_c1(rota)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "nivel3_rota_invalida",
            "rota canônica do desafio Nível 3 inválida",
        ));
    }
    Ok(())
}

/// Calcula o hash criptográfico canônico `acao_hash_sha256` vinculando `acao_codigo`, ordem,
/// método, rota canônica e `SHA-256` do JSON canônico de cada item do lote.
pub fn calcular_hash_lote_nivel3(
    acao_codigo: &str,
    itens: &[ItemAcaoNivel3],
) -> Result<(String, Vec<String>), ErroClienteNativo> {
    let codigo_limpo = acao_codigo.trim();
    if codigo_limpo.is_empty() || codigo_limpo.len() > 80 || tem_controle_c0_c1(codigo_limpo) {
        return Err(ErroClienteNativo::entrada_invalida(
            "nivel3_acao_invalida",
            "acao_codigo de Nível 3 inválido",
        ));
    }
    if itens.is_empty() || itens.len() > MAX_ITENS_LOTE_NIVEL3 {
        return Err(ErroClienteNativo::entrada_invalida(
            "nivel3_lote_invalido",
            format!("lote Nível 3 deve conter entre 1 e {MAX_ITENS_LOTE_NIVEL3} itens"),
        ));
    }

    let mut hashes_itens = Vec::with_capacity(itens.len());
    let mut buf = Vec::with_capacity(128 + itens.len() * 128);
    buf.extend_from_slice(b"nivel3/lote/v1\0");
    anexar_campo_canonico(&mut buf, codigo_limpo.as_bytes());
    let qtd = u32::try_from(itens.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&qtd.to_be_bytes());

    for item in itens {
        validar_rota_canonica_nivel3(&item.rota_canonica)?;
        let resumo_limpo = item.resumo_humano.trim();
        if resumo_limpo.is_empty()
            || resumo_limpo.chars().count() > 240
            || tem_controle_c0_c1(resumo_limpo)
        {
            return Err(ErroClienteNativo::entrada_invalida(
                "nivel3_resumo_invalido",
                "resumo humano do item Nível 3 vazio, grande demais ou com controles",
            ));
        }
        let canon_json = escrever_json_canonico(&item.payload)?;
        let payload_sha = calcular_sha256_hex(canon_json.as_bytes());

        anexar_campo_canonico(&mut buf, item.metodo.como_str().as_bytes());
        anexar_campo_canonico(&mut buf, item.rota_canonica.as_bytes());
        anexar_campo_canonico(&mut buf, payload_sha.as_bytes());
        hashes_itens.push(payload_sha);
    }

    Ok((calcular_sha256_hex(&buf), hashes_itens))
}

async fn verificar_aparelho_admin_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    pessoa: &str,
    ap_id: &str,
    papel_desc: &str,
) -> Result<(), ErroClienteNativo> {
    let epoca_global: i64 =
        sqlx::query("SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1")
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .map(|r| {
                r.try_get::<i64, _>("epoca_seguranca_global")
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))
            })
            .transpose()?
            .unwrap_or(1);

    let ap = sqlx::query(
        "SELECT sd.pessoa, sd.escopo, sd.versao_seguranca AS sd_vseg, \
                sd.epoca_aparelhos AS sd_ep_ap, sd.epoca_seguranca_global AS sd_ep_gl, \
                sd.revogado_em, c.versao_seguranca AS c_vseg, c.epoca_aparelhos AS c_ep_ap \
           FROM sessoes_dispositivo sd \
           JOIN auth_contas c ON c.pessoa = sd.pessoa \
          WHERE sd.aparelho_id = ?",
    )
    .bind(ap_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    let Some(ap) = ap else {
        return Err(ErroClienteNativo::nao_autenticado(
            CODIGO_APARELHO_REVOGADO,
            format!("aparelho {papel_desc} desconhecido"),
        ));
    };
    let ap_pessoa: String = ap
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let ap_escopo: String = ap
        .try_get("escopo")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_vseg: i64 = ap
        .try_get("sd_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_ap: i64 = ap
        .try_get("sd_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let ap_epoca: i64 = ap
        .try_get("sd_ep_gl")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_vseg: i64 = ap
        .try_get("c_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_ep_ap: i64 = ap
        .try_get("c_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let ap_rev: Option<i64> = ap
        .try_get("revogado_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if !igual_tempo_constante_str(&ap_pessoa, pessoa)
        || ap_rev.is_some()
        || sd_vseg != c_vseg
        || sd_ep_ap != c_ep_ap
        || ap_epoca != epoca_global
    {
        return Err(ErroClienteNativo::nao_autenticado(
            CODIGO_APARELHO_REVOGADO,
            format!("aparelho {papel_desc} revogado não pode operar Nível 3"),
        ));
    }
    if ap_escopo != "admin" {
        return Err(ErroClienteNativo::proibido(
            "escopo_proibido",
            format!("aparelho {papel_desc} precisa ter escopo admin para desafios Nível 3"),
        ));
    }
    Ok(())
}

async fn verificar_elegibilidade_conta_e_aparelho_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    pessoa: &str,
    aparelho_id: Option<&str>,
) -> Result<bool, ErroClienteNativo> {
    let conta = sqlx::query(
        "SELECT papel, escopo_acesso, estado, totp_ativo FROM auth_contas WHERE pessoa = ?",
    )
    .bind(pessoa)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(conta) = conta else {
        return Err(ErroClienteNativo::proibido(
            "conta_nao_encontrada",
            "conta não encontrada para elevação Nível 3",
        ));
    };

    let papel: String = conta
        .try_get("papel")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let escopo_acesso: String = conta
        .try_get("escopo_acesso")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let estado: String = conta
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let totp_ativo: i64 = conta
        .try_get("totp_ativo")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if estado == "suspensa" {
        return Err(ErroClienteNativo::proibido(
            "conta_suspensa",
            "conta suspensa não pode criar, ler ou confirmar desafio Nível 3",
        ));
    }
    if estado != "ativa" {
        return Err(ErroClienteNativo::proibido(
            "conta_nao_ativa",
            "apenas contas ativas podem operar Nível 3",
        ));
    }
    if escopo_acesso != "completo" {
        return Err(ErroClienteNativo::proibido(
            "acesso_somente_apps",
            "elevação Nível 3 exige conta com escopo_acesso completo",
        ));
    }
    if papel != "administrador" {
        return Err(ErroClienteNativo::proibido(
            "nivel3_requer_admin",
            "elevação Nível 3 exige papel administrador",
        ));
    }

    if let Some(ap_id) = aparelho_id {
        verificar_aparelho_admin_tx(tx, pessoa, ap_id, "de origem").await?;
    }

    Ok(totp_ativo == 1)
}

/// Cria um desafio Nível 3 servidor-driven vinculado ao hash canônico de rota/lote/payload.
pub async fn criar_desafio_nivel3(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pedido: PedidoCriarDesafioNivel3,
) -> Result<ResumoDesafioNivel3, ErroClienteNativo> {
    if pedido.ttl_s <= 0 || pedido.ttl_s > TTL_NIVEL3_MAX_S {
        return Err(ErroClienteNativo::entrada_invalida(
            "nivel3_ttl_invalido",
            format!("TTL de desafio Nível 3 deve estar entre 1 e {TTL_NIVEL3_MAX_S} segundos"),
        ));
    }

    let (acao_hash_sha256, hashes_itens) =
        calcular_hash_lote_nivel3(&pedido.acao_codigo, &pedido.itens)?;

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let _totp_ativo = verificar_elegibilidade_conta_e_aparelho_tx(
        &mut tx,
        &pedido.pessoa,
        pedido.aparelho_origem_id.as_deref(),
    )
    .await?;

    let desafio_id = gerar_id_hex_128bits()?;
    let expira_em = pedido.agora_s.saturating_add(pedido.ttl_s);

    let mut itens_resumo = Vec::with_capacity(pedido.itens.len());
    for (ordem, (item, sha)) in pedido.itens.iter().zip(hashes_itens.iter()).enumerate() {
        itens_resumo.push(ItemResumoNivel3 {
            ordem,
            metodo: item.metodo,
            rota_canonica: item.rota_canonica.clone(),
            payload_sha256: sha.clone(),
            resumo_humano: item.resumo_humano.trim().to_owned(),
        });
    }

    let meta_json = escrever_json_canonico(&serde_json::json!({
        "exige_fator_forte": pedido.exige_fator_forte,
        "acao_codigo": pedido.acao_codigo.trim(),
        "total_itens": itens_resumo.len(),
    }))?;

    sqlx::query(
        "INSERT INTO auth_desafios \
         (id, tipo, pessoa, aparelho_origem_id, origem_http, ip_prefixo, acao_codigo, \
          acao_hash_sha256, resumo_canonico_json, estado, criado_em, expira_em) \
         VALUES (?, 'admin_nivel3', ?, ?, ?, ?, ?, ?, ?, 'aberto', ?, ?)",
    )
    .bind(&desafio_id)
    .bind(&pedido.pessoa)
    .bind(pedido.aparelho_origem_id.as_deref())
    .bind(&pedido.origem_http)
    .bind(&pedido.ip_prefixo)
    .bind(pedido.acao_codigo.trim())
    .bind(&acao_hash_sha256)
    .bind(&meta_json)
    .bind(pedido.agora_s)
    .bind(expira_em)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        ErroClienteNativo::erro_interno(
            "nivel3_criar_falha",
            format!("falha ao gravar desafio Nível 3: {e}"),
        )
    })?;

    for item in &itens_resumo {
        let resumo_item_json = escrever_json_canonico(&serde_json::json!({
            "resumo_humano": item.resumo_humano
        }))?;
        sqlx::query(
            "INSERT INTO desafios_nivel3_itens \
             (desafio_id, ordem, metodo_http, rota_canonica, payload_sha256, resumo_item_json) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&desafio_id)
        .bind(i64::try_from(item.ordem).unwrap_or(0))
        .bind(item.metodo.como_str())
        .bind(&item.rota_canonica)
        .bind(&item.payload_sha256)
        .bind(&resumo_item_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("nivel3_item_falha", e.to_string()))?;
    }

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "nivel3_criado",
            pessoa: &pedido.pessoa,
            aparelho_id: pedido.aparelho_origem_id.as_deref().unwrap_or(""),
            familia_id: "",
            referencia_id: &desafio_id,
            codigo_resultado: "ok",
            detalhe: &serde_json::json!({
                "acao_codigo": pedido.acao_codigo.trim(),
                "total_itens": itens_resumo.len(),
                "exige_fator_forte": pedido.exige_fator_forte
            }),
            agora_s: pedido.agora_s,
        },
    )
    .await?;

    Ok(ResumoDesafioNivel3 {
        desafio_id,
        acao_codigo: pedido.acao_codigo.trim().to_owned(),
        acao_hash_sha256,
        exige_fator_forte: pedido.exige_fator_forte,
        estado: "aberto".to_owned(),
        criado_em: pedido.agora_s,
        expira_em,
        itens: itens_resumo,
    })
}

/// Leitura servidor-driven `GET /api/v1/auth/nivel3/desafios/{id}` (anti-spoofing do prompt nativo).
/// Revalida elegibilidade da conta (`ativa`, `completo`, `administrador`) e do aparelho leitor/origem (`M1-05`).
pub async fn ler_desafio_nivel3(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    aparelho_leitor_id: Option<&str>,
    desafio_id: &str,
    agora_s: i64,
) -> Result<ResumoDesafioNivel3, ErroClienteNativo> {
    let mut tx = pool_nucleo
        .begin()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_tx", e.to_string()))?;

    let _totp_ativo =
        verificar_elegibilidade_conta_e_aparelho_tx(&mut tx, pessoa, aparelho_leitor_id).await?;

    let row = sqlx::query(
        "SELECT pessoa, aparelho_origem_id, acao_codigo, acao_hash_sha256, \
                resumo_canonico_json, estado, criado_em, expira_em \
           FROM auth_desafios \
          WHERE id = ? AND tipo = 'admin_nivel3'",
    )
    .bind(desafio_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(row) = row else {
        return Err(ErroClienteNativo::nao_encontrado(
            "nivel3_nao_encontrado",
            "desafio Nível 3 inexistente",
        ));
    };

    let dono: String = row
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if !igual_tempo_constante_str(&dono, pessoa) {
        return Err(ErroClienteNativo::nao_encontrado(
            "nivel3_nao_encontrado",
            "desafio Nível 3 inexistente",
        ));
    }

    let aparelho_origem_id: Option<String> = row
        .try_get("aparelho_origem_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if let Some(orig_id) = aparelho_origem_id.as_deref() {
        verificar_aparelho_admin_tx(&mut tx, pessoa, orig_id, "de origem").await?;
        if let Some(leitor_id) = aparelho_leitor_id
            && !igual_tempo_constante_str(orig_id, leitor_id)
        {
            return Err(ErroClienteNativo::proibido(
                "nivel3_aparelho_divergente",
                "aparelho leitor diverge do aparelho de origem do desafio Nível 3",
            ));
        }
    }

    let estado: String = row
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let criado_em: i64 = row
        .try_get("criado_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = row
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if estado == "expirado" || (estado == "aberto" && agora_s > expira_em) {
        return Err(ErroClienteNativo::expirado(
            "nivel3_expirado",
            "desafio Nível 3 expirado",
        ));
    }

    let acao_codigo: String = row
        .try_get("acao_codigo")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let acao_hash_sha256: String = row
        .try_get("acao_hash_sha256")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let meta_str: String = row
        .try_get("resumo_canonico_json")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let exige_fator_forte = serde_json::from_str::<serde_json::Value>(&meta_str)
        .ok()
        .and_then(|v| {
            v.get("exige_fator_forte")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(true);

    let linhas_itens = sqlx::query(
        "SELECT ordem, metodo_http, rota_canonica, payload_sha256, resumo_item_json \
           FROM desafios_nivel3_itens \
          WHERE desafio_id = ? \
          ORDER BY ordem ASC",
    )
    .bind(desafio_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    let mut itens = Vec::with_capacity(linhas_itens.len());
    for l in linhas_itens {
        let ordem_i64: i64 = l
            .try_get("ordem")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let metodo_str: String = l
            .try_get("metodo_http")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let rota_canonica: String = l
            .try_get("rota_canonica")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let payload_sha256: String = l
            .try_get("payload_sha256")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let resumo_json: String = l
            .try_get("resumo_item_json")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let resumo_humano = serde_json::from_str::<serde_json::Value>(&resumo_json)
            .ok()
            .and_then(|v| {
                v.get("resumo_humano")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let metodo = MetodoMutacaoHttp::parse(&metodo_str).ok_or_else(|| {
            ErroClienteNativo::erro_interno("nivel3_metodo_invalido", "método HTTP corrompido")
        })?;
        itens.push(ItemResumoNivel3 {
            ordem: usize::try_from(ordem_i64).unwrap_or(0),
            metodo,
            rota_canonica,
            payload_sha256,
            resumo_humano,
        });
    }

    Ok(ResumoDesafioNivel3 {
        desafio_id: desafio_id.to_owned(),
        acao_codigo,
        acao_hash_sha256,
        exige_fator_forte,
        estado,
        criado_em,
        expira_em,
        itens,
    })
}

/// Valida o fator forte, confere o hash canônico da ação/lote em tempo constante e consome o
/// desafio Nível 3 atomicamente em `BEGIN IMMEDIATE` (uso único: `409` em reuso, `410` em expirado).
pub async fn confirmar_desafio_nivel3(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    verificador: &dyn VerificadorFatorNivel3,
    pedido: PedidoConfirmarDesafioNivel3,
) -> Result<ComprovanteNivel3, ErroClienteNativo> {
    let (hash_recebido, _) =
        calcular_hash_lote_nivel3(&pedido.acao_codigo, &pedido.itens_executados)?;

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let row = sqlx::query(
        "SELECT pessoa, aparelho_origem_id, acao_codigo, acao_hash_sha256, \
                resumo_canonico_json, tentativas, estado, expira_em \
           FROM auth_desafios \
          WHERE id = ? AND tipo = 'admin_nivel3'",
    )
    .bind(&pedido.desafio_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(row) = row else {
        return Err(ErroClienteNativo::nao_encontrado(
            "nivel3_nao_encontrado",
            "desafio Nível 3 inexistente",
        ));
    };

    let dono: String = row
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if !igual_tempo_constante_str(&dono, &pedido.pessoa) {
        return Err(ErroClienteNativo::nao_encontrado(
            "nivel3_nao_encontrado",
            "desafio Nível 3 inexistente",
        ));
    }

    let aparelho_origem_id: Option<String> = row
        .try_get("aparelho_origem_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let acao_codigo_bd: String = row
        .try_get("acao_codigo")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let acao_hash_bd: String = row
        .try_get("acao_hash_sha256")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let meta_str: String = row
        .try_get("resumo_canonico_json")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let tentativas: i64 = row
        .try_get("tentativas")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let estado: String = row
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = row
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    // Revalida elegibilidade da conta (suspensa / não-completo / não-admin bloqueados mesmo se mudou após criar)
    let totp_ativo = verificar_elegibilidade_conta_e_aparelho_tx(
        &mut tx,
        &pedido.pessoa,
        aparelho_origem_id.as_deref(),
    )
    .await?;

    // M1-05: BiometriaAparelho exige aparelho_confirmador_id explícito com escopo admin,
    // e qualquer aparelho confirmador precisa ser admin válido da conta e compatível com a origem.
    if pedido.fator == FatorNivel3::BiometriaAparelho && pedido.aparelho_confirmador_id.is_none() {
        return Err(ErroClienteNativo::proibido(
            "nivel3_aparelho_confirmador_obrigatorio",
            "biometria_aparelho exige aparelho_confirmador_id com escopo admin",
        ));
    }
    if let Some(conf_id) = pedido.aparelho_confirmador_id.as_deref() {
        verificar_aparelho_admin_tx(&mut tx, &pedido.pessoa, conf_id, "confirmador").await?;
    }
    if let Some(orig_id) = aparelho_origem_id.as_deref() {
        let compativel = pedido
            .aparelho_confirmador_id
            .as_deref()
            .is_some_and(|conf_id| igual_tempo_constante_str(orig_id, conf_id));
        if !compativel {
            return Err(ErroClienteNativo::proibido(
                "nivel3_aparelho_divergente",
                "desafio Nível 3 vinculado a aparelho de origem exige confirmação do mesmo aparelho admin",
            ));
        }
    }
    let aparelho_auditoria = pedido
        .aparelho_confirmador_id
        .as_deref()
        .or(aparelho_origem_id.as_deref())
        .unwrap_or("");

    if estado == "consumido" {
        return Err(ErroClienteNativo::conflito(
            "nivel3_ja_consumido",
            "desafio Nível 3 de uso único já foi consumido",
        ));
    }
    if estado == "queimado" {
        return Err(ErroClienteNativo::conflito(
            "nivel3_queimado",
            "desafio Nível 3 queimado por excesso de falhas",
        ));
    }
    if estado == "expirado" {
        return Err(ErroClienteNativo::expirado(
            "nivel3_expirado",
            "desafio Nível 3 expirado",
        ));
    }

    if pedido.agora_s > expira_em {
        sqlx::query(
            "UPDATE auth_desafios SET estado = 'expirado' WHERE id = ? AND estado = 'aberto'",
        )
        .bind(&pedido.desafio_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "nivel3_rejeitado",
                pessoa: &pedido.pessoa,
                aparelho_id: aparelho_auditoria,
                familia_id: "",
                referencia_id: &pedido.desafio_id,
                codigo_resultado: "nivel3_expirado",
                detalhe: &serde_json::json!({ "acao_codigo": acao_codigo_bd }),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::expirado(
            "nivel3_expirado",
            "desafio Nível 3 expirado",
        ));
    }

    let exige_fator_forte = serde_json::from_str::<serde_json::Value>(&meta_str)
        .ok()
        .and_then(|v| {
            v.get("exige_fator_forte")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(true);

    if pedido.fator == FatorNivel3::Totp {
        if exige_fator_forte {
            return Err(ErroClienteNativo::proibido(
                "nivel3_totp_insuficiente",
                "esta ação Nível 3 exige Passkey ou biometria do aparelho (TOTP isolado recusado)",
            ));
        }
        if !totp_ativo {
            return Err(ErroClienteNativo::proibido(
                "nivel3_totp_inativo",
                "TOTP não está ativo na conta",
            ));
        }
    } else if !pedido.prova.verificacao_usuario_presente {
        return Err(ErroClienteNativo::proibido(
            "nivel3_uv_obrigatorio",
            "verificação de presença do usuário (UV) obrigatória para Passkey/biometria",
        ));
    }

    // Conferência em tempo constante do código de ação e do hash canônico do lote/payload
    let hash_confere = igual_tempo_constante_str(&acao_codigo_bd, pedido.acao_codigo.trim())
        && igual_tempo_constante_str(&acao_hash_bd, &hash_recebido);

    if !hash_confere {
        let novas_tentativas = (tentativas + 1).min(MAX_TENTATIVAS_NIVEL3);
        let queimar = novas_tentativas >= MAX_TENTATIVAS_NIVEL3;
        if queimar {
            sqlx::query(
                "UPDATE auth_desafios SET tentativas = ?, estado = 'queimado' \
                  WHERE id = ? AND estado = 'aberto'",
            )
            .bind(novas_tentativas)
            .bind(&pedido.desafio_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        } else {
            sqlx::query("UPDATE auth_desafios SET tentativas = ? WHERE id = ?")
                .bind(novas_tentativas)
                .bind(&pedido.desafio_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "nivel3_rejeitado",
            pessoa: &pedido.pessoa,
            aparelho_id: aparelho_auditoria,
            familia_id: "",
            referencia_id: &pedido.desafio_id,
            codigo_resultado: "nivel3_payload_adulterado",
            detalhe: &serde_json::json!({ "tentativas": novas_tentativas, "queimado": queimar }),
            agora_s: pedido.agora_s,
        },
    )
        .await?;
        return Err(ErroClienteNativo::conflito(
            "nivel3_payload_adulterado",
            "rota, ordem ou payload divergente do desafio Nível 3 assinado",
        ));
    }

    let res_fator = verificador.verificar_fator_detalhado(
        &pedido.pessoa,
        &pedido.desafio_id,
        &acao_hash_bd,
        pedido.fator,
        &pedido.prova,
        pedido.agora_s,
    )?;

    if let ResultadoVerificacaoFator::Rejeitado { motivo } = res_fator {
        let novas_tentativas = (tentativas + 1).min(MAX_TENTATIVAS_NIVEL3);
        let queimar = novas_tentativas >= MAX_TENTATIVAS_NIVEL3;
        if queimar {
            sqlx::query(
                "UPDATE auth_desafios SET tentativas = ?, estado = 'queimado' \
                  WHERE id = ? AND estado = 'aberto'",
            )
            .bind(novas_tentativas)
            .bind(&pedido.desafio_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        } else {
            sqlx::query("UPDATE auth_desafios SET tentativas = ? WHERE id = ?")
                .bind(novas_tentativas)
                .bind(&pedido.desafio_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "nivel3_rejeitado",
                pessoa: &pedido.pessoa,
                aparelho_id: aparelho_auditoria,
                familia_id: "",
                referencia_id: &pedido.desafio_id,
                codigo_resultado: &motivo,
                detalhe: &serde_json::json!({
                    "fator": pedido.fator.como_str(),
                    "tentativas": novas_tentativas,
                    "queimado": queimar,
                    "motivo": motivo
                }),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::nao_autenticado(
            "nivel3_fator_invalido",
            "prova do fator Nível 3 inválida",
        )
        .com_detalhes(serde_json::json!({ "motivo": motivo })));
    }

    let upd = sqlx::query(
        "UPDATE auth_desafios \
            SET estado = 'consumido', consumido_em = ? \
          WHERE id = ? AND estado = 'aberto'",
    )
    .bind(pedido.agora_s)
    .bind(&pedido.desafio_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    if upd.rows_affected() != 1 {
        return Err(ErroClienteNativo::conflito(
            "nivel3_ja_consumido",
            "desafio Nível 3 consumido concorrentemente",
        ));
    }

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "nivel3_confirmado",
            pessoa: &pedido.pessoa,
            aparelho_id: aparelho_auditoria,
            familia_id: "",
            referencia_id: &pedido.desafio_id,
            codigo_resultado: "ok",
            detalhe: &serde_json::json!({
                "acao_codigo": acao_codigo_bd,
                "fator": pedido.fator.como_str()
            }),
            agora_s: pedido.agora_s,
        },
    )
    .await?;

    Ok(ComprovanteNivel3 {
        desafio_id: pedido.desafio_id,
        acao_codigo: acao_codigo_bd,
        acao_hash_sha256: acao_hash_bd,
        fator_usado: pedido.fator,
        consumido_em: pedido.agora_s,
    })
}
