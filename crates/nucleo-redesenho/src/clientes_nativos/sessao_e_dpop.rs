//! Sessões de aparelho, refresh rotativo com graça de `30 s`, revogação em reuso
//! (`401 aparelho_revogado`), escopos por dispositivo, token `avisos:ler` e validador `DPoP`
//! (`CM-11`, `CM-12`, `CM-13`, `CM-14`, `CM-15`).

use std::collections::HashMap;
use std::sync::Arc;

use nucleo_fundacao::{Cofre, EscopoCofre};
use serde::{Deserialize, Serialize};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use tokio::sync::Mutex;
use url::Url;

use super::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, EventoSegurancaAparelho,
    SegredoOpaco, b64url_decodificar, calcular_sha256_b64url, calcular_sha256_hex,
    gerar_id_hex_128bits, gerar_token_256bits_b64url, igual_tempo_constante_str,
    iniciar_tx_imediata, registrar_evento_seguranca, tem_controle_c0_c1,
};

/// Código padronizado obrigatório para aparelho revogado (`CM-14.3`).
pub const CODIGO_APARELHO_REVOGADO: &str = "aparelho_revogado";

/// TTL padrão do access token de aparelho (`15 min = 900 s`, teto da migração `049`).
pub const TTL_TOKEN_ACESSO_S: i64 = 900;

/// TTL deslizante do refresh token (`30 dias`).
pub const TTL_REFRESH_DESLIZANTE_S: i64 = 2_592_000;

/// Teto absoluto de vida de uma família de refresh tokens (`90 dias`).
pub const TETO_REFRESH_ABSOLUTO_S: i64 = 7_776_000;

/// Janela de graça para reenvio legítimo do refresh token imediatamente anterior (`30 s`, `CM-12.3`).
pub const JANELA_GRACA_REFRESH_S: i64 = 30;

/// TTL do token estrito `avisos:ler` (`30 dias`, rotacionado e revogado junto do aparelho).
pub const TTL_TOKEN_AVISOS_S: i64 = 2_592_000;

/// Janela de tolerância do claim `iat` em provas DPoP (`±60 s`, `CM-11`).
pub const JANELA_DPOP_IAT_S: i64 = 60;

/// TTL de persistência do `jti` na tabela `dpop_jti_usados` (`120 s`, `CM-11`).
pub const TTL_DPOP_JTI_S: i64 = 120;

/// Tamanho máximo aceito para o cabeçalho JWT `DPoP` (`8 KiB`).
pub const MAX_BYTES_PROVA_DPOP: usize = 8 * 1024;

/// Teto de entradas mantidas no buffer cifrado de graça em RAM.
const MAX_ENTRADAS_GRACA_RAM: usize = 4096;

/// Chaves privadas JWK proibidas em provas DPoP (RFC 9449 §4.3).
const CAMPOS_JWK_PRIVADOS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Verificador de assinatura de provas DPoP (`EdDSA` / `ES256`), isolado para `M1-WIRE`.
pub trait VerificadorAssinaturaDpop: Send + Sync {
    fn verificar_dpop_assinatura(
        &self,
        algoritmo: AlgoritmoChaveAparelho,
        jwk_json: &serde_json::Value,
        chave_publica_registrada: &str,
        entrada_assinada: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroClienteNativo>;
}

/// Tokens emitidos inicialmente ao concluir o pareamento de um aparelho.
#[derive(Debug, Clone)]
pub struct TokensIniciaisAparelho {
    pub familia_id: String,
    pub access_token: SegredoOpaco,
    pub access_expira_em: i64,
    pub refresh_token: SegredoOpaco,
    pub refresh_expira_em: i64,
    pub refresh_teto_absoluto_em: i64,
    pub avisos_token: SegredoOpaco,
    pub avisos_expira_em: i64,
}

/// Par devolvido por [`renovar_sessao`].
#[derive(Debug, Clone)]
pub struct ResultadoRenovacaoSessao {
    pub aparelho_id: String,
    pub familia_id: String,
    pub access_token: SegredoOpaco,
    pub access_expira_em: i64,
    pub refresh_token: SegredoOpaco,
    pub refresh_expira_em: i64,
    pub refresh_teto_absoluto_em: i64,
    pub avisos_token: Option<SegredoOpaco>,
    pub avisos_expira_em: Option<i64>,
    pub reutilizou_janela_graca: bool,
}

#[derive(Serialize, Deserialize)]
struct ParGracaSerializado {
    access_token: String,
    access_expira_em: i64,
    refresh_token: String,
    refresh_expira_em: i64,
    refresh_teto_absoluto_em: i64,
    #[serde(default)]
    avisos_token: Option<String>,
    #[serde(default)]
    avisos_expira_em: Option<i64>,
}

struct EntradaGracaCifrada {
    aparelho_id: String,
    cifrado: String,
    expira_em: i64,
}

/// Buffer efêmero em RAM cifrado via [`Cofre`] para a janela de graça de `30 s` (`CM-12.3`).
#[derive(Clone)]
pub struct BufferGracaRefresh {
    cofre: Arc<Cofre>,
    entradas: Arc<Mutex<HashMap<String, EntradaGracaCifrada>>>,
}

impl std::fmt::Debug for BufferGracaRefresh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BufferGracaRefresh")
            .field("cofre_pronto", &self.cofre.pronto())
            .finish()
    }
}

impl BufferGracaRefresh {
    pub fn novo(cofre: Arc<Cofre>) -> Result<Self, ErroClienteNativo> {
        if !cofre.pronto() {
            return Err(ErroClienteNativo::erro_interno(
                "cofre_indisponivel",
                "Cofre inativo para o buffer de graça de refresh",
            ));
        }
        Ok(Self {
            cofre,
            entradas: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    async fn guardar(
        &self,
        token_hash_anterior: &str,
        aparelho_id: &str,
        par: &ParGracaSerializado,
        graca_ate: i64,
        agora_s: i64,
    ) -> Result<(), ErroClienteNativo> {
        let json = serde_json::to_string(par)
            .map_err(|e| ErroClienteNativo::erro_interno("graca_serializar", e.to_string()))?;
        let escopo = EscopoCofre::Personalizado {
            escopo: "refresh_graca".to_owned(),
            id: aparelho_id.to_owned(),
        };
        let cifrado = self.cofre.cifrar_no_escopo(&escopo, &json)?;
        let mut mapa = self.entradas.lock().await;
        mapa.retain(|_, v| v.expira_em > agora_s);
        if mapa.len() >= MAX_ENTRADAS_GRACA_RAM
            && let Some(chave_mais_antiga) = mapa
                .iter()
                .min_by_key(|(_, v)| v.expira_em)
                .map(|(k, _)| k.clone())
        {
            mapa.remove(&chave_mais_antiga);
        }
        mapa.insert(
            token_hash_anterior.to_owned(),
            EntradaGracaCifrada {
                aparelho_id: aparelho_id.to_owned(),
                cifrado,
                expira_em: graca_ate,
            },
        );
        Ok(())
    }

    async fn abrir(
        &self,
        token_hash_anterior: &str,
        aparelho_id: &str,
        agora_s: i64,
    ) -> Option<ParGracaSerializado> {
        let mut mapa = self.entradas.lock().await;
        mapa.retain(|_, v| v.expira_em >= agora_s);
        let entrada = mapa.get(token_hash_anterior)?;
        if entrada.aparelho_id != aparelho_id || entrada.expira_em < agora_s {
            return None;
        }
        let escopo = EscopoCofre::Personalizado {
            escopo: "refresh_graca".to_owned(),
            id: aparelho_id.to_owned(),
        };
        let claro = self.cofre.abrir_no_escopo(&escopo, &entrada.cifrado)?;
        serde_json::from_str(&claro).ok()
    }

    /// Remove do buffer efêmero em RAM todas as entradas de um aparelho revogado.
    pub async fn purgar_aparelho(&self, aparelho_id: &str) {
        let mut mapa = self.entradas.lock().await;
        mapa.retain(|_, v| v.aparelho_id != aparelho_id);
    }

    /// Simula reinício do servidor limpando o buffer efêmero de RAM (útil em testes `CM-12.3`).
    pub async fn limpar_tudo(&self) {
        let mut mapa = self.entradas.lock().await;
        mapa.clear();
    }
}

/// Dados verificados de uma prova DPoP (RFC 9449 + `CM-11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvaDpopVerificada {
    pub jti: String,
    pub htm: String,
    pub htu_normalizado: String,
    pub iat: i64,
    pub ath: Option<String>,
}

/// Parâmetros de validação de uma prova DPoP.
#[derive(Debug, Clone)]
pub struct ContextoDpop<'a> {
    pub aparelho_id: &'a str,
    pub algoritmo_registrado: AlgoritmoChaveAparelho,
    pub chave_publica_registrada: &'a str,
    pub metodo_esperado: &'a str,
    pub url_esperada: &'a str,
    pub token_vinculado: Option<&'a str>,
    pub agora_s: i64,
}

/// Identidade autenticada devolvida ao validar um access token + prova DPoP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessaoAparelhoAutenticada {
    pub aparelho_id: String,
    pub pessoa: String,
    pub papel_conta: String,
    pub escopo_acesso_conta: String,
    pub escopo_aparelho: EscopoAparelho,
    pub familia_id: String,
}

/// Emite o primeiro conjunto de credenciais do aparelho dentro da transação de confirmação do pareamento.
pub(crate) async fn emitir_tokens_iniciais_tx(
    tx: &mut Transaction<'_, Sqlite>,
    aparelho_id: &str,
    agora_s: i64,
) -> Result<TokensIniciaisAparelho, ErroClienteNativo> {
    let familia_id = format!("fam_{}", gerar_id_hex_128bits()?);
    let access_token = gerar_token_256bits_b64url()?;
    let refresh_token = gerar_token_256bits_b64url()?;
    let avisos_token = gerar_token_256bits_b64url()?;

    let access_hash = calcular_sha256_hex(access_token.as_bytes());
    let refresh_hash = calcular_sha256_hex(refresh_token.as_bytes());
    let avisos_hash = calcular_sha256_hex(avisos_token.as_bytes());

    let access_expira_em = agora_s.saturating_add(TTL_TOKEN_ACESSO_S);
    let refresh_expira_em = agora_s.saturating_add(TTL_REFRESH_DESLIZANTE_S);
    let refresh_teto_absoluto_em = agora_s.saturating_add(TETO_REFRESH_ABSOLUTO_S);
    let avisos_expira_em = agora_s.saturating_add(TTL_TOKEN_AVISOS_S);

    sqlx::query(
        "INSERT INTO aparelhos_tokens_acesso \
         (token_hash, aparelho_id, familia_id, criado_em, expira_em) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&access_hash)
    .bind(aparelho_id)
    .bind(&familia_id)
    .bind(agora_s)
    .bind(access_expira_em)
    .execute(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_at", e.to_string()))?;

    sqlx::query(
        "INSERT INTO aparelhos_tokens_refresh \
         (token_hash, familia_id, aparelho_id, criado_em, expira_em, teto_absoluto_em) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&refresh_hash)
    .bind(&familia_id)
    .bind(aparelho_id)
    .bind(agora_s)
    .bind(refresh_expira_em)
    .bind(refresh_teto_absoluto_em)
    .execute(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_rt", e.to_string()))?;

    sqlx::query(
        "INSERT INTO aparelhos_tokens_avisos \
         (token_hash, aparelho_id, criado_em, expira_em) \
         VALUES (?, ?, ?, ?)",
    )
    .bind(&avisos_hash)
    .bind(aparelho_id)
    .bind(agora_s)
    .bind(avisos_expira_em)
    .execute(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_av", e.to_string()))?;

    Ok(TokensIniciaisAparelho {
        familia_id,
        access_token: SegredoOpaco::de_texto(access_token),
        access_expira_em,
        refresh_token: SegredoOpaco::de_texto(refresh_token),
        refresh_expira_em,
        refresh_teto_absoluto_em,
        avisos_token: SegredoOpaco::de_texto(avisos_token),
        avisos_expira_em,
    })
}

/// Normaliza uma URL HTTP(S) para comparação `htu` do DPoP removendo query e fragmento,
/// padronizando esquema/host em minúsculas e omitindo porta padrão (`80`/`443`).
pub fn normalizar_htu_dpop(url_str: &str) -> Result<String, ErroClienteNativo> {
    if url_str.is_empty() || tem_controle_c0_c1(url_str) {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_htu_invalido",
            "URL htu DPoP vazia ou com controles",
        ));
    }
    let mut parsed = Url::parse(url_str).map_err(|_| {
        ErroClienteNativo::nao_autenticado("dpop_htu_invalido", "URL htu DPoP malformada")
    })?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_htu_invalido",
            "esquema htu DPoP deve ser http ou https",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_htu_invalido",
            "htu DPoP não pode conter credenciais embutidas",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_htu_invalido",
            "htu DPoP sem host válido",
        ));
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

#[derive(Deserialize)]
struct HeaderDpop {
    typ: String,
    alg: String,
    jwk: serde_json::Value,
}

#[derive(Deserialize)]
struct PayloadDpop {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    #[serde(default)]
    ath: Option<String>,
}

/// Valida criptográfica e estruturalmente uma prova JWT `DPoP` (sem ainda persistir o `jti`).
fn validar_dpop_sem_persistir(
    prova_jwt: &str,
    verificador: &dyn VerificadorAssinaturaDpop,
    ctx: &ContextoDpop<'_>,
) -> Result<ProvaDpopVerificada, ErroClienteNativo> {
    let limpa = prova_jwt.trim();
    if limpa.is_empty() || limpa.len() > MAX_BYTES_PROVA_DPOP || tem_controle_c0_c1(limpa) {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_invalido",
            "cabeçalho DPoP ausente, grande demais ou malformado",
        ));
    }
    let partes: Vec<&str> = limpa.split('.').collect();
    if partes.len() != 3 {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_invalido",
            "prova DPoP deve ser um JWT compacto de 3 segmentos",
        ));
    }

    let header_bytes = b64url_decodificar(partes[0]).ok_or_else(|| {
        ErroClienteNativo::nao_autenticado("dpop_invalido", "header DPoP Base64URL inválido")
    })?;
    let payload_bytes = b64url_decodificar(partes[1]).ok_or_else(|| {
        ErroClienteNativo::nao_autenticado("dpop_invalido", "payload DPoP Base64URL inválido")
    })?;
    let sig_bytes = b64url_decodificar(partes[2]).ok_or_else(|| {
        ErroClienteNativo::nao_autenticado("dpop_invalido", "assinatura DPoP Base64URL inválida")
    })?;
    if sig_bytes.is_empty() {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_invalido",
            "assinatura DPoP vazia",
        ));
    }

    let header: HeaderDpop = serde_json::from_slice(&header_bytes).map_err(|_| {
        ErroClienteNativo::nao_autenticado("dpop_invalido", "JSON do header DPoP inválido")
    })?;
    if !header.typ.eq_ignore_ascii_case("dpop+jwt") {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_typ_invalido",
            "header typ DPoP deve ser dpop+jwt",
        ));
    }
    if header.alg != ctx.algoritmo_registrado.alg_dpop() {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_alg_invalido",
            "algoritmo DPoP não corresponde à chave registrada do aparelho",
        ));
    }
    let Some(jwk_obj) = header.jwk.as_object() else {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_jwk_invalido",
            "header jwk DPoP deve ser um objeto JSON",
        ));
    };
    for campo_privado in CAMPOS_JWK_PRIVADOS {
        if jwk_obj.contains_key(*campo_privado) {
            return Err(ErroClienteNativo::nao_autenticado(
                "dpop_jwk_privado_proibido",
                "JWK de prova DPoP não pode conter parâmetros de chave privada",
            ));
        }
    }

    let payload: PayloadDpop = serde_json::from_slice(&payload_bytes).map_err(|_| {
        ErroClienteNativo::nao_autenticado("dpop_invalido", "JSON do payload DPoP inválido")
    })?;

    if !(8..=128).contains(&payload.jti.len())
        || tem_controle_c0_c1(&payload.jti)
        || !payload.jti.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_jti_invalido",
            "claim jti DPoP deve ter 8..=128 caracteres ASCII imprimíveis sem espaço",
        ));
    }

    if !payload.htm.eq_ignore_ascii_case(ctx.metodo_esperado) {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_htm_divergente",
            "método HTTP (htm) da prova DPoP não confere com a requisição",
        ));
    }

    // RFC 9449 §4.2: o claim `htu` da prova não deve trazer query nem fragmento.
    if payload.htu.contains('?') || payload.htu.contains('#') {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_htu_com_query_ou_fragmento",
            "claim htu DPoP não pode conter query ou fragmento",
        ));
    }
    let htu_prova = normalizar_htu_dpop(&payload.htu)?;
    let htu_esperado = normalizar_htu_dpop(ctx.url_esperada)?;
    if htu_prova != htu_esperado {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_htu_divergente",
            "URL (htu) da prova DPoP não confere com a rota requisitada",
        ));
    }

    if payload.iat.abs_diff(ctx.agora_s) > u64::try_from(JANELA_DPOP_IAT_S).unwrap_or(60) {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_iat_fora_da_janela",
            "timestamp iat da prova DPoP fora da janela de ±60 segundos",
        ));
    }

    if let Some(token) = ctx.token_vinculado {
        let Some(ref ath) = payload.ath else {
            return Err(ErroClienteNativo::nao_autenticado(
                "dpop_ath_ausente",
                "claim ath obrigatório ausente na prova DPoP",
            ));
        };
        let ath_esperado = calcular_sha256_b64url(token.as_bytes());
        if !igual_tempo_constante_str(ath, &ath_esperado) {
            return Err(ErroClienteNativo::nao_autenticado(
                "dpop_ath_divergente",
                "hash de token (ath) da prova DPoP não confere",
            ));
        }
    }

    let entrada_assinada = format!("{}.{}", partes[0], partes[1]);
    let assinatura_ok = verificador.verificar_dpop_assinatura(
        ctx.algoritmo_registrado,
        &header.jwk,
        ctx.chave_publica_registrada,
        entrada_assinada.as_bytes(),
        &sig_bytes,
    )?;
    if !assinatura_ok {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_chave_divergente",
            "assinatura da prova DPoP inválida para a chave vinculada ao aparelho",
        ));
    }

    Ok(ProvaDpopVerificada {
        jti: payload.jti,
        htm: payload.htm.to_ascii_uppercase(),
        htu_normalizado: htu_prova,
        iat: payload.iat,
        ath: payload.ath,
    })
}

async fn registrar_jti_dpop_tx(
    tx: &mut Transaction<'_, Sqlite>,
    aparelho_id: &str,
    jti: &str,
    iat: i64,
    agora_s: i64,
) -> Result<(), ErroClienteNativo> {
    let jti_hash = calcular_sha256_hex(jti.as_bytes());
    let expira_em = agora_s
        .saturating_add(TTL_DPOP_JTI_S)
        .max(iat.saturating_add(JANELA_DPOP_IAT_S).saturating_add(1))
        .min(agora_s.saturating_add(300));

    sqlx::query("DELETE FROM dpop_jti_usados WHERE aparelho_id = ? AND expira_em < ?")
        .bind(aparelho_id)
        .bind(agora_s)
        .execute(&mut **tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_del_jti", e.to_string()))?;

    let ins = sqlx::query(
        "INSERT INTO dpop_jti_usados (aparelho_id, jti_hash, criado_em, expira_em) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT(aparelho_id, jti_hash) DO NOTHING",
    )
    .bind(aparelho_id)
    .bind(&jti_hash)
    .bind(agora_s)
    .bind(expira_em)
    .execute(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_jti", e.to_string()))?;

    if ins.rows_affected() != 1 {
        return Err(ErroClienteNativo::nao_autenticado(
            "dpop_replay",
            "jti da prova DPoP já foi utilizado (replay bloqueado)",
        ));
    }
    Ok(())
}

/// Valida uma prova DPoP completa e persiste atomicamente o `jti` anti-replay em `dpop_jti_usados`.
pub async fn verificar_dpop(
    pool_nucleo: &SqlitePool,
    pool_eventos: Option<&SqlitePool>,
    pessoa_para_evento: Option<&str>,
    prova_jwt: &str,
    verificador: &dyn VerificadorAssinaturaDpop,
    ctx: &ContextoDpop<'_>,
) -> Result<ProvaDpopVerificada, ErroClienteNativo> {
    let verificada = validar_dpop_sem_persistir(prova_jwt, verificador, ctx)?;

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let res = registrar_jti_dpop_tx(
        &mut tx,
        ctx.aparelho_id,
        &verificada.jti,
        verificada.iat,
        ctx.agora_s,
    )
    .await;
    match res {
        Ok(()) => {
            tx.commit()
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
            Ok(verificada)
        }
        Err(err) => {
            drop(tx);
            if err.codigo == "dpop_replay"
                && let (Some(ev_pool), Some(pessoa)) = (pool_eventos, pessoa_para_evento)
            {
                let _ = registrar_evento_seguranca(
        ev_pool,
        EventoSegurancaAparelho {
            evento_tipo: "dpop_replay_bloqueado",
            pessoa,
            aparelho_id: ctx.aparelho_id,
            familia_id: "",
            referencia_id: "",
            codigo_resultado: "dpop_replay",
            detalhe: &serde_json::json!({ "htm": verificada.htm, "htu": verificada.htu_normalizado }),
            agora_s: ctx.agora_s,
        },
    )
                .await;
            }
            Err(err)
        }
    }
}

async fn revogar_aparelho_e_familia_tx(
    tx: &mut Transaction<'_, Sqlite>,
    aparelho_id: &str,
    familia_id: &str,
    motivo: &str,
    agora_s: i64,
) -> Result<(), ErroClienteNativo> {
    if familia_id.is_empty() {
        sqlx::query(
            "UPDATE aparelhos_tokens_refresh \
                SET revogado_em = COALESCE(revogado_em, ?) \
              WHERE aparelho_id = ?",
        )
        .bind(agora_s)
        .bind(aparelho_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_rt", e.to_string()))?;

        sqlx::query(
            "UPDATE aparelhos_tokens_acesso \
                SET revogado_em = COALESCE(revogado_em, ?) \
              WHERE aparelho_id = ?",
        )
        .bind(agora_s)
        .bind(aparelho_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_at", e.to_string()))?;
    } else {
        sqlx::query(
            "UPDATE aparelhos_tokens_refresh \
                SET revogado_em = COALESCE(revogado_em, ?) \
              WHERE familia_id = ? OR aparelho_id = ?",
        )
        .bind(agora_s)
        .bind(familia_id)
        .bind(aparelho_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_rt", e.to_string()))?;

        sqlx::query(
            "UPDATE aparelhos_tokens_acesso \
                SET revogado_em = COALESCE(revogado_em, ?) \
              WHERE familia_id = ? OR aparelho_id = ?",
        )
        .bind(agora_s)
        .bind(familia_id)
        .bind(aparelho_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_at", e.to_string()))?;
    }

    sqlx::query(
        "UPDATE aparelhos_tokens_avisos \
            SET revogado_em = COALESCE(revogado_em, ?) \
          WHERE aparelho_id = ?",
    )
    .bind(agora_s)
    .bind(aparelho_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_av", e.to_string()))?;

    sqlx::query(
        "UPDATE sessoes_dispositivo \
            SET revogado_em = COALESCE(revogado_em, ?), \
                motivo_revogacao = COALESCE(motivo_revogacao, ?) \
          WHERE aparelho_id = ?",
    )
    .bind(agora_s)
    .bind(motivo)
    .bind(aparelho_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_ap", e.to_string()))?;

    sqlx::query("UPDATE push_inscricoes SET ativa = 0, atualizado_em = ? WHERE aparelho_id = ?")
        .bind(agora_s)
        .bind(aparelho_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_push", e.to_string()))?;

    sqlx::query(
        "UPDATE bilhetes_app \
            SET revogado_em = COALESCE(revogado_em, ?) \
          WHERE origem_tipo = 'aparelho' AND sessao_origem_ref = ? AND consumido_em IS NULL",
    )
    .bind(agora_s)
    .bind(aparelho_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_bilhetes", e.to_string()))?;

    sqlx::query("DELETE FROM push_foco_ativo WHERE aparelho_id = ?")
        .bind(aparelho_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_del_foco", e.to_string()))?;

    Ok(())
}

/// Parâmetros de renovação de sessão (`POST /api/v1/auth/aparelhos/renovar`).
#[derive(Debug, Clone)]
pub struct PedidoRenovacaoSessao<'a> {
    pub refresh_token: &'a str,
    pub prova_dpop_jwt: &'a str,
    pub url_renovacao: &'a str,
    pub rotacionar_avisos_token: bool,
    pub agora_s: i64,
}

/// Rotaciona `refresh_token` dentro da mesma família em transação `BEGIN IMMEDIATE`:
/// - respeita janela de graça de `30 s` para o token imediatamente anterior (RAM cifrada + fallback
///   pós-reinício `CM-12.3`) sem duplicar família;
/// - detecta reuso fora da graça, de ancestral mais antigo, de token já revogado ou com chave DPoP
///   divergente, revogando toda a família e o aparelho (`401 aparelho_revogado`) e gravando evento
///   imutável em `005`, sem afetar aparelhos irmãos.
pub async fn renovar_sessao(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    buffer_graca: &BufferGracaRefresh,
    verificador_dpop: &dyn VerificadorAssinaturaDpop,
    pedido: PedidoRenovacaoSessao<'_>,
) -> Result<ResultadoRenovacaoSessao, ErroClienteNativo> {
    if pedido.refresh_token.trim().len() < 32 || tem_controle_c0_c1(pedido.refresh_token) {
        return Err(ErroClienteNativo::nao_autenticado(
            "refresh_invalido",
            "refresh token malformado",
        ));
    }
    let token_hash = calcular_sha256_hex(pedido.refresh_token.as_bytes());
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;

    let linha = sqlx::query(
        "SELECT rt.familia_id, rt.aparelho_id, rt.sucessor_hash, rt.usado_em, rt.expira_em, \
                rt.teto_absoluto_em, rt.revogado_em AS rt_revogado_em, \
                sd.pessoa, sd.chave_publica, sd.algoritmo_chave, sd.versao_seguranca AS sd_vseg, \
                sd.epoca_aparelhos AS sd_ep_ap, sd.epoca_seguranca_global AS sd_ep_gl, \
                sd.revogado_em AS sd_revogado_em, \
                c.estado AS conta_estado, c.versao_seguranca AS c_vseg, c.epoca_aparelhos AS c_ep_ap \
           FROM aparelhos_tokens_refresh rt \
           JOIN sessoes_dispositivo sd ON sd.aparelho_id = rt.aparelho_id \
           JOIN auth_contas c ON c.pessoa = sd.pessoa \
          WHERE rt.token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(linha) = linha else {
        return Err(ErroClienteNativo::nao_autenticado(
            "refresh_invalido",
            "refresh token desconhecido",
        ));
    };

    let familia_id: String = linha
        .try_get("familia_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let aparelho_id: String = linha
        .try_get("aparelho_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sucessor_hash: Option<String> = linha
        .try_get("sucessor_hash")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let usado_em: Option<i64> = linha
        .try_get("usado_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = linha
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let teto_absoluto_em: i64 = linha
        .try_get("teto_absoluto_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let rt_revogado_em: Option<i64> = linha
        .try_get("rt_revogado_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let pessoa: String = linha
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let chave_publica: String = linha
        .try_get("chave_publica")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let alg_str: String = linha
        .try_get("algoritmo_chave")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_vseg: i64 = linha
        .try_get("sd_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_ap: i64 = linha
        .try_get("sd_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_gl: i64 = linha
        .try_get("sd_ep_gl")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_revogado_em: Option<i64> = linha
        .try_get("sd_revogado_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let conta_estado: String = linha
        .try_get("conta_estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_vseg: i64 = linha
        .try_get("c_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_ep_ap: i64 = linha
        .try_get("c_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    let epoca_global: i64 =
        sqlx::query("SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .and_then(|r| r.try_get("epoca_seguranca_global").ok())
            .unwrap_or(1);

    let algoritmo = AlgoritmoChaveAparelho::parse(&alg_str).ok_or_else(|| {
        ErroClienteNativo::erro_interno("algoritmo_invalido", "algoritmo desconhecido no banco")
    })?;

    // Se aparelho ou época já foram revogados/avançados, responde imediatamente `401 aparelho_revogado`.
    if sd_revogado_em.is_some()
        || conta_estado != "ativa"
        || sd_vseg != c_vseg
        || sd_ep_ap != c_ep_ap
        || sd_ep_gl != epoca_global
    {
        revogar_aparelho_e_familia_tx(
            &mut tx,
            &aparelho_id,
            &familia_id,
            "epoca_ou_conta_invalidada",
            pedido.agora_s,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        buffer_graca.purgar_aparelho(&aparelho_id).await;
        return Err(ErroClienteNativo::nao_autenticado(
            CODIGO_APARELHO_REVOGADO,
            "aparelho revogado ou credenciais da conta invalidadas",
        ));
    }

    // Valida DPoP vinculado ao refresh_token (ath + chave registrada).
    // Se a assinatura/chave divergir da registrada no aparelho, revoga toda a família (`CM-12.4`).
    let ctx_dpop = ContextoDpop {
        aparelho_id: &aparelho_id,
        algoritmo_registrado: algoritmo,
        chave_publica_registrada: &chave_publica,
        metodo_esperado: "POST",
        url_esperada: pedido.url_renovacao,
        token_vinculado: Some(pedido.refresh_token),
        agora_s: pedido.agora_s,
    };
    let prova = match validar_dpop_sem_persistir(pedido.prova_dpop_jwt, verificador_dpop, &ctx_dpop)
    {
        Ok(p) => p,
        Err(err) if err.codigo == "dpop_chave_divergente" || err.codigo == "dpop_alg_invalido" => {
            revogar_aparelho_e_familia_tx(
                &mut tx,
                &aparelho_id,
                &familia_id,
                "dpop_chave_divergente",
                pedido.agora_s,
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
            buffer_graca.purgar_aparelho(&aparelho_id).await;
            registrar_evento_seguranca(
                pool_eventos,
                EventoSegurancaAparelho {
                    evento_tipo: "dpop_chave_divergente",
                    pessoa: &pessoa,
                    aparelho_id: &aparelho_id,
                    familia_id: &familia_id,
                    referencia_id: "",
                    codigo_resultado: CODIGO_APARELHO_REVOGADO,
                    detalhe: &serde_json::json!({
                        "motivo": "chave_ou_alg_dpop_divergente_no_refresh",
                        "codigo_origem": err.codigo
                    }),
                    agora_s: pedido.agora_s,
                },
            )
            .await?;
            return Err(ErroClienteNativo::nao_autenticado(
                CODIGO_APARELHO_REVOGADO,
                "chave ou algoritmo DPoP divergente no refresh; família e aparelho revogados",
            ));
        }
        Err(err) => return Err(err),
    };

    if let Err(err) =
        registrar_jti_dpop_tx(&mut tx, &aparelho_id, &prova.jti, prova.iat, pedido.agora_s).await
    {
        drop(tx);
        if err.codigo == "dpop_replay" {
            let _ = registrar_evento_seguranca(
                pool_eventos,
                EventoSegurancaAparelho {
                    evento_tipo: "dpop_replay_bloqueado",
                    pessoa: &pessoa,
                    aparelho_id: &aparelho_id,
                    familia_id: &familia_id,
                    referencia_id: "",
                    codigo_resultado: "dpop_replay",
                    detalhe: &serde_json::json!({ "rota": "renovar_sessao" }),
                    agora_s: pedido.agora_s,
                },
            )
            .await;
        }
        return Err(err);
    }

    // Reuso de refresh token já revogado → revoga toda a família e aparelho (`401 aparelho_revogado`).
    if rt_revogado_em.is_some() {
        revogar_aparelho_e_familia_tx(
            &mut tx,
            &aparelho_id,
            &familia_id,
            "reuso_refresh_revogado",
            pedido.agora_s,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        buffer_graca.purgar_aparelho(&aparelho_id).await;
        registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "refresh_reuso_revogado",
                pessoa: &pessoa,
                aparelho_id: &aparelho_id,
                familia_id: &familia_id,
                referencia_id: "",
                codigo_resultado: CODIGO_APARELHO_REVOGADO,
                detalhe: &serde_json::json!({ "motivo": "token_ja_revogado" }),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::nao_autenticado(
            CODIGO_APARELHO_REVOGADO,
            "reuso de refresh token revogado; família e aparelho revogados",
        ));
    }

    // Verifica expiração deslizante e teto absoluto de 90 dias
    if pedido.agora_s >= expira_em || pedido.agora_s >= teto_absoluto_em {
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        return Err(ErroClienteNativo::nao_autenticado(
            "refresh_expirado",
            "refresh token expirado ou teto absoluto de 90 dias atingido",
        ));
    }

    // Caso B: token já usado — verificar janela de graça de 30 s vs reuso malicioso
    if let Some(usado_ts) = usado_em {
        let dentro_da_graca = pedido.agora_s >= usado_ts
            && pedido.agora_s <= usado_ts.saturating_add(JANELA_GRACA_REFRESH_S);

        // Confirma que o sucessor imediato ainda é a ponta ativa (não usado e não revogado).
        // Se o sucessor já foi rotacionado, este token é ancestral antigo -> REUSO imediato!
        let sucessor_ainda_ponta = if let Some(ref suc) = sucessor_hash {
            sqlx::query(
                "SELECT usado_em, revogado_em, expira_em FROM aparelhos_tokens_refresh WHERE token_hash = ?",
            )
            .bind(suc)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .is_some_and(|r| {
                let s_usado: Option<i64> = r.try_get("usado_em").ok().flatten();
                let s_rev: Option<i64> = r.try_get("revogado_em").ok().flatten();
                let s_exp: i64 = r.try_get("expira_em").unwrap_or(0);
                s_usado.is_none() && s_rev.is_none() && pedido.agora_s < s_exp
            })
        } else {
            false
        };

        if dentro_da_graca && sucessor_ainda_ponta {
            // Subcaso B1: par cifrado ainda está na RAM dentro dos 30 s (devolve o mesmo par sem duplicar família)
            if let Some(par_ram) = buffer_graca
                .abrir(&token_hash, &aparelho_id, pedido.agora_s)
                .await
            {
                sqlx::query(
                    "UPDATE sessoes_dispositivo SET ultimo_uso_em = ? WHERE aparelho_id = ?",
                )
                .bind(pedido.agora_s)
                .bind(&aparelho_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
                tx.commit()
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
                registrar_evento_seguranca(
                    pool_eventos,
                    EventoSegurancaAparelho {
                        evento_tipo: "refresh_graca_memoria",
                        pessoa: &pessoa,
                        aparelho_id: &aparelho_id,
                        familia_id: &familia_id,
                        referencia_id: "",
                        codigo_resultado: "ok",
                        detalhe: &serde_json::json!({ "delta_s": pedido.agora_s - usado_ts }),
                        agora_s: pedido.agora_s,
                    },
                )
                .await?;
                return Ok(ResultadoRenovacaoSessao {
                    aparelho_id,
                    familia_id,
                    access_token: SegredoOpaco::de_texto(par_ram.access_token),
                    access_expira_em: par_ram.access_expira_em,
                    refresh_token: SegredoOpaco::de_texto(par_ram.refresh_token),
                    refresh_expira_em: par_ram.refresh_expira_em,
                    refresh_teto_absoluto_em: par_ram.refresh_teto_absoluto_em,
                    avisos_token: par_ram.avisos_token.map(SegredoOpaco::de_texto),
                    avisos_expira_em: par_ram.avisos_expira_em,
                    reutilizou_janela_graca: true,
                });
            }

            // Subcaso B2 (`CM-12.3`): reinício do servidor dentro dos 30 s — verifica se fallback ainda não foi usado
            let graca_row = sqlx::query(
                "SELECT sucessor_hash, access_sucessor_hash, avisos_rotacionado, graca_ate, reaproveitado_em \
                   FROM aparelhos_refresh_graca \
                  WHERE token_hash_anterior = ?",
            )
            .bind(&token_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

            if let Some(gr) = graca_row {
                let graca_ate: i64 = gr.try_get("graca_ate").unwrap_or(0);
                let reaproveitado: Option<i64> = gr.try_get("reaproveitado_em").ok().flatten();
                let suc_anterior: String = gr.try_get("sucessor_hash").unwrap_or_default();
                let acc_anterior: Option<String> =
                    gr.try_get("access_sucessor_hash").ok().flatten();
                let avisos_rot_anterior: i64 = gr.try_get("avisos_rotacionado").unwrap_or(0);
                if pedido.agora_s <= graca_ate
                    && reaproveitado.is_none()
                    && !suc_anterior.is_empty()
                {
                    // Revoga o sucessor refresh e o access_token órfão não entregues na resposta perdida
                    sqlx::query(
                        "UPDATE aparelhos_tokens_refresh SET revogado_em = ? \
                          WHERE token_hash = ? AND usado_em IS NULL AND revogado_em IS NULL",
                    )
                    .bind(pedido.agora_s)
                    .bind(&suc_anterior)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

                    if let Some(ref acc_hash) = acc_anterior {
                        sqlx::query(
                            "UPDATE aparelhos_tokens_acesso \
                                SET revogado_em = COALESCE(revogado_em, ?) \
                              WHERE token_hash = ?",
                        )
                        .bind(pedido.agora_s)
                        .bind(acc_hash)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            ErroClienteNativo::erro_interno("sqlite_upd_at", e.to_string())
                        })?;
                    }

                    let novo_access = gerar_token_256bits_b64url()?;
                    let novo_refresh = gerar_token_256bits_b64url()?;
                    let novo_access_hash = calcular_sha256_hex(novo_access.as_bytes());
                    let novo_refresh_hash = calcular_sha256_hex(novo_refresh.as_bytes());
                    let novo_access_exp = pedido.agora_s.saturating_add(TTL_TOKEN_ACESSO_S);
                    let novo_refresh_exp = pedido
                        .agora_s
                        .saturating_add(TTL_REFRESH_DESLIZANTE_S)
                        .min(teto_absoluto_em);

                    sqlx::query(
                        "INSERT INTO aparelhos_tokens_acesso \
                         (token_hash, aparelho_id, familia_id, criado_em, expira_em) \
                         VALUES (?, ?, ?, ?, ?)",
                    )
                    .bind(&novo_access_hash)
                    .bind(&aparelho_id)
                    .bind(&familia_id)
                    .bind(pedido.agora_s)
                    .bind(novo_access_exp)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_at", e.to_string()))?;

                    sqlx::query(
                        "INSERT INTO aparelhos_tokens_refresh \
                         (token_hash, familia_id, aparelho_id, criado_em, expira_em, teto_absoluto_em) \
                         VALUES (?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&novo_refresh_hash)
                    .bind(&familia_id)
                    .bind(&aparelho_id)
                    .bind(pedido.agora_s)
                    .bind(novo_refresh_exp)
                    .bind(teto_absoluto_em)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_rt", e.to_string()))?;

                    let deve_reemitir_avisos =
                        avisos_rot_anterior == 1 || pedido.rotacionar_avisos_token;
                    let (avisos_claro_opt, avisos_exp_opt) = if deve_reemitir_avisos {
                        let novo_av = gerar_token_256bits_b64url()?;
                        let novo_av_hash = calcular_sha256_hex(novo_av.as_bytes());
                        let novo_av_exp = pedido.agora_s.saturating_add(TTL_TOKEN_AVISOS_S);
                        sqlx::query(
                            "UPDATE aparelhos_tokens_avisos SET revogado_em = ? \
                              WHERE aparelho_id = ? AND revogado_em IS NULL",
                        )
                        .bind(pedido.agora_s)
                        .bind(&aparelho_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            ErroClienteNativo::erro_interno("sqlite_rev_av", e.to_string())
                        })?;
                        sqlx::query(
                            "INSERT INTO aparelhos_tokens_avisos (token_hash, aparelho_id, criado_em, expira_em) \
                             VALUES (?, ?, ?, ?)",
                        )
                        .bind(&novo_av_hash)
                        .bind(&aparelho_id)
                        .bind(pedido.agora_s)
                        .bind(novo_av_exp)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            ErroClienteNativo::erro_interno("sqlite_ins_av", e.to_string())
                        })?;
                        (Some(novo_av), Some(novo_av_exp))
                    } else {
                        (None, None)
                    };

                    sqlx::query(
                        "UPDATE aparelhos_tokens_refresh SET sucessor_hash = ? WHERE token_hash = ?",
                    )
                    .bind(&novo_refresh_hash)
                    .bind(&token_hash)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

                    sqlx::query(
                        "UPDATE aparelhos_refresh_graca \
                            SET sucessor_hash = ?, access_sucessor_hash = ?, reaproveitado_em = ? \
                          WHERE token_hash_anterior = ? AND reaproveitado_em IS NULL",
                    )
                    .bind(&novo_refresh_hash)
                    .bind(&novo_access_hash)
                    .bind(pedido.agora_s)
                    .bind(&token_hash)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

                    sqlx::query(
                        "UPDATE sessoes_dispositivo SET ultimo_uso_em = ? WHERE aparelho_id = ?",
                    )
                    .bind(pedido.agora_s)
                    .bind(&aparelho_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

                    tx.commit().await.map_err(|e| {
                        ErroClienteNativo::erro_interno("sqlite_commit", e.to_string())
                    })?;

                    let _ = buffer_graca
                        .guardar(
                            &token_hash,
                            &aparelho_id,
                            &ParGracaSerializado {
                                access_token: novo_access.clone(),
                                access_expira_em: novo_access_exp,
                                refresh_token: novo_refresh.clone(),
                                refresh_expira_em: novo_refresh_exp,
                                refresh_teto_absoluto_em: teto_absoluto_em,
                                avisos_token: avisos_claro_opt.clone(),
                                avisos_expira_em: avisos_exp_opt,
                            },
                            graca_ate,
                            pedido.agora_s,
                        )
                        .await;

                    registrar_evento_seguranca(
                        pool_eventos,
                        EventoSegurancaAparelho {
                            evento_tipo: "refresh_graca_fallback_reinicio",
                            pessoa: &pessoa,
                            aparelho_id: &aparelho_id,
                            familia_id: &familia_id,
                            referencia_id: "",
                            codigo_resultado: "ok",
                            detalhe: &serde_json::json!({
                                "delta_s": pedido.agora_s - usado_ts,
                                "avisos_reemitido": deve_reemitir_avisos
                            }),
                            agora_s: pedido.agora_s,
                        },
                    )
                    .await?;

                    return Ok(ResultadoRenovacaoSessao {
                        aparelho_id,
                        familia_id,
                        access_token: SegredoOpaco::de_texto(novo_access),
                        access_expira_em: novo_access_exp,
                        refresh_token: SegredoOpaco::de_texto(novo_refresh),
                        refresh_expira_em: novo_refresh_exp,
                        refresh_teto_absoluto_em: teto_absoluto_em,
                        avisos_token: avisos_claro_opt.map(SegredoOpaco::de_texto),
                        avisos_expira_em: avisos_exp_opt,
                        reutilizou_janela_graca: true,
                    });
                }
            }
        }

        // Fora da graça de 30 s, ancestral antigo ou fallback já esgotado -> REUSO!
        revogar_aparelho_e_familia_tx(
            &mut tx,
            &aparelho_id,
            &familia_id,
            "reuso_refresh_token",
            pedido.agora_s,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        buffer_graca.purgar_aparelho(&aparelho_id).await;
        registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "refresh_reuso_revogado",
                pessoa: &pessoa,
                aparelho_id: &aparelho_id,
                familia_id: &familia_id,
                referencia_id: "",
                codigo_resultado: CODIGO_APARELHO_REVOGADO,
                detalhe: &serde_json::json!({
                    "fora_da_graca": !dentro_da_graca,
                    "sucessor_ainda_ponta": sucessor_ainda_ponta,
                    "delta_s": pedido.agora_s - usado_ts
                }),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::nao_autenticado(
            CODIGO_APARELHO_REVOGADO,
            "reuso de refresh token detectado; família e aparelho revogados",
        ));
    }

    // Caso A: rotação normal do refresh token atual na mesma família
    let novo_access = gerar_token_256bits_b64url()?;
    let novo_refresh = gerar_token_256bits_b64url()?;
    let novo_access_hash = calcular_sha256_hex(novo_access.as_bytes());
    let novo_refresh_hash = calcular_sha256_hex(novo_refresh.as_bytes());

    let novo_access_exp = pedido.agora_s.saturating_add(TTL_TOKEN_ACESSO_S);
    let novo_refresh_exp = pedido
        .agora_s
        .saturating_add(TTL_REFRESH_DESLIZANTE_S)
        .min(teto_absoluto_em);
    if novo_refresh_exp <= pedido.agora_s {
        return Err(ErroClienteNativo::nao_autenticado(
            "refresh_expirado",
            "teto absoluto de 90 dias da família atingido",
        ));
    }

    sqlx::query(
        "INSERT INTO aparelhos_tokens_acesso \
         (token_hash, aparelho_id, familia_id, criado_em, expira_em) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&novo_access_hash)
    .bind(&aparelho_id)
    .bind(&familia_id)
    .bind(pedido.agora_s)
    .bind(novo_access_exp)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_at", e.to_string()))?;

    sqlx::query(
        "INSERT INTO aparelhos_tokens_refresh \
         (token_hash, familia_id, aparelho_id, criado_em, expira_em, teto_absoluto_em) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&novo_refresh_hash)
    .bind(&familia_id)
    .bind(&aparelho_id)
    .bind(pedido.agora_s)
    .bind(novo_refresh_exp)
    .bind(teto_absoluto_em)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_rt", e.to_string()))?;

    let upd = sqlx::query(
        "UPDATE aparelhos_tokens_refresh \
            SET usado_em = ?, sucessor_hash = ? \
          WHERE token_hash = ? AND usado_em IS NULL AND revogado_em IS NULL",
    )
    .bind(pedido.agora_s)
    .bind(&novo_refresh_hash)
    .bind(&token_hash)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd_rt", e.to_string()))?;

    if upd.rows_affected() != 1 {
        return Err(ErroClienteNativo::conflito(
            "refresh_concorrente",
            "refresh token consumido concorrentemente",
        ));
    }

    let graca_ate = pedido.agora_s.saturating_add(JANELA_GRACA_REFRESH_S);
    sqlx::query(
        "INSERT INTO aparelhos_refresh_graca \
         (token_hash_anterior, sucessor_hash, access_sucessor_hash, avisos_rotacionado, aparelho_id, familia_id, graca_ate) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&token_hash)
    .bind(&novo_refresh_hash)
    .bind(&novo_access_hash)
    .bind(i64::from(pedido.rotacionar_avisos_token))
    .bind(&aparelho_id)
    .bind(&familia_id)
    .bind(graca_ate)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_graca", e.to_string()))?;

    let (avisos_claro_opt, avisos_exp_opt) = if pedido.rotacionar_avisos_token {
        let novo_av = gerar_token_256bits_b64url()?;
        let novo_av_hash = calcular_sha256_hex(novo_av.as_bytes());
        let novo_av_exp = pedido.agora_s.saturating_add(TTL_TOKEN_AVISOS_S);
        sqlx::query(
            "UPDATE aparelhos_tokens_avisos SET revogado_em = ? \
              WHERE aparelho_id = ? AND revogado_em IS NULL",
        )
        .bind(pedido.agora_s)
        .bind(&aparelho_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_rev_av", e.to_string()))?;
        sqlx::query(
            "INSERT INTO aparelhos_tokens_avisos (token_hash, aparelho_id, criado_em, expira_em) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(&novo_av_hash)
        .bind(&aparelho_id)
        .bind(pedido.agora_s)
        .bind(novo_av_exp)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_av", e.to_string()))?;
        (Some(novo_av), Some(novo_av_exp))
    } else {
        (None, None)
    };

    sqlx::query("UPDATE sessoes_dispositivo SET ultimo_uso_em = ? WHERE aparelho_id = ?")
        .bind(pedido.agora_s)
        .bind(&aparelho_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    tx.commit().await.map_err(|e| {
        ErroClienteNativo::erro_interno("sqlite_commit", format!("falha no commit do refresh: {e}"))
    })?;

    buffer_graca
        .guardar(
            &token_hash,
            &aparelho_id,
            &ParGracaSerializado {
                access_token: novo_access.clone(),
                access_expira_em: novo_access_exp,
                refresh_token: novo_refresh.clone(),
                refresh_expira_em: novo_refresh_exp,
                refresh_teto_absoluto_em: teto_absoluto_em,
                avisos_token: avisos_claro_opt.clone(),
                avisos_expira_em: avisos_exp_opt,
            },
            graca_ate,
            pedido.agora_s,
        )
        .await?;

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "refresh_rotacionado",
            pessoa: &pessoa,
            aparelho_id: &aparelho_id,
            familia_id: &familia_id,
            referencia_id: "",
            codigo_resultado: "ok",
            detalhe: &serde_json::json!({ "avisos_rotacionado": pedido.rotacionar_avisos_token }),
            agora_s: pedido.agora_s,
        },
    )
    .await?;

    Ok(ResultadoRenovacaoSessao {
        aparelho_id,
        familia_id,
        access_token: SegredoOpaco::de_texto(novo_access),
        access_expira_em: novo_access_exp,
        refresh_token: SegredoOpaco::de_texto(novo_refresh),
        refresh_expira_em: novo_refresh_exp,
        refresh_teto_absoluto_em: teto_absoluto_em,
        avisos_token: avisos_claro_opt.map(SegredoOpaco::de_texto),
        avisos_expira_em: avisos_exp_opt,
        reutilizou_janela_graca: false,
    })
}

/// Pedido de validação de access token + prova `DPoP` de um aparelho.
#[derive(Debug, Clone)]
pub struct PedidoValidarAcessoAparelho<'a> {
    pub access_token: &'a str,
    pub prova_dpop_jwt: &'a str,
    pub metodo_http: &'a str,
    pub url_requisicao: &'a str,
    pub agora_s: i64,
}

/// Autentica uma requisição de aparelho validando access token, estado/época do aparelho e prova `DPoP`.
pub async fn validar_acesso_aparelho(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    verificador_dpop: &dyn VerificadorAssinaturaDpop,
    pedido: PedidoValidarAcessoAparelho<'_>,
) -> Result<SessaoAparelhoAutenticada, ErroClienteNativo> {
    let PedidoValidarAcessoAparelho {
        access_token,
        prova_dpop_jwt,
        metodo_http,
        url_requisicao,
        agora_s,
    } = pedido;
    if access_token.trim().len() < 32 || tem_controle_c0_c1(access_token) {
        return Err(ErroClienteNativo::nao_autenticado(
            "token_invalido",
            "access token ausente ou malformado",
        ));
    }
    let token_hash = calcular_sha256_hex(access_token.as_bytes());
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let linha = sqlx::query(
        "SELECT at.aparelho_id, at.familia_id, at.expira_em, at.revogado_em AS at_rev, \
                sd.pessoa, sd.chave_publica, sd.algoritmo_chave, sd.escopo, \
                sd.versao_seguranca AS sd_vseg, sd.epoca_aparelhos AS sd_ep_ap, \
                sd.epoca_seguranca_global AS sd_ep_gl, sd.revogado_em AS sd_rev, \
                c.papel, c.escopo_acesso, c.estado AS conta_estado, \
                c.versao_seguranca AS c_vseg, c.epoca_aparelhos AS c_ep_ap \
           FROM aparelhos_tokens_acesso at \
           JOIN sessoes_dispositivo sd ON sd.aparelho_id = at.aparelho_id \
           JOIN auth_contas c ON c.pessoa = sd.pessoa \
          WHERE at.token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(linha) = linha else {
        return Err(ErroClienteNativo::nao_autenticado(
            "token_invalido",
            "access token desconhecido",
        ));
    };

    let aparelho_id: String = linha
        .try_get("aparelho_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let familia_id: String = linha
        .try_get("familia_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = linha
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let at_rev: Option<i64> = linha
        .try_get("at_rev")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let pessoa: String = linha
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let chave_publica: String = linha
        .try_get("chave_publica")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let alg_str: String = linha
        .try_get("algoritmo_chave")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let escopo_str: String = linha
        .try_get("escopo")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_vseg: i64 = linha
        .try_get("sd_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_ap: i64 = linha
        .try_get("sd_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_gl: i64 = linha
        .try_get("sd_ep_gl")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_rev: Option<i64> = linha
        .try_get("sd_rev")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let papel: String = linha
        .try_get("papel")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let escopo_acesso: String = linha
        .try_get("escopo_acesso")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let conta_estado: String = linha
        .try_get("conta_estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_vseg: i64 = linha
        .try_get("c_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_ep_ap: i64 = linha
        .try_get("c_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    let epoca_global: i64 =
        sqlx::query("SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .and_then(|r| r.try_get("epoca_seguranca_global").ok())
            .unwrap_or(1);

    if sd_rev.is_some()
        || at_rev.is_some()
        || conta_estado != "ativa"
        || sd_vseg != c_vseg
        || sd_ep_ap != c_ep_ap
        || sd_ep_gl != epoca_global
    {
        return Err(ErroClienteNativo::nao_autenticado(
            CODIGO_APARELHO_REVOGADO,
            "aparelho revogado ou sessão invalidada",
        ));
    }

    if agora_s >= expira_em {
        return Err(ErroClienteNativo::nao_autenticado(
            "token_expirado",
            "access token expirado",
        ));
    }

    let algoritmo = AlgoritmoChaveAparelho::parse(&alg_str).ok_or_else(|| {
        ErroClienteNativo::erro_interno("algoritmo_invalido", "algoritmo desconhecido")
    })?;
    let escopo_aparelho = EscopoAparelho::parse(&escopo_str)
        .ok_or_else(|| ErroClienteNativo::erro_interno("escopo_invalido", "escopo desconhecido"))?;

    let ctx = ContextoDpop {
        aparelho_id: &aparelho_id,
        algoritmo_registrado: algoritmo,
        chave_publica_registrada: &chave_publica,
        metodo_esperado: metodo_http,
        url_esperada: url_requisicao,
        token_vinculado: Some(access_token),
        agora_s,
    };
    let verificada = validar_dpop_sem_persistir(prova_dpop_jwt, verificador_dpop, &ctx)?;
    if let Err(err) = registrar_jti_dpop_tx(
        &mut tx,
        &aparelho_id,
        &verificada.jti,
        verificada.iat,
        agora_s,
    )
    .await
    {
        drop(tx);
        if err.codigo == "dpop_replay" {
            let _ = registrar_evento_seguranca(
                pool_eventos,
                EventoSegurancaAparelho {
                    evento_tipo: "dpop_replay_bloqueado",
                    pessoa: &pessoa,
                    aparelho_id: &aparelho_id,
                    familia_id: &familia_id,
                    referencia_id: "",
                    codigo_resultado: "dpop_replay",
                    detalhe: &serde_json::json!({
                        "htm": verificada.htm,
                        "htu": verificada.htu_normalizado
                    }),
                    agora_s,
                },
            )
            .await;
        }
        return Err(err);
    }

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    Ok(SessaoAparelhoAutenticada {
        aparelho_id,
        pessoa,
        papel_conta: papel,
        escopo_acesso_conta: escopo_acesso,
        escopo_aparelho,
        familia_id,
    })
}

/// Valida o token estrito `avisos:ler` (`CM-24.3`), permitindo EXCLUSIVAMENTE `GET /api/v1/avisos/{ref}`
/// e devolvendo `401 aparelho_revogado` assim que o aparelho é revogado ou a época global avança.
pub async fn validar_token_avisos(
    pool_nucleo: &SqlitePool,
    avisos_token: &str,
    metodo_http: &str,
    rota_caminho: &str,
    agora_s: i64,
) -> Result<(String, String), ErroClienteNativo> {
    if !metodo_http.eq_ignore_ascii_case("GET") || !eh_rota_aviso_detalhe(rota_caminho) {
        return Err(ErroClienteNativo::proibido(
            "escopo_proibido",
            "token avisos:ler é restrito exclusivamente a GET /api/v1/avisos/{ref}",
        ));
    }
    if avisos_token.trim().len() < 32 || tem_controle_c0_c1(avisos_token) {
        return Err(ErroClienteNativo::nao_autenticado(
            "token_avisos_invalido",
            "token avisos:ler malformado",
        ));
    }
    let token_hash = calcular_sha256_hex(avisos_token.as_bytes());
    let linha = sqlx::query(
        "SELECT av.aparelho_id, av.expira_em, av.revogado_em AS av_rev, \
                sd.pessoa, sd.revogado_em AS sd_rev, \
                sd.versao_seguranca AS sd_vseg, sd.epoca_aparelhos AS sd_ep_ap, \
                sd.epoca_seguranca_global AS sd_ep_gl, \
                c.estado AS conta_estado, c.versao_seguranca AS c_vseg, c.epoca_aparelhos AS c_ep_ap \
           FROM aparelhos_tokens_avisos av \
           JOIN sessoes_dispositivo sd ON sd.aparelho_id = av.aparelho_id \
           JOIN auth_contas c ON c.pessoa = sd.pessoa \
          WHERE av.token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(pool_nucleo)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(linha) = linha else {
        return Err(ErroClienteNativo::nao_autenticado(
            "token_avisos_invalido",
            "token avisos:ler desconhecido",
        ));
    };

    let aparelho_id: String = linha
        .try_get("aparelho_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = linha
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let av_rev: Option<i64> = linha
        .try_get("av_rev")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let pessoa: String = linha
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_rev: Option<i64> = linha
        .try_get("sd_rev")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_vseg: i64 = linha
        .try_get("sd_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_ap: i64 = linha
        .try_get("sd_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_gl: i64 = linha
        .try_get("sd_ep_gl")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let conta_estado: String = linha
        .try_get("conta_estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_vseg: i64 = linha
        .try_get("c_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_ep_ap: i64 = linha
        .try_get("c_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    let epoca_global: i64 =
        sqlx::query("SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1")
            .fetch_optional(pool_nucleo)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .and_then(|r| r.try_get("epoca_seguranca_global").ok())
            .unwrap_or(1);

    if av_rev.is_some()
        || sd_rev.is_some()
        || conta_estado != "ativa"
        || sd_vseg != c_vseg
        || sd_ep_ap != c_ep_ap
        || sd_ep_gl != epoca_global
    {
        return Err(ErroClienteNativo::nao_autenticado(
            CODIGO_APARELHO_REVOGADO,
            "aparelho revogado; token avisos:ler invalidado",
        ));
    }
    if agora_s >= expira_em {
        return Err(ErroClienteNativo::nao_autenticado(
            "token_avisos_expirado",
            "token avisos:ler expirado",
        ));
    }
    Ok((pessoa, aparelho_id))
}

fn eh_segmento_id_estrito(seg: &str) -> bool {
    (1..=128).contains(&seg.len())
        && !seg.contains('/')
        && !seg.contains('?')
        && !seg.contains('#')
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn eh_rota_aviso_detalhe(rota: &str) -> bool {
    rota.strip_prefix("/api/v1/avisos/")
        .is_some_and(eh_segmento_id_estrito)
}

fn eh_rota_push_inscricao_id(rota: &str) -> bool {
    rota.strip_prefix("/api/v1/push/inscricoes/")
        .is_some_and(eh_segmento_id_estrito)
}

/// Avalia se o escopo do aparelho (`leitura` / `operacao` / `admin`) autoriza o método e a rota (`CM-13`).
pub fn verificar_escopo_rota(
    sessao: &SessaoAparelhoAutenticada,
    metodo_http: &str,
    rota_caminho: &str,
    exige_nivel3_admin: bool,
) -> Result<(), ErroClienteNativo> {
    if exige_nivel3_admin {
        if sessao.escopo_aparelho != EscopoAparelho::Admin
            || sessao.papel_conta != "administrador"
            || sessao.escopo_acesso_conta != "completo"
        {
            return Err(ErroClienteNativo::proibido(
                "escopo_proibido",
                "ação Nível 3 exige aparelho com escopo admin de administrador completo",
            ));
        }
        return Ok(());
    }

    match sessao.escopo_aparelho {
        EscopoAparelho::Leitura => {
            if metodo_http.eq_ignore_ascii_case("GET") || metodo_http.eq_ignore_ascii_case("HEAD") {
                return Ok(());
            }
            let rota_manutencao = (metodo_http.eq_ignore_ascii_case("POST")
                && matches!(
                    rota_caminho,
                    "/api/v1/aparelhos/renovar"
                        | "/api/v1/aparelhos/sair"
                        | "/api/v1/push/inscricoes"
                        | "/api/v1/leituras"
                ))
                || (metodo_http.eq_ignore_ascii_case("DELETE")
                    && eh_rota_push_inscricao_id(rota_caminho));
            if rota_manutencao {
                Ok(())
            } else {
                Err(ErroClienteNativo::proibido(
                    "escopo_proibido",
                    "aparelho em escopo leitura só permite consultas e manutenção própria",
                ))
            }
        }
        EscopoAparelho::Operacao | EscopoAparelho::Admin => Ok(()),
    }
}

/// Revoga um único aparelho (e todos os seus tokens + push) sem afetar aparelhos irmãos (`CM-14`).
pub async fn revogar_aparelho(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    buffer_graca: &BufferGracaRefresh,
    pessoa: &str,
    aparelho_id: &str,
    motivo: &str,
    agora_s: i64,
) -> Result<(), ErroClienteNativo> {
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let dono = sqlx::query("SELECT pessoa FROM sessoes_dispositivo WHERE aparelho_id = ?")
        .bind(aparelho_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(dono_row) = dono else {
        return Err(ErroClienteNativo::nao_encontrado(
            "aparelho_nao_encontrado",
            "aparelho inexistente",
        ));
    };
    let dono_pessoa: String = dono_row
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if !igual_tempo_constante_str(&dono_pessoa, pessoa) {
        return Err(ErroClienteNativo::nao_encontrado(
            "aparelho_nao_encontrado",
            "aparelho inexistente",
        ));
    }

    revogar_aparelho_e_familia_tx(&mut tx, aparelho_id, "", motivo, agora_s).await?;
    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
    buffer_graca.purgar_aparelho(aparelho_id).await;

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "aparelho_revogado",
            pessoa,
            aparelho_id,
            familia_id: "",
            referencia_id: "",
            codigo_resultado: CODIGO_APARELHO_REVOGADO,
            detalhe: &serde_json::json!({ "motivo": motivo }),
            agora_s,
        },
    )
    .await?;
    Ok(())
}

/// Revoga todos os aparelhos da conta avançando `auth_contas.epoca_aparelhos` (`CM-15`).
pub async fn revogar_todos_aparelhos(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    buffer_graca: &BufferGracaRefresh,
    pessoa: &str,
    motivo: &str,
    agora_s: i64,
) -> Result<i64, ErroClienteNativo> {
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let ids: Vec<String> = sqlx::query(
        "SELECT aparelho_id FROM sessoes_dispositivo WHERE pessoa = ? AND revogado_em IS NULL",
    )
    .bind(pessoa)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
    .into_iter()
    .filter_map(|r| r.try_get::<String, _>("aparelho_id").ok())
    .collect();

    sqlx::query(
        "UPDATE auth_contas \
            SET epoca_aparelhos = epoca_aparelhos + 1, atualizado_em = ? \
          WHERE pessoa = ?",
    )
    .bind(agora_s)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    for id in &ids {
        revogar_aparelho_e_familia_tx(&mut tx, id, "", motivo, agora_s).await?;
    }

    let nova_epoca: i64 = sqlx::query("SELECT epoca_aparelhos FROM auth_contas WHERE pessoa = ?")
        .bind(pessoa)
        .fetch_one(&mut *tx)
        .await
        .and_then(|r| r.try_get("epoca_aparelhos"))
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    for id in &ids {
        buffer_graca.purgar_aparelho(id).await;
    }

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "todos_aparelhos_revogados",
            pessoa,
            aparelho_id: "",
            familia_id: "",
            referencia_id: "",
            codigo_resultado: CODIGO_APARELHO_REVOGADO,
            detalhe: &serde_json::json!({ "motivo": motivo, "nova_epoca_aparelhos": nova_epoca, "quantidade": ids.len() }),
            agora_s,
        },
    )
    .await?;

    Ok(nova_epoca)
}
