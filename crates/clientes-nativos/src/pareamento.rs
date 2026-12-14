//! Pareamento de aparelhos Commit-then-Reveal (`CM-9`, `CM-10`, `CM-7.2`) com SAS local.
//!
//! Fluxo completo em 3 etapas com transação atômica `BEGIN IMMEDIATE`:
//! 1. **Criação** ([`criar_desafio_pareamento`]): gera código curto de `10` símbolos Crockford
//!    Base32 (`4` de índice público aleatório + `6` de segredo, rejeitando ambíguos `I/L/O/U`),
//!    segredo QR de `256` bits, `nonce_servidor` de `256` bits e TTL `<= 120 s`.
//! 2. **Fase 1 (`commit`)** ([`fase1_commit_pareamento`]): valida o segredo em tempo constante,
//!    grava o compromisso `SHA-256(chave_publica || nonce_cliente)` e devolve assinatura do
//!    servidor via trait [`AssinadorServidor`]. Compromisso conflitante sobre desafio já
//!    comprometido queima imediatamente o desafio (proteção MITM).
//! 3. **Fase 2 (`reveal`)** ([`fase2_revelar_pareamento`]): abre chave pública + `nonce_cliente`,
//!    confere o compromisso em tempo constante com `black_box`, valida a prova de posse via trait
//!    [`VerificadorProvaPosse`] e deriva o SAS determinístico de 4 dígitos.
//! 4. **Confirmação** ([`confirmar_pareamento`]): exige o SAS digitado na tela confiável em tempo
//!    constante (máx. 3 divergências), proíbe `admin` sem prova forte Nível 3/Passkey (nunca só
//!    TOTP) e cria atômicamente `sessoes_dispositivo` + tokens iniciais sem permitir reuso.
//!
//! **Nível 3 central (`M1-WIRE-1b-a`):** no servidor, o Nível 3 do pareamento `admin` é a prova do
//! C3 (`i2_comum::exigir_nivel3`, desafio `admin_nivel3` com o hash do próprio C3), não a fórmula
//! da crate. Para isso há a variante [`confirmar_pareamento_com_prova_central`], ao lado de
//! [`confirmar_pareamento`] (que segue igual para quem já a chama): o servidor lê o pedido pendente
//! com [`ler_pareamento_pendente`] (conferência barata, sem tocar em prova), monta o `alvo` com
//! [`montar_alvo_nivel3_pareamento_central`], confere a prova central e só então chama a variante,
//! que reconfere na transação o desafio `consumido` (pessoa, ação, hash, prazo, dados do aparelho)
//! e o queima (`consumido` -> `queimado`) junto da confirmação.

use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use super::nivel3::{
    ItemAcaoNivel3, MetodoMutacaoHttp, TTL_NIVEL3_MAX_S, calcular_hash_lote_nivel3,
};
use super::sessao_e_dpop::{TokensIniciaisAparelho, emitir_tokens_iniciais_tx};
use super::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, EventoSegurancaAparelho,
    PlataformaCliente, SegredoOpaco, anexar_campo_canonico, b64url_decodificar,
    calcular_sha256_hex, decodificar_hex_estrito, eh_hex_sha256, gerar_bytes_aleatorios,
    gerar_id_hex_128bits, gerar_id_hex_256bits, gerar_token_256bits_b64url,
    igual_tempo_constante_str, iniciar_tx_imediata, registrar_evento_seguranca, tem_controle_c0_c1,
};

/// Alfabeto estrito Crockford Base32 (`32` símbolos, excluindo `I`, `L`, `O`, `U`).
pub const ALFABETO_CROCKFORD_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// TTL padrão e teto máximo de um desafio de pareamento (`120 s`, alinhado à migração `049`).
pub const TTL_PAREAMENTO_MAX_S: i64 = 120;

/// Limite máximo de tentativas inválidas antes de queimar o desafio.
pub const MAX_TENTATIVAS_PAREAMENTO: i64 = 5;

/// Limite máximo de divergências de SAS antes de queimar o desafio.
pub const MAX_DIVERGENCIAS_SAS: i64 = 3;

/// Máximo de tentativas de sorteio de `indice_publico` livre antes de devolver `429` (`CM-9.3`).
pub const MAX_TENTATIVAS_INDICE_PUBLICO: usize = 16;

/// Teto de pedidos de pareamento pendentes (`aberto`, `comprometido` ou `aguardando_confirmacao`,
/// no prazo) ao mesmo tempo por pessoa (`M1-WIRE-1b-b1`). O excedente recebe `429` + `Retry-After`
/// até o mais antigo vencer; confirmado, recusado ou queimado não conta.
pub const MAX_PENDENTES_PAREAMENTO_POR_PESSOA: i64 = 4;

/// Teto de pedidos de pareamento pendentes ao mesmo tempo por origem (chave de IP de quem criou:
/// `/32` em IPv4, `/64` em IPv6), somando todas as pessoas que saem dessa origem.
pub const MAX_PENDENTES_PAREAMENTO_POR_ORIGEM: i64 = 16;

/// Teto de falhas contra os códigos curtos de uma conta numa janela (`CM-7.2`: 15 / 15 min); estourado,
/// os pedidos pendentes da conta queimam (o dono gera outro código e conclui).
pub const TETO_FALHAS_PAREAMENTO_CONTA: i64 = 15;

/// Janela do teto por conta (`auth_tentativas_conta`, `rota_grupo = 'pareamento_15m'`).
pub const JANELA_FALHAS_PAREAMENTO_CONTA_S: i64 = 15 * 60;

/// Desafios vencidos apagados por pedido novo (limpeza com LIMIT; o resto sai nos seguintes).
const LIMPEZA_PAREAMENTO_POR_CHAMADA: i64 = 256;

/// Estados de pedido de pareamento ainda pendente.
const ESTADOS_PENDENTES_SQL: &str = "('aberto', 'comprometido', 'aguardando_confirmacao')";

/// Código de ação canônico do desafio Nível 3 exigido para parear aparelho `admin` (`CM-10.4`).
pub const ACAO_NIVEL3_PAREAR_ADMIN: &str = "parear_aparelho_admin";

/// Rota canônica vinculada ao desafio Nível 3 de pareamento `admin` (`CM-10.4`).
pub const ROTA_NIVEL3_PAREAR_ADMIN: &str = "/api/v1/aparelhos/pareamento/confirmar";

/// Código de ação do desafio `admin_nivel3` do C3 para parear aparelho com Nível 3 pela prova
/// central do servidor (`M1-WIRE-1b-a`). Mesmo formato dos códigos do C3 (`pessoas.editar` etc.).
pub const ACAO_C3_PAREAR_APARELHO: &str = "aparelhos.parear";

/// Assinador de identidade do servidor para a fase 1 (`commit`), isolado para `M1-WIRE` (`Ed25519`).
pub trait AssinadorServidor: Send + Sync {
    fn chave_id(&self) -> &str;
    /// Chave pública canônica do servidor em Base64URL, vinculada no transcript do SAS (`CM-10.3`).
    fn chave_publica_b64url(&self) -> &str;
    fn assinar_compromisso(&self, mensagem_canonica: &[u8]) -> Result<Vec<u8>, ErroClienteNativo>;
}

/// Verificador de prova de posse da chave pública do aparelho na fase 2 (`reveal`).
pub trait VerificadorProvaPosse: Send + Sync {
    fn verificar_posse(
        &self,
        algoritmo: AlgoritmoChaveAparelho,
        chave_publica_b64url: &str,
        mensagem_canonica: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroClienteNativo>;
}

/// Credencial apresentada pelo aparelho na fase 1 (`commit`).
#[derive(Clone, PartialEq, Eq)]
pub enum CredencialPareamento {
    CodigoCurto(String),
    SegredoQr(String),
}

impl std::fmt::Debug for CredencialPareamento {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CodigoCurto(_) => f.write_str("CredencialPareamento::CodigoCurto([REDACTED])"),
            Self::SegredoQr(_) => f.write_str("CredencialPareamento::SegredoQr([REDACTED])"),
        }
    }
}

/// Desafio de pareamento recém-criado na tela confiável.
#[derive(Debug, Clone)]
pub struct DesafioPareamentoCriado {
    pub desafio_id: String,
    pub indice_publico: String,
    pub codigo_curto: SegredoOpaco,
    pub segredo_qr: SegredoOpaco,
    pub escopo_sugerido: EscopoAparelho,
    pub criado_em: i64,
    pub expira_em: i64,
}

/// Pedido da fase 1 (`commit`).
#[derive(Debug, Clone)]
pub struct PedidoCommitPareamento {
    pub credencial: CredencialPareamento,
    pub compromisso_hash: String,
    pub agora_s: i64,
}

/// Resposta assinada da fase 1 (`commit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaCommitPareamento {
    pub desafio_id: String,
    pub nonce_servidor_hex: String,
    pub chave_servidor_id: String,
    pub chave_servidor_pub_b64url: String,
    pub assinatura_servidor_b64url: String,
    pub expira_em: i64,
}

/// Pedido da fase 2 (`reveal`).
#[derive(Debug, Clone)]
pub struct PedidoRevealPareamento {
    pub desafio_id: String,
    pub chave_publica_b64url: String,
    pub nonce_cliente_hex: String,
    pub algoritmo: AlgoritmoChaveAparelho,
    pub plataforma: PlataformaCliente,
    pub nome_aparelho: String,
    pub prova_posse_assinatura: Vec<u8>,
    pub agora_s: i64,
}

/// Resposta da fase 2 (`reveal`): nunca devolve o SAS no fio (`CM-10.3`); cada ponta deriva
/// independentemente o SAS de 4 dígitos a partir do transcript autenticado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaRevealPareamento {
    pub desafio_id: String,
    pub expira_em: i64,
}

/// Pedido de confirmação humana na tela confiável após digitar o SAS.
#[derive(Debug, Clone)]
pub struct PedidoConfirmacaoPareamento {
    pub pessoa: String,
    pub desafio_id: String,
    pub sas_digitado: String,
    pub escopo_concedido: EscopoAparelho,
    /// Referência ao desafio `admin_nivel3` já consumido com fator forte (`exige_fator_forte = true`,
    /// Passkey UV ou biometria de aparelho `admin`, nunca TOTP isolado) cujo hash cobre
    /// `{ desafio_id, chave_publica, escopo, nome, plataforma }` (`CM-10.4`).
    pub desafio_nivel3_id: Option<String>,
    pub ultimo_ip: String,
    pub agora_s: i64,
}

/// Resultado da confirmação do pareamento com o aparelho e tokens iniciais emitidos.
#[derive(Debug, Clone)]
pub struct AparelhoPareado {
    pub aparelho_id: String,
    pub pessoa: String,
    pub nome: String,
    pub plataforma: PlataformaCliente,
    pub algoritmo: AlgoritmoChaveAparelho,
    pub escopo: EscopoAparelho,
    pub tokens: TokensIniciaisAparelho,
}

/// Pedido de pareamento à espera da confirmação humana (fase `reveal` concluída), lido sem
/// efeito colateral por [`ler_pareamento_pendente`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PareamentoPendente {
    pub desafio_id: String,
    pub pessoa: String,
    pub chave_publica: String,
    pub algoritmo: AlgoritmoChaveAparelho,
    pub nome: String,
    pub plataforma: PlataformaCliente,
    /// `aparelhos_pareamento_meta.exige_nivel3` (o pedido nasceu sugerindo `admin`): a confirmação
    /// exige Nível 3 em qualquer escopo concedido.
    pub exige_nivel3: bool,
    pub expira_em: i64,
}

impl PareamentoPendente {
    /// A confirmação com `escopo` exige Nível 3 (`CM-10.4`): `admin`, ou pedido que nasceu `admin`.
    pub fn exige_nivel3_para(&self, escopo: EscopoAparelho) -> bool {
        escopo == EscopoAparelho::Admin || self.exige_nivel3
    }
}

/// Prova de Nível 3 já conferida pela prova central do servidor (`i2_comum::exigir_nivel3`) para
/// este pareamento: o desafio `admin_nivel3` do C3 e o hash que ela aceitou, mais os dados do
/// aparelho que entraram no `alvo` (reconferidos na transação contra o pedido pendente).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvaNivel3Central {
    pub desafio_id: String,
    pub acao_hash_sha256: String,
    pub chave_publica: String,
    pub nome: String,
    pub plataforma: PlataformaCliente,
}

/// `alvo` do desafio `admin_nivel3` do C3 para confirmar o pareamento `desafio_id` com `escopo`
/// (`CM-10.4`: aparelho, nível e pessoa). O servidor monta a partir do pedido pendente lido no banco,
/// nunca do corpo do pedido; a tela confiável recebe o mesmo objeto para criar o desafio.
pub fn montar_alvo_nivel3_pareamento_central(
    pendente: &PareamentoPendente,
    escopo: EscopoAparelho,
) -> serde_json::Value {
    serde_json::json!({
        "pareamento_id": pendente.desafio_id,
        "pessoa": pendente.pessoa,
        "escopo": escopo.como_str(),
        "chave_publica": pendente.chave_publica,
        "algoritmo": pendente.algoritmo.como_str(),
        "nome": pendente.nome,
        "plataforma": pendente.plataforma.como_str(),
    })
}

/// Gera código curto de 10 símbolos Crockford Base32 sem viés de módulo (`4` de índice + `6` de segredo).
pub fn gerar_codigo_crockford_10() -> Result<String, ErroClienteNativo> {
    let bytes = gerar_bytes_aleatorios::<10>()?;
    let mut codigo = String::with_capacity(10);
    for b in bytes {
        let idx = usize::from(b & 0x1f);
        codigo.push(ALFABETO_CROCKFORD_BASE32[idx] as char);
    }
    Ok(codigo)
}

/// Valida e normaliza um código curto de `10` símbolos Crockford Base32, rejeitando estritamente
/// caracteres ambíguos (`I`, `L`, `O`, `U`), controles ou comprimento diferente de `10`.
///
/// Aceita hifens `-` opcionais como separadores visuais (ex.: `ABCD-EFGHJK`).
pub fn validar_codigo_crockford_10(entrada: &str) -> Result<String, ErroClienteNativo> {
    let limpa = entrada.trim();
    if limpa.is_empty() || tem_controle_c0_c1(limpa) {
        return Err(ErroClienteNativo::entrada_invalida(
            "pareamento_codigo_invalido",
            "código de pareamento vazio ou contém caracteres de controle",
        ));
    }
    let mut normalizado = String::with_capacity(10);
    for ch in limpa.chars() {
        if ch == '-' {
            continue;
        }
        if !ch.is_ascii() {
            return Err(ErroClienteNativo::entrada_invalida(
                "pareamento_codigo_invalido",
                "código de pareamento deve conter apenas ASCII Crockford Base32",
            ));
        }
        let up = ch.to_ascii_uppercase();
        if matches!(up, 'I' | 'L' | 'O' | 'U') {
            return Err(ErroClienteNativo::entrada_invalida(
                "pareamento_codigo_ambiguo",
                format!("caractere ambíguo proibido no código Crockford Base32: '{ch}'"),
            ));
        }
        if !ALFABETO_CROCKFORD_BASE32.contains(&(up as u8)) {
            return Err(ErroClienteNativo::entrada_invalida(
                "pareamento_codigo_invalido",
                format!("símbolo inválido no código Crockford Base32: '{ch}'"),
            ));
        }
        normalizado.push(up);
    }
    if normalizado.len() != 10 {
        return Err(ErroClienteNativo::entrada_invalida(
            "pareamento_codigo_invalido",
            "código de pareamento deve ter exatamente 10 símbolos Crockford Base32",
        ));
    }
    Ok(normalizado)
}

/// Calcula o compromisso criptográfico da fase 1 (`SHA-256` com separação de domínio e comprimentos).
pub fn calcular_compromisso_hex(
    chave_publica_b64url: &str,
    nonce_cliente: &[u8; 32],
) -> Result<String, ErroClienteNativo> {
    let chave_bytes = b64url_decodificar(chave_publica_b64url).ok_or_else(|| {
        ErroClienteNativo::entrada_invalida(
            "chave_publica_invalida",
            "chave pública do aparelho não é Base64URL válido",
        )
    })?;
    if !(32..=128).contains(&chave_bytes.len()) {
        return Err(ErroClienteNativo::entrada_invalida(
            "chave_publica_invalida",
            "tamanho da chave pública do aparelho fora da faixa permitida (32..=128 bytes)",
        ));
    }
    let mut buf = Vec::with_capacity(64 + chave_bytes.len() + nonce_cliente.len());
    buf.extend_from_slice(b"pareamento-aparelho/commit/v1\0");
    anexar_campo_canonico(&mut buf, &chave_bytes);
    anexar_campo_canonico(&mut buf, nonce_cliente);
    Ok(calcular_sha256_hex(&buf))
}

/// Monta o envelope binário canônico assinado pelo servidor na fase 1 (`commit`).
pub fn montar_mensagem_commit_servidor(
    desafio_id: &str,
    compromisso_hash: &str,
    nonce_servidor_hex: &str,
    expira_em: i64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"pareamento-aparelho/commit-servidor/v1\0");
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, compromisso_hash.as_bytes());
    anexar_campo_canonico(&mut buf, nonce_servidor_hex.as_bytes());
    anexar_campo_canonico(&mut buf, &expira_em.to_be_bytes());
    buf
}

/// Monta o envelope binário canônico da prova de posse verificada na fase 2 (`reveal`).
pub fn montar_mensagem_prova_posse(
    desafio_id: &str,
    compromisso_hash: &str,
    nonce_servidor_hex: &str,
    nonce_cliente_hex: &str,
    algoritmo: AlgoritmoChaveAparelho,
    plataforma: PlataformaCliente,
    nome_aparelho: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(320);
    buf.extend_from_slice(b"pareamento-aparelho/reveal-posse/v1\0");
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, compromisso_hash.as_bytes());
    anexar_campo_canonico(&mut buf, nonce_servidor_hex.as_bytes());
    anexar_campo_canonico(&mut buf, nonce_cliente_hex.as_bytes());
    anexar_campo_canonico(&mut buf, algoritmo.como_str().as_bytes());
    anexar_campo_canonico(&mut buf, plataforma.como_str().as_bytes());
    anexar_campo_canonico(&mut buf, nome_aparelho.as_bytes());
    buf
}

/// Parâmetros completos do transcript do SAS de 4 dígitos (`CM-10.3`), vinculando
/// identidade do aparelho, chave pública do servidor, credencial/segredo usado e nonces.
#[derive(Debug, Clone, Copy)]
pub struct ParametrosSasPareamento<'a> {
    pub desafio_id: &'a str,
    pub compromisso_hash: &'a str,
    pub chave_publica_aparelho_b64url: &'a str,
    pub chave_publica_servidor_b64url: &'a str,
    pub credencial_hash: &'a str,
    pub nonce_cliente_hex: &'a str,
    pub nonce_servidor_hex: &'a str,
}

/// Deriva o SAS determinístico de `4` dígitos decimais (`0000`..`9999`) vinculando compromissos,
/// chave pública do aparelho, chave pública do servidor, hash da credencial/segredo usada e os
/// nonces das duas pontas (`CM-10.3`).
pub fn derivar_sas_4_digitos(params: &ParametrosSasPareamento<'_>) -> String {
    let mut buf = Vec::with_capacity(448);
    buf.extend_from_slice(b"pareamento-aparelho/sas/v2\0");
    anexar_campo_canonico(&mut buf, params.desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, params.compromisso_hash.as_bytes());
    anexar_campo_canonico(&mut buf, params.chave_publica_aparelho_b64url.as_bytes());
    anexar_campo_canonico(&mut buf, params.chave_publica_servidor_b64url.as_bytes());
    anexar_campo_canonico(&mut buf, params.credencial_hash.as_bytes());
    anexar_campo_canonico(&mut buf, params.nonce_cliente_hex.as_bytes());
    anexar_campo_canonico(&mut buf, params.nonce_servidor_hex.as_bytes());
    let digest = super::sha256_bytes(&buf);
    let valor = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 10_000;
    format!("{valor:04}")
}

/// Calcula o hash canônico da credencial de pareamento (código curto ou segredo QR) vinculado ao
/// `desafio_id`, permitindo que cliente e servidor derivem o mesmo SAS localmente (`CM-10.3`).
pub fn calcular_hash_credencial_pareamento(
    desafio_id: &str,
    credencial: &CredencialPareamento,
) -> Result<String, ErroClienteNativo> {
    match credencial {
        CredencialPareamento::CodigoCurto(c) => {
            let norm = validar_codigo_crockford_10(c)?;
            Ok(hash_codigo_curto(desafio_id, &norm))
        }
        CredencialPareamento::SegredoQr(qr) => {
            if qr.trim().len() < 32 || tem_controle_c0_c1(qr) {
                return Err(ErroClienteNativo::entrada_invalida(
                    "pareamento_qr_invalido",
                    "segredo QR inválido",
                ));
            }
            Ok(hash_segredo_qr(qr.trim()))
        }
    }
}

/// Monta o [`ItemAcaoNivel3`] canônico cujo `SHA-256` cobre
/// `{ desafio_id, chave_publica, escopo, nome, plataforma }` (`CM-10.4`).
pub fn montar_item_nivel3_pareamento_admin(
    desafio_id: &str,
    chave_publica: &str,
    escopo: EscopoAparelho,
    nome: &str,
    plataforma: PlataformaCliente,
) -> ItemAcaoNivel3 {
    ItemAcaoNivel3 {
        metodo: MetodoMutacaoHttp::Post,
        rota_canonica: ROTA_NIVEL3_PAREAR_ADMIN.to_owned(),
        payload: serde_json::json!({
            "desafio_id": desafio_id,
            "chave_publica": chave_publica,
            "escopo": escopo.como_str(),
            "nome": nome,
            "plataforma": plataforma.como_str(),
        }),
        resumo_humano: format!(
            "Parear aparelho {} ({}) com escopo {}",
            nome.trim(),
            plataforma.como_str(),
            escopo.como_str()
        ),
    }
}

/// Pedido tipado para criação de desafio de pareamento (usado por [`criar_desafio_pareamento_com_sorteio`]).
#[derive(Debug, Clone, Copy)]
pub struct PedidoCriarDesafioPareamento<'a> {
    pub pessoa: &'a str,
    pub escopo_sugerido: EscopoAparelho,
    pub ttl_s: i64,
    pub origem_http: &'a str,
    pub agora_s: i64,
}

fn hash_codigo_curto(desafio_id: &str, codigo_normalizado: &str) -> String {
    let mut buf = Vec::with_capacity(64 + desafio_id.len());
    buf.extend_from_slice(b"pareamento-aparelho/codigo-curto/v1\0");
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, codigo_normalizado.as_bytes());
    calcular_sha256_hex(&buf)
}

fn hash_segredo_qr(segredo_qr: &str) -> String {
    let mut buf = Vec::with_capacity(48 + segredo_qr.len());
    buf.extend_from_slice(b"pareamento-aparelho/qr/v1\0");
    anexar_campo_canonico(&mut buf, segredo_qr.as_bytes());
    calcular_sha256_hex(&buf)
}

/// Cria um novo desafio de pareamento na tela confiável (`TTL <= 120 s`), expurgando desafios
/// expirados e re-sorteando `indice_publico` em caso de colisão (devolvendo `429` se esgotado).
pub async fn criar_desafio_pareamento(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pessoa: &str,
    escopo_sugerido: EscopoAparelho,
    ttl_s: i64,
    origem_http: &str,
    agora_s: i64,
) -> Result<DesafioPareamentoCriado, ErroClienteNativo> {
    criar_desafio_pareamento_com_sorteio(
        pool_nucleo,
        pool_eventos,
        PedidoCriarDesafioPareamento {
            pessoa,
            escopo_sugerido,
            ttl_s,
            origem_http,
            agora_s,
        },
        gerar_codigo_crockford_10,
    )
    .await
}

/// Variante com gerador injetável de código Crockford 10 símbolos para testar colisões de
/// `indice_publico` e esgotamento (`429 pareamento_indices_esgotados`, `CM-9.3`).
pub async fn criar_desafio_pareamento_com_sorteio<F>(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pedido: PedidoCriarDesafioPareamento<'_>,
    sortear_codigo: F,
) -> Result<DesafioPareamentoCriado, ErroClienteNativo>
where
    F: FnMut() -> Result<String, ErroClienteNativo>,
{
    criar_desafio_pareamento_interno(pool_nucleo, pool_eventos, pedido, None, sortear_codigo).await
}

/// Cria o pedido de pareamento contando também o teto de pendentes da **origem** (`M1-WIRE-1b-b1`):
/// `origem_ip` é a chave de IP de quem pede na tela confiável (`seguranca::chave_ip` no `servico`:
/// `a.b.c.d/32` ou o prefixo IPv6 `/64`). É a entrada que o servidor usa.
pub async fn criar_desafio_pareamento_da_origem(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pedido: PedidoCriarDesafioPareamento<'_>,
    origem_ip: &str,
) -> Result<DesafioPareamentoCriado, ErroClienteNativo> {
    let origem = origem_ip.trim();
    if !(3..=64).contains(&origem.len()) || tem_controle_c0_c1(origem) {
        return Err(ErroClienteNativo::entrada_invalida(
            "pareamento_origem_invalida",
            "origem do pedido de pareamento inválida",
        ));
    }
    criar_desafio_pareamento_interno(
        pool_nucleo,
        pool_eventos,
        pedido,
        Some(origem),
        gerar_codigo_crockford_10,
    )
    .await
}

/// Conta, com LIMIT (nunca varre), os pendentes no prazo de uma pessoa ou de uma origem e devolve
/// `(quantos, menor expira_em)`. `teto` é o LIMIT: passa dele nunca conta.
async fn contar_pendentes_pareamento(
    tx: &mut sqlx::SqliteConnection,
    por_origem: Option<&str>,
    pessoa: &str,
    agora_s: i64,
    teto: i64,
) -> Result<(i64, Option<i64>), ErroClienteNativo> {
    let sql_pessoa = format!(
        "SELECT COUNT(*) AS n, MIN(expira_em) AS menor FROM ( \
             SELECT expira_em FROM aparelhos_pareamento_desafios \
              WHERE pessoa = ? AND expira_em > ? AND estado IN {ESTADOS_PENDENTES_SQL} LIMIT ?)"
    );
    let sql_origem = format!(
        "SELECT COUNT(*) AS n, MIN(expira_em) AS menor FROM ( \
             SELECT o.expira_em FROM aparelhos_pareamento_origens o \
               JOIN aparelhos_pareamento_desafios d ON d.desafio_id = o.desafio_id \
              WHERE o.origem_ip = ? AND o.expira_em > ? AND d.estado IN {ESTADOS_PENDENTES_SQL} \
              LIMIT ?)"
    );
    let linha = match por_origem {
        Some(origem) => sqlx::query(&sql_origem).bind(origem),
        None => sqlx::query(&sql_pessoa).bind(pessoa),
    }
    .bind(agora_s)
    .bind(teto)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    let n: i64 = linha
        .try_get("n")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let menor: Option<i64> = linha
        .try_get("menor")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    Ok((n, menor))
}

fn recusa_pendentes_demais(
    teto: &str,
    menor_expira: Option<i64>,
    agora_s: i64,
) -> ErroClienteNativo {
    let espera = menor_expira
        .map_or(TTL_PAREAMENTO_MAX_S, |m| m.saturating_sub(agora_s))
        .clamp(1, TTL_PAREAMENTO_MAX_S);
    ErroClienteNativo::muitas_requisicoes(
        "pareamento_pendentes_demais",
        "pedidos de pareamento pendentes demais; conclua ou espere um vencer",
    )
    .com_detalhes(serde_json::json!({ "retry_after_s": espera, "teto": teto }))
}

async fn criar_desafio_pareamento_interno<F>(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pedido: PedidoCriarDesafioPareamento<'_>,
    origem_ip: Option<&str>,
    mut sortear_codigo: F,
) -> Result<DesafioPareamentoCriado, ErroClienteNativo>
where
    F: FnMut() -> Result<String, ErroClienteNativo>,
{
    if pedido.ttl_s <= 0 || pedido.ttl_s > TTL_PAREAMENTO_MAX_S {
        return Err(ErroClienteNativo::entrada_invalida(
            "pareamento_ttl_invalido",
            format!("TTL do pareamento deve estar entre 1 e {TTL_PAREAMENTO_MAX_S} segundos"),
        ));
    }
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let conta =
        sqlx::query("SELECT papel, escopo_acesso, estado FROM auth_contas WHERE pessoa = ?")
            .bind(pedido.pessoa)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                ErroClienteNativo::erro_interno(
                    "sqlite_consulta",
                    format!("falha ao ler conta: {e}"),
                )
            })?;

    let Some(conta) = conta else {
        return Err(ErroClienteNativo::nao_encontrado(
            "conta_nao_encontrada",
            "conta inexistente para pareamento",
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

    if estado != "ativa" {
        return Err(ErroClienteNativo::proibido(
            "conta_suspensa",
            "conta não ativa não pode iniciar pareamento de aparelho",
        ));
    }
    if pedido.escopo_sugerido == EscopoAparelho::Admin
        && (papel != "administrador" || escopo_acesso != "completo")
    {
        return Err(ErroClienteNativo::proibido(
            "escopo_proibido",
            "apenas contas administradoras com acesso completo podem parear aparelho admin",
        ));
    }

    // M1-07 / CM-9.3: libera índices públicos de desafios já vencidos (cascateando meta e origem).
    // M1-WIRE-1b-b1: no máximo 256 por pedido (`idx_ap_par_expira`), nunca a tabela inteira.
    sqlx::query(
        "DELETE FROM aparelhos_pareamento_desafios WHERE rowid IN ( \
             SELECT rowid FROM aparelhos_pareamento_desafios WHERE expira_em <= ? LIMIT ?)",
    )
    .bind(pedido.agora_s)
    .bind(LIMPEZA_PAREAMENTO_POR_CHAMADA)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        ErroClienteNativo::erro_interno(
            "pareamento_expurgo_falha",
            format!("falha ao limpar desafios expirados: {e}"),
        )
    })?;

    // M1-WIRE-1b-b1: tetos de pendentes simultâneos, por pessoa e (vindo do servidor) por origem,
    // contados com LIMIT dentro da mesma transação IMMEDIATE (dois pedidos juntos não passam os dois).
    let (n, menor) = contar_pendentes_pareamento(
        &mut tx,
        None,
        pedido.pessoa,
        pedido.agora_s,
        MAX_PENDENTES_PAREAMENTO_POR_PESSOA,
    )
    .await?;
    if n >= MAX_PENDENTES_PAREAMENTO_POR_PESSOA {
        return Err(recusa_pendentes_demais("pessoa", menor, pedido.agora_s));
    }
    if let Some(origem) = origem_ip {
        let (n, menor) = contar_pendentes_pareamento(
            &mut tx,
            Some(origem),
            pedido.pessoa,
            pedido.agora_s,
            MAX_PENDENTES_PAREAMENTO_POR_ORIGEM,
        )
        .await?;
        if n >= MAX_PENDENTES_PAREAMENTO_POR_ORIGEM {
            return Err(recusa_pendentes_demais("origem", menor, pedido.agora_s));
        }
    }

    let desafio_id = gerar_id_hex_128bits()?;
    let segredo_qr = gerar_token_256bits_b64url()?;
    let segredo_hash = hash_segredo_qr(&segredo_qr);
    let nonce_servidor_hex = gerar_id_hex_256bits()?;
    let expira_em = pedido.agora_s.saturating_add(pedido.ttl_s);

    let mut inserido: Option<(String, String)> = None;
    for _ in 0..MAX_TENTATIVAS_INDICE_PUBLICO {
        let codigo_bruto = sortear_codigo()?;
        let codigo_curto = validar_codigo_crockford_10(&codigo_bruto)?;
        let indice_publico = codigo_curto.get(0..4).unwrap_or("").to_owned();
        let codigo_hash = hash_codigo_curto(&desafio_id, &codigo_curto);

        let res = sqlx::query(
            "INSERT INTO aparelhos_pareamento_desafios \
             (desafio_id, pessoa, segredo_hash, indice_publico, codigo_curto_hash, estado, escopo_pendente, criado_em, expira_em) \
             VALUES (?, ?, ?, ?, ?, 'aberto', ?, ?, ?)",
        )
        .bind(&desafio_id)
        .bind(pedido.pessoa)
        .bind(&segredo_hash)
        .bind(&indice_publico)
        .bind(&codigo_hash)
        .bind(pedido.escopo_sugerido.como_str())
        .bind(pedido.agora_s)
        .bind(expira_em)
        .execute(&mut *tx)
        .await;

        match res {
            Ok(_) => {
                inserido = Some((codigo_curto, indice_publico));
                break;
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("UNIQUE") && msg.contains("indice_publico") {
                    continue;
                }
                return Err(ErroClienteNativo::erro_interno(
                    "pareamento_criar_falha",
                    format!("falha ao inserir desafio de pareamento: {e}"),
                ));
            }
        }
    }

    let Some((codigo_curto, indice_publico)) = inserido else {
        return Err(ErroClienteNativo::muitas_requisicoes(
            "pareamento_indices_esgotados",
            "não foi possível sortear índice público livre de pareamento; tente novamente",
        ));
    };

    let exige_nivel3 = i64::from(pedido.escopo_sugerido == EscopoAparelho::Admin);
    sqlx::query(
        "INSERT INTO aparelhos_pareamento_meta \
         (desafio_id, nonce_servidor_hex, exige_nivel3, origem_http) \
         VALUES (?, ?, ?, ?)",
    )
    .bind(&desafio_id)
    .bind(&nonce_servidor_hex)
    .bind(exige_nivel3)
    .bind(pedido.origem_http)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        ErroClienteNativo::erro_interno(
            "pareamento_meta_falha",
            format!("falha ao gravar metadados do pareamento: {e}"),
        )
    })?;
    if let Some(origem) = origem_ip {
        sqlx::query(
            "INSERT INTO aparelhos_pareamento_origens (desafio_id, origem_ip, expira_em) \
             VALUES (?, ?, ?)",
        )
        .bind(&desafio_id)
        .bind(origem)
        .bind(expira_em)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "pareamento_origem_falha",
                format!("falha ao gravar a origem do pareamento: {e}"),
            )
        })?;
    }

    tx.commit().await.map_err(|e| {
        ErroClienteNativo::erro_interno("sqlite_commit", format!("falha no commit: {e}"))
    })?;

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "pareamento_criado",
            pessoa: pedido.pessoa,
            aparelho_id: "",
            familia_id: "",
            referencia_id: &desafio_id,
            codigo_resultado: "ok",
            detalhe: &serde_json::json!({
                "escopo_sugerido": pedido.escopo_sugerido.como_str(),
                "ttl_s": pedido.ttl_s
            }),
            agora_s: pedido.agora_s,
        },
    )
    .await?;

    Ok(DesafioPareamentoCriado {
        desafio_id,
        indice_publico,
        codigo_curto: SegredoOpaco::de_texto(codigo_curto),
        segredo_qr: SegredoOpaco::de_texto(segredo_qr),
        escopo_sugerido: pedido.escopo_sugerido,
        criado_em: pedido.agora_s,
        expira_em,
    })
}

/// Soma uma falha contra código curto no teto da conta (`auth_tentativas_conta`, grupo
/// `pareamento_15m`, janela fixa de 15 min que recomeça vencida). Ao chegar a
/// [`TETO_FALHAS_PAREAMENTO_CONTA`], queima os pendentes da conta (no máximo
/// [`MAX_PENDENTES_PAREAMENTO_POR_PESSOA`], pelo índice `(pessoa, estado)`) e devolve `true`.
async fn contar_falha_pareamento_conta(
    tx: &mut sqlx::SqliteConnection,
    pessoa: &str,
    agora_s: i64,
) -> Result<bool, ErroClienteNativo> {
    let erro = |e: sqlx::Error| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string());
    sqlx::query(
        "INSERT INTO auth_tentativas_conta \
             (pessoa, rota_grupo, janela_inicio_em, falhas, bloqueado_ate, atualizado_em) \
         VALUES (?1, 'pareamento_15m', ?2, 1, NULL, ?2) \
         ON CONFLICT(pessoa, rota_grupo) DO UPDATE SET \
             falhas = CASE WHEN auth_tentativas_conta.janela_inicio_em + ?3 <= ?2 \
                           THEN 1 ELSE auth_tentativas_conta.falhas + 1 END, \
             bloqueado_ate = CASE WHEN auth_tentativas_conta.janela_inicio_em + ?3 <= ?2 \
                           THEN NULL ELSE auth_tentativas_conta.bloqueado_ate END, \
             janela_inicio_em = CASE WHEN auth_tentativas_conta.janela_inicio_em + ?3 <= ?2 \
                           THEN ?2 ELSE auth_tentativas_conta.janela_inicio_em END, \
             atualizado_em = ?2",
    )
    .bind(pessoa)
    .bind(agora_s)
    .bind(JANELA_FALHAS_PAREAMENTO_CONTA_S)
    .execute(&mut *tx)
    .await
    .map_err(erro)?;
    let falhas: i64 = sqlx::query_scalar(
        "SELECT falhas FROM auth_tentativas_conta \
          WHERE pessoa = ? AND rota_grupo = 'pareamento_15m'",
    )
    .bind(pessoa)
    .fetch_one(&mut *tx)
    .await
    .map_err(erro)?;
    if falhas < TETO_FALHAS_PAREAMENTO_CONTA {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE auth_tentativas_conta SET bloqueado_ate = janela_inicio_em + ? \
          WHERE pessoa = ? AND rota_grupo = 'pareamento_15m'",
    )
    .bind(JANELA_FALHAS_PAREAMENTO_CONTA_S)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(erro)?;
    sqlx::query(&format!(
        "UPDATE aparelhos_pareamento_desafios SET estado = 'queimado' \
          WHERE pessoa = ? AND estado IN {ESTADOS_PENDENTES_SQL}"
    ))
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(erro)?;
    Ok(true)
}

/// Fase 1 (`commit`): valida segredo em tempo constante, trava o compromisso e devolve
/// assinatura do servidor sobre o envelope canônico.
///
/// Qualquer tentativa com compromisso divergente sobre desafio já comprometido ou em confirmação
/// queima imediatamente o desafio (`estado = 'queimado'`) e registra `pareamento_mitm_queimado`.
pub async fn fase1_commit_pareamento(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    assinador: &dyn AssinadorServidor,
    pedido: PedidoCommitPareamento,
) -> Result<RespostaCommitPareamento, ErroClienteNativo> {
    if !eh_hex_sha256(&pedido.compromisso_hash) {
        return Err(ErroClienteNativo::entrada_invalida(
            "compromisso_invalido",
            "compromisso_hash deve ter exatamente 64 caracteres hexadecimais minúsculos",
        ));
    }
    let chave_servidor_pub = assinador.chave_publica_b64url().trim();
    if chave_servidor_pub.is_empty()
        || chave_servidor_pub.len() > 256
        || tem_controle_c0_c1(chave_servidor_pub)
    {
        return Err(ErroClienteNativo::erro_interno(
            "chave_servidor_invalida",
            "chave pública do servidor ausente ou inválida para commit de pareamento",
        ));
    }

    let (busca_por_indice, codigo_norm, segredo_qr_hash) = match &pedido.credencial {
        CredencialPareamento::CodigoCurto(c) => {
            let norm = validar_codigo_crockford_10(c)?;
            let idx = norm.get(0..4).unwrap_or("").to_owned();
            (Some(idx), Some(norm), None)
        }
        CredencialPareamento::SegredoQr(qr) => {
            if qr.trim().len() < 32 || tem_controle_c0_c1(qr) {
                return Err(ErroClienteNativo::entrada_invalida(
                    "pareamento_qr_invalido",
                    "segredo QR inválido",
                ));
            }
            (None, None, Some(hash_segredo_qr(qr.trim())))
        }
    };

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let linha = if let Some(ref idx) = busca_por_indice {
        sqlx::query(
            "SELECT d.desafio_id, d.pessoa, d.segredo_hash, d.codigo_curto_hash, \
                    d.compromisso_hash, d.tentativas, d.estado, d.expira_em, \
                    m.nonce_servidor_hex, m.chave_servidor_id, m.chave_servidor_pub, \
                    m.assinatura_servidor_b64url \
               FROM aparelhos_pareamento_desafios d \
               JOIN aparelhos_pareamento_meta m ON m.desafio_id = d.desafio_id \
              WHERE d.indice_publico = ?",
        )
        .bind(idx)
        .fetch_optional(&mut *tx)
        .await
    } else if let Some(ref sh) = segredo_qr_hash {
        sqlx::query(
            "SELECT d.desafio_id, d.pessoa, d.segredo_hash, d.codigo_curto_hash, \
                    d.compromisso_hash, d.tentativas, d.estado, d.expira_em, \
                    m.nonce_servidor_hex, m.chave_servidor_id, m.chave_servidor_pub, \
                    m.assinatura_servidor_b64url \
               FROM aparelhos_pareamento_desafios d \
               JOIN aparelhos_pareamento_meta m ON m.desafio_id = d.desafio_id \
              WHERE d.segredo_hash = ?",
        )
        .bind(sh)
        .fetch_optional(&mut *tx)
        .await
    } else {
        Ok(None)
    }
    .map_err(|e| {
        ErroClienteNativo::erro_interno("sqlite_consulta", format!("falha ao ler desafio: {e}"))
    })?;

    let Some(linha) = linha else {
        return Err(ErroClienteNativo::nao_autenticado(
            "pareamento_invalido",
            "código ou segredo de pareamento inválido",
        ));
    };

    let desafio_id: String = linha
        .try_get("desafio_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let pessoa: String = linha
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let segredo_hash_bd: String = linha
        .try_get("segredo_hash")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let codigo_hash_bd: String = linha
        .try_get("codigo_curto_hash")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let compromisso_bd: Option<String> = linha
        .try_get("compromisso_hash")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let tentativas: i64 = linha
        .try_get("tentativas")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let estado: String = linha
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = linha
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let nonce_servidor_hex: String = linha
        .try_get("nonce_servidor_hex")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let chave_servidor_id_bd: Option<String> = linha
        .try_get("chave_servidor_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let chave_servidor_pub_bd: Option<String> = linha
        .try_get("chave_servidor_pub")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let assinatura_servidor_bd: Option<String> = linha
        .try_get("assinatura_servidor_b64url")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if matches!(estado.as_str(), "confirmado" | "recusado" | "queimado") {
        return Err(ErroClienteNativo::conflito(
            "pareamento_queimado",
            "desafio de pareamento já encerrado ou queimado",
        ));
    }

    if pedido.agora_s > expira_em {
        sqlx::query(
            "UPDATE aparelhos_pareamento_desafios SET estado = 'queimado' \
              WHERE desafio_id = ? AND estado NOT IN ('confirmado', 'recusado', 'queimado')",
        )
        .bind(&desafio_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        tx.commit().await.map_err(|e| {
            ErroClienteNativo::erro_interno(
                "sqlite_commit",
                format!("falha ao queimar expirado: {e}"),
            )
        })?;
        registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "pareamento_queimado",
                pessoa: &pessoa,
                aparelho_id: "",
                familia_id: "",
                referencia_id: &desafio_id,
                codigo_resultado: "expirado",
                detalhe: &serde_json::json!({ "fase": "commit" }),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::expirado(
            "pareamento_expirado",
            "desafio de pareamento expirado",
        ));
    }

    // Verificação do segredo em tempo constante (sem atalho) e fixação do hash usado no SAS (`CM-10.3`)
    let (segredo_ok, credencial_hash_usada) = match (&codigo_norm, &segredo_qr_hash) {
        (Some(norm), _) => {
            let calculado = hash_codigo_curto(&desafio_id, norm);
            let ok = igual_tempo_constante_str(&calculado, &codigo_hash_bd);
            (ok, calculado)
        }
        (_, Some(sh)) => (igual_tempo_constante_str(sh, &segredo_hash_bd), sh.clone()),
        _ => (false, String::new()),
    };

    if !segredo_ok {
        let novas_tentativas = (tentativas + 1).min(MAX_TENTATIVAS_PAREAMENTO);
        let queimar = novas_tentativas >= MAX_TENTATIVAS_PAREAMENTO;
        if queimar {
            sqlx::query(
                "UPDATE aparelhos_pareamento_desafios SET tentativas = ?, estado = 'queimado' \
                  WHERE desafio_id = ? AND estado NOT IN ('confirmado', 'recusado', 'queimado')",
            )
            .bind(novas_tentativas)
            .bind(&desafio_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        } else {
            sqlx::query(
                "UPDATE aparelhos_pareamento_desafios SET tentativas = ? WHERE desafio_id = ?",
            )
            .bind(novas_tentativas)
            .bind(&desafio_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        }
        // CM-7.2 (M1-WIRE-1b-b1): a falha soma no teto da conta dona do índice; estourado, os
        // pendentes da conta queimam juntos (o dono gera outro código e conclui).
        let queimou_conta = contar_falha_pareamento_conta(&mut tx, &pessoa, pedido.agora_s).await?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        if queimou_conta {
            registrar_evento_seguranca(
                pool_eventos,
                EventoSegurancaAparelho {
                    evento_tipo: "pareamento_queimado",
                    pessoa: &pessoa,
                    aparelho_id: "",
                    familia_id: "",
                    referencia_id: &desafio_id,
                    codigo_resultado: "limite_conta",
                    detalhe: &serde_json::json!({ "teto": TETO_FALHAS_PAREAMENTO_CONTA }),
                    agora_s: pedido.agora_s,
                },
            )
            .await?;
        }
        if queimar || queimou_conta {
            registrar_evento_seguranca(
                pool_eventos,
                EventoSegurancaAparelho {
                    evento_tipo: "pareamento_queimado",
                    pessoa: &pessoa,
                    aparelho_id: "",
                    familia_id: "",
                    referencia_id: &desafio_id,
                    codigo_resultado: "limite_tentativas",
                    detalhe: &serde_json::json!({ "tentativas": novas_tentativas }),
                    agora_s: pedido.agora_s,
                },
            )
            .await?;
            return Err(ErroClienteNativo::conflito(
                "pareamento_queimado",
                "limite de tentativas excedido; desafio queimado",
            ));
        }
        return Err(ErroClienteNativo::nao_autenticado(
            "pareamento_invalido",
            "código de pareamento incorreto",
        ));
    }

    // Proteção MITM: se já houve compromisso diferente ou desafio já está em confirmação, queima imediatamente.
    let (chave_servidor_id_efetiva, chave_servidor_pub_efetiva, assinatura_b64url) = if estado
        != "aberto"
    {
        let mesmo_compromisso = compromisso_bd
            .as_deref()
            .is_some_and(|c| igual_tempo_constante_str(c, &pedido.compromisso_hash));
        if !mesmo_compromisso || estado == "aguardando_confirmacao" {
            sqlx::query(
                    "UPDATE aparelhos_pareamento_desafios SET estado = 'queimado' \
                      WHERE desafio_id = ? AND estado NOT IN ('confirmado', 'recusado', 'queimado')",
                )
                .bind(&desafio_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
            registrar_evento_seguranca(
                pool_eventos,
                EventoSegurancaAparelho {
                    evento_tipo: "pareamento_mitm_queimado",
                    pessoa: &pessoa,
                    aparelho_id: "",
                    familia_id: "",
                    referencia_id: &desafio_id,
                    codigo_resultado: "compromisso_conflitante",
                    detalhe: &serde_json::json!({ "estado_anterior": estado }),
                    agora_s: pedido.agora_s,
                },
            )
            .await?;
            return Err(ErroClienteNativo::conflito(
                "pareamento_queimado",
                "conflito de compromisso detectado (possível MITM); desafio queimado imediatamente",
            ));
        }

        // Retry idempotente: devolve exatamente a tripla (id, pub, assinatura) gravada no
        // 1º commit para permanecer consistente mesmo após rotação de chave do servidor (obs. #3 R2).
        let id_ef = chave_servidor_id_bd
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| assinador.chave_id())
            .to_owned();
        let pub_ef = chave_servidor_pub_bd
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(chave_servidor_pub)
            .to_owned();
        let sig_ef = match assinatura_servidor_bd.as_deref().filter(|s| !s.is_empty()) {
            Some(sig) => sig.to_owned(),
            None => {
                let msg = montar_mensagem_commit_servidor(
                    &desafio_id,
                    &pedido.compromisso_hash,
                    &nonce_servidor_hex,
                    expira_em,
                );
                let assinatura = assinador.assinar_compromisso(&msg)?;
                super::b64url_codificar(&assinatura)
            }
        };
        (id_ef, pub_ef, sig_ef)
    } else {
        let msg = montar_mensagem_commit_servidor(
            &desafio_id,
            &pedido.compromisso_hash,
            &nonce_servidor_hex,
            expira_em,
        );
        let assinatura = assinador.assinar_compromisso(&msg)?;
        let sig_b64 = super::b64url_codificar(&assinatura);

        let upd = sqlx::query(
            "UPDATE aparelhos_pareamento_desafios \
                    SET compromisso_hash = ?, estado = 'comprometido' \
                  WHERE desafio_id = ? AND estado = 'aberto'",
        )
        .bind(&pedido.compromisso_hash)
        .bind(&desafio_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

        if upd.rows_affected() != 1 {
            return Err(ErroClienteNativo::conflito(
                "pareamento_concorrente",
                "estado do pareamento mudou concorrentemente",
            ));
        }

        sqlx::query(
            "UPDATE aparelhos_pareamento_meta \
                    SET comprometido_em = ?, chave_servidor_id = ?, chave_servidor_pub = ?, \
                        assinatura_servidor_b64url = ?, credencial_hash_usada = ? \
                  WHERE desafio_id = ?",
        )
        .bind(pedido.agora_s)
        .bind(assinador.chave_id())
        .bind(chave_servidor_pub)
        .bind(&sig_b64)
        .bind(&credencial_hash_usada)
        .bind(&desafio_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

        (
            assinador.chave_id().to_owned(),
            chave_servidor_pub.to_owned(),
            sig_b64,
        )
    };

    tx.commit().await.map_err(|e| {
        ErroClienteNativo::erro_interno("sqlite_commit", format!("falha ao commitar commit: {e}"))
    })?;

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "pareamento_comprometido",
            pessoa: &pessoa,
            aparelho_id: "",
            familia_id: "",
            referencia_id: &desafio_id,
            codigo_resultado: "ok",
            detalhe: &serde_json::json!({ "chave_servidor_id": chave_servidor_id_efetiva }),
            agora_s: pedido.agora_s,
        },
    )
    .await?;

    Ok(RespostaCommitPareamento {
        desafio_id,
        nonce_servidor_hex,
        chave_servidor_id: chave_servidor_id_efetiva,
        chave_servidor_pub_b64url: chave_servidor_pub_efetiva,
        assinatura_servidor_b64url: assinatura_b64url,
        expira_em,
    })
}

/// Fase 2 (`reveal`): valida abertura do compromisso em tempo constante (`black_box`), prova de
/// posse via [`VerificadorProvaPosse`] e deriva o SAS determinístico de 4 dígitos.
pub async fn fase2_revelar_pareamento(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    verificador: &dyn VerificadorProvaPosse,
    pedido: PedidoRevealPareamento,
) -> Result<RespostaRevealPareamento, ErroClienteNativo> {
    let nome_limpo = pedido.nome_aparelho.trim();
    if nome_limpo.is_empty() || nome_limpo.chars().count() > 80 || tem_controle_c0_c1(nome_limpo) {
        return Err(ErroClienteNativo::entrada_invalida(
            "nome_aparelho_invalido",
            "nome do aparelho deve ter entre 1 e 80 caracteres sem controles",
        ));
    }
    if !eh_hex_sha256(&pedido.nonce_cliente_hex) {
        return Err(ErroClienteNativo::entrada_invalida(
            "nonce_cliente_invalido",
            "nonce_cliente_hex deve ter exatamente 64 caracteres hexadecimais minúsculos (32 bytes)",
        ));
    }
    let nonce_vec = decodificar_hex_estrito(&pedido.nonce_cliente_hex).ok_or_else(|| {
        ErroClienteNativo::entrada_invalida("nonce_cliente_invalido", "nonce_cliente inválido")
    })?;
    let nonce_cliente: [u8; 32] = nonce_vec.try_into().map_err(|_| {
        ErroClienteNativo::entrada_invalida(
            "nonce_cliente_invalido",
            "nonce_cliente deve ter exatamente 32 bytes",
        )
    })?;

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let linha = sqlx::query(
        "SELECT d.pessoa, d.compromisso_hash, d.tentativas, d.estado, d.expira_em, \
                d.chave_publica_pendente, m.nonce_servidor_hex, \
                m.chave_servidor_pub, m.credencial_hash_usada \
           FROM aparelhos_pareamento_desafios d \
           JOIN aparelhos_pareamento_meta m ON m.desafio_id = d.desafio_id \
          WHERE d.desafio_id = ?",
    )
    .bind(&pedido.desafio_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(linha) = linha else {
        return Err(ErroClienteNativo::nao_encontrado(
            "pareamento_nao_encontrado",
            "desafio de pareamento inexistente",
        ));
    };

    let pessoa: String = linha
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let compromisso_bd: Option<String> = linha
        .try_get("compromisso_hash")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let tentativas: i64 = linha
        .try_get("tentativas")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let estado: String = linha
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = linha
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let chave_pub_pendente: Option<String> = linha
        .try_get("chave_publica_pendente")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let nonce_servidor_hex: String = linha
        .try_get("nonce_servidor_hex")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let chave_servidor_pub_bd: Option<String> = linha
        .try_get("chave_servidor_pub")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let credencial_hash_bd: Option<String> = linha
        .try_get("credencial_hash_usada")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if matches!(estado.as_str(), "confirmado" | "recusado" | "queimado") {
        return Err(ErroClienteNativo::conflito(
            "pareamento_queimado",
            "desafio de pareamento já encerrado ou queimado",
        ));
    }

    if pedido.agora_s > expira_em {
        sqlx::query(
            "UPDATE aparelhos_pareamento_desafios SET estado = 'queimado' \
              WHERE desafio_id = ? AND estado NOT IN ('confirmado', 'recusado', 'queimado')",
        )
        .bind(&pedido.desafio_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        return Err(ErroClienteNativo::expirado(
            "pareamento_expirado",
            "desafio de pareamento expirado antes da fase reveal",
        ));
    }

    // Se já estava aguardando confirmação e chega outro reveal com chave conflitante, queima (MITM).
    if estado == "aguardando_confirmacao" {
        let mesma_chave = chave_pub_pendente
            .as_deref()
            .is_some_and(|k| igual_tempo_constante_str(k, &pedido.chave_publica_b64url));
        if !mesma_chave {
            sqlx::query(
                "UPDATE aparelhos_pareamento_desafios SET estado = 'queimado' \
                  WHERE desafio_id = ? AND estado = 'aguardando_confirmacao'",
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
                    evento_tipo: "pareamento_mitm_queimado",
                    pessoa: &pessoa,
                    aparelho_id: "",
                    familia_id: "",
                    referencia_id: &pedido.desafio_id,
                    codigo_resultado: "chave_conflitante_reveal",
                    detalhe: &serde_json::json!({}),
                    agora_s: pedido.agora_s,
                },
            )
            .await?;
            return Err(ErroClienteNativo::conflito(
                "pareamento_queimado",
                "chave pública conflitante na fase reveal (MITM); desafio queimado",
            ));
        }
        return Err(ErroClienteNativo::conflito(
            "pareamento_ja_revelado",
            "fase reveal já concluída para este desafio",
        ));
    }

    if estado != "comprometido" {
        return Err(ErroClienteNativo::conflito(
            "pareamento_fase_invalida",
            "fase 1 (commit) obrigatória antes da fase 2 (reveal)",
        ));
    }

    let Some(compromisso_esperado) = compromisso_bd else {
        return Err(ErroClienteNativo::conflito(
            "pareamento_fase_invalida",
            "compromisso ausente no desafio",
        ));
    };

    let compromisso_calculado =
        calcular_compromisso_hex(&pedido.chave_publica_b64url, &nonce_cliente)?;
    if !igual_tempo_constante_str(&compromisso_calculado, &compromisso_esperado) {
        sqlx::query(
            "UPDATE aparelhos_pareamento_desafios SET estado = 'queimado' \
              WHERE desafio_id = ? AND estado = 'comprometido'",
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
                evento_tipo: "pareamento_mitm_queimado",
                pessoa: &pessoa,
                aparelho_id: "",
                familia_id: "",
                referencia_id: &pedido.desafio_id,
                codigo_resultado: "compromisso_divergente",
                detalhe: &serde_json::json!({}),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::conflito(
            "pareamento_queimado",
            "abertura do compromisso não confere (possível MITM); desafio queimado",
        ));
    }

    let msg_posse = montar_mensagem_prova_posse(
        &pedido.desafio_id,
        &compromisso_esperado,
        &nonce_servidor_hex,
        &pedido.nonce_cliente_hex,
        pedido.algoritmo,
        pedido.plataforma,
        nome_limpo,
    );
    let posse_ok = verificador.verificar_posse(
        pedido.algoritmo,
        &pedido.chave_publica_b64url,
        &msg_posse,
        &pedido.prova_posse_assinatura,
    )?;

    if !posse_ok {
        let novas_tentativas = (tentativas + 1).min(MAX_TENTATIVAS_PAREAMENTO);
        let queimar = novas_tentativas >= MAX_TENTATIVAS_PAREAMENTO;
        if queimar {
            sqlx::query(
                "UPDATE aparelhos_pareamento_desafios SET tentativas = ?, estado = 'queimado' \
                  WHERE desafio_id = ? AND estado = 'comprometido'",
            )
            .bind(novas_tentativas)
            .bind(&pedido.desafio_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        } else {
            sqlx::query(
                "UPDATE aparelhos_pareamento_desafios SET tentativas = ? WHERE desafio_id = ?",
            )
            .bind(novas_tentativas)
            .bind(&pedido.desafio_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        if queimar {
            registrar_evento_seguranca(
                pool_eventos,
                EventoSegurancaAparelho {
                    evento_tipo: "pareamento_queimado",
                    pessoa: &pessoa,
                    aparelho_id: "",
                    familia_id: "",
                    referencia_id: &pedido.desafio_id,
                    codigo_resultado: "prova_posse_limite",
                    detalhe: &serde_json::json!({ "tentativas": novas_tentativas }),
                    agora_s: pedido.agora_s,
                },
            )
            .await?;
            return Err(ErroClienteNativo::conflito(
                "pareamento_queimado",
                "prova de posse inválida repetida; desafio queimado",
            ));
        }
        return Err(ErroClienteNativo::nao_autenticado(
            "prova_posse_invalida",
            "assinatura de prova de posse da chave do aparelho inválida",
        ));
    }

    let Some(chave_servidor_pub) = chave_servidor_pub_bd.filter(|s| !s.is_empty()) else {
        return Err(ErroClienteNativo::conflito(
            "pareamento_fase_invalida",
            "chave pública do servidor ausente no estado do commit",
        ));
    };
    let Some(credencial_hash_usada) = credencial_hash_bd.filter(|s| !s.is_empty()) else {
        return Err(ErroClienteNativo::conflito(
            "pareamento_fase_invalida",
            "hash da credencial ausente no estado do commit",
        ));
    };

    let sas = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &pedido.desafio_id,
        compromisso_hash: &compromisso_esperado,
        chave_publica_aparelho_b64url: &pedido.chave_publica_b64url,
        chave_publica_servidor_b64url: &chave_servidor_pub,
        credencial_hash: &credencial_hash_usada,
        nonce_cliente_hex: &pedido.nonce_cliente_hex,
        nonce_servidor_hex: &nonce_servidor_hex,
    });

    let upd = sqlx::query(
        "UPDATE aparelhos_pareamento_desafios \
            SET estado = 'aguardando_confirmacao', \
                sas = ?, \
                chave_publica_pendente = ?, \
                algoritmo_pendente = ?, \
                nome_pendente = ?, \
                plataforma_pendente = ? \
          WHERE desafio_id = ? AND estado = 'comprometido'",
    )
    .bind(&sas)
    .bind(&pedido.chave_publica_b64url)
    .bind(pedido.algoritmo.como_str())
    .bind(nome_limpo)
    .bind(pedido.plataforma.como_str())
    .bind(&pedido.desafio_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    if upd.rows_affected() != 1 {
        return Err(ErroClienteNativo::conflito(
            "pareamento_concorrente",
            "estado do pareamento mudou concorrentemente na fase reveal",
        ));
    }

    sqlx::query("UPDATE aparelhos_pareamento_meta SET revelado_em = ? WHERE desafio_id = ?")
        .bind(pedido.agora_s)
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
            evento_tipo: "pareamento_revelado",
            pessoa: &pessoa,
            aparelho_id: "",
            familia_id: "",
            referencia_id: &pedido.desafio_id,
            codigo_resultado: "ok",
            detalhe: &serde_json::json!({
                "algoritmo": pedido.algoritmo.como_str(),
                "plataforma": pedido.plataforma.como_str()
            }),
            agora_s: pedido.agora_s,
        },
    )
    .await?;

    Ok(RespostaRevealPareamento {
        desafio_id: pedido.desafio_id,
        expira_em,
    })
}

/// Lê, sem efeito colateral, o pedido de pareamento `desafio_id` da `pessoa` à espera da
/// confirmação humana (`M1-WIRE-1b-a`). É a conferência barata que o servidor faz antes de tocar
/// na prova de Nível 3: recusa aqui não gasta prova nenhuma. Não compara o SAS (só
/// [`confirmar_pareamento`] / [`confirmar_pareamento_com_prova_central`] o fazem, contando as
/// divergências).
///
/// Recusas: `404 pareamento_nao_encontrado` (não existe ou é de outra pessoa, mesma resposta),
/// `409 pareamento_ja_consumido` / `pareamento_queimado` / `pareamento_fase_invalida` e
/// `410 pareamento_expirado` (sem queimar: quem queima é a confirmação).
pub async fn ler_pareamento_pendente(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    desafio_id: &str,
    agora_s: i64,
) -> Result<PareamentoPendente, ErroClienteNativo> {
    let nao_encontrado = || {
        ErroClienteNativo::nao_encontrado(
            "pareamento_nao_encontrado",
            "desafio de pareamento inexistente",
        )
    };
    if tem_controle_c0_c1(desafio_id) {
        return Err(nao_encontrado());
    }
    let linha = sqlx::query(
        "SELECT d.pessoa, d.estado, d.expira_em, d.chave_publica_pendente, d.algoritmo_pendente, \
                d.nome_pendente, d.plataforma_pendente, m.exige_nivel3 \
           FROM aparelhos_pareamento_desafios d \
           JOIN aparelhos_pareamento_meta m ON m.desafio_id = d.desafio_id \
          WHERE d.desafio_id = ?",
    )
    .bind(desafio_id)
    .fetch_optional(pool_nucleo)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    let Some(linha) = linha else {
        return Err(nao_encontrado());
    };
    let col = |e: sqlx::Error| ErroClienteNativo::erro_interno("sqlite_col", e.to_string());
    let dono: String = linha.try_get("pessoa").map_err(col)?;
    if !igual_tempo_constante_str(&dono, pessoa) {
        return Err(nao_encontrado());
    }
    let estado: String = linha.try_get("estado").map_err(col)?;
    let expira_em: i64 = linha.try_get("expira_em").map_err(col)?;
    match estado.as_str() {
        "confirmado" => {
            return Err(ErroClienteNativo::conflito(
                "pareamento_ja_consumido",
                "desafio de pareamento já foi confirmado anteriormente",
            ));
        }
        "recusado" | "queimado" => {
            return Err(ErroClienteNativo::conflito(
                "pareamento_queimado",
                "desafio de pareamento já foi encerrado ou queimado",
            ));
        }
        _ => {}
    }
    if agora_s > expira_em {
        return Err(ErroClienteNativo::expirado(
            "pareamento_expirado",
            "desafio de pareamento expirado",
        ));
    }
    if estado != "aguardando_confirmacao" {
        return Err(ErroClienteNativo::conflito(
            "pareamento_fase_invalida",
            "pareamento ainda não concluiu a fase reveal",
        ));
    }
    let inconsistente =
        |m: &str| ErroClienteNativo::erro_interno("pareamento_estado_inconsistente", m.to_owned());
    let chave_publica: Option<String> = linha.try_get("chave_publica_pendente").map_err(col)?;
    let algoritmo: Option<String> = linha.try_get("algoritmo_pendente").map_err(col)?;
    let nome: Option<String> = linha.try_get("nome_pendente").map_err(col)?;
    let plataforma: Option<String> = linha.try_get("plataforma_pendente").map_err(col)?;
    let exige_nivel3: i64 = linha.try_get("exige_nivel3").map_err(col)?;
    Ok(PareamentoPendente {
        desafio_id: desafio_id.to_owned(),
        pessoa: dono,
        chave_publica: chave_publica.ok_or_else(|| inconsistente("chave pública ausente"))?,
        algoritmo: algoritmo
            .as_deref()
            .and_then(AlgoritmoChaveAparelho::parse)
            .ok_or_else(|| inconsistente("algoritmo ausente"))?,
        nome: nome.ok_or_else(|| inconsistente("nome ausente"))?,
        plataforma: plataforma
            .as_deref()
            .and_then(PlataformaCliente::parse)
            .ok_or_else(|| inconsistente("plataforma ausente"))?,
        exige_nivel3: exige_nivel3 != 0,
        expira_em,
    })
}

/// De onde vem o Nível 3 da confirmação: a regra da crate (desafio com o hash do lote
/// `parear_aparelho_admin`) ou a prova central do servidor, já conferida por quem chama.
enum FonteNivel3 {
    Crate,
    Central(Option<ProvaNivel3Central>),
}

/// Variante central (`M1-WIRE-1b-a`): reconfere na transação o desafio `admin_nivel3` que a prova
/// central aceitou. Não recalcula o hash (a fórmula é a do C3, que quem chama já conferiu com o
/// `alvo` montado no servidor): exige a mesma linha `consumido`, da mesma pessoa, com a ação
/// [`ACAO_C3_PAREAR_APARELHO`], o mesmo hash, no prazo, ainda não vinculada a outro pareamento, e
/// os dados do aparelho que entraram no `alvo` iguais aos do pedido pendente.
async fn verificar_prova_central_nivel3_pareamento_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    prova: Option<&ProvaNivel3Central>,
    dados: &DadosVerificacaoNivel3Pareamento<'_>,
) -> Result<String, ErroClienteNativo> {
    let recusa = |m: &str| ErroClienteNativo::proibido("admin_requer_passkey_nivel3", m.to_owned());
    let Some(prova) = prova else {
        return Err(recusa(
            "escopo admin exige a prova Nível 3 central (Passkey ou aparelho admin)",
        ));
    };
    let n3_id = prova.desafio_id.trim();
    if n3_id.is_empty()
        || tem_controle_c0_c1(n3_id)
        || !eh_hex_sha256(&prova.acao_hash_sha256.to_ascii_lowercase())
    {
        return Err(recusa("prova Nível 3 central malformada"));
    }
    let dados_ok = igual_tempo_constante_str(&prova.chave_publica, dados.chave_publica)
        & igual_tempo_constante_str(&prova.nome, dados.nome)
        & (prova.plataforma == dados.plataforma);
    if !dados_ok {
        return Err(recusa(
            "a prova Nível 3 central cobre outro aparelho que não o do pedido pendente",
        ));
    }
    let linha = sqlx::query(
        "SELECT pessoa, acao_codigo, acao_hash_sha256, estado, consumido_em \
           FROM auth_desafios \
          WHERE id = ? AND tipo = 'admin_nivel3'",
    )
    .bind(n3_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    let Some(linha) = linha else {
        return Err(recusa("desafio Nível 3 inexistente"));
    };
    let col = |e: sqlx::Error| ErroClienteNativo::erro_interno("sqlite_col", e.to_string());
    let pessoa: Option<String> = linha.try_get("pessoa").map_err(col)?;
    let acao: Option<String> = linha.try_get("acao_codigo").map_err(col)?;
    let hash: Option<String> = linha.try_get("acao_hash_sha256").map_err(col)?;
    let estado: String = linha.try_get("estado").map_err(col)?;
    let consumido_em: Option<i64> = linha.try_get("consumido_em").map_err(col)?;
    let pessoa_ok = igual_tempo_constante_str(pessoa.as_deref().unwrap_or(""), dados.pessoa);
    let acao_ok = igual_tempo_constante_str(acao.as_deref().unwrap_or(""), ACAO_C3_PAREAR_APARELHO);
    let hash_ok = igual_tempo_constante_str(
        &hash.as_deref().unwrap_or("").to_ascii_lowercase(),
        &prova.acao_hash_sha256.to_ascii_lowercase(),
    );
    if !(pessoa_ok & acao_ok & hash_ok) || estado != "consumido" {
        return Err(recusa(
            "desafio Nível 3 não é desta pessoa, desta ação ou não foi confirmado",
        ));
    }
    let Some(consumido_em) = consumido_em else {
        return Err(recusa("desafio Nível 3 sem registro de consumo"));
    };
    if consumido_em > dados.agora_s || dados.agora_s.saturating_sub(consumido_em) > TTL_NIVEL3_MAX_S
    {
        return Err(recusa(
            "desafio Nível 3 fora da janela de validade para pareamento",
        ));
    }
    let ja_usado = sqlx::query(
        "SELECT 1 FROM aparelhos_pareamento_meta WHERE desafio_n3_confirmacao_id = ? LIMIT 1",
    )
    .bind(n3_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    if ja_usado.is_some() {
        return Err(ErroClienteNativo::conflito(
            "nivel3_ja_vinculado",
            "desafio Nível 3 já utilizado em outro pareamento",
        ));
    }
    Ok(n3_id.to_owned())
}

/// Queima (`consumido` -> `queimado`, só o `estado`, A3 da R1) o desafio Nível 3 central dentro da
/// transação da confirmação, como C6/C7 fazem: uso único também no banco.
async fn queimar_prova_central_nivel3_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    n3_id: &str,
    pessoa: &str,
    acao_hash_sha256: &str,
) -> Result<(), ErroClienteNativo> {
    let r = sqlx::query(
        "UPDATE auth_desafios SET estado = 'queimado' \
          WHERE id = ? AND tipo = 'admin_nivel3' AND pessoa = ? AND estado = 'consumido' \
            AND acao_codigo = ? AND lower(acao_hash_sha256) = ?",
    )
    .bind(n3_id)
    .bind(pessoa)
    .bind(ACAO_C3_PAREAR_APARELHO)
    .bind(acao_hash_sha256.to_ascii_lowercase())
    .execute(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
    if r.rows_affected() != 1 {
        return Err(ErroClienteNativo::conflito(
            "nivel3_ja_vinculado",
            "desafio Nível 3 já utilizado (queimado concorrentemente)",
        ));
    }
    Ok(())
}

struct DadosVerificacaoNivel3Pareamento<'a> {
    pessoa: &'a str,
    desafio_pareamento_id: &'a str,
    chave_publica: &'a str,
    escopo: EscopoAparelho,
    nome: &'a str,
    plataforma: PlataformaCliente,
    agora_s: i64,
}

async fn verificar_comprovante_nivel3_pareamento_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    desafio_n3_id: Option<&str>,
    dados: &DadosVerificacaoNivel3Pareamento<'_>,
) -> Result<String, ErroClienteNativo> {
    let Some(n3_id) = desafio_n3_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(ErroClienteNativo::proibido(
            "admin_requer_passkey_nivel3",
            "escopo admin exige desafio Nível 3 consumido com Passkey ou aparelho admin (nunca só TOTP)",
        ));
    };
    if tem_controle_c0_c1(n3_id) {
        return Err(ErroClienteNativo::proibido(
            "admin_requer_passkey_nivel3",
            "identificador do desafio Nível 3 inválido",
        ));
    }

    let n3_row = sqlx::query(
        "SELECT pessoa, acao_codigo, acao_hash_sha256, resumo_canonico_json, estado, consumido_em \
           FROM auth_desafios \
          WHERE id = ? AND tipo = 'admin_nivel3'",
    )
    .bind(n3_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(n3_row) = n3_row else {
        return Err(ErroClienteNativo::proibido(
            "admin_requer_passkey_nivel3",
            "desafio Nível 3 ausente ou inexistente para pareamento admin",
        ));
    };

    let n3_pessoa: String = n3_row
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let n3_acao: String = n3_row
        .try_get("acao_codigo")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let n3_hash: String = n3_row
        .try_get("acao_hash_sha256")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let n3_meta: String = n3_row
        .try_get("resumo_canonico_json")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let n3_estado: String = n3_row
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let n3_consumido_em: Option<i64> = n3_row
        .try_get("consumido_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if !igual_tempo_constante_str(&n3_pessoa, dados.pessoa) || n3_estado != "consumido" {
        return Err(ErroClienteNativo::proibido(
            "admin_requer_passkey_nivel3",
            "desafio Nível 3 não pertence à conta ou não foi confirmado",
        ));
    }

    let Some(consumido_em) = n3_consumido_em else {
        return Err(ErroClienteNativo::proibido(
            "admin_requer_passkey_nivel3",
            "desafio Nível 3 sem registro de consumo",
        ));
    };
    if consumido_em > dados.agora_s || dados.agora_s.saturating_sub(consumido_em) > TTL_NIVEL3_MAX_S
    {
        return Err(ErroClienteNativo::proibido(
            "admin_requer_passkey_nivel3",
            "desafio Nível 3 fora da janela de validade para pareamento admin",
        ));
    }

    let exige_fator_forte = serde_json::from_str::<serde_json::Value>(&n3_meta)
        .ok()
        .and_then(|v| {
            v.get("exige_fator_forte")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(false);
    if !exige_fator_forte {
        return Err(ErroClienteNativo::proibido(
            "admin_requer_passkey_nivel3",
            "pareamento admin recusa desafio Nível 3 sem fator forte obrigatório (TOTP isolado proibido)",
        ));
    }

    let item_esperado = montar_item_nivel3_pareamento_admin(
        dados.desafio_pareamento_id,
        dados.chave_publica,
        dados.escopo,
        dados.nome,
        dados.plataforma,
    );
    let (hash_esperado, _) = calcular_hash_lote_nivel3(ACAO_NIVEL3_PAREAR_ADMIN, &[item_esperado])?;

    if !igual_tempo_constante_str(&n3_acao, ACAO_NIVEL3_PAREAR_ADMIN)
        || !igual_tempo_constante_str(&n3_hash, &hash_esperado)
    {
        return Err(ErroClienteNativo::proibido(
            "admin_requer_passkey_nivel3",
            "hash do desafio Nível 3 não cobre {desafio_id, chave_publica, escopo, nome, plataforma}",
        ));
    }

    let ja_usado = sqlx::query(
        "SELECT 1 FROM aparelhos_pareamento_meta WHERE desafio_n3_confirmacao_id = ? LIMIT 1",
    )
    .bind(n3_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    if ja_usado.is_some() {
        return Err(ErroClienteNativo::conflito(
            "nivel3_ja_vinculado",
            "desafio Nível 3 já utilizado em outro pareamento admin",
        ));
    }

    Ok(n3_id.to_owned())
}

/// Confirma o pareamento na tela confiável após a pessoa digitar o SAS exibido no aparelho,
/// consumindo o desafio atomicamente em `BEGIN IMMEDIATE` (zero reuso) e criando a sessão do aparelho.
pub async fn confirmar_pareamento(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pedido: PedidoConfirmacaoPareamento,
) -> Result<AparelhoPareado, ErroClienteNativo> {
    confirmar_pareamento_nucleo(pool_nucleo, pool_eventos, pedido, FonteNivel3::Crate).await
}

/// Variante de [`confirmar_pareamento`] com o Nível 3 pela prova central do servidor
/// (`M1-WIRE-1b-a`). `pedido.desafio_nivel3_id` é ignorado: vale `prova`, que quem chama só monta
/// depois de `i2_comum::exigir_nivel3` aceitar com o `alvo` de
/// [`montar_alvo_nivel3_pareamento_central`]. Na transação, além de tudo o que
/// [`confirmar_pareamento`] confere, o desafio é reconferido (pessoa, ação, hash, prazo, aparelho)
/// e queimado junto da confirmação. Sem Nível 3 exigido (escopo abaixo de `admin` em pedido que não
/// nasceu `admin`), `prova` é ignorada e o fluxo é o mesmo de [`confirmar_pareamento`].
pub async fn confirmar_pareamento_com_prova_central(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pedido: PedidoConfirmacaoPareamento,
    prova: Option<ProvaNivel3Central>,
) -> Result<AparelhoPareado, ErroClienteNativo> {
    confirmar_pareamento_nucleo(
        pool_nucleo,
        pool_eventos,
        pedido,
        FonteNivel3::Central(prova),
    )
    .await
}

/// SAS divergente: conta a tentativa (queima na `MAX_DIVERGENCIAS_SAS`-ésima), efetiva na própria
/// transação e devolve o erro (`409 sas_divergente` ou `409 pareamento_queimado`). Comum a
/// [`confirmar_pareamento`] e a [`conferir_sas_pareamento`]: a resposta é a mesma nos dois.
async fn registrar_divergencia_sas(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    pool_eventos: &SqlitePool,
    pessoa: &str,
    desafio_id: &str,
    divergencias: i64,
    agora_s: i64,
) -> ErroClienteNativo {
    let novas_div = (divergencias + 1).min(MAX_DIVERGENCIAS_SAS);
    let queimar = novas_div >= MAX_DIVERGENCIAS_SAS;
    let sql = if queimar {
        "UPDATE aparelhos_pareamento_desafios \
            SET divergencias_sas = ?, estado = 'queimado' \
          WHERE desafio_id = ? AND estado = 'aguardando_confirmacao'"
    } else {
        "UPDATE aparelhos_pareamento_desafios \
            SET divergencias_sas = ? \
          WHERE desafio_id = ? AND estado = 'aguardando_confirmacao'"
    };
    if let Err(e) = sqlx::query(sql)
        .bind(novas_div)
        .bind(desafio_id)
        .execute(&mut *tx)
        .await
    {
        return ErroClienteNativo::erro_interno("sqlite_upd", e.to_string());
    }
    if let Err(e) = tx.commit().await {
        return ErroClienteNativo::erro_interno("sqlite_commit", e.to_string());
    }
    if queimar {
        if let Err(e) = registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "pareamento_sas_queimado",
                pessoa,
                aparelho_id: "",
                familia_id: "",
                referencia_id: desafio_id,
                codigo_resultado: "sas_limite_excedido",
                detalhe: &serde_json::json!({ "divergencias": novas_div }),
                agora_s,
            },
        )
        .await
        {
            return e;
        }
        return ErroClienteNativo::conflito(
            "pareamento_queimado",
            "três divergências de SAS atingidas; desafio queimado",
        );
    }
    ErroClienteNativo::conflito(
        "sas_divergente",
        "código SAS informado não confere com o exibido no aparelho",
    )
}

/// Conferência do SAS **sem efetivar** (M1-WIRE-1b-a): o servidor chama antes
/// de gastar a prova central de Nível 3. SAS divergente conta a tentativa e responde igual a
/// [`confirmar_pareamento`] (`409 sas_divergente`, `409 pareamento_queimado` na terceira); SAS
/// certo não muda nada (a transação é desfeita) e a confirmação confere de novo na dela. Mesmas
/// recusas de estado da confirmação: `404` de outra pessoa ou inexistente, `409` já confirmado,
/// queimado ou fora de `aguardando_confirmacao`, `410` vencido (sem queimar: a confirmação queima).
pub async fn conferir_sas_pareamento(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pessoa: &str,
    desafio_id: &str,
    sas_digitado: &str,
    agora_s: i64,
) -> Result<(), ErroClienteNativo> {
    let sas_limpo = sas_digitado.trim();
    if sas_limpo.len() != 4 || !sas_limpo.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroClienteNativo::entrada_invalida(
            "sas_formato_invalido",
            "SAS deve conter exatamente 4 dígitos decimais",
        ));
    }
    let col = |e: sqlx::Error| ErroClienteNativo::erro_interno("sqlite_col", e.to_string());
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let linha = sqlx::query(
        "SELECT pessoa, estado, expira_em, sas, divergencias_sas \
           FROM aparelhos_pareamento_desafios WHERE desafio_id = ?",
    )
    .bind(desafio_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    let nao_encontrado = || {
        ErroClienteNativo::nao_encontrado(
            "pareamento_nao_encontrado",
            "desafio de pareamento inexistente",
        )
    };
    let Some(linha) = linha else {
        return Err(nao_encontrado());
    };
    let dono: String = linha.try_get("pessoa").map_err(col)?;
    if !igual_tempo_constante_str(&dono, pessoa) {
        return Err(nao_encontrado());
    }
    let estado: String = linha.try_get("estado").map_err(col)?;
    let expira_em: i64 = linha.try_get("expira_em").map_err(col)?;
    let sas_bd: Option<String> = linha.try_get("sas").map_err(col)?;
    let divergencias: i64 = linha.try_get("divergencias_sas").map_err(col)?;
    if estado == "confirmado" {
        return Err(ErroClienteNativo::conflito(
            "pareamento_ja_consumido",
            "desafio de pareamento já foi confirmado anteriormente",
        ));
    }
    if matches!(estado.as_str(), "recusado" | "queimado") {
        return Err(ErroClienteNativo::conflito(
            "pareamento_queimado",
            "desafio de pareamento já foi encerrado ou queimado",
        ));
    }
    if agora_s > expira_em {
        return Err(ErroClienteNativo::expirado(
            "pareamento_expirado",
            "desafio de pareamento expirado",
        ));
    }
    if estado != "aguardando_confirmacao" {
        return Err(ErroClienteNativo::conflito(
            "pareamento_fase_invalida",
            "pareamento ainda não concluiu a fase reveal",
        ));
    }
    let Some(sas_esperado) = sas_bd else {
        return Err(ErroClienteNativo::erro_interno(
            "pareamento_sas_ausente",
            "SAS ausente no registro em aguardando_confirmacao",
        ));
    };
    if !igual_tempo_constante_str(sas_limpo, &sas_esperado) {
        return Err(registrar_divergencia_sas(
            tx,
            pool_eventos,
            pessoa,
            desafio_id,
            divergencias,
            agora_s,
        )
        .await);
    }
    // SAS certo: nada a efetivar.
    drop(tx);
    Ok(())
}

async fn confirmar_pareamento_nucleo(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pedido: PedidoConfirmacaoPareamento,
    fonte: FonteNivel3,
) -> Result<AparelhoPareado, ErroClienteNativo> {
    let sas_limpo = pedido.sas_digitado.trim();
    if sas_limpo.len() != 4 || !sas_limpo.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroClienteNativo::entrada_invalida(
            "sas_formato_invalido",
            "SAS deve conter exatamente 4 dígitos decimais",
        ));
    }

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let linha = sqlx::query(
        "SELECT d.pessoa, d.estado, d.expira_em, d.sas, d.divergencias_sas, \
                d.chave_publica_pendente, d.algoritmo_pendente, d.nome_pendente, \
                d.plataforma_pendente, m.exige_nivel3 \
           FROM aparelhos_pareamento_desafios d \
           JOIN aparelhos_pareamento_meta m ON m.desafio_id = d.desafio_id \
          WHERE d.desafio_id = ?",
    )
    .bind(&pedido.desafio_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(linha) = linha else {
        return Err(ErroClienteNativo::nao_encontrado(
            "pareamento_nao_encontrado",
            "desafio de pareamento inexistente",
        ));
    };

    let dono: String = linha
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if !igual_tempo_constante_str(&dono, &pedido.pessoa) {
        return Err(ErroClienteNativo::nao_encontrado(
            "pareamento_nao_encontrado",
            "desafio de pareamento inexistente",
        ));
    }

    let estado: String = linha
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = linha
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sas_bd: Option<String> = linha
        .try_get("sas")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let divergencias: i64 = linha
        .try_get("divergencias_sas")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let chave_pub: Option<String> = linha
        .try_get("chave_publica_pendente")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let alg_str: Option<String> = linha
        .try_get("algoritmo_pendente")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let nome_ap: Option<String> = linha
        .try_get("nome_pendente")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let plat_str: Option<String> = linha
        .try_get("plataforma_pendente")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let exige_nivel3_meta: i64 = linha
        .try_get("exige_nivel3")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if estado == "confirmado" {
        return Err(ErroClienteNativo::conflito(
            "pareamento_ja_consumido",
            "desafio de pareamento já foi confirmado anteriormente",
        ));
    }
    if matches!(estado.as_str(), "recusado" | "queimado") {
        return Err(ErroClienteNativo::conflito(
            "pareamento_queimado",
            "desafio de pareamento já foi encerrado ou queimado",
        ));
    }
    if pedido.agora_s > expira_em {
        sqlx::query(
            "UPDATE aparelhos_pareamento_desafios SET estado = 'queimado' \
              WHERE desafio_id = ? AND estado NOT IN ('confirmado', 'recusado', 'queimado')",
        )
        .bind(&pedido.desafio_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        return Err(ErroClienteNativo::expirado(
            "pareamento_expirado",
            "desafio de pareamento expirado",
        ));
    }
    if estado != "aguardando_confirmacao" {
        return Err(ErroClienteNativo::conflito(
            "pareamento_fase_invalida",
            "pareamento ainda não concluiu a fase reveal",
        ));
    }

    let chave_publica = chave_pub.ok_or_else(|| {
        ErroClienteNativo::erro_interno("pareamento_estado_inconsistente", "chave pública ausente")
    })?;
    let algoritmo = alg_str
        .as_deref()
        .and_then(AlgoritmoChaveAparelho::parse)
        .ok_or_else(|| {
            ErroClienteNativo::erro_interno("pareamento_estado_inconsistente", "algoritmo ausente")
        })?;
    let nome = nome_ap.ok_or_else(|| {
        ErroClienteNativo::erro_interno("pareamento_estado_inconsistente", "nome ausente")
    })?;
    let plataforma = plat_str
        .as_deref()
        .and_then(PlataformaCliente::parse)
        .ok_or_else(|| {
            ErroClienteNativo::erro_interno("pareamento_estado_inconsistente", "plataforma ausente")
        })?;

    // Revalida estado da conta, papel, escopo e desafio Nível 3 real para `admin` (`CM-10.4`)
    let conta = sqlx::query(
        "SELECT papel, escopo_acesso, estado, versao_seguranca, epoca_aparelhos \
           FROM auth_contas WHERE pessoa = ?",
    )
    .bind(&pedido.pessoa)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let papel: String = conta
        .try_get("papel")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let escopo_acesso: String = conta
        .try_get("escopo_acesso")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let conta_estado: String = conta
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let versao_seguranca: i64 = conta
        .try_get("versao_seguranca")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let epoca_aparelhos: i64 = conta
        .try_get("epoca_aparelhos")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if conta_estado != "ativa" {
        return Err(ErroClienteNativo::proibido(
            "conta_suspensa",
            "conta não ativa não pode confirmar pareamento",
        ));
    }
    if pedido.escopo_concedido == EscopoAparelho::Admin
        && (papel != "administrador" || escopo_acesso != "completo")
    {
        return Err(ErroClienteNativo::proibido(
            "escopo_proibido",
            "conta não tem privilégio de administrador com acesso completo",
        ));
    }

    let requer_nivel3 = pedido.escopo_concedido == EscopoAparelho::Admin || exige_nivel3_meta != 0;
    let desafio_n3_vinculado = if requer_nivel3 {
        let dados = DadosVerificacaoNivel3Pareamento {
            pessoa: &pedido.pessoa,
            desafio_pareamento_id: &pedido.desafio_id,
            chave_publica: &chave_publica,
            escopo: pedido.escopo_concedido,
            nome: &nome,
            plataforma,
            agora_s: pedido.agora_s,
        };
        Some(match &fonte {
            FonteNivel3::Crate => {
                verificar_comprovante_nivel3_pareamento_tx(
                    &mut tx,
                    pedido.desafio_nivel3_id.as_deref(),
                    &dados,
                )
                .await?
            }
            FonteNivel3::Central(prova) => {
                verificar_prova_central_nivel3_pareamento_tx(&mut tx, prova.as_ref(), &dados)
                    .await?
            }
        })
    } else {
        None
    };

    let Some(sas_esperado) = sas_bd else {
        return Err(ErroClienteNativo::erro_interno(
            "pareamento_sas_ausente",
            "SAS ausente no registro em aguardando_confirmacao",
        ));
    };

    if !igual_tempo_constante_str(sas_limpo, &sas_esperado) {
        return Err(registrar_divergencia_sas(
            tx,
            pool_eventos,
            &pedido.pessoa,
            &pedido.desafio_id,
            divergencias,
            pedido.agora_s,
        )
        .await);
    }

    // Lê época global de segurança (padrão 1 se auth_instalacao_estado ainda não inicializada)
    let epoca_global: i64 =
        sqlx::query("SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .and_then(|r| r.try_get("epoca_seguranca_global").ok())
            .unwrap_or(1);

    // Consumo atômico de uso único (zero reuso)
    let upd = sqlx::query(
        "UPDATE aparelhos_pareamento_desafios \
            SET estado = 'confirmado', escopo_pendente = ? \
          WHERE desafio_id = ? AND estado = 'aguardando_confirmacao'",
    )
    .bind(pedido.escopo_concedido.como_str())
    .bind(&pedido.desafio_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    if upd.rows_affected() != 1 {
        return Err(ErroClienteNativo::conflito(
            "pareamento_ja_consumido",
            "desafio de pareamento consumido concorrentemente",
        ));
    }

    // Variante central: o desafio Nível 3 é queimado na mesma transação (só depois do SAS certo:
    // divergência de SAS não gasta o desafio no banco).
    if let (Some(n3_id), FonteNivel3::Central(Some(prova))) =
        (desafio_n3_vinculado.as_deref(), &fonte)
    {
        queimar_prova_central_nivel3_tx(&mut tx, n3_id, &pedido.pessoa, &prova.acao_hash_sha256)
            .await?;
    }

    let aparelho_id = format!("ap_{}", gerar_id_hex_128bits()?);
    sqlx::query(
        "INSERT INTO sessoes_dispositivo \
         (aparelho_id, pessoa, nome, plataforma, chave_publica, algoritmo_chave, escopo, \
          versao_seguranca, epoca_aparelhos, epoca_seguranca_global, criado_em, ultimo_uso_em, ultimo_ip) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&aparelho_id)
    .bind(&pedido.pessoa)
    .bind(&nome)
    .bind(plataforma.como_str())
    .bind(&chave_publica)
    .bind(algoritmo.como_str())
    .bind(pedido.escopo_concedido.como_str())
    .bind(versao_seguranca)
    .bind(epoca_aparelhos)
    .bind(epoca_global)
    .bind(pedido.agora_s)
    .bind(pedido.agora_s)
    .bind(&pedido.ultimo_ip)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        if e.to_string().contains("UNIQUE") {
            ErroClienteNativo::conflito(
                "chave_publica_ja_pareada",
                "chave pública já registrada em outro aparelho",
            )
        } else {
            ErroClienteNativo::erro_interno(
                "aparelho_criar_falha",
                format!("falha ao criar sessoes_dispositivo: {e}"),
            )
        }
    })?;

    let tokens = emitir_tokens_iniciais_tx(&mut tx, &aparelho_id, pedido.agora_s).await?;

    sqlx::query(
        "UPDATE aparelhos_pareamento_meta \
            SET confirmado_em = ?, aparelho_criado_id = ?, desafio_n3_confirmacao_id = ? \
          WHERE desafio_id = ?",
    )
    .bind(pedido.agora_s)
    .bind(&aparelho_id)
    .bind(desafio_n3_vinculado.as_deref())
    .bind(&pedido.desafio_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        if e.to_string().contains("UNIQUE") {
            ErroClienteNativo::conflito(
                "nivel3_ja_vinculado",
                "desafio Nível 3 já utilizado em outro pareamento admin",
            )
        } else {
            ErroClienteNativo::erro_interno("sqlite_upd", e.to_string())
        }
    })?;

    tx.commit().await.map_err(|e| {
        ErroClienteNativo::erro_interno(
            "sqlite_commit",
            format!("falha ao confirmar pareamento: {e}"),
        )
    })?;

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "pareamento_confirmado",
            pessoa: &pedido.pessoa,
            aparelho_id: &aparelho_id,
            familia_id: &tokens.familia_id,
            referencia_id: &pedido.desafio_id,
            codigo_resultado: "ok",
            detalhe: &serde_json::json!({
                "plataforma": plataforma.como_str(),
                "escopo": pedido.escopo_concedido.como_str(),
                "algoritmo": algoritmo.como_str()
            }),
            agora_s: pedido.agora_s,
        },
    )
    .await?;

    Ok(AparelhoPareado {
        aparelho_id,
        pessoa: pedido.pessoa,
        nome,
        plataforma,
        algoritmo,
        escopo: pedido.escopo_concedido,
        tokens,
    })
}

/// Recusa explicitamente um desafio de pareamento aberto ou em andamento (`estado = 'recusado'`).
pub async fn recusar_pareamento(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pessoa: &str,
    desafio_id: &str,
    agora_s: i64,
) -> Result<(), ErroClienteNativo> {
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let upd = sqlx::query(
        "UPDATE aparelhos_pareamento_desafios \
            SET estado = 'recusado' \
          WHERE desafio_id = ? AND pessoa = ? \
            AND estado IN ('aberto', 'comprometido', 'aguardando_confirmacao')",
    )
    .bind(desafio_id)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    if upd.rows_affected() != 1 {
        return Err(ErroClienteNativo::conflito(
            "pareamento_nao_recusavel",
            "desafio inexistente ou já encerrado",
        ));
    }

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "pareamento_recusado",
            pessoa,
            aparelho_id: "",
            familia_id: "",
            referencia_id: desafio_id,
            codigo_resultado: "recusado",
            detalhe: &serde_json::json!({}),
            agora_s,
        },
    )
    .await?;
    Ok(())
}
