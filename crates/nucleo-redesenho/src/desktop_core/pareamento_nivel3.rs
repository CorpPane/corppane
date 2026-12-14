#![forbid(unsafe_code)]

//! Pareamento de aparelho por código curto (`commit-then-reveal` 10 símbolos: 4 índice + 6 segredo,
//! SAS 4 dígitos calculado localmente) e protocolo canônico de confirmação Nível 3 servidor-driven
//! com lote `A5` sem atomicidade falsa (`CM-9`, `CM-10`, `CM-27`, `D-15`, `D-19`, `D-21`,
//! `R1-DSK-10`, `M-22`).

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use nucleo_agenda::c6::redacao::detectar_sinais_m73;
use nucleo_subir::c4::{
    SegredoTexto, codificar_base64url_sem_padding, codificar_hex,
    decodificar_base64url_sem_padding, igual_tempo_constante,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::desktop_core::sessao_cliente::{
    AlgoritmoChave, AssinadorChaveAparelho, ClienteHttpDesktop, EscopoAparelho,
    GerenciadorSessaoDesktop, RequisicaoApiDesktop, RequisicaoHttpDesktop,
    assinar_nivel3_para_servidor, assinar_para_servidor, montar_mensagem_nivel3_aparelho,
    validar_rota_api_desktop,
};
use crate::desktop_core::{ErroDesktop, bytes_aleatorios, tem_controle_c0_c1};

// R1-1: domínios do contrato de pareamento do servidor, byte a byte
// (`crates/clientes-nativos/src/pareamento.rs`; rota em `crates/servico/src/m1_aparelhos.rs`).

/// Compromisso da fase `commit` (`calcular_compromisso_hex`).
pub const DOMINIO_COMPROMISSO_PAREAMENTO: &[u8] = b"pareamento-aparelho/commit/v1\0";
/// Mensagem que o servidor assina na fase `commit` (`montar_mensagem_commit_servidor`).
pub const DOMINIO_COMMIT_SERVIDOR: &[u8] = b"pareamento-aparelho/commit-servidor/v1\0";
/// Prova de posse da fase `revelar` (`montar_mensagem_prova_posse`).
pub const DOMINIO_PROVA_POSSE: &[u8] = b"pareamento-aparelho/reveal-posse/v1\0";
/// SAS de 4 dígitos (`derivar_sas_4_digitos`, v2).
pub const DOMINIO_SAS_PAREAMENTO: &[u8] = b"pareamento-aparelho/sas/v2\0";
/// Hash da credencial código curto (`hash_codigo_curto`).
pub const DOMINIO_CODIGO_CURTO: &[u8] = b"pareamento-aparelho/codigo-curto/v1\0";
/// Plataformas que o `revelar` aceita (`PlataformaCliente::como_str`).
pub const PLATAFORMAS_PAREAMENTO: [&str; 6] = [
    "desktop_win",
    "desktop_mac",
    "desktop_linux",
    "ios",
    "android",
    "web_pwa",
];

/// Separador de domínio canônico para o hash individual de cada item de lote Nível 3 (`CM-27`, `A5`).
pub const DOMINIO_HASH_ITEM_LOTE_A5: &[u8] = b"nivel3-item-a5/v1\0";

const ALFABETO_CROCKFORD_B32: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const DOMINIO_HASH_LOTE_A5: &[u8] = b"nivel3-lote-a5/v1\0";
const TTL_MAX_DESAFIO_NIVEL3_S: i64 = 120;
/// Método do `/confirmar` que o desktop usa (`CorpoConfirmar.metodo`, `c3_pessoas.rs`).
pub const METODO_NIVEL3_APARELHO: &str = "aparelho";

/// Código curto de 10 símbolos Crockford Base32 (`4` índice público + `6` segredo, `CM-9.3`).
#[derive(Clone)]
pub struct CodigoCurtoPareamento {
    pub indice_publico: String,
    pub segredo: SegredoTexto,
    pub completo_canonico: SegredoTexto,
}

impl fmt::Debug for CodigoCurtoPareamento {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodigoCurtoPareamento")
            .field("indice_publico", &self.indice_publico)
            .field("segredo", &"[REDACTED]")
            .finish()
    }
}

impl CodigoCurtoPareamento {
    /// Analisa e valida estritamente o código curto de 10 símbolos Crockford Base32
    /// (aceitando espaços ou hifens opcionais de formatação, ex.: `"ABCD-EFGHJK"`).
    pub fn parsear(bruto: &str) -> Result<Self, ErroDesktop> {
        let mut limpo = String::with_capacity(10);
        for c in bruto.chars() {
            if c == '-' || c.is_ascii_whitespace() {
                continue;
            }
            if !c.is_ascii() {
                return Err(ErroDesktop::entrada_invalida(
                    "pareamento.codigo_curto_invalido",
                    "Código curto deve usar exclusivamente 10 símbolos Crockford Base32.",
                )
                .com_regra("CM-9.3"));
            }
            let up = c.to_ascii_uppercase() as u8;
            if !ALFABETO_CROCKFORD_B32.contains(&up) {
                return Err(ErroDesktop::entrada_invalida(
                    "pareamento.codigo_curto_simbolo_invalido",
                    format!(
                        "Símbolo '{}' fora do alfabeto Crockford Base32 (sem I, L, O, U).",
                        c
                    ),
                )
                .com_regra("CM-9.3"));
            }
            limpo.push(up as char);
        }

        if limpo.len() != 10 {
            return Err(ErroDesktop::entrada_invalida(
                "pareamento.codigo_curto_tamanho",
                format!(
                    "Código curto exige exatamente 10 símbolos (4 índice + 6 segredo); recebidos: {}.",
                    limpo.len()
                ),
            )
            .com_regra("CM-9.3"));
        }

        let indice_publico = limpo[..4].to_string();
        let segredo = SegredoTexto::novo(limpo[4..].to_string());
        let completo_canonico = SegredoTexto::novo(limpo);

        Ok(Self {
            indice_publico,
            segredo,
            completo_canonico,
        })
    }
}

/// Campo canônico do servidor (`anexar_campo_canonico`): comprimento em u32 big-endian + bytes.
fn anexar_campo_canonico(buf: &mut Vec<u8>, dados: &[u8]) {
    let tam = u32::try_from(dados.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&tam.to_be_bytes());
    buf.extend_from_slice(dados);
}

fn sha256_hex_minusculo(dados: &[u8]) -> String {
    codificar_hex(&Sha256::digest(dados))
}

/// Compromisso da fase `commit` (`CM-10.2`), igual ao `calcular_compromisso_hex` do servidor:
/// `SHA-256("pareamento-aparelho/commit/v1\0" || campo(chave_publica) || campo(nonce))` em 64 hex
/// minúsculos. A chave entra em bytes (o servidor decodifica o Base64URL que recebe no `revelar`).
pub fn calcular_compromisso_pareamento(chave_publica: &[u8], nonce_256bits: &[u8; 32]) -> String {
    let mut buf =
        Vec::with_capacity(DOMINIO_COMPROMISSO_PAREAMENTO.len() + 8 + chave_publica.len() + 32);
    buf.extend_from_slice(DOMINIO_COMPROMISSO_PAREAMENTO);
    anexar_campo_canonico(&mut buf, chave_publica);
    anexar_campo_canonico(&mut buf, nonce_256bits);
    sha256_hex_minusculo(&buf)
}

/// Mensagem que o servidor assina na fase `commit` (`montar_mensagem_commit_servidor`):
/// domínio, `desafio_id`, `compromisso_hash`, `nonce_servidor_hex` e `expira_em` (i64 big-endian
/// de 8 bytes, também com o comprimento na frente).
pub fn montar_mensagem_commit_servidor(
    desafio_id: &str,
    compromisso_hash: &str,
    nonce_servidor_hex: &str,
    expira_em: i64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(DOMINIO_COMMIT_SERVIDOR);
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, compromisso_hash.as_bytes());
    anexar_campo_canonico(&mut buf, nonce_servidor_hex.as_bytes());
    anexar_campo_canonico(&mut buf, &expira_em.to_be_bytes());
    buf
}

/// R1-1: mensagem da prova de posse que o servidor confere no `revelar`
/// (`montar_mensagem_prova_posse`): domínio e os sete campos, nesta ordem.
pub fn montar_mensagem_prova_posse(
    desafio_id: &str,
    compromisso_hash: &str,
    nonce_servidor_hex: &str,
    nonce_cliente_hex: &str,
    algoritmo: AlgoritmoChave,
    plataforma: &str,
    nome_aparelho: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(320);
    buf.extend_from_slice(DOMINIO_PROVA_POSSE);
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, compromisso_hash.as_bytes());
    anexar_campo_canonico(&mut buf, nonce_servidor_hex.as_bytes());
    anexar_campo_canonico(&mut buf, nonce_cliente_hex.as_bytes());
    anexar_campo_canonico(&mut buf, algoritmo.as_str().as_bytes());
    anexar_campo_canonico(&mut buf, plataforma.as_bytes());
    anexar_campo_canonico(&mut buf, nome_aparelho.as_bytes());
    buf
}

/// Hash da credencial código curto presa ao `desafio_id` (`hash_codigo_curto` do servidor), que
/// entra no SAS. `codigo_normalizado` é o código de 10 símbolos em maiúsculas, sem hífen.
pub fn calcular_hash_codigo_curto(desafio_id: &str, codigo_normalizado: &str) -> String {
    let mut buf = Vec::with_capacity(64 + desafio_id.len());
    buf.extend_from_slice(DOMINIO_CODIGO_CURTO);
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, codigo_normalizado.as_bytes());
    sha256_hex_minusculo(&buf)
}

/// Transcript do SAS de 4 dígitos (`ParametrosSasPareamento` do servidor, `CM-10.3`).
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

/// SAS de 4 dígitos igual ao `derivar_sas_4_digitos` (v2) do servidor: os 4 primeiros bytes do
/// SHA-256 do transcript, big-endian, módulo 10.000. A pessoa compara este número com o do portal.
pub fn derivar_sas_4_digitos(p: &ParametrosSasPareamento<'_>) -> String {
    let mut buf = Vec::with_capacity(448);
    buf.extend_from_slice(DOMINIO_SAS_PAREAMENTO);
    for campo in [
        p.desafio_id,
        p.compromisso_hash,
        p.chave_publica_aparelho_b64url,
        p.chave_publica_servidor_b64url,
        p.credencial_hash,
        p.nonce_cliente_hex,
        p.nonce_servidor_hex,
    ] {
        anexar_campo_canonico(&mut buf, campo.as_bytes());
    }
    let d = Sha256::digest(&buf);
    let valor = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 10_000;
    format!("{valor:04}")
}

fn eh_hex64_minusculo(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Entrada do fluxo de pareamento por código curto 10 símbolos (`CM-9.3`, `CM-10.2-3`).
#[derive(Clone)]
pub struct PedidoPareamentoCodigoCurto {
    pub host_base: String,
    pub codigo_curto: String,
    /// Chave pública Ed25519 do servidor recebida fora de banda (pinada contra a do `commit`).
    pub chave_servidor: Vec<u8>,
    /// 1 a 80 caracteres sem controles (regra do servidor; vai sem espaços nas pontas).
    pub nome_aparelho: String,
    /// Uma de [`PLATAFORMAS_PAREAMENTO`].
    pub plataforma: String,
    /// Sugestão local: não vai no fio (o servidor não aceita no `revelar`); o escopo é concedido
    /// por quem confirma o SAS na tela confiável.
    pub escopo_solicitado: EscopoAparelho,
}

impl fmt::Debug for PedidoPareamentoCodigoCurto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PedidoPareamentoCodigoCurto")
            .field("host_base", &self.host_base)
            .field("codigo_curto", &"[REDACTED]")
            .field("nome_aparelho", &self.nome_aparelho)
            .field("plataforma", &self.plataforma)
            .field("escopo_solicitado", &self.escopo_solicitado)
            .finish()
    }
}

/// Resultado do protocolo `commit-then-reveal`. `sas_local` é derivado do transcript autenticado
/// (v2, como o servidor): só existe depois de um `commit` com assinatura válida (`CM-10.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoPareamentoResgate {
    pub indice_publico: String,
    pub compromisso_hex: String,
    pub sas_local: Option<String>,
    pub desafio_id: Option<String>,
    pub aceito: bool,
    pub status_http: u16,
    pub estado_servidor: String,
}

/// Porta injetável de verificação criptográfica da assinatura do servidor sobre o desafio da
/// fase de compromisso (`CM-10.2`), usando o material `chave_servidor` entregue fora de banda.
pub trait VerificadorAssinaturaServidor: Send + Sync {
    fn verificar_assinatura_servidor(
        &self,
        chave_servidor: &[u8],
        mensagem: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroDesktop>;
}

/// B2: verificador real da assinatura Ed25519 do servidor (`AssinadorServidorEd25519` em
/// `clientes-nativos/src/verificadores.rs` assina a mensagem canônica direto, sem pré-hash).
/// Mesma regra do servidor: chave de 32 bytes que seja ponto válido, assinatura de 64 bytes e
/// `verify_strict` (recusa chave fraca e `s` não canônico). Chave ou assinatura fora do formato
/// dão `Ok(false)`, e o pareamento recusa com `pareamento.assinatura_servidor_recusada`.
#[derive(Debug, Default, Clone, Copy)]
pub struct VerificadorEd25519Servidor;

impl VerificadorAssinaturaServidor for VerificadorEd25519Servidor {
    fn verificar_assinatura_servidor(
        &self,
        chave_servidor: &[u8],
        mensagem: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroDesktop> {
        let Ok(chave) = <[u8; 32]>::try_from(chave_servidor) else {
            return Ok(false);
        };
        let Ok(assinatura) = <[u8; 64]>::try_from(assinatura) else {
            return Ok(false);
        };
        let Ok(chave) = ed25519_dalek::VerifyingKey::from_bytes(&chave) else {
            return Ok(false);
        };
        Ok(chave
            .verify_strict(mensagem, &ed25519_dalek::Signature::from_bytes(&assinatura))
            .is_ok())
    }
}

/// Resposta da fase `commit` (`RespostaCommitPareamento` do servidor; campos a mais são ignorados).
#[derive(Debug, Deserialize)]
struct RespostaFaseCommit {
    desafio_id: String,
    nonce_servidor_hex: String,
    chave_servidor_pub_b64url: String,
    assinatura_servidor_b64url: String,
    expira_em: i64,
}

fn erro_commit(codigo: &str, mensagem: &str) -> ErroDesktop {
    ErroDesktop::nao_autenticado(codigo.to_owned(), mensagem.to_owned()).com_regra("CM-10.2")
}

/// Executa o pareamento em duas fases (*commit-then-reveal*) sob `POST /api/v1/aparelhos/parear/resgatar`
/// no contrato do servidor (`CorpoResgatar` em `m1_aparelhos.rs`, `deny_unknown_fields`;
/// `CM-9.3`, `CM-10.2`, `CM-10.3`, `D-21`):
/// 1. Valida código curto, nome e plataforma; gera `nonce` de 256 bits CSPRNG.
/// 2. `commit`: `{fase:"commit", codigo_curto, compromisso}`.
/// 3. **Verificação obrigatória `CM-10.2`** antes de revelar chave e nonce: a chave do servidor
///    na resposta tem de ser a recebida fora de banda, e a assinatura tem de valer sobre
///    [`montar_mensagem_commit_servidor`] com o **nosso** compromisso.
/// 4. Deriva o SAS v2 do transcript.
/// 5. `revelar`: `{fase:"revelar", desafio_id, chave_publica, nonce_cliente (hex), algoritmo,
///    plataforma, nome, prova_posse}`, com a prova de posse sobre [`montar_mensagem_prova_posse`]
///    (R1-1) e `s` baixo em P-256 (R2-1).
pub async fn executar_pareamento_commit_reveal<C, A, V>(
    cliente: &C,
    assinador: &A,
    verificador_servidor: &V,
    pedido: PedidoPareamentoCodigoCurto,
) -> Result<ResultadoPareamentoResgate, ErroDesktop>
where
    C: ClienteHttpDesktop + ?Sized,
    A: AssinadorChaveAparelho + ?Sized,
    V: VerificadorAssinaturaServidor + ?Sized,
{
    let codigo = CodigoCurtoPareamento::parsear(&pedido.codigo_curto)?;
    let nome = pedido.nome_aparelho.trim();
    if pedido.host_base.trim().is_empty()
        || nome.is_empty()
        || nome.chars().count() > 80
        || tem_controle_c0_c1(nome)
        || pedido.chave_servidor.is_empty()
    {
        return Err(ErroDesktop::entrada_invalida(
            "pareamento.parametros_invalidos",
            "host_base, chave_servidor e nome_aparelho (1 a 80 caracteres, sem controles) são obrigatórios no pareamento.",
        )
        .com_regra("CM-10"));
    }
    if !PLATAFORMAS_PAREAMENTO.contains(&pedido.plataforma.as_str()) {
        return Err(ErroDesktop::entrada_invalida(
            "pareamento.plataforma_invalida",
            "Plataforma fora da lista que o servidor aceita no pareamento.",
        )
        .com_regra("CM-10"));
    }

    let chave_pub = assinador.chave_publica_bytes();
    if !(32..=128).contains(&chave_pub.len()) {
        return Err(ErroDesktop::erro_interno(
            "pareamento.chave_publica_tamanho",
            "Chave pública do aparelho fora da faixa que o servidor aceita (32 a 128 bytes).",
        )
        .com_regra("CM-10.2"));
    }

    let nonce_vec = bytes_aleatorios(32)?;
    let nonce_32: [u8; 32] = nonce_vec.try_into().map_err(|_| {
        ErroDesktop::erro_interno(
            "pareamento.nonce_invalido",
            "Tamanho inesperado de nonce CSPRNG.",
        )
    })?;
    let nonce_cliente_hex = codificar_hex(&nonce_32);
    let chave_pub_b64 = codificar_base64url_sem_padding(&chave_pub);
    let compromisso_hex = calcular_compromisso_pareamento(&chave_pub, &nonce_32);

    let rota = "/api/v1/aparelhos/parear/resgatar";
    let url_completa = format!("https://{}{rota}", pedido.host_base);

    // Fase 1: commit (só o código e o compromisso: chave e nonce ficam guardados)
    let corpo_commit = serde_json::to_vec(&json!({
        "fase": "commit",
        "codigo_curto": codigo.completo_canonico.expor(),
        "compromisso": compromisso_hex,
    }))
    .map_err(|e| {
        ErroDesktop::erro_interno(
            "pareamento.commit_json",
            format!("Falha ao serializar commit: {e}"),
        )
    })?;

    let mut cab1 = BTreeMap::new();
    cab1.insert("Content-Type".to_string(), "application/json".to_string());

    let resp1 = cliente
        .enviar(RequisicaoHttpDesktop {
            metodo: "POST".to_string(),
            url_completa: url_completa.clone(),
            rota: rota.to_string(),
            cabecalhos: cab1,
            corpo: Some(corpo_commit),
        })
        .await?;

    if resp1.status != 200 {
        return Ok(ResultadoPareamentoResgate {
            indice_publico: codigo.indice_publico,
            compromisso_hex,
            sas_local: None,
            desafio_id: None,
            aceito: false,
            status_http: resp1.status,
            estado_servidor: "recusado_no_commit".to_string(),
        });
    }

    let fase1: RespostaFaseCommit = serde_json::from_slice(&resp1.corpo).map_err(|e| {
        erro_commit(
            "pareamento.commit_resposta_invalida",
            &format!("Resposta da fase commit sem desafio ou assinatura do servidor: {e}"),
        )
    })?;

    if fase1.desafio_id.trim().is_empty()
        || fase1.desafio_id.len() > 128
        || tem_controle_c0_c1(&fase1.desafio_id)
        || !eh_hex64_minusculo(&fase1.nonce_servidor_hex)
    {
        return Err(erro_commit(
            "pareamento.desafio_servidor_invalido",
            "Desafio ou nonce do servidor na fase commit vazio ou malformado.",
        ));
    }

    // Pino: a chave que o servidor diz usar tem de ser a recebida fora de banda.
    let chave_servidor_b64 = codificar_base64url_sem_padding(&pedido.chave_servidor);
    if !igual_tempo_constante(
        fase1.chave_servidor_pub_b64url.trim().as_bytes(),
        chave_servidor_b64.as_bytes(),
    ) {
        return Err(erro_commit(
            "pareamento.chave_servidor_divergente",
            "A chave do servidor na fase commit não é a recebida fora de banda; possível MITM, revelação abortada.",
        ));
    }

    let assinatura_servidor_bytes = decodificar_base64url_sem_padding(
        &fase1.assinatura_servidor_b64url,
    )
    .filter(|b| !b.is_empty())
    .ok_or_else(|| {
        erro_commit(
            "pareamento.assinatura_servidor_invalida",
            "Assinatura do servidor na fase commit ausente ou malformada; revelação abortada.",
        )
    })?;

    let mensagem_commit = montar_mensagem_commit_servidor(
        &fase1.desafio_id,
        &compromisso_hex,
        &fase1.nonce_servidor_hex,
        fase1.expira_em,
    );
    let assinatura_valida = verificador_servidor.verificar_assinatura_servidor(
        &pedido.chave_servidor,
        &mensagem_commit,
        &assinatura_servidor_bytes,
    )?;
    if !assinatura_valida {
        return Err(erro_commit(
            "pareamento.assinatura_servidor_recusada",
            "Assinatura do servidor na fase commit não corresponde à chave_servidor; possível MITM, revelação abortada.",
        ));
    }

    let credencial_hash =
        calcular_hash_codigo_curto(&fase1.desafio_id, codigo.completo_canonico.expor());
    let sas_local = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &fase1.desafio_id,
        compromisso_hash: &compromisso_hex,
        chave_publica_aparelho_b64url: &chave_pub_b64,
        chave_publica_servidor_b64url: &chave_servidor_b64,
        credencial_hash: &credencial_hash,
        nonce_cliente_hex: &nonce_cliente_hex,
        nonce_servidor_hex: &fase1.nonce_servidor_hex,
    });

    // Fase 2: revelar, com a prova de posse sobre a mensagem canônica do servidor (R1-1) e
    // `s` baixo em P-256 (R2-1).
    let algoritmo = assinador.algoritmo();
    let mensagem_posse = montar_mensagem_prova_posse(
        &fase1.desafio_id,
        &compromisso_hex,
        &fase1.nonce_servidor_hex,
        &nonce_cliente_hex,
        algoritmo,
        &pedido.plataforma,
        nome,
    );
    let prova_posse_bytes = assinar_para_servidor(assinador, &mensagem_posse)?;
    let prova_posse_b64 = codificar_base64url_sem_padding(&prova_posse_bytes);

    let corpo_reveal = serde_json::to_vec(&json!({
        "fase": "revelar",
        "desafio_id": fase1.desafio_id,
        "chave_publica": chave_pub_b64,
        "nonce_cliente": nonce_cliente_hex,
        "algoritmo": algoritmo.as_str(),
        "plataforma": pedido.plataforma,
        "nome": nome,
        "prova_posse": prova_posse_b64,
    }))
    .map_err(|e| {
        ErroDesktop::erro_interno(
            "pareamento.reveal_json",
            format!("Falha ao serializar reveal: {e}"),
        )
    })?;

    let mut cab2 = BTreeMap::new();
    cab2.insert("Content-Type".to_string(), "application/json".to_string());

    let resp2 = cliente
        .enviar(RequisicaoHttpDesktop {
            metodo: "POST".to_string(),
            url_completa,
            rota: rota.to_string(),
            cabecalhos: cab2,
            corpo: Some(corpo_reveal),
        })
        .await?;

    let aceito = resp2.status == 200;
    let estado_servidor = serde_json::from_slice::<Value>(&resp2.corpo)
        .ok()
        .and_then(|v| v.get("estado").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| {
            if aceito {
                "aguardando_confirmacao".to_string()
            } else {
                "recusado_no_reveal".to_string()
            }
        });

    Ok(ResultadoPareamentoResgate {
        indice_publico: codigo.indice_publico,
        compromisso_hex,
        // N1: `revelar` recusado não deixa SAS para comparar (o servidor não gravou o
        // transcript como aguardando confirmação).
        sas_local: aceito.then_some(sas_local),
        desafio_id: Some(fase1.desafio_id),
        aceito,
        status_http: resp2.status,
        estado_servidor,
    })
}

// ── Confirmação Nível 3 servidor-driven + Lote A5 (`CM-27`, `D-15`, `R1-DSK-10`, `M-22`) ───

/// Único payload aceito pela ponte `auth.confirmarNivel3({ desafio_id })` vindo do JavaScript.
/// `#[serde(deny_unknown_fields)]` garante em tempo de deserialização que **nenhum texto,
/// título ou resumo vindo do JS** é aceito para compor o prompt Windows Hello (`R1-DSK-10`, `M-22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoConfirmacaoNivel3Js {
    pub desafio_id: String,
}

/// Item individual de um lote Nível 3 (`A5`, `CM-27`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemLoteNivel3 {
    pub item_id: String,
    pub resumo_item: String,
    pub hash_sha256: String,
    pub rota_execucao: String,
    pub idempotency_key: String,
    pub corpo_json: Value,
}

/// Resumo canônico devolvido exclusivamente pelo servidor em
/// `GET /api/v1/auth/nivel3/desafios/{desafio_id}` (`CM-27`, `D-15`, `D-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
///
/// R2-2: os nomes são os do `ler_desafio` do servidor (`crates/servico/src/c3_pessoas.rs`):
/// `resumo_canonico`, `acao_hash_sha256`, `expira_em` (Unix s), `metodos_aceitos` e `acao_codigo`
/// (que pode vir `null`). `criado_em_s` e `itens_lote` são opcionais (o servidor de hoje não manda).
pub struct ResumoDesafioNivel3Servidor {
    pub desafio_id: String,
    #[serde(default)]
    pub acao_codigo: Option<String>,
    pub resumo_canonico: String,
    pub acao_hash_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criado_em_s: Option<i64>,
    #[serde(rename = "expira_em", alias = "expira_em_s")]
    pub expira_em_s: i64,
    /// Ausente, `null` ou sem `"aparelho"`: o desktop não abre o prompt (R1-1 das cascas).
    #[serde(default)]
    pub metodos_aceitos: Option<Vec<String>>,
    #[serde(default)]
    pub itens_lote: Vec<ItemLoteNivel3>,
}

impl ResumoDesafioNivel3Servidor {
    /// `true` só se o servidor anunciou `"aparelho"` em `metodos_aceitos` (flag
    /// `nivel3_por_aparelho`); qualquer outra coisa fecha com falha.
    pub fn aceita_aparelho(&self) -> bool {
        self.metodos_aceitos
            .as_ref()
            .is_some_and(|m| m.iter().any(|x| x == METODO_NIVEL3_APARELHO))
    }
}

/// Testemunho opaco e não forjável da confirmação biométrica/TPM concluída em
/// `POST /api/v1/auth/nivel3/desafios/{desafio_id}/confirmar` (`CM-27`, `D-15`, `R1-DSK-10`).
///
/// Todos os campos são privados e o tipo não implementa `Deserialize`: somente [`confirmar_nivel3`]
/// pode construir uma instância após obter o resumo canônico do servidor e concluir a assinatura
/// com presença do usuário.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfirmacaoNivel3Concluida {
    desafio_id: String,
    acao_hash_sha256: String,
    prompt_exibido_servidor: String,
    sinais_m73_resumo: Vec<String>,
    confirmado: bool,
    itens_lote: Vec<ItemLoteNivel3>,
}

impl ConfirmacaoNivel3Concluida {
    pub fn desafio_id(&self) -> &str {
        &self.desafio_id
    }

    pub fn acao_hash_sha256(&self) -> &str {
        &self.acao_hash_sha256
    }

    pub fn prompt_exibido_servidor(&self) -> &str {
        &self.prompt_exibido_servidor
    }

    pub fn sinais_m73_resumo(&self) -> &[String] {
        &self.sinais_m73_resumo
    }

    pub fn confirmado(&self) -> bool {
        self.confirmado
    }

    pub fn itens_lote(&self) -> &[ItemLoteNivel3] {
        &self.itens_lote
    }
}

fn eh_desafio_id_valido(id: &str) -> bool {
    let b = id.as_bytes();
    (16..=128).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'-' | b'_'))
}

fn eh_sha256_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn escrever_json_canonico(valor: &Value, out: &mut String) {
    match valor {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            if let Ok(esc) = serde_json::to_string(s) {
                out.push_str(&esc);
            }
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, el) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                escrever_json_canonico(el, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let ordenado: BTreeMap<&str, &Value> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push('{');
            for (i, (k, v)) in ordenado.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Ok(esc) = serde_json::to_string(k) {
                    out.push_str(&esc);
                }
                out.push(':');
                escrever_json_canonico(v, out);
            }
            out.push('}');
        }
    }
}

/// Calcula o hash SHA-256 canônico de um item individual de lote Nível 3 amarrando estritamente
/// `rota_execucao` e `corpo_json` canônico (`CM-27`, `A5`).
pub fn calcular_hash_item_lote_canonico(rota_execucao: &str, corpo_json: &Value) -> String {
    let mut corpo_canonico = String::new();
    escrever_json_canonico(corpo_json, &mut corpo_canonico);
    let mut h = Sha256::new();
    h.update(DOMINIO_HASH_ITEM_LOTE_A5);
    let rota_len = u32::try_from(rota_execucao.len()).unwrap_or(u32::MAX);
    h.update(rota_len.to_be_bytes());
    h.update(rota_execucao.as_bytes());
    h.update(b"\0");
    h.update(corpo_canonico.as_bytes());
    codificar_hex(&h.finalize())
}

/// Calcula o hash canônico sobre o vetor ordenado de hashes dos itens de um lote Nível 3 (`CM-27`, `A5`).
pub fn calcular_hash_lote_ordenado(itens: &[ItemLoteNivel3]) -> String {
    let mut h = Sha256::new();
    h.update(DOMINIO_HASH_LOTE_A5);
    for (idx, item) in itens.iter().enumerate() {
        if idx > 0 {
            h.update(b"\n");
        }
        h.update(item.item_id.as_bytes());
        h.update(b":");
        h.update(item.hash_sha256.as_bytes());
    }
    codificar_hex(&h.finalize())
}

fn validar_integridade_lote_nivel3(
    itens: &[ItemLoteNivel3],
    acao_hash_esperado: &str,
) -> Result<(), ErroDesktop> {
    let mut chaves_vistas = HashSet::with_capacity(itens.len());
    for item in itens {
        if !eh_sha256_hex_64(&item.hash_sha256) {
            return Err(ErroDesktop::proibido(
                "nivel3.lote_hash_item_invalido",
                "Item do lote Nível 3 possui hash SHA-256 inválido.",
            )
            .com_regra("CM-27/A5"));
        }
        if item.idempotency_key.trim().is_empty() || tem_controle_c0_c1(&item.idempotency_key) {
            return Err(ErroDesktop::entrada_invalida(
                "nivel3.lote_idempotency_key_invalida",
                "Cada item do lote Nível 3 deve possuir Idempotency-Key própria válida.",
            )
            .com_regra("CM-27/A5"));
        }
        if !chaves_vistas.insert(item.idempotency_key.as_str()) {
            return Err(ErroDesktop::conflito(
                "nivel3.lote_idempotency_key_duplicada",
                "Itens do lote Nível 3 não podem compartilhar a mesma Idempotency-Key.",
            )
            .com_regra("CM-27/A5"));
        }
        validar_rota_api_desktop(&item.rota_execucao)?;

        let hash_item_recalculado =
            calcular_hash_item_lote_canonico(&item.rota_execucao, &item.corpo_json);
        if !igual_tempo_constante(
            hash_item_recalculado.as_bytes(),
            item.hash_sha256.as_bytes(),
        ) {
            return Err(ErroDesktop::proibido(
                "nivel3.lote_hash_item_divergente",
                "Hash do item do lote diverge da rota e do corpo canônicos.",
            )
            .com_regra("CM-27/A5"));
        }
    }

    let hash_lote_recalculado = calcular_hash_lote_ordenado(itens);
    if !igual_tempo_constante(
        hash_lote_recalculado.as_bytes(),
        acao_hash_esperado.as_bytes(),
    ) {
        return Err(ErroDesktop::proibido(
            "nivel3.hash_lote_divergente",
            "Hash agregado do lote diverge do vetor ordenado de hashes dos itens.",
        )
        .com_regra("CM-27/A5"));
    }

    Ok(())
}

/// B1: até quando o desktop ainda confirma um desafio Nível 3 (Unix s).
///
/// - Desafio já vencido pelo relógio daqui (`expira_em <= agora`, a mesma borda do servidor em
///   `c3_pessoas.rs`): `nivel3.desafio_expirado`.
/// - Com `criado_em_s` do servidor, o TTL é conhecido: acima de 120 s recusa
///   (`nivel3.ttl_acima_120s`); senão também vale `min(expira_em, agora + 120)` (B-2:
///   servidor adiantado não estica o prompt além de 120 s contados daqui).
/// - Sem `criado_em_s` (o servidor de hoje não manda), **não recusa**: o prazo efetivo é
///   `min(expira_em, agora + 120)`. O servidor cria o desafio com 120 s exatos
///   (`TTL_DESAFIO_S`, `c3_pessoas.rs`), então um relógio do desktop atrasado veria mais de
///   120 s restantes e antes recusava todo desafio; agora confirma, e nunca depois de 120 s
///   contados daqui (regra "TTL ≤ prazo do JS").
pub fn prazo_efetivo_nivel3(
    expira_em_s: i64,
    criado_em_s: Option<i64>,
    agora_s: i64,
) -> Result<i64, ErroDesktop> {
    if expira_em_s <= agora_s {
        return Err(
            ErroDesktop::proibido("nivel3.desafio_expirado", "Desafio Nível 3 expirado.")
                .com_regra("CM-27/M-22"),
        );
    }
    match criado_em_s {
        Some(criado) if expira_em_s.saturating_sub(criado) > TTL_MAX_DESAFIO_NIVEL3_S => {
            Err(ErroDesktop::proibido(
                "nivel3.ttl_acima_120s",
                "Desafio Nível 3 excede o teto normativo de 120 segundos.",
            )
            .com_regra("CM-27"))
        }
        Some(_) | None => Ok(expira_em_s.min(agora_s.saturating_add(TTL_MAX_DESAFIO_NIVEL3_S))),
    }
}

/// Código de erro do servidor (`{"erro":{"codigo":"auth.x"}}`) sem o prefixo `auth.`, só se for
/// `[a-z0-9_]{1,64}`; senão `padrao`. Mesma regra do `motivoServidor` do Android e do iOS.
pub fn motivo_servidor_nivel3(corpo: &[u8], padrao: &str) -> String {
    let codigo = serde_json::from_slice::<Value>(corpo)
        .ok()
        .and_then(|v| {
            v.get("erro")
                .and_then(|e| e.get("codigo"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let limpo = codigo.strip_prefix("auth.").unwrap_or(&codigo);
    let valido = !limpo.is_empty()
        && limpo.len() <= 64
        && limpo
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if valido {
        limpo.to_owned()
    } else {
        padrao.to_owned()
    }
}

/// Executa o protocolo completo de confirmação Nível 3 na camada Rust (`CM-27`, `D-15`, `D-19`,
/// `R1-DSK-10`, `M-22`):
/// 1. Recebe **apenas `desafio_id`** do JS (`PedidoConfirmacaoNivel3Js`).
/// 2. Exige aparelho em escopo `Admin` (recusando `Operacao`/`Leitura` com `403`).
/// 3. Busca o resumo canônico diretamente em `GET /api/v1/auth/nivel3/desafios/{desafio_id}`.
/// 4. Valida `TTL <= 120 s`, vigência, `acao_hash_sha256` e (quando lote) recomputa o hash do
///    vetor ordenado de hashes dos itens.
/// 5. Monta o prompt Windows Hello/biometria exclusivamente a partir do resumo do servidor,
///    solicita assinatura com presença do usuário e confirma em
///    `POST /api/v1/auth/nivel3/desafios/{desafio_id}/confirmar`.
pub async fn confirmar_nivel3(
    sessao: &GerenciadorSessaoDesktop,
    pedido: PedidoConfirmacaoNivel3Js,
) -> Result<ConfirmacaoNivel3Concluida, ErroDesktop> {
    if !eh_desafio_id_valido(&pedido.desafio_id) {
        return Err(ErroDesktop::entrada_invalida(
            "nivel3.desafio_id_invalido",
            "desafio_id inválido para confirmação Nível 3.",
        )
        .com_regra("CM-27/R1-DSK-10"));
    }

    let escopo = sessao.escopo_atual().await.ok_or_else(|| {
        ErroDesktop::nao_autenticado(
            "nivel3.nao_autenticado",
            "Aparelho não autenticado para confirmação Nível 3.",
        )
        .com_regra("CM-27")
    })?;

    if !escopo.permite_nivel3() {
        return Err(ErroDesktop::proibido(
            "nivel3.escopo_admin_obrigatorio",
            format!(
                "Ações Nível 3 exigem aparelho em escopo 'admin' (escopo atual: '{}').",
                escopo.as_str()
            ),
        )
        .com_regra("CM-13/CM-27/D-15"));
    }

    let rota_get = format!("/api/v1/auth/nivel3/desafios/{}", pedido.desafio_id);
    let resp_get = sessao
        .chamar_api(RequisicaoApiDesktop::get(rota_get))
        .await?;
    if resp_get.status != 200 {
        return Err(ErroDesktop::nova(
            resp_get.status,
            "nivel3.busca_desafio_recusada",
            format!(
                "Servidor recusou busca do desafio Nível 3 (HTTP {}).",
                resp_get.status
            ),
            Some("CM-27"),
        ));
    }

    let resumo: ResumoDesafioNivel3Servidor =
        serde_json::from_slice(&resp_get.corpo).map_err(|e| {
            ErroDesktop::erro_interno(
                "nivel3.resumo_servidor_invalido",
                format!("Resumo Nível 3 do servidor malformado: {e}"),
            )
            .com_regra("CM-27")
        })?;

    if resumo.desafio_id != pedido.desafio_id {
        return Err(ErroDesktop::proibido(
            "nivel3.desafio_id_divergente",
            "desafio_id devolvido pelo servidor diverge do solicitado.",
        )
        .com_regra("CM-27/M-22"));
    }

    // B1: método e atestação vêm antes do prazo (não dependem do relógio daqui).
    // R2-2 (R1-1 das cascas): sem "aparelho" em `metodos_aceitos` não abre o prompt nem
    // usa a chave; a tela segue para a Passkey com o mesmo `desafio_id`.
    if !resumo.aceita_aparelho() {
        return Err(ErroDesktop::proibido(
            "nivel3.metodo_aparelho_desligado",
            "O servidor não aceita confirmação Nível 3 pelo aparelho; use a Passkey.",
        )
        .com_regra("CM-27"));
    }

    // R1-3: o `/confirmar` com `aparelho` exige atestação (`carregar_atestacao_valida` em
    // `c3_pessoas.rs`). Sem ela o servidor responderia `403 auth.atestacao_ausente`: o desktop
    // não abre o Windows Hello para isso e devolve o mesmo motivo antes do prompt.
    if !sessao.assinador().tem_atestacao_aparelho() {
        return Err(ErroDesktop::proibido(
            "nivel3.atestacao_ausente",
            "Este aparelho não tem atestação da chave; confirme o Nível 3 com a Passkey.",
        )
        .com_regra("CM-27"));
    }

    // B1: prazo efetivo em vez de recusa por relógio (ver `prazo_efetivo_nivel3`).
    let agora_s = sessao.relogio().agora_unix_s();
    let prazo_efetivo_s = prazo_efetivo_nivel3(resumo.expira_em_s, resumo.criado_em_s, agora_s)?;

    if !eh_sha256_hex_64(&resumo.acao_hash_sha256) {
        return Err(ErroDesktop::proibido(
            "nivel3.hash_invalido",
            "acao_hash_sha256 do desafio Nível 3 inválido.",
        )
        .com_regra("CM-27"));
    }

    if !resumo.itens_lote.is_empty() {
        validar_integridade_lote_nivel3(&resumo.itens_lote, &resumo.acao_hash_sha256)?;
    }

    let sinais_m73: Vec<String> = detectar_sinais_m73(&resumo.resumo_canonico)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut prompt = match resumo.acao_codigo.as_deref() {
        Some(acao) if !acao.trim().is_empty() => format!(
            "Confirmar ação Nível 3 [{}]: {}",
            acao, resumo.resumo_canonico
        ),
        _ => format!("Confirmar ação Nível 3: {}", resumo.resumo_canonico),
    };
    if !resumo.itens_lote.is_empty() {
        prompt.push_str(&format!(" ({} itens no lote)", resumo.itens_lote.len()));
    }
    if !sinais_m73.is_empty() {
        prompt.push_str(&format!(" [ALERTA M-73: {}]", sinais_m73.join(",")));
    }

    // R2-2: assina a mensagem canônica do servidor (`verificadores.rs`), não o texto do
    // prompt; R2-1: `s` baixo em P-256. O prompt só mostra o resumo do servidor.
    let mensagem = montar_mensagem_nivel3_aparelho(&resumo.desafio_id, &resumo.acao_hash_sha256);
    let assinatura = assinar_nivel3_para_servidor(&**sessao.assinador(), &prompt, &mensagem)?;
    // B1: a pessoa pode demorar no Windows Hello; chegou ao prazo efetivo, desiste sem POST
    // (B-1: no segundo exato o servidor já considera vencido, `expira_em <= agora`).
    if sessao.relogio().agora_unix_s() >= prazo_efetivo_s {
        return Err(
            ErroDesktop::proibido("nivel3.desafio_expirado", "Desafio Nível 3 expirado.")
                .com_regra("CM-27/M-22"),
        );
    }
    let assinatura_b64url = codificar_base64url_sem_padding(&assinatura);

    let rota_post = format!(
        "/api/v1/auth/nivel3/desafios/{}/confirmar",
        pedido.desafio_id
    );
    let req_post = RequisicaoApiDesktop::post_json(
        rota_post,
        // `CorpoConfirmar` tem `deny_unknown_fields`: só `metodo` e `assinatura_aparelho` (r||s
        // Base64URL), como o `Nivel3Contrato.corpoConfirmar` das cascas móveis.
        &json!({
            "metodo": METODO_NIVEL3_APARELHO,
            "assinatura_aparelho": assinatura_b64url,
        }),
    )?;

    let resp_post = sessao.chamar_api(req_post).await?;
    if resp_post.status != 200 {
        // Motivo do servidor sem o prefixo `auth.` (ex.: `nivel3.atestacao_ausente`: o desktop não
        // tem atestação e a tela segue para a Passkey), como o `motivoServidor` das cascas.
        return Err(ErroDesktop::nova(
            resp_post.status,
            format!(
                "nivel3.{}",
                motivo_servidor_nivel3(&resp_post.corpo, "confirmacao_recusada")
            ),
            format!(
                "Servidor recusou confirmação Nível 3 (HTTP {}).",
                resp_post.status
            ),
            Some("CM-27/M-22"),
        ));
    }

    Ok(ConfirmacaoNivel3Concluida {
        desafio_id: resumo.desafio_id,
        acao_hash_sha256: resumo.acao_hash_sha256,
        prompt_exibido_servidor: prompt,
        sinais_m73_resumo: sinais_m73,
        confirmado: true,
        itens_lote: resumo.itens_lote,
    })
}

/// Comportamento após erro em um item durante execução pós-confirmação de lote `A5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaFalhaLote {
    ContinuarRestantesSemReenviarAnteriores,
    PararNoPrimeiroErroSemDesfazerAnteriores,
}

/// Resultado individual de um item do lote `A5` (`CM-27`, `D-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoItemLote {
    pub item_id: String,
    pub idempotency_key: String,
    pub executado: bool,
    pub ok: bool,
    pub status_http: Option<u16>,
    pub erro: Option<String>,
}

/// Relatório consolidado da execução de lote Nível 3 sem atomicidade falsa (`A5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioExecucaoLote {
    pub desafio_id: String,
    pub resultados: Vec<ResultadoItemLote>,
    pub total_ok: usize,
    pub total_falhas: usize,
    pub total_nao_executados: usize,
}

/// Executa os itens de um lote Nível 3 após confirmação biométrica única (`A5`, `CM-27`, `D-15`):
/// - Cada item exige sua própria `Idempotency-Key` distinta e rota válida.
/// - Cada item já executado nunca é reenviado nem desfeito caso um item posterior falhe.
pub async fn executar_lote_nivel3_pos_confirmacao(
    sessao: &GerenciadorSessaoDesktop,
    confirmacao: &ConfirmacaoNivel3Concluida,
    politica_falha: PoliticaFalhaLote,
) -> Result<RelatorioExecucaoLote, ErroDesktop> {
    if !confirmacao.confirmado || confirmacao.itens_lote.is_empty() {
        return Err(ErroDesktop::entrada_invalida(
            "nivel3.lote_invalido",
            "Confirmação Nível 3 sem lote válido para executar.",
        )
        .com_regra("CM-27/A5"));
    }

    validar_integridade_lote_nivel3(&confirmacao.itens_lote, &confirmacao.acao_hash_sha256)?;

    let mut resultados = Vec::with_capacity(confirmacao.itens_lote.len());
    let mut total_ok = 0usize;
    let mut total_falhas = 0usize;
    let mut total_nao_executados = 0usize;
    let mut abortado = false;

    for item in &confirmacao.itens_lote {
        if abortado {
            total_nao_executados = total_nao_executados.saturating_add(1);
            resultados.push(ResultadoItemLote {
                item_id: item.item_id.clone(),
                idempotency_key: item.idempotency_key.clone(),
                executado: false,
                ok: false,
                status_http: None,
                erro: Some("Não executado devido a falha em item anterior (anteriores preservados sem reenvio).".to_string()),
            });
            continue;
        }

        let mut req = RequisicaoApiDesktop::post_json(&item.rota_execucao, &item.corpo_json)?;
        req.cabecalhos_extras
            .insert("Idempotency-Key".to_string(), item.idempotency_key.clone());

        match sessao
            .chamar_api_com_desafio_nivel3(req, &confirmacao.desafio_id)
            .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                total_ok = total_ok.saturating_add(1);
                resultados.push(ResultadoItemLote {
                    item_id: item.item_id.clone(),
                    idempotency_key: item.idempotency_key.clone(),
                    executado: true,
                    ok: true,
                    status_http: Some(resp.status),
                    erro: None,
                });
            }
            Ok(resp) => {
                total_falhas = total_falhas.saturating_add(1);
                resultados.push(ResultadoItemLote {
                    item_id: item.item_id.clone(),
                    idempotency_key: item.idempotency_key.clone(),
                    executado: true,
                    ok: false,
                    status_http: Some(resp.status),
                    erro: Some(format!(
                        "Falha HTTP {} no item {}.",
                        resp.status, item.item_id
                    )),
                });
                if politica_falha == PoliticaFalhaLote::PararNoPrimeiroErroSemDesfazerAnteriores {
                    abortado = true;
                }
            }
            Err(erro) => {
                total_falhas = total_falhas.saturating_add(1);
                let revogado = erro.codigo == "aparelho_revogado";
                resultados.push(ResultadoItemLote {
                    item_id: item.item_id.clone(),
                    idempotency_key: item.idempotency_key.clone(),
                    executado: true,
                    ok: false,
                    status_http: Some(erro.status),
                    erro: Some(erro.mensagem),
                });
                if revogado
                    || politica_falha == PoliticaFalhaLote::PararNoPrimeiroErroSemDesfazerAnteriores
                {
                    abortado = true;
                }
            }
        }
    }

    Ok(RelatorioExecucaoLote {
        desafio_id: confirmacao.desafio_id.clone(),
        resultados,
        total_ok,
        total_falhas,
        total_nao_executados,
    })
}
