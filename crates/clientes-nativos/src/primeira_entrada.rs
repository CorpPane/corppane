//! Primeira entrada restrita de aparelho por senha + TOTP (`CADERNO-9`, `CM-9.6`; M1-WIRE-1b-b2).
//!
//! A ordem anti-oráculo (mesmo `401` antes dos dois fatores, desafio idêntico, `403` de
//! inelegibilidade só depois de senha e TOTP certos) é do servidor (`servico::m1_primeira_entrada`)
//! e do C3 (`auth_desafios` com `tipo = 'pre_2fa_primeira_entrada'`). Aqui fica só o registro do
//! aparelho depois dos dois fatores:
//! - a prova de posse da chave do aparelho sobre uma mensagem canônica que amarra o desafio da
//!   primeira entrada, o algoritmo, a plataforma e o nome ([`montar_mensagem_posse_primeira_entrada`]);
//! - a elegibilidade reconferida dentro da transação `BEGIN IMMEDIATE` que grava o aparelho (nenhum
//!   aparelho ativo e nenhuma Passkey ativa: dois pedidos paralelos não criam dois aparelhos);
//! - o aparelho nasce **estritamente** com escopo `leitura` (`CM-9.6`) e recebe os tokens iniciais
//!   na mesma transação.

use sqlx::{Row, SqlitePool};

use super::sessao_e_dpop::{TokensIniciaisAparelho, emitir_tokens_iniciais_tx};
use super::verificadores::VerificadorChavesAparelho;
use super::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, PlataformaCliente,
    anexar_campo_canonico, gerar_id_hex_128bits, iniciar_tx_imediata, tem_controle_c0_c1,
};
use crate::pareamento::VerificadorProvaPosse;

/// Rótulo da mensagem canônica da prova de posse da primeira entrada.
pub const ROTULO_POSSE_PRIMEIRA_ENTRADA: &[u8] = b"aparelho-primeira-entrada/posse/v1\0";

/// Código do `403` de inelegibilidade (conta já com aparelho ativo ou Passkey), o mesmo do C3.
pub const CODIGO_INELEGIVEL: &str = "auth.primeira_entrada_inelegivel";

/// Pedido de registro do aparelho depois dos dois fatores certos.
#[derive(Debug, Clone)]
pub struct PedidoRegistroPrimeiraEntrada {
    pub pessoa: String,
    /// Desafio `pre_2fa_primeira_entrada` já consumido (entra na mensagem da prova de posse).
    pub desafio_id: String,
    pub chave_publica_b64url: String,
    pub algoritmo: AlgoritmoChaveAparelho,
    pub plataforma: PlataformaCliente,
    pub nome_aparelho: String,
    pub prova_posse_assinatura: Vec<u8>,
    pub ultimo_ip: String,
    pub agora_s: i64,
}

/// Aparelho criado pela primeira entrada (sempre `leitura`) com os tokens iniciais.
#[derive(Debug, Clone)]
pub struct AparelhoPrimeiraEntrada {
    pub aparelho_id: String,
    pub pessoa: String,
    pub escopo: EscopoAparelho,
    pub tokens: TokensIniciaisAparelho,
}

/// Mensagem canônica assinada pela chave do aparelho na primeira entrada.
pub fn montar_mensagem_posse_primeira_entrada(
    desafio_id: &str,
    chave_publica_b64url: &str,
    algoritmo: AlgoritmoChaveAparelho,
    plataforma: PlataformaCliente,
    nome_aparelho: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(ROTULO_POSSE_PRIMEIRA_ENTRADA);
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, chave_publica_b64url.as_bytes());
    anexar_campo_canonico(&mut buf, algoritmo.como_str().as_bytes());
    anexar_campo_canonico(&mut buf, plataforma.como_str().as_bytes());
    anexar_campo_canonico(&mut buf, nome_aparelho.as_bytes());
    buf
}

/// Confere os dados do aparelho e a prova de posse, sem tocar no banco. Não depende da conta:
/// o servidor chama antes de qualquer fator (o erro aqui não é oráculo) e de novo no registro.
/// Devolve o nome limpo.
pub fn conferir_aparelho_primeira_entrada(
    verificador: &VerificadorChavesAparelho,
    pedido: &PedidoRegistroPrimeiraEntrada,
) -> Result<String, ErroClienteNativo> {
    let nome = pedido.nome_aparelho.trim();
    if nome.is_empty() || nome.chars().count() > 80 || tem_controle_c0_c1(nome) {
        return Err(ErroClienteNativo::entrada_invalida(
            "nome_aparelho_invalido",
            "nome do aparelho deve ter entre 1 e 80 caracteres sem controles",
        ));
    }
    let chave = pedido.chave_publica_b64url.trim();
    if chave.is_empty() || chave.len() > 200 || chave != pedido.chave_publica_b64url {
        return Err(ErroClienteNativo::entrada_invalida(
            "chave_publica_invalida",
            "chave pública do aparelho inválida",
        ));
    }
    let msg = montar_mensagem_posse_primeira_entrada(
        &pedido.desafio_id,
        chave,
        pedido.algoritmo,
        pedido.plataforma,
        nome,
    );
    let ok = verificador.verificar_posse(
        pedido.algoritmo,
        chave,
        &msg,
        &pedido.prova_posse_assinatura,
    )?;
    if !ok {
        return Err(ErroClienteNativo::entrada_invalida(
            "prova_posse_invalida",
            "prova de posse da chave do aparelho não confere",
        ));
    }
    Ok(nome.to_owned())
}

/// Conta elegível para a primeira entrada: nenhum aparelho ativo e nenhuma Passkey ativa
/// (consultas por índice, `LIMIT 1`).
pub async fn conta_elegivel_primeira_entrada(
    con: &mut sqlx::SqliteConnection,
    pessoa: &str,
) -> Result<bool, ErroClienteNativo> {
    let erro = |e: sqlx::Error| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string());
    let aparelho: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sessoes_dispositivo WHERE pessoa = ?1 AND revogado_em IS NULL LIMIT 1",
    )
    .bind(pessoa)
    .fetch_optional(&mut *con)
    .await
    .map_err(erro)?;
    if aparelho.is_some() {
        return Ok(false);
    }
    let passkey: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM auth_passkeys WHERE pessoa = ?1 AND revogada_em IS NULL LIMIT 1",
    )
    .bind(pessoa)
    .fetch_optional(&mut *con)
    .await
    .map_err(erro)?;
    Ok(passkey.is_none())
}

/// Registra o aparelho da primeira entrada (`CM-9.6`): reconfere dados e prova de posse,
/// reconfere a elegibilidade e a conta (`ativa`) dentro de `BEGIN IMMEDIATE`, grava o aparelho com
/// escopo `leitura` e emite os tokens iniciais na mesma transação.
pub async fn registrar_aparelho_primeira_entrada(
    pool_nucleo: &SqlitePool,
    verificador: &VerificadorChavesAparelho,
    pedido: &PedidoRegistroPrimeiraEntrada,
) -> Result<AparelhoPrimeiraEntrada, ErroClienteNativo> {
    let nome = conferir_aparelho_primeira_entrada(verificador, pedido)?;
    let erro = |e: sqlx::Error| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string());
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    if !conta_elegivel_primeira_entrada(&mut tx, &pedido.pessoa).await? {
        return Err(ErroClienteNativo::proibido(
            CODIGO_INELEGIVEL,
            "Conta já possui aparelho pareado ou Passkey; use o pareamento pela tela confiável.",
        )
        .com_regra("CM-9.6"));
    }
    let conta = sqlx::query(
        "SELECT estado, versao_seguranca, epoca_aparelhos FROM auth_contas WHERE pessoa = ?1 LIMIT 1",
    )
    .bind(&pedido.pessoa)
    .fetch_optional(&mut *tx)
    .await
    .map_err(erro)?
    .ok_or_else(|| {
        ErroClienteNativo::nao_autenticado("auth.credenciais_invalidas", "Credenciais inválidas.")
    })?;
    let estado: String = conta.try_get("estado").map_err(erro)?;
    let versao_seguranca: i64 = conta.try_get("versao_seguranca").map_err(erro)?;
    let epoca_aparelhos: i64 = conta.try_get("epoca_aparelhos").map_err(erro)?;
    if estado != "ativa" {
        return Err(ErroClienteNativo::nao_autenticado(
            "auth.credenciais_invalidas",
            "Credenciais inválidas.",
        ));
    }
    let epoca_global: i64 = sqlx::query_scalar(
        "SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1 LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(erro)?
    .unwrap_or(1);

    let aparelho_id = format!("ap_{}", gerar_id_hex_128bits()?);
    sqlx::query(
        "INSERT INTO sessoes_dispositivo \
         (aparelho_id, pessoa, nome, plataforma, chave_publica, algoritmo_chave, escopo, \
          versao_seguranca, epoca_aparelhos, epoca_seguranca_global, criado_em, ultimo_uso_em, ultimo_ip) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'leitura', ?7, ?8, ?9, ?10, ?10, ?11)",
    )
    .bind(&aparelho_id)
    .bind(&pedido.pessoa)
    .bind(&nome)
    .bind(pedido.plataforma.como_str())
    .bind(&pedido.chave_publica_b64url)
    .bind(pedido.algoritmo.como_str())
    .bind(versao_seguranca)
    .bind(epoca_aparelhos)
    .bind(epoca_global)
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
    tx.commit().await.map_err(|e| {
        ErroClienteNativo::erro_interno(
            "sqlite_commit",
            format!("falha ao gravar o aparelho da primeira entrada: {e}"),
        )
    })?;
    Ok(AparelhoPrimeiraEntrada {
        aparelho_id,
        pessoa: pedido.pessoa.clone(),
        escopo: EscopoAparelho::Leitura,
        tokens,
    })
}
