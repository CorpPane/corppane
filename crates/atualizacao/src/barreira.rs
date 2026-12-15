//! Barreira do pacote (`D1-A`, `D-25`, `P11`): assinatura, comentário confiável e `versao_seq`
//! estritamente crescente, nessa ordem, antes de entregar o pacote ao instalador.

use nucleo_recusa::Recusa;

use crate::CanalAtualizacao;
use crate::base::{comparar_tempo_constante, sha256_hex};
use crate::chaves::{ChavesPublicasPinadas, VerificadorAssinaturaMinisign};
use crate::comentario::ComentarioConfiavel;

/// Teto do pacote baixado (o mesmo `MAX_PACOTE_DOWNLOAD_BYTES` do `atualizacao_p11`: 64 MiB).
pub const MAX_PACOTE_BYTES: u64 = 64 * 1024 * 1024;

/// O que o instalado espera do pacote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsperadoPacote<'a> {
    pub produto: &'a str,
    pub canal: CanalAtualizacao,
    /// `versao_seq` do binário instalado (`>= 1`).
    pub versao_seq_instalada: i64,
    /// Maior `versao_seq` já vista (`>= versao_seq_instalada`): pacote abaixo dela é recusado
    /// mesmo que seja maior que a instalada (volta depois de um rollback).
    pub maior_versao_seq_vista: i64,
}

/// Pacote que passou na barreira.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacoteAprovado {
    pub key_id: String,
    pub versao: String,
    pub versao_seq: i64,
    pub sha256: String,
}

/// Desfecho da barreira.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoPacote {
    /// Versão nova e válida: pode seguir para o instalador.
    Instalar(PacoteAprovado),
    /// Assinatura válida da versão que já está instalada: nada a fazer.
    JaInstalado,
}

/// Confere o pacote inteiro (`pacote`) contra o `.minisig`, o par de chaves fixadas e o que o
/// instalado espera.
///
/// Recusas: `413 atualizacao.tamanho_excedido`, `422 atualizacao.assinatura_invalida` (assinatura,
/// comentário, produto, canal ou SHA-256), `409 atualizacao.downgrade_recusado` e
/// `500 atualizacao.estado_invalido` (estado local incoerente).
pub fn aprovar_pacote(
    pacote: &[u8],
    assinatura_minisig: &str,
    chaves: &ChavesPublicasPinadas,
    verificador: &dyn VerificadorAssinaturaMinisign,
    esperado: &EsperadoPacote<'_>,
) -> Result<DecisaoPacote, Recusa> {
    if esperado.versao_seq_instalada < 1
        || esperado.maior_versao_seq_vista < esperado.versao_seq_instalada
    {
        return Err(Recusa::erro_interno(
            "atualizacao.estado_invalido: versao_seq instalada < 1 ou maior vista < instalada",
        ));
    }
    if u64::try_from(pacote.len()).map_or(true, |n| n > MAX_PACOTE_BYTES) {
        return Err(Recusa::nova(
            413,
            "atualizacao.tamanho_excedido: pacote excede 64 MiB",
        ));
    }

    let assinada = verificador.verificar(pacote, assinatura_minisig, chaves)?;
    let key_id = assinada.key_id.to_ascii_lowercase();
    if chaves.buscar_por_key_id(&key_id).is_none() {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: assinatura não pertence às 2 chaves públicas pinadas",
        ));
    }
    let tc = ComentarioConfiavel::parsear(&assinada.trusted_comment)?;
    if tc.produto != esperado.produto || tc.canal != esperado.canal {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: produto ou canal do pacote diverge do instalado",
        ));
    }
    let sha_real = sha256_hex(pacote);
    if !comparar_tempo_constante(tc.sha256.as_bytes(), sha_real.as_bytes()) {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: sha256 do comentário confiável diverge do pacote",
        ));
    }

    // A mesma versão instalada (mesmo depois de um rollback, com maior vista acima) não é
    // downgrade: só não há o que instalar.
    if tc.versao_seq == esperado.versao_seq_instalada {
        return Ok(DecisaoPacote::JaInstalado);
    }
    if tc.versao_seq < esperado.versao_seq_instalada
        || tc.versao_seq < esperado.maior_versao_seq_vista
    {
        return Err(Recusa::conflito(format!(
            "atualizacao.downgrade_recusado: versao_seq={} < atual={} ou < maior_vista={}",
            tc.versao_seq, esperado.versao_seq_instalada, esperado.maior_versao_seq_vista
        )));
    }
    Ok(DecisaoPacote::Instalar(PacoteAprovado {
        key_id,
        versao: tc.versao,
        versao_seq: tc.versao_seq,
        sha256: sha_real,
    }))
}
