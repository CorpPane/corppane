//! Protocolo tipado do `ajudante` privilegiado (`C3-28..C3-32`). Mora em
//! `nucleo_ajudante_fio::protocolo` desde a C0b (o binário root não depende do `nucleo-equipe`);
//! este módulo reexporta tudo de lá e embrulha as funções que devolvem erro para devolverem
//! [`ErroC3`], como antes. Nenhum caminho de `use` mudou.

pub use nucleo_ajudante_fio::protocolo::*;

use crate::c3::ErroC3;
use nucleo_ajudante_fio::protocolo as p;

/// Ver [`p::validar_peer_ajudante`].
pub fn validar_peer_ajudante(uid_peer: u32, uid_servico_autorizado: u32) -> Result<(), ErroC3> {
    p::validar_peer_ajudante(uid_peer, uid_servico_autorizado).map_err(ErroC3::from)
}

/// Ver [`p::validar_uid_gerenciado`].
pub fn validar_uid_gerenciado(uid: u32, uid_servico_autorizado: u32) -> Result<(), ErroC3> {
    p::validar_uid_gerenciado(uid, uid_servico_autorizado).map_err(ErroC3::from)
}

/// Ver [`p::parsear_quadro_ajudante`].
pub fn parsear_quadro_ajudante(quadro: &[u8]) -> Result<RequisicaoAjudante, ErroC3> {
    p::parsear_quadro_ajudante(quadro).map_err(ErroC3::from)
}

/// Ver [`p::validar_requisicao_ajudante`].
pub fn validar_requisicao_ajudante(
    req: &RequisicaoAjudante,
    ctx: &ContextoValidacaoAjudante,
) -> Result<DecisaoAjudante, ErroC3> {
    p::validar_requisicao_ajudante(req, ctx).map_err(ErroC3::from)
}

/// Ver [`p::nome_unidade_app_permitida`].
pub fn nome_unidade_app_permitida(app_slug: &str) -> Result<String, ErroC3> {
    p::nome_unidade_app_permitida(app_slug).map_err(ErroC3::from)
}

/// Ver [`p::validar_unidade_template_app`].
pub fn validar_unidade_template_app(unidade: &str) -> Result<String, ErroC3> {
    p::validar_unidade_template_app(unidade).map_err(ErroC3::from)
}

/// Ver [`p::validar_pacotes_allowlist`].
pub fn validar_pacotes_allowlist(
    pacotes: &[String],
    allowlist_estatica: &[String],
) -> Result<(), ErroC3> {
    p::validar_pacotes_allowlist(pacotes, allowlist_estatica).map_err(ErroC3::from)
}

/// Ver [`p::validar_transicao_versao_atualizacao`].
pub fn validar_transicao_versao_atualizacao(
    versao_atual: &str,
    versao_alvo: &str,
    modo: ModoAtualizacao,
    versoes_mantidas: &[String],
) -> Result<(), ErroC3> {
    p::validar_transicao_versao_atualizacao(versao_atual, versao_alvo, modo, versoes_mantidas)
        .map_err(ErroC3::from)
}

/// Ver [`p::parsear_cidr`].
pub fn parsear_cidr(cru: &str) -> Result<CidrValidado, ErroC3> {
    p::parsear_cidr(cru).map_err(ErroC3::from)
}

/// Ver [`p::validar_nome_unidade_contada`].
pub fn validar_nome_unidade_contada(unidade: &str) -> Result<(), ErroC3> {
    p::validar_nome_unidade_contada(unidade).map_err(ErroC3::from)
}

/// Ver [`p::gerar_diretivas_unidade_membro`].
pub fn gerar_diretivas_unidade_membro(
    papel_unidade: &str,
    usuario_so: &str,
    raiz_areas_canonica: &str,
    caminhos_areas_autorizadas: &[String],
    limites: &LimitesCgroupUnidade,
) -> Result<DiretivasUnidadeSystemd, ErroC3> {
    p::gerar_diretivas_unidade_membro(
        papel_unidade,
        usuario_so,
        raiz_areas_canonica,
        caminhos_areas_autorizadas,
        limites,
    )
    .map_err(ErroC3::from)
}

/// Ver [`p::gerar_diretivas_unidade_app`].
pub fn gerar_diretivas_unidade_app(
    app_slug: &str,
    limites: &LimitesCgroupUnidade,
) -> Result<DiretivasUnidadeSystemd, ErroC3> {
    p::gerar_diretivas_unidade_app(app_slug, limites).map_err(ErroC3::from)
}
