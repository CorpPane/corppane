//! Quem leva ao mundo cada mutação de rede gravada.
//!
//! Toda resposta `2xx` de mutação de rede (`c11_rede.rs`) leva o campo `aplicacao`:
//!
//! ```json
//! { "aplicado": false,
//!   "pendente": [{ "aplicador": "ajudante", "motivo": "…" }] }
//! ```
//!
//! `aplicado` só é `true` quando todos os aplicadores que a mudança pede estão ligados neste
//! binário. Gravar no banco não é aplicar: o bloqueio de camada 7, por exemplo, só vale quando o
//! filtro HTTP o consulta. A tela mostra "gravado, ainda não aplicado" com o motivo.
//!
//! [`EFEITOS`] lista **todas** as rotas de mutação de [`crate::c11_rede::ROTAS`]; o teste
//! `toda_mutacao_de_rede_tem_aplicador` falha se uma rota nova aparecer sem entrada aqui.

use serde_json::{Value, json};

/// Quem aplica.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Aplicador {
    /// O filtro de camada 7 do próprio `servico` (`C11-23`, `C11-24`).
    FiltroL7,
    /// O coletor do `servico` (contagem por interface, auditoria de exposição, cota).
    Coletor,
    /// O `ajudante` privilegiado (kernel, `tc`, unidades). O `servico` não tem cliente de escrita
    /// para rede: `ajudante_cliente::pedir_com_trilha` não é chamado por `c11_rede.rs`.
    Ajudante,
    /// Só banco: a mudança não tem efeito fora dele (vale assim que grava).
    SoRegistro,
}

/// O filtro de camada 7 lê `rede_bloqueios` na entrada HTTP.
pub const FILTRO_L7_LIGADO: bool = true;
/// O coletor grava amostras e auditorias de exposição.
pub const COLETOR_LIGADO: bool = true;
/// O `servico` pede escrita de rede ao `ajudante`.
pub const AJUDANTE_ESCRITA_LIGADA: bool = false;

impl Aplicador {
    pub const fn nome(self) -> &'static str {
        match self {
            Self::FiltroL7 => "filtro_l7",
            Self::Coletor => "coletor",
            Self::Ajudante => "ajudante",
            Self::SoRegistro => "registro",
        }
    }

    pub const fn ligado(self) -> bool {
        match self {
            Self::FiltroL7 => FILTRO_L7_LIGADO,
            Self::Coletor => COLETOR_LIGADO,
            Self::Ajudante => AJUDANTE_ESCRITA_LIGADA,
            Self::SoRegistro => true,
        }
    }

    pub const fn motivo(self) -> &'static str {
        match self {
            Self::FiltroL7 => "O filtro de pedidos web ainda não lê esta lista.",
            Self::Coletor => "O coletor de tráfego e exposição ainda não roda neste servidor.",
            Self::Ajudante => {
                "Depende do ajudante da máquina, que ainda não aplica mudanças de rede."
            }
            Self::SoRegistro => "",
        }
    }
}

/// O efeito de uma rota de mutação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfeitoRota {
    /// Sempre os mesmos aplicadores.
    Fixo(&'static [Aplicador]),
    /// Depende dos campos do corpo ([`aplicadores_do_campo`]).
    PorCampo,
    /// Depende da linha (camada do bloqueio) e da gestão do firewall.
    PorLinha,
    /// Ainda não aplica nada: a rota recusa antes de gravar (`501`), nunca responde `2xx` de efeito.
    Recusa501,
}

/// Todas as rotas de mutação de rede e o efeito de cada uma.
pub const EFEITOS: &[(&str, &str, EfeitoRota)] = &[
    (
        "POST",
        "/api/v1/rede/exposicao/verificar",
        EfeitoRota::Fixo(&[Aplicador::Coletor]),
    ),
    ("PUT", "/api/v1/config/rede", EfeitoRota::PorCampo),
    ("POST", "/api/v1/config/rede/portas", EfeitoRota::Recusa501),
    (
        "DELETE",
        "/api/v1/config/rede/portas/{id}",
        EfeitoRota::Recusa501,
    ),
    (
        "POST",
        "/api/v1/config/rede/bloqueios",
        EfeitoRota::PorLinha,
    ),
    (
        "DELETE",
        "/api/v1/config/rede/bloqueios/{id}",
        EfeitoRota::PorLinha,
    ),
    // Proteção: encerra bloqueios (o filtro L7 relê) e, com gestão ligada, vai ao kernel.
    (
        "POST",
        "/api/v1/config/rede/protegidos",
        EfeitoRota::PorLinha,
    ),
    (
        "DELETE",
        "/api/v1/config/rede/protegidos",
        EfeitoRota::PorLinha,
    ),
    (
        "PUT",
        "/api/v1/config/rede/banda/classes",
        EfeitoRota::Recusa501,
    ),
    (
        "POST",
        "/api/v1/config/rede/banda/limites",
        EfeitoRota::Fixo(&[Aplicador::Ajudante]),
    ),
    (
        "PATCH",
        "/api/v1/config/rede/banda/limites",
        EfeitoRota::Fixo(&[Aplicador::Ajudante]),
    ),
    (
        "DELETE",
        "/api/v1/config/rede/banda/limites",
        EfeitoRota::Fixo(&[Aplicador::Ajudante]),
    ),
    (
        "POST",
        "/api/v1/config/rede/alteracoes/{id}/confirmar",
        EfeitoRota::Recusa501,
    ),
    // Cancelar alteração que nunca foi aplicada só volta o banco (a aplicada responde 501).
    (
        "POST",
        "/api/v1/config/rede/alteracoes/{id}/cancelar",
        EfeitoRota::Fixo(&[Aplicador::SoRegistro]),
    ),
    ("PUT", "/api/v1/config/rede/unidades", EfeitoRota::Recusa501),
];

/// O efeito da rota (método e caminho com `{param}`), ou `None` se não for mutação de rede.
pub fn efeito_da_rota(metodo: &str, caminho: &str) -> Option<EfeitoRota> {
    EFEITOS
        .iter()
        .find(|(m, c, _)| *m == metodo && *c == caminho)
        .map(|(_, _, e)| *e)
}

/// Aplicadores de um campo do `PUT /api/v1/config/rede` (só os de uma fase chegam a gravar).
pub fn aplicadores_do_campo(campo: &str) -> &'static [Aplicador] {
    match campo {
        "contagem_ligada" | "intervalo_coleta_s" | "interface_wan" | "pico_piso_kbit"
        | "cota_mensal_bytes" | "cota_direcao" | "cota_dia_inicio" | "cota_fuso" | "cota_acao" => {
            &[Aplicador::Coletor]
        }
        "cota_limitar_kbit" => &[Aplicador::Coletor, Aplicador::Ajudante],
        "escudo_l7" | "escudo_l7_por_min" | "escudo_l7_por_hora" => &[Aplicador::FiltroL7],
        "escudo_l4" | "escudo_l4_novas_por_min" => &[Aplicador::Ajudante],
        // `prazo_reversao_s` só vale para a próxima alteração em duas fases; `etag_base` é controle.
        _ => &[Aplicador::SoRegistro],
    }
}

/// Aplicadores de um bloqueio pela camada (`l4`, `l7` ou `ambas`) e pela gestão do firewall.
pub fn aplicadores_do_bloqueio(inclui_l4: bool, inclui_l7: bool) -> Vec<Aplicador> {
    let mut v = Vec::new();
    if inclui_l7 {
        v.push(Aplicador::FiltroL7);
    }
    if inclui_l4 {
        v.push(Aplicador::Ajudante);
    }
    if v.is_empty() {
        v.push(Aplicador::SoRegistro);
    }
    v
}

/// Aplicadores de uma proteção: o filtro L7 relê os bloqueios encerrados; com a gestão do
/// firewall ligada (fora de `somente_leitura`), a cópia no kernel é do ajudante (`C11-37.4`).
pub fn aplicadores_da_protecao(gestao_ligada: bool) -> Vec<Aplicador> {
    let mut v = vec![Aplicador::FiltroL7];
    if gestao_ligada {
        v.push(Aplicador::Ajudante);
    }
    v
}

/// O campo `aplicacao` da resposta.
pub fn aplicacao(aplicadores: &[Aplicador]) -> Value {
    let mut pendentes: Vec<Aplicador> = aplicadores
        .iter()
        .copied()
        .filter(|a| !a.ligado())
        .collect();
    pendentes.sort();
    pendentes.dedup();
    json!({
        "aplicado": pendentes.is_empty(),
        "pendente": pendentes
            .iter()
            .map(|a| json!({ "aplicador": a.nome(), "motivo": a.motivo() }))
            .collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn toda_mutacao_de_rede_tem_aplicador() {
        for (m, c) in crate::c11_rede::ROTAS {
            if *m == "GET" {
                continue;
            }
            assert!(
                efeito_da_rota(m, c).is_some(),
                "{m} {c}: mutação de rede sem aplicador declarado em rede_aplicacao::EFEITOS"
            );
        }
        for (m, c, e) in EFEITOS {
            assert!(
                crate::c11_rede::ROTAS.contains(&(*m, *c)),
                "{m} {c}: está em EFEITOS mas não é rota de rede"
            );
            if let EfeitoRota::Fixo(a) = e {
                assert!(!a.is_empty(), "{m} {c}: efeito fixo sem aplicador");
            }
        }
    }

    #[test]
    fn so_registro_vale_na_hora_e_ajudante_fica_pendente() {
        let v = aplicacao(&[Aplicador::SoRegistro]);
        assert_eq!(v["aplicado"], true);
        assert_eq!(v["pendente"].as_array().map(Vec::len), Some(0));
        let v = aplicacao(&[
            Aplicador::Ajudante,
            Aplicador::SoRegistro,
            Aplicador::Ajudante,
        ]);
        assert_eq!(v["aplicado"], AJUDANTE_ESCRITA_LIGADA);
        if !AJUDANTE_ESCRITA_LIGADA {
            assert_eq!(v["pendente"][0]["aplicador"], "ajudante");
            assert_eq!(v["pendente"].as_array().map(Vec::len), Some(1));
        }
    }

    #[test]
    fn campos_do_put_tem_aplicador() {
        assert_eq!(aplicadores_do_campo("escudo_l7"), &[Aplicador::FiltroL7]);
        assert_eq!(aplicadores_do_campo("escudo_l4"), &[Aplicador::Ajudante]);
        assert_eq!(
            aplicadores_do_campo("prazo_reversao_s"),
            &[Aplicador::SoRegistro]
        );
        assert_eq!(
            aplicadores_do_bloqueio(false, true),
            vec![Aplicador::FiltroL7]
        );
        assert_eq!(
            aplicadores_do_bloqueio(true, true),
            vec![Aplicador::FiltroL7, Aplicador::Ajudante]
        );
        assert_eq!(aplicadores_da_protecao(false), vec![Aplicador::FiltroL7]);
    }
}
