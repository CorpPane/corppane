#![forbid(unsafe_code)]

//! Domínio puro de consentimento granular por site para proxy e Chrome do computador pareado
//! (`C7-16`, `C7-17`, `PC-08`, `PC-09`, `S-8`):
//! - Normalização obrigatória do alvo pelo domínio registrável `eTLD+1` via
//!   [`crate::cookies_util::dominio_raiz`];
//! - Avaliação pura de consentimentos (`sempre`, `desta_vez <= 12 h` na mesma conversa, `negar`)
//!   descartando revogados e expirados;
//! - Trava inegociável de rotinas autônomas (sempre ignora `permitir_sem_perguntar`, nunca promove
//!   consentimento, exige `sempre` prévio e, para `chrome_pc`, exige cumulativamente
//!   `permitir_chrome_em_rotina == true`);
//! - Validação de decisão humana exigindo `tipo_ator == pessoa` (`403` para serviço/rotina).

use serde::{Deserialize, Serialize};
use url::Url;

use crate::c7::{
    ERRO_PROXY_DECISAO_INVALIDA, ERRO_PROXY_DECISAO_SOMENTE_PESSOA, ERRO_PROXY_DESABILITADO_NO_PC,
    ERRO_PROXY_DOMINIO_INVALIDO, ERRO_PROXY_DOMINIO_NEGADO, ERRO_PROXY_ROTINA_NAO_APROVADO, ErroC7,
};
use crate::cookies_util::dominio_raiz;

/// TTL máximo de uma aprovação pontual `desta_vez` (`12 horas` = `43.200 s`, `C7-16.2`).
pub const TTL_DESTA_VEZ_MAX_S: i64 = 43_200;

/// TTL padrão de um pedido humano pendente em `Por ti` (`24 horas` = `86.400 s`, `C7-16.2`).
pub const TTL_PEDIDO_HUMANO_S: i64 = 86_400;

/// Origem da solicitação de uso do proxy ou Chrome do PC pareado (`C7-16`, `C7-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemSolicitacaoPc {
    ConversaHumana,
    RotinaAutonoma,
}

/// Recurso do computador pareado sujeito a consentimento `PC-08` (`C7-16`, `C7-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecursoPc {
    ProxyPc,
    ChromePc,
}

/// As exatamente três opções humanas de decisão para domínio inédito (`C7-16.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisaoConsentimentoPc {
    DestaVez,
    Sempre,
    Negar,
}

/// Tipo de ator tentando registrar uma decisão de consentimento (`S-8`, `C7-16.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtorPc {
    Pessoa,
    Servico,
    Rotina,
}

/// Superfície humana pela qual a decisão foi registrada (`C7-16.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemDecisaoHumana {
    PessoaTela,
    PessoaPorTi,
}

/// Preferências do nó configuradas pela pessoa em `no_proxy_preferencias` (`PC-08`, `PC-09`, `PC-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PreferenciasProxyPc {
    pub permitir_sem_perguntar: bool,
    pub permitir_chrome_em_rotina: bool,
    pub proxy_habilitado_no_pc: bool,
}

impl Default for PreferenciasProxyPc {
    fn default() -> Self {
        Self {
            permitir_sem_perguntar: false,
            permitir_chrome_em_rotina: false,
            proxy_habilitado_no_pc: true,
        }
    }
}

/// Registro persistido em `no_proxy_consentimentos` avaliado pela política pura (`C7-16.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegistroConsentimentoPc {
    pub dominio_registravel: String,
    pub recurso: RecursoPc,
    pub decisao: DecisaoConsentimentoPc,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversa_id: Option<i64>,
    pub criado_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expira_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revogado_em: Option<i64>,
}

/// Resultado da avaliação pura de consentimento `PC-08` (`C7-16`, `C7-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resultado", rename_all = "snake_case")]
pub enum ResultadoConsentimentoPc {
    Autorizado {
        dominio_registravel: String,
        decisao_aplicada: DecisaoConsentimentoPc,
    },
    AutorizadoSemPerguntarAuditar {
        dominio_registravel: String,
    },
    AbrirPedidoHumano {
        dominio_registravel: String,
        ttl_s: i64,
        opcoes: [DecisaoConsentimentoPc; 3],
    },
    RecusadoCriarPedidoRotina {
        dominio_registravel: String,
        codigo: String,
        status: u16,
        motivo: String,
    },
}

/// Normaliza um host ou URL `http:`/`https:` para o domínio registrável `eTLD+1` usando
/// [`crate::cookies_util::dominio_raiz`], rejeitando IPs, `localhost`, `.local`, `.internal`,
/// `.arpa`, sufixos compostos nus, TLDs genéricos, esquemas não HTTP(S) e entradas vazias com
/// `400 proxy.dominio_invalido` (`C7-16.1`).
pub fn normalizar_dominio_alvo_pc(alvo: &str) -> Result<String, ErroC7> {
    let trimmed = alvo.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains('@')
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_DOMINIO_INVALIDO,
            format!("Alvo de domínio inválido para PC-08: \"{alvo}\"."),
        )
        .com_regra("C7-16.1"));
    }

    let candidato = if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).map_err(|_| {
            ErroC7::entrada_invalida(
                ERRO_PROXY_DOMINIO_INVALIDO,
                format!("URL inválida para consentimento PC-08: \"{alvo}\"."),
            )
            .com_regra("C7-16.1")
        })?;
        if (parsed.scheme() != "http" && parsed.scheme() != "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_DOMINIO_INVALIDO,
                format!("Esquema ou credencial inválida em alvo PC-08: \"{alvo}\"."),
            )
            .com_regra("C7-16.1"));
        }
        parsed.host_str().unwrap_or("").to_owned()
    } else {
        // Rejeita esquemas sem `://` como `javascript:exemplo.com` ou `data:text/html`
        if let Some((antes, depois)) = trimmed.split_once(':') {
            let parece_porta = !depois.is_empty() && depois.bytes().all(|b| b.is_ascii_digit());
            if !parece_porta && !antes.contains('.') && !antes.starts_with('[') {
                return Err(ErroC7::entrada_invalida(
                    ERRO_PROXY_DOMINIO_INVALIDO,
                    format!("Esquema inválido em alvo PC-08: \"{alvo}\"."),
                )
                .com_regra("C7-16.1"));
            }
        }
        trimmed.to_owned()
    };

    dominio_raiz(&candidato).ok_or_else(|| {
        ErroC7::entrada_invalida(
            ERRO_PROXY_DOMINIO_INVALIDO,
            format!(
                "Domínio inválido, interno, IP ou sufixo genérico recusado em PC-08: \"{alvo}\"."
            ),
        )
        .com_regra("C7-16.1")
    })
}

fn consentimento_vigente_para_dominio(
    reg: &RegistroConsentimentoPc,
    dominio_alvo: &str,
    recurso: RecursoPc,
    agora: i64,
) -> bool {
    if reg.recurso != recurso {
        return false;
    }
    if reg.revogado_em.is_some() {
        return false;
    }
    if let Some(exp) = reg.expira_em
        && exp <= agora
    {
        return false;
    }
    let Some(dom_reg) = dominio_raiz(&reg.dominio_registravel) else {
        return false;
    };
    dom_reg == dominio_alvo
}

fn desta_vez_valido(reg: &RegistroConsentimentoPc, conversa_id: Option<i64>, agora: i64) -> bool {
    if reg.decisao != DecisaoConsentimentoPc::DestaVez {
        return false;
    }
    if reg.criado_em > agora {
        return false;
    }
    let Some(conv_solicitada) = conversa_id else {
        return false;
    };
    if reg.conversa_id != Some(conv_solicitada) {
        return false;
    }
    let Some(exp) = reg.expira_em else {
        return false;
    };
    let Some(ttl) = exp.checked_sub(reg.criado_em) else {
        return false;
    };
    ttl > 0
        && ttl <= TTL_DESTA_VEZ_MAX_S
        && exp > agora
        && exp.saturating_sub(agora) <= TTL_DESTA_VEZ_MAX_S
}

/// Avalia o consentimento granular `PC-08` para uso de `proxy_pc` ou `chrome_pc` no computador
/// pareado (`C7-16`, `C7-17`).
pub fn avaliar_consentimento_pc(
    alvo: &str,
    origem: OrigemSolicitacaoPc,
    recurso: RecursoPc,
    conversa_id: Option<i64>,
    agora: i64,
    prefs: &PreferenciasProxyPc,
    consentimentos: &[RegistroConsentimentoPc],
) -> Result<ResultadoConsentimentoPc, ErroC7> {
    let dominio_registravel = normalizar_dominio_alvo_pc(alvo)?;

    if recurso == RecursoPc::ProxyPc && !prefs.proxy_habilitado_no_pc {
        return Err(ErroC7::proibido(
            ERRO_PROXY_DESABILITADO_NO_PC,
            "Proxy do computador pareado está desabilitado pela pessoa (proxy_habilitado_no_pc=false).",
        )
        .com_regra("C7-18.2"));
    }

    let mut tem_negar = false;
    let mut tem_sempre = false;
    let mut tem_desta_vez = false;

    for reg in consentimentos {
        if !consentimento_vigente_para_dominio(reg, &dominio_registravel, recurso, agora) {
            continue;
        }
        match reg.decisao {
            DecisaoConsentimentoPc::Negar => {
                tem_negar = true;
            }
            DecisaoConsentimentoPc::Sempre => {
                tem_sempre = true;
            }
            DecisaoConsentimentoPc::DestaVez => {
                if desta_vez_valido(reg, conversa_id, agora) {
                    tem_desta_vez = true;
                }
            }
        }
    }

    // `negar` sempre prevalece (mesmo com `permitir_sem_perguntar == true`).
    if tem_negar {
        return Err(ErroC7::proibido(
            ERRO_PROXY_DOMINIO_NEGADO,
            format!(
                "Domínio \"{dominio_registravel}\" explicitamente negado pela pessoa neste nó."
            ),
        )
        .com_regra("C7-16.2"));
    }

    match origem {
        OrigemSolicitacaoPc::RotinaAutonoma => {
            // C7-17: rotina SEMPRE ignora `permitir_sem_perguntar` e nunca aceita `desta_vez`.
            if recurso == RecursoPc::ChromePc && !prefs.permitir_chrome_em_rotina {
                return Ok(ResultadoConsentimentoPc::RecusadoCriarPedidoRotina {
                    dominio_registravel,
                    codigo: ERRO_PROXY_ROTINA_NAO_APROVADO.to_owned(),
                    status: 403,
                    motivo: "Uso de chrome_pc em rotina autônoma requer permitir_chrome_em_rotina=true e consentimento prévio \"sempre\"."
                        .to_owned(),
                });
            }

            if tem_sempre {
                return Ok(ResultadoConsentimentoPc::Autorizado {
                    dominio_registravel,
                    decisao_aplicada: DecisaoConsentimentoPc::Sempre,
                });
            }

            Ok(ResultadoConsentimentoPc::RecusadoCriarPedidoRotina {
                dominio_registravel,
                codigo: ERRO_PROXY_ROTINA_NAO_APROVADO.to_owned(),
                status: 403,
                motivo: "Rotina autônoma não pode aprovar nem usar domínio inédito sem consentimento prévio \"sempre\"."
                    .to_owned(),
            })
        }
        OrigemSolicitacaoPc::ConversaHumana => {
            if tem_sempre {
                return Ok(ResultadoConsentimentoPc::Autorizado {
                    dominio_registravel,
                    decisao_aplicada: DecisaoConsentimentoPc::Sempre,
                });
            }

            if tem_desta_vez {
                return Ok(ResultadoConsentimentoPc::Autorizado {
                    dominio_registravel,
                    decisao_aplicada: DecisaoConsentimentoPc::DestaVez,
                });
            }

            if prefs.permitir_sem_perguntar {
                return Ok(ResultadoConsentimentoPc::AutorizadoSemPerguntarAuditar {
                    dominio_registravel,
                });
            }

            Ok(ResultadoConsentimentoPc::AbrirPedidoHumano {
                dominio_registravel,
                ttl_s: TTL_PEDIDO_HUMANO_S,
                opcoes: [
                    DecisaoConsentimentoPc::DestaVez,
                    DecisaoConsentimentoPc::Sempre,
                    DecisaoConsentimentoPc::Negar,
                ],
            })
        }
    }
}

/// Entrada submetida para registrar uma decisão humana sobre um pedido de consentimento (`C7-16.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaDecisaoHumanaPc {
    pub tipo_ator: TipoAtorPc,
    pub origem_pedido: OrigemSolicitacaoPc,
    pub origem_decisao: OrigemDecisaoHumana,
    pub decisao: DecisaoConsentimentoPc,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversa_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_desta_vez_s: Option<i64>,
    pub agora: i64,
}

/// Decisão humana validada pronta para gravação em `no_proxy_consentimentos` (`C7-16.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DecisaoHumanaValidada {
    pub aprovado_por_ator: TipoAtorPc,
    pub origem_decisao: OrigemDecisaoHumana,
    pub decisao: DecisaoConsentimentoPc,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversa_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expira_em: Option<i64>,
}

/// Valida uma decisão sobre pedido de consentimento `PC-08`:
/// - Exige estritamente `tipo_ator == pessoa` (`403` para serviço ou rotina);
/// - Em pedidos originados de rotina autônoma, recusa `desta_vez` (`400`);
/// - Para `desta_vez`, exige `conversa_id` presente e TTL entre `1` e `43.200 s` (`12 h`).
pub fn validar_decisao_humana_pc(
    entrada: &EntradaDecisaoHumanaPc,
) -> Result<DecisaoHumanaValidada, ErroC7> {
    if entrada.tipo_ator != TipoAtorPc::Pessoa {
        return Err(ErroC7::proibido(
            ERRO_PROXY_DECISAO_SOMENTE_PESSOA,
            "Somente uma pessoa autenticada (tipo_ator=pessoa) pode decidir consentimento PC-08.",
        )
        .com_regra("C7-16.3"));
    }

    if entrada.origem_pedido == OrigemSolicitacaoPc::RotinaAutonoma
        && entrada.decisao == DecisaoConsentimentoPc::DestaVez
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_DECISAO_INVALIDA,
            "Pedido originado por rotina autônoma aceita apenas \"sempre\" ou \"negar\".",
        )
        .com_regra("C7-17.2"));
    }

    match entrada.decisao {
        DecisaoConsentimentoPc::DestaVez => {
            let Some(conv_id) = entrada.conversa_id else {
                return Err(ErroC7::entrada_invalida(
                    ERRO_PROXY_DECISAO_INVALIDA,
                    "Decisão \"desta_vez\" exige conversa_id vinculada.",
                )
                .com_regra("C7-16.2"));
            };
            let ttl = entrada.ttl_desta_vez_s.unwrap_or(TTL_DESTA_VEZ_MAX_S);
            if !(1..=TTL_DESTA_VEZ_MAX_S).contains(&ttl) {
                return Err(ErroC7::entrada_invalida(
                    ERRO_PROXY_DECISAO_INVALIDA,
                    format!(
                        "TTL de \"desta_vez\" deve estar entre 1 e {TTL_DESTA_VEZ_MAX_S} s (recebido: {ttl})."
                    ),
                )
                .com_regra("C7-16.2"));
            }
            let expira_em = entrada.agora.checked_add(ttl).ok_or_else(|| {
                ErroC7::entrada_invalida(
                    ERRO_PROXY_DECISAO_INVALIDA,
                    "Overflow ao calcular expiração de consentimento desta_vez.",
                )
                .com_regra("C7-16.2")
            })?;
            Ok(DecisaoHumanaValidada {
                aprovado_por_ator: TipoAtorPc::Pessoa,
                origem_decisao: entrada.origem_decisao,
                decisao: DecisaoConsentimentoPc::DestaVez,
                conversa_id: Some(conv_id),
                expira_em: Some(expira_em),
            })
        }
        DecisaoConsentimentoPc::Sempre | DecisaoConsentimentoPc::Negar => {
            Ok(DecisaoHumanaValidada {
                aprovado_por_ator: TipoAtorPc::Pessoa,
                origem_decisao: entrada.origem_decisao,
                decisao: entrada.decisao,
                conversa_id: None,
                expira_em: None,
            })
        }
    }
}
