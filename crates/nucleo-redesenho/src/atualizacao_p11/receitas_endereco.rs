//! Catálogo fechado das `6` receitas idempotentes (`ADM-12`, `EP11-04`, `C8-17`) e
//! troca coordenada de endereço/domínios PSL-distintos com confirmação pelo novo host
//! e rollback automático em `<= 180 s` (`ADM-13`,, `C8-18`).

use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::host_interno;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use super::antidowngrade::mapear_erro_sqlite;
use super::{comparar_tempo_constante, detectar_sinais_m73, eh_hex_exato, sha256_hex};

pub const TOTAL_RECEITAS_CATALOGO: usize = 6;
pub const JANELA_CONFIRMACAO_ENDERECO_S: i64 = 180;

/// Identificadores estritamente fechados das `6` receitas compiladas (`C8-17`, `EP11-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceitaId {
    PlaywrightChromeCompartilhado,
    ProxyWarpLocal,
    BordaTlsTunel,
    SystemdHardening,
    DitadoLocalModelo,
    FirewallBase,
}

impl ReceitaId {
    pub const TODAS: [Self; TOTAL_RECEITAS_CATALOGO] = [
        Self::PlaywrightChromeCompartilhado,
        Self::ProxyWarpLocal,
        Self::BordaTlsTunel,
        Self::SystemdHardening,
        Self::DitadoLocalModelo,
        Self::FirewallBase,
    ];

    pub const fn como_str(self) -> &'static str {
        match self {
            Self::PlaywrightChromeCompartilhado => "playwright_chrome_compartilhado",
            Self::ProxyWarpLocal => "proxy_warp_local",
            Self::BordaTlsTunel => "borda_tls_tunel",
            Self::SystemdHardening => "systemd_hardening",
            Self::DitadoLocalModelo => "ditado_local_modelo",
            Self::FirewallBase => "firewall_base",
        }
    }

    pub fn de_str(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "playwright_chrome_compartilhado" => Ok(Self::PlaywrightChromeCompartilhado),
            "proxy_warp_local" => Ok(Self::ProxyWarpLocal),
            "borda_tls_tunel" => Ok(Self::BordaTlsTunel),
            "systemd_hardening" => Ok(Self::SystemdHardening),
            "ditado_local_modelo" => Ok(Self::DitadoLocalModelo),
            "firewall_base" => Ok(Self::FirewallBase),
            _ => Err(Recusa::nao_encontrado(
                "receita.desconhecida: receita_id fora do catálogo fechado das 6 receitas",
            )),
        }
    }
}

/// Primitivas privilegiadas canônicas do `ajudante` (`C8-05`, `C8-17`, `EP11-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrimitivaAjudanteReceita {
    PacoteInstalarAllowlist,
    IsolamentoConferir,
    ProxyWarpGerir,
    NavegadorRuntimeGerir,
    ReceitaAplicar,
    RedeAplicar,
    RedeConfirmar,
}

impl PrimitivaAjudanteReceita {
    pub const fn numero_ordem(self) -> u8 {
        match self {
            Self::PacoteInstalarAllowlist => 6,
            Self::IsolamentoConferir => 8,
            Self::ProxyWarpGerir => 9,
            Self::NavegadorRuntimeGerir => 10,
            Self::ReceitaAplicar => 11,
            Self::RedeAplicar => 13,
            Self::RedeConfirmar => 14,
        }
    }
}

/// Especificação fechada de uma receita compilada (`C8-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EspecificacaoReceita {
    pub id: ReceitaId,
    pub primitivas_permitidas: &'static [PrimitivaAjudanteReceita],
    pub exige_confirmacao_em_duas_fases: bool,
    pub proibe_receita_aplicar_11a: bool,
}

const ESPEC_RECEITAS: [EspecificacaoReceita; TOTAL_RECEITAS_CATALOGO] = [
    EspecificacaoReceita {
        id: ReceitaId::PlaywrightChromeCompartilhado,
        primitivas_permitidas: &[
            PrimitivaAjudanteReceita::PacoteInstalarAllowlist,
            PrimitivaAjudanteReceita::NavegadorRuntimeGerir,
        ],
        exige_confirmacao_em_duas_fases: false,
        proibe_receita_aplicar_11a: true,
    },
    EspecificacaoReceita {
        id: ReceitaId::ProxyWarpLocal,
        primitivas_permitidas: &[
            PrimitivaAjudanteReceita::ReceitaAplicar,
            PrimitivaAjudanteReceita::ProxyWarpGerir,
        ],
        exige_confirmacao_em_duas_fases: false,
        proibe_receita_aplicar_11a: false,
    },
    EspecificacaoReceita {
        id: ReceitaId::BordaTlsTunel,
        primitivas_permitidas: &[
            PrimitivaAjudanteReceita::PacoteInstalarAllowlist,
            PrimitivaAjudanteReceita::ReceitaAplicar,
        ],
        exige_confirmacao_em_duas_fases: false,
        proibe_receita_aplicar_11a: false,
    },
    EspecificacaoReceita {
        id: ReceitaId::SystemdHardening,
        primitivas_permitidas: &[
            PrimitivaAjudanteReceita::IsolamentoConferir,
            PrimitivaAjudanteReceita::ReceitaAplicar,
        ],
        exige_confirmacao_em_duas_fases: false,
        proibe_receita_aplicar_11a: false,
    },
    EspecificacaoReceita {
        id: ReceitaId::DitadoLocalModelo,
        primitivas_permitidas: &[PrimitivaAjudanteReceita::ReceitaAplicar],
        exige_confirmacao_em_duas_fases: false,
        proibe_receita_aplicar_11a: false,
    },
    EspecificacaoReceita {
        id: ReceitaId::FirewallBase,
        primitivas_permitidas: &[
            PrimitivaAjudanteReceita::RedeAplicar,
            PrimitivaAjudanteReceita::RedeConfirmar,
        ],
        exige_confirmacao_em_duas_fases: true,
        proibe_receita_aplicar_11a: true,
    },
];

pub fn catalogo_receitas_fechado() -> &'static [EspecificacaoReceita] {
    &ESPEC_RECEITAS
}

pub fn buscar_receita(id: ReceitaId) -> &'static EspecificacaoReceita {
    match id {
        ReceitaId::PlaywrightChromeCompartilhado => &ESPEC_RECEITAS[0],
        ReceitaId::ProxyWarpLocal => &ESPEC_RECEITAS[1],
        ReceitaId::BordaTlsTunel => &ESPEC_RECEITAS[2],
        ReceitaId::SystemdHardening => &ESPEC_RECEITAS[3],
        ReceitaId::DitadoLocalModelo => &ESPEC_RECEITAS[4],
        ReceitaId::FirewallBase => &ESPEC_RECEITAS[5],
    }
}

/// Garante que uma receita nunca invoque uma primitiva privilegiada fora do seu contrato
/// (em particular, `firewall_base` usa `rede_aplicar` `13ª` + `rede_confirmar` `14ª` e NUNCA `receita_aplicar` `11ª`).
pub fn validar_primitiva_para_receita(
    id: ReceitaId,
    primitiva: PrimitivaAjudanteReceita,
) -> Result<(), Recusa> {
    let esp = buscar_receita(id);
    if esp.proibe_receita_aplicar_11a && primitiva == PrimitivaAjudanteReceita::ReceitaAplicar {
        return Err(Recusa::proibido(format!(
            "receita.primitiva_proibida: {} não pode usar receita_aplicar (11ª)",
            id.como_str()
        )));
    }
    if !esp.primitivas_permitidas.contains(&primitiva) {
        return Err(Recusa::proibido(format!(
            "receita.primitiva_proibida: primitiva {:?} não autorizada para {}",
            primitiva,
            id.como_str()
        )));
    }
    Ok(())
}

/// Trait puro para abstrair a Public Suffix List (`psl`, conectado na promoção `D1-WIRE`).
pub trait ResolvedorPsl: Send + Sync {
    /// Devolve o domínio registrável (`eTLD+1`) em minúsculas para um hostname válido.
    fn dominio_registravel(&self, host: &str) -> Result<String, Recusa>;
}

const SUFIXOS_COMPOSTOS_COMUNS: &[&str] = &[
    "com.br", "org.br", "net.br", "gov.br", "edu.br", "app.br", "dev.br", "tec.br", "blog.br",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "com.ar", "com.mx", "com.pt", "co.nz", "co.in", "com.tr", "com.cn", "com.tw", "com.sg",
    "com.co", "com.pe", "com.uy", "com.py",
];

/// Implementação padrão pura Rust do resolvedor PSL (`eTLD+1`) cobrindo TLDs simples e
/// sufixos compostos oficiais (`.com.br`, `.org.br`, `.co.uk`, etc.), pronto para swap por `psl`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ResolvedorPslPadrao;

impl ResolvedorPsl for ResolvedorPslPadrao {
    fn dominio_registravel(&self, host: &str) -> Result<String, Recusa> {
        let h = validar_hostname_publico(host)?;
        let labels: Vec<&str> = h.split('.').collect();
        if labels.len() < 2 {
            return Err(Recusa::entrada_invalida(
                "hospedagem.dominios_nao_distintos: domínio sem sufixo público",
            ));
        }

        if labels.len() >= 2 {
            let sufixo_2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
            if SUFIXOS_COMPOSTOS_COMUNS.contains(&sufixo_2.as_str()) {
                if labels.len() < 3 {
                    return Err(Recusa::entrada_invalida(
                        "hospedagem.dominios_nao_distintos: sufixo público composto sem rótulo registrável",
                    ));
                }
                return Ok(format!("{}.{sufixo_2}", labels[labels.len() - 3]));
            }
        }

        Ok(format!(
            "{}.{}",
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ))
    }
}

/// Valida um hostname público RFC 1123 em minúsculas (`3..=253`, sem IP literal, sem `localhost`/`.local`/`.internal`).
pub fn validar_hostname_publico(bruto: &str) -> Result<String, Recusa> {
    if bruto.len() < 3
        || bruto.len() > 253
        || bruto != bruto.to_ascii_lowercase()
        || bruto.ends_with('.')
        || bruto.starts_with('.')
        || !detectar_sinais_m73(bruto).is_empty()
    {
        return Err(Recusa::entrada_invalida(
            "hospedagem.dominios_nao_distintos: hostname deve estar em minúsculas (3..=253) sem ponto nas extremidades",
        ));
    }
    if bruto.parse::<std::net::IpAddr>().is_ok() {
        return Err(Recusa::entrada_invalida(
            "hospedagem.dominios_nao_distintos: endereço IP literal não é permitido como domínio",
        ));
    }
    if host_interno(bruto) {
        return Err(Recusa::entrada_invalida(
            "hospedagem.dominios_nao_distintos: domínio interno ou reservado proibido",
        ));
    }
    let labels: Vec<&str> = bruto.split('.').collect();
    if labels.len() < 2 {
        return Err(Recusa::entrada_invalida(
            "hospedagem.dominios_nao_distintos: hostname precisa de ao menos 2 rótulos",
        ));
    }
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Recusa::entrada_invalida(
            "hospedagem.dominios_nao_distintos: TLD puramente numérico proibido",
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Recusa::entrada_invalida(
                "hospedagem.dominios_nao_distintos: rótulo RFC 1123 inválido",
            ));
        }
    }
    Ok(bruto.to_owned())
}

/// Tripla final de domínios validados pela regra PSL (`eTLD+1` mutuamente distintos —, `C8-18.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriplaDominiosPsl {
    pub portal: String,
    pub apps: String,
    pub publicados: String,
    pub etld1_portal: String,
    pub etld1_apps: Option<String>,
    pub etld1_publicados: Option<String>,
}

fn sao_pai_ou_iguais(a: &str, b: &str) -> bool {
    a == b
        || a.strip_suffix(b).is_some_and(|p| p.ends_with('.'))
        || b.strip_suffix(a).is_some_and(|p| p.ends_with('.'))
}

/// Valida que `(novo_portal, novo_apps, novo_publicados)` possuem domínios registráveis (`eTLD+1`)
/// estritamente distintos segundo `ResolvedorPsl` e sem colisão com `dominios_publicados_existentes` (`C8-18.1`, `TC8-12`, `TC8-13`).
pub fn validar_tripla_dominios_psl(
    novo_portal: &str,
    novo_apps: &str,
    novo_publicados: &str,
    dominios_publicados_existentes: &[String],
    psl: &dyn ResolvedorPsl,
) -> Result<TriplaDominiosPsl, Recusa> {
    let portal = validar_hostname_publico(novo_portal)?;
    let etld1_portal = psl.dominio_registravel(&portal)?;

    let (apps, etld1_apps) = if novo_apps.is_empty() {
        (String::new(), None)
    } else {
        let a = validar_hostname_publico(novo_apps)?;
        let e = psl.dominio_registravel(&a)?;
        (a, Some(e))
    };

    let (publicados, etld1_publicados) = if novo_publicados.is_empty() {
        (String::new(), None)
    } else {
        let p = validar_hostname_publico(novo_publicados)?;
        let e = psl.dominio_registravel(&p)?;
        (p, Some(e))
    };

    if let Some(ref e_apps) = etld1_apps
        && (e_apps == &etld1_portal || sao_pai_ou_iguais(&apps, &portal))
    {
        return Err(Recusa::entrada_invalida(
            "hospedagem.dominios_nao_distintos: novo_apps compartilha eTLD+1 com novo_portal",
        ));
    }
    if let Some(ref e_pub) = etld1_publicados
        && (e_pub == &etld1_portal || sao_pai_ou_iguais(&publicados, &portal))
    {
        return Err(Recusa::entrada_invalida(
            "hospedagem.dominios_nao_distintos: novo_publicados compartilha eTLD+1 com novo_portal",
        ));
    }
    if let (Some(e_apps), Some(e_pub)) = (&etld1_apps, &etld1_publicados)
        && (e_apps == e_pub || sao_pai_ou_iguais(&apps, &publicados))
    {
        return Err(Recusa::entrada_invalida(
            "hospedagem.dominios_nao_distintos: novo_apps e novo_publicados compartilham eTLD+1",
        ));
    }

    for existente in dominios_publicados_existentes {
        let ex_norm = existente.to_ascii_lowercase();
        let colide_hierarquia = sao_pai_ou_iguais(&ex_norm, &portal)
            || (!apps.is_empty() && sao_pai_ou_iguais(&ex_norm, &apps))
            || (!publicados.is_empty() && sao_pai_ou_iguais(&ex_norm, &publicados));
        // Checa também colisão de `eTLD+1` irmão (`#8`: impede `painel.empresa.com.br` + `blog.empresa.com.br`).
        let colide_etld1 = if let Ok(etld1_ex) = psl.dominio_registravel(&ex_norm) {
            etld1_ex == etld1_portal
                || etld1_apps.as_deref() == Some(etld1_ex.as_str())
                || etld1_publicados.as_deref() == Some(etld1_ex.as_str())
        } else {
            false
        };
        if colide_hierarquia || colide_etld1 {
            return Err(Recusa::conflito(
                "hospedagem.colisao_dominio_publicado: novo domínio colide (ou compartilha eTLD+1) com publicado existente",
            ));
        }
    }

    Ok(TriplaDominiosPsl {
        portal,
        apps,
        publicados,
        etld1_portal,
        etld1_apps,
        etld1_publicados,
    })
}

/// Valida os cabeçalhos `Host` (`novo_portal` ou `novo_portal:443` exatos, `#8`) e `Origin`,
/// o prazo `<= 180 s` (`agora <= confirma_ate`, `#12`) e o `token_confirmacao` em tempo constante (`C8-18.3`, `TC8-13`).
pub fn validar_confirmacao_troca_endereco(
    novo_portal: &str,
    host_header: &str,
    origin_header: &str,
    token_recebido: &str,
    token_confirmacao_hash_esperado: &str,
    confirma_ate_s: i64,
    agora_s: i64,
) -> Result<(), Recusa> {
    let host_norm = host_header.trim().to_ascii_lowercase();
    let host_porta_443 = format!("{novo_portal}:443");
    let origin_esperado = format!("https://{novo_portal}");
    if (host_norm != novo_portal && host_norm != host_porta_443)
        || origin_header.trim() != origin_esperado
    {
        return Err(Recusa::proibido(
            "endereco.host_nao_corresponde: confirmação exige Host (sem porta ou :443) e Origin exatos do novo_portal",
        ));
    }
    if agora_s > confirma_ate_s {
        return Err(Recusa::nova(
            410,
            "endereco.troca_expirada_revertida: janela de 180 s expirada",
        ));
    }
    if token_recebido.is_empty() || !eh_hex_exato(token_confirmacao_hash_esperado, 64, true) {
        return Err(Recusa::nao_autenticado("endereco.token_invalido"));
    }
    let hash_recebido = sha256_hex(token_recebido.as_bytes());
    if !comparar_tempo_constante(
        hash_recebido.as_bytes(),
        token_confirmacao_hash_esperado.as_bytes(),
    ) {
        return Err(Recusa::nao_autenticado("endereco.token_invalido"));
    }
    Ok(())
}

/// Entrada para iniciar uma troca de endereço em `endereco_trocas` (`053`).
#[derive(Debug, Clone)]
pub struct NovaTrocaEndereco {
    pub id: String,
    pub anterior_portal: String,
    pub anterior_apps: String,
    pub anterior_publicados: String,
    pub novo_portal: String,
    pub novo_apps: String,
    pub novo_publicados: String,
    pub token_confirmacao_hash: String,
    pub solicitante_pessoa: String,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: String,
    pub iniciada_em: i64,
    pub confirma_ate: i64,
}

/// Operações SQLite tipadas para `infra_receitas_execucoes` e `endereco_trocas` (`053`).
#[derive(Debug, Clone)]
pub struct RepositorioReceitasEndereco {
    pool: SqlitePool,
}

impl RepositorioReceitasEndereco {
    pub fn novo(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn iniciar_troca_endereco(
        &self,
        troca: &NovaTrocaEndereco,
        psl: &dyn ResolvedorPsl,
    ) -> Result<TriplaDominiosPsl, Recusa> {
        if troca.confirma_ate <= troca.iniciada_em
            || troca.confirma_ate - troca.iniciada_em > JANELA_CONFIRMACAO_ENDERECO_S
        {
            return Err(Recusa::entrada_invalida(
                "endereco.janela_invalida: confirma_ate deve estar em 1..=180 s",
            ));
        }
        if !eh_hex_exato(&troca.token_confirmacao_hash, 64, true)
            || !eh_hex_exato(&troca.desafio_n3_hash, 64, true)
        {
            return Err(Recusa::entrada_invalida(
                "endereco.hash_invalido: token_confirmacao_hash e desafio_n3_hash devem ser 64 hex minúsculo",
            ));
        }

        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao adquirir conexão endereco_trocas"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao iniciar transação iniciar_troca"))?;

        let resultado: Result<TriplaDominiosPsl, Recusa> = async {
            let rows = sqlx::query(
                "SELECT dominio_proprio FROM publicados WHERE dominio_proprio IS NOT NULL",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao ler dominios publicados"))?;
            let mut existentes = Vec::with_capacity(rows.len());
            for r in rows {
                let dom: String = r
                    .try_get("dominio_proprio")
                    .map_err(|e| Recusa::erro_interno(format!("dominio_proprio: {e}")))?;
                existentes.push(dom);
            }

            let tripla = validar_tripla_dominios_psl(
                &troca.novo_portal,
                &troca.novo_apps,
                &troca.novo_publicados,
                &existentes,
                psl,
            )?;

            sqlx::query(
                "INSERT INTO endereco_trocas (
                    id, anterior_portal, anterior_apps, anterior_publicados,
                    novo_portal, novo_apps, novo_publicados,
                    ensaio_tls_ok, ensaio_psl_distinto_ok, token_confirmacao_hash,
                    estado, solicitante_pessoa, desafio_n3_id, desafio_n3_hash,
                    iniciada_em, confirma_ate
                 ) VALUES (
                    ?1, ?2, ?3, ?4,
                    ?5, ?6, ?7,
                    1, 1, ?8,
                    'aguardando_confirmacao', ?9, ?10, ?11,
                    ?12, ?13
                 )",
            )
            .bind(&troca.id)
            .bind(&troca.anterior_portal)
            .bind(&troca.anterior_apps)
            .bind(&troca.anterior_publicados)
            .bind(&tripla.portal)
            .bind(&tripla.apps)
            .bind(&tripla.publicados)
            .bind(&troca.token_confirmacao_hash)
            .bind(&troca.solicitante_pessoa)
            .bind(&troca.desafio_n3_id)
            .bind(&troca.desafio_n3_hash)
            .bind(troca.iniciada_em)
            .bind(troca.confirma_ate)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao iniciar endereco_trocas"))?;

            Ok(tripla)
        }
        .await;

        match resultado {
            Ok(tripla) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "falha ao commitar iniciar_troca"))?;
                Ok(tripla)
            }
            Err(e) => {
                let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Confirma uma troca ativa pelo novo domínio (`Host` + `Origin` + `token` + prazo `<= 180 s`)
    /// e atualiza `hospedagem_config` atomicamente (`C8-18.3`).
    pub async fn confirmar_troca_endereco(
        &self,
        troca_id: &str,
        host_header: &str,
        origin_header: &str,
        token_recebido: &str,
        agora_s: i64,
    ) -> Result<(), Recusa> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao adquirir conexão endereco_trocas"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao iniciar transação de confirmação"))?;

        let resultado: Result<(), Recusa> = async {
            let row = sqlx::query(
                "SELECT novo_portal, novo_apps, novo_publicados, token_confirmacao_hash, estado, confirma_ate
                 FROM endereco_trocas WHERE id = ?1",
            )
            .bind(troca_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao ler endereco_trocas"))?
            .ok_or_else(|| Recusa::nao_encontrado("endereco.troca_nao_encontrada"))?;

            let estado: String = row
                .try_get("estado")
                .map_err(|e| Recusa::erro_interno(format!("estado: {e}")))?;
            if estado != "aguardando_confirmacao" {
                return Err(Recusa::conflito(format!(
                    "endereco.troca_ja_encerrada: {estado}"
                )));
            }
            let novo_portal: String = row
                .try_get("novo_portal")
                .map_err(|e| Recusa::erro_interno(format!("novo_portal: {e}")))?;
            let novo_apps: String = row
                .try_get("novo_apps")
                .map_err(|e| Recusa::erro_interno(format!("novo_apps: {e}")))?;
            let novo_publicados: String = row
                .try_get("novo_publicados")
                .map_err(|e| Recusa::erro_interno(format!("novo_publicados: {e}")))?;
            let token_hash: String = row
                .try_get("token_confirmacao_hash")
                .map_err(|e| Recusa::erro_interno(format!("token_confirmacao_hash: {e}")))?;
            let confirma_ate: i64 = row
                .try_get("confirma_ate")
                .map_err(|e| Recusa::erro_interno(format!("confirma_ate: {e}")))?;

            validar_confirmacao_troca_endereco(
                &novo_portal,
                host_header,
                origin_header,
                token_recebido,
                &token_hash,
                confirma_ate,
                agora_s,
            )?;

            sqlx::query(
                "UPDATE endereco_trocas
                    SET estado = 'confirmada', concluida_em = ?1
                  WHERE id = ?2",
            )
            .bind(agora_s)
            .bind(troca_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao confirmar endereco_trocas"))?;

            sqlx::query(
                "INSERT INTO hospedagem_config (id, dominio_portal, dominio_apps, dominio_publicados, atualizado_em)
                 VALUES (1, ?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    dominio_portal = excluded.dominio_portal,
                    dominio_apps = excluded.dominio_apps,
                    dominio_publicados = excluded.dominio_publicados,
                    atualizado_em = excluded.atualizado_em",
            )
            .bind(&novo_portal)
            .bind(&novo_apps)
            .bind(&novo_publicados)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao atualizar hospedagem_config"))?;
            Ok(())
        }
        .await;

        match resultado {
            Ok(()) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "falha ao commitar confirmação"))?;
                Ok(())
            }
            Err(e) => {
                let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Reconcilia e reverte trocas expiradas (`confirma_ate < agora_s`, alinhado a `agora <= confirma_ate`
    /// de `C8-18.3` e `#12`) restaurando `hospedagem_config` para os domínios anteriores (`TC8-28`).
    pub async fn reconciliar_trocas_expiradas(&self, agora_s: i64) -> Result<usize, Recusa> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao adquirir conexão reconciliação"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao iniciar transação reconciliação"))?;

        let resultado: Result<usize, Recusa> = async {
            let rows = sqlx::query(
                "SELECT id, anterior_portal, anterior_apps, anterior_publicados
                 FROM endereco_trocas
                 WHERE estado = 'aguardando_confirmacao' AND confirma_ate < ?1",
            )
            .bind(agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao listar trocas expiradas"))?;

            for r in &rows {
                let id: String = r
                    .try_get("id")
                    .map_err(|e| Recusa::erro_interno(format!("id: {e}")))?;
                let ant_portal: String = r
                    .try_get("anterior_portal")
                    .map_err(|e| Recusa::erro_interno(format!("anterior_portal: {e}")))?;
                let ant_apps: String = r
                    .try_get("anterior_apps")
                    .map_err(|e| Recusa::erro_interno(format!("anterior_apps: {e}")))?;
                let ant_pub: String = r
                    .try_get("anterior_publicados")
                    .map_err(|e| Recusa::erro_interno(format!("anterior_publicados: {e}")))?;

                sqlx::query(
                    "UPDATE endereco_trocas
                        SET estado = 'revertida_timeout',
                            concluida_em = ?1,
                            erro_sanitizado = 'janela de 180 s expirada sem confirmacao pelo novo host'
                      WHERE id = ?2",
                )
                .bind(agora_s)
                .bind(&id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "falha ao marcar troca revertida_timeout"))?;

                sqlx::query(
                    "INSERT INTO hospedagem_config (id, dominio_portal, dominio_apps, dominio_publicados, atualizado_em)
                     VALUES (1, ?1, ?2, ?3, ?4)
                     ON CONFLICT(id) DO UPDATE SET
                        dominio_portal = excluded.dominio_portal,
                        dominio_apps = excluded.dominio_apps,
                        dominio_publicados = excluded.dominio_publicados,
                        atualizado_em = excluded.atualizado_em",
                )
                .bind(&ant_portal)
                .bind(&ant_apps)
                .bind(&ant_pub)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "falha ao restaurar hospedagem_config"))?;
            }
            Ok(rows.len())
        }
        .await;

        match resultado {
            Ok(qtd) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "falha ao commitar reconciliação"))?;
                Ok(qtd)
            }
            Err(e) => {
                let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }
}
