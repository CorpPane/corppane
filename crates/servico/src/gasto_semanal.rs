#![forbid(unsafe_code)]
//! Quanto um turno representa do semanal de uma conta Claude Max 20x.
//!
//! A régua é fixa: o semanal de uma conta 20x, em dólar equivalente, vale para qualquer turno de
//! qualquer conta. De onde vem esse equivalente, em ordem:
//! 1. **Calibração automática.** Uma conta `claude` com `variante` 20x (`max_20x`, `max20x` ou
//!    `20x`) que tem leitura semanal (`agentes_cotas_estado.uso_semanal_pct`, o grupo de cota de maior uso) de
//!    pelo menos 5%: equivalente = custo dos turnos dessa conta na janela semanal ÷ (uso/100). O
//!    valor fica em `servico_meta["gasto_semanal_20x"]` com a data e só se recalcula quando a
//!    leitura muda. Vale por 30 dias.
//! 2. **`[gasto] semanal_20x_usd`** do `servico.toml`, sem padrão inventado.
//! 3. Nenhum dos dois: sem base, o % some.
//!
//! A janela só conta turnos com `fim_em` (gravado desde esta mudança). Para não calibrar com uma
//! semana incompleta, a primeira consulta grava `servico_meta["gasto_turno_fim_em_desde"]` e a
//! calibração só roda quando a janela inteira cabe depois dessa data.
//! Sessão que trocou de conta no meio conta toda para a conta atual (`agentes_contas_conversas`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::gasto::CAMPO_GASTO_ESTADO;

/// Chave em `servico_meta` da última calibração.
pub const CHAVE_META_CALIBRACAO: &str = "gasto_semanal_20x";
/// Chave em `servico_meta` de quando os turnos passaram a ter `fim_em`.
pub const CHAVE_META_DESDE: &str = "gasto_turno_fim_em_desde";
/// Abaixo disso a leitura é ruído: não calibra.
pub const USO_MINIMO_CALIBRAR_PCT: f64 = 5.0;
/// Calibração guardada vale por 30 dias.
pub const VALIDADE_CALIBRACAO_S: i64 = 30 * 86_400;
const SEMANA_S: i64 = 7 * 86_400;
/// `agentes_contas.variante` que marca uma conta Claude Max 20x.
pub const VARIANTES_20X: &[&str] = &["max_20x", "max20x", "20x"];

/// Calibração guardada em `servico_meta`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Calibracao {
    pub semanal_usd: f64,
    pub conta_id: String,
    pub uso_semanal_pct: f64,
    pub medido_semanal_em: i64,
    pub custo_janela_usd: f64,
    pub calibrado_em: i64,
}

/// Base usada no fim de turno; vai na resposta de `GET /api/v1/sessoes/{sessao}` em `gasto.semanal_20x`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Semanal20x {
    /// Equivalente em US$ do semanal de uma conta 20x.
    pub usd: f64,
    /// `calibrado` (pela leitura da conta 20x) ou `config` (`[gasto] semanal_20x_usd`).
    pub fonte: &'static str,
    /// Unix (s) da calibração; `null` quando a fonte é a config.
    pub calibrado_em: Option<i64>,
}

/// Leitura semanal de uma conta 20x.
#[derive(Debug, Clone, PartialEq)]
pub struct LeituraSemanal {
    pub conta_id: String,
    pub uso_semanal_pct: f64,
    pub volta_semanal_em: Option<i64>,
    pub medido_semanal_em: i64,
}

pub fn eh_variante_20x(variante: &str) -> bool {
    VARIANTES_20X.contains(&variante.trim().to_ascii_lowercase().as_str())
}

/// Equivalente semanal em US$; `None` com uso abaixo de 5%, acima de 100% ou custo sem valor.
pub fn calibrar(custo_janela_usd: f64, uso_semanal_pct: f64) -> Option<f64> {
    if !uso_semanal_pct.is_finite()
        || !(USO_MINIMO_CALIBRAR_PCT..=100.0).contains(&uso_semanal_pct)
        || !custo_janela_usd.is_finite()
        || custo_janela_usd <= 0.0
    {
        return None;
    }
    Some(custo_janela_usd / (uso_semanal_pct / 100.0))
}

/// Janela `[início, fim]` (unix s) da leitura: termina na medição e começa 7 dias antes da volta
/// semanal (ou 7 dias antes da medição, sem volta conhecida).
pub fn janela_semanal(l: &LeituraSemanal) -> (i64, i64) {
    let fim = l.medido_semanal_em;
    let inicio = l
        .volta_semanal_em
        .filter(|v| *v > fim)
        .map_or(fim - SEMANA_S, |v| v - SEMANA_S);
    (inicio.min(fim), fim)
}

/// A leitura atual pede recálculo da calibração guardada?
pub fn leitura_mudou(guardada: Option<&Calibracao>, l: &LeituraSemanal) -> bool {
    match guardada {
        None => true,
        Some(c) => {
            c.conta_id != l.conta_id
                || c.medido_semanal_em != l.medido_semanal_em
                || (c.uso_semanal_pct - l.uso_semanal_pct).abs() > 0.05
        }
    }
}

/// Escolhe a base: calibração válida (≤ 30 dias) primeiro; depois a config; senão nenhuma.
pub fn escolher_base(
    calibracao: Option<&Calibracao>,
    config_usd: Option<f64>,
    agora: i64,
) -> Option<Semanal20x> {
    if let Some(c) = calibracao
        && c.semanal_usd.is_finite()
        && c.semanal_usd > 0.0
        && agora.saturating_sub(c.calibrado_em) <= VALIDADE_CALIBRACAO_S
    {
        return Some(Semanal20x {
            usd: c.semanal_usd,
            fonte: "calibrado",
            calibrado_em: Some(c.calibrado_em),
        });
    }
    config_usd
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|usd| Semanal20x {
            usd,
            fonte: "config",
            calibrado_em: None,
        })
}

/// `%` do semanal 20x que um custo representa; `None` sem base ou sem custo.
pub fn pct_do_turno(custo_usd: f64, base: Option<&Semanal20x>) -> Option<f64> {
    let b = base?;
    if !custo_usd.is_finite() || custo_usd <= 0.0 || !b.usd.is_finite() || b.usd <= 0.0 {
        return None;
    }
    Some(custo_usd / b.usd * 100.0)
}

/// Soma (em micros) o custo dos turnos da sessão com `fim_em` dentro de `[inicio, fim]`.
pub fn custo_turnos_na_janela(sessao: &Value, inicio: i64, fim: i64) -> u64 {
    let Some(turnos) = sessao
        .get(CAMPO_GASTO_ESTADO)
        .and_then(|g| g.get("turnos_recentes"))
        .and_then(Value::as_array)
    else {
        return 0;
    };
    turnos
        .iter()
        .filter(|t| {
            t.get("fim_em")
                .and_then(Value::as_i64)
                .is_some_and(|f| f > 0 && f >= inicio && f <= fim)
        })
        .filter_map(|t| t.get("custo_micros").and_then(Value::as_u64))
        .fold(0u64, u64::saturating_add)
}

async fn ler_meta(pool: &SqlitePool, chave: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT valor_json FROM servico_meta WHERE chave = ?1")
        .bind(chave)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

async fn gravar_meta(pool: &SqlitePool, chave: &str, valor_json: &str, agora: i64) -> bool {
    sqlx::query(
        "INSERT INTO servico_meta (chave, valor_json, atualizado_em) VALUES (?1, ?2, ?3) \
         ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
    )
    .bind(chave)
    .bind(valor_json)
    .bind(agora)
    .execute(pool)
    .await
    .is_ok()
}

/// Data a partir da qual os turnos têm `fim_em`; grava `agora` na primeira consulta.
async fn desde_fim_em(pool: &SqlitePool, agora: i64) -> i64 {
    if let Some(v) = ler_meta(pool, CHAVE_META_DESDE).await
        && let Ok(n) = v.trim().parse::<i64>()
    {
        return n;
    }
    let _ = sqlx::query(
        "INSERT OR IGNORE INTO servico_meta (chave, valor_json, atualizado_em) VALUES (?1, ?2, ?3)",
    )
    .bind(CHAVE_META_DESDE)
    .bind(agora.to_string())
    .bind(agora)
    .execute(pool)
    .await;
    match ler_meta(pool, CHAVE_META_DESDE).await {
        Some(v) => v.trim().parse::<i64>().unwrap_or(agora),
        None => agora,
    }
}

/// A leitura semanal de maior uso entre as contas 20x com pelo menos 5%.
pub async fn ler_leitura_20x(pool: &SqlitePool) -> Option<LeituraSemanal> {
    let sql = format!(
        "SELECT ce.conta_id, ce.uso_semanal_pct, ce.volta_semanal_em, ce.medido_semanal_em \
           FROM agentes_contas c \
           JOIN agentes_cotas_estado ce \
             ON ce.provedor = c.provedor AND ce.conta_id = c.conta_id  \
          WHERE c.provedor = 'claude' AND c.ciclo != 'removendo' \
            AND lower(c.variante) IN ({}) \
            AND ce.medido_semanal_em IS NOT NULL \
            AND ce.uso_semanal_pct >= ?1 \
          ORDER BY ce.uso_semanal_pct DESC, ce.medido_semanal_em DESC \
          LIMIT 1",
        VARIANTES_20X
            .iter()
            .map(|v| format!("'{v}'"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let r = sqlx::query(&sql)
        .bind(USO_MINIMO_CALIBRAR_PCT)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()?;
    Some(LeituraSemanal {
        conta_id: r.try_get("conta_id").ok()?,
        uso_semanal_pct: r.try_get("uso_semanal_pct").ok()?,
        volta_semanal_em: r.try_get("volta_semanal_em").ok().flatten(),
        medido_semanal_em: r
            .try_get::<Option<i64>, _>("medido_semanal_em")
            .ok()
            .flatten()?,
    })
}

/// Custo (micros) dos turnos das sessões ligadas à conta dentro da janela.
pub async fn custo_conta_na_janela(
    pool: &SqlitePool,
    conta_id: &str,
    inicio: i64,
    fim: i64,
) -> Option<u64> {
    let linhas = sqlx::query(
        "SELECT s.dados_json FROM servico_sessoes s \
           JOIN agentes_contas_conversas a ON a.sessao_id = s.sessao_id \
          WHERE a.conta_id = ?1 AND s.atualizado_em >= ?2",
    )
    .bind(conta_id)
    .bind(inicio)
    .fetch_all(pool)
    .await
    .ok()?;
    let mut total = 0u64;
    for r in linhas {
        let Ok(txt) = r.try_get::<String, _>("dados_json") else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&txt) else {
            continue;
        };
        total = total.saturating_add(custo_turnos_na_janela(&v, inicio, fim));
    }
    Some(total)
}

/// Base em vigor sem recalibrar: calibração guardada em `servico_meta`, senão a config.
/// Para as listas e os avisos síncronos; quem recalibra é [`base_semanal_20x`] (detalhe da sessão).
pub fn base_guardada(srv: &crate::Srv) -> Option<Semanal20x> {
    let calibracao: Option<Calibracao> = srv
        .banco
        .ler(crate::banco::META, CHAVE_META_CALIBRACAO)
        .ok()
        .flatten();
    escolher_base(
        calibracao.as_ref(),
        srv.cfg.gasto.semanal_20x_usd,
        crate::util::agora_unix(),
    )
}

/// Versão assíncrona de [`base_guardada`] sobre o `SqlitePool`, sem atravessar `PonteSync`
/// (`block_in_place`).
pub async fn base_guardada_async(pool: &SqlitePool, config_usd: Option<f64>) -> Option<Semanal20x> {
    let calibracao: Option<Calibracao> = ler_meta(pool, CHAVE_META_CALIBRACAO)
        .await
        .and_then(|v| serde_json::from_str(&v).ok());
    escolher_base(calibracao.as_ref(), config_usd, crate::util::agora_unix())
}

/// Base do % do fim de turno: recalibra se a leitura da conta 20x mudou e devolve a base em vigor.
pub async fn base_semanal_20x(
    pool: &SqlitePool,
    config_usd: Option<f64>,
    agora: i64,
) -> Option<Semanal20x> {
    let mut guardada: Option<Calibracao> = ler_meta(pool, CHAVE_META_CALIBRACAO)
        .await
        .and_then(|v| serde_json::from_str(&v).ok());
    let desde = desde_fim_em(pool, agora).await;
    if let Some(l) = ler_leitura_20x(pool).await
        && leitura_mudou(guardada.as_ref(), &l)
    {
        let (inicio, fim) = janela_semanal(&l);
        if inicio >= desde
            && let Some(micros) = custo_conta_na_janela(pool, &l.conta_id, inicio, fim).await
        {
            let custo_usd = micros as f64 / 1_000_000.0;
            if let Some(semanal_usd) = calibrar(custo_usd, l.uso_semanal_pct) {
                let nova = Calibracao {
                    semanal_usd,
                    conta_id: l.conta_id.clone(),
                    uso_semanal_pct: l.uso_semanal_pct,
                    medido_semanal_em: l.medido_semanal_em,
                    custo_janela_usd: custo_usd,
                    calibrado_em: agora,
                };
                if let Ok(txt) = serde_json::to_string(&nova) {
                    let _ = gravar_meta(pool, CHAVE_META_CALIBRACAO, &txt, agora).await;
                }
                guardada = Some(nova);
            }
        }
    }
    escolher_base(guardada.as_ref(), config_usd, agora)
}

#[cfg(test)]
mod testes {
    use super::*;
    use serde_json::json;

    fn leitura(pct: f64, medido: i64, volta: Option<i64>) -> LeituraSemanal {
        LeituraSemanal {
            conta_id: "conta-20x-a".into(),
            uso_semanal_pct: pct,
            volta_semanal_em: volta,
            medido_semanal_em: medido,
        }
    }

    #[test]
    fn calibra_so_com_cinco_por_cento_ou_mais() {
        assert_eq!(calibrar(10.0, 4.99), None);
        assert_eq!(calibrar(10.0, 0.0), None);
        assert_eq!(calibrar(10.0, 100.5), None);
        assert_eq!(calibrar(0.0, 20.0), None);
        assert_eq!(calibrar(f64::NAN, 20.0), None);
        assert_eq!(calibrar(10.0, 5.0), Some(200.0));
        assert_eq!(calibrar(50.0, 25.0), Some(200.0));
    }

    #[test]
    fn recalcula_quando_a_leitura_muda() {
        let c = Calibracao {
            semanal_usd: 200.0,
            conta_id: "conta-20x-a".into(),
            uso_semanal_pct: 25.0,
            medido_semanal_em: 1_000,
            custo_janela_usd: 50.0,
            calibrado_em: 1_000,
        };
        assert!(leitura_mudou(None, &leitura(25.0, 1_000, None)));
        assert!(!leitura_mudou(Some(&c), &leitura(25.0, 1_000, None)));
        assert!(!leitura_mudou(Some(&c), &leitura(25.04, 1_000, None)));
        assert!(leitura_mudou(Some(&c), &leitura(26.0, 1_000, None)));
        assert!(leitura_mudou(Some(&c), &leitura(25.0, 2_000, None)));
        let mut outra = leitura(25.0, 1_000, None);
        outra.conta_id = "conta-20x-b".into();
        assert!(leitura_mudou(Some(&c), &outra));
    }

    #[test]
    fn cai_para_a_config_e_some_sem_base() {
        let agora = 10_000_000;
        let c = Calibracao {
            semanal_usd: 900.0,
            conta_id: "conta-20x-a".into(),
            uso_semanal_pct: 10.0,
            medido_semanal_em: agora - 100,
            custo_janela_usd: 90.0,
            calibrado_em: agora - 100,
        };
        let b = escolher_base(Some(&c), Some(1_500.0), agora);
        assert_eq!(
            b.as_ref().map(|b| (b.usd, b.fonte)),
            Some((900.0, "calibrado"))
        );
        let velha = Calibracao {
            calibrado_em: agora - VALIDADE_CALIBRACAO_S - 1,
            ..c.clone()
        };
        let b = escolher_base(Some(&velha), Some(1_500.0), agora);
        assert_eq!(
            b.as_ref().map(|b| (b.usd, b.fonte)),
            Some((1_500.0, "config"))
        );
        let b = escolher_base(None, Some(1_500.0), agora);
        assert_eq!(b.map(|b| b.fonte), Some("config"));
        assert_eq!(escolher_base(None, None, agora), None);
        assert_eq!(escolher_base(None, Some(0.0), agora), None);
        assert_eq!(escolher_base(None, Some(-3.0), agora), None);
        assert_eq!(escolher_base(Some(&velha), None, agora), None);
    }

    #[test]
    fn pct_do_turno_sem_base_ou_sem_custo_e_none() {
        let base = Semanal20x {
            usd: 200.0,
            fonte: "config",
            calibrado_em: None,
        };
        assert_eq!(pct_do_turno(0.82, None), None);
        assert_eq!(pct_do_turno(0.0, Some(&base)), None);
        assert_eq!(pct_do_turno(f64::NAN, Some(&base)), None);
        let p = pct_do_turno(0.82, Some(&base)).unwrap_or_default();
        assert!((p - 0.41).abs() < 1e-9, "{p}");
    }

    #[test]
    fn janela_usa_a_volta_semanal_e_so_turnos_com_fim_em() {
        let l = leitura(10.0, 1_000_000, Some(1_200_000));
        assert_eq!(janela_semanal(&l), (1_200_000 - SEMANA_S, 1_000_000));
        let l = leitura(10.0, 1_000_000, None);
        assert_eq!(janela_semanal(&l), (1_000_000 - SEMANA_S, 1_000_000));
        let s = json!({ CAMPO_GASTO_ESTADO: { "turnos_recentes": [
            { "turno": "a", "custo_micros": 100, "fim_em": 500 },
            { "turno": "b", "custo_micros": 200, "fim_em": 900 },
            { "turno": "c", "custo_micros": 400 },
            { "turno": "d", "custo_micros": 800, "fim_em": 2_000 },
        ]}});
        assert_eq!(custo_turnos_na_janela(&s, 500, 1_000), 300);
        assert_eq!(custo_turnos_na_janela(&json!({}), 0, 10), 0);
    }

    #[test]
    fn variantes_20x() {
        assert!(eh_variante_20x("max_20x"));
        assert!(eh_variante_20x(" 20X "));
        assert!(!eh_variante_20x("pro"));
        assert!(!eh_variante_20x(""));
    }
}
