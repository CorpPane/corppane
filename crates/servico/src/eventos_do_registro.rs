//! Leitor único da tabela `registro` (`eventos.db`) para o barramento de eventos do domínio.
//!
//! `ServicoSubida`, `ServicoRegras`, `ServicoRevisaoRisco`, `ServicoComputadores` e a troca de
//! modelo gravam suas ações em `eventos.db::registro` sem segurar referência direta para
//! `ServicoEventos`. Este módulo roda no passo periódico do núcleo (`nucleo_passo`), lê as
//! linhas novas em lote por `id` com cursor persistido em `nucleo.db::servico_meta`, traduz cada
//! ação via `ServicoEventos::traduzir_acao` e emite de forma idempotente antes de `drenar_agendados`.
//!
//! Garantias:
//! 1. **Nada antigo dispara na primeira subida:** quando o cursor ainda não existe em
//!    `servico_meta`, ele nasce em `MAX(registro.id)` e `agendado_id_desde = MAX(agendados.id)`.
//! 2. **Sem duplicação com emissores diretos:** exclui `memoria-disputa` (`ServicoEquipe`) e
//!    `rotina-suspensa` (`ServicoRotinasSo`), que já chamam `ServicoEventos::emitir` diretamente.
//! 3. **Crash-safe e idempotente:** `emitir_do_registro` acorda `agendados` e avança o cursor na
//!    mesma transação `BEGIN IMMEDIATE` em `nucleo.db`, com deduplicação por `registro_id` em
//!    `eventos.db`.
//! 4. **Agendado criado tarde:** agendados novos (`id > agendado_id_desde`) armados para uma
//!    entrega específica que já está `no_ar`, `retirada` ou `falhou` disparam no mesmo passo
//!    (respeitando a regra de autolaço e o teto por hora).

use nucleo_arquivos_eventos::eventos::{
    CursorRegistroEventos, MAX_DISPAROS_HORA, entrega_no_filtro, filtro_bate,
};
use nucleo_arquivos_eventos::texto::cortar_chars;
use serde_json::{Map, Value, json};
use sqlx::{Row, SqlitePool};

use crate::nucleo::estado::NucleoDominio;

/// Chave do cursor na tabela `servico_meta` (`nucleo.db`).
pub const CHAVE_CURSOR_REGISTRO: &str = "eventos_registro_cursor";

/// Máximo de IDs de `registro` percorridos por janela (salta ruído como
/// `credencial.emitida`/`credencial.revogada` em C dentro do SQLite).
const MAX_JANELA_IDS: i64 = 4_000;

/// Máximo de janelas consecutivas em uma única rodada (para drenar rajadas de ruído rápido).
const MAX_JANELAS_POR_PASSO: usize = 4;

/// Máximo de registros úteis traduzidos/emitidos por rodada do passo.
const MAX_REGISTROS_UTEIS_POR_PASSO: i64 = 128;

/// Máximo de agendados tardios reconciliados por rodada do passo.
const MAX_AGENDADOS_TARDIOS_POR_PASSO: i64 = 64;

/// Relatório de uma rodada do leitor de `registro`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RelatorioEventosRegistro {
    /// `true` quando esta rodada apenas inicializou o cursor no topo atual (1ª subida).
    pub inicializado: bool,
    /// Linhas úteis de `registro` lidas nesta rodada.
    pub registros_lidos: usize,
    /// Eventos de domínio efetivamente emitidos nesta rodada.
    pub eventos_emitidos: usize,
    /// Agendados novos criados depois de a entrega já estar encerrada que acordaram nesta rodada.
    pub agendados_tardios_disparados: usize,
}

/// Garante que o cursor exista em `servico_meta`, nascendo no `MAX(registro.id)` e
/// `MAX(agendados.id)` atuais quando ainda ausente (primeira subida da versão).
///
/// Devolve `(cursor, foi_inicializado_agora)`.
pub async fn garantir_cursor_inicial(
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Result<(CursorRegistroEventos, bool), String> {
    if let Some(cur) = ler_cursor(nucleo.pool_nucleo()).await? {
        return Ok((cur, false));
    }

    let max_reg: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM registro")
        .fetch_one(nucleo.pool_eventos())
        .await
        .map_err(|e| format!("ler max(id) de registro: {e}"))?;
    let max_agd: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM agendados")
        .fetch_one(nucleo.pool_nucleo())
        .await
        .map_err(|e| format!("ler max(id) de agendados: {e}"))?;

    let inicial = CursorRegistroEventos {
        ultimo_id: max_reg,
        agendado_id_desde: max_agd,
    };
    let json_inicial =
        serde_json::to_string(&inicial).map_err(|e| format!("serializar cursor inicial: {e}"))?;

    let res = sqlx::query(
        "INSERT OR IGNORE INTO servico_meta (chave, valor_json, atualizado_em) \
         VALUES (?1, ?2, ?3)",
    )
    .bind(CHAVE_CURSOR_REGISTRO)
    .bind(&json_inicial)
    .bind(agora_ms / 1_000)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| format!("gravar cursor inicial: {e}"))?;

    if res.rows_affected() > 0 {
        return Ok((inicial, true));
    }

    // Outra tarefa inseriu concorrentemente entre o SELECT e o INSERT OR IGNORE.
    let cur = ler_cursor(nucleo.pool_nucleo())
        .await?
        .ok_or_else(|| "cursor de eventos sumiu após INSERT OR IGNORE".to_owned())?;
    Ok((cur, false))
}

async fn ler_cursor(pool_nucleo: &SqlitePool) -> Result<Option<CursorRegistroEventos>, String> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT valor_json FROM servico_meta WHERE chave = ?1")
            .bind(CHAVE_CURSOR_REGISTRO)
            .fetch_optional(pool_nucleo)
            .await
            .map_err(|e| format!("ler cursor em servico_meta: {e}"))?;
    match raw {
        None => Ok(None),
        Some(s) => serde_json::from_str::<CursorRegistroEventos>(&s)
            .map(Some)
            .map_err(|e| format!("cursor em servico_meta inválido: {e}")),
    }
}

async fn avancar_cursor_ate(
    pool_nucleo: &SqlitePool,
    novo_ultimo_id: i64,
    agendado_id_desde_padrao: i64,
    agora_ms: i64,
) -> Result<CursorRegistroEventos, String> {
    let mut tx = pool_nucleo
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| format!("abrir tx para avançar cursor: {e}"))?;

    let atual_raw: Option<String> =
        sqlx::query_scalar("SELECT valor_json FROM servico_meta WHERE chave = ?1")
            .bind(CHAVE_CURSOR_REGISTRO)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| format!("ler cursor na tx: {e}"))?;

    let atual = match atual_raw {
        Some(ref js) => serde_json::from_str::<CursorRegistroEventos>(js)
            .map_err(|e| format!("cursor em servico_meta inválido na tx: {e}"))?,
        None => CursorRegistroEventos {
            ultimo_id: 0,
            agendado_id_desde: agendado_id_desde_padrao,
        },
    };

    if atual.ultimo_id >= novo_ultimo_id {
        tx.commit()
            .await
            .map_err(|e| format!("fechar tx de cursor sem avanço: {e}"))?;
        return Ok(atual);
    }

    let proximo = CursorRegistroEventos {
        ultimo_id: novo_ultimo_id,
        agendado_id_desde: atual.agendado_id_desde,
    };
    let json = serde_json::to_string(&proximo)
        .map_err(|e| format!("serializar avanço do cursor: {e}"))?;
    sqlx::query(
        "INSERT INTO servico_meta (chave, valor_json, atualizado_em) VALUES (?1, ?2, ?3) \
         ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
    )
    .bind(CHAVE_CURSOR_REGISTRO)
    .bind(&json)
    .bind(agora_ms / 1_000)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("atualizar cursor em servico_meta: {e}"))?;

    tx.commit()
        .await
        .map_err(|e| format!("commitar avanço do cursor: {e}"))?;
    Ok(proximo)
}

/// Executa uma rodada completa do leitor de `registro` + reconciliação de agendados criados tarde.
pub async fn passo(
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Result<RelatorioEventosRegistro, String> {
    let mut rel = RelatorioEventosRegistro::default();
    let (mut cursor, inicializado) = garantir_cursor_inicial(nucleo, agora_ms).await?;
    if inicializado {
        rel.inicializado = true;
        return Ok(rel);
    }

    // 1. Checagem O(1) no topo da PK de `registro`: sai imediato se nada novo entrou.
    let max_reg: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM registro")
        .fetch_one(nucleo.pool_eventos())
        .await
        .map_err(|e| format!("ler topo de registro: {e}"))?;

    if max_reg > cursor.ultimo_id {
        let teto_uteis = usize::try_from(MAX_REGISTROS_UTEIS_POR_PASSO).unwrap_or(128);
        for _ in 0..MAX_JANELAS_POR_PASSO {
            if cursor.ultimo_id >= max_reg || rel.registros_lidos >= teto_uteis {
                break;
            }
            let restante_uteis = i64::try_from(teto_uteis.saturating_sub(rel.registros_lidos))
                .unwrap_or(1)
                .max(1);
            let alvo_max = max_reg.min(cursor.ultimo_id.saturating_add(MAX_JANELA_IDS));
            let linhas = sqlx::query(
                "SELECT id, email, acao, alvo, detalhe \
                   FROM registro \
                  WHERE id > ?1 AND id <= ?2 \
                    AND acao IN ( \
                        'entregue', \
                        'duvida', 'resposta', \
                        'entrega', 'aprovar', 'aprovar-auto', \
                        'subida', 'subida-release', 'subida-falhou', 'subida-lote-falhou', \
                        'entrega-no-ar', 'entrega-dispensar', \
                        'revisao-aprovado', 'revisao-ajustes', 'revisao-bloqueado', \
                        'atualizar', 'troca-modelo', \
                        'computador-site-criar', 'site-criar', 'computador-cookies' \
                    ) \
                    AND (acao != 'atualizar' OR detalhe IN ('concluida', 'esperando')) \
                  ORDER BY id ASC \
                  LIMIT ?3",
            )
            .bind(cursor.ultimo_id)
            .bind(alvo_max)
            .bind(restante_uteis)
            .fetch_all(nucleo.pool_eventos())
            .await
            .map_err(|e| format!("ler lote de registro: {e}"))?;

            let lote_cheio = i64::try_from(linhas.len()).unwrap_or(i64::MAX) >= restante_uteis;

            for row in linhas {
                let id: i64 = row.try_get("id").map_err(|e| e.to_string())?;
                let email: String = row.try_get("email").map_err(|e| e.to_string())?;
                let acao: String = row.try_get("acao").map_err(|e| e.to_string())?;
                let alvo: String = row.try_get("alvo").map_err(|e| e.to_string())?;
                let detalhe: String = row.try_get("detalhe").map_err(|e| e.to_string())?;

                rel.registros_lidos += 1;
                let traduzidos = nucleo
                    .eventos
                    .traduzir_acao(&email, &acao, &alvo, &detalhe)
                    .await
                    .map_err(|e| format!("traduzir registro #{id} ({acao}): {}", e.mensagem))?;

                if traduzidos.is_empty() {
                    cursor = avancar_cursor_ate(
                        nucleo.pool_nucleo(),
                        id,
                        cursor.agendado_id_desde,
                        agora_ms,
                    )
                    .await?;
                } else {
                    let emitidos = nucleo
                        .eventos
                        .emitir_do_registro(
                            CHAVE_CURSOR_REGISTRO,
                            id,
                            cursor.agendado_id_desde,
                            &email,
                            &traduzidos,
                            agora_ms,
                        )
                        .await
                        .map_err(|e| format!("emitir registro #{id} ({acao}): {}", e.mensagem))?;
                    rel.eventos_emitidos += emitidos.len();
                    cursor.ultimo_id = cursor.ultimo_id.max(id);
                }
            }

            if !lote_cheio && alvo_max > cursor.ultimo_id {
                cursor = avancar_cursor_ate(
                    nucleo.pool_nucleo(),
                    alvo_max,
                    cursor.agendado_id_desde,
                    agora_ms,
                )
                .await?;
            }
            if lote_cheio {
                break;
            }
        }
    }

    // 2. Reconciliação de agendados criados depois de a entrega já estar encerrada.
    rel.agendados_tardios_disparados =
        reconciliar_agendados_entrega_encerrada(nucleo, cursor.agendado_id_desde, agora_ms).await?;

    Ok(rel)
}

fn evento_para_entrega_encerrada(padrao: &str, estado_entrega: &str) -> Option<&'static str> {
    match (padrao, estado_entrega) {
        ("entrega.no_ar", "no_ar") => Some("entrega.no_ar"),
        ("entrega.no_ar", "retirada") => Some("entrega.retirada"),
        ("entrega.retirada", "retirada") => Some("entrega.retirada"),
        ("entrega.falhou", "falhou") => Some("entrega.falhou"),
        ("entrega.*", "no_ar") => Some("entrega.no_ar"),
        ("entrega.*", "retirada") => Some("entrega.retirada"),
        ("entrega.*", "falhou") => Some("entrega.falhou"),
        _ => None,
    }
}

async fn encerrada_pela_propria_conversa(
    pool_eventos: &SqlitePool,
    email: &str,
    entrega_id: i64,
    estado_de: &str,
    lote: Option<i64>,
) -> bool {
    if lote.is_some() || estado_de == "pessoa" {
        return false;
    }
    let ultima_acao: Option<String> = sqlx::query_scalar(
        "SELECT acao FROM registro \
          WHERE email = ?1 AND alvo = ?2 \
            AND acao IN ('subida', 'subida-release', 'entrega-no-ar', 'entrega-dispensar', 'subida-falhou') \
          ORDER BY id DESC LIMIT 1",
    )
    .bind(email)
    .bind(entrega_id.to_string())
    .fetch_optional(pool_eventos)
    .await
    .ok()
    .flatten();
    ultima_acao.as_deref() == Some("subida")
}

async fn ultimo_evento_id_da_entrega(
    pool_eventos: &SqlitePool,
    email: &str,
    nome_ev: &str,
    entrega_id: i64,
) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM eventos \
          WHERE email = ?1 AND nome = ?2 AND origem = 'app' \
            AND json_extract(dados, '$.entrega') = ?3 \
          ORDER BY id DESC LIMIT 1",
    )
    .bind(email)
    .bind(nome_ev)
    .bind(entrega_id)
    .fetch_optional(pool_eventos)
    .await
    .ok()
    .flatten()
    .unwrap_or(0)
}

async fn reconciliar_agendados_entrega_encerrada(
    nucleo: &NucleoDominio,
    agendado_id_desde: i64,
    agora_ms: i64,
) -> Result<usize, String> {
    let linhas = sqlx::query(
        "SELECT id, email, conversa_id, evento, evento_filtro \
           FROM agendados \
          WHERE id > ?1 \
            AND estado = 'armado' \
            AND vezes = 0 \
            AND ultimo_em IS NULL \
            AND evento_dados = '' \
            AND evento IN ('entrega.no_ar', 'entrega.retirada', 'entrega.falhou', 'entrega.*') \
          ORDER BY id ASC \
          LIMIT ?2",
    )
    .bind(agendado_id_desde)
    .bind(MAX_AGENDADOS_TARDIOS_POR_PASSO)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| format!("buscar agendados tardios de entrega: {e}"))?;

    let mut disparados = 0usize;
    for row in linhas {
        let agd_id: i64 = row.try_get("id").map_err(|e| e.to_string())?;
        let email: String = row.try_get("email").map_err(|e| e.to_string())?;
        let agd_conv: Option<i64> = row.try_get("conversa_id").map_err(|e| e.to_string())?;
        let padrao: String = row.try_get("evento").map_err(|e| e.to_string())?;
        let filtro_json: String = row.try_get("evento_filtro").map_err(|e| e.to_string())?;

        let Some(entrega_id) = entrega_no_filtro(&filtro_json) else {
            continue;
        };

        let ent = sqlx::query(
            "SELECT id, produto, branch, sha, conversa_id, estado, estado_de, lote, \
                    COALESCE(fim_em, atualizado_em) AS encerrado_em \
               FROM entregas \
              WHERE id = ?1 AND email = ?2 \
              LIMIT 1",
        )
        .bind(entrega_id)
        .bind(&email)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| format!("buscar entrega #{entrega_id} para agendado #{agd_id}: {e}"))?;

        let Some(er) = ent else {
            continue;
        };
        let produto: String = er.try_get("produto").map_err(|e| e.to_string())?;
        let branch: String = er.try_get("branch").map_err(|e| e.to_string())?;
        let sha: String = er.try_get("sha").map_err(|e| e.to_string())?;
        let ent_conv: i64 = er.try_get("conversa_id").map_err(|e| e.to_string())?;
        let estado: String = er.try_get("estado").map_err(|e| e.to_string())?;
        let estado_de: String = er.try_get("estado_de").map_err(|e| e.to_string())?;
        let lote: Option<i64> = er.try_get("lote").map_err(|e| e.to_string())?;
        let encerrado_em: i64 = er.try_get("encerrado_em").unwrap_or(agora_ms);

        let Some(nome_ev) = evento_para_entrega_encerrada(&padrao, &estado) else {
            continue;
        };

        let mut dados = Map::new();
        dados.insert("entrega".to_owned(), Value::from(entrega_id));
        dados.insert("produto".to_owned(), Value::from(produto.clone()));
        dados.insert("branch".to_owned(), Value::from(branch.clone()));
        dados.insert("sha".to_owned(), Value::from(cortar_chars(&sha, 12, false)));
        dados.insert("conversa".to_owned(), Value::from(ent_conv));
        dados.insert("ja_encerrada".to_owned(), Value::from(true));
        if estado == "retirada"
            && let Some((sub_id, sub_estado)) = nucleo
                .eventos
                .buscar_entrega_substituta(&email, &produto, &branch, entrega_id)
                .await
        {
            dados.insert("substituta".to_owned(), Value::from(sub_id));
            dados.insert("substituta_estado".to_owned(), Value::from(sub_estado));
        }

        if !filtro_bate(&filtro_json, &dados) {
            continue;
        }

        if agd_conv == Some(ent_conv)
            && ent_conv > 0
            && encerrada_pela_propria_conversa(
                nucleo.pool_eventos(),
                &email,
                entrega_id,
                &estado_de,
                lote,
            )
            .await
        {
            continue;
        }

        if nucleo
            .eventos
            .disparos_na_ultima_hora(agd_id, agora_ms)
            .await
            >= MAX_DISPAROS_HORA
        {
            continue;
        }

        let ev_id =
            ultimo_evento_id_da_entrega(nucleo.pool_eventos(), &email, nome_ev, entrega_id).await;
        let payload = json!({
            "id": ev_id,
            "nome": nome_ev,
            "em": if encerrado_em > 0 { encerrado_em } else { agora_ms },
            "dados": Value::Object(dados),
        });
        let res = sqlx::query(
            "UPDATE agendados \
                SET estado = 'agendado', quando = ?1, evento_dados = ?2, atualizado_em = ?1 \
              WHERE id = ?3 AND estado = 'armado' AND vezes = 0 AND evento_dados = ''",
        )
        .bind(agora_ms)
        .bind(payload.to_string())
        .bind(agd_id)
        .execute(nucleo.pool_nucleo())
        .await
        .map_err(|e| format!("disparar agendado tardio #{agd_id}: {e}"))?;
        if res.rows_affected() > 0 {
            disparados += 1;
        }
    }

    Ok(disparados)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use nucleo_agenda::agendados::{ConversaAgenda, EntradaAgendarChat, PessoaAgenda};
    use nucleo_regras::regras::AreaDefinicao;
    use nucleo_subir::release::{
        AcaoMudarEntrega, DadosLoteNasceu, EntradaAprovarLote, EntradaDeclararEntrega,
        EntradaSubidaChat,
    };
    use serde_json::{Map, Value, json};

    use super::*;
    use crate::config::{Config, Limites, Papel, TipoAtor, Token};
    use crate::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, agora_ms, sha256_hex};
    use crate::nucleo::passo::{
        EntregaConversa, EnviadorConversa, FutEntrega, PedidoEntregaConversa,
        executar_passo_com_entrega,
    };
    use crate::retencao::Retencao;
    use crate::{Srv, montar_app};

    const EMAIL: &str = "ana@exemplo.com";

    struct EnviadorGravador {
        chamadas: Mutex<Vec<PedidoEntregaConversa>>,
    }

    impl EnviadorGravador {
        fn novo() -> Self {
            Self {
                chamadas: Mutex::new(Vec::new()),
            }
        }

        fn pedidos(&self) -> Vec<PedidoEntregaConversa> {
            self.chamadas.lock().unwrap().clone()
        }
    }

    impl EnviadorConversa for EnviadorGravador {
        fn entregar<'a>(&'a self, pedido: &'a PedidoEntregaConversa) -> FutEntrega<'a> {
            Box::pin(async move {
                self.chamadas.lock().unwrap().push(pedido.clone());
                EntregaConversa::Aceita
            })
        }
    }

    struct Amb {
        nucleo: Arc<NucleoDominio>,
        pasta_n2: std::path::PathBuf,
        srv: Arc<Srv>,
        _app: axum::Router,
        _dir: tempfile::TempDir,
    }

    impl Amb {
        async fn abrir() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let pasta_srv = dir.path().join("srv");
            let pasta_n2 = dir.path().join("n2");
            std::fs::create_dir_all(&pasta_srv).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let trabalho = pasta_n2.join("areas").join("trabalho");
            std::fs::create_dir_all(trabalho.join("operacao").join("tarefas")).unwrap();
            std::fs::create_dir_all(trabalho.join("scripts")).unwrap();
            std::fs::write(trabalho.join("scripts").join("tarefas.mjs"), "// stub\n").unwrap();

            let cfg = Config {
                pasta_dados: pasta_srv.clone(),
                endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                nome_publico: "localhost".to_owned(),
                endereco_publico: None,
                certificado: pasta_srv.join("dummy.crt"),
                chave_tls: pasta_srv.join("dummy.key"),
                endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                validade_conexao_s: 600,
                validade_codigo_s: 600,
                prazo_comando_s: 30,
                prazo_abrir_s: 60,
                token: vec![Token {
                    resumo: format!("sha256:{}", sha256_hex("tok-evt-ana-0123456789abcdef")),
                    pessoa: EMAIL.to_owned(),
                    nome: "Ana".to_owned(),
                    papel: Papel::Administrador,
                    tipo_ator: TipoAtor::Pessoa,
                    escopos: Vec::new(),
                }],
                origens_permitidas: vec!["https://tela.exemplo".to_owned()],
                limites: Limites::default(),
                proxy_confiavel: None,
                tls_consumo: None,
                servidor_ferramentas: Vec::new(),
                introspeccao_resumo: None,
                validade_credencial_s: 600,
                retencao: Retencao::default(),
                pasta_ativos: None,
                raiz_areas: None,
                raizes_proibidas_extras: Vec::new(),
                area_padrao: None,
                area: Vec::new(),
                navegador: Default::default(),
                terminal: Default::default(),
                apps: Default::default(),
                origens_apps_permitidas: Vec::new(),
                instalacao: Default::default(),
                gasto: Default::default(),
                distribuicao: Default::default(),
                permitir_token_pessoa_teste: true,
                cadernos: Default::default(),
            };
            let srv = Srv::novo(cfg).unwrap();
            let nucleo = Self::construir_nucleo(&srv, &pasta_n2).await;
            let app = montar_app(Arc::clone(&srv), Some(Arc::clone(&nucleo)));
            Self {
                nucleo,
                pasta_n2,
                srv,
                _app: app,
                _dir: dir,
            }
        }

        async fn construir_nucleo(srv: &Arc<Srv>, pasta_n2: &std::path::Path) -> Arc<NucleoDominio> {
            let trabalho = pasta_n2.join("areas").join("trabalho");
            let mut cfg_n2 = ConfigNucleoDominio::padrao(pasta_n2.to_path_buf());
            cfg_n2.areas = vec![AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: trabalho.to_string_lossy().into_owned(),
                membros: Vec::new(),
            }];
            let nucleo =
                NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &[], &[])
                    .await
                    .unwrap();
            nucleo
                .areas_srv
                .registrar_identidade(EMAIL, EMAIL, Some("ana"), agora_ms())
                .await
                .unwrap();
            // Garante a linha da pessoa em `pessoas` (necessária em `ServicoSubida`).
            sqlx::query(
                "INSERT OR IGNORE INTO pessoas (email, nome, usuario, subida_release, criado_em, visto_em) \
                 VALUES (?1, 'Ana', 'ana', 1, ?2, ?2)",
            )
            .bind(EMAIL)
            .bind(agora_ms())
            .execute(nucleo.pool_nucleo())
            .await
            .unwrap();
            nucleo
        }

        async fn reiniciar(&mut self) {
            let novo = Self::construir_nucleo(&self.srv, &self.pasta_n2).await;
            self._app = montar_app(Arc::clone(&self.srv), Some(Arc::clone(&novo)));
            self.nucleo = novo;
        }
    }

    fn pessoa(via: &str) -> PessoaAgenda {
        PessoaAgenda {
            email: EMAIL.to_owned(),
            nome: "Ana".to_owned(),
            via: via.to_owned(),
            usuario: "ana".to_owned(),
            eh_ponte: false,
        }
    }

    async fn inserir_conversa(pool: &SqlitePool, sessao: &str, titulo: &str, agora: i64) -> ConversaAgenda {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO conversas (email, titulo, area, area_trabalho, estado, agente, sessao, cwd, orquestrada, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'corppane/evt', 'trabalho', 'ativa', 'claude', ?3, '/tmp', 1, ?4, ?4) RETURNING id",
        )
        .bind(EMAIL)
        .bind(titulo)
        .bind(sessao)
        .bind(agora)
        .fetch_one(pool)
        .await
        .unwrap();
        ConversaAgenda {
            id,
            email: EMAIL.to_owned(),
            estado: "ativa".to_owned(),
            titulo: titulo.to_owned(),
            area: "corppane/evt".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            funcionario_id: None,
            agente: "claude".to_owned(),
            sessao: Some(sessao.to_owned()),
            cwd: "/tmp".to_owned(),
            orquestrada: true,
        }
    }

    fn filtro_entrega(entrega_id: i64) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("entrega".to_owned(), Value::from(entrega_id));
        m
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn entrega_no_ar_via_orq_subida_acorda_conversa_dona_uma_vez_so() {
        let amb = Amb::abrir().await;
        let t = agora_ms();
        // Inicializa o cursor (simula versão já no ar)
        let (_, init) = garantir_cursor_inicial(&amb.nucleo, t).await.unwrap();
        assert!(init);

        let conv_dona = inserir_conversa(amb.nucleo.pool_nucleo(), "sess-dona-1", "Dona 1", t).await;
        let p_chat = pessoa("chat");
        let p_tela = pessoa("tela");
        let p_srv = pessoa("servidor");

        // 1. Conversa dona declara entrega para `@release`
        let decl = amb
            .nucleo
            .subida
            .declarar_entrega_pelo_chat(
                &p_chat,
                conv_dona.id,
                &EntradaDeclararEntrega {
                    produto: "bot-do-afiliado".to_owned(),
                    repo: "produtos/bot-do-afiliado".to_owned(),
                    branch: "fix/evt-no-ar".to_owned(),
                    sha: "1111222233334444".to_owned(),
                    muda: "Ajuste no webhook".to_owned(),
                    alvo: "bot-do-afiliado".to_owned(),
                    testes: "ok".to_owned(),
                    migracao: String::new(),
                    sobe: "release".to_owned(),
                },
                t + 10,
            )
            .await
            .unwrap();

        // 2. Conversa dona arma `orq_agendar` para `entrega.no_ar` dessa entrega
        let agd = amb
            .nucleo
            .agendados
            .agendar_pelo_chat(
                &p_chat,
                &conv_dona,
                &EntradaAgendarChat {
                    texto: Some("Conferir bot-do-afiliado pós-deploy".to_owned()),
                    evento: Some("entrega.no_ar".to_owned()),
                    filtro: Some(filtro_entrega(decl.entrega)),
                    uma_vez: Some(true),
                    ..Default::default()
                },
                t + 20,
            )
            .await
            .unwrap();

        // 3. Aprova lote e @release marca `no_ar` pelo mesmo caminho do `orq_subida`
        let lote_id = amb
            .nucleo
            .subida
            .aprovar_lote(
                &p_tela,
                &EntradaAprovarLote {
                    entregas: vec![decl.entrega],
                    auto: false,
                },
                t + 30,
            )
            .await
            .unwrap();
        amb.nucleo
            .subida
            .lote_nasceu(
                &p_srv,
                lote_id,
                &DadosLoteNasceu {
                    agente: "claude".to_owned(),
                    sessao: "sess-release-1".to_owned(),
                    cwd: Some("/tmp".to_owned()),
                    titulo: Some("Subida #1".to_owned()),
                    modelo: None,
                    area_trabalho: Some("trabalho".to_owned()),
                },
                t + 40,
            )
            .await
            .unwrap();
        let sub = amb
            .nucleo
            .subida
            .subida_pelo_chat(
                &p_chat,
                "sess-release-1",
                &EntradaSubidaChat {
                    entrega: decl.entrega,
                    situacao: "no_ar".to_owned(),
                    resultado: "versão nova servindo".to_owned(),
                    lote: Some(lote_id),
                },
                t + 50,
            )
            .await
            .unwrap();
        assert_eq!(sub.estado, "no_ar");

        // 4. Passo periódico lê `registro`, emite `entrega.no_ar` e entrega o lembrete à dona
        let env = EnviadorGravador::novo();
        let rel = executar_passo_com_entrega(&amb.nucleo, t + 100, Some(&env)).await;
        assert!(rel.erros.is_empty(), "{:?}", rel.erros);
        assert!(rel.eventos_registro_emitidos >= 1);
        assert_eq!(rel.agendados_conversa_entregues, 1);

        let pedidos = env.pedidos();
        assert_eq!(pedidos.len(), 1);
        assert_eq!(pedidos[0].agendado_id, agd.agendado);
        assert_eq!(pedidos[0].sessao, "sess-dona-1");
        assert!(pedidos[0].texto.contains("<evento nome=\"entrega.no_ar\">"));
        assert!(pedidos[0].texto.contains(&format!("\"entrega\":{}", decl.entrega)));

        let (est, vezes): (String, i64) =
            sqlx::query_as("SELECT estado, vezes FROM agendados WHERE id = ?1")
                .bind(agd.agendado)
                .fetch_one(amb.nucleo.pool_nucleo())
                .await
                .unwrap();
        assert_eq!((est.as_str(), vezes), ("mandado", 1));

        // 5. Novos passos não disparam uma segunda vez
        let rel2 = executar_passo_com_entrega(&amb.nucleo, t + 20_000, Some(&env)).await;
        assert!(rel2.erros.is_empty(), "{:?}", rel2.erros);
        assert_eq!(env.pedidos().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reinicio_no_meio_nao_repete_nem_perde() {
        let mut amb = Amb::abrir().await;
        let t = agora_ms();
        let (_, _) = garantir_cursor_inicial(&amb.nucleo, t).await.unwrap();

        let conv = inserir_conversa(amb.nucleo.pool_nucleo(), "sess-dona-2", "Dona 2", t).await;
        let p_chat = pessoa("chat");
        let p_tela = pessoa("tela");
        let p_srv = pessoa("servidor");

        let decl = amb
            .nucleo
            .subida
            .declarar_entrega_pelo_chat(
                &p_chat,
                conv.id,
                &EntradaDeclararEntrega {
                    produto: "corppane".to_owned(),
                    repo: "projetos/orquestrador-nucleo".to_owned(),
                    branch: "fix/crash-meio".to_owned(),
                    sha: "aaaa1111bbbb2222".to_owned(),
                    muda: "Teste de queda".to_owned(),
                    alvo: "corppane-servico@prod".to_owned(),
                    testes: "ok".to_owned(),
                    migracao: String::new(),
                    sobe: "release".to_owned(),
                },
                t + 10,
            )
            .await
            .unwrap();
        let agd = amb
            .nucleo
            .agendados
            .agendar_pelo_chat(
                &p_chat,
                &conv,
                &EntradaAgendarChat {
                    texto: Some("Conferir após reinício".to_owned()),
                    evento: Some("entrega.no_ar".to_owned()),
                    filtro: Some(filtro_entrega(decl.entrega)),
                    uma_vez: Some(true),
                    ..Default::default()
                },
                t + 20,
            )
            .await
            .unwrap();

        let lote_id = amb
            .nucleo
            .subida
            .aprovar_lote(
                &p_tela,
                &EntradaAprovarLote {
                    entregas: vec![decl.entrega],
                    auto: false,
                },
                t + 30,
            )
            .await
            .unwrap();
        amb.nucleo
            .subida
            .lote_nasceu(
                &p_srv,
                lote_id,
                &DadosLoteNasceu {
                    agente: "claude".to_owned(),
                    sessao: "sess-release-2".to_owned(),
                    cwd: Some("/tmp".to_owned()),
                    titulo: Some("Subida #2".to_owned()),
                    modelo: None,
                    area_trabalho: Some("trabalho".to_owned()),
                },
                t + 40,
            )
            .await
            .unwrap();
        amb.nucleo
            .subida
            .subida_pelo_chat(
                &p_chat,
                "sess-release-2",
                &EntradaSubidaChat {
                    entrega: decl.entrega,
                    situacao: "no_ar".to_owned(),
                    resultado: "no ar".to_owned(),
                    lote: Some(lote_id),
                },
                t + 50,
            )
            .await
            .unwrap();

        // A) Simula queda entre gravar em `eventos.db` e avançar cursor/acordar em `nucleo.db`:
        //    pega o `id` real do registro `subida-release` e pré-insere o evento com `disparos = 0`.
        let reg_id: i64 = sqlx::query_scalar(
            "SELECT id FROM registro WHERE acao = 'subida-release' AND alvo = ?1 ORDER BY id DESC LIMIT 1",
        )
        .bind(decl.entrega.to_string())
        .fetch_one(amb.nucleo.pool_eventos())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO eventos (email, nome, dados, origem, conversa_id, disparos, em) \
             VALUES (?1, 'entrega.no_ar', ?2, 'app', NULL, 0, ?3)",
        )
        .bind(EMAIL)
        .bind(
            json!({
                "entrega": decl.entrega,
                "produto": "corppane",
                "branch": "fix/crash-meio",
                "sha": "aaaa1111bbbb",
                "conversa": conv.id,
                "registro_id": reg_id,
            })
            .to_string(),
        )
        .bind(t + 55)
        .execute(amb.nucleo.pool_eventos())
        .await
        .unwrap();

        // B) Reinicia o serviço e roda o passo sem enviador ainda (simula nova queda entre
        //    acordar `agendado` + gravar cursor e entregar à sessão).
        amb.reiniciar().await;
        let rel1 = executar_passo_com_entrega(&amb.nucleo, t + 100, None).await;
        assert!(rel1.erros.is_empty(), "{:?}", rel1.erros);

        let qtd_ev_no_ar: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM eventos WHERE nome = 'entrega.no_ar' AND json_extract(dados, '$.entrega') = ?1",
        )
        .bind(decl.entrega)
        .fetch_one(amb.nucleo.pool_eventos())
        .await
        .unwrap();
        assert_eq!(qtd_ev_no_ar, 1, "não duplica evento após queda entre bancos");

        let est_meio: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
            .bind(agd.agendado)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
        assert_eq!(est_meio, "agendado");

        // C) Segundo reinício, agora com enviador ligado (depois da janela de retenção):
        //    entrega uma única vez e não perde nem repete.
        amb.reiniciar().await;
        let env = EnviadorGravador::novo();
        let rel2 = executar_passo_com_entrega(&amb.nucleo, t + 100 + 3 * 60_000, Some(&env)).await;
        assert!(rel2.erros.is_empty(), "{:?}", rel2.erros);
        assert_eq!(rel2.eventos_registro_emitidos, 0, "cursor já passou, não reemite");
        assert_eq!(env.pedidos().len(), 1);
        assert_eq!(env.pedidos()[0].agendado_id, agd.agendado);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn primeira_subida_com_registro_cheio_nao_dispara_nada_antigo() {
        let amb = Amb::abrir().await;
        let t = agora_ms();
        let conv = inserir_conversa(amb.nucleo.pool_nucleo(), "sess-velha", "Velha", t - 10_000).await;
        let p_chat = pessoa("chat");
        let p_tela = pessoa("tela");
        let p_srv = pessoa("servidor");

        // Simula cenário de produção ANTES da subida desta versão:
        // entrega antiga já foi ao ar (gravou `registro`) e agendado antigo ficou `armado`.
        let decl_antiga = amb
            .nucleo
            .subida
            .declarar_entrega_pelo_chat(
                &p_chat,
                conv.id,
                &EntradaDeclararEntrega {
                    produto: "nota-do-afiliado".to_owned(),
                    repo: "produtos/nota-do-afiliado".to_owned(),
                    branch: "fix/velha".to_owned(),
                    sha: "9999888877776666".to_owned(),
                    muda: "Entrega antiga".to_owned(),
                    alvo: "nota".to_owned(),
                    testes: "ok".to_owned(),
                    migracao: String::new(),
                    sobe: "release".to_owned(),
                },
                t - 5_000,
            )
            .await
            .unwrap();
        let agd_antigo = amb
            .nucleo
            .agendados
            .agendar_pelo_chat(
                &p_chat,
                &conv,
                &EntradaAgendarChat {
                    texto: Some("Lembrete antigo de 16/12".to_owned()),
                    evento: Some("entrega.no_ar".to_owned()),
                    filtro: Some(filtro_entrega(decl_antiga.entrega)),
                    uma_vez: Some(true),
                    ..Default::default()
                },
                t - 4_000,
            )
            .await
            .unwrap();
        let lote_antigo = amb
            .nucleo
            .subida
            .aprovar_lote(
                &p_tela,
                &EntradaAprovarLote {
                    entregas: vec![decl_antiga.entrega],
                    auto: false,
                },
                t - 3_000,
            )
            .await
            .unwrap();
        amb.nucleo
            .subida
            .lote_nasceu(
                &p_srv,
                lote_antigo,
                &DadosLoteNasceu {
                    agente: "claude".to_owned(),
                    sessao: "sess-rel-antigo".to_owned(),
                    cwd: Some("/tmp".to_owned()),
                    titulo: Some("Subida antiga".to_owned()),
                    modelo: None,
                    area_trabalho: Some("trabalho".to_owned()),
                },
                t - 2_000,
            )
            .await
            .unwrap();
        amb.nucleo
            .subida
            .subida_pelo_chat(
                &p_chat,
                "sess-rel-antigo",
                &EntradaSubidaChat {
                    entrega: decl_antiga.entrega,
                    situacao: "no_ar".to_owned(),
                    resultado: "subiu antes do patch".to_owned(),
                    lote: Some(lote_antigo),
                },
                t - 1_000,
            )
            .await
            .unwrap();

        // Primeira subida (sem cursor ainda em `servico_meta`): NADA antigo dispara!
        let env = EnviadorGravador::novo();
        let rel1 = executar_passo_com_entrega(&amb.nucleo, t, Some(&env)).await;
        assert!(rel1.erros.is_empty(), "{:?}", rel1.erros);
        assert_eq!(rel1.eventos_registro_emitidos, 0);
        assert_eq!(rel1.agendados_tardios_disparados, 0);
        assert!(env.pedidos().is_empty());

        // Segundo passo: agendado antigo segue intocado (id <= agendado_id_desde)
        let rel2 = executar_passo_com_entrega(&amb.nucleo, t + 15_000, Some(&env)).await;
        assert!(rel2.erros.is_empty(), "{:?}", rel2.erros);
        assert!(env.pedidos().is_empty());

        let est_antigo: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
            .bind(agd_antigo.agendado)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
        assert_eq!(est_antigo, "armado");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn entrega_retirada_ou_refeita_acorda_quem_esperava() {
        let amb = Amb::abrir().await;
        let t = agora_ms();
        let (_, _) = garantir_cursor_inicial(&amb.nucleo, t).await.unwrap();

        let conv_a = inserir_conversa(amb.nucleo.pool_nucleo(), "sess-ret-a", "Conv A", t).await;
        let conv_b = inserir_conversa(amb.nucleo.pool_nucleo(), "sess-ret-b", "Conv B", t).await;
        let conv_gen =
            inserir_conversa(amb.nucleo.pool_nucleo(), "sess-ret-gen", "Conv Genérica", t).await;
        let p_chat = pessoa("chat");
        let p_tela = pessoa("tela");

        // Entrega #1 (como #2069) declarada pela Conv A
        let ent1 = amb
            .nucleo
            .subida
            .declarar_entrega_pelo_chat(
                &p_chat,
                conv_a.id,
                &EntradaDeclararEntrega {
                    produto: "corppane".to_owned(),
                    repo: "projetos/orquestrador-nucleo".to_owned(),
                    branch: "fix/cota-rearma".to_owned(),
                    sha: "1111aaaa2222bbbb".to_owned(),
                    muda: "Correção original".to_owned(),
                    alvo: "corppane".to_owned(),
                    testes: "ok".to_owned(),
                    migracao: String::new(),
                    sobe: "release".to_owned(),
                },
                t + 10,
            )
            .await
            .unwrap();
        let agd_esp = amb
            .nucleo
            .agendados
            .agendar_pelo_chat(
                &p_chat,
                &conv_a,
                &EntradaAgendarChat {
                    texto: Some("Conferir #ent1".to_owned()),
                    evento: Some("entrega.no_ar".to_owned()),
                    filtro: Some(filtro_entrega(ent1.entrega)),
                    uma_vez: Some(true),
                    ..Default::default()
                },
                t + 20,
            )
            .await
            .unwrap();

        // Agendado genérico por produto (NÃO deve acordar na retirada)
        let mut filtro_prod = Map::new();
        filtro_prod.insert("produto".to_owned(), Value::from("corppane"));
        let agd_gen = amb
            .nucleo
            .agendados
            .agendar_pelo_chat(
                &p_chat,
                &conv_gen,
                &EntradaAgendarChat {
                    texto: Some("Qualquer subida do corppane".to_owned()),
                    evento: Some("entrega.no_ar".to_owned()),
                    filtro: Some(filtro_prod),
                    uma_vez: Some(true),
                    ..Default::default()
                },
                t + 25,
            )
            .await
            .unwrap();

        // Entrega #2 (como #2179) refeita no mesmo produto/branch pela Conv B e marcada pronta
        let ent2 = amb
            .nucleo
            .subida
            .declarar_entrega_pelo_chat(
                &p_chat,
                conv_b.id,
                &EntradaDeclararEntrega {
                    produto: "corppane".to_owned(),
                    repo: "projetos/orquestrador-nucleo".to_owned(),
                    branch: "fix/cota-rearma".to_owned(),
                    sha: "3333cccc4444dddd".to_owned(),
                    muda: "Correção refeita".to_owned(),
                    alvo: "corppane".to_owned(),
                    testes: "ok".to_owned(),
                    migracao: String::new(),
                    sobe: "release".to_owned(),
                },
                t + 30,
            )
            .await
            .unwrap();

        // Entrega #1 é dispensada pela tela (`entrega-dispensar` -> `retirada`)
        amb.nucleo
            .subida
            .mudar_entrega(&p_tela, ent1.entrega, AcaoMudarEntrega::Dispensar, t + 40)
            .await
            .unwrap();

        let env = EnviadorGravador::novo();
        let rel = executar_passo_com_entrega(&amb.nucleo, t + 100, Some(&env)).await;
        assert!(rel.erros.is_empty(), "{:?}", rel.erros);

        let pedidos = env.pedidos();
        assert_eq!(pedidos.len(), 1);
        assert_eq!(pedidos[0].agendado_id, agd_esp.agendado);
        assert_eq!(pedidos[0].sessao, "sess-ret-a");
        assert!(pedidos[0].texto.contains("<evento nome=\"entrega.retirada\">"));
        assert!(
            pedidos[0]
                .texto
                .contains(&format!("\"substituta\":{}", ent2.entrega)),
            "payload deve apontar a entrega substituta: {}",
            pedidos[0].texto
        );

        let est_gen: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
            .bind(agd_gen.agendado)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
        assert_eq!(est_gen, "armado");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acao_da_propria_conversa_nao_acorda_ela_mesma() {
        let amb = Amb::abrir().await;
        let t = agora_ms();
        let (_, _) = garantir_cursor_inicial(&amb.nucleo, t).await.unwrap();

        let conv_dona = inserir_conversa(amb.nucleo.pool_nucleo(), "sess-auto-a", "Dona", t).await;
        let conv_outra =
            inserir_conversa(amb.nucleo.pool_nucleo(), "sess-auto-b", "Outra", t).await;
        let p_chat = pessoa("chat");

        let decl = amb
            .nucleo
            .subida
            .declarar_entrega_pelo_chat(
                &p_chat,
                conv_dona.id,
                &EntradaDeclararEntrega {
                    produto: "painel-do-afiliado".to_owned(),
                    repo: "produtos/painel-do-afiliado".to_owned(),
                    branch: "fix/autolaco".to_owned(),
                    sha: "5555666677778888".to_owned(),
                    muda: "Subida pela dona".to_owned(),
                    alvo: "painel".to_owned(),
                    testes: "ok".to_owned(),
                    migracao: String::new(),
                    sobe: "dona".to_owned(),
                },
                t + 10,
            )
            .await
            .unwrap();

        // A própria conversa dona arma um agendado para a entrega dela
        let agd_dona = amb
            .nucleo
            .agendados
            .agendar_pelo_chat(
                &p_chat,
                &conv_dona,
                &EntradaAgendarChat {
                    texto: Some("Não deve acordar a dona".to_owned()),
                    evento: Some("entrega.no_ar".to_owned()),
                    filtro: Some(filtro_entrega(decl.entrega)),
                    uma_vez: Some(true),
                    ..Default::default()
                },
                t + 20,
            )
            .await
            .unwrap();

        // Outra conversa também espera essa mesma entrega
        let agd_outra = amb
            .nucleo
            .agendados
            .agendar_pelo_chat(
                &p_chat,
                &conv_outra,
                &EntradaAgendarChat {
                    texto: Some("Outra conversa deve acordar".to_owned()),
                    evento: Some("entrega.no_ar".to_owned()),
                    filtro: Some(filtro_entrega(decl.entrega)),
                    uma_vez: Some(true),
                    ..Default::default()
                },
                t + 25,
            )
            .await
            .unwrap();

        // A PRÓPRIA conversa dona chama `orq_subida` (sem lote -> grava `acao = 'subida'`)
        amb.nucleo
            .subida
            .subida_pelo_chat(
                &p_chat,
                "sess-auto-a",
                &EntradaSubidaChat {
                    entrega: decl.entrega,
                    situacao: "no_ar".to_owned(),
                    resultado: "eu mesma subi".to_owned(),
                    lote: None,
                },
                t + 40,
            )
            .await
            .unwrap();

        let env = EnviadorGravador::novo();
        let rel = executar_passo_com_entrega(&amb.nucleo, t + 100, Some(&env)).await;
        assert!(rel.erros.is_empty(), "{:?}", rel.erros);

        let pedidos = env.pedidos();
        assert_eq!(pedidos.len(), 1, "só a outra conversa acorda");
        assert_eq!(pedidos[0].agendado_id, agd_outra.agendado);
        assert_eq!(pedidos[0].sessao, "sess-auto-b");

        let est_dona: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
            .bind(agd_dona.agendado)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
        assert_eq!(est_dona, "armado", "autolaço deve permanecer bloqueado");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn agendado_criado_tarde_para_entrega_ja_no_ar_acorda_na_hora() {
        let amb = Amb::abrir().await;
        let t = agora_ms();
        let (_, _) = garantir_cursor_inicial(&amb.nucleo, t).await.unwrap();

        let conv_dona = inserir_conversa(amb.nucleo.pool_nucleo(), "sess-tarde", "Tardia", t).await;
        let p_chat = pessoa("chat");
        let p_tela = pessoa("tela");
        let p_srv = pessoa("servidor");

        let decl = amb
            .nucleo
            .subida
            .declarar_entrega_pelo_chat(
                &p_chat,
                conv_dona.id,
                &EntradaDeclararEntrega {
                    produto: "historico-precos".to_owned(),
                    repo: "produtos/historico-precos".to_owned(),
                    branch: "fix/tarde".to_owned(),
                    sha: "abcd1234ef015678".to_owned(),
                    muda: "Subiu rápido".to_owned(),
                    alvo: "hp".to_owned(),
                    testes: "ok".to_owned(),
                    migracao: String::new(),
                    sobe: "release".to_owned(),
                },
                t + 10,
            )
            .await
            .unwrap();

        let lote_id = amb
            .nucleo
            .subida
            .aprovar_lote(
                &p_tela,
                &EntradaAprovarLote {
                    entregas: vec![decl.entrega],
                    auto: false,
                },
                t + 20,
            )
            .await
            .unwrap();
        amb.nucleo
            .subida
            .lote_nasceu(
                &p_srv,
                lote_id,
                &DadosLoteNasceu {
                    agente: "claude".to_owned(),
                    sessao: "sess-rel-tarde".to_owned(),
                    cwd: Some("/tmp".to_owned()),
                    titulo: Some("Subida tardia".to_owned()),
                    modelo: None,
                    area_trabalho: Some("trabalho".to_owned()),
                },
                t + 25,
            )
            .await
            .unwrap();
        amb.nucleo
            .subida
            .subida_pelo_chat(
                &p_chat,
                "sess-rel-tarde",
                &EntradaSubidaChat {
                    entrega: decl.entrega,
                    situacao: "no_ar".to_owned(),
                    resultado: "no ar antes do orq_agendar".to_owned(),
                    lote: Some(lote_id),
                },
                t + 30,
            )
            .await
            .unwrap();

        // Passo 1 consome o `registro` antes de o agendado existir
        let env = EnviadorGravador::novo();
        let rel1 = executar_passo_com_entrega(&amb.nucleo, t + 50, Some(&env)).await;
        assert!(rel1.erros.is_empty(), "{:?}", rel1.erros);
        assert!(env.pedidos().is_empty());

        // Só agora a conversa dona cria o agendado
        let agd = amb
            .nucleo
            .agendados
            .agendar_pelo_chat(
                &p_chat,
                &conv_dona,
                &EntradaAgendarChat {
                    texto: Some("Conferir mesmo se já subiu".to_owned()),
                    evento: Some("entrega.no_ar".to_owned()),
                    filtro: Some(filtro_entrega(decl.entrega)),
                    uma_vez: Some(true),
                    ..Default::default()
                },
                t + 60,
            )
            .await
            .unwrap();

        // Próximo passo acorda imediatamente no mesmo ciclo
        let rel2 = executar_passo_com_entrega(&amb.nucleo, t + 100, Some(&env)).await;
        assert!(rel2.erros.is_empty(), "{:?}", rel2.erros);
        assert_eq!(rel2.agendados_tardios_disparados, 1);
        assert_eq!(env.pedidos().len(), 1);
        assert_eq!(env.pedidos()[0].agendado_id, agd.agendado);
        assert!(env.pedidos()[0].texto.contains("\"ja_encerrada\":true"));

        // Passo seguinte não repete
        let rel3 = executar_passo_com_entrega(&amb.nucleo, t + 20_000, Some(&env)).await;
        assert!(rel3.erros.is_empty(), "{:?}", rel3.erros);
        assert_eq!(rel3.agendados_tardios_disparados, 0);
        assert_eq!(env.pedidos().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn salta_ruido_e_nao_duplica_emissores_diretos() {
        let amb = Amb::abrir().await;
        let t = agora_ms();
        let (_, _) = garantir_cursor_inicial(&amb.nucleo, t).await.unwrap();

        // Insere ruído denso + ações que já têm emissão direta (`memoria-disputa`, `rotina-suspensa`)
        for i in 0..40 {
            sqlx::query(
                "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                 VALUES (?1, 'servidor', 'credencial.emitida', '', '', ?2)",
            )
            .bind(EMAIL)
            .bind(t + i)
            .execute(amb.nucleo.pool_eventos())
            .await
            .unwrap();
        }
        for (acao, alvo, det) in [
            ("atualizar", "999", "trabalhando"),
            ("memoria-disputa", "77", "titulo"),
            ("rotina-suspensa", "r-1", "motivo"),
        ] {
            sqlx::query(
                "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                 VALUES (?1, 'servidor', ?2, ?3, ?4, ?5)",
            )
            .bind(EMAIL)
            .bind(acao)
            .bind(alvo)
            .bind(det)
            .bind(t + 100)
            .execute(amb.nucleo.pool_eventos())
            .await
            .unwrap();
        }

        let topo_antes: i64 = sqlx::query_scalar("SELECT MAX(id) FROM registro")
            .fetch_one(amb.nucleo.pool_eventos())
            .await
            .unwrap();

        let rel = passo(&amb.nucleo, t + 200).await.unwrap();
        assert_eq!(rel.registros_lidos, 0);
        assert_eq!(rel.eventos_emitidos, 0);

        let cur = ler_cursor(amb.nucleo.pool_nucleo()).await.unwrap().unwrap();
        assert_eq!(cur.ultimo_id, topo_antes, "cursor saltou todo o ruído");
    }
}
