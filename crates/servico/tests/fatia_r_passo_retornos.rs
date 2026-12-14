//! Fatia R: o passo periódico do domínio N2 (`executar_passo_*`, o mesmo da retomada) entrega
//! os retornos guardados dos delegados sem chamada manual. Mãe em erro definitivo, o delegado
//! conclui, a primeira passagem de bastão falha (abertura recusada): o retorno fica guardado e o
//! passo seguinte, depois da espera, abre a sucessora com ele.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_equipe::bastao::{BACKOFF_RETORNO_MS, ler_checkpoint_bastao, limite_de_erro};
use nucleo_equipe::empresa::PessoaEquipe;
use nucleo_equipe::trocas::{
    ConversaAberta, ConversaResumo, DespachanteConversas, EntradaMandar, FutAbrir, FutEnviar,
    PedidoAbrirConversa, PedidoEnviarConversa,
};
use nucleo_fundacao::Recusa;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};
use servico::nucleo::passo::executar_passo_unico;
use sqlx::SqlitePool;

type Res = Result<(), Box<dyn std::error::Error>>;

const T0: i64 = 1_800_000_000_000;
const EMAIL: &str = "r@exemplo.com";

#[derive(Default)]
struct Despachante {
    recusar_abertura: AtomicBool,
    seq: AtomicUsize,
    aberturas: Mutex<Vec<PedidoAbrirConversa>>,
    envios: Mutex<Vec<PedidoEnviarConversa>>,
}

impl DespachanteConversas for Despachante {
    fn disponivel(&self) -> bool {
        true
    }

    fn abrir_conversa<'a>(&'a self, pedido: PedidoAbrirConversa) -> FutAbrir<'a> {
        Box::pin(async move {
            if self.recusar_abertura.load(Ordering::SeqCst) {
                return Err(Recusa::nova(503, "nó fora do ar"));
            }
            let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
            let ret = ConversaAberta {
                agente: "claude".to_owned(),
                sessao: format!("sess-sucessora-{n}"),
                titulo: pedido.titulo.clone(),
                cwd: pedido.cwd.clone(),
                modelo: pedido.modelo.clone(),
            };
            if let Ok(mut g) = self.aberturas.lock() {
                g.push(pedido);
            }
            Ok(ret)
        })
    }

    fn enviar_conversa<'a>(&'a self, pedido: PedidoEnviarConversa) -> FutEnviar<'a> {
        Box::pin(async move {
            if let Ok(mut g) = self.envios.lock() {
                g.push(pedido);
            }
            Ok("agora".to_owned())
        })
    }
}

async fn conversa(
    pool: &SqlitePool,
    sessao: &str,
    mae_id: Option<i64>,
    limite: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, mae_id, limite, parou_em, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, ?, 'trabalho', 'trabalho', 'ativa', 1, '/tmp', 'trabalhando', ?, \
         'app', ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(EMAIL)
    .bind(sessao)
    .bind(format!("Conv {sessao}"))
    .bind(T0)
    .bind(mae_id)
    .bind(limite)
    .bind((!limite.is_empty()).then_some(T0 + 10))
    .bind(T0)
    .bind(T0)
    .bind(T0)
    .fetch_one(pool)
    .await
}

#[tokio::test]
async fn fatia_r_passo_periodico_entrega_retorno_guardado_a_sucessora_sem_chamada_manual() -> Res {
    let tmp = tempfile::tempdir()?;
    let desp = Arc::new(Despachante::default());
    desp.recusar_abertura.store(true, Ordering::SeqCst);
    let mut cfg = ConfigNucleoDominio::padrao(tmp.path().join("n2"));
    cfg.despachante_equipe = Some(desp.clone());
    let nucleo = NucleoDominio::abrir(cfg).await?;
    let pool = nucleo.pool_nucleo().clone();

    let mae = conversa(
        &pool,
        "sess-mae",
        None,
        &limite_de_erro("Error: prompt is too long: 230000 tokens > 200000 maximum"),
    )
    .await?;
    let filha = conversa(&pool, "sess-filha", Some(mae), "").await?;
    let tr: i64 = sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, ?, 'Parte', 'Fazer a parte', 'entregue', ?, ?) RETURNING id",
    )
    .bind(EMAIL)
    .bind(mae)
    .bind(filha)
    .bind(T0)
    .bind(T0)
    .fetch_one(&pool)
    .await?;

    // O delegado conclui; a mãe está morta e a abertura da sucessora falha agora.
    let p = PessoaEquipe {
        email: EMAIL.to_owned(),
        nome: "R".to_owned(),
        via: "agente".to_owned(),
    };
    let eu = ConversaResumo {
        id: filha,
        email: EMAIL.to_owned(),
        agente: "claude".into(),
        sessao: Some("sess-filha".into()),
        titulo: "Conv sess-filha".into(),
        area: "trabalho".into(),
        area_trabalho: "trabalho".into(),
        cwd: "/tmp".into(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(0),
        funcionario_id: None,
        startup_id: None,
        mae_id: Some(mae),
        modelo_atual: String::new(),
        escopo: String::new(),
        ultima_atividade: Some(T0),
        criado_em: T0,
    };
    let volta = EntradaMandar {
        conversa: None,
        para: Some("mae".into()),
        mensagem: "RESULTADO-PELO-PASSO".to_owned(),
        assunto: String::new(),
        espera_resposta: false,
        final_resposta: true,
    };
    let t_volta = T0 + 1_000;
    let r = nucleo
        .equipe
        .mandar_pelo_chat(&p, &eu, &volta, t_volta)
        .await?;
    assert_eq!(r.entregue, "guardado");
    let estado: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(tr)
        .fetch_one(&pool)
        .await?;
    assert_eq!(estado, "respondida");

    // O nó volta. Só o passo periódico roda (nenhuma chamada à equipe daqui em diante).
    desp.recusar_abertura.store(false, Ordering::SeqCst);
    let rel = executar_passo_unico(&nucleo, t_volta + BACKOFF_RETORNO_MS + 1).await;
    assert_eq!(rel.retornos_devolvidos, 1, "erros: {:?}", rel.erros);

    let aberturas = desp.aberturas.lock().map_err(|_| "lock")?.clone();
    assert_eq!(aberturas.len(), 1);
    assert!(aberturas[0].pedido.contains("RESULTADO-PELO-PASSO"));
    let estado: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(tr)
        .fetch_one(&pool)
        .await?;
    assert_eq!(estado, "devolvida");
    let cp: String = sqlx::query_scalar("SELECT ultimo_checkpoint FROM conversas WHERE id = ?")
        .bind(mae)
        .fetch_one(&pool)
        .await?;
    let sucessora = ler_checkpoint_bastao(&cp)
        .and_then(|c| c.substituida_por_id)
        .ok_or("mãe sem sucessora")?;
    let origem: Option<i64> =
        sqlx::query_scalar("SELECT origem_conversa_id FROM trocas WHERE id = ?")
            .bind(tr)
            .fetch_one(&pool)
            .await?;
    assert_eq!(origem, Some(sucessora));

    // O passo seguinte não repete nada.
    let rel2 = executar_passo_unico(&nucleo, t_volta + 3 * BACKOFF_RETORNO_MS).await;
    assert_eq!(rel2.retornos_devolvidos, 0);
    assert_eq!(desp.aberturas.lock().map_err(|_| "lock")?.len(), 1);
    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());
    Ok(())
}
