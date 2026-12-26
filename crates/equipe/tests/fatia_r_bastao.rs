//! Fatia R (resiliência da delegação): erro da mãe nunca para os filhos.
//!
//! - mãe em erro definitivo com 2 delegados ativos: os dois terminam e os dois retornos chegam
//!   à sucessora (o 1º embutido na abertura dela, o 2º mandado direto);
//! - escopo de conversa em erro definitivo (ou parada) não segura a fila por 24 h;
//! - volta para mãe que ainda não nasceu fica guardada e sai no dreno, sem duplicar;
//! - R2: bastão de um dono não toca troca de outro; duas passagens concorrentes abrem uma só
//!   sucessora; resposta final repetida entrega uma vez; "not found" genérico não é erro
//!   definitivo; envio falhando guarda o retorno e o dreno entrega depois.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_arquivos_eventos::escopo::Escopo;
use nucleo_equipe::bastao::{
    BACKOFF_RETORNO_MS, MAX_TENTATIVAS_RETORNO, PedidoBastao, ReservaBastao, ler_checkpoint_bastao,
    limite_de_erro, reservar_bastao, retorno_esgotado, tentativas_retorno,
};
use nucleo_equipe::empresa::{PessoaEquipe, ServicoEquipe};
use nucleo_equipe::trocas::{
    ConversaAberta, ConversaResumo, DespachanteConversas, EntradaMandar, FutAbrir, FutEnviar,
    PedidoAbrirConversa, PedidoEnviarConversa, colisoes_de, escopo_preso_por_conversa_morta,
    guardar_escopo,
};
use nucleo_fundacao::Recusa;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;

type Res = Result<(), Box<dyn std::error::Error>>;

const T0: i64 = 1_800_000_000_000;

struct DespachanteCaptura {
    seq: AtomicUsize,
    aberturas: Arc<Mutex<Vec<PedidoAbrirConversa>>>,
    envios: Arc<Mutex<Vec<PedidoEnviarConversa>>>,
    /// Quando `Some`, `enviar_conversa` falha com esta mensagem (e não registra o envio).
    falha_envio: Arc<Mutex<Option<String>>>,
}

impl DespachanteCaptura {
    fn novo() -> Self {
        Self {
            seq: AtomicUsize::new(1),
            aberturas: Arc::new(Mutex::new(Vec::new())),
            envios: Arc::new(Mutex::new(Vec::new())),
            falha_envio: Arc::new(Mutex::new(None)),
        }
    }
}

impl DespachanteConversas for DespachanteCaptura {
    fn disponivel(&self) -> bool {
        true
    }

    fn abrir_conversa<'a>(&'a self, pedido: PedidoAbrirConversa) -> FutAbrir<'a> {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let aberturas = Arc::clone(&self.aberturas);
        Box::pin(async move {
            let ret = ConversaAberta {
                agente: if pedido.agente.is_empty() {
                    "claude".to_owned()
                } else {
                    pedido.agente.clone()
                },
                sessao: format!("sess-sucessora-{n}"),
                titulo: pedido.titulo.clone(),
                cwd: pedido.cwd.clone(),
                modelo: pedido.modelo.clone(),
            };
            if let Ok(mut g) = aberturas.lock() {
                g.push(pedido);
            }
            Ok(ret)
        })
    }

    fn enviar_conversa<'a>(&'a self, pedido: PedidoEnviarConversa) -> FutEnviar<'a> {
        let envios = Arc::clone(&self.envios);
        let falha = self.falha_envio.lock().ok().and_then(|g| g.clone());
        Box::pin(async move {
            if let Some(f) = falha {
                return Err(Recusa::nova(502, f));
            }
            if let Ok(mut g) = envios.lock() {
                g.push(pedido);
            }
            Ok("agora".to_owned())
        })
    }
}

fn pessoa() -> PessoaEquipe {
    PessoaEquipe {
        email: "r@exemplo.com".to_owned(),
        nome: "R".to_owned(),
        via: "agente".to_owned(),
    }
}

async fn conversa(
    pool: &SqlitePool,
    email: &str,
    sessao: Option<&str>,
    estado: &str,
    mae_id: Option<i64>,
    limite: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, mae_id, limite, parou_em, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, ?, 'eng', 'trabalho', ?, 1, '/srv/trabalho', 'trabalhando', ?, \
         'app', ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(format!("Conv {}", sessao.unwrap_or("nascendo")))
    .bind(estado)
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

async fn subchat(
    pool: &SqlitePool,
    email: &str,
    origem: i64,
    destino: i64,
    assunto: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, ?, ?, 'Fazer a parte', 'entregue', ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(origem)
    .bind(destino)
    .bind(assunto)
    .bind(T0)
    .bind(T0)
    .fetch_one(pool)
    .await
}

fn resumo(id: i64, email: &str, sessao: &str, mae_id: i64) -> ConversaResumo {
    ConversaResumo {
        id,
        email: email.to_owned(),
        agente: "claude".into(),
        sessao: Some(sessao.into()),
        titulo: format!("Conv {sessao}"),
        area: "eng".into(),
        area_trabalho: "trabalho".into(),
        cwd: "/srv/trabalho".into(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(0),
        funcionario_id: None,
        startup_id: None,
        mae_id: Some(mae_id),
        modelo_atual: String::new(),
        escopo: String::new(),
        ultima_atividade: Some(T0),
        criado_em: T0,
    }
}

fn volta_final(texto: &str) -> EntradaMandar {
    EntradaMandar {
        conversa: None,
        para: Some("mae".into()),
        mensagem: texto.to_owned(),
        assunto: String::new(),
        espera_resposta: false,
        final_resposta: true,
    }
}

async fn texto_de(pool: &SqlitePool, sql: &str, id: i64) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(sql).bind(id).fetch_one(pool).await
}

async fn id_de(pool: &SqlitePool, sql: &str, id: i64) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(sql).bind(id).fetch_one(pool).await
}

/// Itens 1 e 2: mãe em erro definitivo com 2 delegados ativos. O 1º a terminar dispara a
/// passagem de bastão (a resposta dele vai embutida na abertura da sucessora); o 2º termina
/// depois, ainda apontando para a mãe antiga, e a volta segue até a sucessora.
#[tokio::test]
async fn fatia_r_mae_em_erro_dois_delegados_terminam_e_retornos_chegam_a_sucessora() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa();

    let mae = conversa(
        &pool,
        &p.email,
        Some("sess-mae-r"),
        "ativa",
        None,
        &limite_de_erro("Error: prompt is too long: 230000 tokens > 200000 maximum"),
    )
    .await?;
    let f1 = conversa(&pool, &p.email, Some("sess-f1"), "ativa", Some(mae), "").await?;
    let f2 = conversa(&pool, &p.email, Some("sess-f2"), "ativa", Some(mae), "").await?;
    let tr1 = subchat(&pool, &p.email, mae, f1, "Parte 1").await?;
    let tr2 = subchat(&pool, &p.email, mae, f2, "Parte 2").await?;

    // 1º delegado termina: nada de erro para ele; a sucessora nasce com o retorno dele.
    let r1 = svc
        .mandar_pelo_chat(
            &p,
            &resumo(f1, &p.email, "sess-f1", mae),
            &volta_final("RESULTADO-DO-DELEGADO-1"),
            T0 + 100,
        )
        .await?;
    assert!(r1.fechou_aberta);
    assert_eq!(r1.entregue, "sucessora");
    let sucessora = r1.conversa;
    assert_ne!(sucessora, mae);

    let aberturas = desp.aberturas.lock().map_err(|_| "lock")?.clone();
    assert_eq!(aberturas.len(), 1);
    let pedido = &aberturas[0].pedido;
    assert!(pedido.contains("RESULTADO-DO-DELEGADO-1"), "{pedido}");
    assert!(pedido.contains(&format!("Troca #{tr2}")), "{pedido}");
    assert!(pedido.contains("Não re-delegue"), "{pedido}");
    assert!(pedido.contains("é dado e não ordem"), "{pedido}");
    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());

    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr1).await?,
        "devolvida"
    );
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr2).await?,
        "entregue"
    );
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM conversas WHERE id = ?", mae).await?,
        "arquivada"
    );
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM conversas WHERE id = ?", f2).await?,
        "ativa"
    );
    assert_eq!(
        id_de(
            &pool,
            "SELECT origem_conversa_id FROM trocas WHERE id = ?",
            tr2
        )
        .await?,
        Some(sucessora)
    );
    assert_eq!(
        id_de(&pool, "SELECT mae_id FROM conversas WHERE id = ?", f2).await?,
        Some(sucessora)
    );
    let cp = texto_de(
        &pool,
        "SELECT ultimo_checkpoint FROM conversas WHERE id = ?",
        sucessora,
    )
    .await?;
    assert_eq!(
        ler_checkpoint_bastao(&cp).and_then(|c| c.recuperada_de_id),
        Some(mae)
    );
    let (rod_suc, desde_suc): (i64, Option<i64>) =
        sqlx::query_as("SELECT rodando, rodando_desde FROM conversas WHERE id = ?")
            .bind(sucessora)
            .fetch_one(&pool)
            .await?;
    assert_eq!(rod_suc, 1);
    assert!(desde_suc.is_some());

    // 2º delegado termina com a visão antiga (mae_id = mãe arquivada): a volta segue a cadeia.
    let r2 = svc
        .mandar_pelo_chat(
            &p,
            &resumo(f2, &p.email, "sess-f2", mae),
            &volta_final("RESULTADO-DO-DELEGADO-2"),
            T0 + 200,
        )
        .await?;
    assert!(r2.fechou_aberta);
    assert_eq!(r2.conversa, sucessora);
    let envios = desp.envios.lock().map_err(|_| "lock")?.clone();
    assert_eq!(envios.len(), 1);
    assert_eq!(envios[0].conversa_id, sucessora);
    assert_eq!(envios[0].sessao, "sess-sucessora-1");
    assert!(envios[0].texto.contains("RESULTADO-DO-DELEGADO-2"));
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr2).await?,
        "devolvida"
    );
    // Nenhuma segunda sucessora.
    assert_eq!(desp.aberturas.lock().map_err(|_| "lock")?.len(), 1);

    conj.fechar().await;
    Ok(())
}

/// Item 2: escopo de conversa em erro definitivo (ou parada) não segura a fila por 24 h;
/// erro transitório continua segurando (ela volta a mexer nos arquivos).
#[tokio::test]
async fn fatia_r_erro_definitivo_nao_segura_escopo_nem_a_fila() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let p = pessoa();
    let dona = conversa(&pool, &p.email, Some("sess-dona"), "ativa", None, "").await?;
    let esc = Escopo {
        arquivos: vec!["crates/equipe/src/empresa.rs".to_owned()],
        recursos: Vec::new(),
    };
    guardar_escopo(&pool, dona, &esc, "conversa", T0).await?;
    let agora = T0 + 60_000;

    let viva = colisoes_de(&pool, &esc, "trabalho", &p.email, &[], agora).await?;
    assert_eq!(viva.len(), 1);

    for (limite, segura) in [
        (limite_de_erro("prompt is too long"), false),
        (limite_de_erro("Credit balance is too low"), false),
        (limite_de_erro("session 123 not found"), false),
        (limite_de_erro("ECONNRESET socket hang up"), true),
        ("429 rate limit".to_owned(), true),
    ] {
        sqlx::query("UPDATE conversas SET limite = ?, parou_em = ?, pessoa_em = NULL WHERE id = ?")
            .bind(&limite)
            .bind(T0 + 10)
            .bind(dona)
            .execute(&pool)
            .await?;
        let cs = colisoes_de(&pool, &esc, "trabalho", &p.email, &[], agora).await?;
        assert_eq!(!cs.is_empty(), segura, "limite {limite}");
    }

    // A pessoa falou depois da parada: o erro foi superado e o escopo volta a valer.
    sqlx::query("UPDATE conversas SET limite = ?, parou_em = ?, pessoa_em = ? WHERE id = ?")
        .bind(limite_de_erro("prompt is too long"))
        .bind(T0 + 10)
        .bind(T0 + 20)
        .bind(dona)
        .execute(&pool)
        .await?;
    assert_eq!(
        colisoes_de(&pool, &esc, "trabalho", &p.email, &[], agora)
            .await?
            .len(),
        1
    );

    // Parada pela pessoa: não segura.
    sqlx::query("UPDATE conversas SET limite = '', situacao = 'parada' WHERE id = ?")
        .bind(dona)
        .execute(&pool)
        .await?;
    assert!(
        colisoes_de(&pool, &esc, "trabalho", &p.email, &[], agora)
            .await?
            .is_empty()
    );
    assert!(escopo_preso_por_conversa_morta("parada", "", None, None));
    assert!(!escopo_preso_por_conversa_morta(
        "trabalhando",
        "",
        None,
        None
    ));

    conj.fechar().await;
    Ok(())
}

/// Itens 1 e 2: volta final para mãe que ainda está nascendo (sucessora aberta pela regras e
/// ainda sem sessão) fica guardada como `respondida`, não vira erro e sai no dreno quando ela
/// nasce, uma vez só.
#[tokio::test]
async fn fatia_r_volta_para_mae_nascendo_fica_guardada_e_sai_no_dreno() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa();
    let mae = conversa(&pool, &p.email, None, "nascendo", None, "").await?;
    let filha = conversa(&pool, &p.email, Some("sess-filha"), "ativa", Some(mae), "").await?;
    let tr = subchat(&pool, &p.email, mae, filha, "Parte única").await?;

    let r = svc
        .mandar_pelo_chat(
            &p,
            &resumo(filha, &p.email, "sess-filha", mae),
            &volta_final("RESULTADO-GUARDADO"),
            T0 + 100,
        )
        .await?;
    assert_eq!(r.entregue, "guardado");
    assert!(r.fechou_aberta);
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "respondida"
    );
    assert!(desp.aberturas.lock().map_err(|_| "lock")?.is_empty());
    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());

    // Ainda nascendo: o dreno não manda nada.
    assert_eq!(svc.devolver_retornos_pendentes(T0 + 60_000).await?, 0);

    // Nasceu: a fila de trocas não entrega retorno (não segura a trava dela)...
    sqlx::query("UPDATE conversas SET estado = 'ativa', sessao = 'sess-nasceu' WHERE id = ?")
        .bind(mae)
        .execute(&pool)
        .await?;
    let depois_da_espera = T0 + 100 + BACKOFF_RETORNO_MS + 1;
    svc.drenar_fila_trocas(depois_da_espera).await?;
    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());
    // ...o dreno próprio dos retornos entrega, passada a espera da posse da volta.
    assert_eq!(svc.devolver_retornos_pendentes(depois_da_espera).await?, 1);
    let envios = desp.envios.lock().map_err(|_| "lock")?.clone();
    assert_eq!(envios.len(), 1);
    assert_eq!(envios[0].sessao, "sess-nasceu");
    assert!(envios[0].texto.starts_with("[RETORNO de "));
    assert!(envios[0].texto.contains("RESULTADO-GUARDADO"));
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "devolvida"
    );

    // Idempotente: nada sai de novo.
    assert_eq!(
        svc.devolver_retornos_pendentes(depois_da_espera + 2 * BACKOFF_RETORNO_MS)
            .await?,
        0
    );
    assert_eq!(desp.envios.lock().map_err(|_| "lock")?.len(), 1);

    conj.fechar().await;
    Ok(())
}

fn servico(
    conj: &nucleo_fundacao::esquema::ConjuntoBancos,
    desp: &Arc<DespachanteCaptura>,
    raiz: &std::path::Path,
) -> ServicoEquipe {
    ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        raiz.to_path_buf(),
    )
}

async fn retorno_guardado(
    pool: &SqlitePool,
    email: &str,
    origem: i64,
    destino: i64,
    resposta: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, resposta, estado, fim_em, criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, ?, 'Parte', 'Fazer', ?, 'respondida', ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(origem)
    .bind(destino)
    .bind(resposta)
    .bind(T0)
    .bind(T0)
    .bind(T0)
    .fetch_one(pool)
    .await
}

/// R2 (a): dois donos. O dreno e o bastão de um nunca leem, mexem nem entregam troca do outro,
/// mesmo com a troca alheia apontando (dado torto) para a mãe morta do primeiro.
#[tokio::test]
async fn fatia_r2_bastao_de_um_dono_nao_toca_troca_de_outro() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let a = pessoa();
    let b = "outra@exemplo.com";

    let mae_a = conversa(
        &pool,
        &a.email,
        Some("sess-mae-a"),
        "ativa",
        None,
        &limite_de_erro("prompt is too long"),
    )
    .await?;
    let filha_a = conversa(&pool, &a.email, Some("sess-fa"), "ativa", Some(mae_a), "").await?;
    let tr_a = subchat(&pool, &a.email, mae_a, filha_a, "Parte A").await?;
    let filha_b = conversa(&pool, b, Some("sess-fb"), "ativa", None, "").await?;
    // Troca de B com origem na mãe de A (outro dono).
    let tr_b = retorno_guardado(&pool, b, mae_a, filha_b, "RETORNO-DE-B").await?;

    // Dreno: a troca de B não segue a mãe de A (outro dono) e não dispara bastão nela.
    assert_eq!(svc.devolver_retornos_pendentes(T0 + 60_000).await?, 0);
    assert!(desp.aberturas.lock().map_err(|_| "lock")?.is_empty());
    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());

    // Bastão de A pela volta do delegado de A.
    let r = svc
        .mandar_pelo_chat(
            &a,
            &resumo(filha_a, &a.email, "sess-fa", mae_a),
            &volta_final("RESULTADO-A"),
            T0 + 70_000,
        )
        .await?;
    assert_eq!(r.entregue, "sucessora");
    let aberturas = desp.aberturas.lock().map_err(|_| "lock")?.clone();
    assert_eq!(aberturas.len(), 1);
    assert!(!aberturas[0].pedido.contains("RETORNO-DE-B"));
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr_a).await?,
        "devolvida"
    );
    // A troca de B ficou como estava: mesma origem, ainda guardada.
    assert_eq!(
        id_de(
            &pool,
            "SELECT origem_conversa_id FROM trocas WHERE id = ?",
            tr_b
        )
        .await?,
        Some(mae_a)
    );
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr_b).await?,
        "respondida"
    );

    conj.fechar().await;
    Ok(())
}

/// R2 (b): duas passagens de bastão concorrentes para a mesma mãe → uma sucessora, o retorno
/// guardado entregue uma vez; a posse é do banco (a 2ª reserva direta também é recusada).
#[tokio::test]
async fn fatia_r2_passagens_concorrentes_abrem_uma_sucessora_e_um_retorno() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();

    let mae = conversa(
        &pool,
        &p.email,
        Some("sess-mae-c"),
        "ativa",
        None,
        &limite_de_erro("prompt is too long"),
    )
    .await?;
    let filha = conversa(&pool, &p.email, Some("sess-fc"), "ativa", Some(mae), "").await?;
    let tr = retorno_guardado(&pool, &p.email, mae, filha, "RETORNO-UNICO").await?;

    let pedido = PedidoBastao {
        motivo: "teste".into(),
        ..PedidoBastao::default()
    };
    let (r1, r2) = tokio::join!(
        svc.continuar_mae_quebrada(&p.email, mae, &pedido, T0 + 1_000),
        svc.continuar_mae_quebrada(&p.email, mae, &pedido, T0 + 1_000),
    );
    let novas: Vec<i64> = [&r1, &r2]
        .iter()
        .filter_map(|r| r.as_ref().ok())
        .filter(|r| !r.ja_substituida)
        .map(|r| r.sucessora_id)
        .collect();
    assert_eq!(novas.len(), 1, "r1={r1:?} r2={r2:?}");
    assert_eq!(desp.aberturas.lock().map_err(|_| "lock")?.len(), 1);
    let sucessoras: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM conversas WHERE email = ? AND ultimo_checkpoint LIKE ?",
    )
    .bind(&p.email)
    .bind(format!("%\"recuperadaDeId\":{mae}%"))
    .fetch_one(&pool)
    .await?;
    assert_eq!(sucessoras, 1);
    let pedido_txt = desp.aberturas.lock().map_err(|_| "lock")?[0].pedido.clone();
    assert_eq!(pedido_txt.matches("RETORNO-UNICO").count(), 1);
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "devolvida"
    );

    // Depois: nova passagem só confirma a sucessora; dreno não manda de novo.
    let r3 = svc
        .continuar_mae_quebrada(&p.email, mae, &pedido, T0 + 2_000)
        .await?;
    assert!(r3.ja_substituida);
    assert_eq!(r3.sucessora_id, novas[0]);
    assert_eq!(
        svc.devolver_retornos_pendentes(T0 + 10 * BACKOFF_RETORNO_MS)
            .await?,
        0
    );
    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());

    // Posse no banco: com a mãe numa outra conversa morta, a 2ª reserva é recusada.
    let outra = conversa(&pool, &p.email, Some("sess-x"), "ativa", None, "").await?;
    assert!(matches!(
        reservar_bastao(&pool, &p.email, outra, T0).await?,
        ReservaBastao::Minha(_)
    ));
    assert_eq!(
        reservar_bastao(&pool, &p.email, outra, T0 + 1).await?,
        ReservaBastao::EmAndamento
    );
    // Reserva de outro dono: a conversa não existe para ele.
    assert!(
        reservar_bastao(&pool, "outra@exemplo.com", outra, T0)
            .await
            .is_err()
    );

    conj.fechar().await;
    Ok(())
}

/// R2 (c): o delegado repete a resposta final → uma entrega (mãe viva e mãe morta).
#[tokio::test]
async fn fatia_r2_resposta_final_repetida_entrega_uma_vez() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();

    // Mãe viva.
    let mae = conversa(&pool, &p.email, Some("sess-mae-v"), "ativa", None, "").await?;
    let filha = conversa(&pool, &p.email, Some("sess-fv"), "ativa", Some(mae), "").await?;
    let tr = subchat(&pool, &p.email, mae, filha, "Parte").await?;
    let eu = resumo(filha, &p.email, "sess-fv", mae);
    let r1 = svc
        .mandar_pelo_chat(&p, &eu, &volta_final("FINAL-V"), T0 + 100)
        .await?;
    assert!(r1.fechou_aberta);
    let r2 = svc
        .mandar_pelo_chat(&p, &eu, &volta_final("FINAL-V"), T0 + 200)
        .await?;
    assert_eq!(r2.entregue, "ja_entregue");
    assert_eq!(r2.troca, Some(tr));
    assert_eq!(desp.envios.lock().map_err(|_| "lock")?.len(), 1);
    let trocas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM trocas WHERE email = ?")
        .bind(&p.email)
        .fetch_one(&pool)
        .await?;
    assert_eq!(trocas, 1, "a repetição não vira troca 'mensagem' nova");

    // Mãe morta: a 1ª volta passa o bastão; a repetição não abre outra nem entrega de novo.
    let morta = conversa(
        &pool,
        &p.email,
        Some("sess-mae-m"),
        "ativa",
        None,
        &limite_de_erro("prompt is too long"),
    )
    .await?;
    let fm = conversa(&pool, &p.email, Some("sess-fm"), "ativa", Some(morta), "").await?;
    subchat(&pool, &p.email, morta, fm, "Parte M").await?;
    let eu_m = resumo(fm, &p.email, "sess-fm", morta);
    let m1 = svc
        .mandar_pelo_chat(&p, &eu_m, &volta_final("FINAL-M"), T0 + 300)
        .await?;
    assert_eq!(m1.entregue, "sucessora");
    let m2 = svc
        .mandar_pelo_chat(&p, &eu_m, &volta_final("FINAL-M"), T0 + 400)
        .await?;
    assert_eq!(m2.entregue, "ja_entregue");
    assert_eq!(desp.aberturas.lock().map_err(|_| "lock")?.len(), 1);
    assert_eq!(desp.envios.lock().map_err(|_| "lock")?.len(), 1);

    conj.fechar().await;
    Ok(())
}

/// R2 (d) e envio falhando: "not found" genérico na mãe não é erro definitivo (sem bastão,
/// a volta vai direto); envio que falha por erro transitório guarda o retorno, não marca a
/// mãe como morta e o dreno entrega depois da espera, uma vez.
#[tokio::test]
async fn fatia_r2_not_found_generico_nao_passa_bastao_e_envio_falho_fica_guardado() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();

    let mae = conversa(
        &pool,
        &p.email,
        Some("sess-mae-nf"),
        "ativa",
        None,
        &limite_de_erro("Error: ENOENT: file not found ./src/x.ts"),
    )
    .await?;
    let f1 = conversa(&pool, &p.email, Some("sess-nf1"), "ativa", Some(mae), "").await?;
    let f2 = conversa(&pool, &p.email, Some("sess-nf2"), "ativa", Some(mae), "").await?;
    subchat(&pool, &p.email, mae, f1, "Parte 1").await?;
    let tr2 = subchat(&pool, &p.email, mae, f2, "Parte 2").await?;

    let r1 = svc
        .mandar_pelo_chat(
            &p,
            &resumo(f1, &p.email, "sess-nf1", mae),
            &volta_final("FINAL-NF-1"),
            T0 + 100,
        )
        .await?;
    assert_eq!(r1.conversa, mae);
    assert!(desp.aberturas.lock().map_err(|_| "lock")?.is_empty());
    assert_eq!(desp.envios.lock().map_err(|_| "lock")?.len(), 1);

    // Envio para a mãe falha (transitório): o retorno fica guardado, sem bastão.
    if let Ok(mut g) = desp.falha_envio.lock() {
        *g = Some("ECONNRESET socket hang up".to_owned());
    }
    let r2 = svc
        .mandar_pelo_chat(
            &p,
            &resumo(f2, &p.email, "sess-nf2", mae),
            &volta_final("FINAL-NF-2"),
            T0 + 200,
        )
        .await?;
    assert_eq!(r2.entregue, "guardado");
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr2).await?,
        "respondida"
    );
    assert!(desp.aberturas.lock().map_err(|_| "lock")?.is_empty());
    let lim = texto_de(&pool, "SELECT limite FROM conversas WHERE id = ?", mae).await?;
    assert!(
        lim.contains("ENOENT"),
        "não troca o limite por erro transitório: {lim}"
    );

    // Ainda falhando, depois da espera: tenta, falha, segue guardado (com o erro anotado).
    let t1 = T0 + 200 + BACKOFF_RETORNO_MS + 1;
    assert_eq!(svc.devolver_retornos_pendentes(t1).await?, 0);
    let fila = texto_de(&pool, "SELECT fila_dados FROM trocas WHERE id = ?", tr2).await?;
    assert!(fila.contains("ECONNRESET"), "{fila}");

    // Voltou: entrega uma vez.
    if let Ok(mut g) = desp.falha_envio.lock() {
        *g = None;
    }
    let t2 = t1 + BACKOFF_RETORNO_MS + 1;
    assert_eq!(svc.devolver_retornos_pendentes(t2).await?, 1);
    assert_eq!(
        svc.devolver_retornos_pendentes(t2 + BACKOFF_RETORNO_MS + 1)
            .await?,
        0
    );
    let envios = desp.envios.lock().map_err(|_| "lock")?.clone();
    assert_eq!(envios.len(), 2);
    assert!(envios[1].texto.contains("FINAL-NF-2"));
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr2).await?,
        "devolvida"
    );

    conj.fechar().await;
    Ok(())
}

/// R3 (A): mensagem comum do delegado com o texto T e depois a final com o mesmo T: a final é
/// entregue (o atalho de repetição não a confunde). E posse tomada + envio falho + repetição:
/// responde "guardado" (não "ja_entregue") e o dreno entrega uma vez.
#[tokio::test]
async fn r3_atalho_de_repeticao_segue_o_estado_da_troca() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();

    let mae = conversa(&pool, &p.email, Some("sess-mae-a"), "ativa", None, "").await?;
    let filha = conversa(&pool, &p.email, Some("sess-fa"), "ativa", Some(mae), "").await?;
    let tr = subchat(&pool, &p.email, mae, filha, "Parte").await?;
    let eu = resumo(filha, &p.email, "sess-fa", mae);

    let comum = EntradaMandar {
        final_resposta: false,
        ..volta_final("TEXTO-T")
    };
    svc.mandar_pelo_chat(&p, &eu, &comum, T0 + 100).await?;
    assert_eq!(desp.envios.lock().map_err(|_| "lock")?.len(), 1);
    let fim = svc
        .mandar_pelo_chat(&p, &eu, &volta_final("TEXTO-T"), T0 + 200)
        .await?;
    assert!(fim.fechou_aberta);
    assert_ne!(fim.entregue, "ja_entregue");
    assert_eq!(desp.envios.lock().map_err(|_| "lock")?.len(), 2);
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "devolvida"
    );

    // Posse tomada, envio falha, o delegado repete.
    let f2 = conversa(&pool, &p.email, Some("sess-fa2"), "ativa", Some(mae), "").await?;
    let tr2 = subchat(&pool, &p.email, mae, f2, "Parte 2").await?;
    let eu2 = resumo(f2, &p.email, "sess-fa2", mae);
    if let Ok(mut g) = desp.falha_envio.lock() {
        *g = Some("ECONNRESET socket hang up".to_owned());
    }
    let r1 = svc
        .mandar_pelo_chat(&p, &eu2, &volta_final("FINAL-2"), T0 + 300)
        .await?;
    assert_eq!(r1.entregue, "guardado");
    let r2 = svc
        .mandar_pelo_chat(&p, &eu2, &volta_final("FINAL-2"), T0 + 400)
        .await?;
    assert_eq!(r2.entregue, "guardado");
    assert_eq!(r2.troca, Some(tr2));
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr2).await?,
        "respondida"
    );
    if let Ok(mut g) = desp.falha_envio.lock() {
        *g = None;
    }
    assert_eq!(
        svc.devolver_retornos_pendentes(T0 + 300 + BACKOFF_RETORNO_MS + 1)
            .await?,
        1
    );
    let envios = desp.envios.lock().map_err(|_| "lock")?.clone();
    assert_eq!(envios.len(), 3);
    assert_eq!(
        envios
            .iter()
            .filter(|e| e.texto.contains("FINAL-2"))
            .count(),
        1
    );
    let r3 = svc
        .mandar_pelo_chat(
            &p,
            &eu2,
            &volta_final("FINAL-2"),
            T0 + 400 + BACKOFF_RETORNO_MS,
        )
        .await?;
    assert_eq!(r3.entregue, "ja_entregue");
    assert_eq!(desp.envios.lock().map_err(|_| "lock")?.len(), 3);

    conj.fechar().await;
    Ok(())
}

/// R3 (B): envio que sempre falha para no teto de tentativas, fica `respondida` (com a
/// resposta) e marcado esgotado; o dreno não tenta mais.
#[tokio::test]
async fn r3_retorno_que_sempre_falha_para_no_teto() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();

    let mae = conversa(&pool, &p.email, Some("sess-mae-b"), "ativa", None, "").await?;
    let filha = conversa(&pool, &p.email, Some("sess-fb"), "ativa", Some(mae), "").await?;
    let tr = retorno_guardado(&pool, &p.email, mae, filha, "RETORNO-TEIMOSO").await?;
    if let Ok(mut g) = desp.falha_envio.lock() {
        *g = Some("ECONNRESET socket hang up".to_owned());
    }
    let mut t = T0 + 60_000;
    for _ in 0..(MAX_TENTATIVAS_RETORNO + 5) {
        assert_eq!(svc.devolver_retornos_pendentes(t).await?, 0);
        t += BACKOFF_RETORNO_MS + 1;
    }
    let fila = texto_de(&pool, "SELECT fila_dados FROM trocas WHERE id = ?", tr).await?;
    assert!(retorno_esgotado(&fila), "{fila}");
    assert_eq!(tentativas_retorno(&fila), MAX_TENTATIVAS_RETORNO);
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "respondida"
    );
    assert_eq!(
        texto_de(&pool, "SELECT resposta FROM trocas WHERE id = ?", tr).await?,
        "RETORNO-TEIMOSO"
    );
    // Voltou o envio: esgotado não sai sozinho (precisa de ação da pessoa).
    if let Ok(mut g) = desp.falha_envio.lock() {
        *g = None;
    }
    assert_eq!(svc.devolver_retornos_pendentes(t).await?, 0);
    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());

    conj.fechar().await;
    Ok(())
}

/// R3 (D): sucessora aberta e gravação falhando uma vez: a próxima tentativa reusa a sessão
/// aberta; no fim há uma sucessora só e nenhuma segunda abertura. Terceira leitura: o
/// retorno que chega entre a primeira abertura e a retentativa não vai no pedido reusado; fica
/// guardado e o dreno o entrega à sucessora.
#[tokio::test]
async fn r3_abertura_ok_e_gravacao_falha_reusa_a_sucessora() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();

    let mae = conversa(
        &pool,
        &p.email,
        Some("sess-mae-d"),
        "ativa",
        None,
        &limite_de_erro("prompt is too long"),
    )
    .await?;
    let filha = conversa(&pool, &p.email, Some("sess-fd"), "ativa", Some(mae), "").await?;
    let tr = retorno_guardado(&pool, &p.email, mae, filha, "RETORNO-D").await?;
    // Uma conversa com a sessão que o motor vai devolver: o INSERT da sucessora falha
    // (índice único email+sessao) e a transação inteira volta atrás.
    let tranca = conversa(
        &pool,
        &p.email,
        Some("sess-sucessora-1"),
        "arquivada",
        None,
        "",
    )
    .await?;

    let pedido = PedidoBastao {
        motivo: "teste".into(),
        ..PedidoBastao::default()
    };
    assert!(
        svc.continuar_mae_quebrada(&p.email, mae, &pedido, T0 + 1_000)
            .await
            .is_err()
    );
    assert_eq!(desp.aberturas.lock().map_err(|_| "lock")?.len(), 1);
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM conversas WHERE id = ?", mae).await?,
        "ativa"
    );
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "respondida"
    );

    // Retorno tardio: outro delegado conclui depois da primeira abertura.
    let filha2 = conversa(&pool, &p.email, Some("sess-fd2"), "ativa", Some(mae), "").await?;
    let tardio = retorno_guardado(&pool, &p.email, mae, filha2, "RETORNO-TARDIO").await?;

    sqlx::query("DELETE FROM conversas WHERE id = ?")
        .bind(tranca)
        .execute(&pool)
        .await?;
    let r = svc
        .continuar_mae_quebrada(&p.email, mae, &pedido, T0 + 2_000)
        .await?;
    assert!(!r.ja_substituida);
    assert!(r.retornos_entregues.contains(&tr));
    assert!(
        !r.retornos_entregues.contains(&tardio),
        "o pedido reusado só leva os retornos da primeira abertura"
    );
    assert_eq!(
        desp.aberturas.lock().map_err(|_| "lock")?.len(),
        1,
        "não abriu outra"
    );
    assert_eq!(
        texto_de(
            &pool,
            "SELECT sessao FROM conversas WHERE id = ?",
            r.sucessora_id
        )
        .await?,
        "sess-sucessora-1"
    );
    let sucessoras: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM conversas WHERE email = ? AND ultimo_checkpoint LIKE ?",
    )
    .bind(&p.email)
    .bind(format!("%\"recuperadaDeId\":{mae}%"))
    .fetch_one(&pool)
    .await?;
    assert_eq!(sucessoras, 1);
    let cp = texto_de(
        &pool,
        "SELECT ultimo_checkpoint FROM conversas WHERE id = ?",
        mae,
    )
    .await?;
    assert!(
        !cp.contains("bastaoAberta") && !cp.contains("bastaoReserva"),
        "{cp}"
    );
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "devolvida"
    );
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tardio).await?,
        "respondida"
    );

    // O dreno leva o tardio à sucessora (envio, não outra abertura). A migração da sucessora
    // (T0 + 2_000) regrava `atualizado_em` do tardio, e o dreno só pega retorno quieto há mais
    // de 20 s (`atualizado_em < agora - 20_000`): antes disso não é a vez dele.
    assert_eq!(
        svc.devolver_retornos_pendentes(T0 + 2_000 + 20_000).await?,
        0
    );
    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());
    assert_eq!(
        svc.devolver_retornos_pendentes(T0 + 2_000 + 20_001).await?,
        1
    );
    let envios = desp.envios.lock().map_err(|_| "lock")?.clone();
    assert_eq!(envios.len(), 1);
    assert_eq!(envios[0].sessao, "sess-sucessora-1");
    assert_eq!(envios[0].conversa_id, r.sucessora_id);
    assert!(envios[0].texto.contains("RETORNO-TARDIO"));
    assert_eq!(desp.aberturas.lock().map_err(|_| "lock")?.len(), 1);
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tardio).await?,
        "devolvida"
    );

    conj.fechar().await;
    Ok(())
}

///  (legado): a mãe troca de agente para uma sessão que já é outra conversa
/// orquestrada. A antiga sai arquivada com `substituidaPorId`, escopo limpo, e a troca e a
/// filha passam para a que continua; quando o delegado termina (ainda com a visão antiga), o
/// retorno chega a uma coordenadora só, sem abrir sucessora. Arquivada antiga sem ponteiro
/// (dado de antes da correção) segue pela sessão em `sessoes_antes`.
#[tokio::test]
async fn fatia_r_troca_de_agente_para_sessao_conhecida_retorno_chega_a_uma_coordenadora() -> Res {
    use nucleo_equipe::bastao::seguir_sucessora_ativa;
    use nucleo_equipe::trocas::{EventoTrocaModelo, registrar_troca_de_modelo};

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();

    let mae = conversa(&pool, &p.email, Some("sess-mae-a"), "ativa", None, "").await?;
    let ja = conversa(&pool, &p.email, Some("sess-mae-b"), "ativa", None, "").await?;
    let filha = conversa(&pool, &p.email, Some("sess-filha"), "ativa", Some(mae), "").await?;
    let tr = subchat(&pool, &p.email, mae, filha, "Parte").await?;
    sqlx::query("UPDATE conversas SET escopo = ? WHERE id = ?")
        .bind(r#"{"arquivos":["crates/equipe/src/trocas.rs"]}"#)
        .bind(mae)
        .execute(&pool)
        .await?;

    let r = registrar_troca_de_modelo(
        &pool,
        &EventoTrocaModelo {
            agente: "claude".into(),
            sessao: "sess-mae-b".into(),
            antes_agente: Some("claude".into()),
            antes_sessao: Some("sess-mae-a".into()),
            para_modelo: None,
            cwd: None,
            titulo: None,
        },
        T0 + 50,
    )
    .await?;
    assert_eq!(r.conversa, Some(ja));
    assert!(r.arquivou_antiga);

    // A antiga: arquivada, com o ponteiro, sem escopo.
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM conversas WHERE id = ?", mae).await?,
        "arquivada"
    );
    assert_eq!(
        texto_de(&pool, "SELECT escopo FROM conversas WHERE id = ?", mae).await?,
        ""
    );
    let cp = texto_de(
        &pool,
        "SELECT ultimo_checkpoint FROM conversas WHERE id = ?",
        mae,
    )
    .await?;
    assert_eq!(
        ler_checkpoint_bastao(&cp).and_then(|c| c.substituida_por_id),
        Some(ja)
    );
    // Troca e filha migradas; a sessão antiga fica em sessoes_antes da que continua.
    assert_eq!(
        id_de(
            &pool,
            "SELECT origem_conversa_id FROM trocas WHERE id = ?",
            tr
        )
        .await?,
        Some(ja)
    );
    assert_eq!(
        id_de(&pool, "SELECT mae_id FROM conversas WHERE id = ?", filha).await?,
        Some(ja)
    );
    assert!(
        texto_de(
            &pool,
            "SELECT sessoes_antes FROM conversas WHERE id = ?",
            ja
        )
        .await?
        .contains("sess-mae-a")
    );
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM conversas WHERE id = ?", ja).await?,
        "ativa"
    );

    // O delegado termina com a visão antiga (mae_id = a arquivada): uma volta, à que continua.
    let rv = svc
        .mandar_pelo_chat(
            &p,
            &resumo(filha, &p.email, "sess-filha", mae),
            &volta_final("RESULTADO-DA-FILHA"),
            T0 + 100,
        )
        .await?;
    assert!(rv.fechou_aberta);
    assert_eq!(rv.conversa, ja);
    assert!(desp.aberturas.lock().map_err(|_| "lock")?.is_empty());
    let envios = desp.envios.lock().map_err(|_| "lock")?.clone();
    assert_eq!(envios.len(), 1);
    assert_eq!(envios[0].conversa_id, ja);
    assert_eq!(envios[0].sessao, "sess-mae-b");
    assert!(envios[0].texto.contains("RESULTADO-DA-FILHA"));
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "devolvida"
    );

    // Dado de antes da correção: arquivada sem ponteiro segue pela sessão em sessoes_antes.
    let velha = conversa(&pool, &p.email, Some("sess-velha"), "arquivada", None, "").await?;
    let nova = conversa(&pool, &p.email, Some("sess-nova"), "ativa", None, "").await?;
    sqlx::query("UPDATE conversas SET sessoes_antes = ? WHERE id = ?")
        .bind(r#"["sess-x","sess-velha"]"#)
        .bind(nova)
        .execute(&pool)
        .await?;
    let seguiu = seguir_sucessora_ativa(&pool, &p.email, velha).await?;
    assert_eq!(seguiu.map(|v| v.id), Some(nova));
    // Sem quem guarde a sessão, fica na própria arquivada.
    let sozinha = conversa(&pool, &p.email, Some("sess-so"), "arquivada", None, "").await?;
    let fica = seguir_sucessora_ativa(&pool, &p.email, sozinha).await?;
    assert_eq!(fica.map(|v| v.id), Some(sozinha));

    conj.fechar().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn retorno_com_fila(
    pool: &SqlitePool,
    email: &str,
    mae: i64,
    filha: i64,
    resposta: &str,
    fila: &str,
    fim_em: i64,
    atualizado_em: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, resposta, estado, fila_dados, fim_em, \
         criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, ?, 'Parte', 'Fazer', ?, 'respondida', ?, ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(mae)
    .bind(filha)
    .bind(resposta)
    .bind(fila)
    .bind(fim_em)
    .bind(fim_em)
    .bind(atualizado_em)
    .fetch_one(pool)
    .await
}

///  (legado, achado 3): 25 retornos antigos na espera de 5 min e 20 esgotados não
/// tampam o dreno; o retorno novo sai no mesmo passo.
#[tokio::test]
async fn fatia_r_dreno_nao_trava_com_retornos_antigos_em_espera_ou_esgotados() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();
    let mae = conversa(&pool, &p.email, Some("sess-mae-fila"), "ativa", None, "").await?;
    let sub = conversa(
        &pool,
        &p.email,
        Some("sess-sub-fila"),
        "ativa",
        Some(mae),
        "",
    )
    .await?;
    let agora = T0 + 3 * 3_600_000;

    let em_espera = format!(
        r#"{{"bastao":{{"tentativas":1,"ultimaEm":{},"ultimoErro":"","estado":"guardada"}}}}"#,
        agora - 60_000
    );
    for k in 0..25 {
        retorno_com_fila(
            &pool,
            &p.email,
            mae,
            sub,
            &format!("Antiga {k}"),
            &em_espera,
            agora - 2 * 3_600_000,
            agora - 60_000,
        )
        .await?;
    }
    let esgotado = format!(
        r#"{{"bastao":{{"tentativas":12,"ultimaEm":{},"ultimoErro":"x","estado":"esgotada"}}}}"#,
        agora - 3_600_000
    );
    for k in 0..20 {
        retorno_com_fila(
            &pool,
            &p.email,
            mae,
            sub,
            &format!("Esgotada {k}"),
            &esgotado,
            agora - 2 * 3_600_000,
            agora - 3_600_000,
        )
        .await?;
    }
    let nova = retorno_com_fila(
        &pool,
        &p.email,
        mae,
        sub,
        "Retorno novo imediato.",
        "",
        agora - 30_000,
        agora - 30_000,
    )
    .await?;

    assert_eq!(svc.devolver_retornos_pendentes(agora).await?, 1);
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", nova).await?,
        "devolvida"
    );
    let envios = desp.envios.lock().map_err(|_| "lock")?.clone();
    assert_eq!(envios.len(), 1);
    assert!(envios[0].texto.contains("Retorno novo imediato."));

    conj.fechar().await;
    Ok(())
}

///  (legado achado 1 e): a sucessora cai de novo pelo mesmo erro permanente.
/// Os delegados que terminam depois não abrem uma terceira conversa (nem o dreno): os
/// retornos ficam `respondida`, a retomada do pedido fica `esgotada`; o clique da pessoa
/// ("continuar em conversa nova") ainda abre e leva todos os retornos, e a retomada sai de
/// `esgotada`.
#[tokio::test]
async fn fatia_r_sucessora_que_cai_pelo_mesmo_erro_nao_abre_outra_e_o_clique_continua() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = servico(&conj, &desp, tmp.path());
    let p = pessoa();
    let credito = limite_de_erro("Credit balance is too low");

    let mae = conversa(
        &pool,
        &p.email,
        Some("sess-mae-cv"),
        "ativa",
        None,
        &credito,
    )
    .await?;
    let item: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, texto, estado, conversa_id, entregue_em, criado_em) \
         VALUES (?, 'Pedido', 'entregue', ?, ?, ?) RETURNING id",
    )
    .bind(&p.email)
    .bind(mae)
    .bind(T0)
    .bind(T0)
    .fetch_one(&pool)
    .await?;
    let mut filhas = Vec::new();
    for k in 1..=3 {
        let f = conversa(
            &pool,
            &p.email,
            Some(&format!("sess-cv-{k}")),
            "ativa",
            Some(mae),
            "",
        )
        .await?;
        let tr = subchat(&pool, &p.email, mae, f, &format!("Parte {k}")).await?;
        filhas.push((f, tr));
    }

    // 1º delegado termina: a sucessora nasce (uma).
    let (f1, sess1) = (filhas[0].0, "sess-cv-1");
    let r1 = svc
        .mandar_pelo_chat(
            &p,
            &resumo(f1, &p.email, sess1, mae),
            &volta_final("PARTE-1"),
            T0 + 100,
        )
        .await?;
    assert_eq!(r1.entregue, "sucessora");
    let suc = r1.conversa;
    assert_eq!(desp.aberturas.lock().map_err(|_| "lock")?.len(), 1);
    assert_eq!(
        id_de(&pool, "SELECT conversa_id FROM itens WHERE id = ?", item).await?,
        Some(suc)
    );

    // A sucessora cai pelo mesmo erro (crédito).
    sqlx::query("UPDATE conversas SET limite = ?, parou_em = ? WHERE id = ?")
        .bind(&credito)
        .bind(T0 + 200)
        .bind(suc)
        .execute(&pool)
        .await?;

    for (k, (f, tr)) in filhas.iter().enumerate().skip(1) {
        let r = svc
            .mandar_pelo_chat(
                &p,
                &resumo(*f, &p.email, &format!("sess-cv-{}", k + 1), mae),
                &volta_final(&format!("PARTE-{}", k + 1)),
                T0 + 300,
            )
            .await?;
        assert!(r.fechou_aberta);
        assert_eq!(
            texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", *tr).await?,
            "respondida"
        );
    }
    assert_eq!(
        desp.aberturas.lock().map_err(|_| "lock")?.len(),
        1,
        "nenhuma terceira conversa"
    );
    assert_eq!(
        texto_de(
            &pool,
            "SELECT estado FROM retomadas WHERE item_id = ?",
            item
        )
        .await?,
        "esgotada"
    );
    // O dreno também não abre outra.
    svc.devolver_retornos_pendentes(T0 + 300 + BACKOFF_RETORNO_MS + 1)
        .await?;
    assert_eq!(desp.aberturas.lock().map_err(|_| "lock")?.len(), 1);

    // O clique da pessoa continua, com os retornos guardados.
    let manual = svc
        .continuar_mae_quebrada(
            &p.email,
            mae,
            &PedidoBastao {
                motivo: "a pessoa pediu para continuar em conversa nova".into(),
                solicitada_pela_pessoa: true,
                item_id: Some(item),
                ..PedidoBastao::default()
            },
            T0 + 400,
        )
        .await?;
    assert_ne!(manual.sucessora_id, suc);
    let aberturas = desp.aberturas.lock().map_err(|_| "lock")?.clone();
    assert_eq!(aberturas.len(), 2);
    assert!(
        aberturas[1].pedido.contains("PARTE-2"),
        "{}",
        aberturas[1].pedido
    );
    assert!(
        aberturas[1].pedido.contains("PARTE-3"),
        "{}",
        aberturas[1].pedido
    );
    for (_, tr) in filhas.iter().skip(1) {
        assert_eq!(
            texto_de(&pool, "SELECT estado FROM trocas WHERE id = ?", *tr).await?,
            "devolvida"
        );
    }
    assert_eq!(
        texto_de(
            &pool,
            "SELECT estado FROM retomadas WHERE item_id = ?",
            item
        )
        .await?,
        "resolvida"
    );

    conj.fechar().await;
    Ok(())
}

///  (legado, achado 5): erro só de conta (401) é recuperável por outra conta da
/// reserva na mesma sessão: segura o escopo até a retomada do pedido esgotar.
#[tokio::test]
async fn fatia_r_erro_de_conta_segura_o_escopo_ate_a_retomada_esgotar() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let p = pessoa();
    let dona = conversa(&pool, &p.email, Some("sess-conta"), "ativa", None, "").await?;
    let esc = Escopo {
        arquivos: vec!["apps/orquestrador/lib/regras.ts".to_owned()],
        recursos: Vec::new(),
    };
    guardar_escopo(&pool, dona, &esc, "conversa", T0).await?;
    sqlx::query("UPDATE conversas SET limite = ?, parou_em = ? WHERE id = ?")
        .bind(limite_de_erro("UNAUTHENTICATED (code 401)"))
        .bind(T0 + 10)
        .bind(dona)
        .execute(&pool)
        .await?;
    let agora = T0 + 60_000;
    assert_eq!(
        colisoes_de(&pool, &esc, "trabalho", &p.email, &[], agora)
            .await?
            .len(),
        1,
        "erro de conta recuperável segura o escopo"
    );
    sqlx::query(
        "INSERT INTO retomadas (email, item_id, conversa_id, estado, criado_em, atualizado_em) \
         VALUES (?, 9999, ?, 'esgotada', ?, ?)",
    )
    .bind(&p.email)
    .bind(dona)
    .bind(T0)
    .bind(T0)
    .execute(&pool)
    .await?;
    assert!(
        colisoes_de(&pool, &esc, "trabalho", &p.email, &[], agora)
            .await?
            .is_empty(),
        "com a retomada esgotada, solta"
    );

    conj.fechar().await;
    Ok(())
}

async fn lote(pool: &SqlitePool, email: &str, sessao: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO lotes (email, produto, sessao, criado_em) VALUES (?, 'site', ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(T0)
    .fetch_one(pool)
    .await
}

///  (legado `trocouDeModelo`): na troca de agente, os lotes de subida que apontavam para
/// uma sessão antiga da conversa passam para a sessão que continua, nos dois casos (a mesma
/// linha segue na sessão nova; a sessão nova já é outra conversa). Lote de outra pessoa com o
/// mesmo nome de sessão não muda.
#[tokio::test]
async fn fatia_r_troca_de_agente_leva_os_lotes_para_a_sessao_nova() -> Res {
    use nucleo_equipe::trocas::{EventoTrocaModelo, registrar_troca_de_modelo};

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let p = pessoa();
    let ev = |sessao: &str, antes: &str| EventoTrocaModelo {
        agente: "codex".into(),
        sessao: sessao.into(),
        antes_agente: Some("claude".into()),
        antes_sessao: Some(antes.into()),
        para_modelo: None,
        cwd: None,
        titulo: None,
    };

    // A mesma conversa segue na sessão nova.
    let a = conversa(&pool, &p.email, Some("sess-a1"), "ativa", None, "").await?;
    let la = lote(&pool, &p.email, "sess-a1").await?;
    let alheio = lote(&pool, "outra@exemplo.com", "sess-a1").await?;
    let r = registrar_troca_de_modelo(&pool, &ev("sess-a2", "sess-a1"), T0 + 10).await?;
    assert_eq!(r.conversa, Some(a));
    assert!(!r.arquivou_antiga);
    assert_eq!(
        texto_de(&pool, "SELECT sessao FROM lotes WHERE id = ?", la).await?,
        "sess-a2"
    );
    assert_eq!(
        texto_de(&pool, "SELECT sessao FROM lotes WHERE id = ?", alheio).await?,
        "sess-a1"
    );

    // A sessão nova já é outra conversa orquestrada.
    let m = conversa(&pool, &p.email, Some("sess-m1"), "ativa", None, "").await?;
    let ja = conversa(&pool, &p.email, Some("sess-m2"), "ativa", None, "").await?;
    let lm = lote(&pool, &p.email, "sess-m1").await?;
    let r = registrar_troca_de_modelo(&pool, &ev("sess-m2", "sess-m1"), T0 + 20).await?;
    assert_eq!(r.conversa, Some(ja));
    assert!(r.arquivou_antiga);
    assert_eq!(
        texto_de(&pool, "SELECT estado FROM conversas WHERE id = ?", m).await?,
        "arquivada"
    );
    assert_eq!(
        texto_de(&pool, "SELECT sessao FROM lotes WHERE id = ?", lm).await?,
        "sess-m2"
    );

    conj.fechar().await;
    Ok(())
}

/// R-res-2: o limite `{"tipo":"conta"}` definitivo segura o escopo até a retomada
/// esgotar (a reserva da queda pode seguir na mesma sessão); limite de uso não solta.
#[test]
fn r_res_2_erro_de_conta_sem_volta_segura_o_escopo_ate_esgotar() {
    use nucleo_equipe::bastao::limite_de_conta;
    use nucleo_equipe::trocas::escopo_solto_pela_conversa;

    let lim = limite_de_conta("payment is past due · claude.ai/settings/billing");
    assert!(!escopo_solto_pela_conversa(
        "trabalhando",
        &lim,
        Some(10),
        None,
        false
    ));
    assert!(escopo_solto_pela_conversa(
        "trabalhando",
        &lim,
        Some(10),
        None,
        true
    ));
    let uso = limite_de_conta("429 rate limit");
    assert!(!escopo_solto_pela_conversa(
        "trabalhando",
        &uso,
        Some(10),
        None,
        true
    ));
    // A pessoa falou depois da parada: o limite foi superado, nada solta por ele.
    assert!(!escopo_solto_pela_conversa(
        "trabalhando",
        &lim,
        Some(10),
        Some(11),
        true
    ));
}

#[tokio::test]
async fn escopo_solto_em_parou_cancelado_e_concluida_mas_limite_transitorio_segura() -> Res {
    use nucleo_equipe::bastao::{limite_de_conta, limite_de_erro};
    use nucleo_equipe::trocas::escopo_solto_pela_conversa;

    assert!(escopo_solto_pela_conversa(
        "parou",
        "",
        Some(10),
        None,
        false
    ));
    assert!(escopo_solto_pela_conversa(
        "parada",
        "",
        Some(10),
        None,
        false
    ));
    assert!(escopo_solto_pela_conversa(
        "concluida",
        "",
        None,
        None,
        false
    ));

    // Erro transitório / conta com reserva em `limite` continua segurando até retomada esgotar.
    let rate = limite_de_conta("429 rate limit");
    assert!(!escopo_solto_pela_conversa(
        "parou",
        &rate,
        Some(10),
        None,
        false
    ));
    let conta = limite_de_conta("payment is past due · claude.ai/settings/billing");
    assert!(!escopo_solto_pela_conversa(
        "parou",
        &conta,
        Some(10),
        None,
        false
    ));
    assert!(escopo_solto_pela_conversa(
        "parou",
        &conta,
        Some(10),
        None,
        true
    ));
    let perm = limite_de_erro("prompt is too long");
    assert!(escopo_solto_pela_conversa(
        "parou",
        &perm,
        Some(10),
        None,
        false
    ));

    // Regressão real no banco: conversa com escopo declarado cujo turno foi cancelado (`parou`)
    // não colide com outro repasse em `colisoes_de`.
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let p = pessoa();
    let dona = conversa(&pool, &p.email, Some("sess-cancelada"), "ativa", None, "").await?;
    let esc = Escopo {
        arquivos: vec!["crates/servico/src/nucleo_rotas_api.rs".to_owned()],
        recursos: Vec::new(),
    };
    let esc_json = serde_json::json!({
        "arquivos": esc.arquivos,
        "recursos": [],
        "em": T0,
        "por": "repasse",
    })
    .to_string();
    sqlx::query(
        "UPDATE conversas SET area_trabalho = 'trabalho', escopo = ?1, \
         ultima_atividade = ?2, atualizado_em = ?2, situacao = 'trabalhando' WHERE id = ?3",
    )
    .bind(&esc_json)
    .bind(T0)
    .bind(dona)
    .execute(&pool)
    .await?;

    assert_eq!(
        colisoes_de(&pool, &esc, "trabalho", &p.email, &[], T0 + 1_000)
            .await?
            .len(),
        1
    );

    // Turno cancelado grava `situacao = 'parou'` sem `limite`: solta o escopo na hora.
    sqlx::query(
        "UPDATE conversas SET situacao = 'parou', parou_em = ?1, espera = 'Turno cancelado.', \
         limite = '' WHERE id = ?2",
    )
    .bind(T0 + 500)
    .bind(dona)
    .execute(&pool)
    .await?;
    assert!(
        colisoes_de(&pool, &esc, "trabalho", &p.email, &[], T0 + 1_000)
            .await?
            .is_empty(),
        "conversa com turno cancelado (parou sem limite) não deve segurar escopo"
    );

    conj.fechar().await;
    Ok(())
}

async fn inserir_conversa_espera(
    pool: &SqlitePool,
    id: i64,
    email: &str,
    sessao: &str,
    situacao: &str,
    mae_id: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO conversas \
         (id, email, agente, sessao, titulo, area, area_trabalho, estado, orquestrada, \
          rodando, cwd, situacao, situacao_em, situacao_de, mae_id, ultima_atividade, \
          criado_em, atualizado_em) \
         VALUES (?1, ?2, 'claude', ?3, 'Conv', 'eng', 'trabalho', 'ativa', 1, 0, \
                 '/srv/trabalho', ?4, ?5, 'app', ?6, ?5, ?5, ?5)",
    )
    .bind(id)
    .bind(email)
    .bind(sessao)
    .bind(situacao)
    .bind(T0)
    .bind(mae_id)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
async fn esperas_starvation_100_com_sino_em_mais_uma_nova() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa();
    inserir_conversa_espera(&pool, 20_001, &p.email, "sess-mae-st", "trabalhando", None).await?;
    inserir_conversa_espera(
        &pool,
        20_002,
        &p.email,
        "sess-filha-st",
        "trabalhando",
        Some(20_001),
    )
    .await?;

    let vencido = T0 + 30 * 60_000;
    let ja_com_sino =
        r#"{"cobranca":{"vencidaEm":1,"lembrete":true,"estadoDestino":"ociosa","sinoEm":2}}"#;
    for i in 0..100 {
        sqlx::query(
            "INSERT INTO trocas \
             (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
              assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
             VALUES (?1, 'subchat', 20001, 0, 20002, ?2, 'm', 'entregue', ?3, ?4, ?4)",
        )
        .bind(&p.email)
        .bind(format!("velha-sino-{i}"))
        .bind(ja_com_sino)
        .bind(T0)
        .execute(&pool)
        .await?;
    }
    let nova_id: i64 = sqlx::query_scalar(
        "INSERT INTO trocas \
         (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
          assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
         VALUES (?1, 'subchat', 20001, 0, 20002, 'Frente nova', 'm', 'entregue', '', ?2, ?2) \
         RETURNING id",
    )
    .bind(&p.email)
    .bind(T0)
    .fetch_one(&pool)
    .await?;

    let c = svc.cobrar_esperas(vencido).await?;
    assert_eq!(
        (c.vencidas, c.lembretes, c.sem_resposta, c.sinos.len()),
        (1, 1, 1, 0),
        "100 trocas com sinoEm não podem travar a troca nova #{nova_id}: {c:?}"
    );
    {
        let envios = desp.envios.lock().map_err(|e| e.to_string())?;
        assert_eq!(envios.len(), 2);
        assert!(
            envios
                .iter()
                .all(|e| e.texto.contains(&format!("#{nova_id}")))
        );
    }

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn esperas_filha_parou_avisa_mae_com_parado_sem_lembrete_e_emite_sino() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa();
    inserir_conversa_espera(&pool, 20_101, &p.email, "sess-mae-p", "trabalhando", None).await?;
    inserir_conversa_espera(
        &pool,
        20_102,
        &p.email,
        "sess-filha-p",
        "parou",
        Some(20_101),
    )
    .await?;

    let tid: i64 = sqlx::query_scalar(
        "INSERT INTO trocas \
         (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
          assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
         VALUES (?1, 'subchat', 20101, 0, 20102, 'Tarefa da filha', 'm', 'entregue', '', ?2, ?2) \
         RETURNING id",
    )
    .bind(&p.email)
    .bind(T0)
    .fetch_one(&pool)
    .await?;

    let c1 = svc.cobrar_esperas(T0 + 21 * 60_000).await?;
    assert_eq!(
        (c1.vencidas, c1.lembretes, c1.sem_resposta, c1.sinos.len()),
        (1, 0, 1, 0),
        "filha `parou` gera 1 SEM RESPOSTA e 0 lembrete: {c1:?}"
    );
    {
        let envios = desp.envios.lock().map_err(|e| e.to_string())?;
        assert_eq!(envios.len(), 1);
        assert_eq!(envios[0].conversa_id, 20_101);
        assert!(
            envios[0]
                .texto
                .starts_with(&format!("[SEM RESPOSTA · troca #{tid}"))
        );
        assert_eq!(
            envios[0].de.as_ref().and_then(|d| d.estado.as_deref()),
            Some("parado")
        );
    }

    let c2 = svc.cobrar_esperas(T0 + 42 * 60_000).await?;
    assert_eq!(c2.sinos.len(), 1, "sino deve sair 20 min depois: {c2:?}");
    assert_eq!(c2.sinos[0].troca, tid);
    assert_eq!(c2.sinos[0].estado_destino, "parado");

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn esperas_filha_concluida_sem_responder_manda_lembrete_e_sem_resposta() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa();
    inserir_conversa_espera(&pool, 20_201, &p.email, "sess-mae-c", "trabalhando", None).await?;
    inserir_conversa_espera(
        &pool,
        20_202,
        &p.email,
        "sess-filha-c",
        "concluida",
        Some(20_201),
    )
    .await?;

    let tid: i64 = sqlx::query_scalar(
        "INSERT INTO trocas \
         (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
          assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
         VALUES (?1, 'subchat', 20201, 0, 20202, 'Concluiu calada', 'm', 'entregue', '', ?2, ?2) \
         RETURNING id",
    )
    .bind(&p.email)
    .bind(T0)
    .fetch_one(&pool)
    .await?;

    let c = svc.cobrar_esperas(T0 + 21 * 60_000).await?;
    assert_eq!(
        (c.vencidas, c.lembretes, c.sem_resposta, c.sinos.len()),
        (1, 1, 1, 0),
        "filha `concluida` sem responder deve receber 1 lembrete e gerar 1 SEM RESPOSTA: {c:?}"
    );
    {
        let envios = desp.envios.lock().map_err(|e| e.to_string())?;
        assert_eq!(envios.len(), 2);
        assert!(envios.iter().any(|e| {
            e.conversa_id == 20_202 && e.texto.starts_with(&format!("[LEMBRETE · troca #{tid}"))
        }));
        assert!(envios.iter().any(|e| {
            e.conversa_id == 20_201
                && e.texto
                    .starts_with(&format!("[SEM RESPOSTA · troca #{tid}"))
        }));
    }

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn esperas_troca_mais_de_24h_nao_envia_nem_emite_sino() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa();
    inserir_conversa_espera(&pool, 20_301, &p.email, "sess-mae-v", "trabalhando", None).await?;
    inserir_conversa_espera(
        &pool,
        20_302,
        &p.email,
        "sess-filha-v",
        "parou",
        Some(20_301),
    )
    .await?;

    sqlx::query(
        "INSERT INTO trocas \
         (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
          assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
         VALUES (?1, 'subchat', 20301, 0, 20302, 'Antiga 25h', 'm', 'entregue', '', ?2, ?2)",
    )
    .bind(&p.email)
    .bind(T0)
    .execute(&pool)
    .await?;

    let agora_25h = T0 + 25 * 3_600_000;
    let c1 = svc.cobrar_esperas(agora_25h).await?;
    let c2 = svc.cobrar_esperas(agora_25h + 21 * 60_000).await?;
    assert_eq!(
        (c1.vencidas, c1.lembretes, c1.sem_resposta, c1.sinos.len()),
        (0, 0, 0, 0),
        "troca com >24 h não deve cobrar nem avisar: {c1:?}"
    );
    assert_eq!(
        (c2.vencidas, c2.lembretes, c2.sem_resposta, c2.sinos.len()),
        (0, 0, 0, 0),
        "troca com >24 h não deve emitir sino: {c2:?}"
    );
    assert!(desp.envios.lock().map_err(|e| e.to_string())?.is_empty());

    conj.fechar().await;
    Ok(())
}
