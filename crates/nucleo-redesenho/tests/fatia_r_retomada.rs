//! Fatia R (resiliência da delegação) na retomada:
//! - delegado com erro transitório retoma sozinho, com teto anti-laço (3 por janela, depois
//!   esgota e não retoma mais);
//! - mãe esperando colegas em paz não é acordada por silêncio, mas mãe com erro explícito
//!   retoma mesmo com trocas ativas;
//! - mãe em erro definitivo com delegado vivo passa o bastão (pela porta da equipe).

use std::sync::{Arc, Mutex};

use nucleo_equipe::bastao::{
    COOLDOWN_RETOMADA_DELEGADO_MS, PedidoBastao, ResultadoBastao, TETO_RETOMADA_DELEGADO,
    ler_checkpoint_bastao, ler_retomada_troca, limite_de_erro,
};
use nucleo_fundacao::Recusa;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_redesenho::retomada::{
    COOLDOWN_RETOMADA_MS, ESPERA_QUEDA_MS, EnvioRetomadaMotor, EventoMotorRetomada, FutRetomada,
    PortaBastaoRetomada, PortaMotorRetomada, SILENCIO_RETOMADA_MS, ServicoRetomada,
};
use sqlx::SqlitePool;

type Res = Result<(), Box<dyn std::error::Error>>;

const T0: i64 = 1_800_000_000_000;
const MIN: i64 = 60_000;

#[derive(Default)]
struct MotorCaptura {
    envios: Mutex<Vec<EnvioRetomadaMotor>>,
}

impl PortaMotorRetomada for MotorCaptura {
    fn enviar_retomada<'a>(
        &'a self,
        envio: EnvioRetomadaMotor,
    ) -> FutRetomada<'a, Result<(), String>> {
        Box::pin(async move {
            if let Ok(mut g) = self.envios.lock() {
                g.push(envio);
            }
            Ok(())
        })
    }
}

#[derive(Default)]
struct BastaoCaptura {
    pedidos: Mutex<Vec<(String, i64, PedidoBastao)>>,
}

impl PortaBastaoRetomada for BastaoCaptura {
    fn continuar_mae<'a>(
        &'a self,
        email: String,
        conversa_id: i64,
        pedido: PedidoBastao,
        _agora_ms: i64,
    ) -> FutRetomada<'a, Result<ResultadoBastao, Recusa>> {
        Box::pin(async move {
            if let Ok(mut g) = self.pedidos.lock() {
                g.push((email, conversa_id, pedido));
            }
            Ok(ResultadoBastao {
                sucessora_id: conversa_id + 1_000,
                recuperada_de_id: conversa_id,
                ja_substituida: false,
                retornos_entregues: Vec::new(),
                delegados_ativos: 1,
            })
        })
    }
}

async fn conversa(
    pool: &SqlitePool,
    email: &str,
    sessao: &str,
    ultima_atividade: i64,
    parou_em: Option<i64>,
    limite: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, situacao, estado, orquestrada, \
         rodando, ultima_atividade, parou_em, limite, criado_em, atualizado_em) \
         VALUES (?1, 'claude', ?2, 'Conv', 'trabalhando', 'ativa', 1, 0, ?3, ?4, ?5, ?3, ?3) \
         RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(ultima_atividade)
    .bind(parou_em)
    .bind(limite)
    .fetch_one(pool)
    .await
}

async fn item_entregue(
    pool: &SqlitePool,
    email: &str,
    conv: i64,
    em: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO itens (email, texto, estado, conversa_id, entregue_em, criado_em) \
         VALUES (?1, 'Coordenar', 'entregue', ?2, ?3, ?3) RETURNING id",
    )
    .bind(email)
    .bind(conv)
    .bind(em)
    .fetch_one(pool)
    .await
}

async fn subchat(
    pool: &SqlitePool,
    email: &str,
    mae: i64,
    filha: i64,
    em: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?1, 'subchat', ?2, 0, ?3, 'Parte', 'Fazer', 'entregue', ?4, ?4) RETURNING id",
    )
    .bind(email)
    .bind(mae)
    .bind(filha)
    .bind(em)
    .fetch_one(pool)
    .await
}

fn envios_para(motor: &MotorCaptura, conversa_id: i64) -> usize {
    motor
        .envios
        .lock()
        .map(|g| g.iter().filter(|e| e.conversa_id == conversa_id).count())
        .unwrap_or(usize::MAX)
}

/// Item 3: delegado com erro transitório retoma até o teto da janela e depois esgota (não
/// retoma para sempre), com o contador na própria troca.
#[tokio::test]
async fn fatia_r_delegado_transitorio_retoma_com_teto_anti_laco() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone());

    let email = "d@x.com";
    let mae = conversa(&pool, email, "sess-mae-d", T0 - 10 * MIN, None, "").await?;
    let filha = conversa(
        &pool,
        email,
        "sess-filha-d",
        T0 - 10 * MIN,
        Some(T0 - 3 * MIN),
        &limite_de_erro("ECONNRESET socket hang up"),
    )
    .await?;
    let tr = subchat(&pool, email, mae, filha, T0 - 20 * MIN).await?;

    let mut t = T0;
    for tentativa in 1..=TETO_RETOMADA_DELEGADO {
        let r = svc.passo_agora(t).await?;
        assert_eq!(r.delegados, 1, "tentativa {tentativa}");
        assert_eq!(envios_para(&motor, filha), tentativa as usize);
        let fila: String = sqlx::query_scalar("SELECT fila_dados FROM trocas WHERE id = ?")
            .bind(tr)
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            ler_retomada_troca(&fila).map(|m| m.tentativas),
            Some(tentativa)
        );
        // Mãe esperando em paz: não recebe nada.
        assert_eq!(envios_para(&motor, mae), 0);

        // Dentro do intervalo entre tentativas: nada.
        sqlx::query("UPDATE conversas SET rodando = 0, parou_em = ?1 WHERE id = ?2")
            .bind(t + 1_000)
            .bind(filha)
            .execute(&pool)
            .await?;
        let r_cedo = svc.passo_agora(t + ESPERA_QUEDA_MS + 2_000).await?;
        assert_eq!(r_cedo.delegados, 0);

        // Caiu de novo; depois do intervalo, nova tentativa.
        t += COOLDOWN_RETOMADA_DELEGADO_MS + ESPERA_QUEDA_MS + 5_000;
    }

    // Teto da janela batido: esgota, avisa e não manda mais.
    let r_teto = svc.passo_agora(t).await?;
    assert_eq!(r_teto.delegados, 0);
    assert_eq!(r_teto.esgotadas, 1);
    assert_eq!(envios_para(&motor, filha), TETO_RETOMADA_DELEGADO as usize);
    let r_depois = svc
        .passo_agora(t + COOLDOWN_RETOMADA_DELEGADO_MS + 5_000)
        .await?;
    assert_eq!(r_depois.delegados + r_depois.esgotadas, 0);
    assert_eq!(envios_para(&motor, filha), TETO_RETOMADA_DELEGADO as usize);
    // A troca segue aberta: o delegado não foi cancelado.
    let est: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(tr)
        .fetch_one(&pool)
        .await?;
    assert_eq!(est, "entregue");

    conj.fechar().await;
    Ok(())
}

/// Item 3: com trocas ativas, mãe sem erro não é acordada por silêncio; mãe com erro explícito
/// (evento do motor, gravado em `limite`) retoma mesmo assim.
#[tokio::test]
async fn fatia_r_erro_explicito_na_mae_nao_e_ignorado_por_trocas_ativas() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone());

    // Mãe calada há mais de 30 min, esperando um colega: não acorda.
    let calada = T0 - SILENCIO_RETOMADA_MS - 5 * MIN;
    let mae_paz = conversa(&pool, "paz@x.com", "sess-paz", calada, None, "").await?;
    item_entregue(&pool, "paz@x.com", mae_paz, calada).await?;
    let filha_paz = conversa(&pool, "paz@x.com", "sess-paz-f", T0, None, "").await?;
    subchat(&pool, "paz@x.com", mae_paz, filha_paz, calada).await?;

    // Mãe que caiu com erro transitório explícito, também com colega trabalhando: retoma.
    let mae_erro = conversa(&pool, "erro@x.com", "sess-erro", T0 - 5 * MIN, None, "").await?;
    item_entregue(&pool, "erro@x.com", mae_erro, T0 - 40 * MIN).await?;
    let filha_erro = conversa(&pool, "erro@x.com", "sess-erro-f", T0, None, "").await?;
    subchat(&pool, "erro@x.com", mae_erro, filha_erro, T0 - 30 * MIN).await?;
    svc.ao_evento_motor(EventoMotorRetomada::TurnoFalhou {
        email: "erro@x.com".to_owned(),
        conversa_id: mae_erro,
        erro: "ECONNRESET socket hang up".to_owned(),
        agora_ms: T0 - ESPERA_QUEDA_MS - 1_000,
    })
    .await?;
    let limite: String = sqlx::query_scalar("SELECT limite FROM conversas WHERE id = ?")
        .bind(mae_erro)
        .fetch_one(&pool)
        .await?;
    assert!(
        limite.contains("ECONNRESET"),
        "erro explícito gravado: {limite}"
    );

    let r = svc.passo_agora(T0).await?;
    assert_eq!(envios_para(&motor, mae_paz), 0);
    assert_eq!(envios_para(&motor, mae_erro), 1);
    assert!(r.retomadas >= 1);

    // Turno recomeçou: o erro explícito sai do limite.
    svc.ao_evento_motor(EventoMotorRetomada::TurnoIniciado {
        email: "erro@x.com".to_owned(),
        conversa_id: mae_erro,
        agora_ms: T0 + 1_000,
    })
    .await?;
    let limite2: String = sqlx::query_scalar("SELECT limite FROM conversas WHERE id = ?")
        .bind(mae_erro)
        .fetch_one(&pool)
        .await?;
    assert_eq!(limite2, "");

    conj.fechar().await;
    Ok(())
}

/// Item 2/3: mãe em erro definitivo com delegado vivo passa o bastão (não tenta retomar a
/// sessão quebrada); sem delegado vivo, fica para a pessoa.
#[tokio::test]
async fn fatia_r_mae_em_erro_definitivo_com_delegado_vivo_passa_o_bastao() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let bastao = Arc::new(BastaoCaptura::default());
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone())
        .com_bastao(bastao.clone());

    let lim = limite_de_erro("prompt is too long");
    let mae = conversa(
        &pool,
        "b@x.com",
        "sess-b",
        T0 - 10 * MIN,
        Some(T0 - 5 * MIN),
        &lim,
    )
    .await?;
    let item = item_entregue(&pool, "b@x.com", mae, T0 - 40 * MIN).await?;
    let filha = conversa(&pool, "b@x.com", "sess-b-f", T0, None, "").await?;
    subchat(&pool, "b@x.com", mae, filha, T0 - 30 * MIN).await?;

    let sozinha = conversa(
        &pool,
        "s@x.com",
        "sess-s",
        T0 - 10 * MIN,
        Some(T0 - 5 * MIN),
        &lim,
    )
    .await?;
    item_entregue(&pool, "s@x.com", sozinha, T0 - 40 * MIN).await?;

    let r = svc.passo_agora(T0).await?;
    assert_eq!(r.bastoes, 1);
    assert_eq!(envios_para(&motor, mae), 0);
    assert_eq!(envios_para(&motor, sozinha), 0);
    let pedidos = bastao.pedidos.lock().map_err(|_| "lock")?.clone();
    assert_eq!(pedidos.len(), 1);
    assert_eq!(pedidos[0].1, mae);
    assert_eq!(pedidos[0].2.item_id, Some(item));
    assert!(!pedidos[0].2.solicitada_pela_pessoa);

    // `novaConversa: true` pela pessoa usa a mesma porta, marcada como pedida pela pessoa.
    let nova = svc
        .retomar_em_nova_conversa(
            "s@x.com",
            sozinha_item(&pool, sozinha).await?,
            Some("segue"),
            T0 + 1_000,
        )
        .await?;
    assert_eq!(nova.recuperada_de_id, sozinha);
    let pedidos = bastao.pedidos.lock().map_err(|_| "lock")?.clone();
    assert_eq!(pedidos.len(), 2);
    assert!(pedidos[1].2.solicitada_pela_pessoa);
    assert_eq!(pedidos[1].2.texto_extra, "segue");

    // Item de outra pessoa: 404.
    assert_eq!(
        svc.retomar_em_nova_conversa("outra@x.com", item, None, T0 + 2_000)
            .await
            .err()
            .map(|e| e.status),
        Some(404)
    );

    conj.fechar().await;
    Ok(())
}

async fn sozinha_item(pool: &SqlitePool, conv: i64) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM itens WHERE conversa_id = ?")
        .bind(conv)
        .fetch_one(pool)
        .await
}

/// Revisão B, item 1: depois de uma passagem de bastão bem-sucedida, os passos seguintes não
/// escolhem a mãe antiga de novo, mesmo que a porta não a arquive e já passado o intervalo.
#[tokio::test]
async fn fatia_r_dois_passos_apos_sucessao_chamam_a_porta_uma_vez() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let bastao = Arc::new(BastaoCaptura::default());
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone())
        .com_bastao(bastao.clone());

    let mae = conversa(
        &pool,
        "u@x.com",
        "sess-u",
        T0 - 10 * MIN,
        Some(T0 - 5 * MIN),
        &limite_de_erro("prompt is too long"),
    )
    .await?;
    item_entregue(&pool, "u@x.com", mae, T0 - 40 * MIN).await?;
    let filha = conversa(&pool, "u@x.com", "sess-u-f", T0, None, "").await?;
    subchat(&pool, "u@x.com", mae, filha, T0 - 30 * MIN).await?;

    assert_eq!(svc.passo_agora(T0).await?.bastoes, 1);
    let cp: String = sqlx::query_scalar("SELECT ultimo_checkpoint FROM conversas WHERE id = ?")
        .bind(mae)
        .fetch_one(&pool)
        .await?;
    assert_eq!(
        ler_checkpoint_bastao(&cp).and_then(|c| c.substituida_por_id),
        Some(mae + 1_000)
    );

    let r2 = svc.passo_agora(T0 + 2 * COOLDOWN_RETOMADA_MS).await?;
    assert_eq!(r2.bastoes, 0);
    assert_eq!(bastao.pedidos.lock().map_err(|_| "lock")?.len(), 1);
    assert_eq!(envios_para(&motor, mae), 0);

    conj.fechar().await;
    Ok(())
}

/// Porta de bastão que recusa como a equipe recusa a sucessora que caiu pelo mesmo erro.
#[derive(Default)]
struct BastaoBloqueado {
    chamadas: Mutex<usize>,
}

impl PortaBastaoRetomada for BastaoBloqueado {
    fn continuar_mae<'a>(
        &'a self,
        _email: String,
        conversa_id: i64,
        _pedido: PedidoBastao,
        _agora_ms: i64,
    ) -> FutRetomada<'a, Result<ResultadoBastao, Recusa>> {
        Box::pin(async move {
            if let Ok(mut g) = self.chamadas.lock() {
                *g += 1;
            }
            Err(Recusa::conflito(format!(
                "{} a sucessora #{conversa_id} caiu de novo pelo mesmo erro (crédito).",
                nucleo_equipe::bastao::PREFIXO_BASTAO_BLOQUEADO
            )))
        })
    }
}

#[derive(Default)]
struct SinoCaptura {
    avisos: Mutex<Vec<nucleo_redesenho::retomada::AvisoSinoRetomada>>,
}

impl nucleo_redesenho::retomada::PortaSinoRetomada for SinoCaptura {
    fn avisar(&self, aviso: nucleo_redesenho::retomada::AvisoSinoRetomada) {
        if let Ok(mut g) = self.avisos.lock() {
            g.push(aviso);
        }
    }
}

///  (legado achado 1): a sucessora caiu de novo pelo mesmo erro e a equipe recusa
/// o bastão. A retomada não conta como tentativa nem tenta de novo: o pedido fica
/// `esgotada`, um sino só, e os passos seguintes (mesmo depois do intervalo) não chamam a
/// porta outra vez.
#[tokio::test]
async fn fatia_r_bastao_recusado_pelo_mesmo_erro_esgota_e_avisa_uma_vez() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let bastao = Arc::new(BastaoBloqueado::default());
    let sino = Arc::new(SinoCaptura::default());
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone())
        .com_bastao(bastao.clone())
        .com_sino(sino.clone());

    let lim = limite_de_erro("Credit balance is too low");
    let suc = conversa(
        &pool,
        "c@x.com",
        "sess-suc",
        T0 - 10 * MIN,
        Some(T0 - 5 * MIN),
        &lim,
    )
    .await?;
    let item = item_entregue(&pool, "c@x.com", suc, T0 - 40 * MIN).await?;
    let filha = conversa(&pool, "c@x.com", "sess-suc-f", T0, None, "").await?;
    subchat(&pool, "c@x.com", suc, filha, T0 - 30 * MIN).await?;

    let r = svc.passo_agora(T0).await?;
    assert_eq!(r.bastoes, 0);
    assert_eq!(r.esgotadas, 1);
    assert_eq!(*bastao.chamadas.lock().map_err(|_| "lock")?, 1);
    let estado: String = sqlx::query_scalar("SELECT estado FROM retomadas WHERE item_id = ?")
        .bind(item)
        .fetch_one(&pool)
        .await?;
    assert_eq!(estado, "esgotada");
    let avisos = sino.avisos.lock().map_err(|_| "lock")?.clone();
    assert_eq!(avisos.len(), 1);
    assert_eq!(avisos[0].chave, format!("retomada-esgotada-{item}"));
    assert_eq!(envios_para(&motor, suc), 0);

    for passo in [T0 + MIN, T0 + COOLDOWN_RETOMADA_MS + 30 * MIN] {
        svc.passo_agora(passo).await?;
    }
    assert_eq!(*bastao.chamadas.lock().map_err(|_| "lock")?, 1);
    assert_eq!(sino.avisos.lock().map_err(|_| "lock")?.len(), 1);
    assert_eq!(envios_para(&motor, suc), 0);

    conj.fechar().await;
    Ok(())
}

///  (legado achado 4): "continuar em conversa nova" com a mãe rodando agora não
/// abre outra nem a arquiva; o limite velho sai.
#[tokio::test]
async fn fatia_r_nova_conversa_com_a_mae_rodando_devolve_ja_rodando() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let bastao = Arc::new(BastaoCaptura::default());
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone())
        .com_bastao(bastao.clone());

    let mae = conversa(
        &pool,
        "j@x.com",
        "sess-j",
        T0 - 5 * MIN,
        Some(T0 - 5 * MIN),
        &limite_de_erro("SIGTERM: o processo caiu"),
    )
    .await?;
    sqlx::query("UPDATE conversas SET rodando = 1, rodando_desde = ? WHERE id = ?")
        .bind(T0 - MIN)
        .bind(mae)
        .execute(&pool)
        .await?;
    let item = item_entregue(&pool, "j@x.com", mae, T0 - 20 * MIN).await?;

    let r = svc
        .retomar_em_nova_conversa("j@x.com", item, None, T0)
        .await?;
    assert_eq!((r.sucessora_id, r.recuperada_de_id), (mae, mae));
    assert!(bastao.pedidos.lock().map_err(|_| "lock")?.is_empty());
    let (estado, limite): (String, String) =
        sqlx::query_as("SELECT estado, limite FROM conversas WHERE id = ?")
            .bind(mae)
            .fetch_one(&pool)
            .await?;
    assert_eq!((estado.as_str(), limite.as_str()), ("ativa", ""));

    conj.fechar().await;
    Ok(())
}

/// R-res-1: a queda por erro de conta grava `{"tipo":"conta"}` com `definitivo` (não
/// mais o texto cru); o turno que começa depois limpa esse limite (a conta voltou a servir).
/// Limite de conta cru antigo não é tocado pelo turno, como antes.
#[tokio::test]
async fn r_res_1_queda_por_erro_de_conta_grava_json_e_o_turno_seguinte_limpa() -> Res {
    use nucleo_equipe::bastao::{PREFIXO_LIMITE_CONTA, ler_limite_bruto};

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone());

    let mae = conversa(&pool, "c@x.com", "sess-c", T0 - 10 * MIN, None, "").await?;
    let erro = "Claude Code can't use your Claude subscription, usually because a payment is \
                past due · Pay or renew at https://claude.ai/settings/billing";
    svc.ao_evento_motor(EventoMotorRetomada::TurnoFalhou {
        email: "c@x.com".into(),
        conversa_id: mae,
        erro: erro.into(),
        agora_ms: T0,
    })
    .await?;
    let lim: String = sqlx::query_scalar("SELECT limite FROM conversas WHERE id = ?")
        .bind(mae)
        .fetch_one(&pool)
        .await?;
    assert!(lim.starts_with(PREFIXO_LIMITE_CONTA), "{lim}");
    let lido = ler_limite_bruto(&lim).ok_or("limite")?;
    assert_eq!(lido.tipo, "conta");
    assert_eq!(lido.definitivo, Some(true));

    svc.ao_evento_motor(EventoMotorRetomada::TurnoIniciado {
        email: "c@x.com".into(),
        conversa_id: mae,
        agora_ms: T0 + MIN,
    })
    .await?;
    let lim: String = sqlx::query_scalar("SELECT limite FROM conversas WHERE id = ?")
        .bind(mae)
        .fetch_one(&pool)
        .await?;
    assert_eq!(lim, "");

    let antiga = conversa(&pool, "c@x.com", "sess-c2", T0, None, "401 Unauthorized").await?;
    svc.ao_evento_motor(EventoMotorRetomada::TurnoIniciado {
        email: "c@x.com".into(),
        conversa_id: antiga,
        agora_ms: T0 + MIN,
    })
    .await?;
    let lim: String = sqlx::query_scalar("SELECT limite FROM conversas WHERE id = ?")
        .bind(antiga)
        .fetch_one(&pool)
        .await?;
    assert_eq!(lim, "401 Unauthorized");

    conj.fechar().await;
    Ok(())
}

const ASSINATURA_3490: &str = "Claude Code can't use your Claude subscription, usually because a \
     payment is past due · Pay or renew at https://claude.ai/settings/billing (if you just paid, \
     try again shortly), or use an Anthropic API key instead";

/// R-res-2 (legado 957, segunda passada): mãe parada por erro de conta sem volta com
/// delegado vivo passa o bastão sem cancelar o filho; sem delegado é da pessoa; limite de uso
/// (volta sozinho) e o texto cru antigo seguem esperando, como antes.
#[tokio::test]
async fn r_res_2_erro_de_conta_sem_volta_com_delegado_vivo_passa_o_bastao() -> Res {
    use nucleo_equipe::bastao::limite_de_conta;

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let bastao = Arc::new(BastaoCaptura::default());
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone())
        .com_bastao(bastao.clone());

    let parou = Some(T0 - 5 * MIN);
    let lim = limite_de_conta(ASSINATURA_3490);
    // Mãe com sub chat vivo: bastão.
    let mae = conversa(&pool, "a@x.com", "sess-a", T0 - 10 * MIN, parou, &lim).await?;
    let item = item_entregue(&pool, "a@x.com", mae, T0 - 40 * MIN).await?;
    let filha = conversa(&pool, "a@x.com", "sess-a-f", T0, None, "").await?;
    let tr = subchat(&pool, "a@x.com", mae, filha, T0 - 30 * MIN).await?;
    // Sozinha: fica para a pessoa.
    let sozinha = conversa(&pool, "s@x.com", "sess-s", T0 - 10 * MIN, parou, &lim).await?;
    item_entregue(&pool, "s@x.com", sozinha, T0 - 40 * MIN).await?;
    // Limite de uso (volta sozinho), com filho: espera.
    let uso = conversa(
        &pool,
        "u@x.com",
        "sess-u",
        T0 - 10 * MIN,
        parou,
        &limite_de_conta("429 rate limit"),
    )
    .await?;
    item_entregue(&pool, "u@x.com", uso, T0 - 40 * MIN).await?;
    let fu = conversa(&pool, "u@x.com", "sess-u-f", T0, None, "").await?;
    subchat(&pool, "u@x.com", uso, fu, T0 - 30 * MIN).await?;
    // Texto cru antigo, com filho: espera, como antes.
    let cru = conversa(
        &pool,
        "c@x.com",
        "sess-c",
        T0 - 10 * MIN,
        parou,
        "401 Unauthorized",
    )
    .await?;
    item_entregue(&pool, "c@x.com", cru, T0 - 40 * MIN).await?;
    let fc = conversa(&pool, "c@x.com", "sess-c-f", T0, None, "").await?;
    subchat(&pool, "c@x.com", cru, fc, T0 - 30 * MIN).await?;

    let r = svc.passo_agora(T0).await?;
    assert_eq!(r.bastoes, 1);
    let pedidos = bastao.pedidos.lock().map_err(|_| "lock")?.clone();
    assert_eq!(pedidos.len(), 1);
    assert_eq!(pedidos[0].1, mae);
    assert_eq!(pedidos[0].2.item_id, Some(item));
    assert!(!pedidos[0].2.solicitada_pela_pessoa);
    assert!(
        pedidos[0].2.motivo.contains("past due"),
        "{}",
        pedidos[0].2.motivo
    );
    for c in [mae, sozinha, uso, cru] {
        assert_eq!(envios_para(&motor, c), 0, "conversa {c}");
    }
    // Nenhum filho cancelado ou mexido pela retomada.
    let (estado_tr, estado_f): (String, String) = sqlx::query_as(
        "SELECT t.estado, c.estado FROM trocas t JOIN conversas c ON c.id = t.destino_conversa_id \
         WHERE t.id = ?",
    )
    .bind(tr)
    .fetch_one(&pool)
    .await?;
    assert_eq!(
        (estado_tr.as_str(), estado_f.as_str()),
        ("entregue", "ativa")
    );

    conj.fechar().await;
    Ok(())
}

/// Porta de reserva falsa (R-res-3): `saida` responde `tem_saida`; `troca` é o que
/// `trocar_e_enviar` devolve; guarda os envios (sessão e texto) e o erro recebido.
struct ReservaFalsa {
    saida: bool,
    troca: Result<bool, String>,
    envios: Mutex<Vec<(EnvioRetomadaMotor, String)>>,
}

impl ReservaFalsa {
    fn nova(saida: bool, troca: Result<bool, String>) -> Self {
        Self {
            saida,
            troca,
            envios: Mutex::new(Vec::new()),
        }
    }
    fn envios(&self) -> Vec<(EnvioRetomadaMotor, String)> {
        self.envios.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl nucleo_redesenho::retomada::PortaReservaRetomada for ReservaFalsa {
    fn tem_saida<'a>(
        &'a self,
        _email: String,
        _conversa_id: i64,
        _agente: String,
        _sessao: String,
    ) -> FutRetomada<'a, bool> {
        Box::pin(async move { self.saida })
    }

    fn trocar_e_enviar<'a>(
        &'a self,
        envio: EnvioRetomadaMotor,
        erro: String,
    ) -> FutRetomada<'a, Result<bool, String>> {
        Box::pin(async move {
            if let Ok(mut g) = self.envios.lock() {
                g.push((envio, erro));
            }
            self.troca.clone()
        })
    }
}

async fn coluna(pool: &SqlitePool, sql: &str, id: i64) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(sql).bind(id).fetch_one(pool).await
}

/// R-res-3: espelho do legado 957. Mãe parada por assinatura com pagamento
/// pendente e sub chat vivo: 1ª passada, com reserva, tenta uma vez **na mesma sessão** (pela
/// porta, que troca a conta antes de mandar) e não abre conversa; 2ª passada, a mesma sessão
/// caiu de novo pelo mesmo bloqueio depois do cooldown: passa o bastão sem cancelar o filho, e
/// a reserva não é tentada de novo.
#[tokio::test]
async fn r_res_3_espelho_957_reserva_uma_vez_e_persistindo_passa_o_bastao() -> Res {
    use nucleo_equipe::bastao::limite_de_conta;

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let bastao = Arc::new(BastaoCaptura::default());
    let reserva = Arc::new(ReservaFalsa::nova(true, Ok(true)));
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone())
        .com_bastao(bastao.clone())
        .com_reserva(reserva.clone());

    let lim = limite_de_conta(ASSINATURA_3490);
    let mae = conversa(
        &pool,
        "l@x.com",
        "sess-chefe-3490",
        T0 - 10 * MIN,
        Some(T0 - 5 * MIN),
        &lim,
    )
    .await?;
    let item = item_entregue(&pool, "l@x.com", mae, T0 - 40 * MIN).await?;
    let sub = conversa(&pool, "l@x.com", "sess-sub-3490", T0, None, "").await?;
    let tr = subchat(&pool, "l@x.com", mae, sub, T0 - 30 * MIN).await?;

    // 1ª passada: reserva uma vez, na mesma sessão; nada de bastão nem de envio pelo motor.
    let r1 = svc.passo_agora(T0).await?;
    assert_eq!(r1.retomadas, 1);
    assert_eq!(r1.bastoes, 0);
    let envios = reserva.envios();
    assert_eq!(envios.len(), 1);
    assert_eq!(envios[0].0.sessao, "sess-chefe-3490");
    assert_eq!(envios[0].0.conversa_id, mae);
    assert_eq!(envios[0].0.item_id, item);
    assert!(!envios[0].0.manual);
    assert!(
        envios[0].0.texto.contains("erro da conta"),
        "{}",
        envios[0].0.texto
    );
    assert!(envios[0].1.contains("past due"));
    assert_eq!(envios_para(&motor, mae), 0);
    assert!(bastao.pedidos.lock().map_err(|_| "lock")?.is_empty());
    assert_eq!(
        coluna(
            &pool,
            "SELECT motivo || ':' || tentativas FROM retomadas WHERE item_id = ?",
            item
        )
        .await?,
        "reserva:1"
    );
    assert_eq!(
        coluna(
            &pool,
            "SELECT CAST(rodando AS TEXT) FROM conversas WHERE id = ?",
            mae
        )
        .await?,
        "1"
    );

    // Passo repetido logo depois não tenta de novo (rodando, e a tentativa do item já foi).
    let r_rep = svc.passo_agora(T0 + MIN).await?;
    assert_eq!(r_rep.retomadas + r_rep.bastoes, 0);
    assert_eq!(reserva.envios().len(), 1);

    // A mesma sessão começa e cai de novo pelo mesmo bloqueio, depois do cooldown.
    let t1 = T0 + COOLDOWN_RETOMADA_MS + 6 * MIN;
    svc.ao_evento_motor(EventoMotorRetomada::TurnoIniciado {
        email: "l@x.com".into(),
        conversa_id: mae,
        agora_ms: t1 - 10 * MIN,
    })
    .await?;
    svc.ao_evento_motor(EventoMotorRetomada::TurnoFalhou {
        email: "l@x.com".into(),
        conversa_id: mae,
        erro: ASSINATURA_3490.into(),
        agora_ms: t1 - 5 * MIN,
    })
    .await?;

    // 2ª passada: bastão, sem nova reserva, sem cancelar o sub chat.
    let r2 = svc.passo_agora(t1 + ESPERA_QUEDA_MS).await?;
    assert_eq!(
        r2.bastoes, 1,
        "passou o bastão da mãe bloqueada por assinatura"
    );
    assert_eq!(reserva.envios().len(), 1);
    let pedidos = bastao.pedidos.lock().map_err(|_| "lock")?.clone();
    assert_eq!(pedidos.len(), 1);
    assert_eq!(pedidos[0].1, mae);
    assert_eq!(pedidos[0].2.item_id, Some(item));
    assert!(pedidos[0].2.motivo.contains("past due"));
    assert_eq!(
        coluna(&pool, "SELECT estado FROM trocas WHERE id = ?", tr).await?,
        "entregue"
    );
    assert_eq!(
        coluna(&pool, "SELECT estado FROM conversas WHERE id = ?", sub).await?,
        "ativa"
    );

    conj.fechar().await;
    Ok(())
}

/// R-res-3: sem saída na primeira passada, vai direto ao bastão (o ramo de assinatura do
/// legado, generalizado); a saída que some na hora da troca (`Ok(false)`) também; a falha da
/// troca conta como a tentativa do item (o próximo passo, persistindo, é o bastão). Conversa
/// sozinha com saída tenta a reserva (bastão é que precisa de delegado).
#[tokio::test]
async fn r_res_3_sem_saida_ou_saida_sumida_vai_ao_bastao_e_falha_conta_como_tentativa() -> Res {
    use nucleo_equipe::bastao::limite_de_conta;

    let lim = limite_de_conta(ASSINATURA_3490);
    for (saida, troca, espera_reserva, espera_bastao) in [
        (false, Ok(true), 0usize, 1usize),
        (true, Ok(false), 1, 1),
        (true, Err("nó caiu".to_owned()), 1, 0),
    ] {
        let tmp = tempfile::tempdir()?;
        let conj = abrir_conjunto_bancos(tmp.path()).await?;
        let pool = conj.nucleo.pool.clone();
        let motor = Arc::new(MotorCaptura::default());
        let bastao = Arc::new(BastaoCaptura::default());
        let reserva = Arc::new(ReservaFalsa::nova(saida, troca.clone()));
        let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone())
            .com_bastao(bastao.clone())
            .com_reserva(reserva.clone());
        let mae = conversa(
            &pool,
            "m@x.com",
            "sess-m",
            T0 - 10 * MIN,
            Some(T0 - 5 * MIN),
            &lim,
        )
        .await?;
        let item = item_entregue(&pool, "m@x.com", mae, T0 - 40 * MIN).await?;
        let filha = conversa(&pool, "m@x.com", "sess-m-f", T0, None, "").await?;
        subchat(&pool, "m@x.com", mae, filha, T0 - 30 * MIN).await?;

        let r = svc.passo_agora(T0).await?;
        let caso = format!("saida={saida} troca={troca:?}");
        assert_eq!(reserva.envios().len(), espera_reserva, "{caso}");
        assert_eq!(r.bastoes, espera_bastao, "{caso}");
        assert_eq!(envios_para(&motor, mae), 0, "{caso}");
        // Nenhum caso deixa a mãe marcada como rodando à toa.
        assert_eq!(
            coluna(
                &pool,
                "SELECT CAST(rodando AS TEXT) FROM conversas WHERE id = ?",
                mae
            )
            .await?,
            "0",
            "{caso}"
        );
        if troca.is_err() {
            assert_eq!(
                coluna(&pool, "SELECT motivo || ':' || tentativas || ':' || ultimo_erro FROM retomadas WHERE item_id = ?", item).await?,
                "reserva:1:nó caiu"
            );
            // Persistindo depois do cooldown: bastão, sem nova reserva.
            let r2 = svc.passo_agora(T0 + COOLDOWN_RETOMADA_MS + MIN).await?;
            assert_eq!(r2.bastoes, 1, "{caso}");
            assert_eq!(reserva.envios().len(), 1, "{caso}");
        }
        conj.fechar().await;
    }

    // Sozinha, com saída: tenta a reserva (sem bastão, que precisa de delegado).
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = conj.nucleo.pool.clone();
    let motor = Arc::new(MotorCaptura::default());
    let bastao = Arc::new(BastaoCaptura::default());
    let reserva = Arc::new(ReservaFalsa::nova(true, Ok(true)));
    let svc = ServicoRetomada::novo(pool.clone(), conj.eventos.pool.clone(), motor.clone())
        .com_bastao(bastao.clone())
        .com_reserva(reserva.clone());
    let so = conversa(
        &pool,
        "s@x.com",
        "sess-so",
        T0 - 10 * MIN,
        Some(T0 - 5 * MIN),
        &lim,
    )
    .await?;
    item_entregue(&pool, "s@x.com", so, T0 - 40 * MIN).await?;
    // Limite de uso (volta sozinho): a reserva da queda não é com ele.
    let uso = conversa(
        &pool,
        "u@x.com",
        "sess-u",
        T0 - 10 * MIN,
        Some(T0 - 5 * MIN),
        &limite_de_conta("429 rate limit"),
    )
    .await?;
    item_entregue(&pool, "u@x.com", uso, T0 - 40 * MIN).await?;
    let r = svc.passo_agora(T0).await?;
    assert_eq!(r.retomadas, 1);
    assert_eq!(r.bastoes, 0);
    let envios = reserva.envios();
    assert_eq!(envios.len(), 1);
    assert_eq!(envios[0].0.conversa_id, so);
    conj.fechar().await;
    Ok(())
}
