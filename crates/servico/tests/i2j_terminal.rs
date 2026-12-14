//! I-2j: terminal PTY da Onda 3 gravando `terminal_sessoes` e `auditoria_c5` pelo caderno 5
//! (`CADERNO-5` §4, `C5-25..29`; PLANO-I2 §4 "I-2j").
//!
//! **Escritos sem rodar** (regra: a fatia não roda cargo; a I-2·Z roda tudo).
//!
//! Cobre: caminho feliz (abrir → linha `ativa` + auditoria; entrada nunca registrada; fechar →
//! `encerrada`/`fechado`), permissão negada (A2 `exigir_admin`, `so_apps`, serviço, sem
//! `X-Nucleo-Acao`: nada gravado), entrada inválida (nada gravado), fluxo SSE contando cliente,
//! reinício (a linha sobrevive como "sem cliente" e a órfã fecha quando o dono abre outro), e as
//! cascatas da I-2a/I-2c conferidas pela tabela (o PTY vivo cai na próxima chamada).
//!
//! Consultas SQL provadas no sqlite3 sobre as migrações oficiais (`nucleo` 046..052 sem a 048,
//! que o código reconstrói; `eventos` 001..006).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::time::Duration;

use i2_comum::{Ambiente, TOK_ADM, TOK_ANA, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir};
use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, RegrasCaminhoAditivas,
};
use nucleo_arquivos_eventos::c5::repositorio::PedidoAbrirTerminalRepo;
use nucleo_arquivos_eventos::c5::terminal_e_ditado::{ContextoAcessoTerminal, PoliticaTerminalNo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SESSOES: &str = "/api/v1/areas/trabalho/terminal/sessoes";

async fn subir_terminal(exigir_admin: bool) -> Ambiente {
    i2_comum::subir_com(|c| {
        c.terminal.habilitado = true;
        c.terminal.exigir_admin = exigir_admin;
    })
    .await
}

fn cab_mutacao(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

async fn abrir(amb: &Ambiente, tok: &str) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        SESSOES,
        &cab_mutacao(tok),
        Some(r#"{"cols":80,"rows":24}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.corpo));
    let id = r.json()["sessao"]["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("trm_"), "o id passa a ser o do C5: {id}");
    id
}

async fn post_sessao(
    amb: &Ambiente,
    tok: &str,
    id: &str,
    acao_rota: &str,
    corpo: &str,
) -> i2_comum::Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("{SESSOES}/{id}/{acao_rota}"),
        &cab_mutacao(tok),
        Some(corpo),
    )
    .await
}

/// `(estado, pessoa, area_id, no_id, clientes_conectados, sem_cliente_desde, motivo)`.
type Linha = (
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
    Option<String>,
);

async fn linha(amb: &Ambiente, id: &str) -> Option<Linha> {
    sqlx::query_as(
        "SELECT estado, pessoa, area_id, no_id, clientes_conectados, sem_cliente_desde, \
                motivo_encerramento \
           FROM terminal_sessoes WHERE sessao_term_id = ?1",
    )
    .bind(id)
    .fetch_optional(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

async fn linhas_da_pessoa(amb: &Ambiente, pessoa: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM terminal_sessoes WHERE pessoa = ?1")
        .bind(pessoa)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

async fn auditorias(amb: &Ambiente, acao_c5: &str, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM auditoria_c5 WHERE categoria = 'terminal' AND acao = ?1 AND alvo = ?2",
    )
    .bind(acao_c5)
    .bind(id)
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap()
}

/// Espera até `cond` valer para a linha (prazo `prazo`).
async fn esperar_linha(
    amb: &Ambiente,
    id: &str,
    prazo: Duration,
    cond: impl Fn(&Linha) -> bool,
) -> Linha {
    let fim = tokio::time::Instant::now() + prazo;
    loop {
        if let Some(l) = linha(amb, id).await
            && cond(&l)
        {
            return l;
        }
        assert!(
            tokio::time::Instant::now() < fim,
            "linha {id} não chegou ao estado esperado: {:?}",
            linha(amb, id).await
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Abre uma linha `ativa` direto pelo C5, com `criado_em` de uma hora atrás e **sem PTY em
/// memória**: o que sobra no banco de um processo anterior.
async fn criar_orfa(amb: &Ambiente, pessoa: &str) -> String {
    let ctx = ContextoAcessoTerminal {
        auth: ContextoAutorizacaoC5::admin_valido(false),
        pessoa_atual: pessoa.to_owned(),
        dono_sessao: None,
        terminal_habilitado: true,
        dois_fatores_habilitado_instalacao: false,
        dois_fatores_ativo_conta: false,
    };
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let agora = servico::util::agora_unix();
    amb.nucleo
        .c5
        .abrir_sessao_terminal(
            &ctx,
            &politica,
            &PedidoAbrirTerminalRepo {
                area_id: "trabalho".to_owned(),
                no_id: "local".to_owned(),
                raiz_area: amb.raiz_trabalho.to_string_lossy().into_owned(),
                pasta_rel_bruta: None,
                cols: 80,
                rows: 24,
            },
            agora - 3_600,
            &RegrasCaminhoAditivas::default(),
        )
        .await
        .expect("abrir linha órfã pelo C5")
        .sessao_term_id
}

// ------------------------------------------------------------ caminho feliz

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2j_abrir_grava_linha_e_auditoria_entrada_nunca_registrada_fechar_encerra() {
    let amb = subir_terminal(true).await;
    let id = abrir(&amb, TOK_ADM).await;

    let (estado, pessoa, area, no, clientes, sem_cliente, motivo) = linha(&amb, &id).await.unwrap();
    assert_eq!(estado, "ativa");
    assert_eq!(pessoa, "adm", "pessoa do C5 = chave de membro da conta");
    assert_eq!(area, "trabalho");
    assert_eq!(no, "local");
    assert_eq!(clientes, 0);
    assert!(
        sem_cliente.is_some(),
        "abre sem cliente até o fluxo conectar"
    );
    assert!(motivo.is_none());
    assert_eq!(auditorias(&amb, "abrir", &id).await, 1);

    // A lista (PTY vivos em memória) mostra a sessão com o id do C5.
    let r = pedir(amb.porta, "GET", SESSOES, &[bearer(TOK_ADM)], None).await;
    assert_eq!(r.status, 200);
    assert!(
        r.json()["sessoes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == id.as_str()),
        "{}",
        r.json()
    );

    // Entrada: nada dela vai para banco ou auditoria.
    let r = post_sessao(
        &amb,
        TOK_ADM,
        &id,
        "entrada",
        r#"{"dados":"echo SEGREDO-I2J-7781\n"}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));

    // Redimensionar grava no C5.
    let r = post_sessao(
        &amb,
        TOK_ADM,
        &id,
        "redimensionar",
        r#"{"cols":120,"rows":40}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let (cols, rows): (i64, i64) =
        sqlx::query_as("SELECT cols, rows FROM terminal_sessoes WHERE sessao_term_id = ?1")
            .bind(&id)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!((cols, rows), (120, 40));

    let r = post_sessao(&amb, TOK_ADM, &id, "fechar", "{}").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let (estado, _, _, _, clientes, _, motivo) = linha(&amb, &id).await.unwrap();
    assert_eq!(estado, "encerrada");
    assert_eq!(motivo.as_deref(), Some("fechado"));
    assert_eq!(clientes, 0);
    assert_eq!(auditorias(&amb, "encerrar", &id).await, 1);

    let vazou: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auditoria_c5 \
          WHERE detalhes_json LIKE '%SEGREDO%' OR motivo LIKE '%SEGREDO%' OR alvo LIKE '%SEGREDO%'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(vazou, 0, "entrada do terminal nunca vai para a auditoria");

    // Fechar de novo: a sessão já saiu da memória (404), a linha não muda.
    let r = post_sessao(&amb, TOK_ADM, &id, "fechar", "{}").await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ permissão negada

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2j_exigir_admin_a2_e_recusas_nao_gravam_nada() {
    let amb = subir_terminal(true).await;

    // A2: com `exigir_admin` (padrão), membro não-admin não abre.
    let r = pedir(
        amb.porta,
        "POST",
        SESSOES,
        &cab_mutacao(TOK_ANA),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.corpo));
    // `so_apps` e serviço: 403.
    let r = pedir(
        amb.porta,
        "POST",
        SESSOES,
        &cab_mutacao(TOK_SO_APPS),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = pedir(
        amb.porta,
        "POST",
        SESSOES,
        &cab_mutacao(TOK_SVC),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
    // Sem `X-Nucleo-Acao`: 403, mesmo para o admin.
    let r = pedir(
        amb.porta,
        "POST",
        SESSOES,
        &[bearer(TOK_ADM), origem()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);

    for p in ["ana", "soapps", "robo", "adm"] {
        assert_eq!(
            linhas_da_pessoa(&amb, p).await,
            0,
            "recusa não grava linha ({p})"
        );
    }

    // Sessão alheia: Ana não enxerga a do admin nem com `exigir_admin = false` (outro ambiente).
    let amb2 = subir_terminal(false).await;
    let id_adm = abrir(&amb2, TOK_ADM).await;
    let id_ana = abrir(&amb2, TOK_ANA).await;
    assert_eq!(linha(&amb2, &id_ana).await.unwrap().1, "ana");
    let r = post_sessao(&amb2, TOK_ANA, &id_adm, "fechar", "{}").await;
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(linha(&amb2, &id_adm).await.unwrap().0, "ativa");
    for (tok, id) in [(TOK_ADM, &id_adm), (TOK_ANA, &id_ana)] {
        let r = post_sessao(&amb2, tok, id, "fechar", "{}").await;
        assert_eq!(r.status, 200);
    }
}

// ------------------------------------------------------------ entrada inválida

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2j_entrada_invalida_nao_grava_linha() {
    let amb = subir_terminal(true).await;
    for corpo in [
        r#"{"colunas":80}"#,
        r#"{"pasta":"../fora"}"#,
        r#"{"pasta":".git"}"#,
        "nao-json",
    ] {
        let r = pedir(
            amb.porta,
            "POST",
            SESSOES,
            &cab_mutacao(TOK_ADM),
            Some(corpo),
        )
        .await;
        assert!(
            matches!(r.status, 400 | 403 | 404),
            "{corpo} deveria ser recusado: {} {}",
            r.status,
            String::from_utf8_lossy(&r.corpo)
        );
    }
    assert_eq!(linhas_da_pessoa(&amb, "adm").await, 0);

    // Sessão inexistente: 404 antes do banco.
    let r = post_sessao(
        &amb,
        TOK_ADM,
        "trm_naoexiste",
        "redimensionar",
        r#"{"cols":80,"rows":24}"#,
    )
    .await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ fluxo conta cliente

/// Abre o SSE e devolve a conexão aberta (lê só o cabeçalho).
async fn abrir_fluxo(amb: &Ambiente, tok: &str, id: &str) -> (u16, TcpStream) {
    let mut s = TcpStream::connect(("127.0.0.1", amb.porta)).await.unwrap();
    let req = format!(
        "GET {SESSOES}/{id}/fluxo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {tok}\r\n\r\n",
        amb.porta
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), async {
        while !buf.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut b).await.unwrap();
            if n == 0 {
                break;
            }
            buf.push(b[0]);
        }
    })
    .await
    .expect("cabeçalho do fluxo em 10 s");
    let status = String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    (status, s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2j_fluxo_conta_e_desconta_cliente() {
    let amb = subir_terminal(true).await;
    let id = abrir(&amb, TOK_ADM).await;

    let (status, conexao) = abrir_fluxo(&amb, TOK_ADM, &id).await;
    assert_eq!(status, 200);
    let l = esperar_linha(&amb, &id, Duration::from_secs(5), |l| l.4 == 1).await;
    assert!(l.5.is_none(), "com cliente, sem `sem_cliente_desde`");

    drop(conexao);
    // O servidor nota a queda no próximo envio (no máximo o pulso de 20 s).
    let l = esperar_linha(&amb, &id, Duration::from_secs(35), |l| l.4 == 0).await;
    assert!(
        l.5.is_some(),
        "sem cliente de novo: conta para a ociosidade do C5"
    );
    assert_eq!(l.0, "ativa");

    let r = post_sessao(&amb, TOK_ADM, &id, "fechar", "{}").await;
    assert_eq!(r.status, 200);
}

// ------------------------------------------------------------ reinício

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2j_sessao_sobrevive_ao_reinicio_como_desconectada_e_orfa_fecha_ao_abrir_outra() {
    let amb = subir_terminal(true).await;
    // Linha de um processo anterior que morreu com um cliente conectado.
    let orfa = criar_orfa(&amb, "adm").await;
    sqlx::query(
        "UPDATE terminal_sessoes SET clientes_conectados = 1, sem_cliente_desde = NULL \
          WHERE sessao_term_id = ?1",
    )
    .bind(&orfa)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();

    // Subida: o laço da I-2 chama `terminal::ao_subir` (reconciliar clientes no boot).
    let (parar_tx, parar_rx) = tokio::sync::watch::channel(false);
    let laco = servico::i2_manutencao::iniciar(amb.srv.clone(), parar_rx);
    let l = esperar_linha(&amb, &orfa, Duration::from_secs(90), |l| {
        l.4 == 0 && l.5.is_some()
    })
    .await;
    let _ = parar_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(15), laco).await;
    assert_eq!(l.0, "ativa", "a sessão sobrevive ao reinício, desconectada");

    // A lista mostra só PTY vivos: a órfã não aparece (não aceita fluxo nem entrada).
    let r = pedir(amb.porta, "GET", SESSOES, &[bearer(TOK_ADM)], None).await;
    assert_eq!(r.status, 200);
    assert!(
        !r.json()["sessoes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == orfa.as_str())
    );

    // O dono abre outro terminal na área: a órfã fecha com `saida_shell`.
    let id = abrir(&amb, TOK_ADM).await;
    let (estado, _, _, _, _, _, motivo) = linha(&amb, &orfa).await.unwrap();
    assert_eq!(estado, "encerrada");
    assert_eq!(motivo.as_deref(), Some("saida_shell"));
    assert_eq!(auditorias(&amb, "encerrar", &orfa).await, 1);
    assert_eq!(linha(&amb, &id).await.unwrap().0, "ativa");

    let r = post_sessao(&amb, TOK_ADM, &id, "fechar", "{}").await;
    assert_eq!(r.status, 200);
}

// ------------------------------------------------------------ cascatas (I-2a e I-2c)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2j_suspender_pessoa_encerra_pela_tabela_e_o_pty_cai() {
    let amb = subir_terminal(true).await;
    let id = abrir(&amb, TOK_ADM).await;

    // A cascata de suspensão da I-2a chama esta função do C5 com a pessoa da conta.
    let revogadas = amb
        .nucleo
        .c5
        .revogar_sessoes_terminal_pessoa("adm", servico::util::agora_unix())
        .await
        .unwrap();
    assert!(revogadas.iter().any(|r| r.sessao_term_id == id));
    let (estado, _, _, _, clientes, _, motivo) = linha(&amb, &id).await.unwrap();
    assert_eq!(estado, "encerrada");
    assert_eq!(motivo.as_deref(), Some("revogacao"));
    assert_eq!(clientes, 0);
    assert_eq!(auditorias(&amb, "revogar_pessoa", &id).await, 1);

    // O PTY vivo cai na próxima chamada que passa pelo banco (aqui, redimensionar: 409)...
    let r = post_sessao(
        &amb,
        TOK_ADM,
        &id,
        "redimensionar",
        r#"{"cols":90,"rows":30}"#,
    )
    .await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.codigo(), "terminal.sessao_ja_encerrada");
    // ... e sai da memória: entrada não acha mais a sessão.
    let r = post_sessao(&amb, TOK_ADM, &id, "entrada", r#"{"dados":"x"}"#).await;
    assert_eq!(r.status, 404, "{}", String::from_utf8_lossy(&r.corpo));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2j_arquivar_area_encerra_pela_tabela_e_o_fluxo_recusa() {
    let amb = subir_terminal(true).await;
    let id = abrir(&amb, TOK_ADM).await;

    // A cascata de arquivamento da I-2c chama esta função do C5.
    amb.nucleo
        .c5
        .revogar_sessoes_terminal_area("trabalho", servico::util::agora_unix())
        .await
        .unwrap();
    let (estado, _, _, _, _, _, motivo) = linha(&amb, &id).await.unwrap();
    assert_eq!(estado, "encerrada");
    assert_eq!(motivo.as_deref(), Some("area_arquivada"));

    let r = pedir(
        amb.porta,
        "GET",
        &format!("{SESSOES}/{id}/fluxo"),
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.corpo));
    let r = post_sessao(&amb, TOK_ADM, &id, "entrada", r#"{"dados":"x"}"#).await;
    assert_eq!(r.status, 404, "o PTY saiu da memória");
}
