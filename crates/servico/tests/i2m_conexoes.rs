//! I-2m: C7 navegadores do nó e proxy do computador (`c7_conexoes.rs`).
//!
//! **Escritos e não rodados** (regra: sem cargo até a I-2·Z). Cobrem: sem login, conta
//! `so_apps`, serviço, falta de `X-Nucleo-Acao` e de `Idempotency-Key`, caminho feliz de perfil e
//! sessão (com repetição idempotente), isolamento TC7 (administrador alheio dá 403, nó de outra
//! pessoa dá 403 `A7`), SSRF `R12` no `navegar`, entrada em modo `observar`, pedido de proxy
//! vencido, consentimento temporário vencido, nomes com padrão anti-segredo que não abortam
//! revogação nem encerramento, cookies que nunca voltam na resposta e rotas de saída.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, TOK_ADM, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir, subir,
};
use serde_json::Value;

const NO_BOB: &str = "no-bob-pc";
const BASE: &str = "/api/v1/conexoes";

fn chave(k: &str) -> (&'static str, String) {
    ("Idempotency-Key", k.to_owned())
}

/// Cabeçalhos de mutação completos de `tok` com a chave `k`.
fn mutacao(tok: &str, k: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao(), chave(k)]
}

fn leitura(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem()]
}

/// Nó pareado de `bob` (dono) para as rotas de proxy (`A7`).
async fn parear_no_bob(amb: &Ambiente) {
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO nos_usuarios_so \
         (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
         VALUES (?1, 'bob', 'bob', 'linux', 'sha256:teste-i2m', ?2)",
    )
    .bind(NO_BOB)
    .bind(agora)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

async fn criar_perfil(amb: &Ambiente, tok: &str, k: &str, corpo: &str) -> Value {
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/perfis"),
        &mutacao(tok, k),
        Some(corpo),
    )
    .await;
    assert_eq!(
        r.status,
        201,
        "criar perfil: {}",
        String::from_utf8_lossy(&r.corpo)
    );
    r.json()["perfil"].clone()
}

async fn abrir_sessao(amb: &Ambiente, tok: &str, perfil: &str, k: &str, corpo: &str) -> Value {
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{perfil}/sessoes"),
        &mutacao(tok, k),
        Some(corpo),
    )
    .await;
    assert!(
        r.status == 201 || r.status == 200,
        "abrir sessão: {} {}",
        r.status,
        String::from_utf8_lossy(&r.corpo)
    );
    r.json()["sessao"].clone()
}

fn texto(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

// ------------------------------------------------------------ quem pode

#[tokio::test]
async fn i2m_sem_login_401_e_so_apps_e_servico_403() {
    let amb = subir().await;
    let caminho = format!("{BASE}/navegadores");

    let r = pedir(amb.porta, "GET", &caminho, &[origem()], None).await;
    assert_eq!(r.status, 401);

    let r = pedir(amb.porta, "GET", &caminho, &leitura(TOK_SO_APPS), None).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.somente_apps");

    let r = pedir(amb.porta, "GET", &caminho, &leitura(TOK_SVC), None).await;
    assert_eq!(r.status, 403);

    let r = pedir(amb.porta, "GET", &caminho, &leitura(TOK_BOB), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let v = r.json();
    assert!(v["perfis"].is_array());
    assert_eq!(v["cotas"]["max_abas"], 8);
}

#[tokio::test]
async fn i2m_mutacao_exige_acao_e_chave() {
    let amb = subir().await;
    let caminho = format!("{BASE}/navegadores/perfis");
    let corpo = r#"{"tipo":"persistente_pessoa","nome":"Casa"}"#;

    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_BOB), origem(), chave("k-sem-acao")],
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.cabecalho_acao_obrigatorio");

    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_BOB), origem(), acao()],
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "contrato.campo_invalido");
}

#[tokio::test]
async fn i2m_entrada_invalida_400() {
    let amb = subir().await;
    let caminho = format!("{BASE}/navegadores/perfis");
    for (k, corpo) in [
        ("k-inv-1", r#"{"tipo":"perfil_magico"}"#),
        ("k-inv-2", r#"{"tipo":"persistente_pessoa","extra":1}"#),
        ("k-inv-3", r#"{"tipo":"persistente_site"}"#),
    ] {
        let r = pedir(
            amb.porta,
            "POST",
            &caminho,
            &mutacao(TOK_BOB, k),
            Some(corpo),
        )
        .await;
        assert_eq!(
            r.status,
            400,
            "{corpo}: {}",
            String::from_utf8_lossy(&r.corpo)
        );
    }
    // `max_abas` acima do teto (8): o domínio C7 responde `429 navegador.limite_abas`
    // (`validar_max_abas`, C7-06, o mesmo código de abrir aba além do teto).
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &mutacao(TOK_BOB, "k-inv-4"),
        Some(r#"{"tipo":"persistente_pessoa","max_abas":99}"#),
    )
    .await;
    assert_eq!(r.status, 429, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.codigo(), "navegador.limite_abas");
    // Viewport fora do teto ao abrir sessão.
    let p = criar_perfil(
        &amb,
        TOK_BOB,
        "k-perfil-vp",
        r#"{"tipo":"persistente_pessoa"}"#,
    )
    .await;
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{}/sessoes", texto(&p["id"])),
        &mutacao(TOK_BOB, "k-sessao-vp"),
        Some(r#"{"largura":5000,"altura":800}"#),
    )
    .await;
    assert_eq!(r.status, 400);
}

// ------------------------------------------------------------ caminho feliz

#[tokio::test]
async fn i2m_perfil_e_sessao_caminho_feliz_com_repeticao() {
    let amb = subir().await;
    let corpo = r#"{"tipo":"persistente_pessoa","nome":"Banco"}"#;
    let p = criar_perfil(&amb, TOK_BOB, "k-perfil-1", corpo).await;
    let pid = texto(&p["id"]);
    assert_eq!(pid.len(), 32);
    assert_eq!(p["tipo"], "persistente_pessoa");
    assert!(
        p.get("dir_rel").is_none(),
        "sem campos internos na resposta"
    );

    // Mesma chave: mesmo perfil, 200 repetido.
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/perfis"),
        &mutacao(TOK_BOB, "k-perfil-1"),
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["repetido"], true);
    assert_eq!(texto(&r.json()["perfil"]["id"]), pid);

    let r = pedir(
        amb.porta,
        "GET",
        &format!("{BASE}/navegadores"),
        &leitura(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        r.json()["perfis"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == pid.as_str())
    );

    let s = abrir_sessao(&amb, TOK_BOB, &pid, "k-sessao-1", "{}").await;
    let sid = texto(&s["id"]);
    assert_eq!(s["modo_controle"], "observar");

    // Segunda abertura anexa à viva.
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{pid}/sessoes"),
        &mutacao(TOK_BOB, "k-sessao-2"),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["anexada"], true);
    assert_eq!(texto(&r.json()["sessao"]["id"]), sid);

    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{pid}/sessoes/{sid}/assumir"),
        &mutacao(TOK_BOB, "k-assumir"),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["sessao"]["modo_controle"], "assumido");

    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{pid}/sessoes/{sid}/devolver"),
        &mutacao(TOK_BOB, "k-devolver"),
        Some(r#"{"encerrar":true}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["sessao"]["estado"], "encerrada");

    // Repetir o encerramento é 200 repetido.
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{pid}/sessoes/{sid}/devolver"),
        &mutacao(TOK_BOB, "k-devolver"),
        Some(r#"{"encerrar":true}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["repetido"], true);

    let r = pedir(
        amb.porta,
        "DELETE",
        &format!("{BASE}/navegadores/perfis/{pid}"),
        &mutacao(TOK_BOB, "k-del"),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));

    let r = pedir(
        amb.porta,
        "DELETE",
        &format!("{BASE}/navegadores/perfis/{pid}"),
        &mutacao(TOK_BOB, "k-del-2"),
        None,
    )
    .await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ TC7 (isolamento A7 / S-23)

#[tokio::test]
async fn i2m_tc7_nao_dono_403_inclusive_administrador() {
    let amb = subir().await;
    parear_no_bob(&amb).await;
    let p = criar_perfil(&amb, TOK_BOB, "k-tc7", r#"{"tipo":"persistente_pessoa"}"#).await;
    let pid = texto(&p["id"]);
    let s = abrir_sessao(&amb, TOK_BOB, &pid, "k-tc7-s", "{}").await;
    let sid = texto(&s["id"]);

    // Administrador alheio não remove, não abre sessão, não assume.
    let r = pedir(
        amb.porta,
        "DELETE",
        &format!("{BASE}/navegadores/perfis/{pid}"),
        &mutacao(TOK_ADM, "k-tc7-adm-del"),
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "navegador.somente_dono");

    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{pid}/sessoes"),
        &mutacao(TOK_ADM, "k-tc7-adm-s"),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);

    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{pid}/sessoes/{sid}/assumir"),
        &mutacao(TOK_ADM, "k-tc7-adm-a"),
        None,
    )
    .await;
    assert_eq!(r.status, 403);

    let r = pedir(
        amb.porta,
        "GET",
        &format!("{BASE}/navegadores/{pid}/sessoes/{sid}/fluxo"),
        &leitura(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 403);

    // Nó de bob: administrador não lê pedidos, consentimentos nem grava preferências (A7).
    for (metodo, caminho, corpo) in [
        ("GET", format!("{BASE}/nos/{NO_BOB}/proxy/pedidos"), None),
        (
            "GET",
            format!("{BASE}/nos/{NO_BOB}/proxy/consentimentos"),
            None,
        ),
        (
            "PUT",
            format!("{BASE}/nos/{NO_BOB}/proxy/preferencias"),
            Some(r#"{"permitir_sem_perguntar":true}"#),
        ),
    ] {
        let r = pedir(
            amb.porta,
            metodo,
            &caminho,
            &mutacao(TOK_ADM, "k-tc7-no"),
            corpo,
        )
        .await;
        assert_eq!(r.status, 403, "{metodo} {caminho}");
        assert_eq!(r.codigo(), "no.isolamento_usuario_so");
    }

    // O dono passa.
    let r = pedir(
        amb.porta,
        "PUT",
        &format!("{BASE}/nos/{NO_BOB}/proxy/preferencias"),
        &mutacao(TOK_BOB, "k-tc7-pref"),
        Some(r#"{"permitir_sem_perguntar":true}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["preferencias"]["permitir_sem_perguntar"], true);
}

// ------------------------------------------------------------ R12 e modo observar

#[tokio::test]
async fn i2m_navegar_ssrf_r12_400_antes_da_ponte() {
    let amb = subir().await;
    let p = criar_perfil(&amb, TOK_BOB, "k-r12", r#"{"tipo":"persistente_pessoa"}"#).await;
    let pid = texto(&p["id"]);
    let s = abrir_sessao(&amb, TOK_BOB, &pid, "k-r12-s", "{}").await;
    let sid = texto(&s["id"]);
    let caminho = format!("{BASE}/navegadores/{pid}/sessoes/{sid}/navegar");

    // Guarda R12 do domínio C7 (`validar_url_navegador_r12`, C7-10.2): destino interno é
    // `403 navegador.ssrf_destino_bloqueado` (`ErroC7::proibido`); esquema fora de http(s) é
    // `400 navegador.ssrf_esquema_proibido`. Os dois antes da ponte.
    for (url, status, codigo) in [
        (
            "http://169.254.169.254/latest/meta-data/",
            403,
            "navegador.ssrf_destino_bloqueado",
        ),
        (
            "http://127.0.0.1:8080/",
            403,
            "navegador.ssrf_destino_bloqueado",
        ),
        ("http://localhost/", 403, "navegador.ssrf_destino_bloqueado"),
        ("http://10.0.0.1/", 403, "navegador.ssrf_destino_bloqueado"),
        ("file:///etc/passwd", 400, "navegador.ssrf_esquema_proibido"),
        (
            "javascript:alert(1)",
            400,
            "navegador.ssrf_esquema_proibido",
        ),
    ] {
        let corpo = serde_json::json!({ "url": url }).to_string();
        let r = pedir(
            amb.porta,
            "POST",
            &caminho,
            &mutacao(TOK_BOB, "k-nav"),
            Some(&corpo),
        )
        .await;
        assert_eq!(r.status, status, "{url}: {}", r.codigo());
        assert_eq!(r.codigo(), codigo, "{url}");
    }

    // URL pública válida passa da guarda e para na ponte.
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &mutacao(TOK_BOB, "k-nav-ok"),
        Some(r#"{"url":"https://exemplo.com.br/"}"#),
    )
    .await;
    assert_eq!(r.status, 501);
    assert_eq!(r.codigo(), "servidor.nao_ligado");
}

#[tokio::test]
async fn i2m_entrada_em_modo_observar_403() {
    let amb = subir().await;
    let p = criar_perfil(&amb, TOK_BOB, "k-obs", r#"{"tipo":"persistente_pessoa"}"#).await;
    let pid = texto(&p["id"]);
    let s = abrir_sessao(
        &amb,
        TOK_BOB,
        &pid,
        "k-obs-s",
        r#"{"modo_controle":"observar"}"#,
    )
    .await;
    let sid = texto(&s["id"]);
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/{pid}/sessoes/{sid}/entrada"),
        &mutacao(TOK_BOB, "k-ent"),
        Some(r#"{"eventos":[{"categoria":"colar","texto":"senha-que-nao-volta"}]}"#),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "navegador.somente_observacao");
    assert!(!String::from_utf8_lossy(&r.corpo).contains("senha-que-nao-volta"));
}

// ------------------------------------------------------------ proxy: pedidos e consentimentos

#[tokio::test]
async fn i2m_pedido_de_proxy_vencido_nao_vale() {
    let amb = subir().await;
    parear_no_bob(&amb).await;
    let agora = servico::util::agora_unix();
    let pool = amb.srv.banco.pool_nucleo();
    for (id, dom, refp, expira) in [
        (
            "pedido-vencido-01",
            "exemplo.com.br",
            "ref-pedido-vencido-0123456789abcdef",
            agora - 10,
        ),
        (
            "pedido-vivo-0001",
            "exemplo.org",
            "ref-pedido-vivo-0123456789abcdef0",
            agora + 3_600,
        ),
    ] {
        sqlx::query(
            "INSERT INTO no_proxy_pedidos \
             (id, pessoa, no_id, dominio_registravel, recurso, origem, conversa_id, motivo, \
              ref_push, estado, criado_em, expira_em) \
             VALUES (?1, 'bob', ?2, ?3, 'proxy_pc', 'conversa', 1, 'teste', ?4, 'pendente', ?5, ?6)",
        )
        .bind(id)
        .bind(NO_BOB)
        .bind(dom)
        .bind(refp)
        .bind(agora - 1_000)
        .bind(expira)
        .execute(pool)
        .await
        .unwrap();
    }

    let r = pedir(
        amb.porta,
        "GET",
        &format!("{BASE}/nos/{NO_BOB}/proxy/pedidos"),
        &leitura(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let lista = r.json()["pedidos"].as_array().unwrap().clone();
    let vencido = lista
        .iter()
        .find(|p| p["id"] == "pedido-vencido-01")
        .unwrap();
    assert_eq!(vencido["vigente"], false);
    assert!(vencido.get("ref_push").is_none());

    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/nos/{NO_BOB}/proxy/pedidos/pedido-vencido-01/decidir"),
        &mutacao(TOK_BOB, "k-dec-vencido"),
        Some(r#"{"decisao":"sempre"}"#),
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "proxy.pedido_ja_decidido");

    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/nos/{NO_BOB}/proxy/pedidos/pedido-vivo-0001/decidir"),
        &mutacao(TOK_BOB, "k-dec-vivo"),
        Some(r#"{"decisao":"sempre"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["pedido"]["estado"], "aprovado_sempre");

    // Mesma chave de novo: 200 repetido, sem segunda decisão.
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/nos/{NO_BOB}/proxy/pedidos/pedido-vivo-0001/decidir"),
        &mutacao(TOK_BOB, "k-dec-vivo"),
        Some(r#"{"decisao":"sempre"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["repetido"], true);
}

#[tokio::test]
async fn i2m_consentimento_temporario_vencido_nao_vale() {
    let amb = subir().await;
    parear_no_bob(&amb).await;
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO no_proxy_consentimentos \
         (id, pessoa, no_id, dominio_registravel, recurso, decisao, origem_decisao, conversa_id, \
          expira_em, criado_em, atualizado_em) \
         VALUES ('consent-temp-01', 'bob', ?1, 'exemplo.net', 'proxy_pc', 'desta_vez', \
                 'pessoa_tela', 1, ?2, ?3, ?3)",
    )
    .bind(NO_BOB)
    .bind(agora - 10)
    .bind(agora - 1_000)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();

    let caminho = format!("{BASE}/nos/{NO_BOB}/proxy/consentimentos");
    let r = pedir(amb.porta, "GET", &caminho, &leitura(TOK_BOB), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert!(
        r.json()["consentimentos"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != "consent-temp-01"),
        "temporário vencido não aparece como em vigor"
    );

    let r = pedir(
        amb.porta,
        "GET",
        &format!("{caminho}?incluir_revogados=1"),
        &leitura(TOK_BOB),
        None,
    )
    .await;
    let todos = r.json()["consentimentos"].as_array().unwrap().clone();
    let c = todos.iter().find(|c| c["id"] == "consent-temp-01").unwrap();
    assert_eq!(c["vigente"], false);

    // Criar direto `desta_vez` é recusado; `sempre` cria, revoga e repete.
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &mutacao(TOK_BOB, "k-cons-dv"),
        Some(r#"{"dominio":"exemplo.com.br","recurso":"proxy_pc","decisao":"desta_vez"}"#),
    )
    .await;
    assert_eq!(r.status, 400);

    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &mutacao(TOK_BOB, "k-cons-sempre"),
        Some(r#"{"dominio":"exemplo.com.br","recurso":"proxy_pc","decisao":"sempre"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.corpo));
    let cid = texto(&r.json()["consentimento"]["id"]);
    assert_eq!(
        r.json()["consentimento"]["dominio_registravel"],
        "exemplo.com.br"
    );

    for esperado_repetido in [false, true] {
        let r = pedir(
            amb.porta,
            "DELETE",
            &format!("{caminho}/{cid}"),
            &mutacao(TOK_BOB, "k-cons-del"),
            None,
        )
        .await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
        assert_eq!(r.json()["repetido"] == true, esperado_repetido);
    }
}

// ------------------------------------------------------------ validação anti-segredo

/// Memória "validação anti-segredo": nome escolhido pela pessoa com cara de código de
/// pareamento (`CHR-XXXX-XXXX`) não pode abortar encerramento, revogação nem remoção.
#[tokio::test]
async fn i2m_nome_chr_casa_2024_nao_aborta_revogacao() {
    let amb = subir().await;
    for (i, nome) in ["chr casa 2024", "chr-casa-2024", "CHR-CASA-2024"]
        .iter()
        .enumerate()
    {
        let corpo = serde_json::json!({ "tipo": "persistente_pessoa", "nome": nome }).to_string();
        let p = criar_perfil(&amb, TOK_BOB, &format!("k-chr-{i}"), &corpo).await;
        let pid = texto(&p["id"]);
        assert_eq!(p["nome"], *nome);
        let s = abrir_sessao(&amb, TOK_BOB, &pid, &format!("k-chr-s-{i}"), "{}").await;
        let sid = texto(&s["id"]);

        let r = pedir(
            amb.porta,
            "POST",
            &format!("{BASE}/navegadores/{pid}/sessoes/{sid}/devolver"),
            &mutacao(TOK_BOB, &format!("k-chr-d-{i}")),
            Some(r#"{"encerrar":true}"#),
        )
        .await;
        assert_eq!(
            r.status,
            200,
            "{nome}: {}",
            String::from_utf8_lossy(&r.corpo)
        );

        // Remoção com sessão viva também passa (o perfil leva a sessão junto).
        abrir_sessao(&amb, TOK_BOB, &pid, &format!("k-chr-s2-{i}"), "{}").await;
        let r = pedir(
            amb.porta,
            "DELETE",
            &format!("{BASE}/navegadores/perfis/{pid}"),
            &mutacao(TOK_BOB, &format!("k-chr-del-{i}")),
            None,
        )
        .await;
        assert_eq!(
            r.status,
            200,
            "{nome}: {}",
            String::from_utf8_lossy(&r.corpo)
        );
    }

    // Recado com o mesmo padrão não impede resolver uma ajuda.
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO navegador_ajudas \
         (id, pessoa, origem_tipo, motivo, host_alvo, ref_push, estado, criado_em, expira_em) \
         VALUES ('ajuda-bob-0001', 'bob', 'perfil_cdp', 'login', 'exemplo.com.br', \
                 'ref-ajuda-bob-0123456789abcdef012', 'aberta', ?1, ?2)",
    )
    .bind(agora - 100)
    .bind(agora + 3_600)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/ajudas/ajuda-bob-0001/resolver"),
        &mutacao(TOK_BOB, "k-ajuda"),
        Some(r#"{"acao":"devolver","recado":"feito, chr-casa-2024"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["ajuda"]["estado"], "devolvida");
    assert!(r.json()["ajuda"].get("ref_push").is_none());

    // Administrador alheio não resolve ajuda de bob.
    let r = pedir(
        amb.porta,
        "GET",
        &format!("{BASE}/navegadores/ajudas"),
        &leitura(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        r.json()["ajudas"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["id"] != "ajuda-bob-0001")
    );
}

// ------------------------------------------------------------ cookies e credencial

#[tokio::test]
async fn i2m_cookies_nunca_voltam_e_efemero_recusa() {
    let amb = subir().await;
    let efemero = criar_perfil(&amb, TOK_BOB, "k-ck-ef", r#"{"tipo":"efemero"}"#).await;
    let persistente =
        criar_perfil(&amb, TOK_BOB, "k-ck-p", r#"{"tipo":"persistente_pessoa"}"#).await;
    let lote = r#"{"cookies":[{"name":"sid","value":"valor-secreto-xyz","domain":".exemplo.com.br","path":"/","secure":true}],"dominios":["exemplo.com.br"]}"#;

    let r = pedir(
        amb.porta,
        "POST",
        &format!(
            "{BASE}/navegadores/{}/cookies/importar",
            texto(&efemero["id"])
        ),
        &mutacao(TOK_BOB, "k-ck-1"),
        Some(lote),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "navegador.efemero_sem_cookies");
    assert!(!String::from_utf8_lossy(&r.corpo).contains("valor-secreto-xyz"));

    let r = pedir(
        amb.porta,
        "POST",
        &format!(
            "{BASE}/navegadores/{}/cookies/importar",
            texto(&persistente["id"])
        ),
        &mutacao(TOK_BOB, "k-ck-2"),
        Some(lote),
    )
    .await;
    assert_eq!(r.status, 501);
    assert!(!String::from_utf8_lossy(&r.corpo).contains("valor-secreto-xyz"));

    // JSON quebrado com o valor no meio: o erro não ecoa o corpo.
    let r = pedir(
        amb.porta,
        "POST",
        &format!(
            "{BASE}/navegadores/{}/cookies/importar",
            texto(&persistente["id"])
        ),
        &mutacao(TOK_BOB, "k-ck-3"),
        Some(r#"{"cookies":[{"name":"sid","value":"valor-secreto-xyz",}]}"#),
    )
    .await;
    assert_eq!(r.status, 400);
    assert!(!String::from_utf8_lossy(&r.corpo).contains("valor-secreto-xyz"));

    // Outra pessoa não importa no perfil de bob.
    let r = pedir(
        amb.porta,
        "POST",
        &format!(
            "{BASE}/navegadores/{}/cookies/importar",
            texto(&persistente["id"])
        ),
        &mutacao(TOK_ADM, "k-ck-4"),
        Some(lote),
    )
    .await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn i2m_credencial_proxy_nao_emite_sem_ponte() {
    let amb = subir().await;
    parear_no_bob(&amb).await;
    let caminho = format!("{BASE}/nos/{NO_BOB}/proxy/credencial");
    let corpo = r#"{"dominios":["exemplo.com.br"],"ttl_s":600}"#;

    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &mutacao(TOK_ADM, "k-cr-adm"),
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 403);

    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &mutacao(TOK_BOB, "k-cr"),
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 501);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM no_proxy_credenciais")
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n, 0, "nenhuma credencial viva sem a ponte do nó");
}

// ------------------------------------------------------------ rotas de saída

#[tokio::test]
async fn i2m_rotas_de_saida() {
    let amb = subir().await;
    let caminho = format!("{BASE}/proxy/rotas/exemplo.com.br");
    let r = pedir(
        amb.porta,
        "PUT",
        &caminho,
        &mutacao(TOK_BOB, "k-rota"),
        Some(r#"{"preferencia":"direto"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["rota"]["dominio_registravel"], "exemplo.com.br");

    // `pc` sem nó é entrada inválida.
    let r = pedir(
        amb.porta,
        "PUT",
        &caminho,
        &mutacao(TOK_BOB, "k-rota-pc"),
        Some(r#"{"preferencia":"pc"}"#),
    )
    .await;
    assert_eq!(r.status, 400);

    let r = pedir(
        amb.porta,
        "GET",
        &format!("{BASE}/proxy/rotas"),
        &leitura(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["rotas"].as_array().unwrap().len(), 1);

    // As rotas de outra pessoa não aparecem.
    let r = pedir(
        amb.porta,
        "GET",
        &format!("{BASE}/proxy/rotas"),
        &leitura(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.json()["rotas"].as_array().unwrap().len(), 0);

    for esperado in [200, 404] {
        let r = pedir(
            amb.porta,
            "DELETE",
            &caminho,
            &mutacao(TOK_BOB, "k-rota-del"),
            None,
        )
        .await;
        assert_eq!(r.status, esperado);
    }
}

// ------------------------------------------------------------

/// Item 1: o próprio repositório recusa pedido pendente vencido (sem a checagem da rota).
/// Falha sem a emenda em `decidir_pedido_proxy_pc` (`expira_em > agora` na transação).
#[tokio::test]
async fn i2m_repositorio_recusa_decidir_pedido_vencido() {
    use nucleo_navegadores::c7::consentimento_pc::{DecisaoConsentimentoPc, OrigemDecisaoHumana};
    use nucleo_navegadores::c7::repositorio::{
        AtorC7, EntradaDecidirPedidoPc, EscopoAcessoC7, EscopoAparelhoC7, PapelContaC7, TipoAtorC7,
    };

    let amb = subir().await;
    parear_no_bob(&amb).await;
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO no_proxy_pedidos \
         (id, pessoa, no_id, dominio_registravel, recurso, origem, conversa_id, motivo, \
          ref_push, estado, criado_em, expira_em) \
         VALUES ('pedido-vencido-rep', 'bob', ?1, 'exemplo.com.br', 'proxy_pc', 'conversa', 1, \
                 'teste', 'ref-pedido-vencido-rep-0123456789ab', 'pendente', ?2, ?3)",
    )
    .bind(NO_BOB)
    .bind(agora - 1_000)
    .bind(agora - 10)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();

    let bob = AtorC7 {
        pessoa: "bob".to_owned(),
        email: "bob@exemplo.invalid".to_owned(),
        papel: PapelContaC7::Usuario,
        escopo_acesso: EscopoAcessoC7::Completo,
        tipo_ator: TipoAtorC7::Pessoa,
        escopo_aparelho: EscopoAparelhoC7::Operacao,
        dois_passos_ok: true,
    };
    let entrada = EntradaDecidirPedidoPc {
        pedido_id: "pedido-vencido-rep".to_owned(),
        consentimento_id: "consent-direto-rep01".to_owned(),
        decisao: DecisaoConsentimentoPc::Sempre,
        origem_decisao: OrigemDecisaoHumana::PessoaTela,
        ttl_desta_vez_s: None,
    };
    let e = amb
        .nucleo
        .c7
        .decidir_pedido_proxy_pc(&entrada, &bob, agora)
        .await
        .expect_err("pedido vencido não pode ser aprovado");
    assert_eq!(e.status, 409);
    assert_eq!(e.codigo, "proxy.pedido_ja_decidido");

    // Nada mudou: pedido segue pendente e o consentimento não nasceu.
    let estado: String =
        sqlx::query_scalar("SELECT estado FROM no_proxy_pedidos WHERE id = 'pedido-vencido-rep'")
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(estado, "pendente");
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM no_proxy_consentimentos WHERE id = 'consent-direto-rep01'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(n, 0);
}

/// Item 2: consulta inválida sai como S-44 (`400 contrato.campo_invalido`), não texto do axum.
#[tokio::test]
async fn i2m_consulta_invalida_400_s44() {
    let amb = subir().await;
    parear_no_bob(&amb).await;
    for caminho in [
        format!("{BASE}/navegadores/ajudas?estado=lixo"),
        format!("{BASE}/navegadores/ajudas?limite=muitos"),
        format!("{BASE}/nos/{NO_BOB}/proxy/pedidos?estado=lixo"),
        format!("{BASE}/nos/{NO_BOB}/proxy/pedidos?limite=-1"),
    ] {
        let r = pedir(amb.porta, "GET", &caminho, &leitura(TOK_BOB), None).await;
        assert_eq!(r.status, 400, "{caminho}");
        assert_eq!(r.codigo(), "contrato.campo_invalido", "{caminho}");
    }
    let r = pedir(
        amb.porta,
        "GET",
        &format!("{BASE}/navegadores/ajudas?estado=aberta&limite=5"),
        &leitura(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
}

/// Item 4: mesma `Idempotency-Key` com corpo diferente → `409 contrato.conflito_idempotencia`.
#[tokio::test]
async fn i2m_mesma_chave_corpo_diferente_409() {
    let amb = subir().await;
    parear_no_bob(&amb).await;
    criar_perfil(
        &amb,
        TOK_BOB,
        "k-idem-p",
        r#"{"tipo":"persistente_pessoa","nome":"Banco"}"#,
    )
    .await;
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{BASE}/navegadores/perfis"),
        &mutacao(TOK_BOB, "k-idem-p"),
        Some(r#"{"tipo":"persistente_pessoa","nome":"Outro"}"#),
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "contrato.conflito_idempotencia");

    let caminho = format!("{BASE}/nos/{NO_BOB}/proxy/consentimentos");
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &mutacao(TOK_BOB, "k-idem-c"),
        Some(r#"{"dominio":"exemplo.com.br","recurso":"proxy_pc","decisao":"sempre"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.corpo));
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &mutacao(TOK_BOB, "k-idem-c"),
        Some(r#"{"dominio":"exemplo.com.br","recurso":"proxy_pc","decisao":"negar"}"#),
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "contrato.conflito_idempotencia");
}
