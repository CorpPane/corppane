//! M1-WIRE-1b-b2, com o servidor real (`Srv` + `NucleoDominio`, banco de testes
//! `i2_comum`). Escrito sem rodar (regra).
//!
//! Bloco A7 / `CM-4` (`CTM-20`), `PUT /api/v1/nos/{no}/autorizados`:
//! - sem nenhuma conta com `usuario_so` (servidor de uma pessoa só), segue a S-22: o dono autoriza;
//! - com a lista do administrador (`auth_contas.usuario_so`), autorizar outra pessoa num nó cujo
//!   usuário do SO é de outro dono é `403 no.isolamento_usuario_so`, o nó não muda e nem o
//!   administrador passa por cima; esvaziar a lista sempre pode;
//! - a pessoa dona do usuário do SO fixado pode ser autorizada e entra no espelho
//!   `nos_autorizados_so`; quem sai da lista sai do espelho.
//!
//! Bloco 3, primeira entrada restrita (`CM-9.6`, `CM-7.1`, `CM-7.2`):
//! - `primeira-entrada`: conta inexistente e senha errada dão o mesmo `401` (corpo igual); senha
//!   certa dá o mesmo desafio para conta com TOTP e sem TOTP, `no-store`;
//! - `dois-passos`: sem TOTP ativo e TOTP errado dão o mesmo `401`; certo cria aparelho `leitura`
//!   com tokens e aviso de segurança no sino; conta que já tem aparelho recebe o mesmo desafio e só
//!   o `403` de inelegibilidade depois de senha e TOTP certos (TOTP errado segue `401`); a 5ª falha
//!   queima o desafio e soma no teto da conta;
//! - teto por conta: conta real no teto e nome inventado no teto recebem o mesmo `429`, e a conta
//!   segue entrando pela web.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use ed25519_dalek::{Signer as _, SigningKey};
use i2_comum::{
    Ambiente, Resp, SENHA, TOK_ADM, TOK_ANA, TOK_BOB, acao, bearer, origem, pedir, subir, subir_com,
};
use nucleo_clientes_nativos::primeira_entrada::montar_mensagem_posse_primeira_entrada;
use nucleo_clientes_nativos::{AlgoritmoChaveAparelho, PlataformaCliente, b64url_codificar};
use nucleo_equipe::c3::autenticacao_2fa::gerar_totp_c3;
use serde_json::{Value, json};
use servico::banco::{self, NOS};
use servico::canal::No;

fn no_de(dono: &str, id: &str, usuario: &str) -> No {
    No {
        no: id.to_owned(),
        chave_publica: String::new(),
        impressao_digital: format!("impressao-{id}"),
        dono: dono.to_owned(),
        autorizados: Vec::new(),
        estado: "ativo".to_owned(),
        maquina: "maquina-teste".to_owned(),
        nome: None,
        usuario: usuario.to_owned(),
        motor: None,
        ultimo_seq: 0,
        epoca: None,
        versao_incompativel: false,
        ultimo_no_estado: None,
        sinal_de_vida: None,
        criado_em: servico::util::agora(),
    }
}

fn gravar_no(amb: &Ambiente, n: &No) {
    let n = n.clone();
    amb.srv
        .banco
        .transacao(move |tx| banco::gravar(tx, NOS, &n.no.clone(), &n))
        .unwrap();
}

fn ler_no(amb: &Ambiente, id: &str) -> No {
    amb.srv.banco.ler::<No>(NOS, id).unwrap().unwrap()
}

async fn autorizar(amb: &Ambiente, tok: &str, no: &str, lista: &[&str]) -> i2_comum::Resp {
    let corpo = json!({ "autorizados": lista }).to_string();
    pedir(
        amb.porta,
        "PUT",
        &format!("/api/v1/nos/{no}/autorizados"),
        &[bearer(tok), origem(), acao()],
        Some(&corpo),
    )
    .await
}

async fn usuario_so(amb: &Ambiente, pessoa: &str, u: Option<&str>) {
    sqlx::query("UPDATE auth_contas SET usuario_so = ?2 WHERE pessoa = ?1")
        .bind(pessoa)
        .bind(u)
        .execute(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
}

async fn espelho(amb: &Ambiente, no: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT pessoa FROM nos_autorizados_so WHERE no_id = ?1 ORDER BY pessoa LIMIT 100",
    )
    .bind(no)
    .fetch_all(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a7_autorizados_conferem_usuario_so_do_no() {
    let amb = subir().await;
    gravar_no(&amb, &no_de("ana", "no-ana", "ana-so"));

    // Sem lista do administrador: regra S-22 (o dono autoriza).
    let r = autorizar(&amb, TOK_ANA, "no-ana", &["bob"]).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(ler_no(&amb, "no-ana").autorizados, vec!["bob".to_owned()]);
    let r = autorizar(&amb, TOK_ANA, "no-ana", &[]).await;
    assert_eq!(r.status, 200, "{}", r.json());

    // Com a lista: `ana-so` é de Ana; Bob tem o dele.
    usuario_so(&amb, "ana", Some("ana-so")).await;
    usuario_so(&amb, "bob", Some("bob-so")).await;
    let r = autorizar(&amb, TOK_ANA, "no-ana", &["bob"]).await;
    assert_eq!(r.status, 403, "{}", r.json());
    assert_eq!(r.codigo(), "no.isolamento_usuario_so");
    assert!(ler_no(&amb, "no-ana").autorizados.is_empty());
    // Nem o administrador.
    let r = autorizar(&amb, TOK_ADM, "no-ana", &["bob"]).await;
    assert_eq!(r.status, 403, "{}", r.json());
    // O próprio dono na lista não conta como outra pessoa.
    let r = autorizar(&amb, TOK_ANA, "no-ana", &["ana"]).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(espelho(&amb, "no-ana").await, vec!["ana".to_owned()]);

    // Nó de Ana rodando sob o usuário do SO de Bob (pareado assim pela administração): Bob, dono
    // daquele usuário, pode ser autorizado; Adm (sem usuário do SO) não.
    gravar_no(&amb, &no_de("ana", "no-bob-so", "bob-so"));
    let r = autorizar(&amb, TOK_ANA, "no-bob-so", &["bob", "adm"]).await;
    assert_eq!(r.status, 403, "{}", r.json());
    let r = autorizar(&amb, TOK_ANA, "no-bob-so", &["bob", "bob"]).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["autorizados"], json!(["bob"]));
    assert_eq!(espelho(&amb, "no-bob-so").await, vec!["bob".to_owned()]);
    let r = autorizar(&amb, TOK_ANA, "no-bob-so", &[]).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert!(espelho(&amb, "no-bob-so").await.is_empty());
}

// ------------------------------------------------------------ bloco 3: primeira entrada

fn agora() -> i64 {
    servico::util::agora_unix()
}

async fn subir_2fa() -> Ambiente {
    subir_com(|c| c.cadernos.c3_conta.dois_passos_habilitado = true).await
}

/// Liga o TOTP de `ana` pelas rotas da conta; devolve o segredo base32.
async fn ativar_totp_ana(amb: &Ambiente) -> String {
    ativar_totp(amb, TOK_ANA).await
}

/// Liga o TOTP da conta do token pelas rotas da conta; devolve o segredo base32.
async fn ativar_totp(amb: &Ambiente, tok: &str) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/iniciar",
        &[bearer(tok), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "iniciar: {}", r.json());
    let segredo = r.json()["segredo_manual"].as_str().unwrap().to_owned();
    let codigo = gerar_totp_c3(&segredo, agora()).unwrap();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/confirmar",
        &[bearer(tok), origem(), acao()],
        Some(&json!({ "codigo": codigo }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "confirmar: {}", r.json());
    segredo
}

/// `primeira-entrada` sem `Origin` (app nativo).
async fn primeira(amb: &Ambiente, pessoa: &str, senha: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/primeira-entrada",
        &[],
        Some(&json!({ "pessoa": pessoa, "senha": senha }).to_string()),
    )
    .await
}

fn chaves(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

struct ChaveAparelho {
    sk: SigningKey,
    publica: String,
}

fn chave(semente: u8) -> ChaveAparelho {
    let sk = SigningKey::from_bytes(&[semente; 32]);
    let publica = b64url_codificar(sk.verifying_key().as_bytes());
    ChaveAparelho { sk, publica }
}

async fn dois_passos(amb: &Ambiente, desafio: &str, codigo: &str, k: &ChaveAparelho) -> Resp {
    let nome = "Celular da Ana";
    let msg = montar_mensagem_posse_primeira_entrada(
        desafio,
        &k.publica,
        AlgoritmoChaveAparelho::Ed25519,
        PlataformaCliente::Android,
        nome,
    );
    let prova = b64url_codificar(&k.sk.sign(&msg).to_bytes());
    let corpo = json!({
        "desafio_id": desafio,
        "codigo_totp": codigo,
        "chave_publica": k.publica,
        "algoritmo_chave": "ed25519",
        "nome": nome,
        "plataforma": "android",
        "prova_posse": prova,
    });
    pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/dois-passos",
        &[],
        Some(&corpo.to_string()),
    )
    .await
}

async fn desafio_de(amb: &Ambiente, pessoa: &str) -> String {
    let r = primeira(amb, pessoa, SENHA).await;
    assert_eq!(r.status, 200, "{}", r.json());
    r.json()["desafio_id"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm96_primeira_entrada_401_unico_e_desafio_identico() {
    let amb = subir_2fa().await;
    ativar_totp_ana(&amb).await;

    let inexistente = primeira(&amb, "fulano", SENHA).await;
    let errada = primeira(&amb, "ana", "senha-errada-mas-comprida").await;
    assert_eq!(inexistente.status, 401);
    assert_eq!(errada.status, 401);
    assert_eq!(inexistente.corpo, errada.corpo, "mesmo corpo");
    assert_eq!(inexistente.codigo(), "auth.credenciais_invalidas");
    assert_eq!(inexistente.h("content-type"), errada.h("content-type"));
    assert_eq!(inexistente.h("retry-after"), errada.h("retry-after"));

    // Conta com TOTP (ana) e sem TOTP (bob): o mesmo formato de desafio, sem métodos.
    let com = primeira(&amb, "ana", SENHA).await;
    let sem = primeira(&amb, "bob", SENHA).await;
    assert_eq!(com.status, 200, "{}", com.json());
    assert_eq!(sem.status, 200, "{}", sem.json());
    assert_eq!(chaves(&com.json()), chaves(&sem.json()));
    assert_eq!(chaves(&com.json()), vec!["desafio_id", "expira_em", "ok"]);
    assert_eq!(com.h("cache-control"), Some("no-store"));

    // Corpo fora do formato é 400 (não depende da conta).
    let r = primeira(&amb, "ana", "curta").await;
    assert_eq!(r.status, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm96_dois_passos_ordem_leitura_aviso_e_403_so_depois() {
    let amb = subir_2fa().await;
    let segredo = ativar_totp_ana(&amb).await;
    let k = chave(0x51);

    // Bob não tem TOTP: nunca conclui, mesmo 401 do TOTP errado de Ana.
    let d_bob = desafio_de(&amb, "bob").await;
    let r_bob = dois_passos(&amb, &d_bob, "123456", &chave(0x52)).await;
    let d_ana = desafio_de(&amb, "ana").await;
    let r_errado = dois_passos(&amb, &d_ana, "000000", &k).await;
    assert_eq!(r_bob.status, 401, "{}", r_bob.json());
    assert_eq!(r_errado.status, 401, "{}", r_errado.json());
    assert_eq!(r_bob.corpo, r_errado.corpo);

    // Prova de posse que não confere: 400 antes de qualquer fator (não gasta o desafio).
    let corpo_ruim = json!({
        "desafio_id": d_ana, "codigo_totp": "123456", "chave_publica": k.publica,
        "algoritmo_chave": "ed25519", "nome": "x", "plataforma": "android",
        "prova_posse": b64url_codificar(&[0u8; 64]),
    });
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/dois-passos",
        &[],
        Some(&corpo_ruim.to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.json());
    assert_eq!(r.codigo(), "prova_posse_invalida");

    // Certo: aparelho `leitura`, tokens `no-store` e aviso no sino.
    let codigo = gerar_totp_c3(&segredo, agora() + 30).unwrap();
    let r = dois_passos(&amb, &d_ana, &codigo, &k).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let j = r.json();
    assert_eq!(j["escopo"], "leitura");
    assert_eq!(j["token_type"], "DPoP");
    for c in ["access_token", "refresh_token", "avisos_token"] {
        assert!(j[c].as_str().is_some_and(|t| t.len() >= 40), "{c}");
    }
    let pool = amb.srv.banco.pool_nucleo();
    let escopo: String =
        sqlx::query_scalar("SELECT escopo FROM sessoes_dispositivo WHERE aparelho_id = ?1 LIMIT 1")
            .bind(j["aparelho_id"].as_str().unwrap())
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(escopo, "leitura");
    let avisos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM (SELECT 1 FROM avisos_central \
          WHERE destinatario = 'ana' AND origem_tipo = 'seguranca' LIMIT 10)",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(avisos >= 1, "aviso de segurança no sino");
    // O desafio foi consumido: repetir é o mesmo 401.
    let r = dois_passos(&amb, &d_ana, &codigo, &chave(0x53)).await;
    assert_eq!(r.status, 401);

    // Conta que já tem aparelho (Bob, agora com TOTP e um aparelho ativo): a senha dá o mesmo
    // desafio; TOTP errado segue 401; só com os dois certos sai o 403 de inelegibilidade.
    let segredo_bob = ativar_totp(&amb, TOK_BOB).await;
    sqlx::query(
        "INSERT INTO sessoes_dispositivo \
         (aparelho_id, pessoa, nome, plataforma, chave_publica, algoritmo_chave, escopo, \
          versao_seguranca, criado_em, ultimo_uso_em) \
         VALUES ('ap_bob_existente', 'bob', 'Notebook', 'desktop_linux', ?1, 'ed25519', \
                 'operacao', 1, ?2, ?2)",
    )
    .bind(chave(0x70).publica)
    .bind(agora())
    .execute(pool)
    .await
    .unwrap();
    let d2 = desafio_de(&amb, "bob").await;
    let r = dois_passos(&amb, &d2, "000000", &chave(0x54)).await;
    assert_eq!(r.status, 401, "{}", r.json());
    let codigo2 = gerar_totp_c3(&segredo_bob, agora() + 30).unwrap();
    let r = dois_passos(&amb, &d2, &codigo2, &chave(0x54)).await;
    assert_eq!(r.status, 403, "{}", r.json());
    assert_eq!(r.codigo(), "auth.primeira_entrada_inelegivel");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm72_desafio_queima_no_quinto_totp_e_soma_no_teto_da_conta() {
    let amb = subir_2fa().await;
    ativar_totp_ana(&amb).await;
    let d = desafio_de(&amb, "ana").await;
    for i in 0..5 {
        let r = dois_passos(&amb, &d, "000000", &chave(0x60)).await;
        assert_eq!(r.status, 401, "falha {i}: {}", r.json());
    }
    let pool = amb.srv.banco.pool_nucleo();
    let estado: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(&d)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(estado, "queimado");
    let falhas: i64 = sqlx::query_scalar(
        "SELECT falhas FROM auth_tentativas_conta \
          WHERE pessoa = 'ana' AND rota_grupo = 'primeira_entrada_24h'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(falhas, 5);
    // O desafio queimado não acha mais a pessoa: o mesmo 401 de desafio inexistente.
    let r = dois_passos(&amb, &d, "000000", &chave(0x60)).await;
    assert_eq!(r.status, 401, "{}", r.json());
    // O par (ana, IP) gastou as 5 do contador único: pedir outro desafio, mesmo com a senha
    // certa, é 429 antes de verificar.
    let r = primeira(&amb, "ana", SENHA).await;
    assert_eq!(r.status, 429, "{}", r.json());
    assert!(r.h("retry-after").is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm71_teto_por_conta_igual_para_conta_real_e_nome_inventado() {
    let amb = subir_2fa().await;
    let t = agora();
    sqlx::query(
        "INSERT INTO auth_tentativas_conta \
             (pessoa, rota_grupo, janela_inicio_em, falhas, bloqueado_ate, atualizado_em) \
         VALUES ('ana', 'primeira_entrada_24h', ?1, 10, ?2, ?1)",
    )
    .bind(t)
    .bind(t + 86_400)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    for _ in 0..10 {
        amb.srv.web.nomes_primeira_entrada.falhou("fantasma", t);
    }
    let real = primeira(&amb, "ana", SENHA).await;
    let inventado = primeira(&amb, "fantasma", SENHA).await;
    assert_eq!(real.status, 429, "{}", real.json());
    assert_eq!(inventado.status, 429, "{}", inventado.json());
    assert_eq!(real.codigo(), inventado.codigo());
    assert!(real.h("retry-after").is_some() && inventado.h("retry-after").is_some());
    let (a, b) = (
        real.json()["erro"]["detalhes"]["retry_after_s"]
            .as_i64()
            .unwrap(),
        inventado.json()["erro"]["detalhes"]["retry_after_s"]
            .as_i64()
            .unwrap(),
    );
    assert!((a - b).abs() <= 2, "{a} x {b}");
    // O teto é só da primeira entrada: a web segue entrando.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem()],
        Some(&json!({ "pessoa": "ana", "senha": SENHA }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
}

/// Revisão: o teto de nome inventado não pode ser despejado por inundação (oráculo de
/// existência). Estoura X, inunda muito mais nomes que casas, e X segue `429` pela rota, com a
/// espera contada da primeira falha (mesma janela fixa da conta real).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm71_inundacao_de_nomes_nao_solta_nome_inventado_estourado() {
    let amb = subir_2fa().await;
    let t = agora();
    for _ in 0..10 {
        amb.srv.web.nomes_primeira_entrada.falhou("fantasma", t);
    }
    let casas = amb.srv.web.nomes_primeira_entrada.casas();
    for i in 0..(2 * casas) {
        amb.srv
            .web
            .nomes_primeira_entrada
            .falhou(&format!("inundado{i}"), t);
    }
    assert_eq!(amb.srv.web.nomes_primeira_entrada.casas(), casas);
    let r = primeira(&amb, "fantasma", SENHA).await;
    assert_eq!(r.status, 429, "{}", r.json());
    let espera = r.json()["erro"]["detalhes"]["retry_after_s"]
        .as_i64()
        .unwrap();
    assert!((espera - 86_400).abs() <= 5, "{espera}");
}
