//! Z7 (PLANO-Z): módulos do C4 (`c4_apps.rs`, `c4_ponte.rs`, `apps.rs`).
//!
//! **Escritos e não rodados** (regra das fatias: quem compila é o chefe depois do merge).
//! Cobrem:
//! - rotas de Nível 3 do C4: sem prova `403`, com prova o efeito (`parar`, `acessos`, `liberar`);
//!   as que dependem do ajudante (`publicar`, `apagar`, `chaves`) dão `501` antes de pedir a
//!   prova e não a gastam (A2); replay da idempotência sem prova nova; prova de outra ação
//!   recusada; recusa barata antes da prova não a queima;
//! - `DELETE /publicados/{slug}` (dono, `confirmar_slug`, Nível 3 quando `publico`);
//! - domínio próprio: quem não é dono passa pelo Nível 3;
//! - bilhete de publicado externo: sem liberação PUB-15 a emissão é `404` e o consumo `401` (Z13c);
//! - `pub-senha` atrás de proxy confiável conta por cliente (`IpCliente`, Z1) e o balde por IP
//!   não se contorna trocando de slug; senha certa estorna só a própria tentativa (Z13c);
//! - `PATCH` de publicado liberado com domínio: configuração igual mantém a liberação sem DNS,
//!   configuração nova volta a pendente (Z13c);
//! - `c4_apps::manutencao` poda os nonces de aviso vencidos e mantém os vivos.
//!
//! As confirmações de Nível 3 saem do caminho real do C3 (criar o desafio, consumir por CAS com
//! Passkey `UV` e `i2_comum::guardar_confirmacao`), como em `z2_nivel3.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use i2_comum::{
    Ambiente, DOMINIO_APPS, Resp, SENHA, TOK_ADM, TOK_ANA, TOK_BOB, acao, bearer, origem, pedir,
    subir, subir_com,
};
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use nucleo_subir::c4::repositorio::{EntradaAppHospedado, EntradaHospedagemConfig};
use serde_json::{Value, json};
use servico::autenticacao::Ator;
use servico::config::{Papel, TipoAtor};
use servico::seguranca::{ConfigIpCliente, Credencial};
use servico::sessao_web;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DOMINIO_PUB: &str = "pub.exemplo-pub.invalid";
const HOST_PUB: &str = "site.pub.exemplo-pub.invalid";

// ------------------------------------------------------------ apoio HTTP

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("z7-{n}-0123456789"))
}

/// Mutação completa: bearer, `Origin`, `X-Nucleo-Acao: 1` e `Idempotency-Key`.
async fn mudar(
    a: &Ambiente,
    tok: &str,
    metodo: &str,
    caminho: &str,
    chave: &str,
    corpo: &Value,
) -> Resp {
    let txt = corpo.to_string();
    pedir(
        a.porta,
        metodo,
        caminho,
        &[bearer(tok), origem(), acao(), idem(chave)],
        Some(&txt),
    )
    .await
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

/// `POST /_nucleo/pub-senha` com `Host` e cabeçalhos escolhidos, pelo soquete Unix do proxy da
/// borda (o único lugar em que o cabeçalho de IP encaminhado vale nos testes; o laço nunca é
/// proxy confiável).
async fn pedir_host_proxy(amb: &Ambiente, host: &str, cab: &[(&str, String)], corpo: &str) -> Resp {
    let s = tokio::net::UnixStream::connect(&amb.proxy).await.unwrap();
    pedir_host_por(s, "/_nucleo/pub-senha", host, cab, corpo).await
}

/// `POST caminho` com `Host` e cabeçalhos escolhidos (porta de `Host` da ponte), formulário.
async fn pedir_host_em(
    porta: u16,
    caminho: &str,
    host: &str,
    cab: &[(&str, String)],
    corpo: &str,
) -> Resp {
    let s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    pedir_host_por(s, caminho, host, cab, corpo).await
}

async fn pedir_host_por<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    caminho: &str,
    host: &str,
    cab: &[(&str, String)],
    corpo: &str,
) -> Resp {
    let mut req = format!(
        "POST {caminho} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\
         Content-Length: {}\r\nContent-Type: application/x-www-form-urlencoded\r\n",
        corpo.len()
    );
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(corpo);
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 30 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs: HashMap<String, Vec<String>> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    Resp {
        status,
        cab: cabs,
        corpo: buf.get(i + 4..).unwrap_or_default().to_vec(),
    }
}

/// `pub-senha` vinda do cliente `ip` através do proxy confiável (`X-Forwarded-For`), pelo
/// soquete Unix do proxy.
async fn senha_de(amb: &Ambiente, host: &str, ip: &str, valor: &str) -> Resp {
    pedir_host_proxy(
        amb,
        host,
        &[
            ("Origin", format!("https://{host}")),
            ("Sec-Fetch-Site", "same-origin".to_owned()),
            ("X-Forwarded-For", ip.to_owned()),
        ],
        &format!("senha={valor}"),
    )
    .await
}

// ------------------------------------------------------------ apoio C4

async fn com_hospedagem(a: &Ambiente) {
    a.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: DOMINIO_APPS.to_owned(),
                dominio_publicados: Some(DOMINIO_PUB.to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: "et-hosp-z7".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config");
    // M23: a troca vale na hora para a porta de `Host`, sem esperar os 5 s do cache.
    servico::c4_ponte::invalidar_dominios();
}

async fn com_app(a: &Ambiente, slug: &str) {
    com_app_na_porta(a, slug, 18531).await;
}

/// Como [`com_app`], numa porta loopback própria: o C4 recusa dois apps na mesma porta
/// (`409 hospedagem.colisao_slug_ou_porta`, `C4-09.3`).
async fn com_app_na_porta(a: &Ambiente, slug: &str, porta: u16) {
    let manifesto = serde_json::from_value(json!({
        "versao_manifesto": 1,
        "nome": slug,
        "titulo": "Demo",
        "acesso_padrao": "area",
        "papeis": ["administrador", "leitura"],
        "transporte": { "tipo": "tcp_loopback", "porta": porta },
        "comandos": { "iniciar": ["./servidor"] },
        "saude": { "caminho": "/saude" },
        "chaves": [
            { "nome": "API_TOKEN", "obrigatoria": true, "descricao": "Token do serviço" }
        ]
    }))
    .expect("manifesto de teste");
    a.nucleo
        .c4
        .registrar_ou_atualizar_app(
            &EntradaAppHospedado {
                manifesto,
                area_id: Some("trabalho".to_owned()),
                pasta_rel: format!("apps/{slug}"),
                palco_liberado: false,
                segredo_hmac_enc: "v2:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=".to_owned(),
                etag: format!("et-{slug}-1"),
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("registrar app de teste");
}

/// Publicado `aovivo` de Ana pela rota (fica pendente de `liberar` fora do `time`). Exige a
/// `hospedagem_config` já gravada ([`com_hospedagem`]): sem ela o C4 dá `501` (`C4-02.4`).
async fn publicado_da_ana(a: &Ambiente, slug: &str, visibilidade: &str) -> Value {
    std::fs::create_dir_all(a.raiz_trabalho.join("docs/site")).unwrap();
    std::fs::write(a.raiz_trabalho.join("docs/site/index.html"), "<p>oi</p>").unwrap();
    let r = mudar(
        a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        &format!("cria-{slug}"),
        &json!({
            "slug": slug,
            "titulo": "Relatório",
            "modo": "aovivo",
            "area_id": "trabalho",
            "origem_rel": "docs/site",
            "arquivos_permitidos": ["index.html"],
            "visibilidade": visibilidade,
        }),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    r.json()["publicado"].clone()
}

/// Publicado `site` com senha, já liberado (`PUB-15`), direto no banco (como em `i2e_ponte.rs`).
async fn publicado_com_senha(amb: &Ambiente) {
    let agora = servico::util::agora_unix();
    let resumo = sessao_web::derivar(SENHA).unwrap();
    let h = "a".repeat(64);
    sqlx::query(
        "INSERT INTO publicados (slug, titulo, modo, area_id, origem_rel, visibilidade, senha_hash, \
         estado, config_hash_sha256, aprovacao_hash_sha256, liberado_por, liberado_em, criado_por, \
         criado_em, atualizado_em) \
         VALUES ('site', 'Site', 'foto', 'trabalho', 'publicados/site', 'senha', ?1, 'ativo', ?2, ?2, \
         'adm', ?3, 'adm', ?3, ?3)",
    )
    .bind(resumo)
    .bind(&h)
    .bind(agora)
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("inserir publicado");
}

// ------------------------------------------------------------ apoio Nível 3

fn novo_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("z7-{n}-{}", servico::i2_comum::agora_ms()).as_bytes())
}

/// Cria o desafio `admin_nivel3` de `adm` no C3, consome por CAS com Passkey `UV` e guarda a
/// confirmação (o caminho do `/confirmar`). Devolve o `desafio_id`.
async fn confirmar_n3(amb: &Ambiente, acao: &str, alvo: &Value) -> String {
    let id = novo_id();
    let resumo = servico::agentes_contas::json_canonico(&json!({ "acao": acao, "alvo": alvo }));
    let agora = servico::util::agora_unix();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm",
            acao_codigo: acao,
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: agora,
        })
        .await
        .expect("criar desafio");
    let conta = EstadoContaAuth {
        pessoa: "adm".to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let d = amb
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: agora,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&amb.nucleo, &d, agora).expect("guardar confirmação");
    id
}

// ------------------------------------------------------------ Nível 3: apps

#[tokio::test]
async fn z7_parar_exige_nivel3_e_replay_nao_pede_prova_nova() {
    let a = subir().await;
    com_app(&a, "demo").await;

    // Sem prova: 403 com a ação e o tipo que a tela tem de pedir.
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/apps/demo/parar",
        "p0",
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(r.json()["erro"]["detalhes"]["acao"], "apps.parar");

    // Quem não administra: 403 antes de qualquer prova.
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/apps/demo/parar",
        "p1",
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 403);

    // Com a prova desta ação e deste app: 200 e o app fica parado.
    let id = confirmar_n3(&a, "apps.parar", &json!({ "app": "demo" })).await;
    let corpo = json!({ "desafio_id": id });
    let original = mudar(&a, TOK_ADM, "POST", "/api/v1/apps/demo/parar", "p2", &corpo).await;
    let r = &original;
    assert_eq!(r.status, 200, "{}", texto(r));
    assert_eq!(r.json()["estado"], "parado");
    assert_eq!(r.json()["unidade"], "sem_ajudante");
    let app = a.nucleo.c4.obter_app("demo").await.unwrap().unwrap();
    assert_eq!(app.estado, "parado");

    // Replay (mesma chave, mesmo corpo): a resposta guardada, sem gastar prova de novo.
    let r = mudar(&a, TOK_ADM, "POST", "/api/v1/apps/demo/parar", "p2", &corpo).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json(), original.json(), "replay devolve o corpo guardado");

    // A mesma prova com outra chave: já usada.
    let r = mudar(&a, TOK_ADM, "POST", "/api/v1/apps/demo/parar", "p3", &corpo).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.desafio_expirado");
}

#[tokio::test]
async fn z7_prova_de_outro_app_nao_vale() {
    let a = subir().await;
    com_app(&a, "demo").await;
    com_app_na_porta(&a, "outro", 18532).await;
    let id = confirmar_n3(&a, "apps.parar", &json!({ "app": "outro" })).await;
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/apps/demo/parar",
        "d1",
        &json!({ "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");
}

/// A2: rota que depende do ajudante responde `501` ANTES de pedir ou gastar o Nível 3 (padrão
/// do c5 e do c11). Sem `desafio_id` também é `501` (não `403 auth.nivel3_obrigatorio`); com a
/// prova certa, a confirmação continua guardada e sem uso depois do `501`.
/// (`POST /api/v1/apps/{app}/publicar` foi ligado na Frente G / T5 e é coberto em `t5_app_timers.rs`.)
#[tokio::test]
async fn z7_rotas_do_ajudante_respondem_501_sem_gastar_a_prova() {
    let a = subir().await;
    com_app(&a, "demo").await;
    // (método, caminho, corpo sem `desafio_id`, ação, alvo que a prova vai ter quando ligar).
    let casos: [(&str, &str, Value, &str, Value); 4] = [
        (
            "POST",
            "/api/v1/apps/demo/apagar/preparar",
            json!({ "apagar_dados": false }),
            "apps.apagar.preparar",
            json!({ "app": "demo", "apagar_dados": false }),
        ),
        (
            "DELETE",
            "/api/v1/apps/demo",
            json!({
                "confirmacao_codigo": "abc123",
                "confirmar_slug": "demo",
                "apagar_dados": false,
            }),
            "apps.apagar",
            json!({ "app": "demo", "apagar_dados": false }),
        ),
        (
            "POST",
            "/api/v1/apps/demo/chaves",
            json!({ "nome": "API_TOKEN", "valor": "segredo-de-teste" }),
            "apps.chaves.gravar",
            json!({ "app": "demo", "nome": "API_TOKEN" }),
        ),
        (
            "DELETE",
            "/api/v1/apps/demo/chaves/API_TOKEN",
            json!({}),
            "apps.chaves.remover",
            json!({ "app": "demo", "nome": "API_TOKEN" }),
        ),
    ];
    let adm = Ator {
        pessoa: "adm".to_owned(),
        nome: "adm".to_owned(),
        papel: Papel::Administrador,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    };
    let web = Credencial {
        modo: "cookie",
        sessao_web: None,
        escopo_aparelho: None,
    };
    for (i, (metodo, caminho, corpo, acao_n3, alvo)) in casos.iter().enumerate() {
        // Quem não administra: 403 antes de tudo.
        let r = mudar(&a, TOK_ANA, metodo, caminho, &format!("s{i}a"), corpo).await;
        assert_eq!(r.status, 403, "{metodo} {caminho}: {}", texto(&r));

        // Sem prova: 501 direto, com a ação e a prova que valerão quando o ajudante ligar.
        let r = mudar(&a, TOK_ADM, metodo, caminho, &format!("s{i}b"), corpo).await;
        assert_eq!(r.status, 501, "{metodo} {caminho}: {}", texto(&r));
        assert_eq!(r.codigo(), "servidor.nao_ligado");
        assert_eq!(r.json()["erro"]["detalhes"]["acao"], *acao_n3);
        assert_eq!(
            r.json()["erro"]["detalhes"]["prova_exigida"],
            "nivel3_admin"
        );

        // Com a prova certa: 501 e a confirmação não é gasta.
        let id = confirmar_n3(&a, acao_n3, alvo).await;
        let mut com_prova = corpo.clone();
        com_prova["desafio_id"] = json!(id);
        let r = mudar(&a, TOK_ADM, metodo, caminho, &format!("s{i}c"), &com_prova).await;
        assert_eq!(r.status, 501, "{metodo} {caminho}: {}", texto(&r));
        assert_eq!(r.codigo(), "servidor.nao_ligado");
        // De novo, outra chave: segue 501, nunca `auth.desafio_expirado`.
        let r = mudar(&a, TOK_ADM, metodo, caminho, &format!("s{i}d"), &com_prova).await;
        assert_eq!(r.status, 501, "{metodo} {caminho}: {}", texto(&r));
        // A confirmação segue guardada e sem uso: a prova da ação real ainda passa.
        let prova = servico::i2_comum::exigir_nivel3(
            &a.srv,
            &a.nucleo,
            &adm,
            &web,
            acao_n3,
            alvo,
            Some(&id),
        )
        .await;
        assert!(
            prova.is_ok(),
            "{metodo} {caminho}: prova gasta pelo 501: {prova:?}"
        );
    }

    // As recusas baratas seguem antes do 501: app inexistente e chave fora do manifesto.
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/apps/fantasma/apagar/preparar",
        "s9a",
        &json!({ "apagar_dados": false }),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/apps/demo/chaves",
        "s9b",
        &json!({ "nome": "OUTRA", "valor": "x" }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        "/api/v1/apps/demo",
        "s9c",
        &json!({ "confirmacao_codigo": "abc123", "confirmar_slug": "outro", "apagar_dados": false }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
}

#[tokio::test]
async fn z7_acessos_recusa_barata_nao_queima_a_prova() {
    let a = subir().await;
    com_app(&a, "demo").await;
    let alvo = json!({
        "app": "demo",
        "pessoas": [{ "pessoa": "bob", "papel_app": "leitura", "papel_custom": null }],
    });
    let id = confirmar_n3(&a, "apps.acessos", &alvo).await;

    // `acesso_padrao` ainda é 501, antes da prova: a confirmação continua valendo.
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        "/api/v1/apps/demo/acessos",
        "a0",
        &json!({ "acesso_padrao": "time", "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));

    // Pessoa repetida: 400, também antes da prova.
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        "/api/v1/apps/demo/acessos",
        "a1",
        &json!({
            "pessoas": [
                { "pessoa": "bob", "papel_app": "leitura" },
                { "pessoa": "bob", "papel_app": "operador" }
            ],
            "desafio_id": id,
        }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        "/api/v1/apps/demo/acessos",
        "a2",
        &json!({ "pessoas": [{ "pessoa": "bob", "papel_app": "leitura" }], "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["pessoas"][0]["papel_app"], "leitura");
}

// ------------------------------------------------------------ publicados

#[tokio::test]
async fn z7_liberar_publicado_com_nivel3() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = publicado_da_ana(&a, "rel", "publico").await;
    let hash = p["config_hash_sha256"].as_str().unwrap().to_owned();
    assert_eq!(p["pendente_liberacao"], true);

    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/publicados/rel/liberar",
        "l0",
        &json!({ "config_hash_sha256": hash }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    let id = confirmar_n3(
        &a,
        "publicados.liberar",
        &json!({ "publicado": "rel", "config_hash_sha256": hash }),
    )
    .await;
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/publicados/rel/liberar",
        "l1",
        &json!({ "config_hash_sha256": hash, "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["pendente_liberacao"], false);
}

#[tokio::test]
async fn z7_remover_publicado_do_time_pelo_dono() {
    let a = subir().await;
    com_hospedagem(&a).await;
    publicado_da_ana(&a, "rel", "time").await;

    // `confirmar_slug` diferente: 400.
    let r = mudar(
        &a,
        TOK_ANA,
        "DELETE",
        "/api/v1/publicados/rel",
        "r0",
        &json!({ "confirmar_slug": "outro" }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.confirmacao_divergente");

    // Bob é membro da área mas não é dono nem administra: 403.
    let r = mudar(
        &a,
        TOK_BOB,
        "DELETE",
        "/api/v1/publicados/rel",
        "r1",
        &json!({ "confirmar_slug": "rel" }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));

    let r = mudar(
        &a,
        TOK_ANA,
        "DELETE",
        "/api/v1/publicados/rel",
        "r2",
        &json!({ "confirmar_slug": "rel" }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["removido"], true);
    assert!(a.nucleo.c4.obter_publicado("rel").await.unwrap().is_none());

    // Replay da mesma chave: a resposta guardada (mesmo corpo), mesmo com o publicado já fora;
    // chave nova: 404.
    let original = r.json();
    let r = mudar(
        &a,
        TOK_ANA,
        "DELETE",
        "/api/v1/publicados/rel",
        "r2",
        &json!({ "confirmar_slug": "rel" }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json(), original);
    let r = mudar(
        &a,
        TOK_ANA,
        "DELETE",
        "/api/v1/publicados/rel",
        "r3",
        &json!({ "confirmar_slug": "rel" }),
    )
    .await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn z7_remover_publicado_publico_exige_nivel3() {
    let a = subir().await;
    com_hospedagem(&a).await;
    publicado_da_ana(&a, "aberto", "publico").await;

    // Dona sem administrar: Nível 3 é só de administrador.
    let r = mudar(
        &a,
        TOK_ANA,
        "DELETE",
        "/api/v1/publicados/aberto",
        "x0",
        &json!({ "confirmar_slug": "aberto" }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_requer_administrador");

    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        "/api/v1/publicados/aberto",
        "x1",
        &json!({ "confirmar_slug": "aberto" }),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    let id = confirmar_n3(&a, "publicados.remover", &json!({ "publicado": "aberto" })).await;
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        "/api/v1/publicados/aberto",
        "x2",
        &json!({ "confirmar_slug": "aberto", "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(
        a.nucleo
            .c4
            .obter_publicado("aberto")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn z7_dominio_de_quem_nao_e_dono_passa_pelo_nivel3() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = publicado_da_ana(&a, "rel", "time").await;
    let etag = p["etag"].as_str().unwrap().to_owned();
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        "/api/v1/publicados/rel/dominio",
        "m0",
        &json!({ "dominio": "relatorio.cliente.example", "etag_base": etag }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(
        r.json()["erro"]["detalhes"]["acao"],
        "publicados.dominio.definir"
    );

    // Sem domínio próprio, tirar dá 404.
    let r = mudar(
        &a,
        TOK_ANA,
        "DELETE",
        "/api/v1/publicados/rel/dominio",
        "m1",
        &json!({ "etag_base": etag }),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
}

// ------------------------------------------------------------ pub-senha atrás de proxy

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z7_pub_senha_atras_de_proxy_conta_por_cliente() {
    let amb = subir_com(|cfg| {
        cfg.cadernos.ip_cliente = ConfigIpCliente {
            cabecalho: Some("x-forwarded-for".to_owned()),
            ..ConfigIpCliente::default()
        };
    })
    .await;
    com_hospedagem(&amb).await;
    publicado_com_senha(&amb).await;

    // Antes da Z7 isto era 501 com proxy configurado.
    let r = senha_de(&amb, HOST_PUB, "198.51.100.7", SENHA).await;
    assert_eq!(r.status, 303, "{}", texto(&r));

    // Cliente A esgota as 10 falhas da janela de (IP /64, slug).
    for i in 0..10 {
        let r = senha_de(&amb, HOST_PUB, "198.51.100.7", "errada-mas-longa").await;
        assert_eq!(r.status, 401, "tentativa {i}: {}", texto(&r));
    }
    let r = senha_de(&amb, HOST_PUB, "198.51.100.7", SENHA).await;
    assert_eq!(r.status, 429, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.limite_tentativas_senha");
    assert!(r.h("retry-after").is_some(), "Retry-After no 429");

    // Cliente B, atrás do mesmo proxy, não herda o bloqueio de A.
    let r = senha_de(&amb, HOST_PUB, "203.0.113.9", "errada-mas-longa").await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    let r = senha_de(&amb, HOST_PUB, "203.0.113.9", SENHA).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    assert_eq!(r.h("location"), Some("/"));
}

/// Falhas na janela de `(IP /64, slug)` agora, lidas direto de `publicados_tentativas_senha`.
async fn falhas_na_janela(amb: &Ambiente, slug: &str, ip_prefixo: &str) -> usize {
    let txt: Option<String> = sqlx::query_scalar(
        "SELECT falhas_em_json FROM publicados_tentativas_senha \
          WHERE pub_slug = ?1 AND ip_prefixo = ?2",
    )
    .bind(slug)
    .bind(ip_prefixo)
    .fetch_optional(amb.nucleo.c4.nucleo())
    .await
    .expect("ler janela");
    txt.map_or(0, |t| serde_json::from_str::<Vec<i64>>(&t).unwrap().len())
}

/// Z13c: senha certa estorna só a própria reserva (`estornar_tentativa_senha_publicado`); as
/// falhas anteriores do mesmo /64 ficam na janela (antes a janela inteira era apagada).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13c_senha_certa_estorna_so_a_propria_tentativa() {
    let amb = subir_com(|cfg| {
        cfg.cadernos.ip_cliente = ConfigIpCliente {
            cabecalho: Some("x-forwarded-for".to_owned()),
            ..ConfigIpCliente::default()
        };
    })
    .await;
    com_hospedagem(&amb).await;
    publicado_com_senha(&amb).await;

    for i in 0..2 {
        let r = senha_de(&amb, HOST_PUB, "198.51.100.21", "errada-mas-longa").await;
        assert_eq!(r.status, 401, "tentativa {i}: {}", texto(&r));
    }
    assert_eq!(falhas_na_janela(&amb, "site", "198.51.100.21").await, 2);
    let r = senha_de(&amb, HOST_PUB, "198.51.100.21", SENHA).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    assert_eq!(falhas_na_janela(&amb, "site", "198.51.100.21").await, 2);

    // Só a certa, de outro IP: a janela fica vazia (a linha some).
    let r = senha_de(&amb, HOST_PUB, "203.0.113.21", SENHA).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    assert_eq!(falhas_na_janela(&amb, "site", "203.0.113.21").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z7_pub_senha_balde_por_ip_nao_se_contorna_trocando_de_slug() {
    let amb = subir_com(|cfg| {
        cfg.cadernos.ip_cliente = ConfigIpCliente {
            cabecalho: Some("x-forwarded-for".to_owned()),
            ..ConfigIpCliente::default()
        };
    })
    .await;
    com_hospedagem(&amb).await;

    // Slugs inexistentes, um por tentativa: o teto por (IP, slug) nunca chega; o por IP chega.
    let mut ultimo = 0;
    for i in 0..21 {
        let host = format!("nada{i}.{DOMINIO_PUB}");
        let r = senha_de(&amb, &host, "198.51.100.8", "errada-mas-longa").await;
        ultimo = r.status;
        if i < 20 {
            assert_eq!(r.status, 401, "tentativa {i}: {}", texto(&r));
        } else {
            assert_eq!(r.codigo(), "publicado.limite_tentativas_senha");
            assert!(r.h("retry-after").is_some());
        }
    }
    assert_eq!(ultimo, 429);

    // Outro cliente segue livre.
    let r = senha_de(
        &amb,
        &format!("nada0.{DOMINIO_PUB}"),
        "203.0.113.10",
        "x-errada-x",
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
}

// ------------------------------------------------------------ domínio próprio na porta de Host

/// Publicado `senha` com domínio próprio, direto no banco; `liberado` grava a aprovação igual ao
/// `config_hash_sha256` (PUB-15).
async fn publicado_com_dominio(amb: &Ambiente, slug: &str, dominio: &str, liberado: bool) {
    let agora = servico::util::agora_unix();
    let resumo = sessao_web::derivar(SENHA).unwrap();
    let h = "b".repeat(64);
    let aprovacao = liberado.then(|| h.clone());
    // 051: aprovação, `liberado_por` e `liberado_em` andam juntos (todos nulos ou todos cheios).
    let liberado_por = liberado.then_some("adm");
    let liberado_em = liberado.then_some(agora);
    sqlx::query(
        "INSERT INTO publicados (slug, titulo, modo, area_id, origem_rel, visibilidade, senha_hash, \
         dominio_proprio, dominio_tls_estado, estado, config_hash_sha256, aprovacao_hash_sha256, \
         liberado_por, liberado_em, criado_por, criado_em, atualizado_em) \
         VALUES (?1, 'Site', 'foto', 'trabalho', 'publicados/site', 'senha', ?2, ?3, 'ativo', \
         'ativo', ?4, ?5, ?7, ?8, 'adm', ?6, ?6)",
    )
    .bind(slug)
    .bind(resumo)
    .bind(dominio)
    .bind(&h)
    .bind(aprovacao)
    .bind(agora)
    .bind(liberado_por)
    .bind(liberado_em)
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("inserir publicado com domínio");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z7_dominio_proprio_so_e_host_isolado_depois_de_liberado() {
    let amb = subir().await;
    com_hospedagem(&amb).await;
    publicado_com_dominio(&amb, "pend", "pendente.cliente.example", false).await;
    publicado_com_dominio(&amb, "libe", "liberado.cliente.example", true).await;
    servico::c4_ponte::invalidar_dominios();

    // Pendente de PUB-15: host desconhecido. Com a hospedagem gravada, a borda o recusa com
    // `421` antes de qualquer rota (antes, `404` na porta de Host).
    let r = senha_de(
        &amb,
        "pendente.cliente.example",
        "127.0.0.1",
        "errada-mas-longa",
    )
    .await;
    assert_eq!(r.status, 421, "{}", texto(&r));
    assert_eq!(r.codigo(), "pedido.host_desconhecido", "{}", texto(&r));

    // Liberado: host isolado do publicado; senha errada dá 401 e a certa, 303.
    let r = senha_de(
        &amb,
        "liberado.cliente.example",
        "127.0.0.1",
        "errada-mas-longa",
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    let r = senha_de(&amb, "liberado.cliente.example", "127.0.0.1", SENHA).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
}

// ------------------------------------------------------------ PATCH sem DNS (Z13c item 1)

/// Publicado `foto`/`senha` com domínio próprio que não resolve, liberado (PUB-15) com o
/// `config_hash_sha256` que o C4 recalcula (assim um `PATCH` que não muda nada dá o mesmo hash).
async fn publicado_liberado_com_dominio(amb: &Ambiente, slug: &str, dominio: &str) {
    use nucleo_subir::c4::publicados::{
        ConfigHashPublicado, ModoPublicado, VisibilidadePublicado, calcular_config_hash_sha256,
    };
    let agora = servico::util::agora_unix();
    let resumo = sessao_web::derivar(SENHA).unwrap();
    let h = calcular_config_hash_sha256(&ConfigHashPublicado {
        slug: slug.to_owned(),
        modo: ModoPublicado::Foto,
        visibilidade: VisibilidadePublicado::Senha,
        versao_senha: 1,
        dominio_proprio: Some(dominio.to_owned()),
        origem_rel: "publicados/site".to_owned(),
        arquivos_permitidos: Vec::new(),
        porta_local: None,
        permitir_embed_midia: false,
        permitir_indexacao: false,
    });
    sqlx::query(
        "INSERT INTO publicados (slug, titulo, modo, area_id, origem_rel, visibilidade, senha_hash, \
         dominio_proprio, dominio_tls_estado, estado, config_hash_sha256, aprovacao_hash_sha256, \
         liberado_por, liberado_em, etag, criado_por, criado_em, atualizado_em) \
         VALUES (?1, 'Site', 'foto', 'trabalho', 'publicados/site', 'senha', ?2, ?3, 'ativo', \
         'ativo', ?4, ?4, 'adm', ?5, 'et-z13c', 'ana', ?5, ?5)",
    )
    .bind(slug)
    .bind(resumo)
    .bind(dominio)
    .bind(&h)
    .bind(agora)
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("inserir publicado liberado com domínio");
}

/// O `PATCH` não resolve DNS para o domínio mantido (o C4 não o revalida): um `PATCH` que deixa a
/// configuração igual mantém a liberação mesmo com o domínio sem DNS (`.invalid` nunca resolve);
/// um que muda a configuração (`visibilidade`) volta a pendente.
#[tokio::test]
async fn z13c_patch_sem_mudar_configuracao_mantem_liberacao_e_nao_resolve_dns() {
    let a = subir().await;
    publicado_liberado_com_dominio(&a, "dom", "sem-dns.cliente.invalid").await;

    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/dom",
        "p0",
        &json!({ "visibilidade": "senha", "etag_base": "et-z13c" }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let v = r.json();
    assert_eq!(v["pendente_liberacao"], false, "{v}");
    assert_eq!(v["publicado"]["dominio_proprio"], "sem-dns.cliente.invalid");
    let etag = v["publicado"]["etag"].as_str().unwrap().to_owned();

    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/dom",
        "p1",
        &json!({ "visibilidade": "publico", "etag_base": etag }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let v = r.json();
    assert_eq!(v["pendente_liberacao"], true, "{v}");
    assert_eq!(v["publicado"]["dominio_proprio"], "sem-dns.cliente.invalid");
}

// ------------------------------------------------------------ bilhete de publicado (Z13c item 3)

/// Bilhete de Ana para o publicado `slug` (status e corpo, sem conferir).
async fn bilhete_publicado(a: &Ambiente, slug: &str, chave: &str) -> Resp {
    mudar(
        a,
        TOK_ANA,
        "POST",
        &format!("/api/v1/publicados/{slug}/bilhete"),
        chave,
        &json!({}),
    )
    .await
}

/// Troca de nível superior em `/_nucleo/entrar` do host do publicado.
async fn entrar_publicado(a: &Ambiente, slug: &str, bilhete: &str) -> Resp {
    pedir_host_em(
        a.porta,
        "/_nucleo/entrar",
        &format!("{slug}.{DOMINIO_PUB}"),
        &[("Origin", "https://portal.exemplo.invalid".to_owned())],
        &format!("bilhete={bilhete}"),
    )
    .await
}

/// O C4 (Z12b item 2) recusa bilhete de publicado externo sem liberação PUB-15: a emissão dá
/// `404` e o consumo `401`; as rotas repassam o status (nada de `500`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13c_bilhete_de_publicado_externo_exige_liberacao() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = publicado_da_ana(&a, "rel", "publico").await;
    let hash = p["config_hash_sha256"].as_str().unwrap().to_owned();
    assert_eq!(p["pendente_liberacao"], true);

    // Pendente: emissão `404`, sem oráculo de existência.
    let r = bilhete_publicado(&a, "rel", "b0").await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.nao_encontrado");

    let id = confirmar_n3(
        &a,
        "publicados.liberar",
        &json!({ "publicado": "rel", "config_hash_sha256": hash }),
    )
    .await;
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/publicados/rel/liberar",
        "lb1",
        &json!({ "config_hash_sha256": hash, "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let etag = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();

    // Liberado: emite; um bilhete é trocado já, outro fica guardado.
    let r = bilhete_publicado(&a, "rel", "b1").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let b1 = r.json()["bilhete"].as_str().unwrap().to_owned();
    let r = bilhete_publicado(&a, "rel", "b2").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let b2 = r.json()["bilhete"].as_str().unwrap().to_owned();
    let r = entrar_publicado(&a, "rel", &b1).await;
    assert_eq!(r.status, 303, "{}", texto(&r));

    // Configuração nova sem Nível 3: a liberação cai; o bilhete guardado não troca mais (`401`)
    // e a emissão volta a `404`.
    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/rel",
        "pb1",
        &json!({ "permitir_indexacao": true, "etag_base": etag }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["pendente_liberacao"], true);
    let r = entrar_publicado(&a, "rel", &b2).await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    assert_eq!(r.codigo(), "hospedagem.bilhete_invalido");
    let r = bilhete_publicado(&a, "rel", "b3").await;
    assert_eq!(r.status, 404, "{}", texto(&r));
}

// ------------------------------------------------------------ manutenção

#[tokio::test]
async fn z7_manutencao_poda_nonce_vencido_e_mantem_o_vivo() {
    let a = subir().await;
    com_app(&a, "demo").await;
    let agora = servico::util::agora_unix();
    for (n, criado, expira) in [
        ("a", agora - 7_200, agora - 3_600),
        ("b", agora, agora + 3_600),
    ] {
        sqlx::query(
            "INSERT INTO apps_avisos_nonces (app_slug, nonce_hash, assunto_id, criado_em, expira_em) \
             VALUES ('demo', ?1, NULL, ?2, ?3)",
        )
        .bind(n.repeat(64))
        .bind(criado)
        .bind(expira)
        .execute(a.nucleo.c4.nucleo())
        .await
        .expect("inserir nonce");
    }
    let saida = servico::c4_apps::manutencao(&a.srv, &a.nucleo, agora * 1000).await;
    assert_eq!(saida, vec![("c4.nonces_avisos_podados".to_owned(), 1)]);
    let restam: Vec<String> =
        sqlx::query_scalar("SELECT nonce_hash FROM apps_avisos_nonces WHERE app_slug = 'demo'")
            .fetch_all(a.nucleo.c4.nucleo())
            .await
            .unwrap();
    assert_eq!(restam, vec!["b".repeat(64)]);

    // Nada vencido: volta vazia (o dreno do outbox não roda mais aqui).
    let saida = servico::c4_apps::manutencao(&a.srv, &a.nucleo, agora * 1000).await;
    assert!(saida.is_empty());
}
