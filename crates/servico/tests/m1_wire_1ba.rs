//! M1-WIRE-1b-a: Nível 3 central no pareamento `admin` e método `aparelho` no `/confirmar`
//! do C3, com o servidor real (`Srv` + `NucleoDominio`, banco de testes `i2_comum`).
//!
//! Escrito sem rodar (regra: nada de cargo até o fim do núcleo). Cobertura:
//! - `GET /api/v1/aparelhos/parear/{id}`: só a tela confiável da própria pessoa; devolve a ação e o
//!   `alvo` por escopo que o servidor vai conferir, nunca o SAS.
//! - `confirmar` `admin`: sem `desafio_nivel3_id` é `403 auth.nivel3_obrigatorio`; sem
//!   `Idempotency-Key` é `400`; `alvo` divergente é `403 auth.desafio_acao_divergente` e não gasta
//!   o pedido; com a prova central certa conclui, o desafio do C3 fica `queimado` e a mesma chave de
//!   idempotência devolve a mesma resposta; a prova não serve para um segundo pedido; o SAS é
//!   conferido antes da prova (SAS errado conta a tentativa, não gasta a prova e responde o mesmo
//!   `409` com prova válida ou não; a terceira queima o pedido).
//! - Método `aparelho`: desligado por padrão (`403 auth.metodo_aparelho_desligado`, fora de
//!   `metodos_aceitos`). Ligado (`[cadernos.c3_pessoas] nivel3_por_aparelho`), no `/confirmar` do
//!   Nível 3: só pelo próprio aparelho `admin` (DPoP), com
//!   verificação do usuário e assinatura da mensagem canônica; trilha `nivel3_confirmado`.
//!
//! M1-WIRE-1b-b1, acrescentado aqui por usar os mesmos ajudantes:
//! - Atestação da chave do aparelho (`/api/v1/aparelhos/atestacao[/desafio]`): o verificador de
//!   produção (Android) sem a política na config recusa toda atestação
//!   (`403 atestacao_recusada`, motivo `atestacao_android_nao_configurada`, sem buscar a lista de
//!   revogação) e queima o nonce; com o método `aparelho` ligado, sem atestação é `403 auth.atestacao_ausente`.
//! - Com o verificador **deste teste** injetado (só com o token de teste permitido): a assinatura do
//!   Nível 3 é a da chave ATESTADA (a do DPoP não serve), a verificação do usuário sai da asserção
//!   (o pedido não tem mais `verificacao_usuario`: mandar é `400`) e o contador não se repete.
//! - Tetos: pendentes de pareamento por pessoa (`429 pareamento_pendentes_demais` com
//!   `Retry-After`), falhas de `resgatar` por IP (`30`) e falhas de autenticação DPoP por IP (`60`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

mod i2_comum;

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use i2_comum::{Ambiente, ORIGEM_PORTAL, subir, subir_com};
use nucleo_clientes_nativos::atestacao::{
    AssercaoVerificada, AtestacaoVerificada, PedidoVerificacaoAssercao, PedidoVerificacaoAtestacao,
    ProtecaoChave, VerificadorAtestacaoAparelho, montar_vinculo_atestacao_v2_android,
};
use nucleo_clientes_nativos::pareamento::{
    CredencialPareamento, ParametrosSasPareamento, calcular_compromisso_hex,
    calcular_hash_credencial_pareamento, derivar_sas_4_digitos, montar_mensagem_prova_posse,
};
use nucleo_clientes_nativos::verificadores::montar_mensagem_nivel3_aparelho;
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, ErroClienteNativo, PlataformaCliente, b64url_codificar,
    b64url_decodificar, calcular_sha256_b64url,
};
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::util;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// `Host` dos pedidos: o domínio do portal, que é origem permitida (o `htu` do DPoP sai dele).
const HOST_PORTAL: &str = "portal.exemplo.invalid";
const ACAO_PAREAR: &str = "aparelhos.parear";

// ------------------------------------------------------------------ HTTP cru

struct Resposta {
    status: u16,
    cabeca: String,
    corpo: Vec<u8>,
}

impl Resposta {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
    fn codigo(&self) -> String {
        self.json()["erro"]["codigo"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
    }
}

fn desfazer_chunked(mut r: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = r.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(String::from_utf8_lossy(&r[..i]).trim(), 16).unwrap_or(0);
        r = &r[i + 2..];
        if n == 0 || r.len() < n {
            break;
        }
        out.extend_from_slice(&r[..n]);
        r = &r[n..];
        r = r.strip_prefix(b"\r\n").unwrap_or(r);
    }
    out
}

fn chave_idem() -> Option<String> {
    Some(util::novo_id("idk").unwrap())
}

/// Pedido HTTP/1.1 cru com `Host` do portal. `idem` é a `Idempotency-Key` (só se vier).
async fn pedir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&Value>,
    idem: Option<String>,
) -> Resposta {
    let corpo_str = corpo.map(Value::to_string).unwrap_or_default();
    let dados = corpo_str.as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: {HOST_PORTAL}\r\nConnection: close\r\nContent-Length: {}\r\n",
        dados.len()
    );
    for (k, v) in cab {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(k) = idem {
        s.push_str(&format!("Idempotency-Key: {k}\r\n"));
    }
    if !dados.is_empty() {
        s.push_str("Content-Type: application/json\r\n");
    }
    s.push_str("\r\n");
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(s.as_bytes()).await.unwrap();
    c.write_all(dados).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
    let status = cabeca
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let resto = buf.get(i + 4..).unwrap_or_default();
    let corpo = if cabeca.contains("transfer-encoding: chunked") {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resposta {
        status,
        cabeca,
        corpo,
    }
}

fn url(caminho: &str) -> String {
    format!("{ORIGEM_PORTAL}{caminho}")
}

/// Sessão de navegador (cookie `motor_web`) com 2FA validado há 5 s.
async fn sessao_web(amb: &Ambiente, pessoa: &str) -> String {
    let id = b64url_codificar(&util::aleatorio::<32>().unwrap());
    let agora = util::agora_unix();
    let pool = amb.srv.banco.pool_nucleo();
    let vs: i64 = sqlx::query_scalar("SELECT versao_seguranca FROM auth_contas WHERE pessoa = ?1")
        .bind(pessoa)
        .fetch_one(pool)
        .await
        .unwrap();
    let eg: i64 = sqlx::query_scalar(
        "SELECT COALESCE((SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1), 1)",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sessoes_web \
         (sessao_hash, pessoa, versao_seguranca, epoca_seguranca_global, mfa_verificado_em, mfa_metodo, \
          criado_em, ultimo_uso_em, expira_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'totp', ?6, ?6, ?7)",
    )
    .bind(util::sha256_hex(id.as_bytes()))
    .bind(pessoa)
    .bind(vs)
    .bind(eg)
    .bind(agora - 5)
    .bind(agora)
    .bind(agora + 3600)
    .execute(pool)
    .await
    .unwrap();
    format!("motor_web={id}")
}

/// Pedido da tela confiável: cookie + `Origin` permitido + `X-Nucleo-Acao: 1`.
async fn tela(
    amb: &Ambiente,
    metodo: &str,
    caminho: &str,
    cookie: &str,
    corpo: Option<&Value>,
    idem: Option<String>,
) -> Resposta {
    pedir(
        amb.porta,
        metodo,
        caminho,
        &[
            ("Cookie", cookie.to_owned()),
            ("Origin", ORIGEM_PORTAL.to_owned()),
            ("X-Nucleo-Acao", "1".to_owned()),
        ],
        corpo,
        idem,
    )
    .await
}

// ------------------------------------------------------------------ aparelho (lado cliente)

struct Chave {
    sk: SigningKey,
    publica: String,
}

impl Chave {
    fn nova(semente: u8) -> Self {
        let sk = SigningKey::from_bytes(&[semente; 32]);
        let publica = b64url_codificar(sk.verifying_key().as_bytes());
        Self { sk, publica }
    }

    fn dpop(&self, htm: &str, htu: &str, token: Option<&str>) -> String {
        let cab = json!({
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": self.publica},
        });
        let mut carga = json!({
            "jti": util::novo_id("jti").unwrap(),
            "htm": htm,
            "htu": htu,
            "iat": util::agora_unix(),
        });
        if let Some(t) = token {
            carga["ath"] = Value::String(calcular_sha256_b64url(t.as_bytes()));
        }
        let entrada = format!(
            "{}.{}",
            b64url_codificar(cab.to_string().as_bytes()),
            b64url_codificar(carga.to_string().as_bytes())
        );
        let sig = self.sk.sign(entrada.as_bytes()).to_bytes();
        format!("{entrada}.{}", b64url_codificar(&sig))
    }
}

struct Aparelho {
    chave: Chave,
    aparelho_id: String,
    access: String,
}

impl Aparelho {
    async fn pedir(
        &self,
        amb: &Ambiente,
        metodo: &str,
        caminho: &str,
        corpo: Option<&Value>,
    ) -> Resposta {
        let mut cab = vec![
            ("Authorization", format!("DPoP {}", self.access)),
            (
                "DPoP",
                self.chave.dpop(metodo, &url(caminho), Some(&self.access)),
            ),
        ];
        if metodo != "GET" {
            cab.push(("X-Nucleo-Acao", "1".to_owned()));
        }
        let idem = if metodo == "GET" { None } else { chave_idem() };
        pedir(amb.porta, metodo, caminho, &cab, corpo, idem).await
    }
}

struct Pendente {
    desafio_id: String,
    sas: String,
    chave: Chave,
}

/// Tela cria o pedido; o aparelho faz commit e revela; o SAS sai do lado do aparelho.
async fn iniciar_pareamento(amb: &Ambiente, cookie: &str, escopo: &str, semente: u8) -> Pendente {
    iniciar_pareamento_em(
        amb,
        cookie,
        escopo,
        semente,
        PlataformaCliente::DesktopLinux,
    )
    .await
}

/// [`iniciar_pareamento`] com a plataforma do aparelho (a atestação depende dela).
async fn iniciar_pareamento_em(
    amb: &Ambiente,
    cookie: &str,
    escopo: &str,
    semente: u8,
    plataforma: PlataformaCliente,
) -> Pendente {
    let r = tela(
        amb,
        "POST",
        "/api/v1/aparelhos/parear",
        cookie,
        Some(&json!({"escopo_sugerido": escopo})),
        None,
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let d = r.json();
    let desafio_id = d["desafio_id"].as_str().unwrap().to_owned();
    let qr = d["segredo_qr"].as_str().unwrap().to_owned();

    let chave = Chave::nova(semente);
    let nonce = [semente.wrapping_add(1); 32];
    let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let compromisso = calcular_compromisso_hex(&chave.publica, &nonce).unwrap();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear/resgatar",
        &[],
        Some(&json!({"fase": "commit", "segredo_qr": qr, "compromisso": compromisso})),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let c = r.json();
    let nonce_srv = c["nonce_servidor_hex"].as_str().unwrap().to_owned();
    let chave_srv = c["chave_servidor_pub_b64url"].as_str().unwrap().to_owned();

    let nome = format!("PC {semente}");
    let posse = montar_mensagem_prova_posse(
        &desafio_id,
        &compromisso,
        &nonce_srv,
        &nonce_hex,
        AlgoritmoChaveAparelho::Ed25519,
        plataforma,
        &nome,
    );
    let prova = b64url_codificar(&chave.sk.sign(&posse).to_bytes());
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear/resgatar",
        &[],
        Some(&json!({
            "fase": "revelar",
            "desafio_id": desafio_id,
            "chave_publica": chave.publica,
            "nonce_cliente": nonce_hex,
            "algoritmo": "ed25519",
            "plataforma": plataforma.como_str(),
            "nome": nome,
            "prova_posse": prova,
        })),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    let credencial_hash =
        calcular_hash_credencial_pareamento(&desafio_id, &CredencialPareamento::SegredoQr(qr))
            .unwrap();
    let sas = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &desafio_id,
        compromisso_hash: &compromisso,
        chave_publica_aparelho_b64url: &chave.publica,
        chave_publica_servidor_b64url: &chave_srv,
        credencial_hash: &credencial_hash,
        nonce_cliente_hex: &nonce_hex,
        nonce_servidor_hex: &nonce_srv,
    });
    Pendente {
        desafio_id,
        sas,
        chave,
    }
}

async fn confirmar(
    amb: &Ambiente,
    cookie: &str,
    p: &Pendente,
    sas: &str,
    escopo: &str,
    n3: Option<&str>,
    idem: Option<String>,
) -> Resposta {
    let mut corpo = json!({"sas": sas, "escopo": escopo});
    if let Some(n3) = n3 {
        corpo["desafio_nivel3_id"] = Value::String(n3.to_owned());
    }
    tela(
        amb,
        "POST",
        &format!("/api/v1/aparelhos/parear/{}/confirmar", p.desafio_id),
        cookie,
        Some(&corpo),
        idem,
    )
    .await
}

async fn retirar(amb: &Ambiente, p: Pendente) -> Aparelho {
    let caminho = "/api/v1/aparelhos/parear/resgatar";
    let r = pedir(
        amb.porta,
        "POST",
        caminho,
        &[("DPoP", p.chave.dpop("POST", &url(caminho), None))],
        Some(&json!({"fase": "retirar", "desafio_id": p.desafio_id})),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let t = r.json();
    Aparelho {
        chave: p.chave,
        aparelho_id: t["aparelho_id"].as_str().unwrap().to_owned(),
        access: t["access_token"].as_str().unwrap().to_owned(),
    }
}

/// `alvo` que o servidor confere para o pedido `p` no `escopo`, lido do `GET` da tela.
async fn alvo_do_pedido(amb: &Ambiente, cookie: &str, p: &Pendente, escopo: &str) -> Value {
    let r = tela(
        amb,
        "GET",
        &format!("/api/v1/aparelhos/parear/{}", p.desafio_id),
        cookie,
        None,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let j = r.json();
    assert_eq!(j["nivel3"]["acao_codigo"], ACAO_PAREAR);
    j["nivel3"]["alvos"][escopo].clone()
}

/// Desafio `admin_nivel3` do C3 criado, confirmado por Passkey (CAS) e guardado como prova
/// central, como a rota `/confirmar` do C3 faria (padrão de `z7_c4.rs`).
async fn confirmar_n3(amb: &Ambiente, acao: &str, alvo: &Value) -> String {
    // O C3 recusa `desafio_id` com menos de 128 bits (`C3-12`); `novo_id` tem 96.
    let id = util::sha256_hex(util::novo_id("des").unwrap().as_bytes());
    let resumo = servico::agentes_contas::json_canonico(&json!({ "acao": acao, "alvo": alvo }));
    let agora = util::agora_unix();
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

async fn estado_desafio(amb: &Ambiente, id: &str) -> String {
    sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

/// Pareia um aparelho `admin` de ponta a ponta com o Nível 3 central.
async fn parear_admin(amb: &Ambiente, cookie: &str, semente: u8) -> Aparelho {
    parear_admin_em(amb, cookie, semente, PlataformaCliente::DesktopLinux).await
}

/// [`parear_admin`] com a plataforma do aparelho.
async fn parear_admin_em(
    amb: &Ambiente,
    cookie: &str,
    semente: u8,
    plataforma: PlataformaCliente,
) -> Aparelho {
    let p = iniciar_pareamento_em(amb, cookie, "admin", semente, plataforma).await;
    let alvo = alvo_do_pedido(amb, cookie, &p, "admin").await;
    let n3 = confirmar_n3(amb, ACAO_PAREAR, &alvo).await;
    let r = confirmar(amb, cookie, &p, &p.sas, "admin", Some(&n3), chave_idem()).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    retirar(amb, p).await
}

// ------------------------------------------------------------------ testes

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ler_pareamento_so_na_tela_da_propria_pessoa_e_sem_sas() {
    let amb = subir().await;
    let cookie = sessao_web(&amb, "adm").await;
    let p = iniciar_pareamento(&amb, &cookie, "admin", 0x61).await;
    let caminho = format!("/api/v1/aparelhos/parear/{}", p.desafio_id);

    let r = tela(&amb, "GET", &caminho, &cookie, None, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.cabeca.contains("cache-control: no-store"));
    let j = r.json();
    assert_eq!(j["desafio_id"], p.desafio_id.as_str());
    assert_eq!(j["estado"], "aguardando_confirmacao");
    assert_eq!(j["chave_publica"], p.chave.publica.as_str());
    assert_eq!(j["algoritmo"], "ed25519");
    assert_eq!(j["plataforma"], "desktop_linux");
    assert_eq!(j["exige_nivel3"], true);
    assert!(j.get("sas").is_none(), "SAS nunca vai no fio");
    assert!(!r.texto().contains(&p.sas));
    // Pedido sugerido `admin`: todo escopo exige Nível 3, cada um com o seu `alvo`.
    let alvos = j["nivel3"]["alvos"].as_object().unwrap();
    for escopo in ["leitura", "operacao", "admin"] {
        let a = &alvos[escopo];
        assert_eq!(a["pareamento_id"], p.desafio_id.as_str());
        assert_eq!(a["pessoa"], "adm");
        assert_eq!(a["escopo"], escopo);
        assert_eq!(a["chave_publica"], p.chave.publica.as_str());
    }

    // Outra pessoa: `404` (sem oráculo de existência).
    let cookie_bob = sessao_web(&amb, "bob").await;
    let r = tela(&amb, "GET", &caminho, &cookie_bob, None, None).await;
    assert_eq!(r.status, 404, "{}", r.texto());

    // Sem cookie (token de pessoa): só a tela confiável lê.
    let r = pedir(
        amb.porta,
        "GET",
        &caminho,
        &[i2_comum::bearer(i2_comum::TOK_ADM)],
        None,
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "tela_confiavel_exigida");

    // Pedido sugerido `operacao`: não nasceu admin, mas a tela ainda pode conceder `admin` na
    // confirmação, e esse escopo sempre exige Nível 3; logo `nivel3` traz só o alvo de `admin`.
    let q = iniciar_pareamento(&amb, &cookie, "operacao", 0x62).await;
    let r = tela(
        &amb,
        "GET",
        &format!("/api/v1/aparelhos/parear/{}", q.desafio_id),
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let j = r.json();
    assert_eq!(j["exige_nivel3"], false);
    assert_eq!(j["nivel3"]["acao_codigo"], ACAO_PAREAR);
    let alvos = j["nivel3"]["alvos"].as_object().unwrap();
    assert_eq!(alvos.keys().collect::<Vec<_>>(), vec!["admin"]);
    assert_eq!(alvos["admin"]["pareamento_id"], q.desafio_id.as_str());
    assert_eq!(alvos["admin"]["escopo"], "admin");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmar_admin_com_nivel3_central_de_ponta_a_ponta() {
    let amb = subir().await;
    let cookie = sessao_web(&amb, "adm").await;
    let p = iniciar_pareamento(&amb, &cookie, "admin", 0x71).await;
    let alvo = alvo_do_pedido(&amb, &cookie, &p, "admin").await;

    // Sem Nível 3: diz qual prova pedir, sem gastar nada.
    let r = confirmar(&amb, &cookie, &p, &p.sas, "admin", None, chave_idem()).await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(r.json()["erro"]["detalhes"]["acao"], ACAO_PAREAR);

    // Sem `Idempotency-Key`: `400` antes de qualquer prova.
    let n3 = confirmar_n3(&amb, ACAO_PAREAR, &alvo).await;
    let r = confirmar(&amb, &cookie, &p, &p.sas, "admin", Some(&n3), None).await;
    assert_eq!(r.status, 400, "{}", r.texto());

    // `alvo` divergente (outro escopo): `403` e o pedido segue pendente.
    let errado = alvo_do_pedido(&amb, &cookie, &p, "operacao").await;
    let n3_errado = confirmar_n3(&amb, ACAO_PAREAR, &errado).await;
    let r = confirmar(
        &amb,
        &cookie,
        &p,
        &p.sas,
        "admin",
        Some(&n3_errado),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");

    // Prova certa (a do passo do `400`, que não foi gasta): conclui e queima o desafio do C3.
    assert_eq!(estado_desafio(&amb, &n3).await, "consumido");
    let idem = chave_idem();
    let r = confirmar(&amb, &cookie, &p, &p.sas, "admin", Some(&n3), idem.clone()).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let primeira = r.json();
    assert_eq!(primeira["escopo"], "admin");
    for campo in ["access_token", "refresh_token", "avisos_token"] {
        assert!(primeira.get(campo).is_none(), "{campo} vazou para a tela");
    }
    assert_eq!(estado_desafio(&amb, &n3).await, "queimado");

    // Mesma chave: a mesma resposta, sem segundo efeito.
    let r = confirmar(&amb, &cookie, &p, &p.sas, "admin", Some(&n3), idem).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json(), primeira);

    let ap = retirar(&amb, p).await;
    let escopo: String =
        sqlx::query_scalar("SELECT escopo FROM sessoes_dispositivo WHERE aparelho_id = ?1")
            .bind(&ap.aparelho_id)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(escopo, "admin");

    // A prova já usada não serve para outro pedido (nem com o `alvo` dele).
    let q = iniciar_pareamento(&amb, &cookie, "admin", 0x72).await;
    let r = confirmar(&amb, &cookie, &q, &q.sas, "admin", Some(&n3), chave_idem()).await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.desafio_expirado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sas_errado_e_conferido_antes_e_nao_gasta_a_prova() {
    let amb = subir().await;
    let cookie = sessao_web(&amb, "adm").await;
    let p = iniciar_pareamento(&amb, &cookie, "admin", 0x81).await;
    let alvo = alvo_do_pedido(&amb, &cookie, &p, "admin").await;
    let n3 = confirmar_n3(&amb, ACAO_PAREAR, &alvo).await;
    let sas_errado = if p.sas == "0000" { "1111" } else { "0000" };
    let divergencias = |amb: &Ambiente| {
        let pool = amb.srv.banco.pool_nucleo().clone();
        let id = p.desafio_id.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT divergencias_sas FROM aparelhos_pareamento_desafios WHERE desafio_id = ?1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // Sem `desafio_nivel3_id`: `403` que diz a prova a pedir, sem contar tentativa de SAS.
    let r = confirmar(&amb, &cookie, &p, sas_errado, "admin", None, chave_idem()).await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(divergencias(&amb).await, 0);

    // Com id inexistente e com a prova válida: o mesmo `409` (sem oráculo da prova), uma
    // tentativa contada em cada, e a prova válida continua inteira.
    let r_falsa = confirmar(
        &amb,
        &cookie,
        &p,
        sas_errado,
        "admin",
        Some("des_inexistente_0000000000000001"),
        chave_idem(),
    )
    .await;
    assert_eq!(r_falsa.status, 409, "{}", r_falsa.texto());
    let r_valida = confirmar(
        &amb,
        &cookie,
        &p,
        sas_errado,
        "admin",
        Some(&n3),
        chave_idem(),
    )
    .await;
    assert_eq!(r_valida.status, 409, "{}", r_valida.texto());
    assert_eq!(r_falsa.codigo(), "sas_divergente");
    assert_eq!(r_valida.codigo(), r_falsa.codigo());
    assert_eq!(divergencias(&amb).await, 2);
    assert_eq!(estado_desafio(&amb, &n3).await, "consumido");

    // SAS certo com a mesma prova: conclui e só então a prova é queimada.
    let r = confirmar(&amb, &cookie, &p, &p.sas, "admin", Some(&n3), chave_idem()).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(estado_desafio(&amb, &n3).await, "queimado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terceira_divergencia_de_sas_queima_o_pedido_sem_gastar_a_prova() {
    let amb = subir().await;
    let cookie = sessao_web(&amb, "adm").await;
    let p = iniciar_pareamento(&amb, &cookie, "admin", 0x82).await;
    let alvo = alvo_do_pedido(&amb, &cookie, &p, "admin").await;
    let n3 = confirmar_n3(&amb, ACAO_PAREAR, &alvo).await;
    let sas_errado = if p.sas == "0000" { "1111" } else { "0000" };
    for (i, esperado) in ["sas_divergente", "sas_divergente", "pareamento_queimado"]
        .into_iter()
        .enumerate()
    {
        let r = confirmar(
            &amb,
            &cookie,
            &p,
            sas_errado,
            "admin",
            Some(&n3),
            chave_idem(),
        )
        .await;
        assert_eq!(r.status, 409, "tentativa {i}: {}", r.texto());
        assert_eq!(r.codigo(), esperado, "tentativa {i}");
    }
    // O pedido acabou; o desafio do C3 não foi queimado no banco por SAS errado.
    assert_eq!(estado_desafio(&amb, &n3).await, "consumido");
}

/// Banco com o método `aparelho` ligado (`[cadernos.c3_pessoas] nivel3_por_aparelho = true`).
async fn subir_com_metodo_aparelho() -> Ambiente {
    subir_com(|c| c.cadernos.c3_pessoas.nivel3_por_aparelho = true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metodo_aparelho_desligado_por_padrao_recusa_antes_de_qualquer_efeito() {
    let amb = subir().await;
    let cookie = sessao_web(&amb, "adm").await;
    let ap = parear_admin(&amb, &cookie, 0x95).await;
    let r = ap
        .pedir(
            &amb,
            "POST",
            "/api/v1/auth/nivel3/desafios",
            Some(&json!({"acao_codigo": "apps.parar", "alvo": {"app": "demo"}})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let id = r.json()["desafio_id"].as_str().unwrap().to_owned();
    let r = ap
        .pedir(
            &amb,
            "GET",
            &format!("/api/v1/auth/nivel3/desafios/{id}"),
            None,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let j = r.json();
    let metodos: Vec<&str> = j["metodos_aceitos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(metodos, vec!["passkey"]);
    let hash = j["acao_hash_sha256"].as_str().unwrap().to_owned();
    let assinatura = b64url_codificar(
        &ap.chave
            .sk
            .sign(&montar_mensagem_nivel3_aparelho(&id, &hash))
            .to_bytes(),
    );
    let r = ap
        .pedir(
            &amb,
            "POST",
            &format!("/api/v1/auth/nivel3/desafios/{id}/confirmar"),
            Some(&json!({
                "metodo": "aparelho",
                "aparelho_id": ap.aparelho_id,
                "assinatura_aparelho": assinatura,
            })),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.metodo_aparelho_desligado");
    assert_eq!(estado_desafio(&amb, &id).await, "aberto");
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'nivel3_confirmado' AND referencia_id = ?1",
    )
    .bind(&id)
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(n, 0);
}

// ------------------------------------------------------------------ M1-WIRE-1b-b1: atestação

/// Verificador SÓ deste teste (injetado pelo `EstadoClientesNativos`, que só aceita com o token de
/// teste permitido). "Atestação" = `flags (1) || Ed25519 da raiz de teste sobre vínculo || chave ||
/// flags` (bit 0: a política da chave exige verificação do usuário). "Asserção" = `uv (1) ||
/// contador (8, BE) || Ed25519 da chave atestada sobre mensagem || uv || contador`.
struct VerificadorTeste {
    raiz: VerifyingKey,
}

fn recusa_teste() -> ErroClienteNativo {
    ErroClienteNativo::proibido("teste_invalida", "atestação ou asserção de teste inválida")
}

impl VerificadorAtestacaoAparelho for VerificadorTeste {
    fn verificar_atestacao(
        &self,
        p: &PedidoVerificacaoAtestacao<'_>,
    ) -> Result<AtestacaoVerificada, ErroClienteNativo> {
        let (flags, sig) = p.atestacao.split_first().ok_or_else(recusa_teste)?;
        let sig: [u8; 64] = sig.try_into().map_err(|_| recusa_teste())?;
        let mut msg = p.vinculo_sha256.to_vec();
        msg.extend_from_slice(p.chave_publica_b64url.as_bytes());
        msg.push(*flags);
        self.raiz
            .verify_strict(&msg, &Signature::from_bytes(&sig))
            .map_err(|_| recusa_teste())?;
        Ok(AtestacaoVerificada {
            protecao: ProtecaoChave::Strongbox,
            exige_verificacao_usuario: flags & 1 == 1,
            emissor: "raiz-de-teste".to_owned(),
            valida_ate: None,
            seriais_cadeia: vec!["7f01".to_owned(), "a1b".to_owned()],
        })
    }

    fn verificar_assercao(
        &self,
        p: &PedidoVerificacaoAssercao<'_>,
    ) -> Result<AssercaoVerificada, ErroClienteNativo> {
        if p.assercao.len() != 1 + 8 + 64 {
            return Err(recusa_teste());
        }
        let contador = u64::from_be_bytes(p.assercao[1..9].try_into().unwrap());
        let sig: [u8; 64] = p.assercao[9..].try_into().unwrap();
        let chave: [u8; 32] = b64url_decodificar(&p.registro.chave_publica_b64url)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(recusa_teste)?;
        let vk = VerifyingKey::from_bytes(&chave).map_err(|_| recusa_teste())?;
        let mut msg = p.mensagem.to_vec();
        msg.extend_from_slice(&p.assercao[..9]);
        vk.verify_strict(&msg, &Signature::from_bytes(&sig))
            .map_err(|_| recusa_teste())?;
        Ok(AssercaoVerificada {
            verificacao_usuario: p.assercao[0] == 1,
            contador: Some(contador),
        })
    }
}

/// O lado do aparelho: a raiz que "atesta" e a chave atestada (separada da chave do DPoP).
struct Atestador {
    raiz: SigningKey,
    chave: SigningKey,
}

impl Atestador {
    fn novo() -> Self {
        Self {
            raiz: SigningKey::from_bytes(&[0xA7; 32]),
            chave: SigningKey::from_bytes(&[0xC4; 32]),
        }
    }

    fn publica(&self) -> String {
        b64url_codificar(self.chave.verifying_key().as_bytes())
    }

    fn atestacao(&self, aparelho_id: &str, desafio_id: &str, nonce: &str, uv_hw: bool) -> Vec<u8> {
        let publica = self.publica();
        // A casca de teste é Android: vínculo v2 (sem a chave; a chave entra assinada abaixo).
        let vinculo = montar_vinculo_atestacao_v2_android(
            aparelho_id,
            desafio_id,
            nonce,
            AlgoritmoChaveAparelho::Ed25519,
        );
        let flags = u8::from(uv_hw);
        let mut msg = vinculo.to_vec();
        msg.extend_from_slice(publica.as_bytes());
        msg.push(flags);
        let mut blob = vec![flags];
        blob.extend_from_slice(&self.raiz.sign(&msg).to_bytes());
        blob
    }

    fn assercao(&self, mensagem: &[u8], uv: bool, contador: u64) -> String {
        let mut cab = vec![u8::from(uv)];
        cab.extend_from_slice(&contador.to_be_bytes());
        let mut msg = mensagem.to_vec();
        msg.extend_from_slice(&cab);
        cab.extend_from_slice(&self.chave.sign(&msg).to_bytes());
        b64url_codificar(&cab)
    }
}

fn injetar_verificador(amb: &Ambiente, at: &Atestador) -> Result<(), String> {
    amb.srv
        .clientes_nativos
        .injetar_verificador_atestacao_de_teste(
            &amb.srv.cfg,
            Arc::new(VerificadorTeste {
                raiz: at.raiz.verifying_key(),
            }),
        )
}

/// Pede o desafio de atestação e manda a atestação; devolve a resposta e o corpo mandado.
async fn atestar(
    amb: &Ambiente,
    ap: &Aparelho,
    at: &Atestador,
    formato: &str,
    uv_hw: bool,
) -> (Resposta, Value) {
    let r = ap
        .pedir(amb, "POST", "/api/v1/aparelhos/atestacao/desafio", None)
        .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    assert!(r.cabeca.contains("cache-control: no-store"));
    let d = r.json();
    let desafio_id = d["desafio_id"].as_str().unwrap().to_owned();
    let nonce = d["nonce"].as_str().unwrap().to_owned();
    let blob = at.atestacao(&ap.aparelho_id, &desafio_id, &nonce, uv_hw);
    let corpo = json!({
        "desafio_id": desafio_id,
        "nonce": nonce,
        "formato": formato,
        "algoritmo": "ed25519",
        "chave_publica": at.publica(),
        "atestacao": b64url_codificar(&blob),
    });
    let r = ap
        .pedir(amb, "POST", "/api/v1/aparelhos/atestacao", Some(&corpo))
        .await;
    (r, corpo)
}

/// O aparelho abre um desafio de Nível 3 e lê o hash que vai assinar.
async fn abrir_n3(amb: &Ambiente, ap: &Aparelho) -> (String, String) {
    let r = ap
        .pedir(
            amb,
            "POST",
            "/api/v1/auth/nivel3/desafios",
            Some(&json!({"acao_codigo": "apps.parar", "alvo": {"app": "demo"}})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let id = r.json()["desafio_id"].as_str().unwrap().to_owned();
    let r = ap
        .pedir(
            amb,
            "GET",
            &format!("/api/v1/auth/nivel3/desafios/{id}"),
            None,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let hash = r.json()["acao_hash_sha256"].as_str().unwrap().to_owned();
    assert_eq!(hash.len(), 64);
    (id, hash)
}

fn corpo_aparelho(assinatura: &str, aparelho_id: &str) -> Value {
    json!({
        "metodo": "aparelho",
        "aparelho_id": aparelho_id,
        "assinatura_aparelho": assinatura,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_verificador_de_plataforma_toda_atestacao_e_recusada_e_o_metodo_aparelho_tambem() {
    let amb = subir_com_metodo_aparelho().await;
    let cookie = sessao_web(&amb, "adm").await;
    let ap = parear_admin_em(&amb, &cookie, 0xA1, PlataformaCliente::Android).await;
    let at = Atestador::novo();

    // Produção sem `[cadernos.c3_pessoas.atestacao_android]`: recusa com o motivo, e o nonce foi
    // gasto (a mesma atestação não volta).
    let (r, corpo) = atestar(&amb, &ap, &at, "android_key_attestation", true).await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "atestacao_recusada");
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "atestacao_android_nao_configurada"
    );
    let r = ap
        .pedir(&amb, "POST", "/api/v1/aparelhos/atestacao", Some(&corpo))
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.json()["erro"]["detalhes"]["motivo"], "desafio_ausente");
    // Campo a mais no corpo: `400`.
    let mut extra = corpo.clone();
    extra["verificacao_usuario"] = Value::Bool(true);
    let r = ap
        .pedir(&amb, "POST", "/api/v1/aparelhos/atestacao", Some(&extra))
        .await;
    assert_eq!(r.status, 400, "{}", r.texto());

    // Método `aparelho` ligado, sem atestação: `403 auth.atestacao_ausente`, desafio aberto.
    let (id, hash) = abrir_n3(&amb, &ap).await;
    let msg = montar_mensagem_nivel3_aparelho(&id, &hash);
    let r = ap
        .pedir(
            &amb,
            "POST",
            &format!("/api/v1/auth/nivel3/desafios/{id}/confirmar"),
            Some(&corpo_aparelho(
                &at.assercao(&msg, true, 1),
                &ap.aparelho_id,
            )),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.atestacao_ausente");
    assert_eq!(estado_desafio(&amb, &id).await, "aberto");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM aparelhos_atestacoes")
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metodo_aparelho_confirma_nivel3_so_pelo_proprio_aparelho_admin() {
    let amb = subir_com_metodo_aparelho().await;
    let cookie = sessao_web(&amb, "adm").await;
    let ap = parear_admin_em(&amb, &cookie, 0x91, PlataformaCliente::Android).await;
    let at = Atestador::novo();
    injetar_verificador(&amb, &at).expect("injetar verificador de teste");
    // Um só por servidor: a segunda injeção é recusada.
    assert!(injetar_verificador(&amb, &at).is_err());

    let (id, hash) = abrir_n3(&amb, &ap).await;
    let msg = montar_mensagem_nivel3_aparelho(&id, &hash);
    let caminho = format!("/api/v1/auth/nivel3/desafios/{id}/confirmar");

    // Ainda sem atestação: `403 auth.atestacao_ausente`.
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho,
            Some(&corpo_aparelho(
                &at.assercao(&msg, true, 1),
                &ap.aparelho_id,
            )),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.atestacao_ausente");

    // Formato de outra plataforma: recusa.
    let (r, _) = atestar(&amb, &ap, &at, "apple_app_attest", true).await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "formato_incompativel"
    );

    // A certa.
    let (r, _) = atestar(&amb, &ap, &at, "android_key_attestation", true).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.cabeca.contains("cache-control: no-store"));
    let j = r.json();
    assert_eq!(j["aparelho_id"], ap.aparelho_id.as_str());
    assert_eq!(j["formato"], "android_key_attestation");
    assert_eq!(j["protecao"], "strongbox");
    assert_eq!(j["exige_verificacao_usuario"], true);

    // O pedido não carrega mais `verificacao_usuario`: `400`.
    let mut com_uv = corpo_aparelho(&at.assercao(&msg, true, 1), &ap.aparelho_id);
    com_uv["verificacao_usuario"] = Value::Bool(true);
    let r = ap.pedir(&amb, "POST", &caminho, Some(&com_uv)).await;
    assert_eq!(r.status, 400, "{}", r.texto());

    // Assinada com a chave do DPoP (não a atestada): `403`.
    let dpop = b64url_codificar(&ap.chave.sk.sign(&msg).to_bytes());
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho,
            Some(&corpo_aparelho(&dpop, &ap.aparelho_id)),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.aparelho_assinatura_invalida");

    // Asserção de outra mensagem: `403`.
    let outra = montar_mensagem_nivel3_aparelho(&id, &"0".repeat(64));
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho,
            Some(&corpo_aparelho(
                &at.assercao(&outra, true, 1),
                &ap.aparelho_id,
            )),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.aparelho_assinatura_invalida");

    // Asserção sem verificação do usuário: `403`.
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho,
            Some(&corpo_aparelho(
                &at.assercao(&msg, false, 1),
                &ap.aparelho_id,
            )),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.verificacao_usuario_obrigatoria");

    let certa = at.assercao(&msg, true, 1);
    // Outro `aparelho_id` que não o do DPoP: `403`.
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho,
            Some(&corpo_aparelho(&certa, "apr_outro_aparelho_0000000001")),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.aparelho_metodo_invalido");

    // Pelo navegador (cookie), o método `aparelho` não vale.
    let r = tela(
        &amb,
        "POST",
        &caminho,
        &cookie,
        Some(&corpo_aparelho(&certa, &ap.aparelho_id)),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.aparelho_metodo_invalido");
    assert_eq!(estado_desafio(&amb, &id).await, "aberto");

    // Pelo próprio aparelho, com a asserção certa: confirma e deixa a trilha.
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho,
            Some(&corpo_aparelho(&certa, &ap.aparelho_id)),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(estado_desafio(&amb, &id).await, "consumido");
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'nivel3_confirmado' AND referencia_id = ?1 AND aparelho_id = ?2",
    )
    .bind(&id)
    .bind(&ap.aparelho_id)
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(n, 1);

    // Reapresentar a mesma asserção no mesmo desafio: o desafio é de uso único e já foi
    // consumido, então vence antes de chegar ao contador.
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho,
            Some(&corpo_aparelho(&certa, &ap.aparelho_id)),
        )
        .await;
    assert_eq!(r.status, 410, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.desafio_expirado");

    // Desafio novo, assinado com o mesmo contador já usado: o contador não se repete.
    let (id2, hash2) = abrir_n3(&amb, &ap).await;
    let msg2 = montar_mensagem_nivel3_aparelho(&id2, &hash2);
    let caminho2 = format!("/api/v1/auth/nivel3/desafios/{id2}/confirmar");
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho2,
            Some(&corpo_aparelho(
                &at.assercao(&msg2, true, 1),
                &ap.aparelho_id,
            )),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "auth.atestacao_contador_repetido");
    assert_eq!(estado_desafio(&amb, &id2).await, "aberto");
    // Controle: o mesmo desafio com o contador seguinte confirma.
    let r = ap
        .pedir(
            &amb,
            "POST",
            &caminho2,
            Some(&corpo_aparelho(
                &at.assercao(&msg2, true, 2),
                &ap.aparelho_id,
            )),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(estado_desafio(&amb, &id2).await, "consumido");
}

// ------------------------------------------------------------------ M1-WIRE-1b-b1: tetos

async fn criar_pedido_operacao(amb: &Ambiente, cookie: &str) -> Resposta {
    tela(
        amb,
        "POST",
        "/api/v1/aparelhos/parear",
        cookie,
        Some(&json!({"escopo_sugerido": "operacao"})),
        None,
    )
    .await
}

/// `commit` com código curto de índice que não existe: `401` (tentativa inválida).
async fn commit_com_codigo_inexistente(amb: &Ambiente) -> Resposta {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear/resgatar",
        &[],
        Some(&json!({
            "fase": "commit",
            "codigo_curto": "ZZZZ123456",
            "compromisso": "a".repeat(64),
        })),
        None,
    )
    .await
}

/// Pedido com DPoP bem formado e `access_token` que não existe: `401`.
async fn sair_com_token_inexistente(amb: &Ambiente, chave: &Chave) -> Resposta {
    let caminho = "/api/v1/aparelhos/sair";
    let token = "token-de-aparelho-que-nao-existe-000000000000";
    pedir(
        amb.porta,
        "POST",
        caminho,
        &[
            ("Authorization", format!("DPoP {token}")),
            ("DPoP", chave.dpop("POST", &url(caminho), Some(token))),
            ("X-Nucleo-Acao", "1".to_owned()),
        ],
        None,
        None,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pendentes_de_pareamento_tem_teto_por_pessoa_com_retry_after() {
    let amb = subir().await;
    let cookie = sessao_web(&amb, "adm").await;
    for i in 0..4 {
        let r = criar_pedido_operacao(&amb, &cookie).await;
        assert_eq!(r.status, 201, "pedido {i}: {}", r.texto());
    }
    let r = criar_pedido_operacao(&amb, &cookie).await;
    assert_eq!(r.status, 429, "{}", r.texto());
    assert_eq!(r.codigo(), "pareamento_pendentes_demais");
    assert_eq!(r.json()["erro"]["detalhes"]["teto"], "pessoa");
    assert!(r.cabeca.contains("retry-after:"), "{}", r.cabeca);
    // Outra pessoa (mesmo IP, abaixo do teto da origem) segue livre.
    let cookie_bob = sessao_web(&amb, "bob").await;
    let r = tela(
        &amb,
        "POST",
        "/api/v1/aparelhos/parear",
        &cookie_bob,
        Some(&json!({"escopo_sugerido": "operacao"})),
        None,
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resgatar_tem_teto_de_tentativas_invalidas_por_ip() {
    let amb = subir().await;
    for i in 0..30 {
        let r = commit_com_codigo_inexistente(&amb).await;
        assert_eq!(r.status, 401, "tentativa {i}: {}", r.texto());
    }
    let r = commit_com_codigo_inexistente(&amb).await;
    assert_eq!(r.status, 429, "{}", r.texto());
    assert!(r.cabeca.contains("retry-after:"), "{}", r.cabeca);
    assert!(
        r.json()["erro"]["mensagem"]
            .as_str()
            .unwrap_or_default()
            .contains("inválidas demais"),
        "{}",
        r.texto()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn autenticacao_dpop_tem_teto_de_falhas_por_ip() {
    let amb = subir().await;
    let chave = Chave::nova(0x33);
    for i in 0..60 {
        let r = sair_com_token_inexistente(&amb, &chave).await;
        assert_eq!(r.status, 401, "tentativa {i}: {}", r.texto());
    }
    let r = sair_com_token_inexistente(&amb, &chave).await;
    assert_eq!(r.status, 429, "{}", r.texto());
    assert!(
        r.json()["erro"]["mensagem"]
            .as_str()
            .unwrap_or_default()
            .contains("aparelho demais"),
        "{}",
        r.texto()
    );
}

/// Revisão da 1b-b1: com o mapa cheio de chaves no teto, o endereço que nunca falhou é
/// recusado (memória limitada, falha fechada) com espera curta fixa, não a da janela; vencidos e
/// reservas devolvidas são podados antes de recusar.
#[test]
fn contador_de_falhas_cheio_recusa_com_espera_curta_e_poda_antes() {
    use servico::m1_aparelhos::{ContadorFalhasIp, ESPERA_MAPA_CHEIO_S};
    let c = ContadorFalhasIp::com_capacidade(2, 900, 2);
    let t = 1_000;
    for chave in ["198.51.100.1/32", "198.51.100.2/32"] {
        for _ in 0..2 {
            c.reservar(chave, t).unwrap();
        }
        // A chave no teto espera a janela dela.
        assert_eq!(c.reservar(chave, t), Err(900));
    }
    // Mapa cheio de chaves no teto: o inocente recebe a espera curta.
    assert_eq!(
        c.reservar("203.0.113.9/32", t + 1),
        Err(ESPERA_MAPA_CHEIO_S)
    );
    const { assert!(ESPERA_MAPA_CHEIO_S <= 10) };
    // Vencida a janela dos atacantes, a poda abre vaga.
    assert_eq!(c.reservar("203.0.113.9/32", t + 900), Ok(()));

    // Reserva devolvida (chave zerada) também sai antes de recusar.
    let c = ContadorFalhasIp::com_capacidade(2, 900, 2);
    c.reservar("198.51.100.1/32", t).unwrap();
    c.reservar("198.51.100.1/32", t).unwrap();
    c.reservar("198.51.100.3/32", t).unwrap();
    c.devolver("198.51.100.3/32");
    assert_eq!(c.reservar("203.0.113.9/32", t + 1), Ok(()));
    // E a chave no teto nunca é a que sai.
    assert_eq!(c.reservar("198.51.100.1/32", t + 2), Err(898));
}

/// N3 do parecer R1 da atestação: `nivel3_por_aparelho = true` sem a política Android não sobe
/// (o método seria anunciado sem nenhum aparelho conseguir atestar); com a política, sobe.
#[test]
fn metodo_aparelho_ligado_sem_politica_android_e_recusado_na_subida() {
    use servico::c3_pessoas::{ConfigAtestacaoAndroid, ConfigC3Pessoas};
    let mut c = ConfigC3Pessoas::default();
    assert!(c.conferir().is_ok(), "padrão: desligado e vazio");
    c.nivel3_por_aparelho = true;
    let e = c.conferir().unwrap_err();
    assert!(e.contains("atestacao_android"), "{e}");
    c.atestacao_android = ConfigAtestacaoAndroid {
        pacotes: vec!["com.orquestrador.mobile".to_owned()],
        ..ConfigAtestacaoAndroid::default()
    };
    assert!(c.conferir().is_err(), "só o pacote não basta");
    c.atestacao_android.digests_assinatura_sha256 = vec!["ab".repeat(32)];
    assert!(c.conferir().is_ok());
}
