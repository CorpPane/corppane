//! M1-WIRE-2a: push direto, detalhe do aviso por `avisos:ler`, leituras e delta, com o servidor
//! real (`Srv` + `NucleoDominio`, banco de testes `i2_comum`) e transporte de push por dublê
//! (nada sai para a rede: `EstadoPush::trocar_enviador_para_teste`).
//!
//! Escrito sem rodar (regra). Os ajudantes de HTTP cru e de pareamento são os de
//! `m1_wire_1ba.rs` (copiados: cada arquivo de `tests/` é um crate).
//!
//! Cobertura:
//! - `vapid`: `ligado: false` sem chave; com o dublê, a chave pública dele.
//! - `inscricoes`: sessão de navegador inscreve `web_push` (`201`, sem eco do destino), recusa
//!   `apns`; token de pessoa sem aparelho nem sessão é `403 push.origem_obrigatoria`; `DELETE`
//!   alheio é o mesmo `404` do inexistente; o dono remove.
//! - `preferencias`: padrão, `PUT` e `fuso_iana` fora da lista (`400`).
//! - despacho: aviso emitido → outbox → `eventos_consumo` → envelope estritamente `{ref, cat, n}`
//!   com o `ref_push` do C6; `410` do provedor desativa a inscrição.
//! - `avisos:ler`: lê o detalhe do aviso; em outra rota é `403 escopo_proibido`; com o aparelho
//!   revogado é `401 aparelho_revogado` já no pedido seguinte.
//! - `leituras` de `sessao`: cursor `g1:<n>` monotônico, `409` adiantado, `400` sem versão.
//! - `delta`: cursor ausente ou sem versão → `ressincronizar` com `seq_atual`; desde o
//!   `seq_atual`, o `aviso.criado` novo; `limite` fora da faixa é `400`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use i2_comum::{Ambiente, ORIGEM_PORTAL, TOK_ANA, TOK_BOB, subir, subir_com};
use nucleo_clientes_nativos::pareamento::{
    CredencialPareamento, ParametrosSasPareamento, calcular_compromisso_hex,
    calcular_hash_credencial_pareamento, derivar_sas_4_digitos, montar_mensagem_prova_posse,
};
use nucleo_clientes_nativos::push::{
    CanalPush, EnvelopePushProvedor, EnviadorPush, ResultadoEnvioPush,
};
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, ErroClienteNativo, PlataformaCliente, b64url_codificar,
    calcular_sha256_b64url,
};
use serde_json::{Value, json};
use servico::util;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// `Host` dos pedidos: o domínio do portal, que é origem permitida (o `htu` do DPoP sai dele).
const HOST_PORTAL: &str = "portal.exemplo.invalid";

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
    avisos_token: String,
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
        PlataformaCliente::DesktopLinux,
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
            "plataforma": "desktop_linux",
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
        avisos_token: t["avisos_token"].as_str().unwrap().to_owned(),
    }
}

// ------------------------------------------------------------------ dublê de transporte

/// Guarda cada envio (canal, destino, JSON do envelope) e responde o que mandarem.
struct Duble {
    envios: Mutex<Vec<(CanalPush, String, String)>>,
    resposta: Mutex<ResultadoEnvioPush>,
}

impl Duble {
    fn novo() -> Arc<Self> {
        Arc::new(Self {
            envios: Mutex::new(Vec::new()),
            resposta: Mutex::new(ResultadoEnvioPush::Enviado { codigo_http: 201 }),
        })
    }
    fn envios(&self) -> Vec<(CanalPush, String, String)> {
        self.envios.lock().unwrap().clone()
    }
}

impl EnviadorPush for Duble {
    fn enviar(
        &self,
        canal: CanalPush,
        destino: &str,
        envelope: &EnvelopePushProvedor,
        _collapse_id: Option<&str>,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        let json = envelope.serializar_json_verificado()?;
        self.envios
            .lock()
            .unwrap()
            .push((canal, destino.to_owned(), json));
        Ok(self.resposta.lock().unwrap().clone())
    }
}

fn ligar_duble(amb: &Ambiente) -> Arc<Duble> {
    let d = Duble::novo();
    amb.srv
        .clientes_nativos
        .push
        .trocar_enviador_para_teste(d.clone(), Some("BVapidPublicaDeTeste".to_owned()));
    d
}

// ------------------------------------------------------------------ ajudantes

/// Ponto gerador da P-256 (não comprimido): `p256dh` válido sem gerar chave.
const P256_G: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

fn inscricao_web(n: u8) -> Value {
    let p: Vec<u8> = (0..P256_G.len() / 2)
        .map(|i| u8::from_str_radix(&P256_G[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    json!({
        "endpoint": format!("https://push.exemplo.invalid/inscricao/{n}"),
        "keys": {"p256dh": b64url_codificar(&p), "auth": b64url_codificar(&[n; 16])},
    })
}

/// Pedido com token de pessoa (`Authorization: Bearer`), com `X-Nucleo-Acao` fora de `GET`.
async fn com_token(
    amb: &Ambiente,
    tok: &str,
    metodo: &str,
    caminho: &str,
    corpo: Option<&Value>,
) -> Resposta {
    let mut cab = vec![("Authorization", format!("Bearer {tok}"))];
    if metodo != "GET" {
        cab.push(("X-Nucleo-Acao", "1".to_owned()));
    }
    let idem = if metodo == "GET" { None } else { chave_idem() };
    pedir(amb.porta, metodo, caminho, &cab, corpo, idem).await
}

/// Emite um aviso para a própria pessoa do token e devolve `(aviso_id, ref_push)`.
async fn emitir_aviso(amb: &Ambiente, tok: &str, pessoa: &str, titulo: &str) -> (String, String) {
    let r = com_token(
        amb,
        tok,
        "POST",
        "/api/v1/avisos/emitir",
        Some(&json!({"titulo": titulo, "categoria": "duvida"})),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let id = r.json()["aviso_id"].as_str().unwrap().to_owned();
    let ref_push: String = sqlx::query_scalar(
        "SELECT ref_push FROM avisos_central WHERE id = ?1 AND destinatario = ?2",
    )
    .bind(&id)
    .bind(pessoa)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    (id, ref_push)
}

/// Copia o outbox para `eventos_consumo` e roda uma passada do despacho.
async fn drenar_e_despachar(amb: &Ambiente) -> usize {
    amb.nucleo
        .c4
        .drenar_eventos_outbox(util::agora_unix())
        .await
        .map_err(|e| e.codigo)
        .unwrap();
    servico::m1_push::despachar_pendentes(&amb.srv)
        .await
        .unwrap()
}

async fn seq_atual(amb: &Ambiente, tok: &str) -> String {
    let r = com_token(amb, tok, "GET", "/api/v1/sincronizar/delta", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    r.json()["seq_atual"].as_str().unwrap().to_owned()
}

async fn parear_operacao(amb: &Ambiente, cookie: &str, semente: u8) -> Aparelho {
    let p = iniciar_pareamento(amb, cookie, "operacao", semente).await;
    let r = confirmar(amb, cookie, &p, &p.sas, "operacao", None, chave_idem()).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    retirar(amb, p).await
}

// ------------------------------------------------------------------ testes

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vapid_desligado_sem_chave_e_ligado_com_transporte() {
    let amb = subir().await;
    let r = com_token(&amb, TOK_ANA, "GET", "/api/v1/push/vapid", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["ligado"], false);
    assert!(r.json()["chave_publica"].is_null());
    assert!(r.cabeca.contains("cache-control: no-store"));

    ligar_duble(&amb);
    let r = com_token(&amb, TOK_ANA, "GET", "/api/v1/push/vapid", None).await;
    assert_eq!(r.json()["ligado"], true);
    assert_eq!(r.json()["chave_publica"], "BVapidPublicaDeTeste");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inscricao_web_por_sessao_e_remocao_so_pelo_dono() {
    let amb = subir().await;
    let cookie = sessao_web(&amb, "ana").await;

    // Token de pessoa sem aparelho nem sessão: não há a que vincular.
    let r = com_token(
        &amb,
        TOK_ANA,
        "POST",
        "/api/v1/push/inscricoes",
        Some(&json!({"canal": "web_push", "destino": inscricao_web(1)})),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "push.origem_obrigatoria");

    // Sessão de navegador só inscreve `web_push`.
    let r = tela(
        &amb,
        "POST",
        "/api/v1/push/inscricoes",
        &cookie,
        Some(&json!({"canal": "apns", "destino": "ab".repeat(32)})),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.texto());
    assert_eq!(r.codigo(), "push.canal_invalido");

    // Endpoint sem https: recusado pela crate antes do banco.
    let mut ruim = inscricao_web(2);
    ruim["endpoint"] = json!("http://push.exemplo.invalid/x");
    let r = tela(
        &amb,
        "POST",
        "/api/v1/push/inscricoes",
        &cookie,
        Some(&json!({"canal": "web_push", "destino": ruim})),
        chave_idem(),
    )
    .await;
    assert!(r.status == 400 || r.status == 403, "{}", r.texto());

    let idem = chave_idem();
    let corpo = json!({"canal": "web_push", "destino": inscricao_web(3)});
    let r = tela(
        &amb,
        "POST",
        "/api/v1/push/inscricoes",
        &cookie,
        Some(&corpo),
        idem.clone(),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    assert!(!r.texto().contains("push.exemplo.invalid"), "destino ecoou");
    let id = r.json()["inscricao_id"].as_str().unwrap().to_owned();
    // Mesma chave e corpo: a mesma resposta, uma inscrição só.
    let r = tela(
        &amb,
        "POST",
        "/api/v1/push/inscricoes",
        &cookie,
        Some(&corpo),
        idem,
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    assert_eq!(r.json()["inscricao_id"], id.as_str());
    let enc: String = sqlx::query_scalar("SELECT destino_enc FROM push_inscricoes WHERE id = ?1")
        .bind(&id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert!(
        !enc.contains("push.exemplo.invalid"),
        "destino em claro no banco"
    );

    // Alheia e inexistente: o mesmo 404.
    let caminho = format!("/api/v1/push/inscricoes/{id}");
    let alheia = com_token(&amb, TOK_BOB, "DELETE", &caminho, None).await;
    let nada = com_token(
        &amb,
        TOK_BOB,
        "DELETE",
        "/api/v1/push/inscricoes/pi_00000000000000000000000000000000",
        None,
    )
    .await;
    assert_eq!(alheia.status, 404, "{}", alheia.texto());
    assert_eq!(alheia.status, nada.status);
    assert_eq!(alheia.json(), nada.json());

    let r = tela(&amb, "DELETE", &caminho, &cookie, None, chave_idem()).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["removida"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preferencias_padrao_troca_e_fuso_fora_da_lista() {
    let amb = subir().await;
    let r = com_token(&amb, TOK_ANA, "GET", "/api/v1/push/preferencias", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["duvida"], true);
    assert_eq!(r.json()["fuso_iana"], "UTC");

    let novo = json!({
        "duvida": true, "permissao": false, "aviso": true, "entrega": true,
        "silencio_inicio_min": 1320, "silencio_fim_min": 420, "fuso_iana": "America/Sao_Paulo",
    });
    let r = com_token(
        &amb,
        TOK_ANA,
        "PUT",
        "/api/v1/push/preferencias",
        Some(&novo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = com_token(&amb, TOK_ANA, "GET", "/api/v1/push/preferencias", None).await;
    assert_eq!(r.json()["permissao"], false);
    assert_eq!(r.json()["silencio_inicio_min"], 1320);
    assert_eq!(r.json()["fuso_iana"], "America/Sao_Paulo");

    let mut ruim = novo.clone();
    ruim["fuso_iana"] = json!("Marte/Olympus");
    let r = com_token(
        &amb,
        TOK_ANA,
        "PUT",
        "/api/v1/push/preferencias",
        Some(&ruim),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.texto());
    let mut extra = novo;
    extra["titulo"] = json!("x");
    let r = com_token(
        &amb,
        TOK_ANA,
        "PUT",
        "/api/v1/push/preferencias",
        Some(&extra),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aviso_vira_push_neutro_pelo_outbox_e_410_desativa_inscricao() {
    let amb = subir().await;
    let duble = ligar_duble(&amb);
    let cookie = sessao_web(&amb, "ana").await;
    let r = tela(
        &amb,
        "POST",
        "/api/v1/push/inscricoes",
        &cookie,
        Some(&json!({"canal": "web_push", "destino": inscricao_web(7)})),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let inscricao = r.json()["inscricao_id"].as_str().unwrap().to_owned();

    let (_id, ref_push) =
        emitir_aviso(&amb, TOK_ANA, "ana", "Pergunta sobre o contrato do Fulano").await;
    let n = drenar_e_despachar(&amb).await;
    assert!(n >= 1, "nenhum despacho");
    let envios = duble.envios();
    assert_eq!(envios.len(), 1, "{envios:?}");
    let (canal, _destino, envelope) = &envios[0];
    assert_eq!(*canal, CanalPush::WebPush);
    let v: Value = serde_json::from_str(envelope).unwrap();
    let chaves: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(
        chaves.len(),
        3,
        "envelope fora de {{ref, cat, n}}: {envelope}"
    );
    assert_eq!(v["ref"], ref_push.as_str());
    assert_eq!(v["cat"], "duvida");
    assert_eq!(v["n"], 1);
    assert!(!envelope.contains("Fulano"), "texto do aviso no push");

    // Mesma passada de novo: nada repetido (cursor e deduplicação).
    drenar_e_despachar(&amb).await;
    assert_eq!(duble.envios().len(), 1);

    // Provedor diz que a inscrição morreu: a crate desativa.
    *duble.resposta.lock().unwrap() = ResultadoEnvioPush::InscricaoInvalida410 {
        codigo_http: 410,
        motivo: "Gone".to_owned(),
    };
    emitir_aviso(&amb, TOK_ANA, "ana", "Outra").await;
    drenar_e_despachar(&amb).await;
    let ativas: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM push_inscricoes WHERE id = ?1 AND ativa = 1")
            .bind(&inscricao)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(ativas, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_avisos_ler_so_no_detalhe_e_cai_com_a_revogacao() {
    let amb = subir().await;
    let cookie = sessao_web(&amb, "adm").await;
    let ap = parear_operacao(&amb, &cookie, 0x41).await;
    let (_id, ref_push) = emitir_aviso(&amb, i2_comum::TOK_ADM, "adm", "Detalhe").await;
    let caminho = format!("/api/v1/avisos/{ref_push}");
    let avisos = [("Authorization", format!("Avisos {}", ap.avisos_token))];

    let r = pedir(amb.porta, "GET", &caminho, &avisos, None, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["ref"], ref_push.as_str());
    assert!(r.cabeca.contains("cache-control: no-store"));

    // Fora de `GET /api/v1/avisos/{ref}`: `403 escopo_proibido` na trava do servidor, antes do
    // banco, inclusive leitura comum e a chave VAPID.
    for (m, c) in [
        ("GET", "/api/v1/push/preferencias"),
        ("GET", "/api/v1/push/vapid"),
        ("GET", "/api/v1/sincronizar/delta"),
        ("GET", "/api/v1/por-ti/avisos"),
        ("GET", "/api/v1/avisos/nao-e-ref"),
    ] {
        let r = pedir(amb.porta, m, c, &avisos, None, None).await;
        assert_eq!(r.status, 403, "{c}: {}", r.texto());
        assert_eq!(r.codigo(), "escopo_proibido", "{c}");
    }
    // Token inválido fora da rota: o mesmo 403 (a rota é conferida antes do token).
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/push/vapid",
        &[("Authorization", "Avisos nao-e-token".to_owned())],
        None,
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/leituras",
        &[avisos[0].clone(), ("X-Nucleo-Acao", "1".to_owned())],
        Some(&json!({"recurso_tipo": "aviso", "recurso_id": "x"})),
        chave_idem(),
    )
    .await;
    // 403 (a trava do token ou, antes dela, a da origem da mutação: nunca chega ao C6).
    assert_eq!(r.status, 403, "{}", r.texto());

    // Revogado pela tela: o pedido seguinte já cai.
    let r = tela(
        &amb,
        "POST",
        &format!("/api/v1/aparelhos/{}/revogar", ap.aparelho_id),
        &cookie,
        Some(&json!({})),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = pedir(amb.porta, "GET", &caminho, &avisos, None, None).await;
    assert_eq!(r.status, 401, "{}", r.texto());
    assert_eq!(r.codigo(), "aparelho_revogado");
    let _ = ap
        .pedir(&amb, "GET", "/api/v1/push/preferencias", None)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leitura_de_sessao_e_monotonica_e_confere_o_cursor() {
    let amb = subir().await;
    emitir_aviso(&amb, TOK_ANA, "ana", "um evento qualquer").await;
    amb.nucleo
        .c4
        .drenar_eventos_outbox(util::agora_unix())
        .await
        .map_err(|e| e.codigo)
        .unwrap();
    let s = seq_atual(&amb, TOK_ANA).await;
    let n: u64 = s.trim_start_matches("g1:").parse().unwrap();
    assert!(n >= 1);

    let ler = |lido: Value| json!({"recurso_tipo": "sessao", "recurso_id": "s_teste_1", "lido_ate": lido});
    let r = com_token(
        &amb,
        TOK_ANA,
        "POST",
        "/api/v1/leituras",
        Some(&ler(json!(s))),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["lido_ate"], s.as_str());

    // Para trás não volta.
    let r = com_token(
        &amb,
        TOK_ANA,
        "POST",
        "/api/v1/leituras",
        Some(&ler(json!("g1:0"))),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["lido_ate"], s.as_str());

    let adiante = format!("g1:{}", n + 1_000_000);
    let r = com_token(
        &amb,
        TOK_ANA,
        "POST",
        "/api/v1/leituras",
        Some(&ler(json!(adiante))),
    )
    .await;
    assert_eq!(r.status, 409, "{}", r.texto());
    assert_eq!(r.codigo(), "leitura.cursor_adiantado");

    for ruim in [json!("5"), Value::Null, json!(5)] {
        let r = com_token(&amb, TOK_ANA, "POST", "/api/v1/leituras", Some(&ler(ruim))).await;
        assert_eq!(r.status, 400, "{}", r.texto());
    }
    // A leitura é da própria pessoa: a do Bob não mudou.
    let bob: Option<i64> = sqlx::query_scalar(
        "SELECT lido_ate_seq FROM estados_leitura WHERE pessoa = 'bob' AND recurso_id = 's_teste_1'",
    )
    .fetch_optional(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert!(bob.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delta_ressincroniza_sem_cursor_e_entrega_o_que_veio_depois() {
    let amb = subir().await;
    let r = com_token(&amb, TOK_ANA, "GET", "/api/v1/sincronizar/delta", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let j = r.json();
    assert_eq!(j["modo"], "ressincronizar");
    assert_eq!(j["motivo"], "cursor_invalido_ou_ausente");
    let s0 = j["seq_atual"].as_str().unwrap().to_owned();
    assert!(s0.starts_with("g1:"));
    assert!(j["contagens_por_ti"].is_object());

    // Cursor sem versão (o `evento_id` de antes do N2c-0) nunca é lido como `seq`.
    let r = com_token(
        &amb,
        TOK_ANA,
        "GET",
        "/api/v1/sincronizar/delta?desde_seq=12",
        None,
    )
    .await;
    assert_eq!(r.json()["modo"], "ressincronizar");

    for q in ["limite=0", "limite=1001", "limite=x"] {
        let r = com_token(
            &amb,
            TOK_ANA,
            "GET",
            &format!("/api/v1/sincronizar/delta?{q}"),
            None,
        )
        .await;
        assert_eq!(r.status, 400, "{q}: {}", r.texto());
    }

    emitir_aviso(&amb, TOK_ANA, "ana", "novo").await;
    emitir_aviso(&amb, TOK_BOB, "bob", "do bob").await;
    amb.nucleo
        .c4
        .drenar_eventos_outbox(util::agora_unix())
        .await
        .map_err(|e| e.codigo)
        .unwrap();
    let r = com_token(
        &amb,
        TOK_ANA,
        "GET",
        &format!("/api/v1/sincronizar/delta?desde_seq={s0}&limite=1000"),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let j = r.json();
    assert_eq!(j["modo"], "delta", "{j}");
    let nomes: Vec<&str> = j["eventos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["nome"].as_str().unwrap())
        .collect();
    assert!(nomes.contains(&"aviso.criado"), "{nomes:?}");
    assert!(
        !j.to_string().contains("do bob"),
        "evento de outra pessoa no delta"
    );
    assert_ne!(j["seq_atual"], s0.as_str());
    assert_eq!(j["contagens_por_ti"]["nao_lidos_total"], 1);
}

// ------------------------------------------------------------------

/// Leitura é push silencioso: vai para o aparelho nativo e nunca para o Web Push (a inscrição
/// web é `userVisibleOnly` e o service worker não mostra nada para leitura).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leitura_nao_vai_para_web_push_so_para_o_nativo() {
    let amb = subir().await;
    let duble = ligar_duble(&amb);
    let cookie = sessao_web(&amb, "adm").await;
    let ap = parear_operacao(&amb, &cookie, 0x52).await;

    let r = tela(
        &amb,
        "POST",
        "/api/v1/push/inscricoes",
        &cookie,
        Some(&json!({"canal": "web_push", "destino": inscricao_web(9)})),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let r = ap
        .pedir(
            &amb,
            "POST",
            "/api/v1/push/inscricoes",
            Some(&json!({"canal": "apns", "destino": "ab".repeat(32)})),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.texto());

    emitir_aviso(&amb, i2_comum::TOK_ADM, "adm", "um evento qualquer").await;
    amb.nucleo
        .c4
        .drenar_eventos_outbox(util::agora_unix())
        .await
        .map_err(|e| e.codigo)
        .unwrap();
    let s = seq_atual(&amb, i2_comum::TOK_ADM).await;

    // Marca pela tela (sessão de navegador): nada a excluir por aparelho.
    let r = tela(
        &amb,
        "POST",
        "/api/v1/leituras",
        &cookie,
        Some(&json!({"recurso_tipo": "sessao", "recurso_id": "s_leitura_web", "lido_ate": s})),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    let leituras: Vec<_> = duble
        .envios()
        .into_iter()
        .filter(|(_, _, env)| env.contains("\"cat\":\"leitura\""))
        .collect();
    assert!(!leituras.is_empty(), "leitura não chegou ao nativo");
    assert!(
        leituras.iter().all(|(c, _, _)| *c == CanalPush::Apns),
        "leitura saiu para outro canal: {leituras:?}"
    );
}

/// Sair do navegador apaga as inscrições de push daquela sessão na mesma transação: o aviso
/// seguinte não chega a ele.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sair_apaga_a_inscricao_web_e_o_aviso_nao_chega() {
    let amb = subir().await;
    let duble = ligar_duble(&amb);
    let cookie = sessao_web(&amb, "ana").await;
    let r = tela(
        &amb,
        "POST",
        "/api/v1/push/inscricoes",
        &cookie,
        Some(&json!({"canal": "web_push", "destino": inscricao_web(11)})),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let inscricao = r.json()["inscricao_id"].as_str().unwrap().to_owned();

    let r = tela(
        &amb,
        "POST",
        "/api/v1/sessao-web/sair",
        &cookie,
        Some(&json!({})),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let restantes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM push_inscricoes WHERE id = ?1")
        .bind(&inscricao)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(restantes, 0, "inscrição ficou depois do Sair");

    emitir_aviso(&amb, TOK_ANA, "ana", "Depois de sair").await;
    drenar_e_despachar(&amb).await;
    assert!(duble.envios().is_empty(), "push chegou depois do Sair");
}

/// Teto de 64 inscrições ativas por pessoa: a 65ª entra e a mais antiga sai na
/// mesma transação; a nova nunca é recusada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teto_de_inscricoes_descarta_a_mais_antiga() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let mut ids = Vec::new();
    for i in 0..64i64 {
        let cookie = sessao_web(&amb, "ana").await;
        let id_sessao = cookie.trim_start_matches("motor_web=");
        let id = format!("insc_teto_{i:04}_0123456789");
        sqlx::query(
            "INSERT INTO push_inscricoes \
             (id, pessoa, sessao_web_hash, canal, destino_enc, ativa, criado_em, atualizado_em) \
             VALUES (?1, 'ana', ?2, 'web_push', 'x', 1, ?3, ?3)",
        )
        .bind(&id)
        .bind(util::sha256_hex(id_sessao.as_bytes()))
        .bind(agora - 1000 + i)
        .execute(pool)
        .await
        .unwrap();
        ids.push(id);
    }

    let cookie = sessao_web(&amb, "ana").await;
    let r = tela(
        &amb,
        "POST",
        "/api/v1/push/inscricoes",
        &cookie,
        Some(&json!({"canal": "web_push", "destino": inscricao_web(13)})),
        chave_idem(),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let nova = r.json()["inscricao_id"].as_str().unwrap().to_owned();

    let ativas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM push_inscricoes WHERE pessoa = 'ana' AND ativa = 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(ativas, 64);
    let existe = |id: String| async move {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM push_inscricoes WHERE id = ?1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    };
    assert_eq!(existe(ids[0].clone()).await, 0, "a mais antiga ficou");
    assert_eq!(existe(ids[1].clone()).await, 1);
    assert_eq!(existe(nova).await, 1, "a nova foi recusada");
}

/// Leo: a rajada de leituras da tela (o Por ti marca de uma vez dezenas de dúvidas,
/// entregas e permissões) vai num balde próprio e não gasta as escritas da pessoa; o teto geral
/// continua valendo para as escritas, com a espera no `Retry-After`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leituras_tem_balde_proprio_e_nao_gastam_as_escritas_5834() {
    let amb = subir_com(|c| c.limites.escritas_por_minuto = 2).await;
    let ruim = json!({"recurso_tipo": "sessao", "recurso_id": "s_teste_1", "lido_ate": "5"});
    for i in 0..12 {
        let r = com_token(&amb, TOK_ANA, "POST", "/api/v1/leituras", Some(&ruim)).await;
        assert_eq!(r.status, 400, "leitura {i}: {}", r.texto());
    }
    let area = json!({});
    for i in 0..2 {
        let r = com_token(&amb, TOK_ANA, "POST", "/api/v1/areas", Some(&area)).await;
        assert_ne!(r.status, 429, "escrita {i}: {}", r.texto());
    }
    let r = com_token(&amb, TOK_ANA, "POST", "/api/v1/areas", Some(&area)).await;
    assert_eq!(r.status, 429, "{}", r.texto());
    assert_eq!(r.codigo(), "acesso.taxa_excedida");
    assert!(
        r.cabeca.to_ascii_lowercase().contains("retry-after:"),
        "{}",
        r.cabeca
    );
    // A leitura segue passando com o balde geral cheio.
    let r = com_token(&amb, TOK_ANA, "POST", "/api/v1/leituras", Some(&ruim)).await;
    assert_eq!(r.status, 400, "{}", r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_avisos_leitura_gravacao_cas_e_teste_aparelho() {
    let amb = subir().await;

    let r = com_token(&amb, TOK_ANA, "GET", "/api/v1/config/avisos", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["ok"], true);
    assert_eq!(r.json()["etag"], "av1");

    let salvar = json!({
        "navegador": true,
        "resumo_email": "diario",
        "gatilhos": {
            "permissao": { "push": true, "email": true },
            "duvida": { "push": false, "email": true }
        },
        "silencio": { "ligado": true, "inicio": "22:30", "fim": "06:45", "excecoes_criticas": true },
        "som": { "ligado": true, "timbre": "gota" },
        "etag_base": "av1"
    });
    let r = com_token(&amb, TOK_ANA, "PUT", "/api/v1/config/avisos", Some(&salvar)).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["etag"], "av2");
    assert_eq!(r.json()["resumo_email"], "diario");
    assert_eq!(r.json()["som"]["timbre"], "gota");

    let r = com_token(&amb, TOK_ANA, "GET", "/api/v1/config/avisos", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["navegador"], true);
    assert_eq!(r.json()["silencio"]["inicio"], "22:30");

    // Etag desatualizado retorna 409.
    let r = com_token(&amb, TOK_ANA, "PUT", "/api/v1/config/avisos", Some(&salvar)).await;
    assert_eq!(r.status, 409, "{}", r.texto());

    // Push preferencias sincronizadas com silêncio/gatilhos.
    let rp = com_token(&amb, TOK_ANA, "GET", "/api/v1/push/preferencias", None).await;
    assert_eq!(rp.json()["duvida"], false);
    assert_eq!(rp.json()["permissao"], true);
    assert_eq!(rp.json()["silencio_inicio_min"], 22 * 60 + 30);

    // Teste de aparelho inexistente → 404; cadastrado para a pessoa → 200.
    let r_miss = com_token(
        &amb,
        TOK_ANA,
        "POST",
        "/api/v1/config/avisos/aparelhos",
        Some(&json!({"acao": "teste", "aparelho_id": "inexistente"})),
    )
    .await;
    assert_eq!(r_miss.status, 404, "{}", r_miss.texto());

    let cookie = sessao_web(&amb, "ana").await;
    let ap = parear_operacao(&amb, &cookie, 0x61).await;
    let r_ok = com_token(
        &amb,
        TOK_ANA,
        "POST",
        "/api/v1/config/avisos/aparelhos",
        Some(&json!({"acao": "teste", "aparelho_id": ap.aparelho_id})),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", r_ok.texto());
    assert_eq!(r_ok.json()["enviado"], true);
}
