#![forbid(unsafe_code)]

//! Suíte de integração dos transportes reais Push `R$ 0` (APNs HTTP/2, FCM HTTP v1 OAuth2,
//! Web Push VAPID + RFC 8291 `aes128gcm` + SSRF), WebAuthn Passkey (`uv: required` + `Cofre v2:` +
//! `nivel3` + pareamento `admin`) e regressões das micro-observações R2 (`M1-CRATE`).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nucleo_clientes_nativos::delta_e_a4::{
    ModoDelta, MotivoRessincronizar, PedidoSincronizarDelta, sincronizar_delta,
};
use nucleo_clientes_nativos::migracoes_sql::{
    abrir_eventos_clientes_nativos, abrir_nucleo_clientes_nativos,
};
use nucleo_clientes_nativos::nivel3::{
    FatorNivel3, ItemAcaoNivel3, MetodoMutacaoHttp, PedidoConfirmarDesafioNivel3,
    PedidoCriarDesafioNivel3, ProvaFatorNivel3, confirmar_desafio_nivel3, criar_desafio_nivel3,
};
use nucleo_clientes_nativos::pareamento::{
    ACAO_NIVEL3_PAREAR_ADMIN, AssinadorServidor, CredencialPareamento, ParametrosSasPareamento,
    PedidoCommitPareamento, PedidoConfirmacaoPareamento, PedidoRevealPareamento,
    VerificadorProvaPosse, calcular_compromisso_hex, calcular_hash_credencial_pareamento,
    confirmar_pareamento, criar_desafio_pareamento, derivar_sas_4_digitos, fase1_commit_pareamento,
    fase2_revelar_pareamento, montar_item_nivel3_pareamento_admin,
};
use nucleo_clientes_nativos::passkey_webauthn::{
    ConfigWebAuthn, FLAG_AT, FLAG_UP, FLAG_UV, ProvaPasskeyNivel3Envelope,
    RegistroChallengesWebAuthn, RespostaAutenticacaoPasskey, RespostaRegistroPasskey,
    VerificadorPasskeyNivel3, VinculoNivel3Passkey, codificar_attestation_object_none_cbor,
    codificar_cose_ed25519_cbor, codificar_cose_es256_cbor, concluir_autenticacao_passkey,
    concluir_autenticacao_passkey_atomica, concluir_registro_passkey,
    consumir_autenticacao_passkey, consumir_autenticacao_passkey_atomica,
    iniciar_autenticacao_passkey, iniciar_registro_passkey,
    validar_autenticacao_passkey_sem_consumir,
};
use nucleo_clientes_nativos::push::{
    CanalPush, CategoriaPush, EnvelopePushProvedor, EnviadorPush, PayloadPushNeutro,
    PedidoRegistrarAvisoPush, PedidoRegistrarInscricaoPush, PedidoRoteamentoPush, RefOpacaPush,
    ResultadoEnvioPush, derivar_collapse_id_opaco, enviar_push_neutro, registrar_aviso_push,
    registrar_foco_ativo, registrar_inscricao_push,
};
use nucleo_clientes_nativos::push_apns::{
    AmbienteApns, ClienteApns, ConfigApns, EndpointLoopbackTls, verificar_jwt_es256_apns,
};
use nucleo_clientes_nativos::push_fcm::{ClienteFcm, ConfigFcm, verificar_jwt_oauth2_rs256};
use nucleo_clientes_nativos::push_web::{
    ChavesInscricaoWebPush, ClienteWebPush, ConfigWebPush, InscricaoWebPush,
    cifrar_rfc8291_aes128gcm, decifrar_rfc8291_aes128gcm, gerar_chave_secreta_p256_aleatoria,
    validar_endpoint_web_push_producao, verificar_cabecalho_vapid,
};
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, PlataformaCliente, b64url_codificar,
};
use nucleo_fundacao::Cofre;
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::ecdsa::signature::Signer as P256Signer;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::EncodePrivateKey;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::pki_types::PrivateKeyDer;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

type Res = Result<(), Box<dyn std::error::Error>>;

const CHAVE_COFRE_TESTE: &str = "chave-mestra-teste-m1-crate-0123456789abcdef012345";
const AGORA_BASE: i64 = 1_760_100_000;

struct BancosTeste {
    _dir: tempfile::TempDir,
    nucleo: SqlitePool,
    eventos: SqlitePool,
}

async fn abrir_bancos_teste() -> Result<BancosTeste, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let arq_nucleo = dir.path().join("nucleo.db");
    let arq_eventos = dir.path().join("eventos.db");
    let bn = abrir_nucleo_clientes_nativos(arq_nucleo.to_str().ok_or("path nucleo")?, 4).await?;
    let be = abrir_eventos_clientes_nativos(arq_eventos.to_str().ok_or("path eventos")?, 4).await?;
    Ok(BancosTeste {
        _dir: dir,
        nucleo: bn.pool,
        eventos: be.pool,
    })
}

async fn inserir_conta_teste(pool: &SqlitePool, pessoa: &str, papel: &str) -> Res {
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
          totp_segredo_enc, totp_ativo, criado_em, atualizado_em) \
         VALUES (?, ?, ?, ?, 'completo', 'ativa', 'local', '$argon2id$v=19$m=65536,t=3,p=1$sal$hash', \
                 'v2:1:sal:iv:tag:segredo', 1, ?, ?)",
    )
    .bind(pessoa)
    .bind(format!("{pessoa}@exemplo.local"))
    .bind(pessoa)
    .bind(papel)
    .bind(AGORA_BASE)
    .bind(AGORA_BASE)
    .execute(pool)
    .await?;
    Ok(())
}

fn gerar_chave_p256_pem_teste()
-> Result<(P256SigningKey, Zeroizing<String>), Box<dyn std::error::Error>> {
    let sk = gerar_chave_secreta_p256_aleatoria()?;
    let pem = sk
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| format!("falha ao codificar PKCS#8 PEM: {e}"))?;
    let signing_key = P256SigningKey::from(&sk);
    Ok((signing_key, pem))
}

fn gerar_chave_rsa_pkcs8_pem_teste() -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let out = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "openssl genpkey falhou: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(Zeroizing::new(String::from_utf8(out.stdout)?))
}

fn criar_tls_servidor_loopback(
    sni: &str,
    alpn: Vec<Vec<u8>>,
) -> Result<(TlsAcceptor, Vec<u8>), Box<dyn std::error::Error>> {
    let CertifiedKey { cert, key_pair } = generate_simple_self_signed(vec![sni.to_owned()])?;
    let cert_der = cert.der().as_ref().to_vec();
    let key_der = PrivateKeyDer::try_from(key_pair.serialize_der())
        .map_err(|e| format!("chave privada DER inválida: {e}"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            key_der,
        )?;
    cfg.alpn_protocols = alpn;
    Ok((TlsAcceptor::from(Arc::new(cfg)), cert_der))
}

#[derive(Debug, Clone)]
struct RequisicaoCapturada {
    metodo: String,
    caminho: String,
    headers: Vec<(String, String)>,
    corpo: Vec<u8>,
}

impl RequisicaoCapturada {
    fn header(&self, nome: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(nome))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
struct RespostaProgramada {
    status: u16,
    headers: Vec<(String, String)>,
    corpo: Vec<u8>,
}

struct ServidorMockTls {
    endpoint: EndpointLoopbackTls,
    capturadas: Arc<Mutex<Vec<RequisicaoCapturada>>>,
    handle: tokio::task::JoinHandle<()>,
}

async fn subir_servidor_mock_tls(
    sni: &str,
    usar_h2: bool,
    respostas: Vec<RespostaProgramada>,
) -> Result<ServidorMockTls, Box<dyn std::error::Error>> {
    let alpn = if usar_h2 {
        vec![b"h2".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let (acceptor, cert_der) = criar_tls_servidor_loopback(sni, alpn)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;

    let capturadas = Arc::new(Mutex::new(Vec::new()));
    let fila = Arc::new(Mutex::new(VecDeque::from(respostas)));
    let capturadas_srv = Arc::clone(&capturadas);
    let fila_srv = Arc::clone(&fila);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor_conn = acceptor.clone();
            let capt_conn = Arc::clone(&capturadas_srv);
            let fila_conn = Arc::clone(&fila_srv);
            tokio::spawn(async move {
                let Ok(tls) = acceptor_conn.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let capt_req = Arc::clone(&capt_conn);
                    let fila_req = Arc::clone(&fila_conn);
                    async move {
                        let metodo = req.method().as_str().to_owned();
                        let caminho = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_owned())
                            .unwrap_or_else(|| "/".to_owned());
                        let headers: Vec<(String, String)> = req
                            .headers()
                            .iter()
                            .filter_map(|(k, v)| {
                                Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned()))
                            })
                            .collect();
                        let corpo = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes().to_vec())
                            .unwrap_or_default();

                        if let Ok(mut g) = capt_req.lock() {
                            g.push(RequisicaoCapturada {
                                metodo,
                                caminho,
                                headers,
                                corpo,
                            });
                        }

                        let prog = fila_req
                            .lock()
                            .ok()
                            .and_then(|mut f| f.pop_front())
                            .unwrap_or(RespostaProgramada {
                                status: 200,
                                headers: vec![],
                                corpo: Vec::new(),
                            });

                        let mut builder = Response::builder()
                            .status(StatusCode::from_u16(prog.status).unwrap_or(StatusCode::OK));
                        for (k, v) in prog.headers {
                            builder = builder.header(k, v);
                        }
                        let resp = builder
                            .body(Full::new(Bytes::from(prog.corpo)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });

                if usar_h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    Ok(ServidorMockTls {
        endpoint: EndpointLoopbackTls {
            endereco: addr,
            sni: sni.to_owned(),
            certificado_raiz_der: cert_der,
        },
        capturadas,
        handle,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t01_apns_http2_tls_real_jwt_es256_cache_410_e_429() -> Res {
    let (_sk, pem) = gerar_chave_p256_pem_teste()?;
    let ServidorMockTls {
        endpoint: ep,
        capturadas,
        handle: srv,
    } = subir_servidor_mock_tls(
        "apns.teste.local",
        true,
        vec![
            RespostaProgramada {
                status: 200,
                headers: vec![("apns-id".to_owned(), "uuid-1".to_owned())],
                corpo: Vec::new(),
            },
            RespostaProgramada {
                status: 410,
                headers: vec![],
                corpo: br#"{"reason":"Unregistered","timestamp":1760100001000}"#.to_vec(),
            },
            RespostaProgramada {
                status: 429,
                headers: vec![("retry-after".to_owned(), "90".to_owned())],
                corpo: br#"{"reason":"TooManyRequests"}"#.to_vec(),
            },
            RespostaProgramada {
                status: 400,
                headers: vec![],
                corpo: br#"{"reason":"BadDeviceToken"}"#.to_vec(),
            },
        ],
    )
    .await?;

    let cliente = ClienteApns::novo(ConfigApns {
        team_id: "TEAM123456".to_owned(),
        key_id: "KEY1234567".to_owned(),
        topico_bundle_id: "br.exemplo.nucleo".to_owned(),
        chave_p8_pem: pem,
        ambiente: AmbienteApns::Sandbox,
        timeout_ms: 5_000,
        expiracao_segundos_relativa: Some(300),
        endpoint_loopback_teste: Some(ep),
    })?;

    let token_dev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let collapse = derivar_collapse_id_opaco("leo", "conversa", "c-42");
    let payload_visivel = PayloadPushNeutro::novo(RefOpacaPush::gerar()?, CategoriaPush::Duvida, 3);
    let env_visivel = EnvelopePushProvedor::construir(CanalPush::Apns, &payload_visivel);

    let r1 = cliente
        .enviar_notificacao(token_dev, &env_visivel, Some(&collapse), AGORA_BASE)
        .await?;
    assert_eq!(r1, ResultadoEnvioPush::Enviado { codigo_http: 200 });

    // Envio silencioso dentro da janela de 50 min: reutiliza o mesmo JWT ES256 e envia background/5.
    let payload_sil = PayloadPushNeutro::novo(RefOpacaPush::gerar()?, CategoriaPush::Leitura, 0);
    let env_sil = EnvelopePushProvedor::construir(CanalPush::Apns, &payload_sil);
    let r2 = cliente
        .enviar_notificacao(token_dev, &env_sil, Some(&collapse), AGORA_BASE + 120)
        .await?;
    assert_eq!(
        r2,
        ResultadoEnvioPush::InscricaoInvalida410 {
            codigo_http: 410,
            motivo: "Unregistered".to_owned(),
        }
    );

    // Após 3001 s (> 50 min), renova automaticamente o JWT ES256.
    let r3 = cliente
        .enviar_notificacao(token_dev, &env_visivel, None, AGORA_BASE + 3_005)
        .await?;
    assert_eq!(
        r3,
        ResultadoEnvioPush::FalhaTemporaria {
            codigo_http: 429,
            retry_after_s: Some(90),
        }
    );

    // 400 BadDeviceToken também mapeia para InscricaoInvalida410.
    let r4 = cliente
        .enviar_notificacao(token_dev, &env_visivel, None, AGORA_BASE + 3_010)
        .await?;
    assert_eq!(
        r4,
        ResultadoEnvioPush::InscricaoInvalida410 {
            codigo_http: 400,
            motivo: "BadDeviceToken".to_owned(),
        }
    );

    // Integra também via EnviadorPush com o roteador push::enviar_push_neutro desativando 410!
    let snap = capturadas.lock().map_err(|_| "lock")?.clone();
    assert_eq!(snap.len(), 4);
    assert_eq!(snap[0].metodo, "POST");
    assert_eq!(snap[0].caminho, format!("/3/device/{token_dev}"));
    assert_eq!(snap[0].header("apns-topic"), Some("br.exemplo.nucleo"));
    assert_eq!(snap[0].header("apns-push-type"), Some("alert"));
    assert_eq!(snap[0].header("apns-priority"), Some("10"));
    assert_eq!(snap[0].header("apns-collapse-id"), Some(collapse.as_str()));

    let jwt1 = snap[0]
        .header("authorization")
        .and_then(|v| v.strip_prefix("bearer "))
        .ok_or("jwt1 ausente")?;
    let jwt2 = snap[1]
        .header("authorization")
        .and_then(|v| v.strip_prefix("bearer "))
        .ok_or("jwt2 ausente")?;
    let jwt3 = snap[2]
        .header("authorization")
        .and_then(|v| v.strip_prefix("bearer "))
        .ok_or("jwt3 ausente")?;

    // Verificação criptográfica real ES256 dos JWTs recebidos no servidor HTTP/2.
    let iat1 = verificar_jwt_es256_apns(
        jwt1,
        &cliente.chave_verificacao(),
        "TEAM123456",
        "KEY1234567",
    )?;
    assert_eq!(iat1, AGORA_BASE);
    assert_eq!(
        jwt1, jwt2,
        "JWT APNs deve ser reutilizado em cache dentro de 50 min"
    );
    let iat3 = verificar_jwt_es256_apns(
        jwt3,
        &cliente.chave_verificacao(),
        "TEAM123456",
        "KEY1234567",
    )?;
    assert_eq!(iat3, AGORA_BASE + 3_005);
    assert_ne!(jwt1, jwt3, "JWT APNs deve renovar após 50 min");

    // Envio 2 silencioso: background + priority 5 + content-available: 1 (zero alert/title/body).
    assert_eq!(snap[1].header("apns-push-type"), Some("background"));
    assert_eq!(snap[1].header("apns-priority"), Some("5"));
    let corpo1_str = String::from_utf8(snap[0].corpo.clone())?;
    assert!(corpo1_str.contains("AVISO_NEUTRO"));
    assert!(!corpo1_str.contains("\"title\""));
    assert!(!corpo1_str.contains("\"body\""));

    // Rejeita token com path traversal / caracteres inválidos antes de tocar a rede.
    let err_tok = cliente
        .enviar_notificacao("../invalido", &env_visivel, None, AGORA_BASE)
        .await;
    assert!(matches!(err_tok, Err(e) if e.status == 400 && e.codigo == "apns_token_invalido"));

    srv.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t02_fcm_oauth2_rs256_cache_data_only_e_mapeamento_erros() -> Res {
    let rsa_pem = gerar_chave_rsa_pkcs8_pem_teste()?;

    let oauth_hits = Arc::new(AtomicUsize::new(0));
    let ServidorMockTls {
        endpoint: ep_oauth,
        capturadas: capt_oauth,
        handle: srv_oauth,
    } = subir_servidor_mock_tls(
        "oauth.teste.local",
        false,
        vec![RespostaProgramada {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            corpo: br#"{"access_token":"ya29.token-fcm-teste-001","expires_in":3600}"#.to_vec(),
        }],
    )
    .await?;
    let ServidorMockTls {
        endpoint: ep_fcm,
        capturadas: capt_fcm,
        handle: srv_fcm,
    } = subir_servidor_mock_tls(
        "fcm.teste.local",
        false,
        vec![
            RespostaProgramada {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                corpo: br#"{"name":"projects/nucleo-prod/messages/msg-1"}"#.to_vec(),
            },
            RespostaProgramada {
                status: 404,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                corpo: br#"{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#.to_vec(),
            },
            RespostaProgramada {
                status: 429,
                headers: vec![("retry-after".to_owned(), "45".to_owned())],
                corpo: br#"{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"errorCode":"QUOTA_EXCEEDED"}]}}"#.to_vec(),
            },
        ],
    )
    .await?;

    let cliente = ClienteFcm::novo(ConfigFcm {
        project_id: "nucleo-prod".to_owned(),
        client_email: "push@nucleo-prod.iam.gserviceaccount.com".to_owned(),
        chave_privada_pkcs8_pem: rsa_pem,
        timeout_ms: 5_000,
        endpoint_oauth_loopback_teste: Some(ep_oauth.clone()),
        endpoint_fcm_loopback_teste: Some(ep_fcm),
    })?;

    let fcm_token = "fcm_token_dispositivo_android_valido_1234567890";
    let collapse = derivar_collapse_id_opaco("leo", "duvida", "d-9");
    let payload = PayloadPushNeutro::novo(RefOpacaPush::gerar()?, CategoriaPush::Permissao, 2);
    let env_fcm = EnvelopePushProvedor::construir(CanalPush::Fcm, &payload);

    let r1 = cliente
        .enviar_notificacao(fcm_token, &env_fcm, Some(&collapse), AGORA_BASE)
        .await?;
    assert_eq!(r1, ResultadoEnvioPush::Enviado { codigo_http: 200 });

    // Segundo envio dentro de 50 min usa o access_token em cache (ZERO nova ida ao OAuth2!).
    let r2 = cliente
        .enviar_notificacao(fcm_token, &env_fcm, Some(&collapse), AGORA_BASE + 120)
        .await?;
    assert_eq!(
        r2,
        ResultadoEnvioPush::InscricaoInvalida410 {
            codigo_http: 404,
            motivo: "UNREGISTERED".to_owned(),
        }
    );

    let r3 = cliente
        .enviar_notificacao(fcm_token, &env_fcm, None, AGORA_BASE + 240)
        .await?;
    assert_eq!(
        r3,
        ResultadoEnvioPush::FalhaTemporaria {
            codigo_http: 429,
            retry_after_s: Some(45),
        }
    );

    let snap_oauth = capt_oauth.lock().map_err(|_| "lock")?.clone();
    oauth_hits.store(snap_oauth.len(), Ordering::SeqCst);
    assert_eq!(
        oauth_hits.load(Ordering::SeqCst),
        1,
        "OAuth2 deve ser chamado apenas 1 vez para 3 envios dentro do TTL de cache"
    );
    let corpo_oauth = String::from_utf8(snap_oauth[0].corpo.clone())?;
    let assertion = corpo_oauth
        .split('&')
        .find_map(|p| p.strip_prefix("assertion="))
        .ok_or("assertion OAuth2 ausente")?;
    let aud_esperado = format!(
        "https://{}:{}/token",
        ep_oauth.sni,
        ep_oauth.endereco.port()
    );
    let (iat, exp) = verificar_jwt_oauth2_rs256(
        assertion,
        &cliente.chave_publica_der(),
        "push@nucleo-prod.iam.gserviceaccount.com",
        &aud_esperado,
    )?;
    assert_eq!(iat, AGORA_BASE);
    assert_eq!(exp, AGORA_BASE + 3_600);

    let snap_fcm = capt_fcm.lock().map_err(|_| "lock")?.clone();
    assert_eq!(snap_fcm.len(), 3);
    assert_eq!(
        snap_fcm[0].caminho,
        "/v1/projects/nucleo-prod/messages:send"
    );
    assert_eq!(
        snap_fcm[0].header("authorization"),
        Some("Bearer ya29.token-fcm-teste-001")
    );
    let corpo_fcm: serde_json::Value = serde_json::from_slice(&snap_fcm[0].corpo)?;
    let msg = corpo_fcm.get("message").ok_or("message ausente")?;
    assert!(
        msg.get("notification").is_none(),
        "FCM deve ser estritamente data-only sem bloco notification (#897 / M-16)"
    );
    assert_eq!(
        msg.get("data")
            .and_then(|d| d.get("ref"))
            .and_then(|v| v.as_str()),
        Some(payload.ref_opaca().como_str())
    );
    assert_eq!(
        msg.get("data")
            .and_then(|d| d.get("cat"))
            .and_then(|v| v.as_str()),
        Some("permissao")
    );
    assert_eq!(
        msg.get("data")
            .and_then(|d| d.get("n"))
            .and_then(|v| v.as_str()),
        Some("2")
    );
    assert_eq!(
        msg.get("android")
            .and_then(|a| a.get("collapse_key"))
            .and_then(|v| v.as_str()),
        Some(collapse.as_str())
    );

    srv_oauth.abort();
    srv_fcm.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t03_web_push_rfc8291_roundtrip_vapid_es256_e_guarda_ssrf() -> Res {
    // 1) Round-trip puro RFC 8291 aes128gcm + detecção de adulteração / auth errado.
    let ua_secret = gerar_chave_secreta_p256_aleatoria()?;
    let ua_pub = ua_secret.public_key().to_encoded_point(false);
    let auth_secret = [0x42u8; 16];
    let payload = PayloadPushNeutro::novo(RefOpacaPush::gerar()?, CategoriaPush::Entrega, 5);
    let json_neutro = payload.serializar_json_neutro()?;

    let cifrado =
        cifrar_rfc8291_aes128gcm(ua_pub.as_bytes(), &auth_secret, json_neutro.as_bytes())?;
    assert!(
        !cifrado
            .windows(payload.ref_opaca().como_str().len())
            .any(|w| w == payload.ref_opaca().como_str().as_bytes()),
        "corpo cifrado RFC 8291 não pode expor o JSON em texto claro"
    );

    let decifrado = decifrar_rfc8291_aes128gcm(&ua_secret, &auth_secret, &cifrado)?;
    assert_eq!(decifrado, json_neutro.as_bytes());

    let mut adulterado = cifrado.clone();
    if let Some(ultimo) = adulterado.last_mut() {
        *ultimo ^= 0x01;
    }
    assert!(decifrar_rfc8291_aes128gcm(&ua_secret, &auth_secret, &adulterado).is_err());
    assert!(decifrar_rfc8291_aes128gcm(&ua_secret, &[0x99u8; 16], &cifrado).is_err());

    // 2) Envio HTTP/1.1 TLS real com VAPID ES256 + decifragem no servidor mock.
    let (_vapid_sk, vapid_pem) = gerar_chave_p256_pem_teste()?;
    let ServidorMockTls {
        endpoint: ep,
        capturadas,
        handle: srv,
    } = subir_servidor_mock_tls(
        "webpush.teste.local",
        false,
        vec![
            RespostaProgramada {
                status: 201,
                headers: vec![],
                corpo: Vec::new(),
            },
            RespostaProgramada {
                status: 410,
                headers: vec![],
                corpo: Vec::new(),
            },
            RespostaProgramada {
                status: 429,
                headers: vec![("retry-after".to_owned(), "30".to_owned())],
                corpo: Vec::new(),
            },
        ],
    )
    .await?;

    let cliente_teste = ClienteWebPush::novo(ConfigWebPush {
        subject: "mailto:ops@exemplo.com".to_owned(),
        chave_vapid_pkcs8_pem: vapid_pem.clone(),
        vapid_jwt_ttl_s: 3_600,
        ttl_mensagem_s: 3_600,
        timeout_ms: 5_000,
        endpoint_loopback_teste: Some(ep.clone()),
    })?;

    let inscricao = InscricaoWebPush {
        endpoint: format!("https://{}:{}/wpush/v2/sub-1", ep.sni, ep.endereco.port()),
        keys: ChavesInscricaoWebPush {
            p256dh: b64url_codificar(ua_pub.as_bytes()),
            auth: b64url_codificar(&auth_secret),
        },
    };
    let collapse = derivar_collapse_id_opaco("leo", "entrega", "e-1");
    let env_wp = EnvelopePushProvedor::construir(CanalPush::WebPush, &payload);

    let r1 = cliente_teste
        .enviar_notificacao(&inscricao, &env_wp, Some(&collapse), AGORA_BASE)
        .await?;
    assert_eq!(r1, ResultadoEnvioPush::Enviado { codigo_http: 201 });

    let r2 = cliente_teste
        .enviar_notificacao(&inscricao, &env_wp, None, AGORA_BASE + 10)
        .await?;
    assert_eq!(
        r2,
        ResultadoEnvioPush::InscricaoInvalida410 {
            codigo_http: 410,
            motivo: "web_push_http_410".to_owned(),
        }
    );

    let r3 = cliente_teste
        .enviar_notificacao(&inscricao, &env_wp, None, AGORA_BASE + 20)
        .await?;
    assert_eq!(
        r3,
        ResultadoEnvioPush::FalhaTemporaria {
            codigo_http: 429,
            retry_after_s: Some(30),
        }
    );

    let snap = capturadas.lock().map_err(|_| "lock")?.clone();
    assert_eq!(snap.len(), 3);
    assert_eq!(snap[0].caminho, "/wpush/v2/sub-1");
    assert_eq!(snap[0].header("content-encoding"), Some("aes128gcm"));
    assert_eq!(snap[0].header("ttl"), Some("3600"));
    assert_eq!(snap[0].header("topic"), Some(collapse.as_str()));

    let auth_hdr = snap[0]
        .header("authorization")
        .ok_or("Authorization VAPID ausente")?;
    let aud_esperada = format!("https://{}:{}", ep.sni, ep.endereco.port());
    let exp = verificar_cabecalho_vapid(
        auth_hdr,
        &cliente_teste.chave_verificacao(),
        &aud_esperada,
        "mailto:ops@exemplo.com",
        AGORA_BASE,
    )?;
    assert_eq!(exp, AGORA_BASE + 3_600);

    // Servidor/navegador decifra exatamente o corpo recebido na rede e recupera o JSON neutro.
    let recebido_plano = decifrar_rfc8291_aes128gcm(&ua_secret, &auth_secret, &snap[0].corpo)?;
    assert_eq!(recebido_plano, json_neutro.as_bytes());

    // 3) Guarda SSRF fail-closed em produção (endpoint_loopback_teste: None).
    let cliente_prod = ClienteWebPush::novo(ConfigWebPush {
        subject: "mailto:ops@exemplo.com".to_owned(),
        chave_vapid_pkcs8_pem: vapid_pem,
        vapid_jwt_ttl_s: 3_600,
        ttl_mensagem_s: 3_600,
        timeout_ms: 2_000,
        endpoint_loopback_teste: None,
    })?;

    for url_bloqueada in [
        "https://127.0.0.1/push",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/push",
        "https://192.168.1.10/push",
        "https://[::1]/push",
        "https://localhost/push",
        "http://93.184.216.34/push",
    ] {
        let res_val = validar_endpoint_web_push_producao(url_bloqueada).await;
        assert!(
            matches!(res_val, Err(ref e) if e.status == 403),
            "SSRF deveria bloquear {url_bloqueada}, recebeu {res_val:?}"
        );
        let insc_ruim = InscricaoWebPush {
            endpoint: url_bloqueada.to_owned(),
            keys: inscricao.keys.clone(),
        };
        let res_envio = cliente_prod
            .enviar_notificacao(&insc_ruim, &env_wp, None, AGORA_BASE)
            .await;
        assert!(
            matches!(res_envio, Err(ref e) if e.status == 403),
            "ClienteWebPush prod deveria bloquear {url_bloqueada}, recebeu {res_envio:?}"
        );
    }

    srv.abort();
    Ok(())
}

fn construir_auth_data_registro(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    cred_id: &[u8],
    cose_key_cbor: &[u8],
) -> Vec<u8> {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(rp_hash.as_slice());
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out.extend_from_slice(&[0xAAu8; 16]); // AAGUID
    let len_u16 = u16::try_from(cred_id.len()).unwrap_or(0);
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(cred_id);
    out.extend_from_slice(cose_key_cbor);
    out
}

fn construir_auth_data_asserto(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(rp_hash.as_slice());
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn assinar_passkey_es256(
    sk: &P256SigningKey,
    cred_id: &[u8],
    rp_id: &str,
    origin: &str,
    challenge: &str,
    flags: u8,
    sign_count: u32,
    cross_origin: bool,
) -> Result<RespostaAutenticacaoPasskey, Box<dyn std::error::Error>> {
    let client_data = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": cross_origin,
    });
    let client_data_bytes = serde_json::to_vec(&client_data)?;
    let auth_data = construir_auth_data_asserto(rp_id, flags, sign_count);
    let cd_hash = Sha256::digest(&client_data_bytes);

    let mut msg = Vec::with_capacity(auth_data.len() + 32);
    msg.extend_from_slice(&auth_data);
    msg.extend_from_slice(cd_hash.as_slice());

    let sig_raw: p256::ecdsa::Signature = sk.sign(&msg);
    let sig = sig_raw.to_der();
    Ok(RespostaAutenticacaoPasskey {
        credential_id_b64url: b64url_codificar(cred_id),
        client_data_json_b64url: b64url_codificar(&client_data_bytes),
        authenticator_data_b64url: b64url_codificar(&auth_data),
        signature_b64url: b64url_codificar(sig.as_bytes()),
    })
}

#[tokio::test]
async fn t04_webauthn_passkey_es256_ed25519_uv_obrigatorio_cofre_v2_e_anticlone() -> Res {
    let cofre = Cofre::novo(CHAVE_COFRE_TESTE);
    let config = ConfigWebAuthn {
        rp_id: "portal.exemplo.com".to_owned(),
        rp_name: "Empresa Exemplo".to_owned(),
        origens_permitidas: vec!["https://portal.exemplo.com".to_owned()],
        ttl_cerimonia_s: 120,
    };

    // --- Registro ES256 (-7) ---
    let (op_reg, estado_reg_enc) =
        iniciar_registro_passkey(&config, &cofre, "leo", "Leonardo", &[], AGORA_BASE)?;
    assert_eq!(op_reg.user_verification, "required");
    assert!(
        estado_reg_enc.starts_with("v2:"),
        "estado_webauthn_enc deve usar Cofre v2:"
    );

    let (p256_sk, _pem) = gerar_chave_p256_pem_teste()?;
    let p256_pub = p256_sk.verifying_key().to_encoded_point(false);
    let cose_es256 = codificar_cose_es256_cbor(p256_pub.as_bytes())?;
    let cred_id = b"cred-es256-leo-001";
    let auth_data_reg = construir_auth_data_registro(
        &config.rp_id,
        FLAG_UP | FLAG_UV | FLAG_AT,
        1,
        cred_id,
        &cose_es256,
    );
    let att_cbor = codificar_attestation_object_none_cbor(&auth_data_reg)?;
    let cd_reg = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": op_reg.challenge,
        "origin": "https://portal.exemplo.com",
        "crossOrigin": false,
    }))?;

    let resp_reg = RespostaRegistroPasskey {
        credential_id_b64url: b64url_codificar(cred_id),
        client_data_json_b64url: b64url_codificar(&cd_reg),
        attestation_object_b64url: b64url_codificar(&att_cbor),
    };

    // Estado cifrado amarrado à pessoa: outra pessoa não consegue decifrar.
    let err_escopo = concluir_registro_passkey(
        &config,
        &cofre,
        "outra_pessoa",
        &estado_reg_enc,
        &resp_reg,
        AGORA_BASE + 5,
    );
    assert!(matches!(err_escopo, Err(e) if e.status == 401));

    let passkey_es256 = concluir_registro_passkey(
        &config,
        &cofre,
        "leo",
        &estado_reg_enc,
        &resp_reg,
        AGORA_BASE + 5,
    )?;
    assert_eq!(passkey_es256.sign_count, 1);

    // --- Registro EdDSA (-8 / Ed25519) ---
    let (op_reg_ed, estado_reg_ed) = iniciar_registro_passkey(
        &config,
        &cofre,
        "leo",
        "Leonardo",
        std::slice::from_ref(&passkey_es256.credencial_id_b64url),
        AGORA_BASE + 10,
    )?;
    let ed_sk = EdSigningKey::from_bytes(&[0x33u8; 32]);
    let cose_ed = codificar_cose_ed25519_cbor(ed_sk.verifying_key().as_bytes())?;
    let cred_ed_id = b"cred-ed25519-leo-002";
    let auth_data_ed = construir_auth_data_registro(
        &config.rp_id,
        FLAG_UP | FLAG_UV | FLAG_AT,
        0,
        cred_ed_id,
        &cose_ed,
    );
    let att_ed = codificar_attestation_object_none_cbor(&auth_data_ed)?;
    let cd_reg_ed = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": op_reg_ed.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let passkey_ed = concluir_registro_passkey(
        &config,
        &cofre,
        "leo",
        &estado_reg_ed,
        &RespostaRegistroPasskey {
            credential_id_b64url: b64url_codificar(cred_ed_id),
            client_data_json_b64url: b64url_codificar(&cd_reg_ed),
            attestation_object_b64url: b64url_codificar(&att_ed),
        },
        AGORA_BASE + 15,
    )?;

    // --- Autenticação ES256 válida (UP=1, UV=1, signCount 2 > 1) ---
    let (op_auth, estado_auth_enc) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        &[
            passkey_es256.credencial_id_b64url.clone(),
            passkey_ed.credencial_id_b64url.clone(),
        ],
        None,
        AGORA_BASE + 20,
    )?;
    assert_eq!(op_auth.user_verification, "required");
    assert!(estado_auth_enc.starts_with("v2:"));

    let reg_chal = RegistroChallengesWebAuthn::novo();
    let lista_pks = vec![passkey_es256.clone(), passkey_ed.clone()];
    let resp_ok = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_auth.challenge,
        FLAG_UP | FLAG_UV,
        2,
        false,
    )?;
    let res_ok = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_auth_enc,
        &lista_pks,
        &resp_ok,
        None,
        AGORA_BASE + 25,
    )?;
    assert!(res_ok.uv_verificado);
    assert_eq!(res_ok.novo_sign_count, 2);

    // --- Autenticação Ed25519 válida (cerimônia própria, signCount 0 -> 0 permitido) ---
    let (op_auth_ed, estado_auth_ed) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        &[
            passkey_es256.credencial_id_b64url.clone(),
            passkey_ed.credencial_id_b64url.clone(),
        ],
        None,
        AGORA_BASE + 25,
    )?;
    let cd_ed = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": op_auth_ed.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let ad_ed = construir_auth_data_asserto(&config.rp_id, FLAG_UP | FLAG_UV, 0);
    let mut msg_ed = Vec::with_capacity(ad_ed.len() + 32);
    msg_ed.extend_from_slice(&ad_ed);
    msg_ed.extend_from_slice(Sha256::digest(&cd_ed).as_slice());
    let sig_ed = ed_sk.sign(&msg_ed);
    let res_ed = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_auth_ed,
        &lista_pks,
        &RespostaAutenticacaoPasskey {
            credential_id_b64url: b64url_codificar(cred_ed_id),
            client_data_json_b64url: b64url_codificar(&cd_ed),
            authenticator_data_b64url: b64url_codificar(&ad_ed),
            signature_b64url: b64url_codificar(&sig_ed.to_bytes()),
        },
        None,
        AGORA_BASE + 26,
    )?;
    assert!(res_ed.uv_verificado);

    // --- Z12a item 7: validar sem consumir, aplicar a política e só então consumir ---
    let (op_z12, estado_z12) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        std::slice::from_ref(&passkey_ed.credencial_id_b64url),
        None,
        AGORA_BASE + 30,
    )?;
    let cd_z12 = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": op_z12.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let ad_z12 = construir_auth_data_asserto(&config.rp_id, FLAG_UP | FLAG_UV, 0);
    let mut msg_z12 = Vec::with_capacity(ad_z12.len() + 32);
    msg_z12.extend_from_slice(&ad_z12);
    msg_z12.extend_from_slice(Sha256::digest(&cd_z12).as_slice());
    let resp_z12 = RespostaAutenticacaoPasskey {
        credential_id_b64url: b64url_codificar(cred_ed_id),
        client_data_json_b64url: b64url_codificar(&cd_z12),
        authenticator_data_b64url: b64url_codificar(&ad_z12),
        signature_b64url: b64url_codificar(&ed_sk.sign(&msg_z12).to_bytes()),
    };
    let reg_z12 = RegistroChallengesWebAuthn::novo();
    let validar = |agora: i64| {
        validar_autenticacao_passkey_sem_consumir(
            &config,
            &cofre,
            "leo",
            &estado_z12,
            &lista_pks,
            &resp_z12,
            None,
            agora,
        )
    };
    // Validar não consome: duas validações seguidas passam e o registro segue vazio.
    let v1 = validar(AGORA_BASE + 31)?;
    let v2 = validar(AGORA_BASE + 31)?;
    assert!(v1.resultado().uv_verificado);
    assert_eq!(v1.resultado().pessoa, "leo");
    // Política de quem chama recusou: nada consumido, e a cerimônia ainda vale.
    drop(v2);
    // Consumir depois do fim da cerimônia: recusa sem consumir.
    let v_tarde = validar(AGORA_BASE + 31)?;
    let fim = v_tarde.expira_em();
    let err_tarde = consumir_autenticacao_passkey(&reg_z12, v_tarde, fim + 1);
    assert!(matches!(err_tarde, Err(e) if e.codigo == "webauthn_cerimonia_expirada"));
    // Consome uma vez; a segunda (outra validação da mesma asserção) é replay.
    let res_z12 = consumir_autenticacao_passkey(&reg_z12, v1, AGORA_BASE + 32)?;
    assert_eq!(res_z12.novo_sign_count, 0);
    let v3 = validar(AGORA_BASE + 33)?;
    let err_replay_z12 = consumir_autenticacao_passkey(&reg_z12, v3, AGORA_BASE + 33);
    assert!(
        matches!(err_replay_z12, Err(e) if e.status == 409 && e.codigo == "webauthn_challenge_ja_usado")
    );
    // Uma asserção errada não passa nem pela validação (e não toca no registro).
    let mut resp_ruim = resp_z12.clone();
    resp_ruim.signature_b64url = b64url_codificar(&[0u8; 64]);
    assert!(
        validar_autenticacao_passkey_sem_consumir(
            &config,
            &cofre,
            "leo",
            &estado_z12,
            &lista_pks,
            &resp_ruim,
            None,
            AGORA_BASE + 34,
        )
        .is_err()
    );

    // --- Negativos obrigatórios (cerimônia limpa para testar cada guarda isoladamente) ---
    let (op_neg, estado_neg_enc) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        &[
            passkey_es256.credencial_id_b64url.clone(),
            passkey_ed.credencial_id_b64url.clone(),
        ],
        None,
        AGORA_BASE + 26,
    )?;
    let resp_neg_base = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_neg.challenge,
        FLAG_UP | FLAG_UV,
        2,
        false,
    )?;

    // 1) uv = false (somente FLAG_UP) -> 403 passkey_uv_obrigatorio
    let resp_sem_uv = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_neg.challenge,
        FLAG_UP,
        3,
        false,
    )?;
    let err_uv = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_neg_enc,
        &lista_pks,
        &resp_sem_uv,
        None,
        AGORA_BASE + 27,
    );
    assert!(matches!(err_uv, Err(e) if e.status == 403 && e.codigo == "passkey_uv_obrigatorio"));

    // 2) origin inválida -> 403
    let resp_origin = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://phishing.exemplo",
        &op_neg.challenge,
        FLAG_UP | FLAG_UV,
        3,
        false,
    )?;
    let err_origin = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_neg_enc,
        &lista_pks,
        &resp_origin,
        None,
        AGORA_BASE + 28,
    );
    assert!(
        matches!(err_origin, Err(e) if e.status == 403 && e.codigo == "passkey_origem_nao_permitida")
    );

    // 3) crossOrigin = true -> 403
    let resp_cross = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_neg.challenge,
        FLAG_UP | FLAG_UV,
        3,
        true,
    )?;
    let err_cross = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_neg_enc,
        &lista_pks,
        &resp_cross,
        None,
        AGORA_BASE + 29,
    );
    assert!(
        matches!(err_cross, Err(e) if e.status == 403 && e.codigo == "passkey_cross_origin_proibido")
    );

    // 4) rpIdHash errado -> 403
    let resp_rp = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        "outro.dominio.com",
        "https://portal.exemplo.com",
        &op_neg.challenge,
        FLAG_UP | FLAG_UV,
        3,
        false,
    )?;
    let err_rp = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_neg_enc,
        &lista_pks,
        &resp_rp,
        None,
        AGORA_BASE + 30,
    );
    assert!(matches!(err_rp, Err(e) if e.status == 403 && e.codigo == "passkey_rp_id_divergente"));

    // 5) signCount não avança com assinatura válida (clone detectado: 1 <= 1) -> 403 passkey_clone_detectado
    let resp_clone = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_neg.challenge,
        FLAG_UP | FLAG_UV,
        1,
        false,
    )?;
    let err_clone = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_neg_enc,
        &lista_pks,
        &resp_clone,
        None,
        AGORA_BASE + 31,
    );
    assert!(
        matches!(err_clone, Err(e) if e.status == 403 && e.codigo == "passkey_clone_detectado")
    );

    // 6) assinatura adulterada -> 401
    let mut resp_adulterada = resp_neg_base.clone();
    resp_adulterada.signature_b64url =
        b64url_codificar(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
    let err_sig = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_neg_enc,
        &lista_pks,
        &resp_adulterada,
        None,
        AGORA_BASE + 32,
    );
    assert!(
        matches!(err_sig, Err(e) if e.status == 401 && e.codigo == "passkey_assinatura_invalida")
    );

    // 7) cerimônia expirada -> 410
    let err_exp = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &estado_neg_enc,
        &lista_pks,
        &resp_neg_base,
        None,
        AGORA_BASE + 500,
    );
    assert!(
        matches!(err_exp, Err(e) if e.status == 410 && e.codigo == "webauthn_cerimonia_expirada")
    );

    Ok(())
}

struct AssinadorServidorTeste {
    id: String,
    chave_pub: String,
}

impl AssinadorServidor for AssinadorServidorTeste {
    fn chave_id(&self) -> &str {
        &self.id
    }

    fn chave_publica_b64url(&self) -> &str {
        &self.chave_pub
    }

    fn assinar_compromisso(&self, mensagem_canonica: &[u8]) -> Result<Vec<u8>, ErroClienteNativo> {
        let mut h = Sha256::new();
        h.update(self.chave_pub.as_bytes());
        h.update(mensagem_canonica);
        Ok(h.finalize().to_vec())
    }
}

struct VerificadorPosseOk;

impl VerificadorProvaPosse for VerificadorPosseOk {
    fn verificar_posse(
        &self,
        _algoritmo: AlgoritmoChaveAparelho,
        _chave_publica_b64url: &str,
        _mensagem: &[u8],
        _assinatura: &[u8],
    ) -> Result<bool, ErroClienteNativo> {
        Ok(true)
    }
}

#[allow(clippy::too_many_arguments)]
async fn parear_aparelho_admin_com_passkey(
    b: &BancosTeste,
    cofre: &Arc<Cofre>,
    config: &ConfigWebAuthn,
    p256_sk: &P256SigningKey,
    cred_id: &[u8],
    passkey_cred_b64: &str,
    verificador: &VerificadorPasskeyNivel3,
    sign_count: u32,
    agora_s: i64,
) -> Result<String, Box<dyn std::error::Error>> {
    let desafio_par = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        "leo",
        EscopoAparelho::Admin,
        120,
        "https://portal.exemplo.com",
        agora_s,
    )
    .await?;

    let chave_aparelho_pub = b64url_codificar(&[0x55u8; 32]);
    let nonce_bytes = [0x11u8; 32];
    let nonce_hex = "11".repeat(32);
    let credencial =
        CredencialPareamento::CodigoCurto(desafio_par.codigo_curto.como_str()?.to_owned());
    let compromisso = calcular_compromisso_hex(&chave_aparelho_pub, &nonce_bytes)?;
    let assinador = AssinadorServidorTeste {
        id: "srv-key-1".to_owned(),
        chave_pub: b64url_codificar(&[0x77u8; 32]),
    };

    let c1 = fase1_commit_pareamento(
        &b.nucleo,
        &b.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: credencial.clone(),
            compromisso_hash: compromisso.clone(),
            agora_s: agora_s + 2,
        },
    )
    .await?;

    let _r2 = fase2_revelar_pareamento(
        &b.nucleo,
        &b.eventos,
        &VerificadorPosseOk,
        PedidoRevealPareamento {
            desafio_id: desafio_par.desafio_id.clone(),
            chave_publica_b64url: chave_aparelho_pub.clone(),
            nonce_cliente_hex: nonce_hex.clone(),
            algoritmo: AlgoritmoChaveAparelho::Ed25519,
            plataforma: PlataformaCliente::DesktopMac,
            nome_aparelho: "MacBook Pro Admin".to_owned(),
            prova_posse_assinatura: vec![1, 2, 3, 4],
            agora_s: agora_s + 5,
        },
    )
    .await?;

    let cred_hash = calcular_hash_credencial_pareamento(&desafio_par.desafio_id, &credencial)?;
    let sas = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &desafio_par.desafio_id,
        compromisso_hash: &compromisso,
        chave_publica_aparelho_b64url: &chave_aparelho_pub,
        chave_publica_servidor_b64url: &c1.chave_servidor_pub_b64url,
        credencial_hash: &cred_hash,
        nonce_cliente_hex: &nonce_hex,
        nonce_servidor_hex: &c1.nonce_servidor_hex,
    });

    let item_admin = montar_item_nivel3_pareamento_admin(
        &desafio_par.desafio_id,
        &chave_aparelho_pub,
        EscopoAparelho::Admin,
        "MacBook Pro Admin",
        PlataformaCliente::DesktopMac,
    );
    let desafio_n3 = criar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: None,
            origem_http: "https://portal.exemplo.com".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: ACAO_NIVEL3_PAREAR_ADMIN.to_owned(),
            itens: vec![item_admin.clone()],
            exige_fator_forte: true,
            ttl_s: 120,
            agora_s: agora_s + 10,
        },
    )
    .await?;

    let vinculo = VinculoNivel3Passkey {
        desafio_id: desafio_n3.desafio_id.clone(),
        acao_hash_sha256: desafio_n3.acao_hash_sha256.clone(),
    };
    let (op_auth, enc_auth) = iniciar_autenticacao_passkey(
        config,
        cofre,
        "leo",
        &[passkey_cred_b64.to_owned()],
        Some(vinculo),
        agora_s + 12,
    )?;

    let resp_auth = assinar_passkey_es256(
        p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_auth.challenge,
        FLAG_UP | FLAG_UV,
        sign_count,
        false,
    )?;
    let envelope_prova = ProvaPasskeyNivel3Envelope {
        estado_webauthn_enc: enc_auth,
        resposta: resp_auth,
    };

    let comprovante = confirmar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        verificador,
        PedidoConfirmarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_confirmador_id: None,
            desafio_id: desafio_n3.desafio_id.clone(),
            acao_codigo: ACAO_NIVEL3_PAREAR_ADMIN.to_owned(),
            itens_executados: vec![item_admin],
            fator: FatorNivel3::Passkey,
            prova: ProvaFatorNivel3 {
                credencial_id: passkey_cred_b64.to_owned(),
                assinatura_ou_codigo: serde_json::to_vec(&envelope_prova)?,
                verificacao_usuario_presente: true,
            },
            agora_s: agora_s + 15,
        },
    )
    .await?;
    assert_eq!(comprovante.fator_usado, FatorNivel3::Passkey);

    let confirmacao = confirmar_pareamento(
        &b.nucleo,
        &b.eventos,
        PedidoConfirmacaoPareamento {
            pessoa: "leo".to_owned(),
            desafio_id: desafio_par.desafio_id,
            sas_digitado: sas,
            escopo_concedido: EscopoAparelho::Admin,
            desafio_nivel3_id: Some(comprovante.desafio_id),
            ultimo_ip: "203.0.113.10".to_owned(),
            agora_s: agora_s + 16,
        },
    )
    .await?;
    assert_eq!(confirmacao.escopo, EscopoAparelho::Admin);
    Ok(confirmacao.aparelho_id)
}

#[tokio::test]
async fn t05_integracao_verificador_passkey_com_nivel3_e_pareamento_admin() -> Res {
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;

    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let config = ConfigWebAuthn {
        rp_id: "portal.exemplo.com".to_owned(),
        rp_name: "Empresa Exemplo".to_owned(),
        origens_permitidas: vec!["https://portal.exemplo.com".to_owned()],
        ttl_cerimonia_s: 120,
    };

    // Registra Passkey ES256 no VerificadorPasskeyNivel3.
    let (op_reg, enc_reg) =
        iniciar_registro_passkey(&config, &cofre, "leo", "Leonardo", &[], AGORA_BASE)?;
    let (p256_sk, _pem) = gerar_chave_p256_pem_teste()?;
    let p256_pub = p256_sk.verifying_key().to_encoded_point(false);
    let cose_es256 = codificar_cose_es256_cbor(p256_pub.as_bytes())?;
    let cred_id = b"cred-admin-leo-passkey";
    let auth_data_reg = construir_auth_data_registro(
        &config.rp_id,
        FLAG_UP | FLAG_UV | FLAG_AT,
        10,
        cred_id,
        &cose_es256,
    );
    let att_cbor = codificar_attestation_object_none_cbor(&auth_data_reg)?;
    let cd_reg = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": op_reg.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let passkey = concluir_registro_passkey(
        &config,
        &cofre,
        "leo",
        &enc_reg,
        &RespostaRegistroPasskey {
            credential_id_b64url: b64url_codificar(cred_id),
            client_data_json_b64url: b64url_codificar(&cd_reg),
            attestation_object_b64url: b64url_codificar(&att_cbor),
        },
        AGORA_BASE + 1,
    )?;

    let verificador = VerificadorPasskeyNivel3::novo(config.clone(), Arc::clone(&cofre))?;
    verificador.registrar_passkey(passkey.clone())?;

    let _ap_id = parear_aparelho_admin_com_passkey(
        &b,
        &cofre,
        &config,
        &p256_sk,
        cred_id,
        &passkey.credencial_id_b64url,
        &verificador,
        11,
        AGORA_BASE + 10,
    )
    .await?;
    assert_eq!(
        verificador.sign_count_atual("leo", &passkey.credencial_id_b64url),
        Some(11)
    );
    Ok(())
}

#[tokio::test]
async fn t06_regressoes_micro_observacoes_r2_epocas_delta_g1_0_e_rotacao_chave() -> Res {
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;

    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let config = ConfigWebAuthn {
        rp_id: "portal.exemplo.com".to_owned(),
        rp_name: "Empresa Exemplo".to_owned(),
        origens_permitidas: vec!["https://portal.exemplo.com".to_owned()],
        ttl_cerimonia_s: 120,
    };
    let (op_reg, enc_reg) =
        iniciar_registro_passkey(&config, &cofre, "leo", "Leonardo", &[], AGORA_BASE)?;
    let (p256_sk, _pem) = gerar_chave_p256_pem_teste()?;
    let p256_pub = p256_sk.verifying_key().to_encoded_point(false);
    let cose_es256 = codificar_cose_es256_cbor(p256_pub.as_bytes())?;
    let cred_id = b"cred-r2-leo-passkey";
    let auth_data_reg = construir_auth_data_registro(
        &config.rp_id,
        FLAG_UP | FLAG_UV | FLAG_AT,
        1,
        cred_id,
        &cose_es256,
    );
    let att_cbor = codificar_attestation_object_none_cbor(&auth_data_reg)?;
    let cd_reg = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": op_reg.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let passkey = concluir_registro_passkey(
        &config,
        &cofre,
        "leo",
        &enc_reg,
        &RespostaRegistroPasskey {
            credential_id_b64url: b64url_codificar(cred_id),
            client_data_json_b64url: b64url_codificar(&cd_reg),
            attestation_object_b64url: b64url_codificar(&att_cbor),
        },
        AGORA_BASE + 1,
    )?;
    let verificador = VerificadorPasskeyNivel3::novo(config.clone(), Arc::clone(&cofre))?;
    verificador.registrar_passkey(passkey.clone())?;

    let ap_id = parear_aparelho_admin_com_passkey(
        &b,
        &cofre,
        &config,
        &p256_sk,
        cred_id,
        &passkey.credencial_id_b64url,
        &verificador,
        2,
        AGORA_BASE + 5,
    )
    .await?;

    // --- Micro-obs #1: bump em versao_seguranca bloqueia nivel3 e push mesmo sem revogado_em ---
    sqlx::query(
        "UPDATE auth_contas SET versao_seguranca = versao_seguranca + 1 WHERE pessoa = 'leo'",
    )
    .execute(&b.nucleo)
    .await?;

    let err_n3 = criar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: Some(ap_id.clone()),
            origem_http: "https://portal.exemplo.com".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: "acao_critica".to_owned(),
            itens: vec![ItemAcaoNivel3 {
                metodo: MetodoMutacaoHttp::Post,
                rota_canonica: "/api/v1/subir/executar".to_owned(),
                payload: serde_json::json!({"id": 1}),
                resumo_humano: "Subir lote 1".to_owned(),
            }],
            exige_fator_forte: true,
            ttl_s: 60,
            agora_s: AGORA_BASE + 30,
        },
    )
    .await;
    assert!(matches!(err_n3, Err(e) if e.status == 401 && e.codigo == "aparelho_revogado"));

    let err_push_reg = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(ap_id.as_str()),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 30,
        },
    )
    .await;
    assert!(matches!(err_push_reg, Err(e) if e.status == 401 && e.codigo == "aparelho_revogado"));

    let err_foco =
        registrar_foco_ativo(&b.nucleo, "leo", &ap_id, "conversa", "c-1", AGORA_BASE + 30).await;
    assert!(matches!(err_foco, Err(e) if e.status == 401 && e.codigo == "aparelho_revogado"));

    // Em uma inscrição pré-existente, bump de epoca_seguranca_global faz enviar_push_neutro não entregar.
    sqlx::query("UPDATE sessoes_dispositivo SET versao_seguranca = 2 WHERE aparelho_id = ?")
        .bind(&ap_id)
        .execute(&b.nucleo)
        .await?;
    let _insc = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(ap_id.as_str()),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 31,
        },
    )
    .await?;
    sqlx::query(
        "INSERT INTO auth_instalacao_estado (id, epoca_seguranca_global, atualizado_em) \
         VALUES (1, 2, ?) \
         ON CONFLICT(id) DO UPDATE \
            SET epoca_seguranca_global = epoca_seguranca_global + 1, \
                atualizado_em = excluded.atualizado_em",
    )
    .bind(AGORA_BASE + 32)
    .execute(&b.nucleo)
    .await?;

    let payload_push = registrar_aviso_push(
        &b.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Aviso,
            recurso_tipo: "conversa".to_owned(),
            recurso_id: "c-1".to_owned(),
            seq_evento: 1,
            contador_pendentes: 1,
            titulo_curto: "Novo aviso".to_owned(),
            resumo_seguro: "Detalhes no app".to_owned(),
            rota_relativa: "/conversas/c-1".to_owned(),
            ttl_s: 3600,
            agora_s: AGORA_BASE + 33,
        },
    )
    .await?;

    struct EnviadorNuncaChama;
    impl nucleo_clientes_nativos::push::EnviadorPush for EnviadorNuncaChama {
        fn enviar(
            &self,
            _canal: CanalPush,
            _destino: &str,
            _envelope: &EnvelopePushProvedor,
            _collapse_id: Option<&str>,
        ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
            Err(ErroClienteNativo::erro_interno(
                "nao_deveria_enviar",
                "aparelho com epoca_seguranca_global vencida não pode receber push",
            ))
        }
    }
    let rel_push = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &EnviadorNuncaChama,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_push,
            recurso_tipo: "conversa",
            recurso_id: "c-1",
            chave_dedup: "dedup-r2-epoca",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: -180,
            agora_s: AGORA_BASE + 34,
        },
    )
    .await?;
    assert_eq!(rel_push.enviados, 0);

    // --- Micro-obs #2: delta_e_a4 com Some("g1:0") após poda física (min_seq = 5) ---
    sqlx::query(
        "INSERT INTO eventos_consumo \
         (seq_global, pessoa, nome, envelope_json, tamanho_bytes, criado_em) VALUES \
         (5, 'leo', 'teste.ev', '{}', 2, ?), \
         (6, 'leo', 'teste.ev', '{}', 2, ?)",
    )
    .bind(AGORA_BASE)
    .bind(AGORA_BASE + 1)
    .execute(&b.eventos)
    .await?;

    let res_poda = sincronizar_delta(
        &b.eventos,
        &b.nucleo,
        PedidoSincronizarDelta {
            pessoa: "leo",
            credencial_ref: "ap:r2",
            cursor_str: Some("g1:0"),
            limite: 50,
            agora_s: AGORA_BASE + 40,
        },
    )
    .await?;
    assert_eq!(res_poda.modo, ModoDelta::Ressincronizar);
    assert_eq!(
        res_poda.motivo_ressincronizar,
        Some(MotivoRessincronizar::ForaDaRetencao)
    );

    // Enquanto `min_seq == 1` com `Some("g1:0")` transmite normalmente sem ressincronizar.
    let b2 = abrir_bancos_teste().await?;
    inserir_conta_teste(&b2.nucleo, "leo", "administrador").await?;
    sqlx::query(
        "INSERT INTO eventos_consumo \
         (seq_global, pessoa, nome, envelope_json, tamanho_bytes, criado_em) \
         VALUES (1, 'leo', 'teste.ev', '{}', 2, ?)",
    )
    .bind(AGORA_BASE)
    .execute(&b2.eventos)
    .await?;
    let res_sem_poda = sincronizar_delta(
        &b2.eventos,
        &b2.nucleo,
        PedidoSincronizarDelta {
            pessoa: "leo",
            credencial_ref: "ap:r2",
            cursor_str: Some("g1:0"),
            limite: 50,
            agora_s: AGORA_BASE + 40,
        },
    )
    .await?;
    assert_eq!(res_sem_poda.modo, ModoDelta::Delta);
    assert_eq!(res_sem_poda.eventos.len(), 1);

    // --- Micro-obs #3: retry idempotente de fase1 durante rotação de chave Ed25519 do servidor ---
    let b3 = abrir_bancos_teste().await?;
    inserir_conta_teste(&b3.nucleo, "leo", "administrador").await?;
    let des = criar_desafio_pareamento(
        &b3.nucleo,
        &b3.eventos,
        "leo",
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.com",
        AGORA_BASE,
    )
    .await?;
    let cred = CredencialPareamento::CodigoCurto(des.codigo_curto.como_str()?.to_owned());
    let chave_ap = b64url_codificar(&[0x12u8; 32]);
    let nonce_ap_bytes = [0x22u8; 32];
    let comp = calcular_compromisso_hex(&chave_ap, &nonce_ap_bytes)?;

    let assinador_v1 = AssinadorServidorTeste {
        id: "srv-key-v1".to_owned(),
        chave_pub: b64url_codificar(&[0xA1u8; 32]),
    };
    let assinador_v2 = AssinadorServidorTeste {
        id: "srv-key-v2".to_owned(),
        chave_pub: b64url_codificar(&[0xB2u8; 32]),
    };

    let c1 = fase1_commit_pareamento(
        &b3.nucleo,
        &b3.eventos,
        &assinador_v1,
        PedidoCommitPareamento {
            credencial: cred.clone(),
            compromisso_hash: comp.clone(),
            agora_s: AGORA_BASE + 1,
        },
    )
    .await?;

    // Retry idempotente já com a chave v2 ativa no servidor: deve devolver o par v1 consistente!
    let c1_retry = fase1_commit_pareamento(
        &b3.nucleo,
        &b3.eventos,
        &assinador_v2,
        PedidoCommitPareamento {
            credencial: cred,
            compromisso_hash: comp,
            agora_s: AGORA_BASE + 2,
        },
    )
    .await?;

    assert_eq!(c1_retry.chave_servidor_id, "srv-key-v1");
    assert_eq!(
        c1_retry.chave_servidor_pub_b64url,
        c1.chave_servidor_pub_b64url
    );
    assert_eq!(
        c1_retry.assinatura_servidor_b64url,
        c1.assinatura_servidor_b64url
    );
    let row_meta =
        sqlx::query("SELECT chave_servidor_id FROM aparelhos_pareamento_meta WHERE desafio_id = ?")
            .bind(&des.desafio_id)
            .fetch_one(&b3.nucleo)
            .await?;
    let id_persistido: String = row_meta.try_get("chave_servidor_id")?;
    assert_eq!(id_persistido, "srv-key-v1");

    Ok(())
}

async fn parear_aparelho_operacao_teste(
    b: &BancosTeste,
    pessoa: &str,
    nome: &str,
    plataforma: PlataformaCliente,
    seed: u8,
    agora_s: i64,
) -> Result<String, Box<dyn std::error::Error>> {
    let des = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        pessoa,
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.com",
        agora_s,
    )
    .await?;
    let chave_pub = b64url_codificar(&[seed; 32]);
    let nonce_bytes = [seed.wrapping_add(1); 32];
    let nonce_hex = format!("{:02x}", seed.wrapping_add(1)).repeat(32);
    let cred = CredencialPareamento::CodigoCurto(des.codigo_curto.como_str()?.to_owned());
    let comp = calcular_compromisso_hex(&chave_pub, &nonce_bytes)?;
    let assinador = AssinadorServidorTeste {
        id: "srv-key-1".to_owned(),
        chave_pub: b64url_codificar(&[0x77u8; 32]),
    };

    let c1 = fase1_commit_pareamento(
        &b.nucleo,
        &b.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: cred.clone(),
            compromisso_hash: comp.clone(),
            agora_s: agora_s + 1,
        },
    )
    .await?;

    let _r2 = fase2_revelar_pareamento(
        &b.nucleo,
        &b.eventos,
        &VerificadorPosseOk,
        PedidoRevealPareamento {
            desafio_id: des.desafio_id.clone(),
            chave_publica_b64url: chave_pub.clone(),
            nonce_cliente_hex: nonce_hex.clone(),
            algoritmo: AlgoritmoChaveAparelho::Ed25519,
            plataforma,
            nome_aparelho: nome.to_owned(),
            prova_posse_assinatura: vec![1, 2, 3, 4],
            agora_s: agora_s + 2,
        },
    )
    .await?;

    let cred_hash = calcular_hash_credencial_pareamento(&des.desafio_id, &cred)?;
    let sas = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &des.desafio_id,
        compromisso_hash: &comp,
        chave_publica_aparelho_b64url: &chave_pub,
        chave_publica_servidor_b64url: &c1.chave_servidor_pub_b64url,
        credencial_hash: &cred_hash,
        nonce_cliente_hex: &nonce_hex,
        nonce_servidor_hex: &c1.nonce_servidor_hex,
    });

    let conf = confirmar_pareamento(
        &b.nucleo,
        &b.eventos,
        PedidoConfirmacaoPareamento {
            pessoa: pessoa.to_owned(),
            desafio_id: des.desafio_id,
            sas_digitado: sas,
            escopo_concedido: EscopoAparelho::Operacao,
            desafio_nivel3_id: None,
            ultimo_ip: "203.0.113.10".to_owned(),
            agora_s: agora_s + 3,
        },
    )
    .await?;
    Ok(conf.aparelho_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t07_regressao_a_isolamento_falhas_transporte_e_validacao_registro() -> Res {
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;
    let cofre = Cofre::novo(CHAVE_COFRE_TESTE);

    let ap_web = parear_aparelho_operacao_teste(
        &b,
        "leo",
        "Browser Web",
        PlataformaCliente::WebPwa,
        10,
        AGORA_BASE,
    )
    .await?;
    let ap_and = parear_aparelho_operacao_teste(
        &b,
        "leo",
        "Android",
        PlataformaCliente::Android,
        20,
        AGORA_BASE + 10,
    )
    .await?;
    let ap_ios = parear_aparelho_operacao_teste(
        &b,
        "leo",
        "iPhone",
        PlataformaCliente::Ios,
        30,
        AGORA_BASE + 20,
    )
    .await?;

    // 1) Validação estrita por canal já em registrar_inscricao_push (Achado A parte 2).
    let ua_secret = gerar_chave_secreta_p256_aleatoria()?;
    let ua_pub_b64 = b64url_codificar(ua_secret.public_key().to_encoded_point(false).as_bytes());
    let auth_b64 = b64url_codificar(&[0x42u8; 16]);

    // APNs não-hex recusado
    assert!(
        registrar_inscricao_push(
            &b.nucleo,
            &cofre,
            PedidoRegistrarInscricaoPush {
                pessoa: "leo",
                aparelho_id: Some(&ap_ios),
                sessao_web_hash: None,
                canal: CanalPush::Apns,
                destino_claro: "nao-eh-hex-valido!",
                topico_app: "br.exemplo.nucleo",
                agora_s: AGORA_BASE + 30,
            },
        )
        .await
        .is_err()
    );

    // FCM com espaço recusado
    assert!(
        registrar_inscricao_push(
            &b.nucleo,
            &cofre,
            PedidoRegistrarInscricaoPush {
                pessoa: "leo",
                aparelho_id: Some(&ap_and),
                sessao_web_hash: None,
                canal: CanalPush::Fcm,
                destino_claro: "token fcm com espaco invalido",
                topico_app: "br.exemplo.nucleo",
                agora_s: AGORA_BASE + 30,
            },
        )
        .await
        .is_err()
    );

    // Web Push: http://, loopback 127.0.0.1, userinfo e chaves inválidas recusados
    for wp_ruim in [
        serde_json::json!({
            "endpoint": "http://updates.push.services.mozilla.com/wpush/v2/abc",
            "keys": { "p256dh": ua_pub_b64, "auth": auth_b64 }
        })
        .to_string(),
        serde_json::json!({
            "endpoint": "https://127.0.0.1/push",
            "keys": { "p256dh": ua_pub_b64, "auth": auth_b64 }
        })
        .to_string(),
        serde_json::json!({
            "endpoint": "https://user:pass@updates.push.services.mozilla.com/wpush/v2/abc",
            "keys": { "p256dh": ua_pub_b64, "auth": auth_b64 }
        })
        .to_string(),
        serde_json::json!({
            "endpoint": "https://updates.push.services.mozilla.com/wpush/v2/abc",
            "keys": { "p256dh": "curto", "auth": auth_b64 }
        })
        .to_string(),
    ] {
        assert!(
            registrar_inscricao_push(
                &b.nucleo,
                &cofre,
                PedidoRegistrarInscricaoPush {
                    pessoa: "leo",
                    aparelho_id: Some(&ap_web),
                    sessao_web_hash: None,
                    canal: CanalPush::WebPush,
                    destino_claro: &wp_ruim,
                    topico_app: "br.exemplo.nucleo",
                    agora_s: AGORA_BASE + 30,
                },
            )
            .await
            .is_err(),
            "registro Web Push deveria recusar {wp_ruim}"
        );
    }

    // 2) Sonda A1: inscrição Web Push legada (SSRF 127.0.0.1) inserida antes de FCM e APNs.
    let wp_ssrf_json = serde_json::json!({
        "endpoint": "https://127.0.0.1/push",
        "keys": { "p256dh": ua_pub_b64, "auth": auth_b64 }
    })
    .to_string();
    let wp_ssrf_enc = cofre.cifrar_no_escopo(
        &nucleo_fundacao::EscopoCofre::Pessoa("leo".to_owned()),
        &wp_ssrf_json,
    )?;
    sqlx::query(
        "INSERT INTO push_inscricoes \
         (id, pessoa, aparelho_id, sessao_web_hash, canal, destino_enc, topico_app, ativa, criado_em, atualizado_em) \
         VALUES ('pi_legado_ssrf_0001', 'leo', ?, NULL, 'web_push', ?, 'web', 1, ?, ?)",
    )
    .bind(&ap_web)
    .bind(&wp_ssrf_enc)
    .bind(AGORA_BASE + 31)
    .bind(AGORA_BASE + 31)
    .execute(&b.nucleo)
    .await?;
    sqlx::query(
        "INSERT INTO push_inscricoes_estado (inscricao_id, falhas_consecutivas, proxima_tentativa_em, atualizado_em) \
         VALUES ('pi_legado_ssrf_0001', 0, 0, ?)",
    )
    .bind(AGORA_BASE + 31)
    .execute(&b.nucleo)
    .await?;

    let _insc_fcm = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_and),
            sessao_web_hash: None,
            canal: CanalPush::Fcm,
            destino_claro: "fcm_token_android_valido_regressao_a1",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 32,
        },
    )
    .await?;
    let _insc_apns = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_ios),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 33,
        },
    )
    .await?;

    let (_vsk, vpem) = gerar_chave_p256_pem_teste()?;
    let wp_prod = ClienteWebPush::novo(ConfigWebPush {
        subject: "mailto:ops@exemplo.com".to_owned(),
        chave_vapid_pkcs8_pem: vpem.clone(),
        vapid_jwt_ttl_s: 3_600,
        ttl_mensagem_s: 3_600,
        timeout_ms: 2_000,
        endpoint_loopback_teste: None,
    })?;

    struct DespachanteMultiCanal {
        wp: ClienteWebPush,
        fcm_hits: Arc<AtomicUsize>,
        apns_hits: Arc<AtomicUsize>,
    }
    impl EnviadorPush for DespachanteMultiCanal {
        fn enviar(
            &self,
            canal: CanalPush,
            destino: &str,
            envelope: &EnvelopePushProvedor,
            collapse_id: Option<&str>,
        ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
            match canal {
                CanalPush::WebPush => self.wp.enviar(canal, destino, envelope, collapse_id),
                CanalPush::Fcm => {
                    self.fcm_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(ResultadoEnvioPush::Enviado { codigo_http: 200 })
                }
                CanalPush::Apns => {
                    self.apns_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(ResultadoEnvioPush::Enviado { codigo_http: 200 })
                }
            }
        }
    }

    let fcm_hits = Arc::new(AtomicUsize::new(0));
    let apns_hits = Arc::new(AtomicUsize::new(0));
    let desp_a1 = DespachanteMultiCanal {
        wp: wp_prod,
        fcm_hits: Arc::clone(&fcm_hits),
        apns_hits: Arc::clone(&apns_hits),
    };

    let payload_a1 = registrar_aviso_push(
        &b.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Aviso,
            recurso_tipo: "conversa".to_owned(),
            recurso_id: "c-a1".to_owned(),
            seq_evento: 1,
            contador_pendentes: 1,
            titulo_curto: "Aviso A1".to_owned(),
            resumo_seguro: "Teste isolamento SSRF".to_owned(),
            rota_relativa: "/conversas/c-a1".to_owned(),
            ttl_s: 3_600,
            agora_s: AGORA_BASE + 40,
        },
    )
    .await?;

    let rel_a1 = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &desp_a1,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_a1,
            recurso_tipo: "conversa",
            recurso_id: "c-a1",
            chave_dedup: "dedup-a1",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 41,
        },
    )
    .await?;

    assert_eq!(rel_a1.removidos_410, 1);
    assert_eq!(rel_a1.enviados, 2);
    assert_eq!(fcm_hits.load(Ordering::SeqCst), 1);
    assert_eq!(apns_hits.load(Ordering::SeqCst), 1);

    let row_ssrf = sqlx::query(
        "SELECT i.ativa, e.motivo_quarentena \
           FROM push_inscricoes i \
           JOIN push_inscricoes_estado e ON e.inscricao_id = i.id \
          WHERE i.id = 'pi_legado_ssrf_0001'",
    )
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(row_ssrf.try_get::<i64, _>("ativa")?, 0);
    assert_eq!(
        row_ssrf.try_get::<String, _>("motivo_quarentena")?,
        "web_push_ssrf_bloqueado"
    );

    // 3) Sonda A2: porta loopback fechada -> erro transitório 502 não aborta FCM/APNs,
    // soma falhas_consecutivas = 1, aplica backoff e remove chave de dedup para retry posterior.
    let listener_temp = TcpListener::bind("127.0.0.1:0").await?;
    let addr_fechada = listener_temp.local_addr()?;
    drop(listener_temp);
    let CertifiedKey { cert, .. } =
        generate_simple_self_signed(vec!["fechado.teste.local".to_owned()])?;
    let wp_fechado = ClienteWebPush::novo(ConfigWebPush {
        subject: "mailto:ops@exemplo.com".to_owned(),
        chave_vapid_pkcs8_pem: vpem,
        vapid_jwt_ttl_s: 3_600,
        ttl_mensagem_s: 3_600,
        timeout_ms: 2_000,
        endpoint_loopback_teste: Some(EndpointLoopbackTls {
            endereco: addr_fechada,
            sni: "fechado.teste.local".to_owned(),
            certificado_raiz_der: cert.der().as_ref().to_vec(),
        }),
    })?;

    let wp_ok_json = serde_json::json!({
        "endpoint": format!("https://fechado.teste.local:{}/wpush/v2/sub-a2", addr_fechada.port()),
        "keys": { "p256dh": ua_pub_b64, "auth": auth_b64 }
    })
    .to_string();
    let wp_ok_enc = cofre.cifrar_no_escopo(
        &nucleo_fundacao::EscopoCofre::Pessoa("leo".to_owned()),
        &wp_ok_json,
    )?;
    sqlx::query(
        "UPDATE push_inscricoes SET destino_enc = ?, ativa = 1, atualizado_em = ? \
          WHERE id = 'pi_legado_ssrf_0001'",
    )
    .bind(&wp_ok_enc)
    .bind(AGORA_BASE + 50)
    .execute(&b.nucleo)
    .await?;
    sqlx::query(
        "UPDATE push_inscricoes_estado \
            SET falhas_consecutivas = 0, proxima_tentativa_em = 0, quarentena_em = NULL, motivo_quarentena = '' \
          WHERE inscricao_id = 'pi_legado_ssrf_0001'",
    )
    .execute(&b.nucleo)
    .await?;

    let fcm_hits2 = Arc::new(AtomicUsize::new(0));
    let apns_hits2 = Arc::new(AtomicUsize::new(0));
    let desp_a2 = DespachanteMultiCanal {
        wp: wp_fechado,
        fcm_hits: Arc::clone(&fcm_hits2),
        apns_hits: Arc::clone(&apns_hits2),
    };

    let payload_a2 = registrar_aviso_push(
        &b.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Aviso,
            recurso_tipo: "conversa".to_owned(),
            recurso_id: "c-a2".to_owned(),
            seq_evento: 2,
            contador_pendentes: 2,
            titulo_curto: "Aviso A2".to_owned(),
            resumo_seguro: "Teste porta fechada".to_owned(),
            rota_relativa: "/conversas/c-a2".to_owned(),
            ttl_s: 3_600,
            agora_s: AGORA_BASE + 51,
        },
    )
    .await?;

    let rel_a2 = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &desp_a2,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_a2.clone(),
            recurso_tipo: "conversa",
            recurso_id: "c-a2",
            chave_dedup: "dedup-a2",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 52,
        },
    )
    .await?;

    assert_eq!(rel_a2.falhas_temporarias, 1);
    assert_eq!(rel_a2.enviados, 2);
    assert_eq!(fcm_hits2.load(Ordering::SeqCst), 1);
    assert_eq!(apns_hits2.load(Ordering::SeqCst), 1);

    let est_a2 = sqlx::query(
        "SELECT falhas_consecutivas, proxima_tentativa_em \
           FROM push_inscricoes_estado WHERE inscricao_id = 'pi_legado_ssrf_0001'",
    )
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(est_a2.try_get::<i64, _>("falhas_consecutivas")?, 1);
    let prox_a2: i64 = est_a2.try_get("proxima_tentativa_em")?;
    assert!(prox_a2 > AGORA_BASE + 52);

    // Dedup foi apagada para a inscrição que falhou, permitindo retry com a mesma chave após backoff!
    let dedup_restante: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM push_dedup_chaves \
          WHERE inscricao_id = 'pi_legado_ssrf_0001' AND chave_dedup = 'dedup-a2'",
    )
    .fetch_one(&b.nucleo)
    .await?
    .try_get("c")?;
    assert_eq!(dedup_restante, 0);

    let rel_a2_retry = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &desp_a2,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_a2,
            recurso_tipo: "conversa",
            recurso_id: "c-a2",
            chave_dedup: "dedup-a2",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: prox_a2 + 1,
        },
    )
    .await?;
    assert_eq!(rel_a2_retry.falhas_temporarias, 1);
    assert_eq!(rel_a2_retry.ignorados_dedup, 2);

    Ok(())
}

#[tokio::test]
async fn t08_regressao_b_b2_passkey_tentativas_queima_trilha_e_ordem_assinatura() -> Res {
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;
    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let config = ConfigWebAuthn {
        rp_id: "portal.exemplo.com".to_owned(),
        rp_name: "Empresa Exemplo".to_owned(),
        origens_permitidas: vec!["https://portal.exemplo.com".to_owned()],
        ttl_cerimonia_s: 120,
    };

    // Registra Passkey legítima com signCount = 10.
    let (op_reg, enc_reg) =
        iniciar_registro_passkey(&config, &cofre, "leo", "Leonardo", &[], AGORA_BASE)?;
    let (p256_sk, _) = gerar_chave_p256_pem_teste()?;
    let (outra_sk, _) = gerar_chave_p256_pem_teste()?;
    let cred_id = b"cred-b-b2-leo";
    let cose =
        codificar_cose_es256_cbor(p256_sk.verifying_key().to_encoded_point(false).as_bytes())?;
    let ad_reg = construir_auth_data_registro(
        &config.rp_id,
        FLAG_UP | FLAG_UV | FLAG_AT,
        10,
        cred_id,
        &cose,
    );
    let att = codificar_attestation_object_none_cbor(&ad_reg)?;
    let cd_reg = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": op_reg.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let passkey = concluir_registro_passkey(
        &config,
        &cofre,
        "leo",
        &enc_reg,
        &RespostaRegistroPasskey {
            credential_id_b64url: b64url_codificar(cred_id),
            client_data_json_b64url: b64url_codificar(&cd_reg),
            attestation_object_b64url: b64url_codificar(&att),
        },
        AGORA_BASE + 1,
    )?;

    // --- B2: assinatura forjada (outra_sk) com signCount = 3 (<= 10) DEVE falhar na assinatura,
    // nunca emitir falso alarme `passkey_clone_detectado` (W3C §7.2)! ---
    let (op_b2, enc_b2) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        std::slice::from_ref(&passkey.credencial_id_b64url),
        None,
        AGORA_BASE + 5,
    )?;
    let resp_forjada_sc_baixo = assinar_passkey_es256(
        &outra_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_b2.challenge,
        FLAG_UP | FLAG_UV,
        3,
        false,
    )?;
    let reg_chal = RegistroChallengesWebAuthn::novo();
    let err_b2 = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg_chal,
        "leo",
        &enc_b2,
        std::slice::from_ref(&passkey),
        &resp_forjada_sc_baixo,
        None,
        AGORA_BASE + 6,
    );
    assert!(
        matches!(err_b2, Err(e) if e.status == 401 && e.codigo == "passkey_assinatura_invalida"),
        "B2: assinatura forjada com signCount baixo deve retornar passkey_assinatura_invalida"
    );

    // --- B: 5 provas Passkey inválidas contra desafio Nível 3 somam tentativas, queimam na 5ª e gravam trilha ---
    let verificador = VerificadorPasskeyNivel3::novo(config.clone(), Arc::clone(&cofre))?;
    verificador.registrar_passkey(passkey.clone())?;

    let item = ItemAcaoNivel3 {
        metodo: MetodoMutacaoHttp::Post,
        rota_canonica: "/api/v1/subir/executar".to_owned(),
        payload: serde_json::json!({"lote": 42}),
        resumo_humano: "Subir lote 42".to_owned(),
    };
    let des_n3 = criar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: None,
            origem_http: "https://portal.exemplo.com".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: "subir_lote".to_owned(),
            itens: vec![item.clone()],
            exige_fator_forte: true,
            ttl_s: 120,
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;

    let vinculo = VinculoNivel3Passkey {
        desafio_id: des_n3.desafio_id.clone(),
        acao_hash_sha256: des_n3.acao_hash_sha256.clone(),
    };
    let (op_n3, enc_n3) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        std::slice::from_ref(&passkey.credencial_id_b64url),
        Some(vinculo),
        AGORA_BASE + 11,
    )?;

    for tentativa in 1..=5_i64 {
        let resp_ruim = assinar_passkey_es256(
            &outra_sk,
            cred_id,
            &config.rp_id,
            "https://portal.exemplo.com",
            &op_n3.challenge,
            FLAG_UP | FLAG_UV,
            3,
            false,
        )?;
        let env_ruim = ProvaPasskeyNivel3Envelope {
            estado_webauthn_enc: enc_n3.clone(),
            resposta: resp_ruim,
        };
        let err = confirmar_desafio_nivel3(
            &b.nucleo,
            &b.eventos,
            &verificador,
            PedidoConfirmarDesafioNivel3 {
                pessoa: "leo".to_owned(),
                aparelho_confirmador_id: None,
                desafio_id: des_n3.desafio_id.clone(),
                acao_codigo: "subir_lote".to_owned(),
                itens_executados: vec![item.clone()],
                fator: FatorNivel3::Passkey,
                prova: ProvaFatorNivel3 {
                    credencial_id: passkey.credencial_id_b64url.clone(),
                    assinatura_ou_codigo: serde_json::to_vec(&env_ruim)?,
                    verificacao_usuario_presente: true,
                },
                agora_s: AGORA_BASE + 12 + tentativa,
            },
        )
        .await
        .err()
        .ok_or("prova forjada deveria falhar")?;
        assert_eq!(err.status, 401);
        assert_eq!(err.codigo, "nivel3_fator_invalido");
        assert_eq!(
            err.detalhes
                .as_ref()
                .and_then(|d| d.get("motivo"))
                .and_then(|v| v.as_str()),
            Some("passkey_assinatura_invalida")
        );

        let row = sqlx::query("SELECT tentativas, estado FROM auth_desafios WHERE id = ?")
            .bind(&des_n3.desafio_id)
            .fetch_one(&b.nucleo)
            .await?;
        assert_eq!(row.try_get::<i64, _>("tentativas")?, tentativa);
        let estado: String = row.try_get("estado")?;
        if tentativa < 5 {
            assert_eq!(estado, "aberto");
        } else {
            assert_eq!(estado, "queimado");
        }
    }

    let qtd_rej: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'nivel3_rejeitado' AND referencia_id = ?",
    )
    .bind(&des_n3.desafio_id)
    .fetch_one(&b.eventos)
    .await?
    .try_get("c")?;
    assert_eq!(qtd_rej, 5);

    // 6ª tentativa (mesmo com prova legítima) falha porque o desafio já foi queimado!
    let resp_boa = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_n3.challenge,
        FLAG_UP | FLAG_UV,
        11,
        false,
    )?;
    let env_boa = ProvaPasskeyNivel3Envelope {
        estado_webauthn_enc: enc_n3,
        resposta: resp_boa,
    };
    let err_queimado = confirmar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        &verificador,
        PedidoConfirmarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_confirmador_id: None,
            desafio_id: des_n3.desafio_id,
            acao_codigo: "subir_lote".to_owned(),
            itens_executados: vec![item.clone()],
            fator: FatorNivel3::Passkey,
            prova: ProvaFatorNivel3 {
                credencial_id: passkey.credencial_id_b64url.clone(),
                assinatura_ou_codigo: serde_json::to_vec(&env_boa)?,
                verificacao_usuario_presente: true,
            },
            agora_s: AGORA_BASE + 20,
        },
    )
    .await;
    assert!(matches!(err_queimado, Err(e) if e.status == 409));

    // --- Clone real (assinatura válida com chave verdadeira, signCount regressivo 5 <= 10) ---
    let des_clone = criar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: None,
            origem_http: "https://portal.exemplo.com".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: "subir_lote".to_owned(),
            itens: vec![item.clone()],
            exige_fator_forte: true,
            ttl_s: 120,
            agora_s: AGORA_BASE + 30,
        },
    )
    .await?;
    let (op_cl, enc_cl) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        std::slice::from_ref(&passkey.credencial_id_b64url),
        Some(VinculoNivel3Passkey {
            desafio_id: des_clone.desafio_id.clone(),
            acao_hash_sha256: des_clone.acao_hash_sha256.clone(),
        }),
        AGORA_BASE + 31,
    )?;
    let resp_cl = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_cl.challenge,
        FLAG_UP | FLAG_UV,
        5,
        false,
    )?;
    let env_cl = ProvaPasskeyNivel3Envelope {
        estado_webauthn_enc: enc_cl,
        resposta: resp_cl,
    };
    let err_cl = confirmar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        &verificador,
        PedidoConfirmarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_confirmador_id: None,
            desafio_id: des_clone.desafio_id.clone(),
            acao_codigo: "subir_lote".to_owned(),
            itens_executados: vec![item],
            fator: FatorNivel3::Passkey,
            prova: ProvaFatorNivel3 {
                credencial_id: passkey.credencial_id_b64url.clone(),
                assinatura_ou_codigo: serde_json::to_vec(&env_cl)?,
                verificacao_usuario_presente: true,
            },
            agora_s: AGORA_BASE + 32,
        },
    )
    .await
    .err()
    .ok_or("clone real deveria ser rejeitado")?;
    assert_eq!(err_cl.status, 401);
    assert_eq!(
        err_cl
            .detalhes
            .as_ref()
            .and_then(|d| d.get("motivo"))
            .and_then(|v| v.as_str()),
        Some("passkey_clone_detectado")
    );

    let cod_evento: String = sqlx::query(
        "SELECT codigo_resultado FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'nivel3_rejeitado' AND referencia_id = ?",
    )
    .bind(&des_clone.desafio_id)
    .fetch_one(&b.eventos)
    .await?
    .try_get("codigo_resultado")?;
    assert_eq!(cod_evento, "passkey_clone_detectado");

    Ok(())
}

#[tokio::test]
async fn t09_regressao_f_upsert_inscricao_push_sem_duplicar_entregas() -> Res {
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;
    let cofre = Cofre::novo(CHAVE_COFRE_TESTE);

    let ap_ios = parear_aparelho_operacao_teste(
        &b,
        "leo",
        "iPhone Pro",
        PlataformaCliente::Ios,
        40,
        AGORA_BASE,
    )
    .await?;

    let tok_v1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let tok_v2 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    let id1 = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_ios),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: tok_v1,
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;

    // Simula quarentena antiga para provar que o re-registro reativa e zera o estado.
    sqlx::query("UPDATE push_inscricoes SET ativa = 0 WHERE id = ?")
        .bind(&id1)
        .execute(&b.nucleo)
        .await?;
    sqlx::query(
        "UPDATE push_inscricoes_estado \
            SET falhas_consecutivas = 10, proxima_tentativa_em = ?, quarentena_em = ?, motivo_quarentena = '410' \
          WHERE inscricao_id = ?",
    )
    .bind(AGORA_BASE + 999)
    .bind(AGORA_BASE + 11)
    .bind(&id1)
    .execute(&b.nucleo)
    .await?;

    let id2 = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_ios),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: tok_v1,
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 12,
        },
    )
    .await?;
    let id3 = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_ios),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: tok_v2,
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 13,
        },
    )
    .await?;

    assert_eq!(id1, id2);
    assert_eq!(id2, id3);

    let ativas: i64 =
        sqlx::query("SELECT COUNT(*) AS c FROM push_inscricoes WHERE pessoa = 'leo' AND ativa = 1")
            .fetch_one(&b.nucleo)
            .await?
            .try_get("c")?;
    assert_eq!(ativas, 1);

    let est = sqlx::query(
        "SELECT falhas_consecutivas, proxima_tentativa_em, quarentena_em, motivo_quarentena \
           FROM push_inscricoes_estado WHERE inscricao_id = ?",
    )
    .bind(&id1)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(est.try_get::<i64, _>("falhas_consecutivas")?, 0);
    assert_eq!(est.try_get::<i64, _>("proxima_tentativa_em")?, 0);
    assert_eq!(est.try_get::<Option<i64>, _>("quarentena_em")?, None);
    assert_eq!(est.try_get::<String, _>("motivo_quarentena")?, "");

    struct ContadorEnvio {
        destinos: Mutex<Vec<String>>,
    }
    impl EnviadorPush for ContadorEnvio {
        fn enviar(
            &self,
            _canal: CanalPush,
            destino: &str,
            _envelope: &EnvelopePushProvedor,
            _collapse_id: Option<&str>,
        ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
            if let Ok(mut g) = self.destinos.lock() {
                g.push(destino.to_owned());
            }
            Ok(ResultadoEnvioPush::Enviado { codigo_http: 200 })
        }
    }

    let contador = ContadorEnvio {
        destinos: Mutex::new(Vec::new()),
    };
    let payload = registrar_aviso_push(
        &b.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Duvida,
            recurso_tipo: "duvida".to_owned(),
            recurso_id: "d-f".to_owned(),
            seq_evento: 1,
            contador_pendentes: 1,
            titulo_curto: "Dúvida F".to_owned(),
            resumo_seguro: "Sem duplicação".to_owned(),
            rota_relativa: "/duvidas/d-f".to_owned(),
            ttl_s: 3_600,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await?;

    let rel = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &contador,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload,
            recurso_tipo: "duvida",
            recurso_id: "d-f",
            chave_dedup: "dedup-f",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 21,
        },
    )
    .await?;

    assert_eq!(rel.enviados, 1);
    let destinos = contador.destinos.lock().map_err(|_| "lock")?.clone();
    assert_eq!(destinos, vec![tok_v2.to_owned()]);
    Ok(())
}

#[tokio::test]
async fn t10_regressao_c_passkey_usa_relogio_do_servidor() -> Res {
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;
    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let config = ConfigWebAuthn {
        rp_id: "portal.exemplo.com".to_owned(),
        rp_name: "Empresa Exemplo".to_owned(),
        origens_permitidas: vec!["https://portal.exemplo.com".to_owned()],
        ttl_cerimonia_s: 30,
    };

    let (op_reg, enc_reg) =
        iniciar_registro_passkey(&config, &cofre, "leo", "Leonardo", &[], AGORA_BASE)?;
    let (p256_sk, _) = gerar_chave_p256_pem_teste()?;
    let cred_id = b"cred-c-relogio";
    let cose =
        codificar_cose_es256_cbor(p256_sk.verifying_key().to_encoded_point(false).as_bytes())?;
    let ad_reg = construir_auth_data_registro(
        &config.rp_id,
        FLAG_UP | FLAG_UV | FLAG_AT,
        1,
        cred_id,
        &cose,
    );
    let att = codificar_attestation_object_none_cbor(&ad_reg)?;
    let cd_reg = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": op_reg.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let passkey = concluir_registro_passkey(
        &config,
        &cofre,
        "leo",
        &enc_reg,
        &RespostaRegistroPasskey {
            credential_id_b64url: b64url_codificar(cred_id),
            client_data_json_b64url: b64url_codificar(&cd_reg),
            attestation_object_b64url: b64url_codificar(&att),
        },
        AGORA_BASE + 1,
    )?;

    let verificador = VerificadorPasskeyNivel3::novo(config.clone(), Arc::clone(&cofre))?;
    verificador.registrar_passkey(passkey.clone())?;

    let item = ItemAcaoNivel3 {
        metodo: MetodoMutacaoHttp::Post,
        rota_canonica: "/api/v1/subir/executar".to_owned(),
        payload: serde_json::json!({"id": 7}),
        resumo_humano: "Subir 7".to_owned(),
    };
    let des_n3 = criar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: None,
            origem_http: "https://portal.exemplo.com".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: "subir_c".to_owned(),
            itens: vec![item.clone()],
            exige_fator_forte: true,
            ttl_s: 120,
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;

    // Cerimônia WebAuthn iniciada em T+10 com TTL 30s -> vence em T+40.
    let (op_auth, enc_auth) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        std::slice::from_ref(&passkey.credencial_id_b64url),
        Some(VinculoNivel3Passkey {
            desafio_id: des_n3.desafio_id.clone(),
            acao_hash_sha256: des_n3.acao_hash_sha256.clone(),
        }),
        AGORA_BASE + 10,
    )?;
    let resp_auth = assinar_passkey_es256(
        &p256_sk,
        cred_id,
        &config.rp_id,
        "https://portal.exemplo.com",
        &op_auth.challenge,
        FLAG_UP | FLAG_UV,
        2,
        false,
    )?;

    // Cliente tenta injetar `agora_s` atrasado (T+15) no JSON quando o servidor está em T+70.
    let prova_com_relogio_forjado = serde_json::to_vec(&serde_json::json!({
        "estado_webauthn_enc": enc_auth,
        "resposta": resp_auth,
        "agora_s": AGORA_BASE + 15,
    }))?;

    let err = confirmar_desafio_nivel3(
        &b.nucleo,
        &b.eventos,
        &verificador,
        PedidoConfirmarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_confirmador_id: None,
            desafio_id: des_n3.desafio_id.clone(),
            acao_codigo: "subir_c".to_owned(),
            itens_executados: vec![item],
            fator: FatorNivel3::Passkey,
            prova: ProvaFatorNivel3 {
                credencial_id: passkey.credencial_id_b64url,
                assinatura_ou_codigo: prova_com_relogio_forjado,
                verificacao_usuario_presente: true,
            },
            agora_s: AGORA_BASE + 70,
        },
    )
    .await
    .err()
    .ok_or("cerimônia vencida pelo relógio do servidor deveria falhar")?;

    assert_eq!(err.status, 401);
    assert_eq!(
        err.detalhes
            .as_ref()
            .and_then(|d| d.get("motivo"))
            .and_then(|v| v.as_str()),
        Some("webauthn_cerimonia_expirada")
    );
    Ok(())
}

#[tokio::test]
async fn t11_regressao_d_challenge_uso_unico_signcount_zero() -> Res {
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;
    let cofre = Cofre::novo(CHAVE_COFRE_TESTE);
    let config = ConfigWebAuthn {
        rp_id: "portal.exemplo.com".to_owned(),
        rp_name: "Empresa Exemplo".to_owned(),
        origens_permitidas: vec!["https://portal.exemplo.com".to_owned()],
        ttl_cerimonia_s: 120,
    };

    // Passkey sincronizada Ed25519 com signCount = 0 no registro e na asserção.
    let (op_reg, enc_reg) =
        iniciar_registro_passkey(&config, &cofre, "leo", "Leonardo", &[], AGORA_BASE)?;
    let ed_sk = EdSigningKey::from_bytes(&[0x7Au8; 32]);
    let cose_ed = codificar_cose_ed25519_cbor(ed_sk.verifying_key().as_bytes())?;
    let cred_id = b"cred-sync-sc0";
    let ad_reg = construir_auth_data_registro(
        &config.rp_id,
        FLAG_UP | FLAG_UV | FLAG_AT,
        0,
        cred_id,
        &cose_ed,
    );
    let att = codificar_attestation_object_none_cbor(&ad_reg)?;
    let cd_reg = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": op_reg.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let passkey = concluir_registro_passkey(
        &config,
        &cofre,
        "leo",
        &enc_reg,
        &RespostaRegistroPasskey {
            credential_id_b64url: b64url_codificar(cred_id),
            client_data_json_b64url: b64url_codificar(&cd_reg),
            attestation_object_b64url: b64url_codificar(&att),
        },
        AGORA_BASE + 1,
    )?;

    let (op_auth, enc_auth) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        std::slice::from_ref(&passkey.credencial_id_b64url),
        None,
        AGORA_BASE + 10,
    )?;
    let cd_get = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": op_auth.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let ad_get = construir_auth_data_asserto(&config.rp_id, FLAG_UP | FLAG_UV, 0);
    let mut msg = Vec::with_capacity(ad_get.len() + 32);
    msg.extend_from_slice(&ad_get);
    msg.extend_from_slice(Sha256::digest(&cd_get).as_slice());
    let sig = ed_sk.sign(&msg);
    let resp = RespostaAutenticacaoPasskey {
        credential_id_b64url: b64url_codificar(cred_id),
        client_data_json_b64url: b64url_codificar(&cd_get),
        authenticator_data_b64url: b64url_codificar(&ad_get),
        signature_b64url: b64url_codificar(&sig.to_bytes()),
    };

    // 1) Consumo em memória (RegistroChallengesWebAuthn): 1ª passa, replay imediato dá 409.
    let reg = RegistroChallengesWebAuthn::novo();
    let r1 = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg,
        "leo",
        &enc_auth,
        std::slice::from_ref(&passkey),
        &resp,
        None,
        AGORA_BASE + 20,
    )?;
    assert_eq!(r1.novo_sign_count, 0);

    let err_replay_mem = concluir_autenticacao_passkey(
        &config,
        &cofre,
        &reg,
        "leo",
        &enc_auth,
        std::slice::from_ref(&passkey),
        &resp,
        None,
        AGORA_BASE + 50,
    );
    assert!(
        matches!(err_replay_mem, Err(e) if e.status == 409 && e.codigo == "webauthn_challenge_ja_usado")
    );

    // 2) Consumo atômico durável em SQLite (`webauthn_challenges_consumidos`): 1ª passa, replay dá 409.
    let r_db = concluir_autenticacao_passkey_atomica(
        &b.nucleo,
        &config,
        &cofre,
        "leo",
        &enc_auth,
        std::slice::from_ref(&passkey),
        &resp,
        None,
        AGORA_BASE + 20,
    )
    .await?;
    assert_eq!(r_db.novo_sign_count, 0);

    let err_replay_db = concluir_autenticacao_passkey_atomica(
        &b.nucleo,
        &config,
        &cofre,
        "leo",
        &enc_auth,
        std::slice::from_ref(&passkey),
        &resp,
        None,
        AGORA_BASE + 50,
    )
    .await;
    assert!(
        matches!(err_replay_db, Err(e) if e.status == 409 && e.codigo == "webauthn_challenge_ja_usado")
    );

    let gravados: i64 = sqlx::query("SELECT COUNT(*) AS c FROM webauthn_challenges_consumidos")
        .fetch_one(&b.nucleo)
        .await?
        .try_get("c")?;
    assert_eq!(gravados, 1);

    // 3) M1-WIRE-1b-a: ordem Z13b com o consumo durável (`consumir_autenticacao_passkey_atomica`):
    // validar sem consumir → (política de quem chama) → consumir em memória e no banco. Depois de
    // um "reinício" (registro em memória novo), a mesma asserção segue barrada pelo banco.
    let (op_auth2, enc_auth2) = iniciar_autenticacao_passkey(
        &config,
        &cofre,
        "leo",
        std::slice::from_ref(&passkey.credencial_id_b64url),
        None,
        AGORA_BASE + 60,
    )?;
    let cd_get2 = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": op_auth2.challenge,
        "origin": "https://portal.exemplo.com",
    }))?;
    let mut msg2 = Vec::with_capacity(ad_get.len() + 32);
    msg2.extend_from_slice(&ad_get);
    msg2.extend_from_slice(Sha256::digest(&cd_get2).as_slice());
    let resp2 = RespostaAutenticacaoPasskey {
        credential_id_b64url: b64url_codificar(cred_id),
        client_data_json_b64url: b64url_codificar(&cd_get2),
        authenticator_data_b64url: b64url_codificar(&ad_get),
        signature_b64url: b64url_codificar(&ed_sk.sign(&msg2).to_bytes()),
    };
    let validar2 = |agora: i64| {
        validar_autenticacao_passkey_sem_consumir(
            &config,
            &cofre,
            "leo",
            &enc_auth2,
            std::slice::from_ref(&passkey),
            &resp2,
            None,
            agora,
        )
    };
    let reg_antes = RegistroChallengesWebAuthn::novo();
    let ok2 = consumir_autenticacao_passkey_atomica(
        &b.nucleo,
        &reg_antes,
        validar2(AGORA_BASE + 61)?,
        AGORA_BASE + 61,
    )
    .await?;
    assert_eq!(ok2.pessoa, "leo");
    // Mesmo processo: barrado já na memória.
    let replay_mem = consumir_autenticacao_passkey_atomica(
        &b.nucleo,
        &reg_antes,
        validar2(AGORA_BASE + 62)?,
        AGORA_BASE + 62,
    )
    .await;
    assert!(
        matches!(replay_mem, Err(ref e) if e.status == 409 && e.codigo == "webauthn_challenge_ja_usado"),
        "{replay_mem:?}"
    );
    // "Reinício": memória vazia; o banco barra.
    let reg_depois = RegistroChallengesWebAuthn::novo();
    let replay_db = consumir_autenticacao_passkey_atomica(
        &b.nucleo,
        &reg_depois,
        validar2(AGORA_BASE + 63)?,
        AGORA_BASE + 63,
    )
    .await;
    assert!(
        matches!(replay_db, Err(ref e) if e.status == 409 && e.codigo == "webauthn_challenge_ja_usado"),
        "{replay_db:?}"
    );
    // Cerimônia vencida entre validar e consumir: 410 sem gravar nada.
    let vencida = consumir_autenticacao_passkey_atomica(
        &b.nucleo,
        &RegistroChallengesWebAuthn::novo(),
        validar2(AGORA_BASE + 64)?,
        AGORA_BASE + 60 + 10_000,
    )
    .await;
    assert!(
        matches!(vencida, Err(ref e) if e.status == 410 && e.codigo == "webauthn_cerimonia_expirada"),
        "{vencida:?}"
    );
    let gravados: i64 = sqlx::query("SELECT COUNT(*) AS c FROM webauthn_challenges_consumidos")
        .fetch_one(&b.nucleo)
        .await?
        .try_get("c")?;
    assert_eq!(gravados, 2);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t12_regressao_e_erro_credencial_provedor_invalida_cache_e_nao_quarentena() -> Res {
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;
    let cofre = Cofre::novo(CHAVE_COFRE_TESTE);

    // 1) APNs 403 InvalidProviderToken -> não pune inscrição, invalida cache JWT, permite retry imediato.
    let ap_ios = parear_aparelho_operacao_teste(
        &b,
        "leo",
        "iPhone E",
        PlataformaCliente::Ios,
        50,
        AGORA_BASE,
    )
    .await?;
    let insc_ios = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_ios),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;

    let (_sk, pem_apns) = gerar_chave_p256_pem_teste()?;
    let ServidorMockTls {
        endpoint: ep_apns,
        capturadas: capt_apns,
        handle: srv_apns,
    } = subir_servidor_mock_tls(
        "apns-e.teste.local",
        true,
        vec![
            RespostaProgramada {
                status: 403,
                headers: vec![],
                corpo: br#"{"reason":"InvalidProviderToken"}"#.to_vec(),
            },
            RespostaProgramada {
                status: 200,
                headers: vec![],
                corpo: Vec::new(),
            },
        ],
    )
    .await?;

    let cliente_apns = ClienteApns::novo(ConfigApns {
        team_id: "TEAM123456".to_owned(),
        key_id: "KEY1234567".to_owned(),
        topico_bundle_id: "br.exemplo.nucleo".to_owned(),
        chave_p8_pem: pem_apns,
        ambiente: AmbienteApns::Sandbox,
        timeout_ms: 5_000,
        expiracao_segundos_relativa: None,
        endpoint_loopback_teste: Some(ep_apns),
    })?;

    let payload_e = registrar_aviso_push(
        &b.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Aviso,
            recurso_tipo: "aviso".to_owned(),
            recurso_id: "av-e1".to_owned(),
            seq_evento: 1,
            contador_pendentes: 1,
            titulo_curto: "Aviso E1".to_owned(),
            resumo_seguro: "Teste credencial APNs".to_owned(),
            rota_relativa: "/avisos/av-e1".to_owned(),
            ttl_s: 3_600,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await?;

    let rel_403 = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &cliente_apns,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_e.clone(),
            recurso_tipo: "aviso",
            recurso_id: "av-e1",
            chave_dedup: "dedup-e-apns",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 21,
        },
    )
    .await?;

    assert_eq!(rel_403.falhas_provedor, 1);
    assert_eq!(rel_403.falhas_temporarias, 0);
    assert_eq!(rel_403.removidos_410, 0);
    assert_eq!(rel_403.alertas_provedor.len(), 1);
    assert_eq!(rel_403.alertas_provedor[0].codigo_http, 403);
    assert_eq!(rel_403.alertas_provedor[0].motivo, "InvalidProviderToken");

    let row_apns = sqlx::query(
        "SELECT i.ativa, e.falhas_consecutivas, e.proxima_tentativa_em, e.quarentena_em \
           FROM push_inscricoes i \
           JOIN push_inscricoes_estado e ON e.inscricao_id = i.id \
          WHERE i.id = ?",
    )
    .bind(&insc_ios)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(row_apns.try_get::<i64, _>("ativa")?, 1);
    assert_eq!(row_apns.try_get::<i64, _>("falhas_consecutivas")?, 0);
    assert_eq!(row_apns.try_get::<i64, _>("proxima_tentativa_em")?, 0);
    assert_eq!(row_apns.try_get::<Option<i64>, _>("quarentena_em")?, None);

    // Aguarda 1,1 s para o novo JWT ES256 ter `iat` distinto após a invalidação do cache no 403.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

    let rel_ok = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &cliente_apns,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_e,
            recurso_tipo: "aviso",
            recurso_id: "av-e1",
            chave_dedup: "dedup-e-apns",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 22,
        },
    )
    .await?;
    assert_eq!(rel_ok.enviados, 1);

    let snap_apns = capt_apns.lock().map_err(|_| "lock")?.clone();
    assert_eq!(snap_apns.len(), 2);
    assert_ne!(
        snap_apns[0].header("authorization"),
        snap_apns[1].header("authorization"),
        "403 InvalidProviderToken deve invalidar o cache JWT APNs"
    );
    srv_apns.abort();

    // 2) FCM 401 UNAUTHENTICATED -> invalida cache OAuth2, não pune inscrição e refaz troca /token.
    let b2 = abrir_bancos_teste().await?;
    inserir_conta_teste(&b2.nucleo, "leo", "administrador").await?;
    let ap_and = parear_aparelho_operacao_teste(
        &b2,
        "leo",
        "Android E",
        PlataformaCliente::Android,
        60,
        AGORA_BASE,
    )
    .await?;
    let insc_fcm = registrar_inscricao_push(
        &b2.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_and),
            sessao_web_hash: None,
            canal: CanalPush::Fcm,
            destino_claro: "fcm_token_android_regressao_e_401",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;

    let rsa_pem = gerar_chave_rsa_pkcs8_pem_teste()?;
    let ServidorMockTls {
        endpoint: ep_oauth,
        capturadas: capt_oauth,
        handle: srv_oauth,
    } = subir_servidor_mock_tls(
        "oauth-e.teste.local",
        false,
        vec![
            RespostaProgramada {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                corpo: br#"{"access_token":"ya29.tok-expirado-1","expires_in":3600}"#.to_vec(),
            },
            RespostaProgramada {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                corpo: br#"{"access_token":"ya29.tok-renovado-2","expires_in":3600}"#.to_vec(),
            },
        ],
    )
    .await?;
    let ServidorMockTls {
        endpoint: ep_fcm,
        capturadas: capt_fcm,
        handle: srv_fcm,
    } = subir_servidor_mock_tls(
        "fcm-e.teste.local",
        false,
        vec![
            RespostaProgramada {
                status: 401,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                corpo: br#"{"error":{"code":401,"status":"UNAUTHENTICATED"}}"#.to_vec(),
            },
            RespostaProgramada {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                corpo: br#"{"name":"projects/nucleo-prod/messages/ok-2"}"#.to_vec(),
            },
        ],
    )
    .await?;

    let cliente_fcm = ClienteFcm::novo(ConfigFcm {
        project_id: "nucleo-prod".to_owned(),
        client_email: "push@nucleo-prod.iam.gserviceaccount.com".to_owned(),
        chave_privada_pkcs8_pem: rsa_pem,
        timeout_ms: 5_000,
        endpoint_oauth_loopback_teste: Some(ep_oauth),
        endpoint_fcm_loopback_teste: Some(ep_fcm),
    })?;

    let payload_fcm = registrar_aviso_push(
        &b2.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Aviso,
            recurso_tipo: "aviso".to_owned(),
            recurso_id: "av-e2".to_owned(),
            seq_evento: 1,
            contador_pendentes: 1,
            titulo_curto: "Aviso E2".to_owned(),
            resumo_seguro: "Teste credencial FCM".to_owned(),
            rota_relativa: "/avisos/av-e2".to_owned(),
            ttl_s: 3_600,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await?;

    let rel_fcm_401 = enviar_push_neutro(
        &b2.nucleo,
        &b2.eventos,
        &cofre,
        &cliente_fcm,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_fcm.clone(),
            recurso_tipo: "aviso",
            recurso_id: "av-e2",
            chave_dedup: "dedup-e-fcm",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 21,
        },
    )
    .await?;
    assert_eq!(rel_fcm_401.falhas_provedor, 1);
    assert_eq!(rel_fcm_401.falhas_temporarias, 0);
    assert_eq!(rel_fcm_401.alertas_provedor[0].codigo_http, 401);

    let falhas_fcm: i64 = sqlx::query(
        "SELECT falhas_consecutivas FROM push_inscricoes_estado WHERE inscricao_id = ?",
    )
    .bind(&insc_fcm)
    .fetch_one(&b2.nucleo)
    .await?
    .try_get("falhas_consecutivas")?;
    assert_eq!(falhas_fcm, 0);

    let rel_fcm_ok = enviar_push_neutro(
        &b2.nucleo,
        &b2.eventos,
        &cofre,
        &cliente_fcm,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_fcm,
            recurso_tipo: "aviso",
            recurso_id: "av-e2",
            chave_dedup: "dedup-e-fcm",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 22,
        },
    )
    .await?;
    assert_eq!(rel_fcm_ok.enviados, 1);

    let snap_oauth = capt_oauth.lock().map_err(|_| "lock")?.clone();
    assert_eq!(
        snap_oauth.len(),
        2,
        "401 no FCM deve invalidar o cache OAuth2 e solicitar novo access_token"
    );
    let snap_fcm = capt_fcm.lock().map_err(|_| "lock")?.clone();
    assert_eq!(
        snap_fcm[1].header("authorization"),
        Some("Bearer ya29.tok-renovado-2")
    );
    srv_oauth.abort();
    srv_fcm.abort();

    // 3) Higiene Obs. 4: Debug de InscricaoWebPush redige endpoint e auth.
    let insc_debug = InscricaoWebPush {
        endpoint: "https://push.exemplo.com/segredo-url-capacidade-123".to_owned(),
        keys: ChavesInscricaoWebPush {
            p256dh: "chave-pub-teste".to_owned(),
            auth: "segredo-auth-super-sensivel".to_owned(),
        },
    };
    let dbg_str = format!("{insc_debug:?}");
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains("segredo-url-capacidade-123"));
    assert!(!dbg_str.contains("segredo-auth-super-sensivel"));

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t13_regressao_g1_fcm_sender_id_mismatch_preserva_oauth_e_quarentena_na_10a() -> Res {
    let cofre = Cofre::novo(CHAVE_COFRE_TESTE);
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;

    let ap_ok = parear_aparelho_operacao_teste(
        &b,
        "leo",
        "Android G1 OK",
        PlataformaCliente::Android,
        61,
        AGORA_BASE,
    )
    .await?;
    let ap_mismatch = parear_aparelho_operacao_teste(
        &b,
        "leo",
        "Android G1 Outro Projeto",
        PlataformaCliente::Android,
        62,
        AGORA_BASE + 1,
    )
    .await?;

    let insc_ok = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_ok),
            sessao_web_hash: None,
            canal: CanalPush::Fcm,
            destino_claro: "fcm_token_android_g1_valido",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;
    let insc_mismatch = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_mismatch),
            sessao_web_hash: None,
            canal: CanalPush::Fcm,
            destino_claro: "fcm_token_android_g1_sender_mismatch",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 11,
        },
    )
    .await?;

    let rsa_pem = gerar_chave_rsa_pkcs8_pem_teste()?;
    let ServidorMockTls {
        endpoint: ep_oauth,
        capturadas: capt_oauth,
        handle: srv_oauth,
    } = subir_servidor_mock_tls(
        "oauth-g1.teste.local",
        false,
        vec![RespostaProgramada {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            corpo: br#"{"access_token":"ya29.tok-g1-cache","expires_in":3600}"#.to_vec(),
        }],
    )
    .await?;

    // O envio vai da inscrição de `atualizado_em` mais recente para a mais antiga (revisão
    // ), e entrega bem-sucedida atualiza `atualizado_em`. Na 1ª rodada a de outro projeto
    // (registrada em +11) sai antes da saudável (+10); da 2ª em diante a saudável, que acabou de
    // entregar, sai primeiro. As respostas do mock seguem essa ordem.
    let mut respostas_fcm = Vec::with_capacity(21);
    for rodada in 1..=10u32 {
        let ok = RespostaProgramada {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            corpo: format!(r#"{{"name":"projects/nucleo-prod/messages/g1-ok-{rodada}"}}"#)
                .into_bytes(),
        };
        let mismatch = RespostaProgramada {
            status: 403,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            corpo: br#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"SENDER_ID_MISMATCH"}]}}"#.to_vec(),
        };
        if rodada == 1 {
            respostas_fcm.push(mismatch);
            respostas_fcm.push(ok);
        } else {
            respostas_fcm.push(ok);
            respostas_fcm.push(mismatch);
        }
    }
    respostas_fcm.push(RespostaProgramada {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        corpo: br#"{"name":"projects/nucleo-prod/messages/g1-ok-11"}"#.to_vec(),
    });

    let ServidorMockTls {
        endpoint: ep_fcm,
        capturadas: capt_fcm,
        handle: srv_fcm,
    } = subir_servidor_mock_tls("fcm-g1.teste.local", false, respostas_fcm).await?;

    let cliente_fcm = ClienteFcm::novo(ConfigFcm {
        project_id: "nucleo-prod".to_owned(),
        client_email: "push@nucleo-prod.iam.gserviceaccount.com".to_owned(),
        chave_privada_pkcs8_pem: rsa_pem,
        timeout_ms: 5_000,
        endpoint_oauth_loopback_teste: Some(ep_oauth),
        endpoint_fcm_loopback_teste: Some(ep_fcm),
    })?;

    for rodada in 1..=10i64 {
        let agora_r = AGORA_BASE + 100 + rodada * 4_000;
        let rec_id = format!("av-g1-{rodada}");
        let dedup = format!("dedup-g1-{rodada}");
        let payload = registrar_aviso_push(
            &b.nucleo,
            PedidoRegistrarAvisoPush {
                pessoa: "leo".to_owned(),
                categoria: CategoriaPush::Aviso,
                recurso_tipo: "aviso".to_owned(),
                recurso_id: rec_id.clone(),
                seq_evento: u64::try_from(rodada)?,
                contador_pendentes: 1,
                titulo_curto: "Aviso G1".to_owned(),
                resumo_seguro: "Regressão SENDER_ID_MISMATCH".to_owned(),
                rota_relativa: format!("/avisos/{rec_id}"),
                ttl_s: 3_600,
                agora_s: agora_r,
            },
        )
        .await?;

        let rel = enviar_push_neutro(
            &b.nucleo,
            &b.eventos,
            &cofre,
            &cliente_fcm,
            PedidoRoteamentoPush {
                pessoa: "leo",
                payload,
                recurso_tipo: "aviso",
                recurso_id: &rec_id,
                chave_dedup: &dedup,
                collapse_id: None,
                excluir_aparelho_id: None,
                deslocamento_fuso_min: 0,
                agora_s: agora_r + 1,
            },
        )
        .await?;
        assert_eq!(rel.enviados, 1, "rodada {rodada}: inscrição válida entrega");
        assert_eq!(
            rel.falhas_temporarias, 1,
            "rodada {rodada}: SENDER_ID_MISMATCH conta como falha temporária"
        );
        assert_eq!(
            rel.falhas_provedor, 0,
            "rodada {rodada}: SENDER_ID_MISMATCH não é falha de credencial do servidor"
        );
        assert!(
            rel.alertas_provedor.is_empty(),
            "rodada {rodada}: zero AlertaCredencialProvedor para SENDER_ID_MISMATCH"
        );
        assert_eq!(rel.removidos_410, 0);
    }

    let row_mismatch = sqlx::query(
        "SELECT i.ativa, e.falhas_consecutivas, e.quarentena_em \
         FROM push_inscricoes i \
         JOIN push_inscricoes_estado e ON e.inscricao_id = i.id \
         WHERE i.id = ?",
    )
    .bind(&insc_mismatch)
    .fetch_one(&b.nucleo)
    .await?;
    let ativa_mismatch: i64 = row_mismatch.try_get("ativa")?;
    let falhas_mismatch: i64 = row_mismatch.try_get("falhas_consecutivas")?;
    let quarentena_mismatch: Option<i64> = row_mismatch.try_get("quarentena_em")?;
    assert_eq!(
        ativa_mismatch, 0,
        "inscrição SENDER_ID_MISMATCH entra em quarentena na 10ª falha"
    );
    assert_eq!(falhas_mismatch, 10);
    assert!(quarentena_mismatch.is_some());

    let row_ok = sqlx::query(
        "SELECT i.ativa, e.falhas_consecutivas, e.quarentena_em \
         FROM push_inscricoes i \
         JOIN push_inscricoes_estado e ON e.inscricao_id = i.id \
         WHERE i.id = ?",
    )
    .bind(&insc_ok)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(row_ok.try_get::<i64, _>("ativa")?, 1);
    assert_eq!(row_ok.try_get::<i64, _>("falhas_consecutivas")?, 0);
    assert!(row_ok.try_get::<Option<i64>, _>("quarentena_em")?.is_none());

    // 11ª rodada: apenas a inscrição saudável recebe push (a de outro projeto já saiu em quarentena).
    let agora_11 = AGORA_BASE + 100 + 11 * 4_000;
    let payload_11 = registrar_aviso_push(
        &b.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Aviso,
            recurso_tipo: "aviso".to_owned(),
            recurso_id: "av-g1-11".to_owned(),
            seq_evento: 11,
            contador_pendentes: 1,
            titulo_curto: "Aviso G1 11".to_owned(),
            resumo_seguro: "Após quarentena".to_owned(),
            rota_relativa: "/avisos/av-g1-11".to_owned(),
            ttl_s: 3_600,
            agora_s: agora_11,
        },
    )
    .await?;
    let rel_11 = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &cliente_fcm,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload_11,
            recurso_tipo: "aviso",
            recurso_id: "av-g1-11",
            chave_dedup: "dedup-g1-11",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: agora_11 + 1,
        },
    )
    .await?;
    assert_eq!(rel_11.enviados, 1);
    assert_eq!(rel_11.falhas_temporarias, 0);
    assert_eq!(rel_11.falhas_provedor, 0);
    assert!(rel_11.alertas_provedor.is_empty());

    let snap_oauth = capt_oauth.lock().map_err(|_| "lock")?.clone();
    assert_eq!(
        snap_oauth.len(),
        1,
        "SENDER_ID_MISMATCH não pode invalidar o cache OAuth2 (1 única troca /token)"
    );
    let snap_fcm = capt_fcm.lock().map_err(|_| "lock")?.clone();
    assert_eq!(snap_fcm.len(), 21);

    srv_oauth.abort();
    srv_fcm.abort();
    Ok(())
}

struct EnviadorErroDesconhecidoNaoRepetivel;

impl EnviadorPush for EnviadorErroDesconhecidoNaoRepetivel {
    fn enviar(
        &self,
        _canal: CanalPush,
        _destino: &str,
        _envelope: &EnvelopePushProvedor,
        _collapse_id: Option<&str>,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        Err(ErroClienteNativo::novo(
            418,
            "erro_provedor_desconhecido_futuro",
            "erro novo não repetível fora da allowlist de destino inválido",
            false,
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t14_regressao_g2_fcm_oauth_408_e_allowlist_destino_nao_desativam_inscricao() -> Res {
    let cofre = Cofre::novo(CHAVE_COFRE_TESTE);
    let b = abrir_bancos_teste().await?;
    inserir_conta_teste(&b.nucleo, "leo", "administrador").await?;

    let ap_and = parear_aparelho_operacao_teste(
        &b,
        "leo",
        "Android G2",
        PlataformaCliente::Android,
        63,
        AGORA_BASE,
    )
    .await?;
    let insc_fcm = registrar_inscricao_push(
        &b.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_and),
            sessao_web_hash: None,
            canal: CanalPush::Fcm,
            destino_claro: "fcm_token_android_g2_oauth_408",
            topico_app: "br.exemplo.nucleo",
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;

    let rsa_pem = gerar_chave_rsa_pkcs8_pem_teste()?;
    let ServidorMockTls {
        endpoint: ep_oauth,
        capturadas: capt_oauth,
        handle: srv_oauth,
    } = subir_servidor_mock_tls(
        "oauth-g2.teste.local",
        false,
        vec![
            RespostaProgramada {
                status: 408,
                headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
                corpo: b"Request Timeout".to_vec(),
            },
            RespostaProgramada {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                corpo: br#"{"access_token":"ya29.tok-g2-recuperado","expires_in":3600}"#.to_vec(),
            },
        ],
    )
    .await?;
    let ServidorMockTls {
        endpoint: ep_fcm,
        capturadas: capt_fcm,
        handle: srv_fcm,
    } = subir_servidor_mock_tls(
        "fcm-g2.teste.local",
        false,
        vec![RespostaProgramada {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            corpo: br#"{"name":"projects/nucleo-prod/messages/g2-ok"}"#.to_vec(),
        }],
    )
    .await?;

    let cliente_fcm = ClienteFcm::novo(ConfigFcm {
        project_id: "nucleo-prod".to_owned(),
        client_email: "push@nucleo-prod.iam.gserviceaccount.com".to_owned(),
        chave_privada_pkcs8_pem: rsa_pem,
        timeout_ms: 5_000,
        endpoint_oauth_loopback_teste: Some(ep_oauth),
        endpoint_fcm_loopback_teste: Some(ep_fcm),
    })?;

    let payload = registrar_aviso_push(
        &b.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Aviso,
            recurso_tipo: "aviso".to_owned(),
            recurso_id: "av-g2-1".to_owned(),
            seq_evento: 1,
            contador_pendentes: 1,
            titulo_curto: "Aviso G2".to_owned(),
            resumo_seguro: "Regressão OAuth2 408".to_owned(),
            rota_relativa: "/avisos/av-g2-1".to_owned(),
            ttl_s: 3_600,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await?;

    // Rodada 1: OAuth2 retorna HTTP 408 -> falha temporária, sem desativar inscrição e limpando dedup.
    let rel_r1 = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &cliente_fcm,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "aviso",
            recurso_id: "av-g2-1",
            chave_dedup: "dedup-g2-oauth-408",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 21,
        },
    )
    .await?;
    assert_eq!(rel_r1.enviados, 0);
    assert_eq!(rel_r1.removidos_410, 0);
    assert_eq!(rel_r1.falhas_temporarias, 1);
    assert_eq!(rel_r1.falhas_provedor, 0);

    let row_pos_r1 = sqlx::query(
        "SELECT i.ativa, e.falhas_consecutivas, e.quarentena_em \
         FROM push_inscricoes i \
         JOIN push_inscricoes_estado e ON e.inscricao_id = i.id \
         WHERE i.id = ?",
    )
    .bind(&insc_fcm)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(
        row_pos_r1.try_get::<i64, _>("ativa")?,
        1,
        "OAuth2 408 jamais pode desativar inscrição Android"
    );
    assert_eq!(row_pos_r1.try_get::<i64, _>("falhas_consecutivas")?, 1);
    assert!(
        row_pos_r1
            .try_get::<Option<i64>, _>("quarentena_em")?
            .is_none()
    );

    let dedup_restante: i64 = sqlx::query("SELECT COUNT(*) AS n FROM push_dedup_chaves")
        .fetch_one(&b.nucleo)
        .await?
        .try_get("n")?;
    assert_eq!(
        dedup_restante, 0,
        "falha temporária deve limpar dedup para retry"
    );

    // Rodada 2 (após backoff de 30s, mesma chave_dedup): OAuth2 retorna 200 e push é entregue.
    let rel_r2 = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &cliente_fcm,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "aviso",
            recurso_id: "av-g2-1",
            chave_dedup: "dedup-g2-oauth-408",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 21 + 35,
        },
    )
    .await?;
    assert_eq!(rel_r2.enviados, 1);
    assert_eq!(rel_r2.removidos_410, 0);
    assert_eq!(rel_r2.falhas_temporarias, 0);

    let row_pos_r2 = sqlx::query(
        "SELECT i.ativa, e.falhas_consecutivas \
         FROM push_inscricoes i \
         JOIN push_inscricoes_estado e ON e.inscricao_id = i.id \
         WHERE i.id = ?",
    )
    .bind(&insc_fcm)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(row_pos_r2.try_get::<i64, _>("ativa")?, 1);
    assert_eq!(row_pos_r2.try_get::<i64, _>("falhas_consecutivas")?, 0);

    let snap_oauth = capt_oauth.lock().map_err(|_| "lock")?.clone();
    assert_eq!(snap_oauth.len(), 2);
    let snap_fcm = capt_fcm.lock().map_err(|_| "lock")?.clone();
    assert_eq!(snap_fcm.len(), 1);
    srv_oauth.abort();
    srv_fcm.abort();

    // Fallback estrutural da allowlist fechada: erro desconhecido não-repetível nunca desativa inscrição.
    let rel_r3 = enviar_push_neutro(
        &b.nucleo,
        &b.eventos,
        &cofre,
        &EnviadorErroDesconhecidoNaoRepetivel,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload,
            recurso_tipo: "aviso",
            recurso_id: "av-g2-1",
            chave_dedup: "dedup-g2-desconhecido",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 120,
        },
    )
    .await?;
    assert_eq!(rel_r3.removidos_410, 0);
    assert_eq!(rel_r3.falhas_provedor, 1);
    assert_eq!(rel_r3.alertas_provedor.len(), 1);
    assert_eq!(
        rel_r3.alertas_provedor[0].motivo,
        "erro_provedor_desconhecido_futuro"
    );

    let ativa_pos_r3: i64 = sqlx::query("SELECT ativa FROM push_inscricoes WHERE id = ?")
        .bind(&insc_fcm)
        .fetch_one(&b.nucleo)
        .await?
        .try_get("ativa")?;
    assert_eq!(
        ativa_pos_r3, 1,
        "erro desconhecido fora da allowlist jamais pode desativar inscrição"
    );

    Ok(())
}
