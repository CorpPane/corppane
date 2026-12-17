#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use i2_comum::{TOK_ADM, TOK_ANA, TOK_SO_APPS, pedir, subir};
use serde_json::{Value, json};
use servico::api::ErroApi;
use servico::voz::{RespostaVozHttp, TransporteVoz, injetar_transporte_teste};

struct TransporteVozTeste;

impl TransporteVoz for TransporteVozTeste {
    fn enviar<'a>(
        &'a self,
        metodo: &'a str,
        url: &'a str,
        _content_type: &'a str,
        cabecalhos: Vec<(String, String)>,
        corpo: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<RespostaVozHttp, ErroApi>> + Send + 'a>> {
        let metodo = metodo.to_owned();
        let url = url.to_owned();
        Box::pin(async move {
            let tem = |nome: &str, val: &str| {
                cabecalhos
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case(nome) && v == val)
            };
            if url == "https://api.assemblyai.com/v2/upload" && metodo == "POST" {
                assert!(tem("Authorization", "aai-segredo-123456"));
                assert!(!corpo.is_empty());
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "application/json".to_owned(),
                    corpo: br#"{"upload_url":"https://cdn.assemblyai.com/u/1"}"#.to_vec(),
                });
            }
            if url == "https://api.assemblyai.com/v2/transcript" && metodo == "POST" {
                assert!(tem("Authorization", "aai-segredo-123456"));
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "application/json".to_owned(),
                    corpo: br#"{"id":"tr_1","status":"queued"}"#.to_vec(),
                });
            }
            if url == "https://api.assemblyai.com/v2/transcript/tr_1" && metodo == "GET" {
                assert!(tem("Authorization", "aai-segredo-123456"));
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "application/json".to_owned(),
                    corpo: json!({"id": "tr_1", "status": "completed", "text": "olá assembly"})
                        .to_string()
                        .into_bytes(),
                });
            }
            if url == "https://api.elevenlabs.io/v1/speech-to-text" && metodo == "POST" {
                assert!(tem("xi-api-key", "xi-eleven-chave-9876"));
                let txt = String::from_utf8_lossy(&corpo);
                assert!(txt.contains("scribe_v1"), "multipart faltou model_id");
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "application/json".to_owned(),
                    corpo: json!({"text": "olá elevenlabs"}).to_string().into_bytes(),
                });
            }
            if url.starts_with("https://api.elevenlabs.io/v1/text-to-speech/") && metodo == "POST" {
                assert!(tem("xi-api-key", "xi-eleven-chave-9876"));
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "audio/mpeg".to_owned(),
                    corpo: b"ID3-MP3-TESTE".to_vec(),
                });
            }
            panic!("chamada inesperada em TransporteVozTeste: {metodo} {url}");
        })
    }
}

async fn req_json(
    porta: u16,
    tok: &str,
    metodo: &str,
    caminho: &str,
    corpo: Option<&Value>,
) -> i2_comum::Resp {
    let mut cab = vec![("Authorization", format!("Bearer {tok}"))];
    if metodo != "GET" {
        cab.push(("X-Nucleo-Acao", "1".to_owned()));
    }
    let body_str = corpo.map(Value::to_string);
    pedir(porta, metodo, caminho, &cab, body_str.as_deref()).await
}

fn wav_valido() -> Vec<u8> {
    let mut wav = Vec::from(b"RIFF\x34\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x80\x3e\x00\x00\x00\x7d\x00\x00\x02\x00\x10\x00data\x10\x00\x00\x00".as_slice());
    wav.extend_from_slice(&[0u8; 16]);
    wav
}

async fn postar_wav_bruto(
    porta: u16,
    tok: &str,
    caminho: &str,
    extra_cab: &[(&str, &str)],
) -> i2_comum::Resp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let wav = wav_valido();
    let mut req = format!(
        "POST {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nAuthorization: Bearer {tok}\r\nX-Nucleo-Acao: 1\r\nContent-Type: audio/wav\r\nContent-Length: {}\r\n",
        wav.len()
    );
    for (k, v) in extra_cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta))
        .await
        .unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&wav).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let i = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..i]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs = std::collections::HashMap::new();
    for l in head.lines().skip(1) {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_insert_with(Vec::new)
                .push(v.trim().to_owned());
        }
    }
    i2_comum::Resp {
        status,
        cab: cabs,
        corpo: buf[i + 4..].to_vec(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_voz_cifra_chaves_cas_permissoes_e_permissions_policy() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    let r_so = req_json(amb.porta, TOK_SO_APPS, "GET", "/api/v1/config/voz", None).await;
    assert_eq!(r_so.status, 403);

    let r0 = req_json(amb.porta, TOK_ANA, "GET", "/api/v1/config/voz", None).await;
    assert_eq!(r0.status, 200);
    assert_eq!(r0.json()["etag"], "vz1");
    assert_eq!(r0.json()["stt"]["chave_configurada"], false);
    assert_eq!(r0.json()["tts"]["modo"], "navegador");

    let home0 = pedir(amb.porta, "GET", "/", &[], None).await;
    assert!(
        home0
            .h("permissions-policy")
            .unwrap_or_default()
            .contains("microphone=()"),
        "antes de ativar Voz, microfone segue desligado"
    );

    let put = json!({
        "stt": {
            "modo": "api",
            "provedor": "assemblyai",
            "modelo": "best",
            "nova_chave": "aai-segredo-123456"
        },
        "tts": {
            "modo": "navegador",
            "provedor": "navegador",
            "velocidade": 1.25
        },
        "idioma": "pt-BR",
        "pontuacao": true,
        "vocabulario": true,
        "atalho": "Alt+D",
        "auto_ler_respostas": false,
        "etag_base": "vz1"
    });
    let r_ana = req_json(amb.porta, TOK_ANA, "PUT", "/api/v1/config/voz", Some(&put)).await;
    assert_eq!(r_ana.status, 403);

    let r_ok = req_json(amb.porta, TOK_ADM, "PUT", "/api/v1/config/voz", Some(&put)).await;
    assert_eq!(r_ok.status, 200, "{}", String::from_utf8_lossy(&r_ok.corpo));
    let j = r_ok.json();
    assert_eq!(j["etag"], "vz2");
    assert_eq!(j["stt"]["provedor"], "assemblyai");
    assert_eq!(j["stt"]["chave_configurada"], true);
    assert_eq!(j["stt"]["chave_sufixo"], "…3456");
    assert!(
        !String::from_utf8_lossy(&r_ok.corpo).contains("aai-segredo-123456"),
        "nunca vaza chave na resposta"
    );

    let home1 = pedir(amb.porta, "GET", "/", &[], None).await;
    assert!(
        home1
            .h("permissions-policy")
            .unwrap_or_default()
            .contains("microphone=(self)"),
        "após ativar Voz, Permissions-Policy libera microfone no portal"
    );

    let r_cas = req_json(amb.porta, TOK_ADM, "PUT", "/api/v1/config/voz", Some(&put)).await;
    assert_eq!(r_cas.status, 409);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stt_assemblyai_e_elevenlabs_com_delegacao_ditado_e_tts_audio() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    // 1. AssemblyAI STT via /api/v1/voz/transcrever
    let put_aai = json!({
        "stt": {
            "modo": "api",
            "provedor": "assemblyai",
            "nova_chave": "aai-segredo-123456"
        },
        "tts": { "modo": "navegador", "provedor": "navegador", "velocidade": 1.0 },
        "idioma": "pt-BR",
        "etag_base": "vz1"
    });
    assert_eq!(
        req_json(
            amb.porta,
            TOK_ADM,
            "PUT",
            "/api/v1/config/voz",
            Some(&put_aai)
        )
        .await
        .status,
        200
    );

    let r_aai = postar_wav_bruto(amb.porta, TOK_ANA, "/api/v1/voz/transcrever", &[]).await;
    assert_eq!(
        r_aai.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_aai.corpo)
    );
    assert_eq!(r_aai.json()["texto"], "olá assembly");
    assert_eq!(r_aai.json()["motor_usado"], "assemblyai");

    // TTS no modo navegador devolve instrução JSON
    let r_nav = req_json(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/voz/falar",
        Some(&json!({ "texto": "Olá navegador" })),
    )
    .await;
    assert_eq!(r_nav.status, 200);
    assert_eq!(r_nav.json()["modo"], "navegador");

    // 2. Troca para ElevenLabs STT + TTS (herdando chave STT) + delegação por /api/v1/ditado/transcrever
    let put_11 = json!({
        "stt": {
            "modo": "api",
            "provedor": "elevenlabs",
            "modelo": "scribe_v1",
            "nova_chave": "xi-eleven-chave-9876"
        },
        "tts": {
            "modo": "api",
            "provedor": "elevenlabs",
            "modelo": "eleven_multilingual_v2",
            "voz": "EXAVITQu4vr4xnSDxMaL",
            "velocidade": 1.0
        },
        "idioma": "pt-BR",
        "etag_base": "vz2"
    });
    assert_eq!(
        req_json(
            amb.porta,
            TOK_ADM,
            "PUT",
            "/api/v1/config/voz",
            Some(&put_11)
        )
        .await
        .status,
        200
    );

    let r_dit = postar_wav_bruto(
        amb.porta,
        TOK_ANA,
        "/api/v1/ditado/transcrever",
        &[("Idempotency-Key", "voz-delegacao-eleven-0001")],
    )
    .await;
    assert_eq!(
        r_dit.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_dit.corpo)
    );
    assert_eq!(r_dit.json()["texto"], "olá elevenlabs");
    assert_eq!(r_dit.json()["motor_usado"], "elevenlabs");

    let r_tts = req_json(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/voz/falar",
        Some(&json!({ "texto": "Teste ElevenLabs" })),
    )
    .await;
    assert_eq!(r_tts.status, 200);
    assert_eq!(r_tts.h("content-type"), Some("audio/mpeg"));
    assert_eq!(r_tts.corpo, b"ID3-MP3-TESTE");
}
