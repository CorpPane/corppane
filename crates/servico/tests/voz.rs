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
                if tem("Authorization", "aai-falha-502") {
                    return Ok(RespostaVozHttp {
                        status: 502,
                        content_type: "application/json".to_owned(),
                        corpo: br#"{"error":"AssemblyAI indisponivel"}"#.to_vec(),
                    });
                }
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
                if tem("xi-api-key", "xi-eleven-falha-502") {
                    return Ok(RespostaVozHttp {
                        status: 502,
                        content_type: "application/json".to_owned(),
                        corpo: br#"{"detail":"ElevenLabs STT indisponivel"}"#.to_vec(),
                    });
                }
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
                if tem("xi-api-key", "xi-eleven-falha-502") {
                    return Ok(RespostaVozHttp {
                        status: 502,
                        content_type: "application/json".to_owned(),
                        corpo: br#"{"detail":"ElevenLabs TTS indisponivel"}"#.to_vec(),
                    });
                }
                assert!(tem("xi-api-key", "xi-eleven-chave-9876"));
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "audio/mpeg".to_owned(),
                    corpo: b"ID3-MP3-TESTE".to_vec(),
                });
            }
            if url == "https://api.openai.com/v1/audio/transcriptions" && metodo == "POST" {
                if tem("Authorization", "Bearer sk-openai-falha-502") {
                    return Ok(RespostaVozHttp {
                        status: 502,
                        content_type: "application/json".to_owned(),
                        corpo: br#"{"error":{"message":"OpenAI STT indisponivel"}}"#.to_vec(),
                    });
                }
                assert!(tem("Authorization", "Bearer sk-openai-chave-1234"));
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "application/json".to_owned(),
                    corpo: json!({"text": "olá openai"}).to_string().into_bytes(),
                });
            }
            if url == "https://api.openai.com/v1/audio/speech" && metodo == "POST" {
                if tem("Authorization", "Bearer sk-openai-falha-502") {
                    return Ok(RespostaVozHttp {
                        status: 502,
                        content_type: "application/json".to_owned(),
                        corpo: br#"{"error":{"message":"OpenAI TTS indisponivel"}}"#.to_vec(),
                    });
                }
                assert!(tem("Authorization", "Bearer sk-openai-chave-1234"));
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "audio/mpeg".to_owned(),
                    corpo: b"ID3-OPENAI-MP3".to_vec(),
                });
            }
            if url == "https://api.groq.com/openai/v1/audio/transcriptions" && metodo == "POST" {
                if tem("Authorization", "Bearer gsk-groq-falha-502") {
                    return Ok(RespostaVozHttp {
                        status: 502,
                        content_type: "application/json".to_owned(),
                        corpo: br#"{"error":{"message":"Groq indisponivel"}}"#.to_vec(),
                    });
                }
                assert!(tem("Authorization", "Bearer gsk-groq-chave-1234"));
                return Ok(RespostaVozHttp {
                    status: 200,
                    content_type: "application/json".to_owned(),
                    corpo: json!({"text": "olá groq"}).to_string().into_bytes(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_voz_catalogo_url_convite_e_metodos_preservam_chaves() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    let r0 = req_json(amb.porta, TOK_ANA, "GET", "/api/v1/config/voz", None).await;
    assert_eq!(r0.status, 200);
    let j0 = r0.json();
    let assembly_cat = j0["provedores_stt"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "assemblyai")
        .expect("assemblyai no catálogo STT");
    assert_eq!(
        assembly_cat["url_convite"],
        "https://assemblyai.cello.so/b73f5cpgioa"
    );
    assert_eq!(j0["stt"]["metodos"].as_array().unwrap().len(), 0);
    assert_eq!(j0["tts"]["metodos"].as_array().unwrap().len(), 0);

    let put1 = json!({
        "stt": {
            "modo": "api",
            "provedor": "assemblyai",
            "metodos": [
                {
                    "id": "m1",
                    "rotulo": "Assembly principal",
                    "provedor": "assemblyai",
                    "modelo": "best",
                    "ativo": true,
                    "nova_chave": "aai-segredo-123456"
                },
                {
                    "id": "m2",
                    "rotulo": "Eleven reserva",
                    "provedor": "elevenlabs",
                    "modelo": "scribe_v1",
                    "ativo": true,
                    "nova_chave": "xi-eleven-chave-9876"
                }
            ]
        },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "velocidade": 1.0,
            "metodos": [
                {
                    "id": "t1",
                    "rotulo": "OpenAI TTS",
                    "provedor": "openai",
                    "modelo": "gpt-4o-mini-tts",
                    "voz": "alloy",
                    "velocidade": 1.1,
                    "ativo": true,
                    "nova_chave": "sk-openai-chave-1234"
                },
                {
                    "id": "t2",
                    "rotulo": "Eleven TTS",
                    "provedor": "elevenlabs",
                    "modelo": "eleven_multilingual_v2",
                    "voz": "EXAVITQu4vr4xnSDxMaL",
                    "velocidade": 1.0,
                    "ativo": true
                }
            ]
        },
        "idioma": "pt-BR",
        "etag_base": "vz1"
    });
    let r1 = req_json(amb.porta, TOK_ADM, "PUT", "/api/v1/config/voz", Some(&put1)).await;
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.corpo));
    let txt1 = String::from_utf8_lossy(&r1.corpo);
    assert!(!txt1.contains("aai-segredo-123456"));
    assert!(!txt1.contains("xi-eleven-chave-9876"));
    assert!(!txt1.contains("sk-openai-chave-1234"));
    assert!(!txt1.contains("chave_enc"));

    let j1 = r1.json();
    assert_eq!(j1["stt"]["provedor"], "assemblyai");
    assert_eq!(j1["stt"]["chave_configurada"], true);
    assert_eq!(j1["stt"]["metodos"][0]["chave_configurada"], true);
    assert_eq!(j1["stt"]["metodos"][0]["chave_sufixo"], "…3456");
    assert_eq!(j1["stt"]["metodos"][1]["chave_configurada"], true);
    assert_eq!(j1["stt"]["metodos"][1]["chave_sufixo"], "…9876");
    assert_eq!(j1["tts"]["provedor"], "openai");
    assert_eq!(j1["tts"]["metodos"][0]["chave_configurada"], true);
    assert_eq!(j1["tts"]["metodos"][0]["chave_sufixo"], "…1234");
    assert_eq!(j1["tts"]["metodos"][1]["chave_configurada"], true);
    assert_eq!(j1["tts"]["metodos"][1]["chave_sufixo"], "…9876");

    // Novo PUT omitindo nova_chave preserva as chaves existentes por id
    let put2 = json!({
        "stt": {
            "modo": "api",
            "provedor": "assemblyai",
            "metodos": [
                {
                    "id": "m1",
                    "rotulo": "Assembly renomeado",
                    "provedor": "assemblyai",
                    "modelo": "best",
                    "ativo": true
                },
                {
                    "id": "m2",
                    "rotulo": "Eleven reserva",
                    "provedor": "elevenlabs",
                    "modelo": "scribe_v1",
                    "ativo": true
                }
            ]
        },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "velocidade": 1.0,
            "metodos": [
                {
                    "id": "t1",
                    "rotulo": "OpenAI TTS",
                    "provedor": "openai",
                    "modelo": "gpt-4o-mini-tts",
                    "voz": "alloy",
                    "velocidade": 1.25,
                    "ativo": true
                }
            ]
        },
        "idioma": "pt-BR",
        "etag_base": "vz2"
    });
    let r2 = req_json(amb.porta, TOK_ADM, "PUT", "/api/v1/config/voz", Some(&put2)).await;
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.corpo));
    let j2 = r2.json();
    assert_eq!(j2["stt"]["metodos"][0]["chave_configurada"], true);
    assert_eq!(j2["stt"]["metodos"][0]["chave_sufixo"], "…3456");
    assert_eq!(j2["stt"]["metodos"][1]["chave_configurada"], true);
    assert_eq!(j2["tts"]["metodos"][0]["chave_configurada"], true);
    assert_eq!(j2["tts"]["metodos"][0]["chave_sufixo"], "…1234");

    // Chave vazia e velocidade fora da faixa retornam campo_invalido (400)
    let put_inv = json!({
        "stt": {
            "modo": "api",
            "provedor": "assemblyai",
            "metodos": [
                {
                    "id": "m1",
                    "provedor": "assemblyai",
                    "nova_chave": "   "
                }
            ]
        },
        "tts": {
            "modo": "navegador",
            "provedor": "navegador",
            "velocidade": 1.0
        },
        "idioma": "pt-BR",
        "etag_base": "vz3"
    });
    let r_inv = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_inv),
    )
    .await;
    assert_eq!(r_inv.status, 400);
    assert_eq!(r_inv.codigo(), "contrato.campo_invalido");

    let put_vel = json!({
        "stt": { "modo": "local", "provedor": "local" },
        "tts": {
            "modo": "navegador",
            "provedor": "navegador",
            "metodos": [
                {
                    "id": "t1",
                    "provedor": "navegador",
                    "velocidade": 3.0
                }
            ]
        },
        "idioma": "pt-BR",
        "etag_base": "vz3"
    });
    let r_vel = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_vel),
    )
    .await;
    assert_eq!(r_vel.status, 400);
    assert_eq!(r_vel.codigo(), "contrato.campo_invalido");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stt_multimetodo_fallback_automatico_para_segundo_provedor() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    let put = json!({
        "stt": {
            "modo": "api",
            "provedor": "assemblyai",
            "metodos": [
                {
                    "id": "m1",
                    "rotulo": "Assembly falha",
                    "provedor": "assemblyai",
                    "modelo": "best",
                    "ativo": true,
                    "nova_chave": "aai-falha-502"
                },
                {
                    "id": "m2",
                    "rotulo": "Eleven reserva",
                    "provedor": "elevenlabs",
                    "modelo": "scribe_v1",
                    "ativo": true,
                    "nova_chave": "xi-eleven-chave-9876"
                }
            ]
        },
        "tts": { "modo": "navegador", "provedor": "navegador", "velocidade": 1.0 },
        "idioma": "pt-BR",
        "etag_base": "vz1"
    });
    let r_put = req_json(amb.porta, TOK_ADM, "PUT", "/api/v1/config/voz", Some(&put)).await;
    assert_eq!(
        r_put.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_put.corpo)
    );

    let r_stt = postar_wav_bruto(amb.porta, TOK_ANA, "/api/v1/voz/transcrever", &[]).await;
    assert_eq!(
        r_stt.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_stt.corpo)
    );
    let j = r_stt.json();
    assert_eq!(j["texto"], "olá elevenlabs");
    assert_eq!(j["motor_usado"], "elevenlabs");
    assert_eq!(j["metodo_id"], "m2");
    assert_eq!(j["fallback_usado"], true);
    let tentativas = j["tentativas"].as_array().unwrap();
    assert_eq!(tentativas.len(), 1);
    assert_eq!(tentativas[0]["id"], "m1");
    assert_eq!(tentativas[0]["provedor"], "assemblyai");
    assert!(!String::from_utf8_lossy(&r_stt.corpo).contains("aai-falha-502"));
    assert!(!String::from_utf8_lossy(&r_stt.corpo).contains("xi-eleven-chave-9876"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tts_multimetodo_fallback_automatico_e_navegador() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    let put_api = json!({
        "stt": { "modo": "local", "provedor": "local" },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "velocidade": 1.0,
            "metodos": [
                {
                    "id": "t1",
                    "rotulo": "OpenAI falha",
                    "provedor": "openai",
                    "modelo": "gpt-4o-mini-tts",
                    "voz": "alloy",
                    "velocidade": 1.0,
                    "ativo": true,
                    "nova_chave": "sk-openai-falha-502"
                },
                {
                    "id": "t2",
                    "rotulo": "Eleven ok",
                    "provedor": "elevenlabs",
                    "modelo": "eleven_multilingual_v2",
                    "voz": "EXAVITQu4vr4xnSDxMaL",
                    "velocidade": 1.0,
                    "ativo": true,
                    "nova_chave": "xi-eleven-chave-9876"
                },
                {
                    "id": "t3",
                    "rotulo": "Navegador reserva",
                    "provedor": "navegador",
                    "ativo": true
                }
            ]
        },
        "idioma": "pt-BR",
        "etag_base": "vz1"
    });
    let r_put = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_api),
    )
    .await;
    assert_eq!(
        r_put.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_put.corpo)
    );

    let r_tts = req_json(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/voz/falar",
        Some(&json!({ "texto": "Teste fallback TTS" })),
    )
    .await;
    assert_eq!(
        r_tts.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_tts.corpo)
    );
    assert_eq!(r_tts.h("content-type"), Some("audio/mpeg"));
    assert_eq!(r_tts.h("x-voz-provedor"), Some("elevenlabs"));
    assert_eq!(r_tts.h("x-voz-fallback"), Some("1"));
    assert_eq!(r_tts.corpo, b"ID3-MP3-TESTE");

    // Se todas as APIs falharem, cai para o item "navegador"
    let put_nav = json!({
        "stt": { "modo": "local", "provedor": "local" },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "velocidade": 1.0,
            "metodos": [
                {
                    "id": "t1",
                    "rotulo": "OpenAI falha",
                    "provedor": "openai",
                    "modelo": "gpt-4o-mini-tts",
                    "voz": "alloy",
                    "velocidade": 1.0,
                    "ativo": true
                },
                {
                    "id": "t2",
                    "rotulo": "Eleven falha",
                    "provedor": "elevenlabs",
                    "modelo": "eleven_multilingual_v2",
                    "voz": "EXAVITQu4vr4xnSDxMaL",
                    "velocidade": 1.0,
                    "ativo": true,
                    "nova_chave": "xi-eleven-falha-502"
                },
                {
                    "id": "t3",
                    "rotulo": "Navegador reserva",
                    "provedor": "navegador",
                    "voz": "Luciana",
                    "velocidade": 1.15,
                    "ativo": true
                }
            ]
        },
        "idioma": "pt-BR",
        "etag_base": "vz2"
    });
    let r_put2 = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_nav),
    )
    .await;
    assert_eq!(
        r_put2.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_put2.corpo)
    );

    let r_nav = req_json(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/voz/falar",
        Some(&json!({ "texto": "Teste fallback navegador" })),
    )
    .await;
    assert_eq!(
        r_nav.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_nav.corpo)
    );
    assert_eq!(r_nav.h("x-voz-provedor"), Some("navegador"));
    assert_eq!(r_nav.h("x-voz-fallback"), Some("1"));
    let jn = r_nav.json();
    assert_eq!(jn["modo"], "navegador");
    assert_eq!(jn["fallback_usado"], true);
    assert_eq!(jn["voz"], "Luciana");
    let tentativas = jn["tentativas"].as_array().unwrap();
    assert_eq!(tentativas.len(), 2);
    assert_eq!(tentativas[0]["provedor"], "openai");
    assert_eq!(tentativas[1]["provedor"], "elevenlabs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn config_voz_cas_concorrente_e_contrato_onda3() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    // Contrato Onda 3: `prioridade` presente e `id` omitido/vazio geram `stt-1` e `tts-1`.
    let put_onda3 = json!({
        "stt": {
            "modo": "api",
            "provedor": "openai",
            "metodos": [
                {
                    "rotulo": "STT sem ID",
                    "provedor": "openai",
                    "modelo": "whisper-1",
                    "ativo": true,
                    "prioridade": 1,
                    "nova_chave": "sk-openai-chave-1234"
                }
            ]
        },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "metodos": [
                {
                    "id": "",
                    "rotulo": "TTS vazio ID",
                    "provedor": "openai",
                    "modelo": "gpt-4o-mini-tts",
                    "voz": "alloy",
                    "velocidade": 1.0,
                    "ativo": true,
                    "prioridade": 1,
                    "nova_chave": "sk-openai-chave-1234"
                }
            ]
        },
        "idioma": "pt-BR",
        "etag_base": "vz1"
    });
    let r_ok = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_onda3),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", String::from_utf8_lossy(&r_ok.corpo));
    let j_ok = r_ok.json();
    assert_eq!(j_ok["stt"]["metodos"][0]["id"], "stt-1");
    assert_eq!(j_ok["tts"]["metodos"][0]["id"], "tts-1");
    let etag2 = j_ok["etag"].as_str().unwrap().to_owned();

    // N-S11: duas atualizações concorrentes com o mesmo `etag_base` -> uma 200 e outra 409.
    let mut put_a = put_onda3.clone();
    put_a["etag_base"] = json!(etag2);
    put_a["idioma"] = json!("en-US");
    let mut put_b = put_a.clone();
    put_b["idioma"] = json!("es-ES");

    let (ra, rb) = tokio::join!(
        req_json(
            amb.porta,
            TOK_ADM,
            "PUT",
            "/api/v1/config/voz",
            Some(&put_a)
        ),
        req_json(
            amb.porta,
            TOK_ADM,
            "PUT",
            "/api/v1/config/voz",
            Some(&put_b)
        ),
    );
    let mut sts = [ra.status, rb.status];
    sts.sort_unstable();
    assert_eq!(sts, [200, 409], "ra={} rb={}", ra.status, rb.status);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tts_remover_chave_desliga_heranca_stt_e_multi_metodo_nao_cruza() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    // 1. STT OpenAI com chave, TTS OpenAI sem chave própria -> herda chave do STT.
    let put_herda = json!({
        "stt": {
            "modo": "api",
            "provedor": "openai",
            "modelo": "whisper-1",
            "nova_chave": "sk-openai-chave-1234"
        },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "modelo": "gpt-4o-mini-tts",
            "voz": "alloy",
            "velocidade": 1.0
        },
        "idioma": "pt-BR",
        "etag_base": "vz1"
    });
    let r1 = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_herda),
    )
    .await;
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.corpo));
    let j1 = r1.json();
    assert_eq!(j1["tts"]["chave_configurada"], true);
    assert_eq!(j1["tts"]["chave_propria_configurada"], false);
    assert_eq!(j1["tts"]["chave_herdada_stt"], true);

    // 2. remover_chave: true no TTS desabilita herança da chave STT (`ignorar_chave_stt = true`).
    let put_rem = json!({
        "stt": {
            "modo": "api",
            "provedor": "openai",
            "modelo": "whisper-1"
        },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "modelo": "gpt-4o-mini-tts",
            "voz": "alloy",
            "velocidade": 1.0,
            "remover_chave": true
        },
        "idioma": "pt-BR",
        "etag_base": j1["etag"]
    });
    let r2 = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_rem),
    )
    .await;
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.corpo));
    let j2 = r2.json();
    assert_eq!(j2["tts"]["chave_configurada"], false);
    assert_eq!(j2["tts"]["chave_propria_configurada"], false);
    assert_eq!(j2["tts"]["chave_herdada_stt"], false);

    let r_falar_sem = req_json(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/voz/falar",
        Some(&json!({ "texto": "Sem chave" })),
    )
    .await;
    assert_ne!(
        r_falar_sem.status, 200,
        "TTS não deve herdar STT após remover_chave"
    );

    // 3. Trocar provedor do TTS volta `ignorar_chave_stt = false` e permite herança no novo provedor.
    let put_troca = json!({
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
        "etag_base": j2["etag"]
    });
    let r3 = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_troca),
    )
    .await;
    assert_eq!(r3.status, 200, "{}", String::from_utf8_lossy(&r3.corpo));
    let j3 = r3.json();
    assert_eq!(j3["tts"]["chave_configurada"], true);
    assert_eq!(j3["tts"]["chave_propria_configurada"], false);
    assert_eq!(j3["tts"]["chave_herdada_stt"], true);

    // 4. Multi-método: segundo método (elevenlabs sem chave enquanto STT é openai) não herda chave cruzada do primeiro TTS.
    let put_multi = json!({
        "stt": {
            "modo": "api",
            "provedor": "openai",
            "modelo": "whisper-1",
            "nova_chave": "sk-openai-chave-1234"
        },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "metodos": [
                {
                    "id": "t1",
                    "rotulo": "OpenAI TTS",
                    "provedor": "openai",
                    "modelo": "gpt-4o-mini-tts",
                    "voz": "alloy",
                    "velocidade": 1.0,
                    "ativo": true,
                    "nova_chave": "sk-openai-chave-1234"
                },
                {
                    "id": "t2",
                    "rotulo": "Eleven sem chave",
                    "provedor": "elevenlabs",
                    "modelo": "eleven_multilingual_v2",
                    "voz": "EXAVITQu4vr4xnSDxMaL",
                    "velocidade": 1.0,
                    "ativo": true
                }
            ]
        },
        "idioma": "pt-BR",
        "etag_base": j3["etag"]
    });
    let r4 = req_json(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/voz",
        Some(&put_multi),
    )
    .await;
    assert_eq!(r4.status, 200, "{}", String::from_utf8_lossy(&r4.corpo));
    let met_tts = r4.json()["tts"]["metodos"].as_array().unwrap().clone();
    assert_eq!(met_tts[0]["chave_propria_configurada"], true);
    assert_eq!(met_tts[1]["chave_configurada"], false);
    assert_eq!(met_tts[1]["chave_propria_configurada"], false);
    assert_eq!(met_tts[1]["chave_herdada_stt"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn voz_transcrever_idempotencia_sem_texto_no_sqlite_e_rate_limit() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    let put = json!({
        "stt": {
            "modo": "api",
            "provedor": "openai",
            "modelo": "whisper-1",
            "nova_chave": "sk-openai-chave-1234"
        },
        "tts": {
            "modo": "api",
            "provedor": "openai",
            "modelo": "gpt-4o-mini-tts",
            "voz": "alloy",
            "velocidade": 1.0,
            "nova_chave": "sk-openai-chave-1234"
        },
        "idioma": "pt-BR",
        "etag_base": "vz1"
    });
    let r_cfg = req_json(amb.porta, TOK_ADM, "PUT", "/api/v1/config/voz", Some(&put)).await;
    assert_eq!(r_cfg.status, 200);

    // 1. Idempotency-Key em /api/v1/voz/transcrever: devolve do cache em RAM no replay sem gravar texto no SQLite.
    let r_id1 = postar_wav_bruto(
        amb.porta,
        TOK_ANA,
        "/api/v1/voz/transcrever",
        &[("Idempotency-Key", "voz-idem-chave-0001")],
    )
    .await;
    assert_eq!(
        r_id1.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_id1.corpo)
    );
    assert_eq!(r_id1.json()["texto"], "olá openai");

    let recibo: String = sqlx::query_scalar(
        "SELECT resposta_json FROM idempotencia_http \
         WHERE rota = '/api/v1/voz/transcrever' AND idempotency_key = 'voz-idem-chave-0001'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert!(
        !recibo.contains("olá openai"),
        "texto transcrito nunca deve ser persistido no SQLite: {recibo}"
    );

    let r_id2 = postar_wav_bruto(
        amb.porta,
        TOK_ANA,
        "/api/v1/voz/transcrever",
        &[("Idempotency-Key", "voz-idem-chave-0001")],
    )
    .await;
    assert_eq!(r_id2.status, 200);
    assert_eq!(r_id2.json()["texto"], "olá openai");

    // 2. Rate limit em /api/v1/voz/transcrever -> 429 voz.muitos_pedidos + Retry-After.
    let mut ok_stt = 0usize;
    let mut barrou_stt = None;
    for _ in 0..30 {
        let r = postar_wav_bruto(amb.porta, TOK_ANA, "/api/v1/voz/transcrever", &[]).await;
        if r.status == 429 {
            barrou_stt = Some(r);
            break;
        }
        assert_eq!(r.status, 200);
        ok_stt += 1;
    }
    let r_429_stt = barrou_stt.expect("rate limit de /api/v1/voz/transcrever não disparou");
    assert!(
        ok_stt >= 15,
        "poucas requisições aceitas antes do 429: {ok_stt}"
    );
    assert_eq!(r_429_stt.codigo(), "voz.muitos_pedidos");
    assert!(r_429_stt.h("retry-after").is_some());

    // 3. Rate limit em /api/v1/voz/falar -> 429 voz.muitos_pedidos + Retry-After.
    let mut ok_tts = 0usize;
    let mut barrou_tts = None;
    for _ in 0..35 {
        let r = req_json(
            amb.porta,
            TOK_ADM,
            "POST",
            "/api/v1/voz/falar",
            Some(&json!({ "texto": "Teste limite" })),
        )
        .await;
        if r.status == 429 {
            barrou_tts = Some(r);
            break;
        }
        assert_eq!(r.status, 200);
        ok_tts += 1;
    }
    let r_429_tts = barrou_tts.expect("rate limit de /api/v1/voz/falar não disparou");
    assert!(
        ok_tts >= 25,
        "poucas requisições aceitas antes do 429: {ok_tts}"
    );
    assert_eq!(r_429_tts.codigo(), "voz.muitos_pedidos");
    assert!(r_429_tts.h("retry-after").is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn voz_no_corppane_config_e_fallback_quando_no_indisponivel() {
    let _ = injetar_transporte_teste(Arc::new(TransporteVozTeste));
    let amb = subir().await;

    // 1. GET /api/v1/config/voz traz no_corppane nos catálogos e lista `nos_disponiveis`
    let r0 = req_json(amb.porta, TOK_ADM, "GET", "/api/v1/config/voz", None).await;
    assert_eq!(r0.status, 200);
    let j0 = r0.json();
    assert!(j0["nos_disponiveis"].is_array());
    assert!(
        j0["provedores_stt"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "no_corppane" && p["usa_no"] == true)
    );
    assert!(
        j0["provedores_tts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "no_corppane" && p["usa_no"] == true)
    );

    // 2. PUT salva no_corppane como 1º Principal (sem precisar de chave) e API como 2º Fallback
    let put = json!({
        "stt": {
            "modo": "api",
            "provedor": "no_corppane",
            "no_id": "no-gpu-offline",
            "metodos": [
                {
                    "id": "s-no",
                    "rotulo": "Notebook GPU",
                    "provedor": "no_corppane",
                    "no_id": "no-gpu-offline",
                    "modelo": "Systran/faster-whisper-large-v3",
                    "ativo": true
                },
                {
                    "id": "s-fb",
                    "rotulo": "OpenAI reserva",
                    "provedor": "openai",
                    "modelo": "whisper-1",
                    "ativo": true,
                    "nova_chave": "sk-openai-chave-1234"
                }
            ]
        },
        "tts": {
            "modo": "api",
            "provedor": "no_corppane",
            "no_id": "no-gpu-offline",
            "velocidade": 1.0,
            "metodos": [
                {
                    "id": "t-no",
                    "rotulo": "Kokoro GPU",
                    "provedor": "no_corppane",
                    "no_id": "no-gpu-offline",
                    "modelo": "speaches-ai/Kokoro-82M-v1.0-ONNX",
                    "voz": "pf_dora",
                    "velocidade": 1.0,
                    "ativo": true
                },
                {
                    "id": "t-fb",
                    "rotulo": "OpenAI reserva",
                    "provedor": "openai",
                    "modelo": "gpt-4o-mini-tts",
                    "voz": "alloy",
                    "velocidade": 1.0,
                    "ativo": true,
                    "nova_chave": "sk-openai-chave-1234"
                }
            ]
        },
        "idioma": "pt-BR",
        "etag_base": "vz1"
    });
    let r_put = req_json(amb.porta, TOK_ADM, "PUT", "/api/v1/config/voz", Some(&put)).await;
    assert_eq!(
        r_put.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_put.corpo)
    );
    let jp = r_put.json();
    assert_eq!(jp["stt"]["provedor"], "no_corppane");
    assert_eq!(jp["stt"]["no_id"], "no-gpu-offline");
    assert_eq!(jp["stt"]["metodos"][0]["no_id"], "no-gpu-offline");
    assert_eq!(jp["tts"]["provedor"], "no_corppane");
    assert_eq!(jp["tts"]["no_id"], "no-gpu-offline");
    assert_eq!(jp["tts"]["metodos"][0]["no_id"], "no-gpu-offline");

    // 3. Com o nó offline, STT e TTS caem automaticamente para o 2º método (OpenAI)
    let r_stt = postar_wav_bruto(amb.porta, TOK_ANA, "/api/v1/voz/transcrever", &[]).await;
    assert_eq!(
        r_stt.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_stt.corpo)
    );
    let js = r_stt.json();
    assert_eq!(js["texto"], "olá openai");
    assert_eq!(js["motor_usado"], "openai");
    assert_eq!(js["fallback_usado"], true);
    assert_eq!(js["tentativas"][0]["provedor"], "no_corppane");

    let r_tts = req_json(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/voz/falar",
        Some(&json!({ "texto": "Teste fallback nó offline" })),
    )
    .await;
    assert_eq!(
        r_tts.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_tts.corpo)
    );
    assert_eq!(r_tts.h("x-voz-provedor"), Some("openai"));
    assert_eq!(r_tts.h("x-voz-fallback"), Some("1"));
    assert_eq!(r_tts.corpo, b"ID3-OPENAI-MP3");
}
