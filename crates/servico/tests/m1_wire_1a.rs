//! M1-WIRE-1a: Clientes Nativos ligados ao servidor real (`crate::m1_aparelhos`).
//!
//! Escrito sem rodar (regra: nada de cargo até o fim do núcleo). Cobertura:
//! - `CTM-3` / `CTM-26`: `parear` só na tela confiável com 2FA `<= 5 min`; commit-then-reveal com
//!   chave Ed25519 real, assinatura do servidor conferida, SAS calculado no aparelho, SAS errado
//!   `409`, tokens **nunca** na resposta da tela e retirada única com DPoP da chave pareada.
//! - `CTM-5`: todo vetor de DPoP inválido (sem prova, `Bearer`, assinatura, `htm`, `htu`, query,
//!   `ath`, `iat ±60 s`, `jti` repetido, chave de outro aparelho, `Host` fora da lista) é `401`.
//! - `CTM-1` / `CTM-2`: renovar rotaciona; reapresentar o anterior em `<= 30 s` devolve o mesmo
//!   sucessor; depois de `30 s` revoga só a família (`401 aparelho_revogado`), irmão segue `200`.
//! - `CTM-6`: `{id}/revogar` derruba o aparelho (`401 aparelho_revogado`) e preserva os demais;
//!   aparelho alheio é `404`; `sair` encerra o próprio aparelho.
//! - `CTM-8` / `CTM-22`: escopo `leitura` só lê e faz manutenção própria; o pedido `admin` exige o
//!   Nível 3 central do C3 e, sem `NucleoDominio` neste banco, falha fechado (`503`); o fluxo com a
//!   prova central e o método `aparelho` está em `m1_wire_1ba.rs` (WIRE-1b-a).
//! - Legado `orq_at_` sem DPoP: só com `permitir_token_pessoa_teste`.
//! - `Service-Worker-Allowed: /` só em `/ativos/<versao>/js/lazy/n3a-sw.js`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use nucleo_clientes_nativos::pareamento::{
    CredencialPareamento, ParametrosSasPareamento, calcular_compromisso_hex,
    calcular_hash_credencial_pareamento, derivar_sas_4_digitos, montar_mensagem_commit_servidor,
    montar_mensagem_prova_posse,
};
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, PlataformaCliente, b64url_codificar, b64url_decodificar,
    calcular_sha256_b64url,
};
use serde_json::{Value, json};
use servico::config::{Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::sha256_hex;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ADM: &str = "adm@exemplo.com";
const ANA: &str = "ana@exemplo.com";
const TOK_ADM: &str = "tok-m1-adm-0123456789abcdef";
const TOK_SRV: &str = "tok-m1-srv-0123456789abcdef";
const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

// ------------------------------------------------------------------ HTTP cru

struct Resp {
    status: u16,
    cabeca: String,
    corpo: Vec<u8>,
}

impl Resp {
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

/// Pedido HTTP/1.1 cru. `host` `None` usa `127.0.0.1:<porta>`.
async fn pedir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    host: Option<&str>,
    cab: &[(&str, String)],
    corpo: Option<&Value>,
) -> Resp {
    let corpo_str = corpo.map(Value::to_string).unwrap_or_default();
    let dados = corpo_str.as_bytes();
    let host = host.map_or_else(|| format!("127.0.0.1:{porta}"), str::to_owned);
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        dados.len()
    );
    for (k, v) in cab {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if metodo != "GET" && metodo != "HEAD" {
        s.push_str(&format!(
            "Idempotency-Key: {}\r\n",
            util::novo_id("idk").unwrap()
        ));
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
    Resp {
        status,
        cabeca,
        corpo,
    }
}

// ------------------------------------------------------------------ ambiente

fn mk_token(t: &str, pessoa: &str, papel: Papel) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

struct Ambiente {
    porta: u16,
    origem: String,
    srv: Arc<Srv>,
    _dir: tempfile::TempDir,
}

impl Ambiente {
    async fn novo(permitir_teste: bool, pasta_ativos: Option<PathBuf>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pasta_srv = dir.path().join("srv");
        std::fs::create_dir_all(&pasta_srv).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let raiz = dir.path().join("areas");
        std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
        let raiz = std::fs::canonicalize(&raiz).unwrap();

        // A porta vem antes da config: o `htu` do DPoP é conferido contra `origens_permitidas`.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = l.local_addr().unwrap().port();
        let origem = format!("http://127.0.0.1:{porta}");

        let cfg = Config {
            cadernos: Default::default(),
            pasta_dados: pasta_srv.clone(),
            endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            nome_publico: "localhost".to_owned(),
            endereco_publico: None,
            certificado: pasta_srv.join("dummy.crt"),
            chave_tls: pasta_srv.join("dummy.key"),
            endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            validade_conexao_s: 600,
            validade_codigo_s: 600,
            prazo_comando_s: 15,
            prazo_abrir_s: 30,
            token: if permitir_teste {
                vec![
                    mk_token(TOK_ADM, ADM, Papel::Administrador),
                    Token {
                        resumo: format!("sha256:{}", sha256_hex(TOK_SRV)),
                        pessoa: "srv-teste".to_owned(),
                        nome: "Servico teste".to_owned(),
                        papel: Papel::Usuario,
                        tipo_ator: TipoAtor::Servico,
                        escopos: Vec::new(),
                    },
                ]
            } else {
                Vec::new()
            },
            origens_permitidas: vec![origem.clone()],
            limites: Limites {
                escritas_por_minuto: 1000,
                aberturas_por_minuto: 200,
                ..Limites::default()
            },
            proxy_confiavel: None,
            tls_consumo: None,
            servidor_ferramentas: Vec::new(),
            introspeccao_resumo: None,
            validade_credencial_s: 600,
            retencao: Retencao::default(),
            pasta_ativos,
            raiz_areas: Some(raiz.clone()),
            raizes_proibidas_extras: Vec::new(),
            area_padrao: Some("trabalho".to_owned()),
            area: Vec::new(),
            navegador: Default::default(),
            terminal: Default::default(),
            apps: Default::default(),
            origens_apps_permitidas: Vec::new(),
            instalacao: Default::default(),
            gasto: Default::default(),
            distribuicao: Default::default(),
            permitir_token_pessoa_teste: permitir_teste,
        };

        let srv = Srv::novo(cfg).unwrap();
        let agora = util::agora_unix();
        for (p, nome, papel) in [(ADM, "Admin", "administrador"), (ANA, "Ana", "usuario")] {
            sqlx::query(
                "INSERT INTO auth_contas \
                 (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
                 VALUES (?1, ?1, ?2, ?3, 'completo', 'local', 'ativa', ?4, ?5, ?5) \
                 ON CONFLICT(pessoa) DO NOTHING",
            )
            .bind(p)
            .bind(nome)
            .bind(papel)
            .bind(HASH_SENHA_DEMO)
            .bind(agora)
            .execute(srv.banco.pool_nucleo())
            .await
            .unwrap();
        }

        let app = montar_app(srv.clone(), None);
        let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
        });

        Self {
            porta,
            origem,
            srv,
            _dir: dir,
        }
    }

    /// Sessão de navegador (cookie `motor_web`) com 2FA validado há `mfa_ha_s` segundos.
    async fn sessao_web(&self, pessoa: &str, mfa_ha_s: Option<i64>) -> String {
        let id = b64url_codificar(&util::aleatorio::<32>().unwrap());
        assert_eq!(id.len(), 43);
        let agora = util::agora_unix();
        let pool = self.srv.banco.pool_nucleo();
        let vs: i64 =
            sqlx::query_scalar("SELECT versao_seguranca FROM auth_contas WHERE pessoa = ?1")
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
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)",
        )
        .bind(util::sha256_hex(id.as_bytes()))
        .bind(pessoa)
        .bind(vs)
        .bind(eg)
        .bind(mfa_ha_s.map(|h| agora - h))
        .bind(mfa_ha_s.map(|_| "totp"))
        .bind(agora)
        .bind(agora + 3600)
        .execute(pool)
        .await
        .unwrap();
        format!("motor_web={id}")
    }

    /// Pedido da tela confiável: cookie + `Origin` permitido + `X-Nucleo-Acao: 1` (A1).
    async fn tela(&self, metodo: &str, caminho: &str, cookie: &str, corpo: Option<&Value>) -> Resp {
        pedir(
            self.porta,
            metodo,
            caminho,
            None,
            &[
                ("Cookie", cookie.to_owned()),
                ("Origin", self.origem.clone()),
                ("X-Nucleo-Acao", "1".to_owned()),
            ],
            corpo,
        )
        .await
    }

    fn url(&self, caminho: &str) -> String {
        format!("{}{caminho}", self.origem)
    }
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

    /// Prova DPoP compacta (`EdDSA`, `jwk` OKP da própria chave).
    fn dpop(&self, htm: &str, htu: &str, token: Option<&str>, iat: i64, jti: &str) -> String {
        let cab = json!({
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": self.publica},
        });
        let mut carga = json!({"jti": jti, "htm": htm, "htu": htu, "iat": iat});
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

fn jti() -> String {
    util::novo_id("jti").unwrap()
}

struct Aparelho {
    chave: Chave,
    aparelho_id: String,
    access: String,
    refresh: String,
}

impl Aparelho {
    fn prova(&self, amb: &Ambiente, metodo: &str, caminho: &str) -> String {
        self.chave.dpop(
            metodo,
            &amb.url(caminho),
            Some(&self.access),
            util::agora_unix(),
            &jti(),
        )
    }

    /// Pedido do aparelho com `Authorization: DPoP` + prova nova.
    async fn pedir(
        &self,
        amb: &Ambiente,
        metodo: &str,
        caminho: &str,
        corpo: Option<&Value>,
    ) -> Resp {
        pedir(
            amb.porta,
            metodo,
            caminho,
            None,
            &[
                ("Authorization", format!("DPoP {}", self.access)),
                ("DPoP", self.prova(amb, metodo, caminho)),
            ],
            corpo,
        )
        .await
    }
}

struct Pendente {
    desafio_id: String,
    qr: String,
    sas: String,
    chave: Chave,
}

/// Tela cria o desafio; aparelho faz commit (conferindo a assinatura do servidor) e revela.
async fn iniciar_pareamento(
    amb: &Ambiente,
    cookie: &str,
    escopo: &str,
    semente: u8,
    nome: &str,
) -> Pendente {
    let r = amb
        .tela(
            "POST",
            "/api/v1/aparelhos/parear",
            cookie,
            Some(&json!({"escopo_sugerido": escopo})),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let d = r.json();
    let desafio_id = d["desafio_id"].as_str().unwrap().to_owned();
    let qr = d["segredo_qr"].as_str().unwrap().to_owned();
    assert!(r.cabeca.contains("cache-control: no-store"));

    let chave = Chave::nova(semente);
    let nonce = [semente.wrapping_add(1); 32];
    let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let compromisso = calcular_compromisso_hex(&chave.publica, &nonce).unwrap();

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear/resgatar",
        None,
        &[],
        Some(&json!({"fase": "commit", "segredo_qr": qr, "compromisso": compromisso})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let c = r.json();
    assert_eq!(c["desafio_id"], desafio_id.as_str());
    let nonce_srv = c["nonce_servidor_hex"].as_str().unwrap().to_owned();
    let chave_srv = c["chave_servidor_pub_b64url"].as_str().unwrap().to_owned();
    // A assinatura do servidor confere com a chave anunciada (CM-10.3).
    let msg = montar_mensagem_commit_servidor(
        &desafio_id,
        &compromisso,
        &nonce_srv,
        c["expira_em"].as_i64().unwrap(),
    );
    let pk: [u8; 32] = b64url_decodificar(&chave_srv)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let sig: [u8; 64] = b64url_decodificar(c["assinatura_servidor_b64url"].as_str().unwrap())
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .unwrap()
        .verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig))
        .expect("assinatura do servidor no commit");

    let posse = montar_mensagem_prova_posse(
        &desafio_id,
        &compromisso,
        &nonce_srv,
        &nonce_hex,
        AlgoritmoChaveAparelho::Ed25519,
        PlataformaCliente::DesktopLinux,
        nome,
    );
    let prova = b64url_codificar(&chave.sk.sign(&posse).to_bytes());
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear/resgatar",
        None,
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
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.json().get("sas").is_none(), "SAS nunca vai no fio");

    // O aparelho calcula o SAS sozinho.
    let credencial_hash = calcular_hash_credencial_pareamento(
        &desafio_id,
        &CredencialPareamento::SegredoQr(qr.clone()),
    )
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
        qr,
        sas,
        chave,
    }
}

async fn retirar(amb: &Ambiente, chave: &Chave, desafio_id: &str) -> Resp {
    let caminho = "/api/v1/aparelhos/parear/resgatar";
    pedir(
        amb.porta,
        "POST",
        caminho,
        None,
        &[(
            "DPoP",
            chave.dpop("POST", &amb.url(caminho), None, util::agora_unix(), &jti()),
        )],
        Some(&json!({"fase": "retirar", "desafio_id": desafio_id})),
    )
    .await
}

/// Confirma na tela com o SAS certo e retira os tokens pelo aparelho.
async fn concluir_pareamento(
    amb: &Ambiente,
    cookie: &str,
    p: Pendente,
    escopo: &str,
    desafio_nivel3_id: Option<&str>,
) -> Aparelho {
    let mut corpo = json!({"sas": p.sas, "escopo": escopo});
    if let Some(n3) = desafio_nivel3_id {
        corpo["desafio_nivel3_id"] = Value::String(n3.to_owned());
    }
    let r = amb
        .tela(
            "POST",
            &format!("/api/v1/aparelhos/parear/{}/confirmar", p.desafio_id),
            cookie,
            Some(&corpo),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let conf = r.json();
    // Os tokens nunca voltam para a tela confiável.
    for campo in ["access_token", "refresh_token", "avisos_token"] {
        assert!(conf.get(campo).is_none(), "{campo} vazou para a tela");
    }
    assert_eq!(conf["escopo"], escopo);
    let r = retirar(amb, &p.chave, &p.desafio_id).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.cabeca.contains("cache-control: no-store"));
    let t = r.json();
    assert_eq!(t["token_type"], "DPoP");
    assert_eq!(t["escopo"], escopo);
    Aparelho {
        chave: p.chave,
        aparelho_id: t["aparelho_id"].as_str().unwrap().to_owned(),
        access: t["access_token"].as_str().unwrap().to_owned(),
        refresh: t["refresh_token"].as_str().unwrap().to_owned(),
    }
}

async fn parear(amb: &Ambiente, cookie: &str, escopo: &str, semente: u8) -> Aparelho {
    let p = iniciar_pareamento(amb, cookie, escopo, semente, &format!("PC {semente}")).await;
    concluir_pareamento(amb, cookie, p, escopo, None).await
}

/// A prova DPoP da renovação leva `ath` do próprio `refresh_token` (`validar_dpop_sem_persistir`
/// com `token_vinculado = refresh`).
async fn renovar(amb: &Ambiente, chave: &Chave, refresh: &str) -> Resp {
    let caminho = "/api/v1/aparelhos/renovar";
    pedir(
        amb.porta,
        "POST",
        caminho,
        None,
        &[(
            "DPoP",
            chave.dpop(
                "POST",
                &amb.url(caminho),
                Some(refresh),
                util::agora_unix(),
                &jti(),
            ),
        )],
        Some(&json!({"refresh_token": refresh})),
    )
    .await
}

// ------------------------------------------------------------------ testes

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctm3_ctm26_pareamento_completo_entrega_tokens_so_ao_aparelho() {
    let amb = Ambiente::novo(true, None).await;

    // CTM-3: sem 2FA recente (ausente ou de 301 s atrás) é `403 reautenticacao_necessaria`.
    for mfa in [None, Some(301)] {
        let cookie = amb.sessao_web(ADM, mfa).await;
        let r = amb
            .tela(
                "POST",
                "/api/v1/aparelhos/parear",
                &cookie,
                Some(&json!({"escopo_sugerido": "operacao"})),
            )
            .await;
        assert_eq!(r.status, 403, "{}", r.texto());
        assert_eq!(r.codigo(), "reautenticacao_necessaria");
    }
    // Só a tela confiável (cookie) pareia: token de API não serve.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear",
        None,
        &[
            ("Authorization", format!("Bearer {TOK_ADM}")),
            ("Origin", amb.origem.clone()),
        ],
        Some(&json!({"escopo_sugerido": "operacao"})),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(r.codigo(), "tela_confiavel_exigida");

    let cookie = amb.sessao_web(ADM, Some(10)).await;
    let p = iniciar_pareamento(&amb, &cookie, "operacao", 0x10, "PC Ana").await;

    // Antes da confirmação humana não há o que retirar.
    let r = retirar(&amb, &p.chave, &p.desafio_id).await;
    assert_eq!(r.status, 409, "{}", r.texto());
    assert_eq!(r.codigo(), "pareamento_aguardando_confirmacao");

    // SAS errado: `409` sem consumir.
    let errado = format!("{:04}", (p.sas.parse::<u32>().unwrap() + 1) % 10_000);
    let r = amb
        .tela(
            "POST",
            &format!("/api/v1/aparelhos/parear/{}/confirmar", p.desafio_id),
            &cookie,
            Some(&json!({"sas": errado, "escopo": "operacao"})),
        )
        .await;
    assert_eq!(r.status, 409, "{}", r.texto());

    // Confirmação certa: a tela só vê os dados do aparelho; o aparelho retira uma vez.
    let desafio = p.desafio_id.clone();
    let qr_usado = p.qr.clone();
    let intruso = Chave::nova(0x7F);
    let ap = {
        let r = amb
            .tela(
                "POST",
                &format!("/api/v1/aparelhos/parear/{desafio}/confirmar"),
                &cookie,
                Some(&json!({"sas": p.sas, "escopo": "operacao"})),
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.texto());
        assert!(r.json().get("access_token").is_none());
        // Outra chave não retira (prova DPoP conferida contra a chave pareada).
        let r = retirar(&amb, &intruso, &desafio).await;
        assert_eq!(r.status, 401, "{}", r.texto());
        let r = retirar(&amb, &p.chave, &desafio).await;
        assert_eq!(r.status, 200, "{}", r.texto());
        let t = r.json();
        Aparelho {
            aparelho_id: t["aparelho_id"].as_str().unwrap().to_owned(),
            access: t["access_token"].as_str().unwrap().to_owned(),
            refresh: t["refresh_token"].as_str().unwrap().to_owned(),
            chave: p.chave,
        }
    };
    // Retirada única.
    let r = retirar(&amb, &ap.chave, &desafio).await;
    assert_eq!(r.status, 409, "{}", r.texto());
    // Confirmar de novo não reabre.
    let r = amb
        .tela(
            "POST",
            &format!("/api/v1/aparelhos/parear/{desafio}/confirmar"),
            &cookie,
            Some(&json!({"sas": "0000", "escopo": "operacao"})),
        )
        .await;
    assert!(matches!(r.status, 409 | 410), "{} {}", r.status, r.texto());

    // O aparelho já usa a API com DPoP; `operacao` de administrador não herda papel de admin (S1).
    let r = ap
        .pedir(&amb, "GET", "/api/v1/sessao-web/atual", None)
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["modo_auth"], "dpop");
    assert_eq!(r.json()["pessoa"], ADM);
    assert_eq!(r.json()["papel"], "usuario");

    // CTM-3: QR já usado (desafio confirmado) e QR desconhecido não abrem novo commit.
    for qr in [qr_usado, "x".repeat(43)] {
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/aparelhos/parear/resgatar",
            None,
            &[],
            Some(&json!({"fase": "commit", "segredo_qr": qr, "compromisso": "0".repeat(64)})),
        )
        .await;
        assert!(
            matches!(r.status, 401 | 404 | 409 | 410),
            "{} {}",
            r.status,
            r.texto()
        );
    }
    // Corpo com campo desconhecido ou fase inexistente é `400`.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear/resgatar",
        None,
        &[],
        Some(&json!({"fase": "sas", "desafio_id": desafio})),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.texto());

    // Recusar: a tela encerra um pedido pendente.
    let p2 = iniciar_pareamento(&amb, &cookie, "leitura", 0x12, "Celular").await;
    let r = amb
        .tela(
            "POST",
            &format!("/api/v1/aparelhos/parear/{}/recusar", p2.desafio_id),
            &cookie,
            None,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = amb
        .tela(
            "POST",
            &format!("/api/v1/aparelhos/parear/{}/confirmar", p2.desafio_id),
            &cookie,
            Some(&json!({"sas": p2.sas, "escopo": "leitura"})),
        )
        .await;
    assert!(matches!(r.status, 409 | 410), "{} {}", r.status, r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctm5_todo_vetor_dpop_invalido_e_401() {
    let amb = Ambiente::novo(true, None).await;
    let cookie = amb.sessao_web(ADM, Some(5)).await;
    let a = parear(&amb, &cookie, "operacao", 0x20).await;
    let b = parear(&amb, &cookie, "operacao", 0x21).await;
    let caminho = "/api/v1/sessao-web/atual";
    let url = amb.url(caminho);
    let agora = util::agora_unix();
    let auth = ("Authorization", format!("DPoP {}", a.access));

    type Vetor<'a> = (&'a str, Vec<(&'a str, String)>, Option<&'a str>);
    let mut vetores: Vec<Vetor> = vec![
        ("sem cabeçalho DPoP", vec![auth.clone()], None),
        (
            "Bearer em vez de DPoP",
            vec![
                ("Authorization", format!("Bearer {}", a.access)),
                ("DPoP", a.prova(&amb, "GET", caminho)),
            ],
            None,
        ),
        (
            "htm divergente",
            vec![
                auth.clone(),
                (
                    "DPoP",
                    a.chave.dpop("POST", &url, Some(&a.access), agora, &jti()),
                ),
            ],
            None,
        ),
        (
            "htu de outra rota",
            vec![
                auth.clone(),
                (
                    "DPoP",
                    a.chave.dpop(
                        "GET",
                        &amb.url("/api/v1/apps"),
                        Some(&a.access),
                        agora,
                        &jti(),
                    ),
                ),
            ],
            None,
        ),
        (
            "htu com query",
            vec![
                auth.clone(),
                (
                    "DPoP",
                    a.chave
                        .dpop("GET", &format!("{url}?x=1"), Some(&a.access), agora, &jti()),
                ),
            ],
            None,
        ),
        (
            "ath de outro token",
            vec![
                auth.clone(),
                (
                    "DPoP",
                    a.chave.dpop("GET", &url, Some(&b.access), agora, &jti()),
                ),
            ],
            None,
        ),
        (
            "sem ath",
            vec![
                auth.clone(),
                ("DPoP", a.chave.dpop("GET", &url, None, agora, &jti())),
            ],
            None,
        ),
        (
            "iat 120 s no passado",
            vec![
                auth.clone(),
                (
                    "DPoP",
                    a.chave
                        .dpop("GET", &url, Some(&a.access), agora - 120, &jti()),
                ),
            ],
            None,
        ),
        (
            "iat 120 s no futuro",
            vec![
                auth.clone(),
                (
                    "DPoP",
                    a.chave
                        .dpop("GET", &url, Some(&a.access), agora + 120, &jti()),
                ),
            ],
            None,
        ),
        (
            "assinada pela chave de outro aparelho",
            vec![
                auth.clone(),
                (
                    "DPoP",
                    b.chave.dpop("GET", &url, Some(&a.access), agora, &jti()),
                ),
            ],
            None,
        ),
        (
            "duas provas",
            vec![
                auth.clone(),
                ("DPoP", a.prova(&amb, "GET", caminho)),
                ("DPoP", a.prova(&amb, "GET", caminho)),
            ],
            None,
        ),
        (
            "Host fora das origens permitidas",
            vec![
                auth.clone(),
                (
                    "DPoP",
                    a.chave.dpop(
                        "GET",
                        "http://evil.example/api/v1/sessao-web/atual",
                        Some(&a.access),
                        agora,
                        &jti(),
                    ),
                ),
            ],
            Some("evil.example"),
        ),
    ];
    // Assinatura adulterada (último caractere trocado).
    let mut adulterada = a.prova(&amb, "GET", caminho);
    let ultimo = adulterada.pop().unwrap();
    adulterada.push(if ultimo == 'A' { 'B' } else { 'A' });
    vetores.push((
        "assinatura adulterada",
        vec![auth.clone(), ("DPoP", adulterada)],
        None,
    ));
    // Token inexistente com prova válida da chave.
    let falso = b64url_codificar(&[9u8; 32]);
    vetores.push((
        "access token inexistente",
        vec![
            ("Authorization", format!("DPoP {falso}")),
            (
                "DPoP",
                a.chave.dpop("GET", &url, Some(&falso), agora, &jti()),
            ),
        ],
        None,
    ));

    for (nome, cab, host) in &vetores {
        let r = pedir(amb.porta, "GET", caminho, *host, cab, None).await;
        assert_eq!(r.status, 401, "{nome}: {} {}", r.status, r.texto());
    }

    // `jti` repetido: a primeira passa, a reapresentação é `401`.
    let prova = a
        .chave
        .dpop("GET", &url, Some(&a.access), util::agora_unix(), &jti());
    let cab = vec![auth.clone(), ("DPoP", prova)];
    let r = pedir(amb.porta, "GET", caminho, None, &cab, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = pedir(amb.porta, "GET", caminho, None, &cab, None).await;
    assert_eq!(r.status, 401, "{}", r.texto());

    // O pedido certo segue passando.
    let r = a.pedir(&amb, "GET", caminho, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctm1_ctm2_renovar_graca_e_reuso_revoga_so_a_familia() {
    let amb = Ambiente::novo(true, None).await;
    let cookie = amb.sessao_web(ADM, Some(5)).await;
    let a = parear(&amb, &cookie, "operacao", 0x30).await;
    let irmao = parear(&amb, &cookie, "operacao", 0x31).await;

    let r = renovar(&amb, &a.chave, &a.refresh).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.cabeca.contains("cache-control: no-store"));
    let t1 = r.json();
    let r1 = t1["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(r1, a.refresh);

    // CTM-2: reapresentar o anterior em <= 30 s devolve o mesmo sucessor.
    let r = renovar(&amb, &a.chave, &a.refresh).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["refresh_token"].as_str().unwrap(), r1);

    // CTM-1: 31 s depois de usado, reapresentar o ancestral revoga a família inteira.
    sqlx::query(
        "UPDATE aparelhos_tokens_refresh SET usado_em = usado_em - 31 WHERE token_hash = ?1",
    )
    .bind(util::sha256_hex(a.refresh.as_bytes()))
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let r = renovar(&amb, &a.chave, &a.refresh).await;
    assert_eq!(r.status, 401, "{}", r.texto());
    assert_eq!(r.codigo(), "aparelho_revogado");
    // O sucessor também morreu e o aparelho não autentica mais.
    let r = renovar(&amb, &a.chave, &r1).await;
    assert_eq!(r.status, 401, "{}", r.texto());
    let novo_access = t1["access_token"].as_str().unwrap().to_owned();
    let a1 = Aparelho {
        chave: Chave::nova(0x30),
        aparelho_id: a.aparelho_id.clone(),
        access: novo_access,
        refresh: r1,
    };
    let r = a1
        .pedir(&amb, "GET", "/api/v1/sessao-web/atual", None)
        .await;
    assert_eq!(r.status, 401, "{}", r.texto());
    assert_eq!(r.codigo(), "aparelho_revogado");
    // O irmão segue ativo.
    let r = irmao
        .pedir(&amb, "GET", "/api/v1/sessao-web/atual", None)
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // Refresh do irmão apresentado com a chave de outro aparelho: revoga a família dele.
    let r = renovar(&amb, &Chave::nova(0x30), &irmao.refresh).await;
    assert_eq!(r.status, 401, "{}", r.texto());
    let r = irmao
        .pedir(&amb, "GET", "/api/v1/sessao-web/atual", None)
        .await;
    assert_eq!(r.status, 401, "{}", r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctm6_revogar_derruba_so_o_aparelho_e_sair_encerra_o_proprio() {
    let amb = Ambiente::novo(true, None).await;
    let cookie = amb.sessao_web(ADM, Some(5)).await;
    let a = parear(&amb, &cookie, "operacao", 0x40).await;
    let b = parear(&amb, &cookie, "operacao", 0x41).await;
    let c = parear(&amb, &cookie, "leitura", 0x42).await;

    // Outra pessoa não revoga aparelho alheio (404 sem oráculo).
    let cookie_ana = amb.sessao_web(ANA, None).await;
    let r = amb
        .tela(
            "POST",
            &format!("/api/v1/aparelhos/{}/revogar", a.aparelho_id),
            &cookie_ana,
            None,
        )
        .await;
    assert_eq!(r.status, 404, "{}", r.texto());

    let r = amb
        .tela(
            "POST",
            &format!("/api/v1/aparelhos/{}/revogar", a.aparelho_id),
            &cookie,
            None,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = a.pedir(&amb, "GET", "/api/v1/sessao-web/atual", None).await;
    assert_eq!(r.status, 401, "{}", r.texto());
    assert_eq!(r.codigo(), "aparelho_revogado");
    let r = renovar(&amb, &a.chave, &a.refresh).await;
    assert_eq!(r.status, 401, "{}", r.texto());
    let r = b.pedir(&amb, "GET", "/api/v1/sessao-web/atual", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // `leitura` não revoga (mutação fora da lista fechada de manutenção própria).
    let r = c
        .pedir(
            &amb,
            "POST",
            &format!("/api/v1/aparelhos/{}/revogar", b.aparelho_id),
            None,
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());

    // `sair` (manutenção própria) vale até para `leitura`.
    let r = c.pedir(&amb, "POST", "/api/v1/aparelhos/sair", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = c.pedir(&amb, "GET", "/api/v1/sessao-web/atual", None).await;
    assert_eq!(r.status, 401, "{}", r.texto());
    let r = b.pedir(&amb, "GET", "/api/v1/sessao-web/atual", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // `sair` sem aparelho (cookie) é `401`.
    let r = amb
        .tela("POST", "/api/v1/aparelhos/sair", &cookie, None)
        .await;
    assert_eq!(r.status, 401, "{}", r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctm8_escopo_leitura_e_pareamento_admin_sem_nucleo_falha_fechado() {
    let amb = Ambiente::novo(true, None).await;
    let cookie = amb.sessao_web(ADM, Some(5)).await;

    // Escopo `leitura`: lê, não muta fora da lista fechada.
    let l = parear(&amb, &cookie, "leitura", 0x50).await;
    let r = l.pedir(&amb, "GET", "/api/v1/sessao-web/atual", None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = l
        .pedir(&amb, "POST", "/api/v1/areas", Some(&json!({"nome": "x"})))
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());

    // Pedido de pareamento `admin`: desde a WIRE-1b-a o Nível 3 é o central do C3
    // (`i2_comum::exigir_nivel3`), que mora no `NucleoDominio`. Este banco sobe sem ele
    // (`montar_app(srv, None)`): todo escopo do pedido `admin` (inclusive `operacao`, e com um id
    // qualquer) falha fechado com `503 servidor.indisponivel`. O fluxo com a prova central está em
    // `m1_wire_1ba.rs`.
    let p = iniciar_pareamento(&amb, &cookie, "admin", 0x53, "Desktop novo").await;
    for (escopo, n3) in [
        ("admin", None),
        ("operacao", None),
        ("admin", Some("des_inexistente_0000000000000001")),
    ] {
        let mut corpo = json!({"sas": p.sas, "escopo": escopo});
        if let Some(n3) = n3 {
            corpo["desafio_nivel3_id"] = Value::String(n3.to_owned());
        }
        let r = amb
            .tela(
                "POST",
                &format!("/api/v1/aparelhos/parear/{}/confirmar", p.desafio_id),
                &cookie,
                Some(&corpo),
            )
            .await;
        assert_eq!(r.status, 503, "{escopo}: {}", r.texto());
        assert_eq!(r.codigo(), "servidor.indisponivel");
    }

    // `leitura` também não abre desafio Nível 3 (POST fora da lista fechada do escopo).
    let r = l
        .pedir(
            &amb,
            "POST",
            "/api/v1/auth/nivel3/desafios",
            Some(&json!({})),
        )
        .await;
    assert_eq!(r.status, 403, "{}", r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legado_orq_at_sem_dpop_so_com_a_flag_de_teste() {
    let amb = Ambiente::novo(false, None).await;
    let agora = util::agora_unix();
    let ap_id = util::novo_id("ap").unwrap();
    let tok = format!("orq_at_{}", util::sha256_hex(ap_id.as_bytes()));
    let pool = amb.srv.banco.pool_nucleo();
    sqlx::query(
        "INSERT INTO sessoes_dispositivo \
         (aparelho_id, pessoa, nome, plataforma, chave_publica, algoritmo_chave, escopo, \
          versao_seguranca, epoca_aparelhos, epoca_seguranca_global, criado_em, ultimo_uso_em) \
         VALUES (?1, ?2, 'Teste', 'desktop_linux', ?3, 'ed25519', 'operacao', 1, 1, 1, ?4, ?4)",
    )
    .bind(&ap_id)
    .bind(ADM)
    .bind(format!("kpub-{ap_id}"))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO aparelhos_tokens_acesso (token_hash, aparelho_id, familia_id, criado_em, expira_em) \
         VALUES (?1, ?2, 'fam1', ?3, ?4)",
    )
    .bind(util::sha256_hex(tok.as_bytes()))
    .bind(&ap_id)
    .bind(agora)
    .bind(agora + 600)
    .execute(pool)
    .await
    .unwrap();
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        None,
        &[("Authorization", format!("Bearer {tok}"))],
        None,
    )
    .await;
    assert_eq!(r.status, 401, "{}", r.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sw_3591_service_worker_allowed_so_na_rota_do_sw() {
    let ativos = tempfile::tempdir().unwrap();
    let lazy = ativos.path().join("ativos/js/lazy");
    std::fs::create_dir_all(&lazy).unwrap();
    std::fs::write(
        lazy.join("n3a-sw.js"),
        b"self.addEventListener('fetch', () => {});\n",
    )
    .unwrap();
    std::fs::write(lazy.join("areas.js"), b"export {};\n").unwrap();
    // O nome antigo (`sw.js`) não amplia escopo nem se existir.
    std::fs::write(lazy.join("sw.js"), b"export {};\n").unwrap();
    std::fs::write(
        ativos.path().join("index.html"),
        b"<!doctype html><title>t</title>\n",
    )
    .unwrap();
    let amb = Ambiente::novo(true, Some(ativos.path().to_path_buf())).await;
    let versao = servico::web::versao_embutida();

    let r = pedir(
        amb.porta,
        "GET",
        &format!("/ativos/{versao}/js/lazy/n3a-sw.js"),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(
        r.cabeca.contains("\r\nservice-worker-allowed: /\r\n")
            || r.cabeca.ends_with("\r\nservice-worker-allowed: /"),
        "{}",
        r.cabeca
    );
    // HEAD também leva o cabeçalho.
    let r = pedir(
        amb.porta,
        "HEAD",
        &format!("/ativos/{versao}/js/lazy/n3a-sw.js"),
        None,
        &[],
        None,
    )
    .await;
    assert!(
        r.cabeca.contains("service-worker-allowed: /"),
        "{}",
        r.cabeca
    );
    // Nenhum outro ativo amplia escopo.
    for outro in ["js/lazy/areas.js", "js/lazy/sw.js", "js/lazy/nao-existe.js"] {
        let r = pedir(
            amb.porta,
            "GET",
            &format!("/ativos/{versao}/{outro}"),
            None,
            &[],
            None,
        )
        .await;
        assert!(
            !r.cabeca.contains("service-worker-allowed"),
            "{outro}: {}",
            r.cabeca
        );
    }
    // Versão errada é `404` sem o cabeçalho.
    let r = pedir(
        amb.porta,
        "GET",
        "/ativos/v0/js/lazy/n3a-sw.js",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    assert!(!r.cabeca.contains("service-worker-allowed"));
    drop(ativos);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listar_aparelhos_ativos_escopo_isolamento_e_epocas() {
    let amb = Ambiente::novo(true, None).await;

    // Sem credencial → 401.
    let r_unauth = pedir(amb.porta, "GET", "/api/v1/aparelhos", None, &[], None).await;
    assert_eq!(r_unauth.status, 401, "{}", r_unauth.texto());
    assert_eq!(r_unauth.codigo(), "acesso.nao_autenticado");

    // Ator de serviço → 403 (só pessoa autenticada).
    let r_srv = pedir(
        amb.porta,
        "GET",
        "/api/v1/aparelhos",
        None,
        &[("Authorization", format!("Bearer {TOK_SRV}"))],
        None,
    )
    .await;
    assert_eq!(r_srv.status, 403, "{}", r_srv.texto());

    // Sessão web da Ana sem aparelhos pareados → 200 lista vazia, no-store.
    let cookie_ana = amb.sessao_web(ANA, Some(30)).await;
    let cookie_adm = amb.sessao_web(ADM, Some(30)).await;
    let r_vazio = amb
        .tela("GET", "/api/v1/aparelhos", &cookie_ana, None)
        .await;
    assert_eq!(r_vazio.status, 200, "{}", r_vazio.texto());
    assert!(
        r_vazio.cabeca.contains("cache-control: no-store"),
        "{}",
        r_vazio.cabeca
    );
    assert_eq!(r_vazio.json()["ok"], true);
    assert_eq!(r_vazio.json()["aparelhos"], json!([]));

    // Pareia 2 aparelhos da Ana (operacao e leitura) e 1 do Adm (não pode vazar para Ana).
    let ana_op = parear(&amb, &cookie_ana, "operacao", 0x71).await;
    let ana_lei = parear(&amb, &cookie_ana, "leitura", 0x72).await;
    let adm_op = parear(&amb, &cookie_adm, "operacao", 0x73).await;

    // Diferencia ultimo_uso_em para validar ordenação DESC.
    let pool = amb.srv.banco.pool_nucleo();
    let t_base = util::agora_unix();
    sqlx::query("UPDATE sessoes_dispositivo SET ultimo_uso_em = ?1 WHERE aparelho_id = ?2")
        .bind(t_base - 120)
        .bind(&ana_op.aparelho_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE sessoes_dispositivo SET ultimo_uso_em = ?1 WHERE aparelho_id = ?2")
        .bind(t_base - 10)
        .bind(&ana_lei.aparelho_id)
        .execute(pool)
        .await
        .unwrap();

    // Pela sessão web, Ana vê somente os 2 dela, ordenados por ultimo_uso DESC, atual = false e sem segredos.
    let r_web = amb
        .tela("GET", "/api/v1/aparelhos", &cookie_ana, None)
        .await;
    assert_eq!(r_web.status, 200, "{}", r_web.texto());
    let lista = r_web.json()["aparelhos"].as_array().unwrap().clone();
    assert_eq!(lista.len(), 2, "{}", r_web.texto());
    assert_eq!(lista[0]["id"], ana_lei.aparelho_id);
    assert_eq!(lista[0]["aparelho_id"], ana_lei.aparelho_id);
    assert_eq!(lista[0]["nome"], "PC 114");
    assert_eq!(lista[0]["plataforma"], "desktop_linux");
    assert_eq!(lista[0]["escopo"], "leitura");
    assert_eq!(lista[0]["ultimo_uso"], t_base - 10);
    assert_eq!(lista[0]["ultimo_uso_em"], t_base - 10);
    assert!(lista[0]["criado_em"].as_i64().unwrap() > 0);
    assert_eq!(lista[0]["atual"], false);
    assert_eq!(lista[1]["id"], ana_op.aparelho_id);
    assert_eq!(lista[1]["atual"], false);
    for item in &lista {
        assert_ne!(item["id"], adm_op.aparelho_id, "aparelho alheio vazou");
        for proibido in [
            "chave_publica",
            "ultimo_ip",
            "access_token",
            "refresh_token",
        ] {
            assert!(item.get(proibido).is_none(), "{proibido} vazou na listagem");
        }
    }

    // Via DPoP com escopo `leitura`: permitido e marca o próprio aparelho como `atual: true`.
    let r_dpop = ana_lei.pedir(&amb, "GET", "/api/v1/aparelhos", None).await;
    assert_eq!(r_dpop.status, 200, "{}", r_dpop.texto());
    let lista_dpop = r_dpop.json()["aparelhos"].as_array().unwrap().clone();
    assert_eq!(lista_dpop.len(), 2);
    let atual_lei = lista_dpop
        .iter()
        .find(|x| x["id"] == ana_lei.aparelho_id)
        .unwrap();
    let atual_op = lista_dpop
        .iter()
        .find(|x| x["id"] == ana_op.aparelho_id)
        .unwrap();
    assert_eq!(atual_lei["atual"], true);
    assert_eq!(atual_op["atual"], false);

    // Revogar um aparelho o remove imediatamente da listagem.
    let r_rev = amb
        .tela(
            "POST",
            &format!("/api/v1/aparelhos/{}/revogar", ana_op.aparelho_id),
            &cookie_ana,
            None,
        )
        .await;
    assert_eq!(r_rev.status, 200, "{}", r_rev.texto());
    let r_pos_rev = amb
        .tela("GET", "/api/v1/aparelhos", &cookie_ana, None)
        .await;
    assert_eq!(r_pos_rev.status, 200, "{}", r_pos_rev.texto());
    let rest = r_pos_rev.json()["aparelhos"].as_array().unwrap().clone();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0]["id"], ana_lei.aparelho_id);

    // Avançar `epoca_aparelhos` (revogação em massa) oculta o aparelho invalidado.
    sqlx::query("UPDATE auth_contas SET epoca_aparelhos = epoca_aparelhos + 1 WHERE pessoa = ?1")
        .bind(ANA)
        .execute(pool)
        .await
        .unwrap();
    let r_pos_ep = amb
        .tela("GET", "/api/v1/aparelhos", &cookie_ana, None)
        .await;
    assert_eq!(r_pos_ep.status, 200, "{}", r_pos_ep.texto());
    assert_eq!(r_pos_ep.json()["aparelhos"], json!([]));

    // O aparelho do Adm segue listado na sessão do Adm até que a época global avance.
    let r_adm = amb
        .tela("GET", "/api/v1/aparelhos", &cookie_adm, None)
        .await;
    assert_eq!(r_adm.status, 200, "{}", r_adm.texto());
    assert_eq!(r_adm.json()["aparelhos"].as_array().unwrap().len(), 1);
    sqlx::query(
        "INSERT INTO auth_instalacao_estado (id, epoca_seguranca_global, atualizado_em) \
         VALUES (1, 2, ?1) \
         ON CONFLICT(id) DO UPDATE SET \
             epoca_seguranca_global = auth_instalacao_estado.epoca_seguranca_global + 1, \
             atualizado_em = excluded.atualizado_em",
    )
    .bind(util::agora_unix())
    .execute(pool)
    .await
    .unwrap();
    let cookie_adm2 = amb.sessao_web(ADM, Some(30)).await;
    let r_adm_ep = amb
        .tela("GET", "/api/v1/aparelhos", &cookie_adm2, None)
        .await;
    assert_eq!(r_adm_ep.status, 200, "{}", r_adm_ep.texto());
    assert_eq!(r_adm_ep.json()["aparelhos"], json!([]));
}
