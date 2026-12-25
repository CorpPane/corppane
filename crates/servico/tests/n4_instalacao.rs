//! B3 (onda das ações): instalação e atualizações do C8 (`crates/servico/src/c8_instalacao.rs`).
//!
//! **Escritos e não rodados** (a fatia não roda cargo). Cobrem: papéis (administrador, membro,
//! `so_apps`, serviço, sem credencial) nas 3 rotas, formas das respostas, `verificar` sem feed
//! configurado (`503 atualizacao.nao_configurada`, sem tocar no transporte), feed falso por
//! transporte injetado (molde de `ConfigNucleoDominio.cliente_http_nuvem`) com manifesto assinado
//! em Minisign `Ed` (versão nova, igual e menor que a do binário), assinatura inválida, assinatura
//! pré-hash `ED` recusada, corpo com campo desconhecido, `Idempotency-Key` ausente, repetição
//! idempotente e o teto de 6 verificações por hora.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};
use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir, subir,
    subir_com,
};
use nucleo_fundacao::Recusa;
use nucleo_redesenho::atualizacao_p11::manifesto::{
    AlvoRelease, ArtefatoRelease, CanalAtualizacao, FormatoArtefato, ManifestoRelease,
    TrustedCommentCanonica,
};
use serde_json::Value;
use servico::c8_instalacao::{
    ArquivoFeed, ConfigC8Instalacao, FutFeed, FutFonte, ROTAS, RespostaFonte,
    TransporteFeedAtualizacao, TransporteFeedInjetado, VERSAO_BINARIO, VERSAO_SEQ_BINARIO,
    VerificadorFonteGit, VerificadorFonteInjetado,
};

const INSTALACAO: &str = "/api/v1/config/instalacao";
const ATUALIZACOES: &str = "/api/v1/config/atualizacoes";
const VERIFICAR: &str = "/api/v1/config/atualizacoes/verificar";
const APLICAR: &str = "/api/v1/config/atualizacoes/aplicar";
const FEED: &str = "https://releases.exemplo.com.br/estavel/release-manifest.json";

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("b3-{n}-0123456789"))
}

async fn ler(a: &Ambiente, tok: &str, caminho: &str) -> Resp {
    pedir(a.porta, "GET", caminho, &[bearer(tok), origem()], None).await
}

async fn verificar(a: &Ambiente, tok: &str, chave: &str, corpo: &str) -> Resp {
    pedir(
        a.porta,
        "POST",
        VERIFICAR,
        &[bearer(tok), origem(), acao(), idem(chave)],
        Some(corpo),
    )
    .await
}

async fn aplicar(a: &Ambiente, tok: &str, chave: &str, corpo: &str) -> Resp {
    pedir(
        a.porta,
        "POST",
        APLICAR,
        &[bearer(tok), origem(), acao(), idem(chave)],
        Some(corpo),
    )
    .await
}

// ------------------------------------------------------------ Minisign de teste

/// Chave Minisign `Ed` de teste: semente fixa, id da chave = 8 bytes da semente.
struct ChaveTeste {
    sk: SigningKey,
    id: [u8; 8],
}

impl ChaveTeste {
    fn nova(semente: u8) -> Self {
        Self {
            sk: SigningKey::from_bytes(&[semente; 32]),
            id: [semente, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, semente],
        }
    }

    /// Linha base64 do `.pub` (`Ed` + id + chave pública).
    fn publica(&self) -> String {
        let mut b = b"Ed".to_vec();
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.sk.verifying_key().to_bytes());
        STANDARD.encode(b)
    }

    fn id_hex(&self) -> String {
        format!("{:016x}", u64::from_le_bytes(self.id))
    }

    /// `.minisig` no formato da linha de comando (`minisign -S -l`, ou `ED` com `pre_hash`).
    fn assinar(&self, mensagem: &[u8], comentario: &str, algoritmo: &[u8; 2]) -> String {
        let assinatura = self.sk.sign(mensagem).to_bytes();
        let mut linha = algoritmo.to_vec();
        linha.extend_from_slice(&self.id);
        linha.extend_from_slice(&assinatura);
        let mut coberto = assinatura.to_vec();
        coberto.extend_from_slice(comentario.as_bytes());
        let global = self.sk.sign(&coberto).to_bytes();
        format!(
            "untrusted comment: assinatura de teste\n{}\ntrusted comment: {comentario}\n{}\n",
            STANDARD.encode(linha),
            STANDARD.encode(global)
        )
    }
}

fn alvo_do_host() -> AlvoRelease {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "aarch64") => AlvoRelease::LinuxAarch64Base,
        ("windows", _) => AlvoRelease::WindowsX86_64Desktop,
        _ => AlvoRelease::LinuxX86_64Base,
    }
}

fn manifesto(versao: &str, versao_seq: i64) -> ManifestoRelease {
    let agora = servico::util::agora_unix();
    let alvo = alvo_do_host();
    let formato = if alvo == AlvoRelease::WindowsX86_64Desktop {
        FormatoArtefato::VelopackNupkg
    } else {
        FormatoArtefato::TarZst
    };
    let ext = if alvo == AlvoRelease::WindowsX86_64Desktop {
        "nupkg"
    } else {
        "tar.zst"
    };
    let arquivo = format!("orquestrador-{versao}-{}.{ext}", alvo.como_str());
    ManifestoRelease {
        formato_versao: 1,
        produto: "orquestrador-nucleo".to_owned(),
        versao: versao.to_owned(),
        versao_seq,
        canal: CanalAtualizacao::Estavel,
        publicado_em: agora - 60,
        expira_em: agora + 86_400 * 30,
        min_versao_upgrade: "0.0.1".to_owned(),
        contrato_motor_min: 1,
        contrato_motor_max: 1,
        migracao_nucleo_max: nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO,
        migracao_eventos_max: nucleo_fundacao::esquema::VERSAO_ESQUEMA_EVENTOS,
        notas_resumo: format!("Release {versao} de teste."),
        chaves_revogadas: Vec::new(),
        artefatos: vec![ArtefatoRelease {
            alvo,
            formato,
            url_rel: format!("releases/{versao}/{arquivo}"),
            arquivo,
            tamanho_bytes: 1024,
            sha256: "ab".repeat(32),
            binario_principal_bytes: 20 * 1024 * 1024,
            delta_de_versao: None,
            delta_arquivo: None,
            delta_sha256: None,
            delta_tamanho_bytes: None,
            papeis_incluidos: vec!["servico".to_owned(), "motor".to_owned()],
            authenticode_thumbprint_sha256: None,
        }],
    }
}

/// Manifesto em bytes e o `.minisig` dele, assinado pela chave dada.
fn publicado_de(
    chave: &ChaveTeste,
    m: &ManifestoRelease,
    algoritmo: &[u8; 2],
) -> (Vec<u8>, String) {
    let bytes = serde_json::to_vec(m).unwrap();
    let tc = TrustedCommentCanonica::de_manifesto(m, &bytes).formatar();
    let sig = chave.assinar(&bytes, &tc, algoritmo);
    (bytes, sig)
}

fn publicado(chave: &ChaveTeste, versao: &str, seq: i64, algoritmo: &[u8; 2]) -> (Vec<u8>, String) {
    publicado_de(chave, &manifesto(versao, seq), algoritmo)
}

// ------------------------------------------------------------ feed falso

/// O que o feed falso serve agora (trocável no meio do teste).
#[derive(Clone, Default)]
struct Oferta {
    manifesto: Vec<u8>,
    minisig: String,
    /// `Some(status)`: toda busca falha com esse status (`502` = rede, `413` = teto).
    falha: Option<u16>,
    /// URL final do `.minisig` depois de "redirecionar" (`None` = a própria URL pedida).
    url_final_minisig: Option<String>,
}

#[derive(Default)]
struct FeedFalso {
    oferta: Mutex<Oferta>,
    chamadas: AtomicUsize,
}

impl FeedFalso {
    fn novo(manifesto: Vec<u8>, minisig: String) -> Arc<Self> {
        Arc::new(Self {
            oferta: Mutex::new(Oferta {
                manifesto,
                minisig,
                ..Oferta::default()
            }),
            chamadas: AtomicUsize::new(0),
        })
    }

    fn n(&self) -> usize {
        self.chamadas.load(Ordering::SeqCst)
    }

    fn trocar(&self, f: impl FnOnce(&mut Oferta)) {
        f(&mut self.oferta.lock().unwrap());
    }
}

impl TransporteFeedAtualizacao for FeedFalso {
    fn buscar<'a>(&'a self, url: &'a str, max_bytes: usize) -> FutFeed<'a> {
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            let o = self.oferta.lock().unwrap().clone();
            if let Some(st) = o.falha {
                return Err(Recusa::nova(st, "falha simulada"));
            }
            let (corpo, url_final) = if url == FEED {
                (o.manifesto, url.to_owned())
            } else if url == format!("{FEED}.minisig") {
                (
                    o.minisig.into_bytes(),
                    o.url_final_minisig.unwrap_or_else(|| url.to_owned()),
                )
            } else {
                return Err(Recusa::nova(502, format!("url inesperada: {url}")));
            };
            if corpo.len() > max_bytes {
                return Err(Recusa::nova(413, "corpo acima do teto"));
            }
            Ok(ArquivoFeed { url_final, corpo })
        })
    }
}

/// Sobe com o feed falso e as 2 chaves (primária = semente 7, rotação = semente 9), com o
/// intervalo após falha dado.
async fn subir_com_feed_intervalo(
    manifesto: Vec<u8>,
    minisig: String,
    intervalo_apos_falha_s: i64,
) -> (Ambiente, Arc<FeedFalso>) {
    let feed = FeedFalso::novo(manifesto, minisig);
    let injetado: Arc<dyn TransporteFeedAtualizacao> = feed.clone();
    let a = subir_com(|c| {
        let c8 = &mut c.cadernos.c8_instalacao;
        c8.feed_url = FEED.to_owned();
        c8.chave_primaria = ChaveTeste::nova(7).publica();
        c8.chave_rotacao = ChaveTeste::nova(9).publica();
        c8.intervalo_apos_falha_s = intervalo_apos_falha_s;
        c8.transporte_feed = Some(TransporteFeedInjetado(injetado));
    })
    .await;
    (a, feed)
}

async fn subir_com_feed(manifesto: Vec<u8>, minisig: String) -> (Ambiente, Arc<FeedFalso>) {
    subir_com_feed_intervalo(manifesto, minisig, 30).await
}

async fn linhas_estado(a: &Ambiente) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM atualizacao_estado")
        .fetch_one(a.srv.banco.pool_nucleo())
        .await
        .unwrap();
    n
}

fn assert_erro(r: &Resp, status: u16, codigo: &str) {
    assert_eq!(
        r.status,
        status,
        "{codigo}: {}",
        String::from_utf8_lossy(&r.corpo)
    );
    assert_eq!(r.codigo(), codigo, "{}", String::from_utf8_lossy(&r.corpo));
}

// ------------------------------------------------------------ testes

#[test]
fn rotas_do_modulo() {
    assert_eq!(ROTAS.len(), 4);
    let todas: Vec<_> = servico::api_v1::ROTAS.to_vec();
    for r in ROTAS {
        assert!(todas.contains(r), "{r:?} fora de api_v1::ROTAS");
    }
    // 0.1.0 → 100 (maior * 10000 + menor * 100 + correção).
    assert_eq!(VERSAO_BINARIO, env!("CARGO_PKG_VERSION"));
    const { assert!(VERSAO_SEQ_BINARIO >= 1) };
}

#[tokio::test]
async fn papeis_nas_tres_rotas() {
    let a = subir().await;
    for caminho in [INSTALACAO, ATUALIZACOES] {
        assert_eq!(ler(&a, TOK_ADM, caminho).await.status, 200, "{caminho}");
        assert_erro(&ler(&a, TOK_BOB, caminho).await, 403, "acesso.proibido");
        assert_erro(
            &ler(&a, TOK_SO_APPS, caminho).await,
            403,
            "acesso.somente_apps",
        );
        assert_eq!(ler(&a, TOK_SVC, caminho).await.status, 403, "{caminho}");
        let sem = pedir(a.porta, "GET", caminho, &[origem()], None).await;
        assert_eq!(sem.status, 401, "{caminho}");
    }
    assert_erro(
        &verificar(&a, TOK_BOB, "bob", "{}").await,
        403,
        "acesso.proibido",
    );
    assert_erro(
        &verificar(&a, TOK_SO_APPS, "soapps", "{}").await,
        403,
        "acesso.somente_apps",
    );
    assert_eq!(verificar(&a, TOK_SVC, "svc", "{}").await.status, 403);
    let sem = pedir(
        a.porta,
        "POST",
        VERIFICAR,
        &[origem(), acao(), idem("anon")],
        Some("{}"),
    )
    .await;
    assert_eq!(sem.status, 401);
}

/// I1 (`docs/multi-instalacao.md`): `[instalacao] instancia` aparece na rota; sem ela, `null`.
#[tokio::test]
async fn instancia_da_configuracao_na_rota() {
    let a = subir().await;
    let v = ler(&a, TOK_ADM, INSTALACAO).await.json();
    assert!(v["instancia"].is_null(), "{v}");
    let a = subir_com(|c| c.instalacao.instancia = Some("acme".to_owned())).await;
    let r = ler(&a, TOK_ADM, INSTALACAO).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["instancia"], "acme");
}

#[tokio::test]
async fn formas_sem_instalador_nem_feed() {
    let a = subir().await;
    let r = ler(&a, TOK_ADM, INSTALACAO).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["registrada"], false);
    assert!(v["instalacao_id"].is_null());
    assert_eq!(v["modo"], "base");
    assert_eq!(v["plataforma_so"], std::env::consts::OS);
    assert_eq!(v["arquitetura"], std::env::consts::ARCH);
    assert!(v["dominios"].is_object());
    assert!(v["dominios"].get("portal").is_some());
    assert!(v["troca_endereco_ativa"].is_null());
    let receitas = v["receitas_resumo"].as_array().unwrap();
    assert_eq!(receitas.len(), 6);
    assert!(receitas.iter().all(|x| x["estado"].is_null()));
    assert_eq!(v["versao_binario"], VERSAO_BINARIO);
    assert_eq!(v["etag"].as_str().unwrap().len(), 16);

    let r = ler(&a, TOK_ADM, ATUALIZACOES).await;
    assert_eq!(r.status, 200);
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["estado"]["registrado"], false);
    assert_eq!(v["estado"]["canal"], "estavel");
    assert_eq!(v["estado"]["versao_atual"], VERSAO_BINARIO);
    assert_eq!(v["estado"]["versao_seq_atual"], VERSAO_SEQ_BINARIO);
    assert_eq!(v["versao_seq_binario"], VERSAO_SEQ_BINARIO);
    assert_eq!(v["verificacao_configurada"], false);
    assert!(v["disponivel"].is_null());
    for lista in [
        "quarentena",
        "componentes_drenando",
        "nos_versoes",
        "ultimas_trocas",
    ] {
        assert_eq!(v[lista], Value::Array(Vec::new()), "{lista}");
    }
    assert_eq!(v["etag"].as_str().unwrap().len(), 16);
}

#[tokio::test]
async fn verificar_sem_configuracao_nao_vai_a_rede() {
    // Transporte presente, chaves ausentes: 503 e nenhuma busca.
    let feed = FeedFalso::novo(Vec::new(), String::new());
    let injetado: Arc<dyn TransporteFeedAtualizacao> = feed.clone();
    let a = subir_com(|c| {
        c.cadernos.c8_instalacao.feed_url = FEED.to_owned();
        c.cadernos.c8_instalacao.transporte_feed = Some(TransporteFeedInjetado(injetado));
    })
    .await;
    let r = verificar(&a, TOK_ADM, "nc", "{}").await;
    assert_erro(&r, 503, "atualizacao.nao_configurada");
    let faltando = r.json()["erro"]["detalhes"]["faltando"].clone();
    assert_eq!(
        faltando,
        serde_json::json!(["chave_primaria", "chave_rotacao"])
    );
    assert_eq!(feed.n(), 0);
    // Nada gravado.
    let linhas: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM atualizacao_estado")
        .fetch_one(a.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(linhas.0, 0);

    // Sem nada configurado (padrão): os 3 campos faltam.
    let b = subir().await;
    let r = verificar(&b, TOK_ADM, "nc2", "").await;
    assert_erro(&r, 503, "atualizacao.nao_configurada");
    assert_eq!(
        r.json()["erro"]["detalhes"]["faltando"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test]
async fn verificar_valida_corpo_e_cabecalhos() {
    let a = subir().await;
    // Campo desconhecido: 400 antes de tudo o mais.
    let r = verificar(&a, TOK_ADM, "c1", r#"{"canal":"previa"}"#).await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.corpo));
    // Sem Idempotency-Key.
    let r = pedir(
        a.porta,
        "POST",
        VERIFICAR,
        &[bearer(TOK_ADM), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_erro(&r, 400, "contrato.campo_invalido");
    // Sem X-Nucleo-Acao.
    let r = pedir(
        a.porta,
        "POST",
        VERIFICAR,
        &[bearer(TOK_ADM), origem(), idem("c2")],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn feed_com_versao_nova_registra_e_repete_igual() {
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, "0.2.0", VERSAO_SEQ_BINARIO + 100, b"Ed");
    let (a, feed) = subir_com_feed(m, sig).await;

    let r = verificar(&a, TOK_ADM, "nova", "{}").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["ha_atualizacao"], true);
    assert_eq!(v["disponivel"]["versao"], "0.2.0");
    assert_eq!(v["disponivel"]["versao_seq"], VERSAO_SEQ_BINARIO + 100);
    assert_eq!(v["disponivel"]["canal"], "estavel");
    assert_eq!(v["disponivel"]["chave_id"], chave.id_hex());
    assert_eq!(v["disponivel"]["notas"], "Release 0.2.0 de teste.");
    assert!(v["verificado_em"].as_i64().unwrap() > 0);
    assert_eq!(feed.n(), 2);

    // Repetição com a mesma chave: mesma resposta, sem nova busca.
    let r2 = verificar(&a, TOK_ADM, "nova", "{}").await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.json()["disponivel"], v["disponivel"]);
    assert_eq!(feed.n(), 2);

    // O GET mostra o registrado.
    let g = ler(&a, TOK_ADM, ATUALIZACOES).await.json();
    assert_eq!(g["estado"]["registrado"], true);
    assert_eq!(g["estado"]["versao_atual"], VERSAO_BINARIO);
    assert_eq!(
        g["estado"]["maior_versao_seq_vista"],
        VERSAO_SEQ_BINARIO + 100
    );
    assert!(g["estado"]["ultima_verificacao_em"].as_i64().is_some());
    assert_eq!(g["verificacao_configurada"], true);
    assert_eq!(g["disponivel"]["versao"], "0.2.0");
    assert_eq!(g["disponivel"]["sinais"], Value::Array(Vec::new()));

    // Auditoria no eventos.
    let aud: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT ator, alvo, resultado FROM atualizacao_auditoria_ext \
          WHERE subsistema = 'atualizacao' AND acao = 'verificar'",
    )
    .fetch_all(a.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(
        aud,
        vec![("adm".to_owned(), "0.2.0".to_owned(), "ok".to_owned())]
    );
}

#[tokio::test]
async fn feed_com_a_versao_instalada_nao_tem_novidade() {
    let chave = ChaveTeste::nova(9); // a de rotação também vale
    let (m, sig) = publicado(&chave, VERSAO_BINARIO, VERSAO_SEQ_BINARIO, b"Ed");
    let (a, _) = subir_com_feed(m, sig).await;
    let r = verificar(&a, TOK_ADM, "igual", "{}").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let v = r.json();
    assert_eq!(v["ha_atualizacao"], false);
    assert!(v["disponivel"].is_null());
    let g = ler(&a, TOK_ADM, ATUALIZACOES).await.json();
    assert_eq!(g["estado"]["registrado"], true);
    assert!(g["disponivel"].is_null());
}

#[tokio::test]
async fn feed_com_versao_menor_e_downgrade() {
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, "0.0.9", 9, b"Ed");
    let (a, _) = subir_com_feed(m, sig).await;
    let r = verificar(&a, TOK_ADM, "menor", "{}").await;
    assert_erro(&r, 409, "atualizacao.downgrade_recusado");
    // A linha nasce com a versão do binário e a marca d'água não desce.
    let g = ler(&a, TOK_ADM, ATUALIZACOES).await.json();
    assert_eq!(g["estado"]["versao_seq_atual"], VERSAO_SEQ_BINARIO);
    assert_eq!(g["estado"]["maior_versao_seq_vista"], VERSAO_SEQ_BINARIO);
    assert!(g["disponivel"].is_null());
}

#[tokio::test]
async fn assinatura_invalida_e_recusada() {
    let chave = ChaveTeste::nova(7);
    // Manifesto trocado depois de assinado.
    let (mut m, sig) = publicado(&chave, "0.2.0", VERSAO_SEQ_BINARIO + 100, b"Ed");
    let i = m.iter().position(|b| *b == b'R').unwrap();
    m[i] = b'r';
    let (a, _) = subir_com_feed(m, sig).await;
    assert_erro(
        &verificar(&a, TOK_ADM, "troca", "{}").await,
        422,
        "atualizacao.assinatura_invalida",
    );
    // Nada grava antes da assinatura: a linha de estado nem nasce.
    assert_eq!(linhas_estado(&a).await, 0);
    let g = ler(&a, TOK_ADM, ATUALIZACOES).await.json();
    assert!(g["disponivel"].is_null());
    assert_eq!(g["estado"]["registrado"], false);

    // Chave fora das 2 configuradas.
    let estranha = ChaveTeste::nova(42);
    let (m, sig) = publicado(&estranha, "0.2.0", VERSAO_SEQ_BINARIO + 100, b"Ed");
    let (b, _) = subir_com_feed(m, sig).await;
    assert_erro(
        &verificar(&b, TOK_ADM, "estranha", "{}").await,
        422,
        "atualizacao.assinatura_invalida",
    );
    assert_eq!(linhas_estado(&b).await, 0);

    // Formato pré-hash `ED`: ainda não aceito.
    let (m, sig) = publicado(&chave, "0.2.0", VERSAO_SEQ_BINARIO + 100, b"ED");
    let (c, _) = subir_com_feed(m, sig).await;
    assert_erro(
        &verificar(&c, TOK_ADM, "prehash", "{}").await,
        422,
        "atualizacao.assinatura_invalida",
    );
    assert_eq!(linhas_estado(&c).await, 0);
}

#[tokio::test]
async fn teto_de_seis_verificacoes_por_hora() {
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, VERSAO_BINARIO, VERSAO_SEQ_BINARIO, b"Ed");
    let (a, feed) = subir_com_feed(m, sig).await;
    for n in 0..6 {
        let r = verificar(&a, TOK_ADM, &format!("teto{n}"), "{}").await;
        assert_eq!(r.status, 200, "{n}: {}", String::from_utf8_lossy(&r.corpo));
    }
    let r = verificar(&a, TOK_ADM, "teto6", "{}").await;
    assert_erro(&r, 429, "acesso.limite_excedido");
    assert_eq!(r.json()["erro"]["detalhes"]["motivo"], "cota_hora");
    let espera: i64 = r.h("retry-after").unwrap().parse().unwrap();
    assert!((1..=3_600).contains(&espera));
    assert_eq!(feed.n(), 12);
}

// ------------------------------------------------------------ B3b

/// Semeia `atualizacao_estado` (versão do binário) com a maior seq já vista dada.
async fn semear_estado(a: &Ambiente, maior_vista: i64) {
    sqlx::query(
        "INSERT INTO atualizacao_estado (id, canal, feed_url, versao_atual, versao_seq_atual, \
            maior_versao_seq_vista, rollback_disponivel, estado_ciclo, atualizado_em, etag) \
         VALUES (1, 'estavel', ?1, ?2, ?3, ?4, 0, 'estavel', ?5, '')",
    )
    .bind(FEED)
    .bind(VERSAO_BINARIO)
    .bind(VERSAO_SEQ_BINARIO)
    .bind(maior_vista)
    .bind(servico::util::agora_unix())
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

async fn revogadas(a: &Ambiente) -> Vec<String> {
    let v: Vec<(String,)> =
        sqlx::query_as("SELECT key_id FROM atualizacao_chaves_revogadas ORDER BY key_id")
            .fetch_all(a.srv.banco.pool_nucleo())
            .await
            .unwrap();
    v.into_iter().map(|x| x.0).collect()
}

#[tokio::test]
async fn download_falho_nao_grava_estado() {
    let (a, feed) = subir_com_feed_intervalo(Vec::new(), String::new(), 0).await;
    feed.trocar(|o| o.falha = Some(502));
    assert_erro(
        &verificar(&a, TOK_ADM, "rede", "{}").await,
        502,
        "atualizacao.feed_indisponivel",
    );
    assert_eq!(linhas_estado(&a).await, 0);
}

#[tokio::test]
async fn corpo_acima_do_teto_e_recusado() {
    let (a, _) = subir_com_feed(vec![b' '; 256 * 1024 + 1], String::new()).await;
    assert_erro(
        &verificar(&a, TOK_ADM, "teto", "{}").await,
        422,
        "atualizacao.tamanho_excedido",
    );
    assert_eq!(linhas_estado(&a).await, 0);
}

#[tokio::test]
async fn manifesto_e_minisig_de_origens_diferentes() {
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, "0.2.0", VERSAO_SEQ_BINARIO + 100, b"Ed");
    let (a, feed) = subir_com_feed(m, sig).await;
    feed.trocar(|o| {
        o.url_final_minisig =
            Some("https://cdn.outro.exemplo.com.br/release-manifest.json.minisig".to_owned());
    });
    assert_erro(
        &verificar(&a, TOK_ADM, "origem", "{}").await,
        422,
        "atualizacao.feed_url_invalida",
    );
    // Porta diferente também não vale.
    feed.trocar(|o| {
        o.url_final_minisig = Some(
            "https://releases.exemplo.com.br:8443/estavel/release-manifest.json.minisig".to_owned(),
        );
    });
    assert_erro(
        &verificar(&a, TOK_ADM, "porta", "{}").await,
        422,
        "atualizacao.feed_url_invalida",
    );
    assert_eq!(linhas_estado(&a).await, 0);
}

#[tokio::test]
async fn manifesto_expirado_e_recusado_sem_gravar() {
    let chave = ChaveTeste::nova(7);
    let agora = servico::util::agora_unix();
    let mut m = manifesto(VERSAO_BINARIO, VERSAO_SEQ_BINARIO);
    m.publicado_em = agora - 10 * 86_400;
    m.expira_em = agora - 86_400;
    let (bytes, sig) = publicado_de(&chave, &m, b"Ed");
    let (a, _) = subir_com_feed(bytes, sig).await;
    assert_erro(
        &verificar(&a, TOK_ADM, "expirado", "{}").await,
        422,
        "atualizacao.manifesto_expirado",
    );
    assert_eq!(linhas_estado(&a).await, 0);
}

#[tokio::test]
async fn versao_em_quarentena_e_recusada() {
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, "0.2.0", VERSAO_SEQ_BINARIO + 100, b"Ed");
    let (a, _) = subir_com_feed(m, sig).await;
    sqlx::query(
        "INSERT INTO atualizacao_quarentena (versao, versao_seq, motivo, ativa, bloqueada_em) \
         VALUES ('0.2.0', ?1, 'bloqueio_manual', 1, ?2)",
    )
    .bind(VERSAO_SEQ_BINARIO + 100)
    .bind(servico::util::agora_unix())
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_erro(
        &verificar(&a, TOK_ADM, "quarentena", "{}").await,
        409,
        "atualizacao.versao_em_quarentena",
    );
    let g = ler(&a, TOK_ADM, ATUALIZACOES).await.json();
    assert!(g["disponivel"].is_null());
    assert_eq!(g["quarentena"][0]["versao"], "0.2.0");
}

#[tokio::test]
async fn replay_abaixo_da_maior_ja_vista_e_downgrade() {
    // Acima da instalada, mas abaixo da maior versão já vista.
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, "0.2.0", VERSAO_SEQ_BINARIO + 100, b"Ed");
    let (a, _) = subir_com_feed(m, sig).await;
    semear_estado(&a, VERSAO_SEQ_BINARIO + 200).await;
    assert_erro(
        &verificar(&a, TOK_ADM, "replay", "{}").await,
        409,
        "atualizacao.downgrade_recusado",
    );
    let g = ler(&a, TOK_ADM, ATUALIZACOES).await.json();
    assert_eq!(
        g["estado"]["maior_versao_seq_vista"],
        VERSAO_SEQ_BINARIO + 200
    );
    assert!(g["disponivel"].is_null());
}

#[tokio::test]
async fn sem_novidade_recusa_chave_assinante_revogada() {
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, VERSAO_BINARIO, VERSAO_SEQ_BINARIO, b"Ed");
    let (a, _) = subir_com_feed(m, sig).await;
    sqlx::query(
        "INSERT INTO atualizacao_chaves_revogadas (key_id, motivo, origem, revogada_em) \
         VALUES (?1, 'teste', 'admin_manual', ?2)",
    )
    .bind(chave.id_hex())
    .bind(servico::util::agora_unix())
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_erro(
        &verificar(&a, TOK_ADM, "revogada", "{}").await,
        422,
        "atualizacao.chave_revogada",
    );
    assert_eq!(linhas_estado(&a).await, 0);
}

#[tokio::test]
async fn sem_novidade_grava_revogacoes_do_manifesto() {
    // Assinado pela de rotação (9), revogando a primária (7).
    let primaria = ChaveTeste::nova(7);
    let rotacao = ChaveTeste::nova(9);
    let mut m = manifesto(VERSAO_BINARIO, VERSAO_SEQ_BINARIO);
    m.chaves_revogadas = vec![primaria.id_hex()];
    let (bytes, sig) = publicado_de(&rotacao, &m, b"Ed");
    let (a, _) = subir_com_feed(bytes, sig).await;
    let r = verificar(&a, TOK_ADM, "revoga", "{}").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["ha_atualizacao"], false);
    assert_eq!(revogadas(&a).await, vec![primaria.id_hex()]);

    // O manifesto que revoga a própria chave assinante: revogação gravada e 422.
    let mut m = manifesto(VERSAO_BINARIO, VERSAO_SEQ_BINARIO);
    m.chaves_revogadas = vec![rotacao.id_hex()];
    let (bytes, sig) = publicado_de(&rotacao, &m, b"Ed");
    let (b, _) = subir_com_feed(bytes, sig).await;
    assert_erro(
        &verificar(&b, TOK_ADM, "auto", "{}").await,
        422,
        "atualizacao.chave_revogada",
    );
    assert_eq!(revogadas(&b).await, vec![rotacao.id_hex()]);
}

#[tokio::test]
async fn sem_novidade_limpa_disponivel_antigo() {
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, "0.2.0", VERSAO_SEQ_BINARIO + 100, b"Ed");
    let (a, feed) = subir_com_feed(m, sig).await;
    let r = verificar(&a, TOK_ADM, "antes", "{}").await;
    assert_eq!(r.json()["ha_atualizacao"], true);

    // O feed volta a oferecer só a instalada (release retirada).
    let (m, sig) = publicado(&chave, VERSAO_BINARIO, VERSAO_SEQ_BINARIO, b"Ed");
    feed.trocar(|o| {
        o.manifesto = m;
        o.minisig = sig;
    });
    let r = verificar(&a, TOK_ADM, "depois", "{}").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["ha_atualizacao"], false);
    let (v, s, notas): (Option<String>, Option<i64>, String) = sqlx::query_as(
        "SELECT versao_disponivel, versao_seq_disponivel, changelog_disponivel_sanitizado \
           FROM atualizacao_estado WHERE id = 1",
    )
    .fetch_one(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!((v, s, notas), (None, None, String::new()));
    let g = ler(&a, TOK_ADM, ATUALIZACOES).await.json();
    assert!(g["disponivel"].is_null());
    // A marca d'água não desce.
    assert_eq!(
        g["estado"]["maior_versao_seq_vista"],
        VERSAO_SEQ_BINARIO + 100
    );
}

#[tokio::test]
async fn falha_de_rede_nao_gasta_a_cota_da_hora() {
    // Intervalo após falha em 0: 7 falhas seguidas nunca dão o 429 da cota.
    let chave = ChaveTeste::nova(7);
    let (m, sig) = publicado(&chave, VERSAO_BINARIO, VERSAO_SEQ_BINARIO, b"Ed");
    let (a, feed) = subir_com_feed_intervalo(m, sig, 0).await;
    feed.trocar(|o| o.falha = Some(502));
    for n in 0..7 {
        assert_erro(
            &verificar(&a, TOK_ADM, &format!("falha{n}"), "{}").await,
            502,
            "atualizacao.feed_indisponivel",
        );
    }
    // A rede volta: 6 verificações completas passam; a 7ª dá o 429 da hora.
    feed.trocar(|o| o.falha = None);
    for n in 0..6 {
        let r = verificar(&a, TOK_ADM, &format!("ok{n}"), "{}").await;
        assert_eq!(r.status, 200, "{n}: {}", String::from_utf8_lossy(&r.corpo));
    }
    let r = verificar(&a, TOK_ADM, "ok6", "{}").await;
    assert_erro(&r, 429, "acesso.limite_excedido");
    assert_eq!(r.json()["erro"]["detalhes"]["motivo"], "cota_hora");
}

#[tokio::test]
async fn falha_de_rede_impoe_intervalo_curto() {
    let (a, feed) = subir_com_feed_intervalo(Vec::new(), String::new(), 30).await;
    feed.trocar(|o| o.falha = Some(502));
    assert_eq!(verificar(&a, TOK_ADM, "f1", "{}").await.status, 502);
    let buscas = feed.n();
    let r = verificar(&a, TOK_ADM, "f2", "{}").await;
    assert_erro(&r, 429, "acesso.limite_excedido");
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "intervalo_apos_falha"
    );
    let espera: i64 = r.h("retry-after").unwrap().parse().unwrap();
    assert!((1..=30).contains(&espera), "{espera}");
    assert_eq!(feed.n(), buscas, "o 429 não vai ao feed");
}

#[tokio::test]
async fn aplicar_atualizacao_valida_papeis_estado_e_audita() {
    let chave = ChaveTeste::nova(9);
    let seq_nova = VERSAO_SEQ_BINARIO + 10;
    let (m, sig) = publicado(&chave, "99.0.0", seq_nova, b"Ed");
    let (a, _feed) = subir_com_feed_intervalo(m, sig, 0).await;

    assert_erro(
        &aplicar(&a, TOK_BOB, "ap-bob", "{}").await,
        403,
        "acesso.proibido",
    );
    assert_erro(
        &aplicar(&a, TOK_SO_APPS, "ap-soapps", "{}").await,
        403,
        "acesso.somente_apps",
    );
    assert_eq!(aplicar(&a, TOK_SVC, "ap-svc", "{}").await.status, 403);

    // Sem verificação prévia: 409 atualizacao.sem_novidade.
    assert_erro(
        &aplicar(&a, TOK_ADM, "ap-sem-v", "{}").await,
        409,
        "atualizacao.sem_novidade",
    );

    // Após verificar com versão nova disponível:
    let rv = verificar(&a, TOK_ADM, "ap-ver", "{}").await;
    assert_eq!(rv.status, 200, "{}", String::from_utf8_lossy(&rv.corpo));
    assert_erro(
        &aplicar(&a, TOK_ADM, "ap-div", r#"{"versao":"1.2.3"}"#).await,
        409,
        "atualizacao.versao_divergente",
    );
    let ra = aplicar(&a, TOK_ADM, "ap-ok", r#"{"versao":"99.0.0"}"#).await;
    assert_eq!(ra.status, 200, "{}", String::from_utf8_lossy(&ra.corpo));
    let v = ra.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["versao_alvo"], "99.0.0");
    assert_eq!(v["modo"], "manual");
}

struct FonteFalsa {
    resp: Mutex<Result<RespostaFonte, String>>,
    chamadas: AtomicUsize,
}

impl VerificadorFonteGit for FonteFalsa {
    fn verificar<'a>(
        &'a self,
        _repo_dir: &'a std::path::Path,
        _remoto: &'a str,
        _branch: &'a str,
    ) -> FutFonte<'a> {
        self.chamadas.fetch_add(1, Ordering::SeqCst);
        let res = self.resp.lock().unwrap().clone();
        Box::pin(async move { res.map_err(|m| Recusa::nova(502, m)) })
    }
}

#[tokio::test]
async fn modo_fonte_verifica_git_aplica_por_gatilho_systemd_e_trava_duplicata() {
    let dir_gatilho = std::env::temp_dir().join(format!(
        "corppane-c8-gatilho-{}",
        servico::util::agora_unix()
    ));
    std::fs::create_dir_all(&dir_gatilho).unwrap();
    let arq_gatilho = dir_gatilho.join("atualizar-pedido.json");
    let _ = std::fs::remove_file(&arq_gatilho);

    let fonte = Arc::new(FonteFalsa {
        resp: Mutex::new(Ok(RespostaFonte {
            sha_local: "1111111".to_owned(),
            sha_remoto: "abcdef12".to_owned(),
            url_remoto: Some("https://git.exemplo.com/corppane/corppane.git".to_owned()),
            notas: "abcdef12 fix(claude): login conduzido\n98765432 feat(radar): novas versoes"
                .to_owned(),
            commits_a_frente: 2,
        })),
        chamadas: AtomicUsize::new(0),
    });

    let repo_dir_str = dir_gatilho.display().to_string();
    let gatilho_str = arq_gatilho.display().to_string();
    let fonte_cl = Arc::clone(&fonte);
    let a = subir_com(move |c| {
        let c8 = &mut c.cadernos.c8_instalacao;
        c8.repo_dir = repo_dir_str.clone();
        c8.repo_remoto = "codeberg".to_owned();
        c8.repo_branch = "main".to_owned();
        c8.gatilho_atualizacao = gatilho_str.clone();
        c8.verificador_fonte = Some(VerificadorFonteInjetado(fonte_cl));
        c8.intervalo_apos_falha_s = 0;
    })
    .await;

    // 1. GET /config/atualizacoes informa modo_atualizacao = "fonte" e aplicador_pronto = true.
    let g1 = ler(&a, TOK_ADM, ATUALIZACOES).await;
    assert_eq!(g1.status, 200);
    let j1 = g1.json();
    assert_eq!(j1["verificacao_configurada"], true);
    assert_eq!(j1["modo_atualizacao"], "fonte");
    assert_eq!(j1["aplicador_pronto"], true);
    assert_eq!(j1["fonte_configurada"]["remoto"], "codeberg");

    // 2. POST /verificar consulta Git (sem Minisign e sem GitHub pago) e devolve versão + notas.
    let rv = verificar(&a, TOK_ADM, "fonte-v1", "{}").await;
    assert_eq!(rv.status, 200, "{}", String::from_utf8_lossy(&rv.corpo));
    let jv = rv.json();
    let alvo_esperado = format!("{VERSAO_BINARIO}+abcdef12");
    assert_eq!(jv["modo"], "fonte");
    assert_eq!(jv["ha_atualizacao"], true);
    assert_eq!(jv["disponivel"]["versao"], alvo_esperado);
    assert!(
        jv["disponivel"]["notas"]
            .as_str()
            .unwrap()
            .contains("fix(claude)")
    );
    assert_eq!(fonte.chamadas.load(Ordering::SeqCst), 1);

    // 3. POST /aplicar grava o arquivo-gatilho atomicamente (202 Accepted) e grava histórico.
    let corpo_ap = format!(r#"{{"versao":"{alvo_esperado}"}}"#);
    let ra = aplicar(&a, TOK_ADM, "fonte-ap1", &corpo_ap).await;
    assert_eq!(ra.status, 202, "{}", String::from_utf8_lossy(&ra.corpo));
    let ja = ra.json();
    assert_eq!(ja["iniciada"], true);
    assert_eq!(ja["modo"], "gatilho_systemd");
    assert_eq!(ja["versao_alvo"], alvo_esperado);

    let conteudo_gatilho = std::fs::read_to_string(&arq_gatilho).expect("arquivo gatilho criado");
    let json_gatilho: Value = serde_json::from_str(&conteudo_gatilho).unwrap();
    assert_eq!(json_gatilho["versao_alvo"], alvo_esperado);
    assert_eq!(json_gatilho["remoto"], "codeberg");
    assert_eq!(json_gatilho["branch"], "main");
    assert_eq!(json_gatilho["solicitado_por"], "adm");

    // Histórico leve já aparece em ultimas_trocas.
    let g2 = ler(&a, TOK_ADM, ATUALIZACOES).await.json();
    assert!(
        g2["ultimas_trocas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["versao_alvo"] == alvo_esperado && t["estado"] == "iniciada")
    );

    // 4. Segunda chamada simultânea (com outra chave de idempotência) devolve 409 em_curso.
    let ra2 = aplicar(&a, TOK_ADM, "fonte-ap2", &corpo_ap).await;
    assert_erro(&ra2, 409, "atualizacao.em_curso");

    // 5. Quando o remoto volta a empatar com o local, verificar limpa `disponivel`.
    *fonte.resp.lock().unwrap() = Ok(RespostaFonte {
        sha_local: "abcdef12".to_owned(),
        sha_remoto: "abcdef12".to_owned(),
        url_remoto: Some("https://git.exemplo.com/corppane/corppane.git".to_owned()),
        notas: String::new(),
        commits_a_frente: 0,
    });
    let rv2 = verificar(&a, TOK_ADM, "fonte-v2", "{}").await;
    assert_eq!(rv2.status, 200, "{}", String::from_utf8_lossy(&rv2.corpo));
    assert_eq!(rv2.json()["ha_atualizacao"], false);
    assert!(ler(&a, TOK_ADM, ATUALIZACOES).await.json()["disponivel"].is_null());

    let _ = std::fs::remove_file(&arq_gatilho);
    let _ = std::fs::remove_dir(&dir_gatilho);
}

#[test]
fn modo_fonte_config_recusa_injecao_no_remoto_branch_e_caminho() {
    let mut c = ConfigC8Instalacao::default();
    assert!(c.conferir().is_ok());

    c.repo_remoto = "--upload-pack=sh".to_owned();
    assert!(c.conferir().is_err());
    c.repo_remoto = "origin".to_owned();

    c.repo_branch = "-malicioso".to_owned();
    assert!(c.conferir().is_err());
    c.repo_branch = "main..outro".to_owned();
    assert!(c.conferir().is_err());
    c.repo_branch = "main".to_owned();

    c.repo_dir = "/opt/../etc".to_owned();
    assert!(c.conferir().is_err());
}
