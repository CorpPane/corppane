#![forbid(unsafe_code)]

//! Atestação Android (`src/atestacao_android.rs`, decisão do Leo na).
//!
//! A cadeia é montada aqui com `rcgen` (raiz de teste → intermediário → folha com a extensão
//! `KeyDescription` escrita à mão em DER), e a lista de revogação vem de uma fonte local. Cobre o
//! caso que passa, cada recusa da política, a cadeia (raiz alheia, raiz fora da validade), a
//! revogação (série na lista, lista ausente, cache velho com a busca falhando), a política vazia,
//! o vínculo v2 (vetor comum com a casca Kotlin) e a asserção `r‖s` com `s` baixo.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nucleo_clientes_nativos::atestacao::{
    AtestacaoRegistrada, FormatoAtestacao, PedidoVerificacaoAssercao, PedidoVerificacaoAtestacao,
    ProtecaoChave, VerificadorAtestacaoAparelho, montar_vinculo_atestacao,
    montar_vinculo_atestacao_v2_android, serial_bem_formado,
};
use nucleo_clientes_nativos::atestacao_android::{
    FonteListaRevogacao, FuturoLista, LISTA_VALIDADE_MAX_S, PAUSA_APOS_FALHA_S,
    PoliticaAtestacaoAndroid, RaizDeTeste, VerificadorAtestacaoAndroid, codificar_cadeia,
    interpretar_lista_revogacao,
};
use nucleo_clientes_nativos::verificadores::montar_mensagem_nivel3_aparelho;
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, ErroClienteNativo, PlataformaCliente, b64url_codificar,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey as _;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SerialNumber, date_time_ymd,
};
use time::OffsetDateTime;

type Res = Result<(), Box<dyn std::error::Error>>;

const AP: &str = "ap-android-1";
const DESAFIO: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const NONCE: &str = "bm9uY2UtZGUtdGVzdGUtZG8tYW5kcm9pZA";
/// 06/12/2026, dentro da validade da raiz de teste (2025–2035).
const AGORA: i64 = 1_796_600_000;
const NAO_ANTES: i64 = 1_735_689_600; // 01/01/2025
const NAO_DEPOIS: i64 = 2_051_222_400; // 01/01/2035
/// `notAfter` da folha (01/01/2034): o menor da cadeia boa, e por isso o `valida_ate` dela.
const FIM_FOLHA: i64 = 2_019_686_400;
/// `notAfter` de um intermediário de vida curta, como os do RKP (15/01/2027).
const FIM_INTER_CURTO: i64 = 1_799_971_200;
const PACOTE: &str = "com.orquestrador.mobile";
const DIGEST_APK: [u8; 32] = [0xAB; 32];
/// Série do intermediário (`0x0a1b`), escrita na lista como `"0A1B"` para provar a normalização.
const SERIAL_INTER: [u8; 2] = [0x0A, 0x1B];

// ------------------------------------------------------------------ DER à mão

fn tlv(tag: &[u8], c: &[u8]) -> Vec<u8> {
    let mut v = tag.to_vec();
    let n = c.len();
    if n < 0x80 {
        v.push(n as u8);
    } else if n < 0x100 {
        v.extend([0x81, n as u8]);
    } else {
        v.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend_from_slice(c);
    v
}

fn inteiro_com_tag(tag: u8, x: u64) -> Vec<u8> {
    let mut b: Vec<u8> = x
        .to_be_bytes()
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect();
    if b.first().is_none_or(|p| p & 0x80 != 0) {
        b.insert(0, 0);
    }
    tlv(&[tag], &b)
}

fn int(x: u64) -> Vec<u8> {
    inteiro_com_tag(0x02, x)
}

fn enumerado(x: u64) -> Vec<u8> {
    inteiro_com_tag(0x0A, x)
}

fn octetos(c: &[u8]) -> Vec<u8> {
    tlv(&[0x04], c)
}

fn seq(itens: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x30], &itens.concat())
}

fn conjunto(itens: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x31], &itens.concat())
}

/// `[n] EXPLICIT`, com tag alta quando `n >= 31`.
fn ctx(n: u32, dentro: Vec<u8>) -> Vec<u8> {
    let tag = if n < 31 {
        vec![0xA0 | n as u8]
    } else {
        let mut grupos = vec![(n & 0x7F) as u8];
        let mut m = n >> 7;
        while m > 0 {
            grupos.push(((m & 0x7F) as u8) | 0x80);
            m >>= 7;
        }
        grupos.reverse();
        let mut t = vec![0xBF];
        t.extend(grupos);
        t
    };
    tlv(&tag, &dentro)
}

#[derive(Clone)]
struct Opcoes {
    nivel: u64,
    nivel_km: u64,
    desafio: Vec<u8>,
    purpose: Vec<u64>,
    algorithm: u64,
    digest: Vec<u64>,
    ec_curve: u64,
    no_auth_required: bool,
    user_auth_type: Option<u64>,
    auth_timeout: Option<u64>,
    origin: u64,
    travado: bool,
    boot: u64,
    pacote: String,
    digest_apk: Vec<u8>,
}

fn vinculo_v2() -> [u8; 32] {
    montar_vinculo_atestacao_v2_android(AP, DESAFIO, NONCE, AlgoritmoChaveAparelho::P256)
}

impl Opcoes {
    /// Uma chave como a casca gera: TEE, P-256, SIGN, SHA-256, biometria a cada uso, gerada no
    /// aparelho, boot verificado, pacote e digest da política.
    fn boas() -> Self {
        Self {
            nivel: 1,
            nivel_km: 1,
            desafio: vinculo_v2().to_vec(),
            purpose: vec![2, 3],
            algorithm: 3,
            digest: vec![4],
            ec_curve: 1,
            no_auth_required: false,
            user_auth_type: Some(2),
            auth_timeout: None,
            origin: 0,
            travado: true,
            boot: 0,
            pacote: PACOTE.to_owned(),
            digest_apk: DIGEST_APK.to_vec(),
        }
    }

    fn key_description(&self) -> Vec<u8> {
        let app_id = seq(&[
            conjunto(&[seq(&[octetos(self.pacote.as_bytes()), int(42)])]),
            conjunto(&[octetos(&self.digest_apk)]),
        ]);
        let software = seq(&[ctx(709, octetos(&app_id))]);
        let mut hw = vec![
            ctx(
                1,
                conjunto(&self.purpose.iter().map(|&p| int(p)).collect::<Vec<_>>()),
            ),
            ctx(2, int(self.algorithm)),
            ctx(
                5,
                conjunto(&self.digest.iter().map(|&d| int(d)).collect::<Vec<_>>()),
            ),
            ctx(10, int(self.ec_curve)),
        ];
        if self.no_auth_required {
            hw.push(ctx(503, tlv(&[0x05], &[])));
        }
        if let Some(t) = self.user_auth_type {
            hw.push(ctx(504, int(t)));
        }
        if let Some(t) = self.auth_timeout {
            hw.push(ctx(505, int(t)));
        }
        hw.push(ctx(702, int(self.origin)));
        hw.push(ctx(
            704,
            seq(&[
                octetos(&[0x11; 32]),
                tlv(&[0x01], &[if self.travado { 0xFF } else { 0x00 }]),
                enumerado(self.boot),
                octetos(&[0x22; 32]),
            ]),
        ));
        seq(&[
            int(100),
            enumerado(self.nivel),
            int(100),
            enumerado(self.nivel_km),
            octetos(&self.desafio),
            octetos(&[]),
            software,
            seq(&hw),
        ])
    }
}

// ------------------------------------------------------------------ cadeia com rcgen

const OID_KD: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];

struct Cadeia {
    raiz: Vec<u8>,
    inter: Vec<u8>,
    folha: Vec<u8>,
    folha_kp: KeyPair,
}

fn nome(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

fn params_ca(cn: &str, serial: &[u8]) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = nome(cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.serial_number = Some(SerialNumber::from(serial.to_vec()));
    p.not_before = date_time_ymd(2025, 1, 1);
    p.not_after = date_time_ymd(2035, 1, 1);
    p
}

/// Raiz → intermediário → folha (com `kd`). `kd_no_intermediario` põe a extensão também no meio.
fn montar_cadeia(kd: Vec<u8>, kd_no_intermediario: bool) -> Result<Cadeia, rcgen::Error> {
    montar_cadeia_com_fim_do_intermediario(kd, kd_no_intermediario, date_time_ymd(2035, 1, 1))
}

fn montar_cadeia_com_fim_do_intermediario(
    kd: Vec<u8>,
    kd_no_intermediario: bool,
    fim_inter: OffsetDateTime,
) -> Result<Cadeia, rcgen::Error> {
    let raiz_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let raiz = params_ca("Raiz de teste", &[0x01]).self_signed(&raiz_kp)?;
    let inter_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut pi = params_ca("Intermediario de teste", &SERIAL_INTER);
    pi.not_after = fim_inter;
    if kd_no_intermediario {
        pi.custom_extensions = vec![CustomExtension::from_oid_content(OID_KD, kd.clone())];
    }
    let inter = pi.signed_by(&inter_kp, &raiz, &raiz_kp)?;
    let folha_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut pf = CertificateParams::default();
    pf.distinguished_name = nome("Android Keystore Key");
    pf.serial_number = Some(SerialNumber::from(vec![0x7F, 0x01]));
    pf.not_before = date_time_ymd(2026, 1, 1);
    pf.not_after = date_time_ymd(2034, 1, 1);
    pf.custom_extensions = vec![CustomExtension::from_oid_content(OID_KD, kd)];
    let folha = pf.signed_by(&folha_kp, &inter, &inter_kp)?;
    Ok(Cadeia {
        raiz: raiz.der().to_vec(),
        inter: inter.der().to_vec(),
        folha: folha.der().to_vec(),
        folha_kp,
    })
}

impl Cadeia {
    /// Como a casca manda: folha, intermediário e a raiz no fim.
    fn atestacao(&self) -> Vec<u8> {
        codificar_cadeia(&[&self.folha, &self.inter, &self.raiz])
    }

    fn chave_b64(&self) -> String {
        b64url_codificar(self.folha_kp.public_key_raw())
    }
}

fn politica() -> PoliticaAtestacaoAndroid {
    PoliticaAtestacaoAndroid {
        pacotes: vec![PACOTE.to_owned()],
        digests_assinatura_sha256: vec![DIGEST_APK],
        exigir_boot_verificado: true,
    }
}

fn fonte_fixa(json: &'static [u8]) -> FonteListaRevogacao {
    Arc::new(move || -> FuturoLista { Box::pin(async move { Ok(json.to_vec()) }) })
}

const LISTA_SEM_NOSSOS: &[u8] =
    br#"{"entries":{"6681152659205225093":{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}"#;
const LISTA_COM_INTER: &[u8] =
    br#"{"entries":{"0A1B":{"status":"REVOKED","reason":"SOFTWARE_FLAW"}}}"#;

fn verificador(
    raiz: &[u8],
    pol: PoliticaAtestacaoAndroid,
    fonte: FonteListaRevogacao,
) -> VerificadorAtestacaoAndroid {
    VerificadorAtestacaoAndroid::com_raizes_de_teste(
        pol,
        vec![RaizDeTeste {
            der: raiz.to_vec(),
            nao_antes: NAO_ANTES,
            nao_depois: NAO_DEPOIS,
        }],
        fonte,
    )
}

fn pedido<'a>(chave: &'a str, atestacao: &'a [u8], agora_s: i64) -> PedidoVerificacaoAtestacao<'a> {
    PedidoVerificacaoAtestacao {
        formato: FormatoAtestacao::AndroidKeyAttestation,
        plataforma: PlataformaCliente::Android,
        algoritmo: AlgoritmoChaveAparelho::P256,
        chave_publica_b64url: chave,
        atestacao,
        vinculo_sha256: vinculo_v2(),
        agora_s,
    }
}

fn codigo<T>(r: Result<T, ErroClienteNativo>) -> String {
    r.err().map(|e| e.codigo).unwrap_or_default()
}

/// Monta, carrega a lista sem os nossos e verifica com as opções dadas.
async fn verificar_com(
    o: &Opcoes,
) -> Result<Result<ProtecaoChave, String>, Box<dyn std::error::Error>> {
    let c = montar_cadeia(o.key_description(), false)?;
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    Ok(v.verificar_atestacao(&pedido(&chave, &at, AGORA))
        .map(|a| a.protecao)
        .map_err(|e| e.codigo))
}

// ------------------------------------------------------------------ casos

#[tokio::test]
async fn cadeia_boa_passa_com_tee_biometria_e_emissor() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    let ok = v.verificar_atestacao(&pedido(&chave, &at, AGORA))?;
    assert_eq!(ok.protecao, ProtecaoChave::Tee);
    assert!(ok.exige_verificacao_usuario);
    assert_eq!(ok.emissor, "raiz_de_teste");
    // M1: a validade é o menor `notAfter` da cadeia (aqui, o da folha).
    assert_eq!(ok.valida_ate, Some(FIM_FOLHA));
    // M1(b): as séries da cadeia, folha primeiro, na forma da lista do Google.
    assert_eq!(ok.seriais_cadeia, vec!["7f01", "a1b", "1"]);
    // Sem a raiz no fim (a casca pode mandar só folha + intermediário) também passa.
    let curta = codificar_cadeia(&[&c.folha, &c.inter]);
    let ok = v.verificar_atestacao(&pedido(&chave, &curta, AGORA))?;
    assert_eq!(ok.valida_ate, Some(FIM_FOLHA));
    Ok(())
}

#[tokio::test]
async fn validade_fica_presa_ao_intermediario_de_vida_curta() -> Res {
    let c = montar_cadeia_com_fim_do_intermediario(
        Opcoes::boas().key_description(),
        false,
        date_time_ymd(2027, 1, 15),
    )?;
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    let ok = v.verificar_atestacao(&pedido(&chave, &at, AGORA))?;
    assert_eq!(ok.valida_ate, Some(FIM_INTER_CURTO));
    // Depois do fim do intermediário, a cadeia não confere mais.
    let depois = FIM_INTER_CURTO + 1;
    v.instalar_lista(LISTA_SEM_NOSSOS, depois)?;
    assert_eq!(
        codigo(v.verificar_atestacao(&pedido(&chave, &at, depois))),
        "cadeia_nao_confere"
    );
    Ok(())
}

#[tokio::test]
async fn strongbox_vira_protecao_strongbox() -> Res {
    let mut o = Opcoes::boas();
    o.nivel = 2;
    o.nivel_km = 2;
    assert_eq!(verificar_com(&o).await?, Ok(ProtecaoChave::Strongbox));
    Ok(())
}

#[tokio::test]
async fn cada_quebra_da_politica_tem_a_sua_recusa() -> Res {
    type Mudanca = fn(&mut Opcoes);
    let casos: [(&str, Mudanca, &str); 18] = [
        ("software", |o| o.nivel = 0, "nivel_seguranca_insuficiente"),
        (
            "km em software",
            |o| o.nivel_km = 0,
            "nivel_seguranca_insuficiente",
        ),
        (
            "níveis trocados",
            |o| o.nivel = 2,
            "nivel_seguranca_insuficiente",
        ),
        (
            "desafio v1",
            |o| {
                o.desafio = montar_vinculo_atestacao(
                    AP,
                    DESAFIO,
                    NONCE,
                    AlgoritmoChaveAparelho::P256,
                    "qualquer",
                )
                .to_vec();
            },
            "desafio_divergente",
        ),
        (
            "sem SIGN",
            |o| o.purpose = vec![3],
            "chave_fora_da_politica",
        ),
        ("RSA", |o| o.algorithm = 1, "chave_fora_da_politica"),
        ("P-384", |o| o.ec_curve = 2, "chave_fora_da_politica"),
        (
            "sem SHA-256",
            |o| o.digest = vec![0],
            "chave_fora_da_politica",
        ),
        ("importada", |o| o.origin = 2, "chave_fora_da_politica"),
        (
            "sem auth",
            |o| o.user_auth_type = None,
            "chave_sem_biometria_por_uso",
        ),
        (
            "só PIN",
            |o| o.user_auth_type = Some(1),
            "chave_sem_biometria_por_uso",
        ),
        // B1: PIN ou biometria (3) não passa; a casca gera só com `BIOMETRIC_STRONG` (2).
        (
            "biometria ou PIN",
            |o| o.user_auth_type = Some(3),
            "chave_sem_biometria_por_uso",
        ),
        (
            "janela 30 s",
            |o| o.auth_timeout = Some(30),
            "chave_sem_biometria_por_uso",
        ),
        (
            "noAuthRequired",
            |o| o.no_auth_required = true,
            "chave_sem_biometria_por_uso",
        ),
        ("destravado", |o| o.travado = false, "boot_nao_verificado"),
        ("boot não verificado", |o| o.boot = 2, "boot_nao_verificado"),
        (
            "outro pacote",
            |o| o.pacote = "com.outro.app".to_owned(),
            "aplicativo_nao_aceito",
        ),
        (
            "outro digest",
            |o| o.digest_apk = vec![0xCD; 32],
            "aplicativo_nao_aceito",
        ),
    ];
    for (nome, mudar, esperado) in casos {
        let mut o = Opcoes::boas();
        mudar(&mut o);
        assert_eq!(verificar_com(&o).await?, Err(esperado.to_owned()), "{nome}");
    }
    // `authTimeout` 0 (sem janela) segue aceito.
    let mut o = Opcoes::boas();
    o.auth_timeout = Some(0);
    assert_eq!(verificar_com(&o).await?, Ok(ProtecaoChave::Tee));
    Ok(())
}

#[tokio::test]
async fn boot_destravado_passa_so_se_a_politica_deixar() -> Res {
    let mut o = Opcoes::boas();
    o.travado = false;
    let c = montar_cadeia(o.key_description(), false)?;
    let mut pol = politica();
    pol.exigir_boot_verificado = false;
    let v = verificador(&c.raiz, pol, fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    assert!(v.verificar_atestacao(&pedido(&chave, &at, AGORA)).is_ok());
    Ok(())
}

#[tokio::test]
async fn chave_enviada_tem_de_ser_a_da_folha() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let outra = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let chave = b64url_codificar(outra.public_key_raw());
    let at = c.atestacao();
    assert_eq!(
        codigo(v.verificar_atestacao(&pedido(&chave, &at, AGORA))),
        "chave_divergente"
    );
    Ok(())
}

#[tokio::test]
async fn cadeia_de_raiz_alheia_ou_raiz_vencida_e_recusada() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let alheia = montar_cadeia(Opcoes::boas().key_description(), false)?;
    // Raiz de confiança é a de outra cadeia: nada confere.
    let v = verificador(&alheia.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    assert_eq!(
        codigo(v.verificar_atestacao(&pedido(&chave, &at, AGORA))),
        "cadeia_nao_confere"
    );
    // Depois do fim da validade fixada da raiz.
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    let depois = NAO_DEPOIS + 10;
    v.garantir_lista_revogacao(depois).await?;
    assert_eq!(
        codigo(v.verificar_atestacao(&pedido(&chave, &at, depois))),
        "raiz_fora_da_validade"
    );
    Ok(())
}

#[tokio::test]
async fn atestacao_malformada_e_cadeia_invalida() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let chave = c.chave_b64();
    let so_folha = codificar_cadeia(&[&c.folha]);
    let mut sobra = c.atestacao();
    sobra.push(0);
    let mut folha_cortada = c.folha.clone();
    folha_cortada.truncate(folha_cortada.len() - 1);
    let cortada = codificar_cadeia(&[&folha_cortada, &c.inter]);
    for at in [so_folha, sobra, cortada, vec![0, 0, 0, 0], b"lixo".to_vec()] {
        assert_eq!(
            codigo(v.verificar_atestacao(&pedido(&chave, &at, AGORA))),
            "cadeia_invalida"
        );
    }
    Ok(())
}

#[tokio::test]
async fn extensao_so_na_folha() -> Res {
    let kd = Opcoes::boas().key_description();
    let c = montar_cadeia(kd, true)?;
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    assert_eq!(
        codigo(v.verificar_atestacao(&pedido(&chave, &at, AGORA))),
        "extensao_fora_da_folha"
    );
    Ok(())
}

#[tokio::test]
async fn serie_na_lista_do_google_e_recusada() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_COM_INTER));
    v.garantir_lista_revogacao(AGORA).await?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    assert_eq!(
        codigo(v.verificar_atestacao(&pedido(&chave, &at, AGORA))),
        "certificado_revogado"
    );
    Ok(())
}

#[tokio::test]
async fn sem_lista_falha_fechada_e_cache_velho_so_vale_ate_48_h() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    let falhar = Arc::new(AtomicBool::new(true));
    let chamadas = Arc::new(AtomicUsize::new(0));
    let f = Arc::clone(&falhar);
    let n = Arc::clone(&chamadas);
    let fonte: FonteListaRevogacao = Arc::new(move || -> FuturoLista {
        n.fetch_add(1, Ordering::SeqCst);
        let falha = f.load(Ordering::SeqCst);
        Box::pin(async move {
            if falha {
                Err(ErroClienteNativo::novo(503, "rede", "sem rede", true))
            } else {
                Ok(LISTA_SEM_NOSSOS.to_vec())
            }
        })
    });
    let v = verificador(&c.raiz, politica(), fonte);

    // Nunca houve lista: nem garantir nem verificar passam.
    let e = v.garantir_lista_revogacao(AGORA).await.err();
    assert_eq!(
        e.as_ref().map(|e| (e.status, e.codigo.as_str())),
        Some((503, "atestacao_revogacao_indisponivel"))
    );
    let e = v.verificar_atestacao(&pedido(&chave, &at, AGORA)).err();
    assert_eq!(
        e.as_ref().map(|e| (e.status, e.codigo.as_str())),
        Some((503, "atestacao_revogacao_indisponivel"))
    );
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);

    // B2: na pausa depois da falha, o `503` sai na hora, sem buscar de novo (mesmo com a rede de
    // volta).
    falhar.store(false, Ordering::SeqCst);
    let na_pausa = AGORA + PAUSA_APOS_FALHA_S - 1;
    let e = v.garantir_lista_revogacao(na_pausa).await.err();
    assert_eq!(e.map(|e| e.status), Some(503));
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);

    // Passada a pausa, busca de novo e passa.
    let agora = AGORA + PAUSA_APOS_FALHA_S;
    v.garantir_lista_revogacao(agora).await?;
    assert_eq!(chamadas.load(Ordering::SeqCst), 2);
    assert!(v.verificar_atestacao(&pedido(&chave, &at, agora)).is_ok());

    // A busca volta a falhar: o cache serve até 48 h, depois falha fechada.
    falhar.store(true, Ordering::SeqCst);
    let quase = agora + LISTA_VALIDADE_MAX_S;
    v.garantir_lista_revogacao(quase).await?;
    assert!(v.verificar_atestacao(&pedido(&chave, &at, quase)).is_ok());
    let tarde = quase + 1;
    assert_eq!(
        v.garantir_lista_revogacao(tarde)
            .await
            .err()
            .map(|e| e.status),
        Some(503)
    );
    assert_eq!(
        v.verificar_atestacao(&pedido(&chave, &at, tarde))
            .err()
            .map(|e| e.status),
        Some(503)
    );
    Ok(())
}

#[tokio::test]
async fn politica_vazia_recusa_tudo_e_outros_formatos_tambem() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let chave = c.chave_b64();
    let at = c.atestacao();
    for pol in [
        PoliticaAtestacaoAndroid::default(),
        PoliticaAtestacaoAndroid {
            pacotes: vec![PACOTE.to_owned()],
            ..PoliticaAtestacaoAndroid::default()
        },
        PoliticaAtestacaoAndroid {
            digests_assinatura_sha256: vec![DIGEST_APK],
            ..PoliticaAtestacaoAndroid::default()
        },
    ] {
        let v = verificador(&c.raiz, pol, fonte_fixa(LISTA_SEM_NOSSOS));
        v.garantir_lista_revogacao(AGORA).await?;
        assert_eq!(
            codigo(v.verificar_atestacao(&pedido(&chave, &at, AGORA))),
            "atestacao_android_nao_configurada"
        );
    }
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    v.garantir_lista_revogacao(AGORA).await?;
    let mut p = pedido(&chave, &at, AGORA);
    p.formato = FormatoAtestacao::AppleAppAttest;
    p.plataforma = PlataformaCliente::Ios;
    assert_eq!(codigo(v.verificar_atestacao(&p)), "formato_sem_verificador");
    let mut p = pedido(&chave, &at, AGORA);
    p.algoritmo = AlgoritmoChaveAparelho::Ed25519;
    assert_eq!(codigo(v.verificar_atestacao(&p)), "algoritmo_nao_aceito");
    Ok(())
}

#[test]
fn vinculo_v2_vetor_comum_com_a_casca() {
    // Mesmo vetor de `Nivel3ContratoTest.kt` (`vinculoV2Android`).
    let v = montar_vinculo_atestacao_v2_android(
        "ap-vetor",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "bm9uY2UtdmV0b3I",
        AlgoritmoChaveAparelho::P256,
    );
    let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "1b74ebaed1984246a3a4c31d5eb928e83ca10edb22dea06ce8435636d5f292e1"
    );
    // O v2 não depende da chave e difere do v1.
    let v1 = montar_vinculo_atestacao(
        "ap-vetor",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "bm9uY2UtdmV0b3I",
        AlgoritmoChaveAparelho::P256,
        "chave",
    );
    assert_ne!(v, v1);
}

#[test]
fn lista_de_revogacao_com_estrutura_errada_e_recusada_e_entrada_ruim_e_ignorada() {
    assert!(interpretar_lista_revogacao(LISTA_SEM_NOSSOS).is_ok());
    // Estrutura errada, ou nenhuma entrada aproveitável: a lista inteira é recusada (503).
    let ruins: [&[u8]; 5] = [
        br#"{}"#,
        br#"{"entries":[]}"#,
        br#"{"entries":{"xyz":{"status":"REVOKED"}}}"#,
        br#"{"entries":{"":{"status":"REVOKED"}}}"#,
        b"nao json",
    ];
    for ruim in ruins {
        assert_eq!(
            interpretar_lista_revogacao(ruim).err().map(|e| e.status),
            Some(503)
        );
    }
    let l = interpretar_lista_revogacao(LISTA_COM_INTER).map(|l| l.seriais);
    assert!(l.is_ok_and(|s| s.contains("a1b")));
    // B4: com a estrutura certa, a entrada fora do formato fica de fora e é contada.
    let mista = interpretar_lista_revogacao(
        br#"{"entries":{"xyz":{"status":"REVOKED"},"0A1B":{"status":"REVOKED"}}}"#,
    );
    assert_eq!(
        mista.map(|l| (l.seriais.into_iter().collect::<Vec<_>>(), l.ignoradas)),
        Ok((vec!["a1b".to_owned()], 1))
    );
    // Lista vazia (nada revogado) é válida.
    assert_eq!(
        interpretar_lista_revogacao(br#"{"entries":{}}"#).map(|l| l.seriais.len()),
        Ok(0)
    );
}

#[tokio::test]
async fn entrada_ruim_na_lista_nao_derruba_a_atestacao_e_vira_aviso() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let v = verificador(
        &c.raiz,
        politica(),
        fonte_fixa(br#"{"entries":{"nao-hex":{"status":"REVOKED"},"6681152659205225093":{"status":"REVOKED"}}}"#),
    );
    v.garantir_lista_revogacao(AGORA).await?;
    assert_eq!(v.tomar_aviso_lista(), Some(1));
    assert_eq!(v.tomar_aviso_lista(), None);
    let chave = c.chave_b64();
    let at = c.atestacao();
    assert!(v.verificar_atestacao(&pedido(&chave, &at, AGORA)).is_ok());
    Ok(())
}

/// `s` alto: `n - s` (P-256), para provar que a asserção recusa a forma maleável.
fn s_alto(rs: &[u8; 64]) -> [u8; 64] {
    const N: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];
    let (r, s) = rs.split_at(32);
    let mut s_novo = [0u8; 32];
    let mut emprestimo = 0i16;
    for ((saida, &n), &b) in s_novo.iter_mut().zip(N.iter()).zip(s.iter()).rev() {
        let d = i16::from(n) - i16::from(b) - emprestimo;
        emprestimo = i16::from(d < 0);
        *saida = (d + if d < 0 { 256 } else { 0 }) as u8;
    }
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(r);
    out[32..].copy_from_slice(&s_novo);
    out
}

#[tokio::test]
async fn assercao_r_s_com_s_baixo_e_a_chave_atestada() -> Res {
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    let assinante = SigningKey::from_pkcs8_der(&c.folha_kp.serialize_der())
        .map_err(|e| format!("pkcs8: {e:?}"))?;
    let registro = AtestacaoRegistrada {
        aparelho_id: AP.to_owned(),
        pessoa: "ana".to_owned(),
        formato: FormatoAtestacao::AndroidKeyAttestation,
        protecao: ProtecaoChave::Tee,
        algoritmo: AlgoritmoChaveAparelho::P256,
        chave_publica_b64url: c.chave_b64(),
        exige_verificacao_usuario: true,
        emissor: "raiz_de_teste".to_owned(),
        contador: 0,
        verificada_em: AGORA,
        valida_ate: AGORA + 86_400,
        seriais_cadeia: vec!["7f01".to_owned(), "a1b".to_owned()],
    };
    let msg = montar_mensagem_nivel3_aparelho(DESAFIO, &"ab".repeat(32));
    let sig: Signature = assinante.sign(&msg);
    let sig = sig.normalize_s().unwrap_or(sig);
    let baixo: [u8; 64] = sig.to_bytes().as_slice().try_into()?;
    let assercao = |a: &[u8], m: &[u8], r: &AtestacaoRegistrada| {
        v.verificar_assercao(&PedidoVerificacaoAssercao {
            registro: r,
            mensagem: m,
            assercao: a,
            agora_s: AGORA,
        })
    };
    let ok = assercao(&baixo, &msg, &registro)?;
    assert!(ok.verificacao_usuario);
    assert_eq!(ok.contador, None);
    // `s` alto, DER, mensagem trocada: recusa.
    assert!(assercao(&s_alto(&baixo), &msg, &registro).is_err());
    assert!(assercao(sig.to_der().as_bytes(), &msg, &registro).is_err());
    assert!(assercao(&baixo, b"outra mensagem", &registro).is_err());
    // Registro de outro formato ou sem a política de biometria: recusa.
    let mut r = registro.clone();
    r.formato = FormatoAtestacao::AppleAppAttest;
    assert!(assercao(&baixo, &msg, &r).is_err());
    let mut r = registro.clone();
    r.exige_verificacao_usuario = false;
    assert!(assercao(&baixo, &msg, &r).is_err());
    Ok(())
}

/// M1(b): a cada uso, a cadeia gravada no registro é reconferida contra a lista em cache.
#[tokio::test]
async fn uso_reconfere_a_cadeia_gravada_contra_a_lista() -> Res {
    let registro = |formato, seriais: &[&str]| AtestacaoRegistrada {
        aparelho_id: AP.to_owned(),
        pessoa: "ana".to_owned(),
        formato,
        protecao: ProtecaoChave::Tee,
        algoritmo: AlgoritmoChaveAparelho::P256,
        chave_publica_b64url: "x".repeat(87),
        exige_verificacao_usuario: true,
        emissor: "raiz_de_teste".to_owned(),
        contador: 0,
        verificada_em: AGORA,
        valida_ate: AGORA + 86_400,
        seriais_cadeia: seriais.iter().map(|s| (*s).to_owned()).collect(),
    };
    let c = montar_cadeia(Opcoes::boas().key_description(), false)?;
    let android = FormatoAtestacao::AndroidKeyAttestation;

    // Sem lista: 503 (falha fechada), como no registro.
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_SEM_NOSSOS));
    let e = v.conferir_revogacao_no_uso(&registro(android, &["7f01", "a1b"]), AGORA);
    assert_eq!(e.map_err(|e| e.status), Err(503));

    // Lista sem as nossas: passa. Linha sem séries (gravada antes da coluna): atesta de novo.
    v.garantir_lista_revogacao(AGORA).await?;
    v.conferir_revogacao_no_uso(&registro(android, &["7f01", "a1b"]), AGORA)?;
    assert_eq!(
        codigo(v.conferir_revogacao_no_uso(&registro(android, &[]), AGORA)),
        "atestacao_ausente"
    );

    // O intermediário revogado depois do registro: o uso seguinte já recusa.
    let v = verificador(&c.raiz, politica(), fonte_fixa(LISTA_COM_INTER));
    v.garantir_lista_revogacao(AGORA).await?;
    let e = v
        .conferir_revogacao_no_uso(&registro(android, &["7f01", "a1b"]), AGORA)
        .err();
    assert_eq!(
        e.as_ref().map(|e| (e.status, e.codigo.as_str())),
        Some((403, "atestacao_ausente"))
    );
    // Lista velha (mais de 48 h): 503.
    let e = v
        .conferir_revogacao_no_uso(
            &registro(android, &["7f01"]),
            AGORA + LISTA_VALIDADE_MAX_S + 1,
        )
        .err();
    assert_eq!(e.map(|e| e.status), Some(503));
    // Outro formato: nada a conferir aqui.
    v.conferir_revogacao_no_uso(&registro(FormatoAtestacao::AppleAppAttest, &[]), AGORA)?;
    Ok(())
}

#[test]
fn serie_gravada_tem_a_forma_da_lista_do_google() {
    for boa in ["0", "1", "a1b", "7f01", &"f".repeat(40)] {
        assert!(serial_bem_formado(boa), "{boa}");
    }
    for ruim in ["", "00", "0a1b", "A1B", "xyz", "a1b,", &"f".repeat(41)] {
        assert!(!serial_bem_formado(ruim), "{ruim}");
    }
}
