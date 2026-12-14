//! M1-WIRE-1b-b1: atestação da chave do aparelho e tetos do pareamento, na crate.
//!
//! Escrito sem rodar (regra). Cobertura:
//! - [`registrar_atestacao`] com o verificador de produção ([`VerificadorAtestacaoIndisponivel`]):
//!   recusa, queima o nonce e deixa a trilha `atestacao_recusada`; nada gravado.
//! - Com o verificador **deste teste** (definido aqui, nunca na crate): registro; uso único do
//!   desafio; nonce divergente queima; formato × plataforma; desafio de aparelho alheio.
//! - [`verificar_assinatura_atestada`]: a verificação do usuário sai da política atestada E da
//!   asserção (nunca de booleano do pedido); contador só sobe; [`carregar_atestacao_valida`] não
//!   serve outra pessoa nem atestação vencida.
//! - Tetos do pareamento: pendentes por pessoa (`4`) e por origem (`16`) com `429` +
//!   `retry_after_s`; confirmado/queimado não conta; teto por conta (`15` falhas) queima os
//!   pendentes da conta e o dono gera outro código.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use nucleo_clientes_nativos::atestacao::{
    AssercaoVerificada, AtestacaoRegistrada, AtestacaoVerificada, FormatoAtestacao,
    PedidoRegistrarAtestacao, PedidoVerificacaoAssercao, PedidoVerificacaoAtestacao, ProtecaoChave,
    VerificadorAtestacaoAparelho, VerificadorAtestacaoIndisponivel, carregar_atestacao_valida,
    criar_desafio_atestacao, montar_vinculo_atestacao_v2_android, registrar_atestacao,
    verificar_assinatura_atestada,
};
use nucleo_clientes_nativos::migracoes_sql::{
    abrir_eventos_clientes_nativos, abrir_nucleo_clientes_nativos,
};
use nucleo_clientes_nativos::pareamento::{
    CredencialPareamento, MAX_PENDENTES_PAREAMENTO_POR_ORIGEM, MAX_PENDENTES_PAREAMENTO_POR_PESSOA,
    PedidoCommitPareamento, PedidoCriarDesafioPareamento, TETO_FALHAS_PAREAMENTO_CONTA,
    criar_desafio_pareamento, criar_desafio_pareamento_da_origem, fase1_commit_pareamento,
};
use nucleo_clientes_nativos::verificadores::{
    AssinadorServidorEd25519, montar_mensagem_nivel3_aparelho,
};
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, b64url_codificar, b64url_decodificar,
};
use sqlx::SqlitePool;

type Res = Result<(), Box<dyn std::error::Error>>;

const AGORA: i64 = 1_760_000_000;
const ADM: &str = "adm";
const BOB: &str = "bob";
const AP: &str = "apr_android_do_adm_000000000001";
const AP_BOB: &str = "apr_android_do_bob_000000000001";

struct Bancos {
    _dir: tempfile::TempDir,
    nucleo: SqlitePool,
    eventos: SqlitePool,
}

async fn abrir(pessoas: &[&str]) -> Result<Bancos, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let n =
        abrir_nucleo_clientes_nativos(dir.path().join("nucleo.db").to_str().unwrap(), 4).await?;
    let e =
        abrir_eventos_clientes_nativos(dir.path().join("eventos.db").to_str().unwrap(), 4).await?;
    for p in pessoas {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
              criado_em, atualizado_em) \
             VALUES (?1, ?1 || '@exemplo.invalid', ?1, 'administrador', 'completo', 'ativa', \
                     'local', '$argon2id$v=19$m=65536,t=3,p=1$sal$hash', ?2, ?2)",
        )
        .bind(p)
        .bind(AGORA)
        .execute(&n.pool)
        .await?;
    }
    Ok(Bancos {
        _dir: dir,
        nucleo: n.pool,
        eventos: e.pool,
    })
}

/// Aparelho pareado (direto no banco: o pareamento tem os testes dele).
async fn aparelho(b: &Bancos, id: &str, pessoa: &str, plataforma: &str) -> Res {
    sqlx::query(
        "INSERT INTO sessoes_dispositivo \
         (aparelho_id, pessoa, nome, plataforma, chave_publica, algoritmo_chave, escopo, \
          versao_seguranca, epoca_aparelhos, epoca_seguranca_global, criado_em, ultimo_uso_em, \
          ultimo_ip) \
         VALUES (?1, ?2, 'Telefone', ?3, ?4, 'ed25519', 'admin', 1, 1, 1, ?5, ?5, '127.0.0.0/24')",
    )
    .bind(id)
    .bind(pessoa)
    .bind(plataforma)
    // `chave_publica` é UNIQUE: uma chave (a do DPoP) por aparelho.
    .bind(b64url_codificar(
        &[id.len() as u8 ^ pessoa.as_bytes()[0]; 32],
    ))
    .bind(AGORA)
    .execute(&b.nucleo)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ verificador do teste

/// Verificador SÓ deste teste. "Atestação" = `flags (1) || Ed25519 da raiz de teste sobre
/// vínculo || chave || flags`; bit 0 de `flags` = a política da chave exige verificação do
/// usuário. "Asserção" = `uv (1) || contador (8, BE) || Ed25519 da chave atestada sobre
/// mensagem || uv || contador`.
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

/// O lado do aparelho no teste: a raiz que "atesta" e a chave atestada.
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

    fn verificador(&self) -> VerificadorTeste {
        VerificadorTeste {
            raiz: self.raiz.verifying_key(),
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

    fn assercao(&self, mensagem: &[u8], uv: bool, contador: u64) -> Vec<u8> {
        let mut cab = vec![u8::from(uv)];
        cab.extend_from_slice(&contador.to_be_bytes());
        let mut msg = mensagem.to_vec();
        msg.extend_from_slice(&cab);
        cab.extend_from_slice(&self.chave.sign(&msg).to_bytes());
        cab
    }
}

fn pedido<'a>(
    desafio_id: &'a str,
    nonce: &'a str,
    formato: FormatoAtestacao,
    chave: &'a str,
    atestacao: &'a [u8],
    agora_s: i64,
) -> PedidoRegistrarAtestacao<'a> {
    PedidoRegistrarAtestacao {
        pessoa: ADM,
        aparelho_id: AP,
        desafio_id,
        nonce,
        formato,
        algoritmo: AlgoritmoChaveAparelho::Ed25519,
        chave_publica_b64url: chave,
        atestacao,
        agora_s,
    }
}

async fn atestacoes(b: &Bancos) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM aparelhos_atestacoes")
        .fetch_one(&b.nucleo)
        .await
        .unwrap()
}

async fn eventos(b: &Bancos, tipo: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM eventos_seguranca_aparelhos WHERE evento_tipo = ?1")
        .bind(tipo)
        .fetch_one(&b.eventos)
        .await
        .unwrap()
}

// ------------------------------------------------------------------ atestação

#[tokio::test]
async fn verificador_de_producao_recusa_toda_atestacao_e_queima_o_nonce() -> Res {
    let b = abrir(&[ADM]).await?;
    aparelho(&b, AP, ADM, "android").await?;
    let at = Atestador::novo();
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, AGORA).await?;
    assert_eq!(d.desafio_id.len(), 32);
    assert_eq!(d.expira_em, AGORA + 120);
    let blob = at.atestacao(AP, &d.desafio_id, &d.nonce, true);
    let chave = at.publica();
    let e = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &VerificadorAtestacaoIndisponivel,
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            AGORA + 1,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!((e.status, e.codigo.as_str()), (403, "atestacao_recusada"));
    assert_eq!(
        e.detalhes.as_ref().unwrap()["motivo"],
        "atestacao_indisponivel"
    );
    assert_eq!(atestacoes(&b).await, 0);
    assert_eq!(eventos(&b, "atestacao_recusada").await, 1);
    // O nonce foi gasto: nem o verificador certo aceita de novo.
    let e = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &at.verificador(),
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            AGORA + 2,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(e.detalhes.as_ref().unwrap()["motivo"], "desafio_ausente");
    // E a asserção, sem verificador de plataforma, também recusa.
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, AGORA + 3).await?;
    let blob = at.atestacao(AP, &d.desafio_id, &d.nonce, true);
    let r = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &at.verificador(),
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            AGORA + 4,
        ),
    )
    .await?;
    let msg = montar_mensagem_nivel3_aparelho("des_1", &"a".repeat(64));
    let e = verificar_assinatura_atestada(
        &b.nucleo,
        &VerificadorAtestacaoIndisponivel,
        &r,
        &msg,
        &at.assercao(&msg, true, 1),
        AGORA + 5,
    )
    .await
    .unwrap_err();
    assert_eq!(e.codigo, "aparelho_assinatura_invalida");
    Ok(())
}

#[tokio::test]
async fn atestacao_valida_registra_uma_por_aparelho_e_o_desafio_e_de_uso_unico() -> Res {
    let b = abrir(&[ADM, BOB]).await?;
    aparelho(&b, AP, ADM, "android").await?;
    aparelho(&b, AP_BOB, BOB, "android").await?;
    let at = Atestador::novo();
    let v = at.verificador();
    let chave = at.publica();

    // Desafio de aparelho alheio: nada é gravado.
    let e = criar_desafio_atestacao(&b.nucleo, ADM, AP_BOB, AGORA)
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);

    // Nonce divergente: recusa e queima.
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, AGORA).await?;
    let blob = at.atestacao(AP, &d.desafio_id, &d.nonce, true);
    let e = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &v,
        pedido(
            &d.desafio_id,
            "outro-nonce",
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            AGORA + 1,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(e.detalhes.as_ref().unwrap()["motivo"], "nonce_divergente");

    // Formato de outra plataforma: recusa.
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, AGORA + 2).await?;
    let blob = at.atestacao(AP, &d.desafio_id, &d.nonce, true);
    let e = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &v,
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AppleAppAttest,
            &chave,
            &blob,
            AGORA + 3,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(
        e.detalhes.as_ref().unwrap()["motivo"],
        "formato_incompativel"
    );

    // Desafio vencido: recusa.
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, AGORA + 4).await?;
    let blob = at.atestacao(AP, &d.desafio_id, &d.nonce, true);
    let e = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &v,
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            AGORA + 4 + 120,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(e.detalhes.as_ref().unwrap()["motivo"], "desafio_vencido");

    // Atestação de outro vínculo (outro aparelho): o verificador recusa.
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, AGORA + 200).await?;
    let alheia = at.atestacao(AP_BOB, &d.desafio_id, &d.nonce, true);
    let e = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &v,
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &alheia,
            AGORA + 201,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(e.detalhes.as_ref().unwrap()["motivo"], "teste_invalida");
    assert_eq!(atestacoes(&b).await, 0);

    // A certa: grava uma linha, e o mesmo desafio não serve de novo.
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, AGORA + 300).await?;
    let blob = at.atestacao(AP, &d.desafio_id, &d.nonce, true);
    let r = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &v,
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            AGORA + 301,
        ),
    )
    .await?;
    assert!(r.exige_verificacao_usuario);
    assert_eq!(r.protecao, ProtecaoChave::Strongbox);
    // Android: teto de 30 dias (M1 do parecer R1 da atestação).
    assert_eq!(r.valida_ate, AGORA + 301 + 30 * 86_400);
    // M1(b): as séries da cadeia vão para o registro, na forma da lista do Google.
    assert_eq!(r.seriais_cadeia, vec!["7f01".to_owned(), "a1b".to_owned()]);
    let col: Option<String> = sqlx::query_scalar(
        "SELECT seriais_cadeia FROM aparelhos_atestacoes WHERE aparelho_id = ?1",
    )
    .bind(AP)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(col.as_deref(), Some("7f01,a1b"));
    assert_eq!(atestacoes(&b).await, 1);
    assert_eq!(eventos(&b, "atestacao_registrada").await, 1);
    let e = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &v,
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            AGORA + 302,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(e.detalhes.as_ref().unwrap()["motivo"], "desafio_ausente");

    // Atestar de novo troca a linha (continua uma por aparelho).
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, AGORA + 400).await?;
    let blob = at.atestacao(AP, &d.desafio_id, &d.nonce, false);
    let r = registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        &v,
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            AGORA + 401,
        ),
    )
    .await?;
    assert!(!r.exige_verificacao_usuario);
    assert_eq!(atestacoes(&b).await, 1);
    Ok(())
}

/// Desafio + atestação Android com o verificador do teste.
async fn registrar(
    b: &Bancos,
    at: &Atestador,
    v: &VerificadorTeste,
    uv_hw: bool,
    agora: i64,
) -> Result<AtestacaoRegistrada, ErroClienteNativo> {
    let d = criar_desafio_atestacao(&b.nucleo, ADM, AP, agora).await?;
    let blob = at.atestacao(AP, &d.desafio_id, &d.nonce, uv_hw);
    let chave = at.publica();
    registrar_atestacao(
        &b.nucleo,
        &b.eventos,
        v,
        pedido(
            &d.desafio_id,
            &d.nonce,
            FormatoAtestacao::AndroidKeyAttestation,
            &chave,
            &blob,
            agora + 1,
        ),
    )
    .await
}

#[tokio::test]
async fn verificacao_do_usuario_sai_da_atestacao_e_da_assercao_e_o_contador_so_sobe() -> Res {
    let b = abrir(&[ADM, BOB]).await?;
    aparelho(&b, AP, ADM, "android").await?;
    let at = Atestador::novo();
    let v = at.verificador();
    let msg = montar_mensagem_nivel3_aparelho("des_nivel3_0001", &"b".repeat(64));

    // Política atestada SEM verificação do usuário: nem asserção com uv passa.
    let r = registrar(&b, &at, &v, false, AGORA).await?;
    let e = verificar_assinatura_atestada(
        &b.nucleo,
        &v,
        &r,
        &msg,
        &at.assercao(&msg, true, 1),
        AGORA + 2,
    )
    .await
    .unwrap_err();
    assert_eq!(e.codigo, "verificacao_usuario_obrigatoria");

    // Política com verificação do usuário, asserção sem: recusa.
    let r = registrar(&b, &at, &v, true, AGORA + 10).await?;
    let carregada = carregar_atestacao_valida(&b.nucleo, ADM, AP, AGORA + 11).await?;
    assert_eq!(carregada, r);
    let e = verificar_assinatura_atestada(
        &b.nucleo,
        &v,
        &r,
        &msg,
        &at.assercao(&msg, false, 1),
        AGORA + 12,
    )
    .await
    .unwrap_err();
    assert_eq!(e.codigo, "verificacao_usuario_obrigatoria");

    // Assinada por outra chave (a do DPoP, por exemplo): recusa.
    let outra = Atestador {
        raiz: SigningKey::from_bytes(&[0xA7; 32]),
        chave: SigningKey::from_bytes(&[0x11; 32]),
    };
    let e = verificar_assinatura_atestada(
        &b.nucleo,
        &v,
        &r,
        &msg,
        &outra.assercao(&msg, true, 1),
        AGORA + 13,
    )
    .await
    .unwrap_err();
    assert_eq!(e.codigo, "aparelho_assinatura_invalida");

    // A certa passa; o mesmo contador de novo, não.
    let ok = verificar_assinatura_atestada(
        &b.nucleo,
        &v,
        &r,
        &msg,
        &at.assercao(&msg, true, 7),
        AGORA + 14,
    )
    .await?;
    assert!(ok.verificacao_usuario);
    let e = verificar_assinatura_atestada(
        &b.nucleo,
        &v,
        &r,
        &msg,
        &at.assercao(&msg, true, 7),
        AGORA + 15,
    )
    .await
    .unwrap_err();
    assert_eq!(e.codigo, "atestacao_contador_repetido");
    let c: i64 =
        sqlx::query_scalar("SELECT contador FROM aparelhos_atestacoes WHERE aparelho_id = ?1")
            .bind(AP)
            .fetch_one(&b.nucleo)
            .await?;
    assert_eq!(c, 7);

    // Outra pessoa e atestação vencida: a mesma recusa.
    let e = carregar_atestacao_valida(&b.nucleo, BOB, AP, AGORA + 16)
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "atestacao_ausente");
    let e = carregar_atestacao_valida(&b.nucleo, ADM, AP, r.valida_ate)
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "atestacao_ausente");
    Ok(())
}

// ------------------------------------------------------------------ tetos do pareamento

fn criar<'a>(pessoa: &'a str, agora_s: i64) -> PedidoCriarDesafioPareamento<'a> {
    PedidoCriarDesafioPareamento {
        pessoa,
        escopo_sugerido: EscopoAparelho::Operacao,
        ttl_s: 120,
        origem_http: "https://portal.exemplo.invalid",
        agora_s,
    }
}

#[tokio::test]
async fn pendentes_simultaneos_tem_teto_por_pessoa_e_por_origem() -> Res {
    let pessoas = ["p1", "p2", "p3", "p4", "p5"];
    let b = abrir(&pessoas).await?;

    // Por pessoa: o 5º pendente recebe 429 com a espera até o mais antigo vencer.
    let mut ids = Vec::new();
    for i in 0..MAX_PENDENTES_PAREAMENTO_POR_PESSOA {
        let d = criar_desafio_pareamento(
            &b.nucleo,
            &b.eventos,
            "p1",
            EscopoAparelho::Operacao,
            120,
            "https://portal.exemplo.invalid",
            AGORA + i,
        )
        .await?;
        ids.push(d.desafio_id);
    }
    let e = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        "p1",
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.invalid",
        AGORA + 10,
    )
    .await
    .unwrap_err();
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (429, "pareamento_pendentes_demais")
    );
    let d = e.detalhes.unwrap();
    assert_eq!(d["teto"], "pessoa");
    assert_eq!(d["retry_after_s"], 110);
    // Pedido encerrado não conta: queimado/recusado/confirmado libera a vaga.
    sqlx::query(
        "UPDATE aparelhos_pareamento_desafios SET estado = 'recusado' WHERE desafio_id = ?1",
    )
    .bind(&ids[0])
    .execute(&b.nucleo)
    .await?;
    criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        "p1",
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.invalid",
        AGORA + 11,
    )
    .await?;
    // Vencido também não conta (e a limpeza o leva).
    criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        "p1",
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.invalid",
        AGORA + 200,
    )
    .await?;

    // Por origem: 16 pendentes da mesma chave de IP, somando pessoas; o 17º recebe 429.
    let origem = "203.0.113.7/32";
    let t = AGORA + 1_000;
    let mut n = 0;
    'fora: for p in ["p2", "p3", "p4", "p5"] {
        for _ in 0..MAX_PENDENTES_PAREAMENTO_POR_PESSOA {
            if n == MAX_PENDENTES_PAREAMENTO_POR_ORIGEM {
                break 'fora;
            }
            criar_desafio_pareamento_da_origem(&b.nucleo, &b.eventos, criar(p, t), origem).await?;
            n += 1;
        }
    }
    assert_eq!(n, MAX_PENDENTES_PAREAMENTO_POR_ORIGEM);
    let e = criar_desafio_pareamento_da_origem(&b.nucleo, &b.eventos, criar("p1", t), origem)
        .await
        .unwrap_err();
    assert_eq!(e.status, 429);
    assert_eq!(e.detalhes.unwrap()["teto"], "origem");
    // Outra origem segue livre.
    criar_desafio_pareamento_da_origem(&b.nucleo, &b.eventos, criar("p1", t), "2001:db8:1:2::/64")
        .await?;
    // Origem inválida: 400 antes de tudo.
    let e = criar_desafio_pareamento_da_origem(&b.nucleo, &b.eventos, criar("p1", t), "x")
        .await
        .unwrap_err();
    assert_eq!(e.status, 400);
    Ok(())
}

/// Código curto com o índice certo e o segredo errado.
fn codigo_errado(certo: &str, i: u8) -> String {
    let alfabeto = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut c: Vec<u8> = certo.as_bytes().to_vec();
    c[9] = alfabeto[usize::from(i) % 32];
    if c == certo.as_bytes() {
        c[8] = if c[8] == b'0' { b'1' } else { b'0' };
    }
    String::from_utf8(c).unwrap()
}

async fn errar(
    b: &Bancos,
    assinador: &AssinadorServidorEd25519,
    codigo: &str,
    agora: i64,
) -> ErroClienteNativo {
    fase1_commit_pareamento(
        &b.nucleo,
        &b.eventos,
        assinador,
        PedidoCommitPareamento {
            credencial: CredencialPareamento::CodigoCurto(codigo.to_owned()),
            compromisso_hash: "a".repeat(64),
            agora_s: agora,
        },
    )
    .await
    .unwrap_err()
}

async fn estado(b: &Bancos, id: &str) -> String {
    sqlx::query_scalar("SELECT estado FROM aparelhos_pareamento_desafios WHERE desafio_id = ?1")
        .bind(id)
        .fetch_one(&b.nucleo)
        .await
        .unwrap()
}

#[tokio::test]
async fn teto_de_falhas_da_conta_queima_os_pendentes_e_o_dono_gera_outro() -> Res {
    let b = abrir(&[ADM]).await?;
    let assinador = AssinadorServidorEd25519::da_semente([0x52; 32]);
    let mut falhas = 0i64;
    // Dois pedidos queimam pelas 5 falhas de cada um (10 na conta).
    for rodada in 0..2u8 {
        let d = criar_desafio_pareamento(
            &b.nucleo,
            &b.eventos,
            ADM,
            EscopoAparelho::Operacao,
            120,
            "https://portal.exemplo.invalid",
            AGORA + i64::from(rodada),
        )
        .await?;
        let certo = d.codigo_curto.como_str()?.to_owned();
        for i in 0..5u8 {
            let e = errar(&b, &assinador, &codigo_errado(&certo, i), AGORA + 2).await;
            falhas += 1;
            assert!(
                e.status == 401 || e.codigo == "pareamento_queimado",
                "{e:?}"
            );
        }
        assert_eq!(estado(&b, &d.desafio_id).await, "queimado");
    }
    // Terceiro e quarto pedidos abertos; 4 falhas no terceiro (14 na conta)…
    let d3 = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        ADM,
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.invalid",
        AGORA + 3,
    )
    .await?;
    let d4 = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        ADM,
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.invalid",
        AGORA + 3,
    )
    .await?;
    let certo3 = d3.codigo_curto.como_str()?.to_owned();
    for i in 0..4u8 {
        let e = errar(&b, &assinador, &codigo_errado(&certo3, i), AGORA + 4).await;
        falhas += 1;
        assert_eq!(e.status, 401, "{e:?}");
    }
    assert_eq!(falhas, TETO_FALHAS_PAREAMENTO_CONTA - 1);
    // …e a 15ª queima os dois (o quarto nem foi tentado).
    let e = errar(&b, &assinador, &codigo_errado(&certo3, 9), AGORA + 5).await;
    assert_eq!(e.codigo, "pareamento_queimado");
    assert_eq!(estado(&b, &d3.desafio_id).await, "queimado");
    assert_eq!(estado(&b, &d4.desafio_id).await, "queimado");
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'pareamento_queimado' AND codigo_resultado = 'limite_conta'",
    )
    .fetch_one(&b.eventos)
    .await?;
    assert_eq!(n, 1);
    // O dono gera outro código e o commit com o código certo passa.
    let d5 = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        ADM,
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.invalid",
        AGORA + 6,
    )
    .await?;
    fase1_commit_pareamento(
        &b.nucleo,
        &b.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: CredencialPareamento::CodigoCurto(d5.codigo_curto.como_str()?.to_owned()),
            compromisso_hash: "c".repeat(64),
            agora_s: AGORA + 7,
        },
    )
    .await?;
    assert_eq!(estado(&b, &d5.desafio_id).await, "comprometido");
    // Fora da janela de 15 min, a contagem recomeça.
    let falhas_bd: i64 = sqlx::query_scalar(
        "SELECT falhas FROM auth_tentativas_conta WHERE pessoa = ?1 AND rota_grupo = 'pareamento_15m'",
    )
    .bind(ADM)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(falhas_bd, TETO_FALHAS_PAREAMENTO_CONTA);
    let d6 = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        ADM,
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.invalid",
        AGORA + 2_000,
    )
    .await?;
    let e = errar(
        &b,
        &assinador,
        &codigo_errado(d6.codigo_curto.como_str()?, 1),
        AGORA + 2_001,
    )
    .await;
    assert_eq!(e.status, 401);
    assert_eq!(estado(&b, &d6.desafio_id).await, "aberto");
    Ok(())
}

/// Revisão da 1b-b1: a atestação é reconferida no USO contra o aparelho e a conta.
/// Revogado (mesmo entre a leitura e o CAS) ou com a época dos aparelhos da conta trocada: a
/// atestação deixa de valer na hora.
#[tokio::test]
async fn aparelho_revogado_ou_sessao_invalidada_invalida_a_atestacao_no_uso() -> Res {
    let b = abrir(&[ADM]).await?;
    aparelho(&b, AP, ADM, "android").await?;
    let at = Atestador::novo();
    let v = at.verificador();
    let msg = montar_mensagem_nivel3_aparelho("des_nivel3_0002", &"c".repeat(64));

    // Época dos aparelhos da conta trocada ("sair de todos"): ausente.
    registrar(&b, &at, &v, true, AGORA).await?;
    carregar_atestacao_valida(&b.nucleo, ADM, AP, AGORA + 2).await?;
    sqlx::query("UPDATE auth_contas SET epoca_aparelhos = epoca_aparelhos + 1 WHERE pessoa = ?1")
        .bind(ADM)
        .execute(&b.nucleo)
        .await?;
    let e = carregar_atestacao_valida(&b.nucleo, ADM, AP, AGORA + 3)
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "atestacao_ausente");
    // O aparelho alcança a época nova (como a renovação faria): volta a valer.
    sqlx::query(
        "UPDATE sessoes_dispositivo SET epoca_aparelhos = epoca_aparelhos + 1 WHERE aparelho_id = ?1",
    )
    .bind(AP)
    .execute(&b.nucleo)
    .await?;

    // Revogado entre a leitura e o uso: o CAS do contador recusa e nada muda.
    let r = carregar_atestacao_valida(&b.nucleo, ADM, AP, AGORA + 4).await?;
    sqlx::query(
        "UPDATE sessoes_dispositivo SET revogado_em = ?1, motivo_revogacao = 'teste' \
          WHERE aparelho_id = ?2",
    )
    .bind(AGORA + 5)
    .bind(AP)
    .execute(&b.nucleo)
    .await?;
    let e = verificar_assinatura_atestada(
        &b.nucleo,
        &v,
        &r,
        &msg,
        &at.assercao(&msg, true, 3),
        AGORA + 6,
    )
    .await
    .unwrap_err();
    assert_eq!(e.codigo, "atestacao_contador_repetido");
    let (c, usada): (i64, Option<i64>) = sqlx::query_as(
        "SELECT contador, usada_em FROM aparelhos_atestacoes WHERE aparelho_id = ?1",
    )
    .bind(AP)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!((c, usada), (0, None));

    // E daí em diante a leitura já recusa (a linha continua lá: revogar não apaga).
    let e = carregar_atestacao_valida(&b.nucleo, ADM, AP, AGORA + 7)
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "atestacao_ausente");
    assert_eq!(atestacoes(&b).await, 1);
    Ok(())
}
