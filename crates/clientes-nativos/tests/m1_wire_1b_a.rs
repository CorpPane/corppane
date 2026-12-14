//! M1-WIRE-1b-a: peças da crate para o Nível 3 central e o método `aparelho` do C3.
//!
//! Escrito sem rodar (regra). Cobertura:
//! - [`ler_pareamento_pendente`]: só lê; dono, fase e prazo; `exige_nivel3` do pedido `admin`.
//! - [`confirmar_pareamento_com_prova_central`]: prova central reconferida na transação (pessoa,
//!   ação, hash, estado, prazo, aparelho do `alvo`) e queimada (`consumido` -> `queimado`) junto
//!   da confirmação; SAS errado não gasta o desafio no banco; desafio já queimado não serve para
//!   outro pareamento; sem Nível 3 exigido a prova é ignorada.
//! - [`conferir_sas_pareamento`]: SAS certo não muda nada; errado conta a
//!   tentativa com a mesma resposta da confirmação e a terceira queima o pedido; dono e fase.
//! - [`carregar_confirmador_aparelho`]: só aparelho pareado, não revogado, da mesma pessoa, com
//!   épocas em dia e conta ativa; a assinatura confere contra a chave registrada.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ed25519_dalek::{Signer as _, SigningKey};
use nucleo_clientes_nativos::migracoes_sql::{
    abrir_eventos_clientes_nativos, abrir_nucleo_clientes_nativos,
};
use nucleo_clientes_nativos::nivel3::{FatorNivel3, ProvaFatorNivel3, VerificadorFatorNivel3};
use nucleo_clientes_nativos::pareamento::{
    ACAO_C3_PAREAR_APARELHO, CredencialPareamento, ParametrosSasPareamento, PedidoCommitPareamento,
    PedidoConfirmacaoPareamento, PedidoRevealPareamento, ProvaNivel3Central,
    calcular_compromisso_hex, calcular_hash_credencial_pareamento, conferir_sas_pareamento,
    confirmar_pareamento_com_prova_central, criar_desafio_pareamento, derivar_sas_4_digitos,
    fase1_commit_pareamento, fase2_revelar_pareamento, ler_pareamento_pendente,
    montar_alvo_nivel3_pareamento_central, montar_mensagem_prova_posse,
};
use nucleo_clientes_nativos::verificadores::{
    AssinadorServidorEd25519, VerificadorChavesAparelho, carregar_confirmador_aparelho,
    montar_mensagem_nivel3_aparelho,
};
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, PlataformaCliente, b64url_codificar,
};
use sqlx::SqlitePool;

type Res = Result<(), Box<dyn std::error::Error>>;

const AGORA: i64 = 1_760_000_000;
const ADM: &str = "adm";
const ADM2: &str = "adm2";
const NOME: &str = "Notebook do Adm";

struct Bancos {
    _dir: tempfile::TempDir,
    nucleo: SqlitePool,
    eventos: SqlitePool,
}

async fn abrir() -> Result<Bancos, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let n =
        abrir_nucleo_clientes_nativos(dir.path().join("nucleo.db").to_str().unwrap(), 4).await?;
    let e =
        abrir_eventos_clientes_nativos(dir.path().join("eventos.db").to_str().unwrap(), 4).await?;
    for p in [ADM, ADM2] {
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Pedido {
    desafio_id: String,
    sas: String,
    chave_publica: String,
    sk: SigningKey,
}

/// Cria o pedido de pareamento e faz commit + reveal com chave Ed25519 real (o aparelho).
async fn pedido_revelado(
    b: &Bancos,
    pessoa: &str,
    escopo_sugerido: EscopoAparelho,
    semente: u8,
) -> Result<Pedido, Box<dyn std::error::Error>> {
    let assinador = AssinadorServidorEd25519::da_semente([0x51; 32]);
    let criado = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        pessoa,
        escopo_sugerido,
        120,
        "https://portal.exemplo.invalid",
        AGORA,
    )
    .await?;
    let sk = SigningKey::from_bytes(&[semente; 32]);
    let chave_publica = b64url_codificar(sk.verifying_key().as_bytes());
    let nonce = [semente.wrapping_add(3); 32];
    let nonce_hex = hex(&nonce);
    let compromisso = calcular_compromisso_hex(&chave_publica, &nonce)?;
    let cred = CredencialPareamento::CodigoCurto(criado.codigo_curto.como_str()?.to_owned());
    let c = fase1_commit_pareamento(
        &b.nucleo,
        &b.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: cred.clone(),
            compromisso_hash: compromisso.clone(),
            agora_s: AGORA + 1,
        },
    )
    .await?;
    let posse = montar_mensagem_prova_posse(
        &c.desafio_id,
        &compromisso,
        &c.nonce_servidor_hex,
        &nonce_hex,
        AlgoritmoChaveAparelho::Ed25519,
        PlataformaCliente::DesktopLinux,
        NOME,
    );
    fase2_revelar_pareamento(
        &b.nucleo,
        &b.eventos,
        &VerificadorChavesAparelho,
        PedidoRevealPareamento {
            desafio_id: c.desafio_id.clone(),
            chave_publica_b64url: chave_publica.clone(),
            nonce_cliente_hex: nonce_hex.clone(),
            algoritmo: AlgoritmoChaveAparelho::Ed25519,
            plataforma: PlataformaCliente::DesktopLinux,
            nome_aparelho: NOME.to_owned(),
            prova_posse_assinatura: sk.sign(&posse).to_bytes().to_vec(),
            agora_s: AGORA + 2,
        },
    )
    .await?;
    let cred_hash = calcular_hash_credencial_pareamento(&c.desafio_id, &cred)?;
    let sas = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &c.desafio_id,
        compromisso_hash: &compromisso,
        chave_publica_aparelho_b64url: &chave_publica,
        chave_publica_servidor_b64url: &c.chave_servidor_pub_b64url,
        credencial_hash: &cred_hash,
        nonce_cliente_hex: &nonce_hex,
        nonce_servidor_hex: &c.nonce_servidor_hex,
    });
    Ok(Pedido {
        desafio_id: c.desafio_id,
        sas,
        chave_publica,
        sk,
    })
}

/// Desafio `admin_nivel3` do C3 já consumido (o que o `/confirmar` deixa no banco). O hash é
/// qualquer 64 hex: a crate não recalcula a fórmula do C3, só compara com o da prova central.
async fn desafio_c3_consumido(
    b: &Bancos,
    id: &str,
    pessoa: &str,
    acao: &str,
    hash: &str,
    consumido_em: i64,
) -> Res {
    sqlx::query(
        "INSERT INTO auth_desafios \
         (id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, criado_em, expira_em) \
         VALUES (?1, 'admin_nivel3', ?2, ?3, ?4, 'aberto', ?5, ?5 + 120)",
    )
    .bind(id)
    .bind(pessoa)
    .bind(acao)
    .bind(hash)
    .bind(consumido_em - 1)
    .execute(&b.nucleo)
    .await?;
    sqlx::query(
        "UPDATE auth_desafios SET estado = 'consumido', consumido_em = ?2 \
          WHERE id = ?1 AND estado = 'aberto'",
    )
    .bind(id)
    .bind(consumido_em)
    .execute(&b.nucleo)
    .await?;
    Ok(())
}

fn prova(id: &str, hash: &str, p: &Pedido) -> ProvaNivel3Central {
    ProvaNivel3Central {
        desafio_id: id.to_owned(),
        acao_hash_sha256: hash.to_owned(),
        chave_publica: p.chave_publica.clone(),
        nome: NOME.to_owned(),
        plataforma: PlataformaCliente::DesktopLinux,
    }
}

fn pedido_confirmacao(
    pessoa: &str,
    p: &Pedido,
    sas: &str,
    escopo: EscopoAparelho,
) -> PedidoConfirmacaoPareamento {
    PedidoConfirmacaoPareamento {
        pessoa: pessoa.to_owned(),
        desafio_id: p.desafio_id.clone(),
        sas_digitado: sas.to_owned(),
        escopo_concedido: escopo,
        desafio_nivel3_id: None,
        ultimo_ip: "203.0.113.0/24".to_owned(),
        agora_s: AGORA + 10,
    }
}

async fn estado_desafio(b: &Bancos, id: &str) -> String {
    sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id)
        .fetch_one(&b.nucleo)
        .await
        .unwrap()
}

fn codigo(r: &Result<impl std::fmt::Debug, ErroClienteNativo>) -> (u16, String) {
    match r {
        Ok(v) => panic!("esperava erro, veio {v:?}"),
        Err(e) => (e.status, e.codigo.clone()),
    }
}

#[tokio::test]
async fn ler_pareamento_pendente_so_le_e_confere_dono_fase_e_prazo() -> Res {
    let b = abrir().await?;
    let p = pedido_revelado(&b, ADM, EscopoAparelho::Admin, 7).await?;

    let lido = ler_pareamento_pendente(&b.nucleo, ADM, &p.desafio_id, AGORA + 5).await?;
    assert_eq!(lido.desafio_id, p.desafio_id);
    assert_eq!(lido.pessoa, ADM);
    assert_eq!(lido.chave_publica, p.chave_publica);
    assert_eq!(lido.algoritmo, AlgoritmoChaveAparelho::Ed25519);
    assert_eq!(lido.nome, NOME);
    assert_eq!(lido.plataforma, PlataformaCliente::DesktopLinux);
    // Pedido que nasceu `admin`: qualquer escopo concedido exige Nível 3.
    assert!(lido.exige_nivel3);
    for e in [
        EscopoAparelho::Leitura,
        EscopoAparelho::Operacao,
        EscopoAparelho::Admin,
    ] {
        assert!(lido.exige_nivel3_para(e));
    }
    let alvo = montar_alvo_nivel3_pareamento_central(&lido, EscopoAparelho::Admin);
    assert_eq!(alvo["pareamento_id"], p.desafio_id.as_str());
    assert_eq!(alvo["pessoa"], ADM);
    assert_eq!(alvo["escopo"], "admin");
    assert_eq!(alvo["chave_publica"], p.chave_publica.as_str());
    assert_eq!(alvo["algoritmo"], "ed25519");
    assert_eq!(alvo["nome"], NOME);
    assert_eq!(alvo["plataforma"], "desktop_linux");
    assert!(alvo.get("sas").is_none());

    // De outra pessoa: o mesmo 404 de inexistente.
    let r = ler_pareamento_pendente(&b.nucleo, ADM2, &p.desafio_id, AGORA + 5).await;
    assert_eq!(codigo(&r), (404, "pareamento_nao_encontrado".to_owned()));
    let r = ler_pareamento_pendente(&b.nucleo, ADM, "x".repeat(64).as_str(), AGORA + 5).await;
    assert_eq!(codigo(&r), (404, "pareamento_nao_encontrado".to_owned()));
    // Vencido: 410, sem queimar (a leitura não escreve).
    let r = ler_pareamento_pendente(&b.nucleo, ADM, &p.desafio_id, AGORA + 500).await;
    assert_eq!(codigo(&r), (410, "pareamento_expirado".to_owned()));
    let estado: String = sqlx::query_scalar(
        "SELECT estado FROM aparelhos_pareamento_desafios WHERE desafio_id = ?1",
    )
    .bind(&p.desafio_id)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(estado, "aguardando_confirmacao");

    // Antes do reveal: fase inválida.
    let so_criado = criar_desafio_pareamento(
        &b.nucleo,
        &b.eventos,
        ADM,
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.invalid",
        AGORA,
    )
    .await?;
    let r = ler_pareamento_pendente(&b.nucleo, ADM, &so_criado.desafio_id, AGORA + 5).await;
    assert_eq!(codigo(&r), (409, "pareamento_fase_invalida".to_owned()));
    Ok(())
}

#[tokio::test]
async fn prova_central_reconferida_na_transacao_e_queimada_com_a_confirmacao() -> Res {
    let b = abrir().await?;
    let p = pedido_revelado(&b, ADM, EscopoAparelho::Admin, 9).await?;
    let hash = "ab".repeat(32);
    let id = "n3c_".to_owned() + &"1".repeat(40);
    desafio_c3_consumido(&b, &id, ADM, ACAO_C3_PAREAR_APARELHO, &hash, AGORA + 5).await?;

    let par = confirmar_pareamento_com_prova_central(
        &b.nucleo,
        &b.eventos,
        pedido_confirmacao(ADM, &p, &p.sas, EscopoAparelho::Admin),
        Some(prova(&id, &hash, &p)),
    )
    .await?;
    assert_eq!(par.escopo, EscopoAparelho::Admin);
    assert_eq!(par.pessoa, ADM);
    // Uso único também no banco: queimado na mesma transação e vinculado ao pareamento.
    assert_eq!(estado_desafio(&b, &id).await, "queimado");
    let vinculado: Option<String> = sqlx::query_scalar(
        "SELECT desafio_n3_confirmacao_id FROM aparelhos_pareamento_meta WHERE desafio_id = ?1",
    )
    .bind(&p.desafio_id)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(vinculado.as_deref(), Some(id.as_str()));
    // A3: a queima só mudou o estado.
    let (pessoa, acao, h): (String, String, String) = sqlx::query_as(
        "SELECT pessoa, acao_codigo, acao_hash_sha256 FROM auth_desafios WHERE id = ?1",
    )
    .bind(&id)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(
        (pessoa.as_str(), acao.as_str(), h.as_str()),
        (ADM, ACAO_C3_PAREAR_APARELHO, hash.as_str())
    );

    // O mesmo desafio não serve para outro pareamento (já queimado).
    let p2 = pedido_revelado(&b, ADM, EscopoAparelho::Admin, 10).await?;
    let r = confirmar_pareamento_com_prova_central(
        &b.nucleo,
        &b.eventos,
        pedido_confirmacao(ADM, &p2, &p2.sas, EscopoAparelho::Admin),
        Some(prova(&id, &hash, &p2)),
    )
    .await;
    assert_eq!(codigo(&r), (403, "admin_requer_passkey_nivel3".to_owned()));
    Ok(())
}

#[tokio::test]
async fn prova_central_recusa_sem_prova_e_qualquer_divergencia_sem_gastar_o_pedido() -> Res {
    let b = abrir().await?;
    let p = pedido_revelado(&b, ADM, EscopoAparelho::Admin, 11).await?;
    let hash = "cd".repeat(32);
    let id_ok = "n3c_".to_owned() + &"2".repeat(40);
    desafio_c3_consumido(&b, &id_ok, ADM, ACAO_C3_PAREAR_APARELHO, &hash, AGORA + 5).await?;
    let id_outra_acao = "n3c_".to_owned() + &"3".repeat(40);
    desafio_c3_consumido(&b, &id_outra_acao, ADM, "pessoas.editar", &hash, AGORA + 5).await?;
    let id_outra_pessoa = "n3c_".to_owned() + &"4".repeat(40);
    desafio_c3_consumido(
        &b,
        &id_outra_pessoa,
        ADM2,
        ACAO_C3_PAREAR_APARELHO,
        &hash,
        AGORA + 5,
    )
    .await?;
    let id_velho = "n3c_".to_owned() + &"5".repeat(40);
    desafio_c3_consumido(
        &b,
        &id_velho,
        ADM,
        ACAO_C3_PAREAR_APARELHO,
        &hash,
        AGORA - 200,
    )
    .await?;
    let id_aberto = "n3c_".to_owned() + &"6".repeat(40);
    sqlx::query(
        "INSERT INTO auth_desafios \
         (id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, criado_em, expira_em) \
         VALUES (?1, 'admin_nivel3', ?2, ?3, ?4, 'aberto', ?5, ?5 + 120)",
    )
    .bind(&id_aberto)
    .bind(ADM)
    .bind(ACAO_C3_PAREAR_APARELHO)
    .bind(&hash)
    .bind(AGORA)
    .execute(&b.nucleo)
    .await?;

    let mut outra_chave = prova(&id_ok, &hash, &p);
    outra_chave.chave_publica = b64url_codificar(&[0x22; 32]);
    let mut outro_nome = prova(&id_ok, &hash, &p);
    outro_nome.nome = "Outro".to_owned();
    let casos: Vec<(&str, Option<ProvaNivel3Central>)> = vec![
        ("sem prova", None),
        ("outro hash", Some(prova(&id_ok, &"ef".repeat(32), &p))),
        ("outra ação", Some(prova(&id_outra_acao, &hash, &p))),
        ("outra pessoa", Some(prova(&id_outra_pessoa, &hash, &p))),
        ("fora do prazo", Some(prova(&id_velho, &hash, &p))),
        ("não consumido", Some(prova(&id_aberto, &hash, &p))),
        ("outra chave no alvo", Some(outra_chave)),
        ("outro nome no alvo", Some(outro_nome)),
        ("hash malformado", Some(prova(&id_ok, "zz", &p))),
    ];
    for (nome, pr) in casos {
        let r = confirmar_pareamento_com_prova_central(
            &b.nucleo,
            &b.eventos,
            pedido_confirmacao(ADM, &p, &p.sas, EscopoAparelho::Admin),
            pr,
        )
        .await;
        assert_eq!(
            codigo(&r),
            (403, "admin_requer_passkey_nivel3".to_owned()),
            "{nome}"
        );
    }
    // Nada foi gasto: o pedido segue à espera e o desafio bom segue consumido.
    ler_pareamento_pendente(&b.nucleo, ADM, &p.desafio_id, AGORA + 10).await?;
    assert_eq!(estado_desafio(&b, &id_ok).await, "consumido");
    let divergencias: i64 = sqlx::query_scalar(
        "SELECT divergencias_sas FROM aparelhos_pareamento_desafios WHERE desafio_id = ?1",
    )
    .bind(&p.desafio_id)
    .fetch_one(&b.nucleo)
    .await?;
    assert_eq!(divergencias, 0);
    Ok(())
}

#[tokio::test]
async fn sas_errado_nao_queima_o_desafio_nivel3_no_banco() -> Res {
    let b = abrir().await?;
    let p = pedido_revelado(&b, ADM, EscopoAparelho::Admin, 13).await?;
    let hash = "12".repeat(32);
    let id = "n3c_".to_owned() + &"7".repeat(40);
    desafio_c3_consumido(&b, &id, ADM, ACAO_C3_PAREAR_APARELHO, &hash, AGORA + 5).await?;
    let errado = if p.sas == "0000" { "1111" } else { "0000" };
    let r = confirmar_pareamento_com_prova_central(
        &b.nucleo,
        &b.eventos,
        pedido_confirmacao(ADM, &p, errado, EscopoAparelho::Admin),
        Some(prova(&id, &hash, &p)),
    )
    .await;
    assert_eq!(codigo(&r), (409, "sas_divergente".to_owned()));
    assert_eq!(estado_desafio(&b, &id).await, "consumido");
    // Com o SAS certo, a mesma prova ainda vale no banco (no servidor, o SAS é conferido antes
    // por `conferir_sas_pareamento`, então nem a prova em memória é gasta).
    confirmar_pareamento_com_prova_central(
        &b.nucleo,
        &b.eventos,
        pedido_confirmacao(ADM, &p, &p.sas, EscopoAparelho::Admin),
        Some(prova(&id, &hash, &p)),
    )
    .await?;
    assert_eq!(estado_desafio(&b, &id).await, "queimado");
    Ok(())
}

#[tokio::test]
async fn conferir_sas_sem_efetivar_conta_tentativa_e_queima_na_terceira() -> Res {
    let b = abrir().await?;
    let p = pedido_revelado(&b, ADM, EscopoAparelho::Admin, 14).await?;
    let errado = if p.sas == "0000" { "1111" } else { "0000" };
    let divergencias = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT divergencias_sas FROM aparelhos_pareamento_desafios WHERE desafio_id = ?1",
        )
        .bind(&p.desafio_id)
        .fetch_one(&b.nucleo)
        .await
        .unwrap()
    };

    // Certo: nada muda (sem confirmar, sem contar).
    conferir_sas_pareamento(&b.nucleo, &b.eventos, ADM, &p.desafio_id, &p.sas, AGORA + 5).await?;
    assert_eq!(divergencias().await, 0);
    let lido = ler_pareamento_pendente(&b.nucleo, ADM, &p.desafio_id, AGORA + 5).await?;
    assert_eq!(lido.desafio_id, p.desafio_id);

    // De outra pessoa: `404`, sem contar tentativa. Formato inválido: `400`.
    let r = conferir_sas_pareamento(
        &b.nucleo,
        &b.eventos,
        ADM2,
        &p.desafio_id,
        errado,
        AGORA + 5,
    )
    .await;
    assert_eq!(codigo(&r), (404, "pareamento_nao_encontrado".to_owned()));
    let r =
        conferir_sas_pareamento(&b.nucleo, &b.eventos, ADM, &p.desafio_id, "12a4", AGORA + 5).await;
    assert_eq!(codigo(&r).0, 400);
    assert_eq!(divergencias().await, 0);

    // Errado: o mesmo `409` da confirmação, tentativa contada; a terceira queima.
    for (n, esperado) in [
        (1, "sas_divergente"),
        (2, "sas_divergente"),
        (3, "pareamento_queimado"),
    ] {
        let r =
            conferir_sas_pareamento(&b.nucleo, &b.eventos, ADM, &p.desafio_id, errado, AGORA + 5)
                .await;
        assert_eq!(codigo(&r), (409, esperado.to_owned()));
        assert_eq!(divergencias().await, n);
    }
    let r = ler_pareamento_pendente(&b.nucleo, ADM, &p.desafio_id, AGORA + 5).await;
    assert_eq!(codigo(&r), (409, "pareamento_queimado".to_owned()));
    let queimados: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'pareamento_sas_queimado' AND referencia_id = ?1",
    )
    .bind(&p.desafio_id)
    .fetch_one(&b.eventos)
    .await?;
    assert_eq!(queimados, 1);
    Ok(())
}

#[tokio::test]
async fn sem_nivel3_exigido_a_prova_central_e_ignorada() -> Res {
    let b = abrir().await?;
    let p = pedido_revelado(&b, ADM, EscopoAparelho::Operacao, 15).await?;
    let lido = ler_pareamento_pendente(&b.nucleo, ADM, &p.desafio_id, AGORA + 5).await?;
    assert!(!lido.exige_nivel3);
    assert!(!lido.exige_nivel3_para(EscopoAparelho::Operacao));
    assert!(lido.exige_nivel3_para(EscopoAparelho::Admin));
    let par = confirmar_pareamento_com_prova_central(
        &b.nucleo,
        &b.eventos,
        pedido_confirmacao(ADM, &p, &p.sas, EscopoAparelho::Operacao),
        None,
    )
    .await?;
    assert_eq!(par.escopo, EscopoAparelho::Operacao);
    Ok(())
}

#[tokio::test]
async fn confirmador_aparelho_so_pareado_ativo_da_mesma_pessoa_e_assinatura_confere() -> Res {
    let b = abrir().await?;
    let p = pedido_revelado(&b, ADM, EscopoAparelho::Admin, 17).await?;
    let hash = "34".repeat(32);
    let id = "n3c_".to_owned() + &"8".repeat(40);
    desafio_c3_consumido(&b, &id, ADM, ACAO_C3_PAREAR_APARELHO, &hash, AGORA + 5).await?;
    let par = confirmar_pareamento_com_prova_central(
        &b.nucleo,
        &b.eventos,
        pedido_confirmacao(ADM, &p, &p.sas, EscopoAparelho::Admin),
        Some(prova(&id, &hash, &p)),
    )
    .await?;

    let conf = carregar_confirmador_aparelho(&b.nucleo, ADM, &par.aparelho_id).await?;
    assert_eq!(conf.escopo, EscopoAparelho::Admin);
    let desafio = "des_".to_owned() + &"9".repeat(40);
    let acao_hash = "56".repeat(32);
    let msg = montar_mensagem_nivel3_aparelho(&desafio, &acao_hash);
    let prova_ok = ProvaFatorNivel3 {
        credencial_id: par.aparelho_id.clone(),
        assinatura_ou_codigo: p.sk.sign(&msg).to_bytes().to_vec(),
        verificacao_usuario_presente: true,
    };
    let verifica = |pr: &ProvaFatorNivel3, fator: FatorNivel3, d: &str, h: &str| {
        conf.verificador
            .verificar_fator(ADM, d, h, fator, pr, AGORA + 20)
            .unwrap()
    };
    assert!(verifica(
        &prova_ok,
        FatorNivel3::BiometriaAparelho,
        &desafio,
        &acao_hash
    ));
    // Outro desafio, outro hash, outro fator, sem presença ou chave de outro aparelho: não confere.
    assert!(!verifica(
        &prova_ok,
        FatorNivel3::BiometriaAparelho,
        &("des_".to_owned() + &"0".repeat(40)),
        &acao_hash
    ));
    assert!(!verifica(
        &prova_ok,
        FatorNivel3::BiometriaAparelho,
        &desafio,
        &"78".repeat(32)
    ));
    assert!(!verifica(
        &prova_ok,
        FatorNivel3::Passkey,
        &desafio,
        &acao_hash
    ));
    let mut sem_presenca = prova_ok.clone();
    sem_presenca.verificacao_usuario_presente = false;
    assert!(!verifica(
        &sem_presenca,
        FatorNivel3::BiometriaAparelho,
        &desafio,
        &acao_hash
    ));
    let mut outra_chave = prova_ok.clone();
    outra_chave.assinatura_ou_codigo = SigningKey::from_bytes(&[0x99; 32])
        .sign(&msg)
        .to_bytes()
        .to_vec();
    assert!(!verifica(
        &outra_chave,
        FatorNivel3::BiometriaAparelho,
        &desafio,
        &acao_hash
    ));

    // De outra pessoa, inexistente: a mesma recusa.
    for (pessoa, ap) in [
        (ADM2, par.aparelho_id.as_str()),
        (ADM, "ap_inexistente_000"),
    ] {
        let r = carregar_confirmador_aparelho(&b.nucleo, pessoa, ap).await;
        assert_eq!(
            codigo(&r),
            (403, "aparelho_confirmador_invalido".to_owned())
        );
    }
    // Épocas da conta avançadas (revogar todos): recusa.
    sqlx::query("UPDATE auth_contas SET epoca_aparelhos = epoca_aparelhos + 1 WHERE pessoa = ?1")
        .bind(ADM)
        .execute(&b.nucleo)
        .await?;
    let r = carregar_confirmador_aparelho(&b.nucleo, ADM, &par.aparelho_id).await;
    assert_eq!(
        codigo(&r),
        (403, "aparelho_confirmador_invalido".to_owned())
    );
    // A época da conta é monotônica (`trg_auth_contas_versao_monotonica`): para seguir com o
    // mesmo aparelho, quem acompanha a conta é a linha dele, não o contrário.
    sqlx::query(
        "UPDATE sessoes_dispositivo SET epoca_aparelhos = epoca_aparelhos + 1 \
          WHERE aparelho_id = ?1",
    )
    .bind(&par.aparelho_id)
    .execute(&b.nucleo)
    .await?;
    carregar_confirmador_aparelho(&b.nucleo, ADM, &par.aparelho_id).await?;
    // Revogado: recusa.
    sqlx::query(
        "UPDATE sessoes_dispositivo SET revogado_em = ?2, motivo_revogacao = 'teste' \
          WHERE aparelho_id = ?1",
    )
    .bind(&par.aparelho_id)
    .bind(AGORA + 30)
    .execute(&b.nucleo)
    .await?;
    let r = carregar_confirmador_aparelho(&b.nucleo, ADM, &par.aparelho_id).await;
    assert_eq!(
        codigo(&r),
        (403, "aparelho_confirmador_invalido".to_owned())
    );
    Ok(())
}
