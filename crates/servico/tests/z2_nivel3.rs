//! Z2 (PLANO-Z): prova central de Nível 3 (`CM-27`, `C3-12.1`) e de reautenticação do titular
//! (`C3-12.2`) em `i2_comum`, mais `com_idempotencia` e o resumo HMAC.
//!
//! As confirmações saem do caminho real do C3: `criar_desafio_confirmacao` e o CAS
//! `confirmar_e_consumir_desafio_confirmacao` (o que o `/confirmar` da Z6 fará depois de
//! verificar a Passkey), e só então `guardar_confirmacao`. Escritos sem rodar (regra das fatias).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nucleo_equipe::c3::autenticacao_2fa::{
    DesafioConfirmacaoDom, EstadoDesafioAuth, PedidoConfirmarDesafio,
};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::api::ErroApi;
use servico::autenticacao::Ator;
use servico::config::{Papel, TipoAtor};
use servico::i2_comum::{
    com_idempotencia, exigir_nivel3, exigir_titular, guardar_confirmacao, resumo_corpo_idempotencia,
};
use servico::seguranca::Credencial;

use i2_comum::{Ambiente, subir};

const N3: TipoDesafioConfirmacao = TipoDesafioConfirmacao::AdminNivel3;
const TIT: TipoDesafioConfirmacao = TipoDesafioConfirmacao::TitularReauth;

// ------------------------------------------------------------ apoio

fn ator(pessoa: &str, papel: Papel, tipo_ator: TipoAtor) -> Ator {
    Ator {
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator,
        escopos: Vec::new(),
    }
}

fn adm() -> Ator {
    ator("adm", Papel::Administrador, TipoAtor::Pessoa)
}

fn bob() -> Ator {
    ator("bob", Papel::Usuario, TipoAtor::Pessoa)
}

fn web() -> Credencial {
    Credencial {
        modo: "cookie",
        sessao_web: None,
        escopo_aparelho: None,
    }
}

fn aparelho(escopo: &str) -> Credencial {
    Credencial {
        modo: "bearer",
        sessao_web: None,
        escopo_aparelho: Some(escopo.to_owned()),
    }
}

fn novo_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("z2-{n}-{}", servico::i2_comum::agora_ms()).as_bytes())
}

fn resumo(acao: &str, alvo: &Value) -> String {
    servico::agentes_contas::json_canonico(&json!({ "acao": acao, "alvo": alvo }))
}

fn conta(pessoa: &str, papel: PapelContaS4, escopo: EscopoAcesso) -> EstadoContaAuth {
    EstadoContaAuth {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel,
        escopo_acesso: escopo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    }
}

/// Cria o desafio no C3, consome por CAS com Passkey `UV` e guarda a confirmação (o caminho do
/// `/confirmar`). Devolve o desafio consumido.
async fn confirmar(
    amb: &Ambiente,
    tipo: TipoDesafioConfirmacao,
    pessoa: &str,
    papel: PapelContaS4,
    escopo: EscopoAcesso,
    acao: &str,
    alvo: &Value,
) -> DesafioConfirmacaoDom {
    let id = novo_id();
    let res = resumo(acao, alvo);
    let agora = servico::util::agora_unix();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo,
            pessoa_titular: pessoa,
            acao_codigo: acao,
            resumo_canonico_json: &res,
            ttl_s: 120,
            agora_s: agora,
        })
        .await
        .expect("criar desafio");
    let c = conta(pessoa, papel, escopo);
    let d = amb
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: tipo,
                conta: &c,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao,
                resumo_canonico_esperado: &res,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: agora,
            },
        )
        .await
        .expect("confirmar desafio");
    guardar_confirmacao(&amb.nucleo, &d, agora).expect("guardar confirmação");
    d
}

async fn confirmar_n3(amb: &Ambiente, acao: &str, alvo: &Value) -> DesafioConfirmacaoDom {
    confirmar(
        amb,
        N3,
        "adm",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        acao,
        alvo,
    )
    .await
}

async fn n3(
    amb: &Ambiente,
    a: &Ator,
    cred: &Credencial,
    acao: &str,
    alvo: &Value,
    id: Option<&str>,
) -> Result<servico::i2_comum::ProvaUsada, ErroApi> {
    exigir_nivel3(&amb.srv, &amb.nucleo, a, cred, acao, alvo, id).await
}

async fn titular(
    amb: &Ambiente,
    a: &Ator,
    cred: &Credencial,
    acao: &str,
    alvo: &Value,
    id: Option<&str>,
) -> Result<servico::i2_comum::ProvaUsada, ErroApi> {
    exigir_titular(&amb.srv, &amb.nucleo, a, cred, acao, alvo, id).await
}

fn recusa(r: Result<servico::i2_comum::ProvaUsada, ErroApi>, status: u16, codigo: &str) {
    match r {
        Ok(_) => panic!("esperava {status} {codigo}, veio prova aceita"),
        Err(e) => {
            assert_eq!(e.status, status, "status de {}", e.codigo);
            assert_eq!(e.codigo, codigo);
        }
    }
}

// ------------------------------------------------------------ Nível 3

#[tokio::test]
async fn n3_caminho_feliz_e_uso_unico() {
    let amb = subir().await;
    let alvo = json!({ "pessoa": "bob" });
    let d = confirmar_n3(&amb, "pessoas.suspender", &alvo).await;

    let prova = n3(
        &amb,
        &adm(),
        &web(),
        "pessoas.suspender",
        &alvo,
        Some(&d.id),
    )
    .await
    .expect("prova aceita");
    assert_eq!(prova.desafio_id, d.id);
    assert_eq!(prova.acao_hash, d.acao_hash_sha256);

    // Segundo uso do mesmo desafio: recusado.
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.suspender",
            &alvo,
            Some(&d.id),
        )
        .await,
        403,
        "auth.desafio_expirado",
    );
}

#[tokio::test]
async fn n3_aparelho_admin_aceito() {
    let amb = subir().await;
    let alvo = json!({ "convite_id": "c1" });
    let d = confirmar_n3(&amb, "convites.cancelar", &alvo).await;
    n3(
        &amb,
        &adm(),
        &aparelho("admin"),
        "convites.cancelar",
        &alvo,
        Some(&d.id),
    )
    .await
    .expect("aparelho admin prova Nível 3");
}

#[tokio::test]
async fn n3_outro_alvo_recusa_e_queima() {
    let amb = subir().await;
    let d = confirmar_n3(&amb, "pessoas.suspender", &json!({ "pessoa": "bob" })).await;

    // O servidor montou outro alvo: hash diferente.
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.suspender",
            &json!({ "pessoa": "ana" }),
            Some(&d.id),
        )
        .await,
        403,
        "auth.desafio_acao_divergente",
    );
    // A tentativa queimou a confirmação: nem o alvo certo passa depois.
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.suspender",
            &json!({ "pessoa": "bob" }),
            Some(&d.id),
        )
        .await,
        403,
        "auth.desafio_expirado",
    );
}

#[tokio::test]
async fn n3_outra_acao_recusa() {
    let amb = subir().await;
    let alvo = json!({ "pessoa": "bob" });
    let d = confirmar_n3(&amb, "pessoas.suspender", &alvo).await;
    recusa(
        n3(&amb, &adm(), &web(), "pessoas.reativar", &alvo, Some(&d.id)).await,
        403,
        "auth.desafio_acao_divergente",
    );
}

#[tokio::test]
async fn n3_campo_a_mais_no_alvo_recusa() {
    let amb = subir().await;
    let d = confirmar_n3(
        &amb,
        "seguranca.politica",
        &json!({ "exigir_2fa_admin": true }),
    )
    .await;
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "seguranca.politica",
            &json!({ "exigir_2fa_admin": true, "exigir_2fa_equipe": false }),
            Some(&d.id),
        )
        .await,
        403,
        "auth.desafio_acao_divergente",
    );
}

#[tokio::test]
async fn n3_alvo_nulo_vale_objeto_vazio() {
    let amb = subir().await;
    let d = confirmar_n3(&amb, "email_envio.remover", &json!({})).await;
    n3(
        &amb,
        &adm(),
        &web(),
        "email_envio.remover",
        &Value::Null,
        Some(&d.id),
    )
    .await
    .expect("alvo nulo do servidor = {} do desafio");
}

#[tokio::test]
async fn n3_sem_desafio_diz_qual_prova() {
    let amb = subir().await;
    let e = n3(
        &amb,
        &adm(),
        &web(),
        "pessoas.suspender",
        &json!({ "pessoa": "bob" }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(e.status, 403);
    assert_eq!(e.codigo, "auth.nivel3_obrigatorio");
    let det = e.detalhes.expect("detalhes");
    assert_eq!(det["acao"], "pessoas.suspender");
    assert_eq!(det["tipo"], "admin_nivel3");

    // `desafio_id` vazio conta como ausente.
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.suspender",
            &json!({}),
            Some("  "),
        )
        .await,
        403,
        "auth.nivel3_obrigatorio",
    );
}

#[tokio::test]
async fn n3_desafio_inexistente_ou_fora_do_formato() {
    let amb = subir().await;
    let alvo = json!({});
    recusa(
        n3(&amb, &adm(), &web(), "x.y", &alvo, Some(&novo_id())).await,
        403,
        "auth.desafio_expirado",
    );
    let longo = "a".repeat(500);
    recusa(
        n3(&amb, &adm(), &web(), "x.y", &alvo, Some(&longo)).await,
        403,
        "auth.desafio_expirado",
    );
    recusa(
        n3(&amb, &adm(), &web(), "x.y", &alvo, Some("id com espaço")).await,
        403,
        "auth.desafio_expirado",
    );
}

#[tokio::test]
async fn n3_membro_recusado() {
    let amb = subir().await;
    recusa(
        n3(&amb, &bob(), &web(), "pessoas.suspender", &json!({}), None).await,
        403,
        "auth.nivel3_requer_administrador",
    );
}

#[tokio::test]
async fn n3_servico_recusado() {
    let amb = subir().await;
    let robo = ator("robo", Papel::Administrador, TipoAtor::Servico);
    recusa(
        n3(&amb, &robo, &web(), "pessoas.suspender", &json!({}), None).await,
        403,
        "auth.nivel3_requer_administrador",
    );
}

#[tokio::test]
async fn n3_admin_sem_conta_completa_recusado() {
    let amb = subir().await;
    // `soapps` como administrador no token, mas a conta é `so_apps` e `usuario` no C3.
    let falso = ator("soapps", Papel::Administrador, TipoAtor::Pessoa);
    recusa(
        n3(&amb, &falso, &web(), "pessoas.suspender", &json!({}), None).await,
        403,
        "auth.nivel3_requer_administrador",
    );
}

#[tokio::test]
async fn n3_aparelho_operacao_ou_leitura_recusado_sem_queimar() {
    let amb = subir().await;
    let alvo = json!({ "pessoa": "bob" });
    let d = confirmar_n3(&amb, "pessoas.suspender", &alvo).await;
    for esc in ["operacao", "leitura", "desconhecido"] {
        recusa(
            n3(
                &amb,
                &adm(),
                &aparelho(esc),
                "pessoas.suspender",
                &alvo,
                Some(&d.id),
            )
            .await,
            403,
            "auth.aparelho_requer_admin",
        );
    }
    // A recusa nas travas de quem pede não queima a prova.
    n3(
        &amb,
        &adm(),
        &web(),
        "pessoas.suspender",
        &alvo,
        Some(&d.id),
    )
    .await
    .expect("prova intacta depois das recusas de aparelho");
}

#[tokio::test]
async fn titular_reauth_nao_vale_em_rota_n3_e_vice_versa() {
    let amb = subir().await;
    let alvo = json!({ "pessoa": "bob" });

    // Confirmação `titular_reauth` do próprio adm numa rota Nível 3.
    let t = confirmar(
        &amb,
        TIT,
        "adm",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        "pessoas.suspender",
        &alvo,
    )
    .await;
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.suspender",
            &alvo,
            Some(&t.id),
        )
        .await,
        403,
        "auth.dominio_desafio_invalido",
    );

    // Confirmação `admin_nivel3` numa rota do titular.
    let d = confirmar_n3(&amb, "conta.senha", &json!({})).await;
    recusa(
        titular(&amb, &adm(), &web(), "conta.senha", &json!({}), Some(&d.id)).await,
        403,
        "auth.dominio_desafio_invalido",
    );
}

/// Desafio `admin_nivel3` do adm já consumido em `consumido_em` (sem banco: só para o mapa).
fn consumida(acao: &str, alvo: &Value, consumido_em: i64) -> DesafioConfirmacaoDom {
    let mut d = DesafioConfirmacaoDom::criar(
        novo_id(),
        N3,
        "adm",
        acao,
        &resumo(acao, alvo),
        120,
        consumido_em - 1,
    )
    .unwrap();
    d.estado = EstadoDesafioAuth::Consumido;
    d.consumido_em = Some(consumido_em);
    d
}

#[tokio::test]
async fn confirmacao_vencida_recusada() {
    let amb = subir().await;
    let agora = servico::util::agora_unix();
    let alvo = json!({});

    // Consumida há 125 s e passada com um `agora_s` igualmente atrasado (relógio de banco ou de
    // cliente): antes a janela esticava; agora o relógio do processo recusa na hora.
    let d = consumida("pessoas.suspender", &alvo, agora - 125);
    let e = guardar_confirmacao(&amb.nucleo, &d, agora - 125).unwrap_err();
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (403, "auth.desafio_expirado")
    );

    // Consumida há mais de 120 s com `agora_s` certo: recusada na hora.
    let v = consumida("pessoas.suspender", &alvo, agora - 121);
    let e = guardar_confirmacao(&amb.nucleo, &v, agora).unwrap_err();
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (403, "auth.desafio_expirado")
    );

    // `consumido_em` e `agora_s` adiantados (relógio adiantado) também não esticam: recusa.
    let f = consumida("pessoas.suspender", &alvo, agora + 1_000);
    let e = guardar_confirmacao(&amb.nucleo, &f, agora + 1_000).unwrap_err();
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (403, "auth.desafio_expirado")
    );

    // Vencimento na hora da ação: guardada com ~2 s de vida, a ação depois de 3 s não passa.
    let w = consumida("pessoas.suspender", &alvo, agora - 118);
    guardar_confirmacao(&amb.nucleo, &w, agora).expect("ainda no prazo ao guardar");
    tokio::time::sleep(std::time::Duration::from_millis(3_100)).await;
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.suspender",
            &alvo,
            Some(&w.id),
        )
        .await,
        403,
        "auth.desafio_expirado",
    );
}

#[tokio::test]
async fn teto_por_pessoa_expulsa_usada_antes_da_viva() {
    let amb = subir().await;
    let agora = servico::util::agora_unix();
    let alvo = json!({ "pessoa": "bob" });
    // 16 confirmações vivas do adm; a de índice 0 é a que vence primeiro.
    let ds: Vec<DesafioConfirmacaoDom> = (0..16)
        .map(|i| consumida("pessoas.suspender", &alvo, agora - 60 + i))
        .collect();
    for d in &ds {
        guardar_confirmacao(&amb.nucleo, d, agora).expect("guardar");
    }
    // Usa a de índice 5: vira entrada morta ocupando vaga.
    n3(
        &amb,
        &adm(),
        &web(),
        "pessoas.suspender",
        &alvo,
        Some(&ds[5].id),
    )
    .await
    .expect("uso da 5");
    // A 17ª entra expulsando a usada, não a viva mais velha.
    let nova = consumida("pessoas.suspender", &alvo, agora);
    guardar_confirmacao(&amb.nucleo, &nova, agora).expect("17ª");
    n3(
        &amb,
        &adm(),
        &web(),
        "pessoas.suspender",
        &alvo,
        Some(&ds[0].id),
    )
    .await
    .expect("a viva mais velha continua valendo");
    n3(
        &amb,
        &adm(),
        &web(),
        "pessoas.suspender",
        &alvo,
        Some(&nova.id),
    )
    .await
    .expect("a nova vale");
}

#[tokio::test]
async fn teto_por_pessoa_sem_usada_expulsa_a_viva_que_vence_primeiro() {
    let amb = subir().await;
    let agora = servico::util::agora_unix();
    let alvo = json!({ "pessoa": "bob" });
    let ds: Vec<DesafioConfirmacaoDom> = (0..16)
        .map(|i| consumida("pessoas.suspender", &alvo, agora - 60 + i))
        .collect();
    for d in &ds {
        guardar_confirmacao(&amb.nucleo, d, agora).expect("guardar");
    }
    let nova = consumida("pessoas.suspender", &alvo, agora);
    guardar_confirmacao(&amb.nucleo, &nova, agora).expect("17ª");
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.suspender",
            &alvo,
            Some(&ds[0].id),
        )
        .await,
        403,
        "auth.desafio_expirado",
    );
    n3(
        &amb,
        &adm(),
        &web(),
        "pessoas.suspender",
        &alvo,
        Some(&ds[1].id),
    )
    .await
    .expect("a segunda mais velha ficou");
}

#[tokio::test]
async fn guardar_recusa_aberto_e_id_repetido() {
    let amb = subir().await;
    let agora = servico::util::agora_unix();
    let aberto = DesafioConfirmacaoDom::criar(
        novo_id(),
        N3,
        "adm",
        "pessoas.suspender",
        &resumo("pessoas.suspender", &json!({})),
        120,
        agora,
    )
    .unwrap();
    assert!(guardar_confirmacao(&amb.nucleo, &aberto, agora).is_err());
    // Não guardou: a ação não acha nada.
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.suspender",
            &json!({}),
            Some(&aberto.id),
        )
        .await,
        403,
        "auth.desafio_expirado",
    );

    // Mesmo id guardado de novo (antes ou depois de usado): recusado, sem re-armar.
    let d = confirmar_n3(&amb, "pessoas.reativar", &json!({ "pessoa": "bob" })).await;
    assert!(guardar_confirmacao(&amb.nucleo, &d, agora).is_err());
    n3(
        &amb,
        &adm(),
        &web(),
        "pessoas.reativar",
        &json!({ "pessoa": "bob" }),
        Some(&d.id),
    )
    .await
    .expect("primeiro uso");
    let e = guardar_confirmacao(&amb.nucleo, &d, servico::util::agora_unix()).unwrap_err();
    assert_eq!(e.codigo, "auth.desafio_expirado");
    recusa(
        n3(
            &amb,
            &adm(),
            &web(),
            "pessoas.reativar",
            &json!({ "pessoa": "bob" }),
            Some(&d.id),
        )
        .await,
        403,
        "auth.desafio_expirado",
    );
}

#[tokio::test]
async fn dominios_separados() {
    let a = subir().await;
    let b = subir().await;
    let alvo = json!({ "pessoa": "bob" });
    let d = confirmar_n3(&a, "pessoas.suspender", &alvo).await;
    // A confirmação do domínio `a` não vale no `b`.
    recusa(
        n3(&b, &adm(), &web(), "pessoas.suspender", &alvo, Some(&d.id)).await,
        403,
        "auth.desafio_expirado",
    );
    n3(&a, &adm(), &web(), "pessoas.suspender", &alvo, Some(&d.id))
        .await
        .expect("vale no domínio de origem");
}

// ------------------------------------------------------------ titular

async fn confirmar_titular_bob(amb: &Ambiente, acao: &str, alvo: &Value) -> DesafioConfirmacaoDom {
    confirmar(
        amb,
        TIT,
        "bob",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        acao,
        alvo,
    )
    .await
}

#[tokio::test]
async fn titular_membro_caminho_feliz_e_uso_unico() {
    let amb = subir().await;
    let alvo = json!({ "cofre": "pessoal" });
    let d = confirmar_titular_bob(&amb, "cofre.pessoal.ler", &alvo).await;
    let p = titular(
        &amb,
        &bob(),
        &aparelho("operacao"),
        "cofre.pessoal.ler",
        &alvo,
        Some(&d.id),
    )
    .await
    .expect("membro com aparelho operacao reautentica");
    assert_eq!(p.acao_hash, d.acao_hash_sha256);
    recusa(
        titular(
            &amb,
            &bob(),
            &web(),
            "cofre.pessoal.ler",
            &alvo,
            Some(&d.id),
        )
        .await,
        403,
        "auth.desafio_expirado",
    );
}

#[tokio::test]
async fn titular_de_outra_pessoa_nao_vale_e_nao_queima() {
    let amb = subir().await;
    let alvo = json!({});
    let d = confirmar_titular_bob(&amb, "conta.senha", &alvo).await;
    let soapps = ator("soapps", Papel::Usuario, TipoAtor::Pessoa);
    recusa(
        titular(&amb, &soapps, &web(), "conta.senha", &alvo, Some(&d.id)).await,
        403,
        "auth.desafio_expirado",
    );
    titular(&amb, &bob(), &web(), "conta.senha", &alvo, Some(&d.id))
        .await
        .expect("a tentativa alheia não queimou a prova de bob");
}

#[tokio::test]
async fn titular_travas() {
    let amb = subir().await;
    let alvo = json!({});
    recusa(
        titular(
            &amb,
            &bob(),
            &aparelho("leitura"),
            "conta.senha",
            &alvo,
            None,
        )
        .await,
        403,
        "auth.aparelho_somente_leitura",
    );
    let robo = ator("robo", Papel::Usuario, TipoAtor::Servico);
    recusa(
        titular(&amb, &robo, &web(), "conta.senha", &alvo, None).await,
        403,
        "auth.tipo_ator_proibido",
    );
    let e = titular(&amb, &bob(), &web(), "conta.senha", &alvo, None)
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "auth.reauth_titular_obrigatoria");
    assert_eq!(e.detalhes.expect("detalhes")["tipo"], "titular_reauth");
}

#[tokio::test]
async fn titular_conta_suspensa_recusada() {
    let amb = subir().await;
    // 049: `(estado = 'suspensa') = (desativado_em IS NOT NULL)`, como a suspensão do C3 grava.
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = criado_em WHERE pessoa = 'bob'",
    )
        .execute(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    recusa(
        titular(&amb, &bob(), &web(), "conta.senha", &json!({}), None).await,
        403,
        "auth.conta_inativa",
    );
}

// ------------------------------------------------------------ idempotência

async fn corpo_json(r: Response) -> (u16, Value) {
    let st = r.status().as_u16();
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

#[tokio::test]
async fn idempotencia_replay_e_conflito() {
    let amb = subir().await;
    let srv = Arc::clone(&amb.srv);
    let chamadas = Arc::new(AtomicUsize::new(0));
    let resumo_a = servico::util::sha256_hex(b"{\"a\":1}");
    let resumo_b = servico::util::sha256_hex(b"{\"a\":2}");

    let rodar = |resumo: String| {
        let srv = Arc::clone(&srv);
        let chamadas = Arc::clone(&chamadas);
        async move {
            com_idempotencia(
                &srv,
                "adm",
                "POST",
                "/api/v1/teste/z2",
                "chave-z2-0001",
                &resumo,
                move || async move {
                    let n = chamadas.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok((
                        StatusCode::CREATED,
                        axum::Json(json!({ "ok": true, "n": n })),
                    )
                        .into_response())
                },
            )
            .await
        }
    };

    let (st1, v1) = corpo_json(rodar(resumo_a.clone()).await.unwrap()).await;
    assert_eq!(st1, 201);
    assert_eq!(v1["n"], 1);

    // Mesma chave, mesmo corpo: a resposta guardada, sem rodar de novo.
    let (st2, v2) = corpo_json(rodar(resumo_a.clone()).await.unwrap()).await;
    assert_eq!(st2, 201);
    assert_eq!(v2, v1);
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);

    // Mesma chave, outro corpo: 409.
    match rodar(resumo_b).await {
        Ok(_) => panic!("esperava 409"),
        Err(e) => {
            assert_eq!(e.status, 409);
            assert_eq!(e.codigo, "contrato.conflito_idempotencia");
        }
    }
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn idempotencia_erro_nao_e_guardado() {
    let amb = subir().await;
    let resumo = servico::util::sha256_hex(b"{}");
    let chamadas = AtomicUsize::new(0);
    let ch = &chamadas;
    for esperado in [409u16, 200] {
        let r = com_idempotencia(
            &amb.srv,
            "adm",
            "PUT",
            "/api/v1/teste/z2-erro",
            "chave-z2-0002",
            &resumo,
            move || async move {
                if ch.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(ErroApi::novo(
                        409,
                        "teste.conflito",
                        "primeira falha",
                        false,
                    ))
                } else {
                    Ok(axum::Json(json!({ "ok": true })).into_response())
                }
            },
        )
        .await;
        match r {
            Err(e) => assert_eq!(e.status, esperado),
            Ok(resp) => assert_eq!(resp.status().as_u16(), esperado),
        }
    }
    assert_eq!(
        chamadas.load(Ordering::SeqCst),
        2,
        "o erro não foi guardado"
    );
}

#[tokio::test]
async fn idempotencia_recusa_resumo_fora_do_formato_e_chave_invalida() {
    let amb = subir().await;
    let rodou = AtomicUsize::new(0);
    let r = &rodou;
    let maiusculo = "A".repeat(64);
    let valido = "a".repeat(64);
    for (chave, resumo) in [
        ("chave-z2-0003", ""),
        ("chave-z2-0003", "abc"),
        ("chave-z2-0003", maiusculo.as_str()),
        ("", valido.as_str()),
    ] {
        let res = com_idempotencia(
            &amb.srv,
            "adm",
            "POST",
            "/api/v1/teste/z2-formato",
            chave,
            resumo,
            move || async move {
                r.fetch_add(1, Ordering::SeqCst);
                Ok(axum::Json(json!({ "ok": true })).into_response())
            },
        )
        .await;
        assert!(
            res.is_err(),
            "chave {chave:?} resumo {resumo:?} deveria falhar"
        );
    }
    assert_eq!(rodou.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn resumo_hmac_nao_e_sha256_puro() {
    let amb = subir().await;
    let dados = b"{\"codigo\":\"123456\"}";
    let r1 = resumo_corpo_idempotencia(&amb.srv, dados).unwrap();
    let r2 = resumo_corpo_idempotencia(&amb.srv, dados).unwrap();
    assert_eq!(r1, r2, "determinístico no mesmo servidor");
    assert_eq!(r1.len(), 64);
    assert!(
        r1.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_ne!(r1, servico::util::sha256_hex(dados), "não é sha256 simples");
    assert_ne!(
        r1,
        resumo_corpo_idempotencia(&amb.srv, b"{\"codigo\":\"123457\"}").unwrap()
    );
    // Outro servidor (outra semente): outro resumo para o mesmo corpo.
    let outro = subir().await;
    assert_ne!(r1, resumo_corpo_idempotencia(&outro.srv, dados).unwrap());
}
