//! Z8 (PLANO-Z): módulos C5 com prova real (cofres, ditado), `testar` que grava, idempotência
//! sem `sha256` de corpo com segredo e a edição de termo do glossário (`PATCH`). Upload
//! `arquivo_area` (Z13c): decisão de colocação no C5, `arquivo.alterado` só depois do arquivo na
//! área, repetição com `Pendente` (refaz ou, sem parte, só publica) e com `Feita`.
//!
//! As confirmações saem do caminho real do C3, como em `z2_nivel3.rs`: `criar_desafio_confirmacao`,
//! o CAS `confirmar_e_consumir_desafio_confirmacao` e `guardar_confirmacao`. O teste da guarda do
//! terminal (pânico e abort da tarefa SSE) é unitário, em `src/terminal.rs`
//! (`guarda_ao_sair_roda_no_panico_e_no_abort`). Escritos sem rodar (regra das fatias).
//!
//! Não coberto por HTTP: o recibo da transcrição sem texto (Q8). O motor do `NucleoDominio` é fixo
//! (`MotorDitadoPadrao`, sempre `503`), então não há `2xx` de `transcrever` para olhar aqui.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_BOB, acao, bearer, origem, pedir, subir};
use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::{ContextoAutorizacaoC5, EscopoAparelho};
use nucleo_arquivos_eventos::c5::repositorio::{
    CofreMetadados, EscopoCofreC5, PedidoCriarCofre, ProvedorCofre,
};
use nucleo_equipe::c3::autenticacao_2fa::{DesafioConfirmacaoDom, PedidoConfirmarDesafio};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::i2_comum::guardar_confirmacao;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SEGREDO: &str = "sk-VALOR-SECRETO-z8-0123456789";
const COFRES: &str = "/api/v1/conexoes/cofres";
const CHAVES: &str = "/api/v1/conexoes/chaves";
const GLOSSARIO: &str = "/api/v1/ditado/glossario";

// ------------------------------------------------------------ apoio

fn ler(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok)]
}

/// Mutação com `Idempotency-Key` (16 a 128 caracteres, `idempotencia_http`).
fn mutar(tok: &str, chave: &str) -> Vec<(&'static str, String)> {
    vec![
        bearer(tok),
        origem(),
        acao(),
        ("Idempotency-Key", chave.to_owned()),
    ]
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn agora() -> i64 {
    servico::util::agora_unix()
}

fn novo_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("z8-{n}-{}", servico::i2_comum::agora_ms()).as_bytes())
}

fn conta(pessoa: &str, papel: PapelContaS4) -> EstadoContaAuth {
    EstadoContaAuth {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    }
}

/// Confirmação do C3 (desafio criado, consumido por CAS com Passkey `UV` e guardado): o que o
/// `/confirmar` faz. `alvo` tem de ser exatamente o que a rota monta no servidor.
async fn confirmar(
    amb: &Ambiente,
    tipo: TipoDesafioConfirmacao,
    pessoa: &str,
    papel: PapelContaS4,
    acao: &str,
    alvo: &Value,
) -> DesafioConfirmacaoDom {
    let id = novo_id();
    let res = servico::agentes_contas::json_canonico(&json!({ "acao": acao, "alvo": alvo }));
    let t = agora();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo,
            pessoa_titular: pessoa,
            acao_codigo: acao,
            resumo_canonico_json: &res,
            ttl_s: 120,
            agora_s: t,
        })
        .await
        .expect("criar desafio");
    let c = conta(pessoa, papel);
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
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio");
    guardar_confirmacao(&amb.nucleo, &d, t).expect("guardar confirmação");
    d
}

async fn titular_bob(amb: &Ambiente, acao: &str, alvo: &Value) -> DesafioConfirmacaoDom {
    confirmar(
        amb,
        TipoDesafioConfirmacao::TitularReauth,
        "bob",
        PapelContaS4::Usuario,
        acao,
        alvo,
    )
    .await
}

/// Contexto C5-04 do titular comum, para semear pelo repositório.
fn ctx_titular() -> ContextoAutorizacaoC5 {
    let mut c = ContextoAutorizacaoC5::admin_valido(false);
    c.papel_conta = PapelConta::Usuario;
    c.escopo_aparelho = EscopoAparelho::Operacao;
    c.papel_area = None;
    c
}

async fn semear_cofre_bob(amb: &Ambiente) -> CofreMetadados {
    amb.nucleo
        .c5
        .criar_cofre(
            &ctx_titular(),
            "bob",
            true,
            &amb.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "pessoal-bob-z8".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 100,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            agora(),
        )
        .await
        .expect("semear cofre pessoal de bob")
}

async fn contar_cofres_com_nome(amb: &Ambiente, nome: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM cofres_externos WHERE nome = ?1")
        .bind(nome)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

/// Recusa da prova: `403` com código `auth.*` (o código exato depende da conta semeada no C3).
fn recusa_de_prova(r: &Resp) {
    assert_eq!(r.status, 403, "{}", texto(r));
    assert!(r.codigo().starts_with("auth."), "{}", texto(r));
}

// ------------------------------------------------------------ cofres (N4)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cofre_pessoal_sem_titular_recusa_e_com_titular_grava() {
    let amb = subir().await;
    let p = amb.porta;
    let nome = "z8-pessoal";
    let corpo = json!({ "nome": nome, "provedor": "local_hkdf", "escopo": "pessoal" });

    // Sem `desafio_id`: a reautenticação do titular é exigida e nada é gravado.
    let r = pedir(
        p,
        "POST",
        COFRES,
        &mutar(TOK_BOB, "z8-cofre-sem-prova-0001"),
        Some(&corpo.to_string()),
    )
    .await;
    recusa_de_prova(&r);
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");
    assert_eq!(contar_cofres_com_nome(&amb, nome).await, 0);

    // Confirmação para o `alvo` do servidor (`{nome, provedor, escopo, lista_acesso}`).
    let alvo = json!({
        "nome": nome,
        "provedor": "local_hkdf",
        "escopo": "pessoal",
        "lista_acesso": [],
    });
    let d = titular_bob(&amb, "conexoes.cofres.criar", &alvo).await;
    let mut com_prova = corpo.clone();
    com_prova["desafio_id"] = json!(d.id);
    let com_prova = com_prova.to_string();
    let chave = "z8-cofre-com-prova-0001";
    let r = pedir(p, "POST", COFRES, &mutar(TOK_BOB, chave), Some(&com_prova)).await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let id = r.json()["cofre"]["id"].as_str().unwrap().to_owned();
    assert_eq!(contar_cofres_com_nome(&amb, nome).await, 1);

    // Mesma chave e mesmo corpo: replay (a confirmação já usada não é pedida de novo).
    let r = pedir(p, "POST", COFRES, &mutar(TOK_BOB, chave), Some(&com_prova)).await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    assert_eq!(r.json()["cofre"]["id"], id.as_str());
    assert_eq!(contar_cofres_com_nome(&amb, nome).await, 1);

    // A confirmação é de uso único: outra chave com o mesmo desafio é recusada.
    let r = pedir(
        p,
        "POST",
        COFRES,
        &mutar(TOK_BOB, "z8-cofre-com-prova-0002"),
        Some(&com_prova),
    )
    .await;
    recusa_de_prova(&r);
    assert_eq!(contar_cofres_com_nome(&amb, nome).await, 1);

    // Confirmação de outra ação (ou de outro alvo) não vale.
    let errado = titular_bob(&amb, "conexoes.cofres.remover", &alvo).await;
    let mut outro = json!({ "nome": "z8-outro", "provedor": "local_hkdf", "escopo": "pessoal" });
    outro["desafio_id"] = json!(errado.id);
    let r = pedir(
        p,
        "POST",
        COFRES,
        &mutar(TOK_BOB, "z8-cofre-prova-errada-01"),
        Some(&outro.to_string()),
    )
    .await;
    recusa_de_prova(&r);
    assert_eq!(contar_cofres_com_nome(&amb, "z8-outro").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn testar_cofre_grava_estado_e_ultimo_teste() {
    let amb = subir().await;
    let cofre = semear_cofre_bob(&amb).await;
    let antes: Option<i64> =
        sqlx::query_scalar("SELECT ultimo_teste_em FROM cofres_externos WHERE id = ?1")
            .bind(&cofre.id)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    // `local_hkdf` nasce ativo e já testado na criação (`ultimo_teste_em = agora`, N4a).
    let antes = antes.expect("cofre local_hkdf nasce com ultimo_teste_em");

    let r = pedir(
        amb.porta,
        "POST",
        &format!("{COFRES}/{}/testar", cofre.id),
        &[bearer(TOK_BOB), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["resultado"], "ok");
    let testado_em = r.json()["testado_em"].as_i64().unwrap();

    let (estado, ultimo): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, ultimo_teste_em FROM cofres_externos WHERE id = ?1")
            .bind(&cofre.id)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(estado, "ativo");
    assert_eq!(ultimo, Some(testado_em));
    assert!(
        testado_em >= antes,
        "testado_em {testado_em} antes da criação {antes}"
    );

    // Outra pessoa não testa o cofre pessoal de Bob, e nada muda.
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{COFRES}/{}/testar", cofre.id),
        &[bearer(TOK_ADM), origem(), acao()],
        None,
    )
    .await;
    assert!(r.status == 403 || r.status == 404, "{}", texto(&r));
}

// ------------------------------------------------------------ idempotência (M14)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chave_com_segredo_nao_grava_sha256_do_corpo_na_idempotencia() {
    let amb = subir().await;
    let p = amb.porta;
    let cofre = semear_cofre_bob(&amb).await;
    let alvo = json!({
        "nome": "Z8_TESTE_KEY",
        "escopo": "pessoal",
        "cofre_id": cofre.id,
        "dono_ou_app_id": "bob",
    });
    let d = titular_bob(&amb, "conexoes.chaves.criar", &alvo).await;
    let corpo = json!({
        "nome": "Z8_TESTE_KEY",
        "escopo": "pessoal",
        "dono_ou_app_id": "bob",
        "cofre_id": cofre.id,
        "valor": SEGREDO,
        "desafio_id": d.id,
    })
    .to_string();
    let chave = "z8-chave-segredo-00001";
    let r = pedir(p, "POST", CHAVES, &mutar(TOK_BOB, chave), Some(&corpo)).await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    assert!(!texto(&r).contains(SEGREDO));

    let (resumo, resposta): (String, String) = sqlx::query_as(
        "SELECT corpo_sha256, resposta_json FROM idempotencia_http \
          WHERE pessoa = 'bob' AND metodo = 'POST' AND rota = ?1",
    )
    .bind(CHAVES)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(resumo.len(), 64);
    assert_ne!(resumo, servico::util::sha256_hex(corpo.as_bytes()));
    assert_ne!(resumo, servico::util::sha256_hex(SEGREDO.as_bytes()));
    assert!(!resposta.contains(SEGREDO));

    // O replay continua funcionando com o resumo HMAC; corpo diferente na mesma chave: 409.
    let r = pedir(p, "POST", CHAVES, &mutar(TOK_BOB, chave), Some(&corpo)).await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let outro = corpo.replace(SEGREDO, "sk-OUTRO-VALOR-z8-9876543210");
    let r = pedir(p, "POST", CHAVES, &mutar(TOK_BOB, chave), Some(&outro)).await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert!(!texto(&r).contains(SEGREDO));
}

// ------------------------------------------------------------ ditado (M6, N4)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn glossario_patch_edita_o_proprio_termo_e_alheio_da_404() {
    let amb = subir().await;
    let p = amb.porta;
    let r = pedir(
        p,
        "POST",
        GLOSSARIO,
        &mutar(TOK_BOB, "z8-termo-novo-000001"),
        Some(
            &json!({ "escopo": "pessoa", "termo_canonico": "CorpPane", "variacoes": ["corp pane"] })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let id = r.json()["termo"]["id"].as_str().unwrap().to_owned();
    let rota = format!("{GLOSSARIO}/{id}");
    let edicao =
        json!({ "termo_canonico": "CorpPane Nucleo", "variacoes": ["corp pane", "corpane"] })
            .to_string();

    // Outra pessoa (mesmo administradora): o mesmo 404 de termo inexistente.
    let r = pedir(
        p,
        "PATCH",
        &rota,
        &mutar(TOK_ADM, "z8-termo-alheio-00001"),
        Some(&edicao),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert_eq!(r.codigo(), "ditado.glossario_nao_encontrado");
    let r = pedir(
        p,
        "PATCH",
        &format!("{GLOSSARIO}/gls_inexistente"),
        &mutar(TOK_BOB, "z8-termo-inexist-0001"),
        Some(&edicao),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert_eq!(r.codigo(), "ditado.glossario_nao_encontrado");

    // O dono edita; o replay devolve a mesma resposta.
    let chave = "z8-termo-editar-00001";
    let r = pedir(p, "PATCH", &rota, &mutar(TOK_BOB, chave), Some(&edicao)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["termo"]["termo_canonico"], "CorpPane Nucleo");
    let r2 = pedir(p, "PATCH", &rota, &mutar(TOK_BOB, chave), Some(&edicao)).await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.json(), r.json());

    let r = pedir(
        p,
        "GET",
        &format!("{GLOSSARIO}?escopo=pessoa"),
        &ler(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let termos = r.json()["termos"].as_array().unwrap().clone();
    assert_eq!(termos.len(), 1);
    assert_eq!(termos[0]["termo_canonico"], "CorpPane Nucleo");

    // Corpo sem `variacoes`: 400 (o C5 grava o par inteiro).
    let r = pedir(
        p,
        "PATCH",
        &rota,
        &mutar(TOK_BOB, "z8-termo-incompleto-01"),
        Some(&json!({ "termo_canonico": "X" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_ditado_exige_nivel3_e_membro_da_403() {
    let amb = subir().await;
    let p = amb.porta;
    let antes = pedir(p, "GET", "/api/v1/config/ditado", &ler(TOK_ADM), None).await;
    assert_eq!(antes.status, 200, "{}", texto(&antes));
    let etag = antes.json()["etag"].clone();
    let corpo = json!({ "modo": "auto", "idioma_padrao": "pt-BR", "etag_base": etag }).to_string();
    // Membro: 403 antes do corpo.
    let r = pedir(
        p,
        "PUT",
        "/api/v1/config/ditado",
        &mutar(TOK_BOB, "z8-config-membro-0001"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    // Administrador sem `desafio_id`: a prova de Nível 3 é pedida, nada muda.
    let r = pedir(
        p,
        "PUT",
        "/api/v1/config/ditado",
        &mutar(TOK_ADM, "z8-config-sem-prova-01"),
        Some(&corpo),
    )
    .await;
    recusa_de_prova(&r);
    let depois = pedir(p, "GET", "/api/v1/config/ditado", &ler(TOK_ADM), None).await;
    assert_eq!(antes.json(), depois.json());
    // Chave externa nova num corpo completo: 501 antes da prova (sem gravar), sem eco do valor.
    // (Corpo sem `modo`/`idioma_padrao` dá 400 antes, também sem eco: ver abaixo.)
    let com_chave = json!({
        "modo": "auto",
        "idioma_padrao": "pt-BR",
        "nova_chave_externa": SEGREDO,
        "etag_base": etag,
    });
    let r = pedir(
        p,
        "PUT",
        "/api/v1/config/ditado",
        &mutar(TOK_ADM, "z8-config-chave-ext-01"),
        Some(&com_chave.to_string()),
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    assert!(!texto(&r).contains(SEGREDO));
    let depois = pedir(p, "GET", "/api/v1/config/ditado", &ler(TOK_ADM), None).await;
    assert_eq!(antes.json(), depois.json());
    // Incompleto com chave: 400 de texto fixo, sem eco do valor.
    let r = pedir(
        p,
        "PUT",
        "/api/v1/config/ditado",
        &mutar(TOK_ADM, "z8-config-chave-ext-02"),
        Some(&json!({ "nova_chave_externa": SEGREDO, "etag_base": etag }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    assert!(!texto(&r).contains(SEGREDO));
}

// ------------------------------------------------------------ upload `arquivo_area` (M17)

const UPLOADS: &str = "/api/v1/uploads";
const CT_FATIA: &str = "application/offset+octet-stream";

/// Pedido com corpo binário (o `pedir` comum fixa JSON), para as fatias do upload.
async fn pedir_bytes(porta: u16, caminho: &str, cab: &[(&str, String)], corpo: &[u8]) -> Resp {
    let mut req = format!(
        "PATCH {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Content-Length: {}\r\nContent-Type: {CT_FATIA}\r\n",
        corpo.len()
    );
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(corpo);
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(&bytes).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 20 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs: HashMap<String, Vec<String>> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    Resp {
        status,
        cab: cabs,
        corpo: buf.get(i + 4..).unwrap_or_default().to_vec(),
    }
}

fn sem_idem(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

async fn abrir_upload_area(amb: &Ambiente, caminho: &str, politica: &str, tamanho: u64) -> Resp {
    let corpo = json!({
        "destino": "arquivo_area",
        "tamanho_bytes": tamanho,
        "mime": "text/plain",
        "area_id": "trabalho",
        "caminho_rel": caminho,
        "politica_conflito": politica,
    })
    .to_string();
    pedir(amb.porta, "POST", UPLOADS, &sem_idem(TOK_BOB), Some(&corpo)).await
}

/// Abre a sessão e manda todos os bytes; devolve o `upload_id`.
async fn upload_completo(amb: &Ambiente, caminho: &str, politica: &str, dados: &[u8]) -> String {
    let r = abrir_upload_area(amb, caminho, politica, dados.len() as u64).await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let id = r.json()["upload_id"].as_str().unwrap().to_owned();
    let mut cab = sem_idem(TOK_BOB);
    cab.push(("Upload-Offset", "0".to_owned()));
    let r = pedir_bytes(amb.porta, &format!("{UPLOADS}/{id}"), &cab, dados).await;
    assert_eq!(r.status, 204, "{}", texto(&r));
    id
}

async fn concluir(amb: &Ambiente, id: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("{UPLOADS}/{id}/concluir"),
        &sem_idem(TOK_BOB),
        None,
    )
    .await
}

/// Marca de colocação que o C5 guarda em `uploads_sessoes.arquivo_local_id` (Z12b item 6).
async fn marca_colocacao(amb: &Ambiente, id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT arquivo_local_id FROM uploads_sessoes WHERE upload_id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.c5.pool_nucleo())
        .await
        .expect("ler marca de colocação")
}

/// Quantos `arquivo.alterado` de upload o outbox tem para `caminho` (o envelope leva o caminho).
async fn eventos_de_upload(amb: &Ambiente, caminho: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_outbox \
          WHERE nome = 'arquivo.alterado' \
            AND json_extract(envelope_json, '$.acao') = 'upload' \
            AND json_extract(envelope_json, '$.caminho') = ?1",
    )
    .bind(caminho)
    .fetch_one(amb.nucleo.c5.pool_nucleo())
    .await
    .expect("contar eventos de upload")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_area_recusa_caminho_fora_do_confinamento() {
    let amb = subir().await;
    let fora = tempfile::tempdir().unwrap();
    // Link simbólico no meio do caminho, apontando para fora da área.
    std::os::unix::fs::symlink(fora.path(), amb.raiz_trabalho.join("atalho")).unwrap();

    for caminho in [
        "../fora.txt",
        "docs/../../fora.txt",
        "/etc/z8-absoluto.txt",
        "docs/nul\u{0}.txt",
        "atalho/dentro-do-link.txt",
        "atalho/sub/dentro-do-link.txt",
    ] {
        let r = abrir_upload_area(&amb, caminho, "falhar", 4).await;
        assert!(
            matches!(r.status, 400 | 403 | 404),
            "{caminho:?} devia ser recusado: {} {}",
            r.status,
            texto(&r)
        );
    }
    assert_eq!(std::fs::read_dir(fora.path()).unwrap().count(), 0);

    // Pasta trocada por link depois da reserva: a conclusão reconfere e não escreve fora.
    std::fs::create_dir(amb.raiz_trabalho.join("troca")).unwrap();
    let id = upload_completo(&amb, "troca/x.txt", "falhar", b"z8-x").await;
    std::fs::remove_dir(amb.raiz_trabalho.join("troca")).unwrap();
    std::os::unix::fs::symlink(fora.path(), amb.raiz_trabalho.join("troca")).unwrap();
    let r = concluir(&amb, &id).await;
    assert_ne!(r.status, 200, "{}", texto(&r));
    assert_eq!(std::fs::read_dir(fora.path()).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_area_grava_e_repeticao_depois_de_conflito_segue_a_decisao() {
    let amb = subir().await;
    let pasta_up = amb.srv.cfg.pasta_dados.join("uploads-c5");

    // Caminho feliz: grava, responde e a repetição diz `ja_concluido`.
    let id = upload_completo(&amb, "docs/novo-z8.txt", "falhar", b"z8-novo").await;
    let r = concluir(&amb, &id).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["acao"], "gravado");
    assert_eq!(
        std::fs::read(amb.raiz_trabalho.join("docs/novo-z8.txt")).unwrap(),
        b"z8-novo"
    );
    assert!(!pasta_up.join(format!("{id}.parte")).exists());
    // Z13c: um evento, depois do arquivo na área; a colocação fica `Feita` no C5.
    assert_eq!(eventos_de_upload(&amb, "docs/novo-z8.txt").await, 1);
    assert_eq!(
        marca_colocacao(&amb, &id).await.as_deref(),
        Some("colocacao:feita")
    );
    let r = concluir(&amb, &id).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["acao"], "ja_concluido");
    assert_eq!(eventos_de_upload(&amb, "docs/novo-z8.txt").await, 1);

    // Conflito depois do CAS: a primeira colocação falha (pasta sem escrita), a sessão fica
    // `concluida` com a decisão `novo`; alguém cria o arquivo; a repetição com `falhar`
    // continua falhando (409), nunca vira "pulado", e não toca no arquivo de quem chegou antes.
    let pasta = amb.raiz_trabalho.join("travada");
    std::fs::create_dir(&pasta).unwrap();
    let id = upload_completo(&amb, "travada/a.txt", "falhar", b"z8-meu").await;
    std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = concluir(&amb, &id).await;
    std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_ne!(r.status, 200, "{}", texto(&r));
    // A decisão fica no C5 (não mais em `<id>.decisao`) e nenhum evento sai antes da colocação.
    assert_eq!(
        marca_colocacao(&amb, &id).await.as_deref(),
        Some("colocacao:gravar_novo")
    );
    assert!(!pasta_up.join(format!("{id}.decisao")).exists());
    assert_eq!(eventos_de_upload(&amb, "travada/a.txt").await, 0);
    std::fs::write(pasta.join("a.txt"), b"de-outra-pessoa").unwrap();
    let r = concluir(&amb, &id).await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(
        std::fs::read(pasta.join("a.txt")).unwrap(),
        b"de-outra-pessoa"
    );
    // Destino livre de novo: a mesma decisão termina o serviço.
    std::fs::remove_file(pasta.join("a.txt")).unwrap();
    let r = concluir(&amb, &id).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["acao"], "gravado");
    assert_eq!(std::fs::read(pasta.join("a.txt")).unwrap(), b"z8-meu");
    assert_eq!(eventos_de_upload(&amb, "travada/a.txt").await, 1);
    assert_eq!(
        marca_colocacao(&amb, &id).await.as_deref(),
        Some("colocacao:feita")
    );
}

/// Z13c: queda entre colocar e publicar. A ordem é colocar → apagar a parte → publicar; a
/// queda deixa `Pendente` sem parte, e a repetição só publica (fecha), uma vez.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_area_queda_entre_colocar_e_publicar_a_repeticao_fecha() {
    let amb = subir().await;
    let pasta_up = amb.srv.cfg.pasta_dados.join("uploads-c5");
    let pasta = amb.raiz_trabalho.join("queda");
    std::fs::create_dir(&pasta).unwrap();
    let id = upload_completo(&amb, "queda/q.txt", "falhar", b"z13c-q").await;

    // Primeira conclusão: CAS feito, colocação falha (pasta sem escrita), `Pendente`.
    std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = concluir(&amb, &id).await;
    std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_ne!(r.status, 200, "{}", texto(&r));
    assert_eq!(
        marca_colocacao(&amb, &id).await.as_deref(),
        Some("colocacao:gravar_novo")
    );

    // O estado de uma queda logo depois de colocar e apagar a parte, antes de publicar.
    std::fs::write(pasta.join("q.txt"), b"z13c-q").unwrap();
    std::fs::remove_file(pasta_up.join(format!("{id}.parte"))).unwrap();
    assert_eq!(eventos_de_upload(&amb, "queda/q.txt").await, 0);

    let r = concluir(&amb, &id).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["acao"], "ja_concluido");
    assert_eq!(eventos_de_upload(&amb, "queda/q.txt").await, 1);
    assert_eq!(
        marca_colocacao(&amb, &id).await.as_deref(),
        Some("colocacao:feita")
    );
    // Mais uma repetição: nada de evento novo.
    let r = concluir(&amb, &id).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(eventos_de_upload(&amb, "queda/q.txt").await, 1);
}

/// Z13c: `Feita` com a parte ainda no disco (falhou ao apagar depois de publicar): a repetição
/// só apaga a parte e responde `ja_concluido`, sem colocar de novo nem publicar outra vez.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_area_feita_com_parte_sobrando_so_apaga_a_parte() {
    let amb = subir().await;
    let pasta_up = amb.srv.cfg.pasta_dados.join("uploads-c5");
    let id = upload_completo(&amb, "docs/sobra.txt", "falhar", b"z13c-s").await;
    let r = concluir(&amb, &id).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["acao"], "gravado");

    let parte = pasta_up.join(format!("{id}.parte"));
    std::fs::write(&parte, b"z13c-s").unwrap();
    std::fs::set_permissions(&parte, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(amb.raiz_trabalho.join("docs/sobra.txt"), b"editado-depois").unwrap();

    let r = concluir(&amb, &id).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["acao"], "ja_concluido");
    assert!(!parte.exists());
    assert_eq!(
        std::fs::read(amb.raiz_trabalho.join("docs/sobra.txt")).unwrap(),
        b"editado-depois"
    );
    assert_eq!(eventos_de_upload(&amb, "docs/sobra.txt").await, 1);
}

// ------------------------------------------------------------ sincronização (N4)

async fn n3_adm(amb: &Ambiente, acao: &str, alvo: &Value) -> DesafioConfirmacaoDom {
    confirmar(
        amb,
        TipoDesafioConfirmacao::AdminNivel3,
        "adm",
        PapelContaS4::Administrador,
        acao,
        alvo,
    )
    .await
}

async fn papel_adm_na_area(amb: &Ambiente, papel: &str) {
    let n = sqlx::query(
        "UPDATE areas_membros SET papel_area = ?1 WHERE area_id = 'trabalho' AND pessoa = 'adm'",
    )
    .bind(papel)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(n, 1);
}

async fn sync_no_banco(amb: &Ambiente) -> Option<(i64, i64)> {
    sqlx::query_as("SELECT habilitado, pausado FROM versoes_sync_config WHERE area_id = 'trabalho'")
        .fetch_optional(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_e_pausar_com_nivel3_e_papel_de_administrador_na_area() {
    let amb = subir().await;
    let p = amb.porta;
    let rota = "/api/v1/areas/trabalho/versoes/sincronizacao";
    let cfg = json!({
        "habilitado": true,
        "remoto_url": "https://github.com/exemplo/repo.git",
        "ramo": "main",
        "intervalo_min": 15,
        "cofre_ref": "cofre://GITHUB_TOKEN",
    });
    let mut alvo = cfg.clone();
    alvo["area"] = json!("trabalho");
    let d = n3_adm(&amb, "versoes.sincronizacao.salvar", &alvo).await;
    let mut com_prova = cfg.clone();
    com_prova["desafio_id"] = json!(d.id);
    let com_prova = com_prova.to_string();

    // Admin de conta com papel `operador` na área (o seed): 403 antes da prova, nada gravado e
    // a confirmação não é gasta.
    let r = pedir(
        p,
        "PUT",
        rota,
        &mutar(TOK_ADM, "z8-sync-operador-0001"),
        Some(&com_prova),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "area.requer_administrador");
    papel_adm_na_area(&amb, "somente_leitura").await;
    let r = pedir(
        p,
        "PUT",
        rota,
        &mutar(TOK_ADM, "z8-sync-leitura-00001"),
        Some(&com_prova),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(sync_no_banco(&amb).await, None);

    // Administrador da área: a mesma confirmação vale.
    papel_adm_na_area(&amb, "administrador").await;
    let r = pedir(
        p,
        "PUT",
        rota,
        &mutar(TOK_ADM, "z8-sync-admin-000001"),
        Some(&com_prova),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(sync_no_banco(&amb).await, Some((1, 0)));
    assert!(!texto(&r).contains("GITHUB_TOKEN"));

    // Pausar: sem prova 403; com Nível 3 do alvo `{pausado, area}`, 200 e gravado.
    let pausar = format!("{rota}/pausar");
    let corpo = json!({ "pausado": true });
    let r = pedir(
        p,
        "POST",
        &pausar,
        &mutar(TOK_ADM, "z8-pausar-sem-prova-1"),
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    let d = n3_adm(
        &amb,
        "versoes.sincronizacao.pausar",
        &json!({ "pausado": true, "area": "trabalho" }),
    )
    .await;
    let r = pedir(
        p,
        "POST",
        &pausar,
        &mutar(TOK_ADM, "z8-pausar-com-prova-1"),
        Some(&json!({ "pausado": true, "desafio_id": d.id }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(sync_no_banco(&amb).await, Some((1, 1)));

    // De volta a operador: pausar é recusado mesmo com prova nova.
    papel_adm_na_area(&amb, "operador").await;
    let d = n3_adm(
        &amb,
        "versoes.sincronizacao.pausar",
        &json!({ "pausado": false, "area": "trabalho" }),
    )
    .await;
    let r = pedir(
        p,
        "POST",
        &pausar,
        &mutar(TOK_ADM, "z8-pausar-operador-01"),
        Some(&json!({ "pausado": false, "desafio_id": d.id }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "area.requer_administrador");
    assert_eq!(sync_no_banco(&amb).await, Some((1, 1)));
}
