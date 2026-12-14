//! M1-WIRE-1b-b2: primeira entrada restrita de aparelho (`CADERNO-9`, `CM-7.1`, `CM-9.6`).
//!
//! **Teto por conta na etapa da senha (`CM-7.1`).** A rota de primeira entrada fica fora do proxy
//! de acesso e confere a senha de qualquer conta (desafio idêntico), então tem um teto próprio,
//! separado do login web: **10 falhas por conta em 24 h**. Estourado, só a primeira entrada daquela
//! conta recebe `429`; o dono segue entrando pela web e pareando por QR.
//! - Conta que existe (`auth_contas`): `auth_tentativas_conta` com `rota_grupo =
//!   'primeira_entrada_24h'` (já previsto no CHECK da `049`; nenhuma migração nova). Fica no
//!   `nucleo.db`, fora de qualquer LRU: enxurrada de nomes inventados não zera o teto de conta real.
//!   A janela é a da tabela (janela fixa de 24 h que recomeça vencida, como o `pareamento_15m`).
//! - Nome que não é conta: [`crate::sessao_web::TetoNomesInexistentes`], tabela fixa de
//!   contadores em memória indexada por HMAC do nome com chave do processo, SEM despejo e com a
//!   mesma janela fixa de 24 h: inundar nomes não solta um nome estourado (sem oráculo de
//!   existência). Reinício zera só esta tabela (declarado no `PROVENANCE.md`).
//! - Os dois caminhos devolvem a mesma resposta e custam parecido: o banco é lido nos dois, e a
//!   falha de nome inexistente faz uma escrita vazia na mesma tabela.
//!
//! **Rotas (`CM-9.6`), públicas (o app ainda não tem credencial):**
//! - `POST /api/v1/aparelhos/primeira-entrada` `{pessoa, senha}`: teto por IP, teto por conta,
//!   reserva única no contador do login web (`sessao_web::Limitador::reservar_unica`) e Argon2id na
//!   fila própria (conta inexistente ou inativa contra o resumo de enfeite). Qualquer falha é o mesmo
//!   `401 auth.credenciais_invalidas`; senha certa devolve o MESMO desafio para qualquer conta
//!   (`{ok, desafio_id, expira_em}`, sem dizer se há TOTP, aparelho ou Passkey), gravado no C3 como
//!   `pre_2fa_primeira_entrada` (300 s, preso à origem e à chave de IP).
//! - `POST /api/v1/aparelhos/dois-passos` `{desafio_id, codigo_totp, chave_publica,
//!   algoritmo_chave, nome, plataforma, prova_posse}`: a prova de posse da chave é conferida antes
//!   de tudo (não depende da conta); depois teto por IP, desafio, teto da conta, reserva única do
//!   par `(pessoa do desafio, IP)`, TOTP e consumo do desafio no C3 (a 5ª falha queima). Toda falha
//!   até aqui é o mesmo `401`. Só com senha e TOTP certos sai o `403
//!   auth.primeira_entrada_inelegivel` (conta com aparelho ativo ou Passkey); elegível, o aparelho
//!   nasce com escopo `leitura` (`clientes-nativos::primeira_entrada`), o aviso de segurança vai ao
//!   sino e a resposta leva os tokens (`no-store`).
//! - Nenhuma das duas usa `com_idempotencia`: a resposta leva segredo (desafio, tokens) que não pode
//!   ficar guardado para replay; o desafio é de uso único no C3.

// `ErroApi` passa de 128 bytes (mesmo padrão do Caderno 1, B-1).
#![allow(clippy::result_large_err)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use nucleo_clientes_nativos::primeira_entrada::{
    PedidoRegistroPrimeiraEntrada, conferir_aparelho_primeira_entrada,
    registrar_aparelho_primeira_entrada,
};
use nucleo_clientes_nativos::{AlgoritmoChaveAparelho, PlataformaCliente, b64url_decodificar};
use nucleo_equipe::c3::autenticacao_2fa::{
    MetodoPre2fa, TipoDesafioPre2fa, erro_credenciais_invalidas,
};
use nucleo_equipe::c3::repositorio::NovoDesafioPre2faDb;
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;

use crate::Srv;
use crate::api::ErroApi;
use crate::banco::CONTAS;
use crate::i2_comum::erro_c3;
use crate::m1_aparelhos::{
    avisar_seguranca_no_sino, contar_ip, corpo, erro, json_sem_cache, texto_segredo,
};
use crate::seguranca::{IpCliente, chave_ip, muitos_em};
use crate::sessao_web::{
    Conta, FALHAS_PRIMEIRA_ENTRADA_CONTA, JANELA_PRIMEIRA_ENTRADA_CONTA_S, Verificacao, enfeite,
    senha_no_tamanho,
};
use crate::util;

/// Pedidos públicos de `primeira-entrada` e `dois-passos` por chave de IP e minuto.
pub const TETO_PRIMEIRA_ENTRADA_IP_MIN: usize = 10;

/// `origem_http` do desafio quando o pedido não traz `Origin` (app nativo): o C3 exige origem
/// não vazia, e o `dois-passos` confere a mesma.
const ORIGEM_APP_NATIVO: &str = "app-nativo";

/// Mensagem única dos `429` destas rotas (o teto por conta responde igual para conta que existe
/// e para nome inventado).
const MSG_TETO: &str = "Tentativas de entrada demais; espere antes de tentar de novo.";

/// Chave de contagem da pessoa informada: nunca carrega texto arbitrário do pedido (como em
/// `sessao_web::entrar`).
pub(crate) fn chave_pessoa(pessoa: &str) -> String {
    if util::pessoa_valida(pessoa) {
        pessoa.to_owned()
    } else {
        format!("#{}", &util::sha256_hex(pessoa.as_bytes())[..16])
    }
}

/// A pessoa informada é conta em `auth_contas` (qualquer estado)? Só nome válido é procurado.
pub(crate) async fn conta_existe(srv: &Srv, pessoa: &str) -> Result<bool, ErroApi> {
    if !util::pessoa_valida(pessoa) {
        return Ok(false);
    }
    let v: Option<i64> = sqlx::query_scalar("SELECT 1 FROM auth_contas WHERE pessoa = ?1 LIMIT 1")
        .bind(pessoa)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    Ok(v.is_some())
}

/// `Some(segundos)` quando a conta (ou o nome inexistente) já está no teto da primeira entrada.
/// Decidido antes de qualquer fator (`CM-7.1`).
pub(crate) async fn bloqueio_conta(
    srv: &Srv,
    chave: &str,
    existe: bool,
    agora_s: i64,
) -> Result<Option<i64>, ErroApi> {
    // Lido nos dois casos (mesmo custo): para nome inexistente não há linha.
    let linha: Option<(i64, i64)> = sqlx::query_as(
        "SELECT falhas, janela_inicio_em FROM auth_tentativas_conta \
          WHERE pessoa = ?1 AND rota_grupo = 'primeira_entrada_24h' LIMIT 1",
    )
    .bind(chave)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    if !existe {
        return Ok(srv.web.nomes_primeira_entrada.bloqueio(chave, agora_s));
    }
    Ok(linha.and_then(|(falhas, inicio)| {
        let fim = inicio.saturating_add(JANELA_PRIMEIRA_ENTRADA_CONTA_S);
        (fim > agora_s && falhas >= FALHAS_PRIMEIRA_ENTRADA_CONTA as i64)
            .then(|| (fim - agora_s).max(1))
    }))
}

/// Soma uma falha no teto da primeira entrada (senha errada na `primeira-entrada`, TOTP errado
/// no `dois-passos`). Conta que existe: `auth_tentativas_conta`; nome inexistente: memória,
/// mais uma escrita vazia na tabela (custo parecido).
pub(crate) async fn contar_falha_conta(
    srv: &Srv,
    chave: &str,
    existe: bool,
    agora_s: i64,
) -> Result<(), ErroApi> {
    let pool = srv.banco.pool_nucleo();
    if !existe {
        srv.web.nomes_primeira_entrada.falhou(chave, agora_s);
        sqlx::query(
            "UPDATE auth_tentativas_conta SET atualizado_em = atualizado_em \
              WHERE pessoa = ?1 AND rota_grupo = 'primeira_entrada_24h'",
        )
        .bind(chave)
        .execute(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO auth_tentativas_conta \
             (pessoa, rota_grupo, janela_inicio_em, falhas, bloqueado_ate, atualizado_em) \
         VALUES (?1, 'primeira_entrada_24h', ?2, 1, NULL, ?2) \
         ON CONFLICT(pessoa, rota_grupo) DO UPDATE SET \
             falhas = CASE WHEN auth_tentativas_conta.janela_inicio_em + ?3 <= ?2 \
                           THEN 1 ELSE auth_tentativas_conta.falhas + 1 END, \
             bloqueado_ate = CASE WHEN auth_tentativas_conta.janela_inicio_em + ?3 <= ?2 \
                           THEN NULL \
                           WHEN auth_tentativas_conta.falhas + 1 >= ?4 \
                           THEN auth_tentativas_conta.janela_inicio_em + ?3 \
                           ELSE auth_tentativas_conta.bloqueado_ate END, \
             janela_inicio_em = CASE WHEN auth_tentativas_conta.janela_inicio_em + ?3 <= ?2 \
                           THEN ?2 ELSE auth_tentativas_conta.janela_inicio_em END, \
             atualizado_em = ?2",
    )
    .bind(chave)
    .bind(agora_s)
    .bind(JANELA_PRIMEIRA_ENTRADA_CONTA_S)
    .bind(FALHAS_PRIMEIRA_ENTRADA_CONTA as i64)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    Ok(())
}

// ------------------------------------------------------------------ rotas (`CM-9.6`)

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/aparelhos/primeira-entrada", post(primeira_entrada))
        .route("/api/v1/aparelhos/dois-passos", post(dois_passos))
}

/// O `401` único de toda falha antes dos dois fatores (mesmo status, corpo e cabeçalhos).
fn credenciais_invalidas() -> ErroApi {
    erro_c3(erro_credenciais_invalidas())
}

fn indisponivel() -> ErroApi {
    ErroApi::novo(
        503,
        "servidor.indisponivel",
        "Domínio do núcleo indisponível.",
        true,
    )
}

fn origem_do_pedido(c: &HeaderMap) -> String {
    c.get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .map(|o| o.chars().take(200).collect())
        .unwrap_or_else(|| ORIGEM_APP_NATIVO.to_owned())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPrimeiraEntrada {
    pessoa: String,
    senha: String,
}

/// `POST /api/v1/aparelhos/primeira-entrada` (`CM-9.6`, `CM-7.1`).
async fn primeira_entrada(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    match primeira_entrada_interno(&srv, ip, &c, &b).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn primeira_entrada_interno(
    srv: &Srv,
    ip: IpAddr,
    c: &HeaderMap,
    b: &Bytes,
) -> Result<Response, ErroApi> {
    contar_ip(srv, ip, "m1.primeira_entrada", TETO_PRIMEIRA_ENTRADA_IP_MIN)?;
    let d: CorpoPrimeiraEntrada = corpo(b)?;
    if d.pessoa.is_empty() || d.pessoa.len() > 128 || !senha_no_tamanho(&d.senha) {
        return Err(ErroApi::invalido(
            "Pessoa ou senha fora do tamanho aceito (senha de 12 a 128 caracteres).",
        ));
    }
    let nucleo = srv.nucleo().ok_or_else(indisponivel)?;
    let agora = util::agora_unix();
    let chave = chave_pessoa(&d.pessoa);
    let existe = conta_existe(srv, &d.pessoa).await?;
    // CM-7.1: o `429` é decidido antes de qualquer fator, igual para conta que existe ou não.
    if let Some(espera) = bloqueio_conta(srv, &chave, existe, agora).await? {
        srv.banco.auditar(json!({"tipo": "aparelhos.primeira_entrada_bloqueio", "pessoa": chave, "ip": ip.to_string()}));
        return Err(muitos_em(MSG_TETO, espera.max(1) as u64));
    }
    let reserva = srv
        .web
        .limitador
        .reservar_unica(&chave, ip)
        .map_err(|e| muitos_em(MSG_TETO, e.as_secs().max(1)))?;
    let conta: Option<Conta> = if util::pessoa_valida(&d.pessoa) {
        match srv.banco.ler(CONTAS, &d.pessoa) {
            Ok(x) => x,
            Err(e) => {
                reserva.liberar();
                return Err(ErroApi::interno(&e));
            }
        }
    } else {
        None
    };
    let conta_ativa = conta.filter(|x| x.estado == "ativa" && !x.senha_hash.is_empty());
    let resumo = conta_ativa
        .as_ref()
        .map(|x| x.senha_hash.clone())
        .unwrap_or_else(|| enfeite().to_owned());
    // Mesma derivação para conta inexistente ou inativa (resumo de enfeite), na fila própria.
    let confere = match srv.web.verificar_primeira_entrada(resumo, d.senha).await {
        Err(e) => {
            reserva.liberar();
            return Err(ErroApi::interno(&e));
        }
        Ok(Verificacao::Saturado) => {
            reserva.liberar();
            return Err(muitos_em(MSG_TETO, 1));
        }
        Ok(v) => v == Verificacao::Confere,
    };
    let Some(conta) = conta_ativa.filter(|_| confere) else {
        // A reserva fica como falha no par e no IP; soma também no teto da conta.
        drop(reserva);
        contar_falha_conta(srv, &chave, existe, agora).await?;
        srv.banco.auditar(json!({"tipo": "aparelhos.primeira_entrada_falha", "pessoa": chave, "ip": ip.to_string()}));
        return Err(credenciais_invalidas());
    };
    // Senha certa desfaz só esta reserva: o TOTP do `dois-passos` gasta o mesmo orçamento.
    reserva.liberar();
    let origem = origem_do_pedido(c);
    // Um desafio aberto por conta: abrir outro fecha o anterior.
    sqlx::query(
        "UPDATE auth_desafios SET estado = 'expirado' \
          WHERE pessoa = ?1 AND tipo = 'pre_2fa_primeira_entrada' AND estado = 'aberto'",
    )
    .bind(&conta.pessoa)
    .execute(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("fechar desafio anterior: {e}")))?;
    let id = util::b64(&util::aleatorio::<32>().map_err(|e| ErroApi::interno(&e))?);
    let desafio = nucleo
        .c3
        .criar_desafio_pre_2fa_db(&NovoDesafioPre2faDb {
            id_opaco: id,
            tipo: TipoDesafioPre2fa::Pre2faPrimeiraEntrada,
            pessoa: Some(conta.pessoa.clone()),
            origem_http: origem,
            ip_prefixo: chave_ip(ip),
            metodos: vec![MetodoPre2fa::Totp],
            agora_s: agora,
        })
        .await
        .map_err(erro_c3)?;
    srv.banco.auditar(json!({"tipo": "aparelhos.primeira_entrada_desafio", "pessoa": conta.pessoa, "ip": ip.to_string()}));
    // Desafio idêntico para qualquer conta com senha certa (CM-9.6): nada de métodos nem estado.
    Ok(json_sem_cache(
        StatusCode::OK,
        json!({"ok": true, "desafio_id": desafio.id, "expira_em": desafio.expira_em}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDoisPassos {
    desafio_id: String,
    codigo_totp: String,
    chave_publica: String,
    algoritmo_chave: String,
    nome: String,
    plataforma: String,
    prova_posse: String,
}

/// `POST /api/v1/aparelhos/dois-passos` (`CM-9.6`, `CM-7.1`, `CM-7.2`).
async fn dois_passos(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    match dois_passos_interno(&srv, ip, &c, &b).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn dois_passos_interno(
    srv: &Srv,
    ip: IpAddr,
    c: &HeaderMap,
    b: &Bytes,
) -> Result<Response, ErroApi> {
    contar_ip(srv, ip, "m1.dois_passos", TETO_PRIMEIRA_ENTRADA_IP_MIN)?;
    let d: CorpoDoisPassos = corpo(b)?;
    let id_ok = (32..=128).contains(&d.desafio_id.len())
        && d.desafio_id.bytes().all(|x| x.is_ascii_graphic());
    let totp_ok = d.codigo_totp.len() == 6 && d.codigo_totp.bytes().all(|x| x.is_ascii_digit());
    let (Some(algoritmo), Some(plataforma), Some(prova), true, true) = (
        AlgoritmoChaveAparelho::parse(&d.algoritmo_chave),
        PlataformaCliente::parse(&d.plataforma),
        b64url_decodificar(&d.prova_posse),
        id_ok,
        totp_ok,
    ) else {
        return Err(ErroApi::invalido(
            "Campos inválidos: desafio_id, codigo_totp (6 dígitos), algoritmo_chave, plataforma ou prova_posse (Base64URL).",
        ));
    };
    let est = &srv.clientes_nativos;
    let mut pedido = PedidoRegistroPrimeiraEntrada {
        pessoa: String::new(),
        desafio_id: d.desafio_id.clone(),
        chave_publica_b64url: d.chave_publica,
        algoritmo,
        plataforma,
        nome_aparelho: d.nome,
        prova_posse_assinatura: prova,
        ultimo_ip: chave_ip(ip),
        agora_s: util::agora_unix(),
    };
    // A prova de posse não depende da conta (só do corpo): conferida antes de qualquer fator, para
    // chave inválida não gastar TOTP nem desafio. O erro dela não é oráculo.
    conferir_aparelho_primeira_entrada(&est.verificador, &pedido).map_err(erro)?;
    let nucleo = srv.nucleo().ok_or_else(indisponivel)?;
    let agora = pedido.agora_s;
    // Sem pessoa conhecida ainda: só o teto por IP do contador único.
    if let Some(espera) = srv.web.limitador.bloqueio_ip(ip) {
        return Err(muitos_em(MSG_TETO, espera.as_secs().max(1)));
    }
    let ip_chave = chave_ip(ip);
    let origem = origem_do_pedido(c);
    let linha = sqlx::query(
        "SELECT pessoa, origem_http, ip_prefixo FROM auth_desafios \
          WHERE id = ?1 AND tipo = 'pre_2fa_primeira_entrada' AND estado = 'aberto' \
            AND expira_em > ?2 LIMIT 1",
    )
    .bind(&d.desafio_id)
    .bind(agora)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler desafio da primeira entrada: {e}")))?;
    let Some(linha) = linha else {
        srv.web.limitador.falhou_ip(ip);
        return Err(credenciais_invalidas());
    };
    let pessoa: Option<String> = linha
        .try_get("pessoa")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let d_origem: String = linha
        .try_get("origem_http")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let d_ip: String = linha
        .try_get("ip_prefixo")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let Some(pessoa) = pessoa else {
        srv.web.limitador.falhou_ip(ip);
        return Err(credenciais_invalidas());
    };
    // CM-7.2: a conta alvo tem teto próprio (o mesmo da etapa da senha).
    if let Some(espera) = bloqueio_conta(srv, &pessoa, true, agora).await? {
        return Err(muitos_em(MSG_TETO, espera.max(1) as u64));
    }
    // CM-7.1: a pessoa da contagem é a do desafio; reserva antes de verificar, uma por par.
    let reserva = srv
        .web
        .limitador
        .reservar_unica(&pessoa, ip)
        .map_err(|e| muitos_em(MSG_TETO, e.as_secs().max(1)))?;
    if d_origem != origem || d_ip != ip_chave {
        // Vínculo diferente: a reserva fica como falha; nem TOTP nem desafio são tocados.
        drop(reserva);
        srv.banco.auditar(json!({"tipo": "aparelhos.dois_passos_falha", "pessoa": pessoa, "ip": ip.to_string(), "etapa": "vinculo"}));
        return Err(credenciais_invalidas());
    }
    let totp_valido = match nucleo
        .c3
        .verificar_e_consumir_totp(&nucleo.cofre, &pessoa, &d.codigo_totp, agora)
        .await
    {
        Ok(_) => true,
        Err(e) if e.status >= 500 => {
            reserva.liberar();
            return Err(erro_c3(e));
        }
        // Conta sem TOTP ativo, código errado, vencido ou repetido: mesmo caminho.
        Err(_) => false,
    };
    // Consumo único do desafio no C3; com fator errado ele soma a tentativa e queima na 5ª.
    if let Err(e) = nucleo
        .c3
        .verificar_e_consumir_desafio_pre_2fa_db(
            &d.desafio_id,
            Some(&pessoa),
            &origem,
            &ip_chave,
            totp_valido,
            agora,
        )
        .await
    {
        if e.status >= 500 {
            reserva.liberar();
            return Err(erro_c3(e));
        }
        drop(reserva);
        contar_falha_conta(srv, &pessoa, true, agora).await?;
        srv.banco.auditar(json!({"tipo": "aparelhos.dois_passos_falha", "pessoa": pessoa, "ip": ip.to_string(), "etapa": "totp"}));
        return Err(credenciais_invalidas());
    }
    if !totp_valido {
        // Inalcançável: com fator inválido o C3 sempre recusa acima. Falha fechada.
        return Err(credenciais_invalidas());
    }
    // Senha (no passo anterior) e TOTP certos: devolve a vaga. Só daqui em diante sai o `403`.
    reserva.devolver();
    pedido.pessoa = pessoa.clone();
    let ap = match registrar_aparelho_primeira_entrada(
        srv.banco.pool_nucleo(),
        &est.verificador,
        &pedido,
    )
    .await
    {
        Ok(ap) => ap,
        Err(e) => {
            srv.banco.auditar(json!({"tipo": "aparelhos.primeira_entrada_recusada", "pessoa": pessoa, "ip": ip.to_string(), "codigo": e.codigo}));
            return Err(erro(e));
        }
    };
    srv.banco.auditar(json!({"tipo": "aparelhos.primeira_entrada_aparelho", "pessoa": pessoa, "aparelho_id": ap.aparelho_id, "escopo": "leitura", "plataforma": plataforma.como_str(), "ip": ip.to_string()}));
    // CM-9.6: aviso de segurança no sino, na hora (C6 + outbox + dreno).
    avisar_seguranca_no_sino(
        srv,
        &pessoa,
        &ap.aparelho_id,
        &format!("aparelho.primeira_entrada:{}", ap.aparelho_id),
        "Aparelho novo entrou na sua conta",
        "Um aparelho novo entrou com senha e código de dois passos, só com leitura. Se não foi você, revogue o aparelho e troque a senha.",
    )
    .await;
    let t = &ap.tokens;
    Ok(json_sem_cache(
        StatusCode::OK,
        json!({
            "token_type": "DPoP",
            "aparelho_id": ap.aparelho_id,
            "escopo": ap.escopo.como_str(),
            "familia_id": t.familia_id,
            "access_token": texto_segredo(&t.access_token)?,
            "access_expira_em": t.access_expira_em,
            "refresh_token": texto_segredo(&t.refresh_token)?,
            "refresh_expira_em": t.refresh_expira_em,
            "refresh_teto_absoluto_em": t.refresh_teto_absoluto_em,
            "avisos_token": texto_segredo(&t.avisos_token)?,
            "avisos_expira_em": t.avisos_expira_em,
        }),
    ))
}
