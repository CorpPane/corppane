//! Encaminhamento de comandos ao nó (S-29 a S-31).
//!
//! - Todo comando que muda estado leva uma `chave` de idempotência,
//!   gravada antes do envio. Com `Idempotency-Key` do cliente, a chave sai
//!   de forma determinística de `(pessoa, rota, chave_do_cliente)`.
//! - Nó desconectado na hora da chamada: `503 no_desconectado`, sem fila
//!   no servidor (S-30).
//! - Caiu a conexão depois do envio e antes da `resposta`: quando o nó
//!   volta dentro do prazo, o mesmo comando vai de novo com a **mesma
//!   chave** (S-31). Prazo estourado depois de `recebido`: `202`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::api::ErroApi;
use crate::banco::IDEM;
use crate::{Pendente, Saida, Srv, travar, util};

/// Tamanho de `idempotencia_http.idempotency_key` aceito pelo `CHECK` da 049
/// (`length BETWEEN 16 AND 128`). Chave do cliente fora disso é normalizada por
/// [`chave_idem_normalizada`] antes de consultar ou gravar, nunca recusada.
pub const CHAVE_HTTP_TAMANHO: std::ops::RangeInclusive<usize> = 16..=128;

/// Valida a chave do cabeçalho `Idempotency-Key` (CM-31): ASCII visível, de 1 a 256 bytes.
#[allow(clippy::result_large_err)]
pub fn validar_chave_http(c: &str) -> Result<&str, ErroApi> {
    if c.is_empty() || c.len() > 256 || !c.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Idempotency-Key inválida.",
            false,
        ));
    }
    Ok(c)
}

/// Chave que vai para `idempotencia_http`: a do cliente intacta se já cabe em
/// [`CHAVE_HTTP_TAMANHO`]; senão `k256:<48 hex do SHA-256 da chave>` (53 bytes), o mesmo formato
/// de `arquivos::chave_idem_c5` (C5), para os dois caminhos acharem a mesma linha. Determinística:
/// a repetição com a mesma chave curta ou longa acha a resposta guardada.
pub(crate) fn chave_idem_normalizada(chave: &str) -> String {
    if CHAVE_HTTP_TAMANHO.contains(&chave.len()) {
        chave.to_owned()
    } else {
        let h = util::sha256_hex(chave.as_bytes());
        format!("k256:{}", &h[..48])
    }
}

/// CM-31 F-4: consulta `idempotencia_http` para uma rota HTTP mutante.
/// - `Ok(None)`: ainda não concluída (seguir execução);
/// - `Ok(Some((status, corpo_json)))`: resposta já concluída, devolver sem reexecutar;
/// - `Err(409 contrato.conflito_idempotencia)`: mesma chave com corpo divergente.
#[allow(clippy::result_large_err)]
pub fn verificar_idempotencia_http(
    srv: &Srv,
    pessoa: &str,
    metodo: &str,
    rota: &str,
    chave_cli: &str,
    corpo_sha256: &str,
) -> Result<Option<(u16, String)>, ErroApi> {
    let chave_cli = chave_idem_normalizada(validar_chave_http(chave_cli)?);
    let Some(reg) = srv
        .banco
        .ler_idempotencia_http(pessoa, metodo, rota, &chave_cli)
        .map_err(|e| ErroApi::interno(&e))?
    else {
        return Ok(None);
    };
    if !(200..300).contains(&reg.status_http) || reg.resposta_json.trim().is_empty() {
        return Ok(None);
    }
    if !reg.corpo_sha256.is_empty() && reg.corpo_sha256 != corpo_sha256 {
        return Err(ErroApi::novo(
            409,
            "contrato.conflito_idempotencia",
            "Esta chave de idempotência já foi usada com outro conteúdo.",
            false,
        ));
    }
    Ok(Some((reg.status_http, reg.resposta_json)))
}

/// CM-31 F-4: grava resposta HTTP concluída (`2xx`) em `idempotencia_http`.
#[allow(clippy::too_many_arguments)]
pub fn salvar_idempotencia_http(
    srv: &Srv,
    pessoa: &str,
    metodo: &str,
    rota: &str,
    chave_cli: &str,
    corpo_sha256: &str,
    status_http: u16,
    resposta_json: &str,
) {
    if !(200..300).contains(&status_http) {
        return;
    }
    let chave_cli = chave_idem_normalizada(chave_cli);
    if let Err(e) = srv.banco.gravar_idempotencia_http(
        pessoa,
        metodo,
        rota,
        &chave_cli,
        corpo_sha256,
        status_http,
        resposta_json,
    ) {
        util::registrar(&format!("aviso: gravar idempotencia_http: {e}"));
    }
}

pub enum Resultado {
    Resposta(Value),
    EmAndamento { chave: Option<String> },
}

fn muda_estado(nome: &str) -> bool {
    motor_contrato::contrato::comando(nome).is_some_and(|c| c.muda_estado)
}

/// S-29: a chave do pedido lógico, gravada antes de mandar.
pub fn chave(
    srv: &Srv,
    pessoa: &str,
    rota: &str,
    do_cliente: Option<&str>,
    no: &str,
    nome: &str,
) -> Result<String, ErroApi> {
    let chave = match do_cliente {
        Some(c) => {
            if c.is_empty() || c.len() > 256 || !c.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(ErroApi::novo(
                    400,
                    "contrato.campo_invalido",
                    "Idempotency-Key inválida.",
                    false,
                ));
            }
            let h = util::sha256_hex(format!("{pessoa}\0{rota}\0{c}").as_bytes());
            format!("cli:{}", &h[..48])
        }
        None => {
            let b = util::aleatorio::<24>().map_err(|e| ErroApi::interno(&e))?;
            format!(
                "srv:{}",
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            )
        }
    };
    let registro = json!({"pessoa": pessoa, "rota": rota, "no": no, "nome": nome, "criada_em": util::agora(), "criada_unix": util::agora_unix()});
    if srv
        .banco
        .ler::<Value>(IDEM, &chave)
        .map_err(|e| ErroApi::interno(&e))?
        .is_none()
    {
        srv.banco
            .gravar(IDEM, &chave, &registro)
            .map_err(|e| ErroApi::interno(&e))?;
    }
    Ok(chave)
}

pub fn desconectado() -> ErroApi {
    ErroApi::novo(
        503,
        "no_desconectado",
        "O nó não está conectado agora.",
        true,
    )
}

/// Manda o comando e espera a resposta, com reenvio pela mesma chave.
pub async fn encaminhar(
    srv: &Arc<Srv>,
    no: &str,
    nome: &str,
    dados: Value,
    chave: Option<String>,
    prazo: Duration,
) -> Result<Resultado, ErroApi> {
    encaminhar_com_abertura(srv, no, nome, dados, chave, prazo, None).await
}

/// Igual a `encaminhar`, associando `cmd_id` somente à `AberturaEmVoo` cujo `id`
/// coincide com `abertura_id` (evita contaminar `cmd_ids` em repetições conflitantes).
pub async fn encaminhar_com_abertura(
    srv: &Arc<Srv>,
    no: &str,
    nome: &str,
    dados: Value,
    chave: Option<String>,
    prazo: Duration,
    abertura_id: Option<u64>,
) -> Result<Resultado, ErroApi> {
    if srv.desligando.load(Ordering::SeqCst) {
        return Err(ErroApi::novo(
            503,
            "servidor.desligando",
            "O servidor está desligando.",
            true,
        ));
    }
    if muda_estado(nome) && chave.is_none() {
        return Err(ErroApi::interno("comando que muda estado sem chave"));
    }
    let Some(mut con) = srv
        .conexao(no)
        .filter(|c| c.compativel && !*c.fechada.borrow())
    else {
        return Err(desconectado());
    };
    // S-45: no máximo N comandos em voo por nó; a vaga volta ao sair.
    let Some(_vaga) = srv
        .comandos_no
        .pegar(no, srv.cfg.limites.comandos_em_voo_por_no)
    else {
        return Err(crate::seguranca::muitos(
            "Comandos em voo neste nó acima do limite.",
        ));
    };
    let fim = tokio::time::Instant::now() + prazo;
    let recebido = Arc::new(AtomicBool::new(false));
    let mut tentativa = 0u32;
    loop {
        tentativa += 1;
        let id = util::novo_id("cmd").map_err(|e| ErroApi::interno(&e))?;
        let mut msg = json!({"v": 1, "tipo": "comando", "id": id, "nome": nome, "dados": dados});
        if let Some(k) = &chave {
            msg["chave"] = json!(k);
        }
        let (tx, rx) = oneshot::channel();
        if let Some(ab_id) = abertura_id
            && let Some(ab) = travar(&srv.em_voo).get_mut(no)
            && ab.id == ab_id
        {
            ab.cmd_ids.push(id.clone());
            ab.geracao_conexao = con.geracao;
            ab.reconectou_em = None;
        }
        travar(&con.pendentes).insert(
            id.clone(),
            Pendente {
                recebido: recebido.clone(),
                resposta: tx,
            },
        );
        if tentativa > 1 {
            util::registrar(&format!(
                "nó {no}: reenviando {nome} com a mesma chave (tentativa {tentativa})"
            ));
            srv.banco.auditar(json!({"tipo": "comando.reenvio", "no": no, "nome": nome, "chave": chave, "tentativa": tentativa}));
        }
        let enviado = con.saida.send(Saida::Texto(msg.to_string())).is_ok();
        let mut fechada = con.fechada.clone();
        if enviado {
            tokio::select! {
                r = rx => {
                    if let Ok(v) = r {
                        return Ok(Resultado::Resposta(v));
                    }
                    // A conexão caiu e levou o pendente.
                }
                _ = fechada.wait_for(|x| *x) => {}
                _ = tokio::time::sleep_until(fim) => {
                    travar(&con.pendentes).remove(&id);
                    break;
                }
            }
        }
        travar(&con.pendentes).remove(&id);
        // S-31: espera o nó voltar, dentro do prazo, e reenvia.
        let geracao = con.geracao;
        let nova = loop {
            if tokio::time::Instant::now() >= fim {
                break None;
            }
            if let Some(c) = srv
                .conexao(no)
                .filter(|c| c.geracao != geracao && c.compativel && !*c.fechada.borrow())
            {
                break Some(c);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        match nova {
            Some(c) => con = c,
            None => break,
        }
    }
    if recebido.load(Ordering::SeqCst) {
        Ok(Resultado::EmAndamento { chave })
    } else {
        Err(ErroApi::novo(
            503,
            "no_desconectado",
            "O nó não respondeu dentro do prazo.",
            true,
        ))
    }
}

#[cfg(test)]
mod testes_chave_http {
    use super::{CHAVE_HTTP_TAMANHO, chave_idem_normalizada, validar_chave_http};

    #[test]
    fn validar_mantem_contrato_1_a_256() {
        assert!(validar_chave_http("").is_err());
        assert!(validar_chave_http("a").is_ok());
        assert!(validar_chave_http("leque-c1").is_ok());
        assert!(validar_chave_http(&"x".repeat(256)).is_ok());
        assert!(validar_chave_http(&"x".repeat(257)).is_err());
        assert!(validar_chave_http("chave com espaco").is_err());
    }

    #[test]
    fn chave_que_cabe_passa_intacta() {
        for k in ["0123456789abcdef", "i2d-1-0123456789", &"y".repeat(128)] {
            assert_eq!(chave_idem_normalizada(k), k);
        }
    }

    #[test]
    fn curta_e_longa_viram_chave_derivada_que_cabe_e_estavel() {
        let longa = "z".repeat(200);
        for k in [
            "k-idem-p",
            "a",
            "123456789012345",
            longa.as_str(),
            &"w".repeat(129),
        ] {
            let n = chave_idem_normalizada(k);
            assert!(CHAVE_HTTP_TAMANHO.contains(&n.len()), "{k:?} -> {n:?}");
            assert!(n.starts_with("k256:"));
            assert_eq!(n.len(), 53);
            assert_eq!(n, chave_idem_normalizada(k), "determinística");
        }
    }

    #[test]
    fn chaves_curtas_diferentes_nao_colidem() {
        let a = chave_idem_normalizada("leque-c1");
        let b = chave_idem_normalizada("leque-c2");
        let c = chave_idem_normalizada("k-x3");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
        assert_ne!(
            chave_idem_normalizada(&"z".repeat(200)),
            chave_idem_normalizada(&"z".repeat(201))
        );
    }
}
