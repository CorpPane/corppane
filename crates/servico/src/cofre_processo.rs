//! `chave.resolver` vindo do nó (F12, `orq-chave NOME -- comando`): o motor pede o valor de um
//! item do cofre para pôr no ambiente de um processo do agente.
//!
//! O servidor confere que a sessão é deste nó e de uma conversa do Orquestrador do mesmo dono,
//! que a conversa não leu dado externo há pouco (a mesma marca do modo código, que sobrevive a
//! reinício) e abre o item pela regra do cofre: `uso = processo`, liberado para a pessoa, para o
//! funcionário da conversa ou por concessão, na área da conversa. Toda abertura, aceita ou
//! negada, vai à auditoria do C5 sem valor, com `como = processo:<executável>`. O valor só vai
//! na resposta ao nó, pelo canal do nó.

use std::sync::Arc;
use std::time::Duration;

use nucleo_conectores::conectores::{ConversaConector, PessoaConector};
use serde_json::{Value, json};

use crate::{Srv, util};

/// Prazo do pedido no servidor (o motor espera 15 s).
const PRAZO: Duration = Duration::from_secs(10);

fn recusa(id: &Value, codigo: &str, mensagem: &str) -> Value {
    json!({"v": 1, "tipo": "retorno", "id": id, "ok": false,
        "erro": {"codigo": codigo, "mensagem": mensagem, "pode_repetir": false}})
}

/// Nome de variável aceito (o motor confere o mesmo): `[A-Z_][A-Z0-9_]*`, até 64.
fn nome_valido(nome: &str) -> bool {
    let mut b = nome.bytes();
    (1..=64).contains(&nome.len())
        && b.next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == b'_')
        && b.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

/// Atende `chave.resolver` (`{sessao, nome, executavel}`) e devolve o `retorno` para o nó.
pub async fn resolver(srv: &Arc<Srv>, no: &str, v: &Value) -> Value {
    let id = &v["id"];
    match tokio::time::timeout(PRAZO, resolver_dentro(srv, no, v)).await {
        Ok(r) => r,
        Err(_) => recusa(
            id,
            "chave.indisponivel",
            "O servidor não abriu a chave a tempo.",
        ),
    }
}

async fn resolver_dentro(srv: &Arc<Srv>, no: &str, v: &Value) -> Value {
    let id = &v["id"];
    let d = &v["dados"];
    let (Some(sessao), Some(nome), Some(exe)) = (
        d["sessao"].as_str().filter(|s| util::id_valido(s)),
        d["nome"].as_str().filter(|s| nome_valido(s)),
        d["executavel"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 80),
    ) else {
        return recusa(
            id,
            "contrato.mensagem_invalida",
            "chave.resolver mal formado.",
        );
    };
    let Some(n) = srv.nucleo() else {
        return recusa(
            id,
            "chave.indisponivel",
            "Cofre indisponível neste servidor.",
        );
    };
    let negar = |motivo: &str, msg: &str| {
        srv.banco
            .auditar(json!({"tipo": "chave.resolver_recusado", "no": no,
            "sessao": sessao, "nome": nome, "executavel": exe, "motivo": motivo}));
        recusa(id, "chave.recusada", msg)
    };
    let Some((email, conversa_id, sess)) =
        crate::nucleo::situacao::conversa_da_sessao(srv, no, sessao).await
    else {
        return negar(
            "sem conversa",
            "Esta sessão não é de uma conversa do Orquestrador deste nó.",
        );
    };
    // Processo que sobrou de sessão fechada (ou com erro) não abre mais nada.
    if matches!(sess["estado"].as_str(), Some("fechada" | "erro")) {
        return negar("sessao fechada", "Esta sessão já foi fechada.");
    }
    // O funcionário vem da própria conversa (a sessão da ponte não tem token MCP em memória);
    // conversa arquivada não abre item.
    let linha: Option<(Option<i64>, String)> =
        sqlx::query_as("SELECT funcionario_id, estado FROM conversas WHERE id = ?1")
            .bind(conversa_id)
            .fetch_optional(n.pool_nucleo())
            .await
            .ok()
            .flatten();
    let Some((funcionario_banco, estado_conversa)) = linha else {
        return negar("sem conversa", "Conversa não encontrada.");
    };
    if estado_conversa == "arquivada" {
        return negar("conversa arquivada", "Esta conversa foi arquivada.");
    }
    let funcionario_id = funcionario_banco
        .filter(|f| *f > 0)
        .or_else(|| n.funcionario_da_conversa_mcp(conversa_id));
    let agora = crate::nucleo::agora_ms();
    if n.codemode
        .conversa_contaminada_agora(conversa_id, agora)
        .await
    {
        return negar(
            "conversa contaminada",
            "A conversa leu dado de fora há pouco: o cofre não abre item para processo agora.",
        );
    }
    let pessoa = PessoaConector {
        email: email.clone(),
        nome: email.clone(),
        via: "motor".to_owned(),
    };
    let conversa = ConversaConector {
        id: conversa_id,
        email,
        funcionario_id,
        agente: String::new(),
        sessao: Some(sessao.to_owned()),
        cwd: String::new(),
    };
    match n
        .conectores
        .abrir_para_processo(&pessoa, &conversa, nome, exe)
        .await
    {
        Ok(valor) => json!({"v": 1, "tipo": "retorno", "id": id, "ok": true,
            "resultado": {"nome": nome, "valor": valor.as_str()}}),
        // A auditoria do C5 já registrou a negação com o código.
        Err(e) => recusa(id, "chave.recusada", &e.mensagem),
    }
}

#[cfg(test)]
mod testes {
    use super::nome_valido;

    #[test]
    fn nomes() {
        assert!(nome_valido("API_KEY"));
        assert!(!nome_valido("api"));
        assert!(!nome_valido("A-B"));
        assert!(!nome_valido(""));
    }
}
