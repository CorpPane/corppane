//! Z14: peças comuns das suítes de contas de agente (`n2d_c1`, `n2d_c2`, `n2d_c_followups_2492`)
//! para a prova de Nível 3/titular da casa (`i2_comum::exigir_nivel3` / `exigir_titular`).
//!
//! - [`abrir_dominio`]: `NucleoDominio` real sobre os bancos do `Srv` (como `tests/i2_comum`), para
//!   `montar_app(srv, Some(nucleo))`: as rotas de agente conferem a prova no C3 dele;
//! - [`emitir_desafio_em`]: desafio pelo caminho real do C3, como os testes z9/z10.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use nucleo_equipe::c3::autenticacao_2fa::{DesafioConfirmacaoDom, PedidoConfirmarDesafio};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};
use servico::{Srv, util};

/// `NucleoDominio` sobre os bancos do `srv`, com as áreas da config e `pessoas` semeadas.
pub async fn abrir_dominio(srv: &Arc<Srv>, pessoas: &[&str]) -> Arc<NucleoDominio> {
    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let seeds = srv.cfg.area.clone();
    let pessoas: Vec<String> = pessoas.iter().map(|p| (*p).to_owned()).collect();
    NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &seeds, &pessoas)
        .await
        .expect("abrir NucleoDominio")
}

/// Desafio de `pessoa` para `(acao, alvo)` pelo caminho real do C3: `criar_desafio_confirmacao`
/// com o resumo canônico `{acao, alvo}` (o mesmo de `POST /api/v1/auth/{nivel3|titular}/desafios`),
/// `confirmar_e_consumir_desafio_confirmacao` com Passkey UV (o que `/confirmar` faz) e
/// `i2_comum::guardar_confirmacao`. `alvo` é o resumo que a rota de agente monta; `tipo` é
/// `"admin_nivel3"` ou `"titular_reauth"`. Devolve o `desafio_id`.
pub async fn emitir_desafio_em(
    nucleo: &NucleoDominio,
    pessoa: &str,
    tipo: &str,
    acao: &str,
    alvo: &Value,
) -> String {
    let tipo_c3 = match tipo {
        "admin_nivel3" => TipoDesafioConfirmacao::AdminNivel3,
        "titular_reauth" => TipoDesafioConfirmacao::TitularReauth,
        outro => panic!("tipo de desafio desconhecido: {outro}"),
    };
    let id = util::sha256_hex(util::novo_id("d").unwrap().as_bytes());
    let resumo = servico::agentes_contas::json_canonico(&json!({ "acao": acao, "alvo": alvo }));
    let t = util::agora_unix();
    nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: tipo_c3,
            pessoa_titular: pessoa,
            acao_codigo: acao,
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: t,
        })
        .await
        .expect("criar desafio");
    let conta = EstadoContaAuth {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel: if tipo_c3 == TipoDesafioConfirmacao::AdminNivel3 {
            PapelContaS4::Administrador
        } else {
            PapelContaS4::Usuario
        },
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let d: DesafioConfirmacaoDom = nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: tipo_c3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(nucleo, &d, t).expect("guardar confirmação");
    d.id
}
