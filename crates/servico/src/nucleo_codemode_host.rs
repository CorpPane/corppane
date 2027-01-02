//! O que o modo código e os conectores precisam do resto do núcleo (F3 do cofre e modo código).
//!
//! - [`DespachanteCodeModeMcp`]: `orq.*`, `orq.memoria`, `orq.drive`, `orq.wiki`, `orq.rotinas`,
//!   `orq.fiscal`, `orq.computador`, `orq.chrome` e `orq.desktop` dentro do script vão às
//!   **mesmas** ferramentas do MCP `orq_*` (`ServidorMcp::chamar_ferramenta`): a mesma validação,
//!   a mesma barreira de chaves privilegiadas, a mesma conferência de posse e a mesma recusa
//!   explícita (`ferramenta.nao_implementada`) do que ainda não tem domínio. Um caminho só: o que
//!   o MCP ganhar, o script ganha. Antes o despachante era nulo e tudo isso dava `501`.
//!   O `ServidorMcp` nasce depois do modo código (ele usa o modo código), então o vínculo é
//!   tardio e fraco ([`VinculoMcp`]): sem ciclo de `Arc`, e sem servidor a chamada recusa.
//! - [`EntregadorConectoresEquipe`]: o resultado de um pedido de conector aprovado na tela volta
//!   à conversa pelo despachante de conversas da equipe (o mesmo `enviar_conversa` da troca).
//! - [`sino_conectores`]: o aviso de pedido de conector vai ao sino central, como o da conclusão.

use std::sync::{Arc, OnceLock, Weak};

use nucleo_codemode::codemode::{ChamadaHostModulo, DespachanteCodeMode, OpcoesChamadaCodeMode};
use nucleo_codemode::sandbox_codigo::FuturoHost;
use nucleo_conectores::conectores::{
    AvisoSinoConector, CallbackSinoConector, ConversaConector, EntregadorConversaConector,
    FutEntrega, PedidoEntregaConversa, PessoaConector,
};
use nucleo_equipe::trocas::{DespachanteConversas, PedidoEnviarConversa};
use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{
    ContextoChamadaMcp, ContextoExternoMcp, EscopoMcpExterno, ServidorMcp, recusa_nao_implementada,
};
use nucleo_regras::conclusao::{AvisoSino, PortaSino};
use serde_json::{Map, Value};
use sqlx::SqlitePool;

/// Vínculo tardio do modo código ao `ServidorMcp` (preenchido logo depois de ele nascer).
pub type VinculoMcp = Arc<OnceLock<Weak<ServidorMcp>>>;

/// Ferramenta MCP canônica que atende `alvo.metodo` do script, com a `acao` já posta nos args.
/// `None`: o script pediu algo que nenhuma ferramenta do MCP cobre.
pub fn ferramenta_do_modulo(
    alvo: &str,
    metodo: &str,
    mut args: Map<String, Value>,
) -> Option<(&'static str, Map<String, Value>)> {
    let com_acao = |mut a: Map<String, Value>| {
        a.entry("acao".to_owned())
            .or_insert_with(|| Value::String(metodo.to_owned()));
        a
    };
    let canonica: &'static str = match (alvo, metodo) {
        ("orq", "atualizar") => "atualizar",
        ("orq", "perguntar") => "perguntar",
        ("orq", "equipe") => "equipe",
        ("orq", "conversas") => "conversas",
        ("orq", "ler") => "ler",
        ("orq", "parar") => "parar",
        ("orq", "entregar") => "entregar",
        ("orq", "subida") => "subida",
        ("orq", "falar") => "falar",
        ("orq", "abrir") => "abrir",
        ("orq", "mandar") => "mandar",
        ("orq", "revisar") => "revisar",
        ("orq", "agendar") => "agendar",
        ("memoria", _) => {
            args = com_acao(args);
            "memoria"
        }
        ("drive", _) => {
            args = com_acao(args);
            "drive"
        }
        ("wiki", m) => {
            // `salvarPagina` / `escrever` -> `escrever`; `listar` -> `projetos` (BF-21).
            if matches!(m, "salvar_pagina" | "escrever") {
                args.insert("acao".to_owned(), Value::String("escrever".to_owned()));
            } else if m == "listar" {
                args.insert("acao".to_owned(), Value::String("projetos".to_owned()));
            }
            args = com_acao(args);
            "wiki"
        }
        ("rotinas", m) => {
            if m == "ligar" {
                args.insert("acao".to_owned(), Value::String("retomar".to_owned()));
            }
            args = com_acao(args);
            "rotinas"
        }
        ("fiscal", _) => {
            args = com_acao(args);
            "fiscal_subidas"
        }
        ("computador", m) => {
            if m != "acao" {
                args = com_acao(args);
            }
            "computador"
        }
        ("chrome", m) => {
            if m != "acao" {
                args = com_acao(args);
            }
            "chrome"
        }
        ("desktop", m) => {
            if m != "acao" {
                args = com_acao(args);
            }
            "desktop"
        }
        ("colab", _) => {
            args = com_acao(args);
            "colab"
        }
        ("proxies", _) => {
            args = com_acao(args);
            "proxies"
        }
        ("muse", m) => {
            if m != "operacao" {
                args.entry("operacao".to_owned())
                    .or_insert_with(|| Value::String(m.to_owned()));
            }
            "muse"
        }
        ("ideias", _) => {
            args = com_acao(args);
            "ideias"
        }
        ("publicados", _) => {
            args = com_acao(args);
            "publicados"
        }
        ("operar", _) => "operar_propor",
        _ => return None,
    };
    Some((canonica, args))
}

/// Despachante real do modo código: o script chama as ferramentas do MCP do núcleo.
pub struct DespachanteCodeModeMcp {
    pub mcp: VinculoMcp,
    pub areas: Arc<crate::areas::ServicoAreas>,
}

static OPCOES_CODEMODE_VAZIAS: OpcoesChamadaCodeMode = OpcoesChamadaCodeMode {
    externo: None,
    ferramentas_permitidas: None,
};

impl DespachanteCodeMode for DespachanteCodeModeMcp {
    fn chamar_modulo<'a>(
        &'a self,
        pessoa: &'a PessoaConector,
        conversa: &'a ConversaConector,
        chamada: ChamadaHostModulo,
    ) -> FuturoHost<'a> {
        self.chamar_modulo_com_opcoes(pessoa, conversa, chamada, &OPCOES_CODEMODE_VAZIAS)
    }

    fn chamar_modulo_com_opcoes<'a>(
        &'a self,
        pessoa: &'a PessoaConector,
        conversa: &'a ConversaConector,
        chamada: ChamadaHostModulo,
        opcoes: &'a OpcoesChamadaCodeMode,
    ) -> FuturoHost<'a> {
        Box::pin(async move {
            let ChamadaHostModulo { alvo, metodo, args } = chamada;
            let rotulo = format!("orq.{alvo}.{metodo}");
            let Some((canonica, args)) = ferramenta_do_modulo(&alvo, &metodo, args) else {
                return Err(recusa_nao_implementada(&rotulo, None));
            };
            let Some(mcp) = self.mcp.get().and_then(Weak::upgrade) else {
                return Err(Recusa::indisponivel(
                    "As ferramentas do núcleo ainda não estão ligadas ao modo código.",
                ));
            };
            //  item 4: a conversa do script é da própria pessoa (a ferramenta ainda confere
            // a posse, mas a recusa sai aqui antes de qualquer domínio).
            if !conversa.email.eq_ignore_ascii_case(&pessoa.email) {
                return Err(Recusa::proibido("Esta conversa pertence a outra pessoa."));
            }
            let usuario = self
                .areas
                .resolver_identidade_sync(&pessoa.email)
                .map(|i| i.usuario)
                .unwrap_or_default();
            let externo = opcoes.externo.as_ref().map(|e| {
                let escopos = e
                    .escopos
                    .iter()
                    .filter_map(|s| EscopoMcpExterno::parse(s).ok())
                    .collect();
                ContextoExternoMcp {
                    token_id: e.token_id.clone(),
                    nome_token: e.nome_token.clone(),
                    area_id: e.area_id.clone(),
                    escopos,
                }
            });
            let ctx = ContextoChamadaMcp {
                email: pessoa.email.clone(),
                nome: pessoa.nome.clone(),
                usuario,
                conversa_id: conversa.id,
                funcionario_id: conversa.funcionario_id.unwrap_or(0),
                externo,
                ferramentas_permitidas: opcoes.ferramentas_permitidas.clone(),
            };
            let texto = mcp
                .chamar_ferramenta(&ctx, canonica, Value::Object(args))
                .await?;
            // `drive.ler` volta em texto: o modo código separa conteúdo e metadados dele.
            if alvo == "drive" && metodo == "ler" {
                return Ok(Value::String(texto));
            }
            Ok(serde_json::from_str::<Value>(&texto).unwrap_or(Value::String(texto)))
        })
    }
}

/// Entrega do resultado de pedido de conector pela conversa, via despachante da equipe.
pub struct EntregadorConectoresEquipe {
    pub desp: Arc<dyn DespachanteConversas>,
    pub nucleo: SqlitePool,
}

impl EntregadorConversaConector for EntregadorConectoresEquipe {
    fn disponivel(&self) -> bool {
        self.desp.disponivel()
    }

    fn enviar_conversa<'a>(&'a self, pedido: PedidoEntregaConversa) -> FutEntrega<'a> {
        Box::pin(async move {
            // O número da conversa só entra na chave de repetição do envio; sem ele, 0.
            let conversa_id: i64 = sqlx::query_scalar(
                "SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2 \
                 ORDER BY id DESC LIMIT 1",
            )
            .bind(&pedido.para_email)
            .bind(&pedido.sessao)
            .fetch_optional(&self.nucleo)
            .await
            .ok()
            .flatten()
            .unwrap_or(0);
            self.desp
                .enviar_conversa(PedidoEnviarConversa {
                    email: pedido.para_email,
                    conversa_id,
                    agente: pedido.agente,
                    sessao: pedido.sessao,
                    texto: pedido.texto,
                    cwd: pedido.cwd.unwrap_or_default(),
                    de: None,
                })
                .await
                .map(|_| ())
        })
    }
}

/// Aviso de conector no sino central (assíncrono; sem runtime, o aviso se perde sem derrubar).
pub fn sino_conectores(sino: Arc<dyn PortaSino>) -> CallbackSinoConector {
    Arc::new(move |a: AvisoSinoConector| {
        let Ok(h) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let sino = Arc::clone(&sino);
        h.spawn(async move {
            sino.avisar(AvisoSino {
                email: a.email,
                texto: a.texto,
                detalhe: a.detalhe,
                grave: a.grave,
                caminho: a.caminho,
                chave: a.chave,
            })
            .await;
        });
    })
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    /// O catálogo `Indice` só esconde o que o script alcança: cada nome escondido tem caminho
    /// no despachante (o `usar` vai pelo SDK `conectores.*`, fora daqui).
    #[test]
    fn tudo_que_o_indice_esconde_o_script_alcanca() {
        for &n in nucleo_mcp::mcp::FERRAMENTAS_SO_NO_CODIGO {
            if n == "usar" {
                continue;
            }
            let candidatos = [("orq", n), (n, "x"), ("fiscal", "x")];
            let alcanca = candidatos.iter().any(|(alvo, metodo)| {
                ferramenta_do_modulo(alvo, metodo, Map::new()).is_some_and(|(f, _)| f == n)
            });
            assert!(alcanca, "{n} sai do tools/list mas o script não chega nela");
        }
    }

    #[test]
    fn modulos_viram_a_ferramenta_do_mcp_com_a_acao() {
        let (f, a) = ferramenta_do_modulo("drive", "listar", obj(json!({"pasta": "x"}))).unwrap();
        assert_eq!(f, "drive");
        assert_eq!(a["acao"], "listar");
        assert_eq!(a["pasta"], "x");
        let (f, a) = ferramenta_do_modulo("fiscal", "diagnosticar", Map::new()).unwrap();
        assert_eq!(f, "fiscal_subidas");
        assert_eq!(a["acao"], "diagnosticar");
        // A ação que o script já pôs não é trocada.
        let (_, a) =
            ferramenta_do_modulo("memoria", "buscar", obj(json!({"acao": "buscar"}))).unwrap();
        assert_eq!(a["acao"], "buscar");
        let (f, _) = ferramenta_do_modulo("orq", "equipe", Map::new()).unwrap();
        assert_eq!(f, "equipe");
        assert!(ferramenta_do_modulo("orq", "codigo", Map::new()).is_none());
        assert!(ferramenta_do_modulo("cofre", "ler", Map::new()).is_none());
    }

    use std::sync::Mutex;

    use nucleo_equipe::trocas::{ConversaAberta, FutAbrir, FutEnviar, PedidoAbrirConversa};
    use nucleo_regras::conclusao::FutConclusao;

    #[derive(Default)]
    struct DespFalso {
        enviados: Mutex<Vec<PedidoEnviarConversa>>,
    }

    impl DespachanteConversas for DespFalso {
        fn disponivel(&self) -> bool {
            true
        }
        fn abrir_conversa<'a>(&'a self, _p: PedidoAbrirConversa) -> FutAbrir<'a> {
            Box::pin(async {
                Err::<ConversaAberta, _>(Recusa::indisponivel("não usado neste teste"))
            })
        }
        fn enviar_conversa<'a>(&'a self, p: PedidoEnviarConversa) -> FutEnviar<'a> {
            Box::pin(async move {
                self.enviados.lock().unwrap().push(p);
                Ok("agora".to_owned())
            })
        }
    }

    #[tokio::test]
    async fn entrega_do_conector_vai_pelo_despachante_da_equipe() {
        let desp = Arc::new(DespFalso::default());
        let pool = SqlitePool::connect_lazy("sqlite::memory:").unwrap();
        let ent = EntregadorConectoresEquipe {
            desp: desp.clone(),
            nucleo: pool,
        };
        assert!(ent.disponivel());
        ent.enviar_conversa(PedidoEntregaConversa {
            para_email: "ana@exemplo.invalid".to_owned(),
            agente: "claude".to_owned(),
            sessao: "sess-1".to_owned(),
            texto: "[orquestrador · conector x · pedido #1] feito".to_owned(),
            cwd: None,
        })
        .await
        .unwrap();
        let enviados = desp.enviados.lock().unwrap();
        assert_eq!(enviados.len(), 1);
        assert_eq!(enviados[0].email, "ana@exemplo.invalid");
        assert_eq!(enviados[0].sessao, "sess-1");
        assert_eq!(enviados[0].agente, "claude");
        // Sem a tabela de conversas, o número só falta na chave de repetição.
        assert_eq!(enviados[0].conversa_id, 0);
        assert!(enviados[0].texto.contains("pedido #1"));
    }

    #[derive(Default)]
    struct SinoFalso {
        avisos: Mutex<Vec<AvisoSino>>,
    }

    impl PortaSino for SinoFalso {
        fn avisar<'a>(&'a self, aviso: AvisoSino) -> FutConclusao<'a, ()> {
            Box::pin(async move {
                self.avisos.lock().unwrap().push(aviso);
            })
        }
    }

    #[tokio::test]
    async fn aviso_de_conector_chega_ao_sino() {
        let sino = Arc::new(SinoFalso::default());
        let cb = sino_conectores(sino.clone());
        cb(AvisoSinoConector {
            email: "ana@exemplo.invalid".to_owned(),
            texto: "Pedido de conector".to_owned(),
            detalhe: "github · create_issue".to_owned(),
            grave: false,
            caminho: "/conexoes".to_owned(),
            chave: "conector-pedido-1".to_owned(),
        });
        for _ in 0..50 {
            if !sino.avisos.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let avisos = sino.avisos.lock().unwrap();
        assert_eq!(avisos.len(), 1);
        assert_eq!(avisos[0].chave, "conector-pedido-1");
        assert_eq!(avisos[0].email, "ana@exemplo.invalid");
    }

    #[test]
    fn bf21_ferramenta_wiki_listar_mapeia_para_projetos() {
        let (ferr, args) = ferramenta_do_modulo("wiki", "listar", Map::new()).unwrap();
        assert_eq!(ferr, "wiki");
        assert_eq!(args.get("acao").and_then(Value::as_str), Some("projetos"));
    }

    #[test]
    fn ferramenta_rotinas_ligar_mapeia_para_retomar() {
        let (ferr, args) = ferramenta_do_modulo("rotinas", "ligar", Map::new()).unwrap();
        assert_eq!(ferr, "rotinas");
        assert_eq!(args.get("acao").and_then(Value::as_str), Some("retomar"));
    }
}
