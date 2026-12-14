//! Registro fechado das operações **ligadas** neste binário.
//!
//! As `15` operações e a matriz de origens são do protocolo (`nucleo_ajudante_fio::protocolo`): o
//! pedido já chega aqui validado por `validar_requisicao_ajudante`. Este registro diz só quais
//! delas têm executor. O resto responde `nao_implementada`, tipado, depois da validação inteira
//! (a recusa por origem ou parâmetro vem antes e não depende do que está ligado).
//!
//! **Como entra uma operação de escrita (C1 em diante), uma por vez:** uma linha nova em
//! [`REGISTRO`] com [`Efeito::Escrita`], que obriga a declarar a revisão de segurança que a
//! aprovou, como ela se desfaz ([`Reversao`]) e o prazo do vigia, quando houver. O teste
//! `registro_c0_so_tem_leitura` falha de propósito nessa hora: quem liga a primeira escrita troca
//! o teste junto, na mesma revisão. A capacidade que ela pede entra num arquivo próprio em
//! `deploy/systemd/orquestrador-ajudante.service.d/`, revisado com ela.

use std::path::PathBuf;
use std::sync::Arc;

use nucleo_ajudante_fio::fio::{DadosOperacao, OperacaoDisponivel};
use nucleo_ajudante_fio::protocolo::{AcaoAjudante, EscopoRedeLer, ModoAppUnidade, ModoIsolamento};
use nucleo_ajudante_fio::unidade_plugin_n3::eh_unidade_n3;

use crate::config::ConfigAjudante;
use crate::{apps_n3, isolamento, rede_ler};

/// O que o executor enxerga do mundo. Montado uma vez na subida; nada vem do pedido.
#[derive(Debug, Clone)]
pub struct Ambiente {
    pub cfg: Arc<ConfigAjudante>,
    pub caminho_config: PathBuf,
    pub raiz_proc: PathBuf,
    pub raiz_etc: PathBuf,
}

impl Ambiente {
    pub fn novo(cfg: Arc<ConfigAjudante>, caminho_config: PathBuf) -> Self {
        Self {
            cfg,
            caminho_config,
            raiz_proc: PathBuf::from("/proc"),
            raiz_etc: PathBuf::from("/etc"),
        }
    }
}

/// Falha de execução de uma operação ligada. Vira só código no fio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Falha {
    NftIndisponivel,
    NftPrazo,
    NftSaidaGrandeDemais,
    NftSaidaInvalida,
    ProcIlegivel,
    EtcIlegivel,
    /// Um arquivo lido pelo `isolamento_conferir` passou do teto: nunca "conforme" com corte.
    IsolamentoArquivoGrandeDemais,
    /// O registro apontou para um executor que não casa com a ação (erro de código).
    Interna,
    /// Plugin de nível 3: `pedido.json` ausente, fora do formato ou de outra unidade.
    N3PedidoInvalido,
    /// Plugin de nível 3: pacote instalado ilegível, com link ou acima dos tetos.
    N3PacoteIlegivel,
    /// Plugin de nível 3: resumo recalculado não bate com o pedido (ou a entrada sumiu).
    N3ResumoDivergente,
    /// Plugin de nível 3: cópia do código conferido falhou.
    N3Copia,
    /// Plugin de nível 3: escrita da unidade falhou.
    N3Unidade,
    /// Plugin de nível 3: `systemctl` falhou ou passou do prazo.
    N3Systemd,
    /// Plugin de nível 3: a pasta da unidade em `pasta_run` não é pasta de verdade do `servico`,
    /// fechada (`0700`), com a subpasta `canal` (A1).
    N3Canal,
}

impl Falha {
    pub const fn codigo(self) -> &'static str {
        match self {
            Self::NftIndisponivel => "rede.nft_indisponivel",
            Self::NftPrazo => "rede.nft_prazo",
            Self::NftSaidaGrandeDemais => "rede.nft_saida_grande_demais",
            Self::NftSaidaInvalida => "rede.nft_saida_invalida",
            Self::ProcIlegivel => "ajudante.proc_ilegivel",
            Self::EtcIlegivel => "isolamento.etc_ilegivel",
            Self::IsolamentoArquivoGrandeDemais => "isolamento.arquivo_grande_demais",
            Self::Interna => "ajudante.interna",
            Self::N3PedidoInvalido => "ajudante.n3_pedido_invalido",
            Self::N3PacoteIlegivel => "ajudante.n3_pacote_ilegivel",
            Self::N3ResumoDivergente => "ajudante.n3_resumo_divergente",
            Self::N3Copia => "ajudante.n3_copia",
            Self::N3Unidade => "ajudante.n3_unidade",
            Self::N3Systemd => "ajudante.n3_systemd",
            Self::N3Canal => "ajudante.n3_canal",
        }
    }
}

/// Como uma escrita se desfaz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reversao {
    /// Retrato antes, volta ao retrato (rede, borda, atualização).
    Retrato,
    /// Operação inversa tipada (ex.: suspender ↔ reativar).
    Inversa,
}

/// O que a operação faz no sistema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Efeito {
    SoLeitura,
    Escrita {
        /// Onde está a revisão de segurança que aprovou ligar (sub chat, emenda).
        revisao: &'static str,
        reversao: Reversao,
        /// Prazo do vigia que desfaz sozinho sem confirmação (`<= 180 s`, `C3-29.3.12`).
        vigia_max_s: Option<u64>,
    },
}

pub type Executor = fn(&AcaoAjudante, &Ambiente) -> Result<DadosOperacao, Falha>;

/// Uma operação ligada: verbo canônico, modos (ou escopos) aceitos, efeito e executor.
#[derive(Debug, Clone, Copy)]
pub struct OperacaoRegistrada {
    pub verbo: &'static str,
    pub modos: &'static [&'static str],
    pub efeito: Efeito,
    pub executar: Executor,
}

/// As operações ligadas na C0.
pub const REGISTRO: &[OperacaoRegistrada] = &[
    OperacaoRegistrada {
        verbo: "rede_ler",
        modos: &["contadores", "estado", "conexoes", "exposicao"],
        efeito: Efeito::SoLeitura,
        executar: executar_rede_ler,
    },
    OperacaoRegistrada {
        verbo: "isolamento_conferir",
        modos: &["verificar"],
        efeito: Efeito::SoLeitura,
        executar: executar_isolamento_verificar,
    },
];

fn executar_rede_ler(acao: &AcaoAjudante, amb: &Ambiente) -> Result<DadosOperacao, Falha> {
    match acao {
        AcaoAjudante::RedeLer { escopo } => rede_ler::executar(*escopo, amb),
        _ => Err(Falha::Interna),
    }
}

fn executar_isolamento_verificar(
    acao: &AcaoAjudante,
    amb: &Ambiente,
) -> Result<DadosOperacao, Falha> {
    match acao {
        AcaoAjudante::IsolamentoConferir {
            modo: ModoIsolamento::Verificar,
        } => isolamento::verificar(amb).map(DadosOperacao::Isolamento),
        _ => Err(Falha::Interna),
    }
}

/// Escrita das unidades de plugin de nível 3 (F4). Fica **fora** de [`REGISTRO`]: só
/// [`localizar_com`] a enxerga, e só com as duas travas (C1 e `[apps_n3] ligado`).
pub const REGISTRO_APPS_N3: &[OperacaoRegistrada] = &[OperacaoRegistrada {
    verbo: "app_unidade_gerir",
    modos: &["publicar", "reiniciar", "parar", "remover"],
    efeito: Efeito::Escrita {
        revisao: "docs/apps-nivel3-desenho.md (#4320/#4323)",
        reversao: Reversao::Inversa,
        vigia_max_s: None,
    },
    executar: apps_n3::executar,
}];

/// Modo (ou escopo) da ação, na grafia do fio. `None` nas ações sem modo de leitura.
fn modo_da_acao(acao: &AcaoAjudante) -> Option<&'static str> {
    match acao {
        AcaoAjudante::RedeLer { escopo } => Some(match escopo {
            EscopoRedeLer::Contadores => "contadores",
            EscopoRedeLer::Estado => "estado",
            EscopoRedeLer::Conexoes => "conexoes",
            EscopoRedeLer::Exposicao => "exposicao",
        }),
        AcaoAjudante::IsolamentoConferir { modo } => Some(match modo {
            ModoIsolamento::Verificar => "verificar",
            ModoIsolamento::AplicarHidepid => "aplicar_hidepid",
        }),
        AcaoAjudante::AppUnidadeGerir { modo, .. } => Some(match modo {
            ModoAppUnidade::Publicar => "publicar",
            ModoAppUnidade::Reiniciar => "reiniciar",
            ModoAppUnidade::Parar => "parar",
            ModoAppUnidade::Remover => "remover",
        }),
        _ => None,
    }
}

/// As duas travas dos plugins de nível 3 (C1 e `[apps_n3] ligado`) e a unidade `pl…`.
pub fn apps_n3_ativo(acao: &AcaoAjudante, amb: &Ambiente) -> bool {
    crate::servidor::ESTADO_SOBERANO_PERSISTIDO
        && amb.cfg.apps_n3.ligado
        && matches!(acao, AcaoAjudante::AppUnidadeGerir { app_slug, .. } if eh_unidade_n3(app_slug))
}

/// [`localizar`] mais o registro dos plugins de nível 3, quando as duas travas estão abertas.
pub fn localizar_com(acao: &AcaoAjudante, amb: &Ambiente) -> Option<&'static OperacaoRegistrada> {
    if let Some(op) = localizar(acao) {
        return Some(op);
    }
    if !apps_n3_ativo(acao, amb) {
        return None;
    }
    let verbo = acao.verbo_canonico();
    let modo = modo_da_acao(acao)?;
    REGISTRO_APPS_N3
        .iter()
        .find(|o| o.verbo == verbo && o.modos.contains(&modo))
}

/// A operação ligada para esta ação, ou `None` (responde `nao_implementada`).
pub fn localizar(acao: &AcaoAjudante) -> Option<&'static OperacaoRegistrada> {
    let verbo = acao.verbo_canonico();
    let modo = modo_da_acao(acao)?;
    REGISTRO
        .iter()
        .find(|o| o.verbo == verbo && o.modos.contains(&modo))
}

/// Lista para a consulta de estado.
pub fn disponiveis() -> Vec<OperacaoDisponivel> {
    REGISTRO
        .iter()
        .map(|o| OperacaoDisponivel {
            verbo: o.verbo.to_owned(),
            modos: o.modos.iter().map(|m| (*m).to_owned()).collect(),
        })
        .collect()
}

#[cfg(test)]
mod testes {
    use super::*;
    use nucleo_ajudante_fio::protocolo::ModoRedeAplicar;

    #[test]
    fn registro_c0_so_tem_leitura() {
        let escritas: Vec<&str> = REGISTRO
            .iter()
            .filter(|o| o.efeito != Efeito::SoLeitura)
            .map(|o| o.verbo)
            .collect();
        assert!(
            crate::servidor::ESTADO_SOBERANO_PERSISTIDO || escritas.is_empty(),
            "operação de escrita ligada ({escritas:?}) sem o que a C1 exige antes: idempotência \
             por id_operacao dentro do ajudante e estado soberano persistido em arquivo do root \
             0600 (ver o comentário `C1:` em servidor.rs, `contexto`)"
        );
    }

    #[test]
    fn localiza_so_o_ligado() {
        let ler = AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Exposicao,
        };
        assert_eq!(localizar(&ler).map(|o| o.verbo), Some("rede_ler"));
        let verificar = AcaoAjudante::IsolamentoConferir {
            modo: ModoIsolamento::Verificar,
        };
        assert_eq!(
            localizar(&verificar).map(|o| o.verbo),
            Some("isolamento_conferir")
        );
        let hidepid = AcaoAjudante::IsolamentoConferir {
            modo: ModoIsolamento::AplicarHidepid,
        };
        assert!(localizar(&hidepid).is_none(), "aplicar_hidepid escreve");
        let app = AcaoAjudante::AppUnidadeGerir {
            app_slug: "x".to_owned(),
            modo: ModoAppUnidade::Parar,
            memoria_max_mb: None,
            cpu_quota_pct: None,
        };
        assert!(localizar(&app).is_none());
        let politica = AcaoAjudante::RedeAplicar {
            modo: ModoRedeAplicar::Politica,
            versao: None,
            documento_rel: None,
            hash_sha256: None,
            prazo_reversao_s: None,
            diferenca_sem_risco_trancar: None,
            itens: None,
            lote_rel: None,
            adicionar: None,
            ligar: None,
            desligar: None,
        };
        assert!(localizar(&politica).is_none());
    }

    fn amb_n3(ligado: bool) -> Ambiente {
        let cfg = ConfigAjudante {
            uid_servico_autorizado: 990,
            gid_servico: 990,
            soquete: PathBuf::from(crate::config::SOQUETE_PADRAO),
            allowlist_pacotes: vec![],
            apps_autorizados_pasta: vec![],
            apps_n3: apps_n3::ConfigAppsN3 {
                ligado,
                ..apps_n3::ConfigAppsN3::default()
            },
        };
        Ambiente::novo(Arc::new(cfg), PathBuf::from(crate::config::CONFIG_PADRAO))
    }

    #[test]
    fn apps_n3_so_com_as_duas_travas() {
        let pl = AcaoAjudante::AppUnidadeGerir {
            app_slug: "pl0123456789abcdef0123456789abcd".to_owned(),
            modo: ModoAppUnidade::Publicar,
            memoria_max_mb: None,
            cpu_quota_pct: None,
        };
        let outro = AcaoAjudante::AppUnidadeGerir {
            app_slug: "meu-app".to_owned(),
            modo: ModoAppUnidade::Publicar,
            memoria_max_mb: None,
            cpu_quota_pct: None,
        };
        // Flag desligada: nunca, com ou sem C1.
        assert!(localizar_com(&pl, &amb_n3(false)).is_none());
        // App comum: nunca por este registro.
        assert!(localizar_com(&outro, &amb_n3(true)).is_none());
        // Flag ligada: só depois da C1.
        assert_eq!(
            localizar_com(&pl, &amb_n3(true)).map(|o| o.verbo),
            crate::servidor::ESTADO_SOBERANO_PERSISTIDO.then_some("app_unidade_gerir")
        );
        // O registro de leitura continua achando o que já achava.
        let ler = AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Estado,
        };
        assert_eq!(
            localizar_com(&ler, &amb_n3(false)).map(|o| o.verbo),
            Some("rede_ler")
        );
        for o in REGISTRO_APPS_N3 {
            assert_ne!(o.efeito, Efeito::SoLeitura);
        }
    }

    #[test]
    fn modos_do_registro_sao_os_do_fio() {
        for o in REGISTRO {
            for m in o.modos {
                assert!(m.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            }
        }
        assert_eq!(disponiveis().len(), REGISTRO.len());
    }
}
