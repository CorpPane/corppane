//! Protocolo tipado do `ajudante` privilegiado (`C3-28..C3-32`):
//! - verificação `SO_PEERCRED` (`uid_servico_autorizado`);
//! - envelope estrito `#[serde(deny_unknown_fields)]` com quadro JSON `<= 64 KiB`;
//! - exatamente `15` operações fechadas (`24` verbos canônicos) e `6` origens de autorização;
//! - matriz completa de dupla validação `6 × 15` (`C3-31.1`) com `grava_ajudante_operacoes`;
//! - validadores rigorosos de parâmetros, SemVer anti-downgrade (`C3-32`), hierarquia OOM e
//!   gerador de diretivas systemd confinadas com `IPAccounting=yes` (`C3-30.1`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::erro::ErroProtocolo;
use crate::ip_reservado::{host_interno, ip_privado_ou_reservado, ipv4_privado_ou_reservado};
use crate::validadores::{
    GRUPOS_SO_PRIVILEGIADOS, eh_hex_64, validar_area_id, validar_caminho_relativo_seguro,
    validar_raiz_rel, validar_usuario_so,
};

/// Tamanho máximo de quadro JSON delimitado aceito no UDS do `ajudante` (`C3-29.1`).
pub const MAX_QUADRO_AJUDANTE_BYTES: usize = 64 * 1024;
/// Versão suportada do envelope do protocolo do `ajudante` (`C3-29.1`).
pub const VERSAO_PROTOCOLO_AJUDANTE: u8 = 1;
/// UID mínimo de conta Linux gerenciada pelo `ajudante` (`C3-29.3.1`, `C3-29.3.2`).
pub const UID_MINIMO_GERENCIADO: u32 = 1_000;
/// Quantidade máxima de pacotes por chamada em `pacote_instalar_allowlist` (`C3-29.3.6`).
pub const MAX_PACOTES_ALLOWLIST_CHAMADA: usize = 20;
/// Teto de timers por app gerenciado (`C3-29.3.5`).
pub const MAX_TIMERS_APP: usize = 10;
/// Prazo máximo do watchdog na troca coordenada de borda (`C3-29.3.12`).
pub const MAX_PRAZO_REVERSAO_BORDA_S: u64 = 180;
/// Cooldown soberano de reinício do proxy WARP (`5 min`, `C7-13.2` / `C3-31.1`).
pub const COOLDOWN_WARP_REINICIAR_S: u64 = 300;
/// Cooldown soberano de recadastro do proxy WARP (`6 h = 21.600 s`, `C7-13.2` / `C3-31.1`).
pub const COOLDOWN_WARP_RECADASTRAR_S: u64 = 21_600;
/// Prazo máximo de bloqueio em `bloqueio_delta` sob `admin_sessao` (`7 dias`, `C3-31.1`).
pub const PRAZO_MAX_BLOQUEIO_DELTA_ADMIN_SESSAO_S: u64 = 604_800;
/// Prazo máximo de bloqueio automático (`24 h`, `C11-36.1`).
pub const PRAZO_MAX_BLOQUEIO_AUTO_S: u64 = 86_400;
/// Teto de itens embutidos no quadro de `bloqueio_delta` (`C11-36.1`).
pub const MAX_ITENS_BLOQUEIO_DELTA_QUADRO: usize = 256;
/// Teto de itens por chamada em `bloqueio_auto` (`C3-31.1` / `C11-36.1`).
pub const MAX_ITENS_BLOQUEIO_AUTO_CHAMADA: usize = 64;
/// Teto por hora persistido no `ajudante` para `bloqueio_auto` (`C3-31.1` / `C11-36.1`).
pub const MAX_ITENS_BLOQUEIO_AUTO_HORA: usize = 600;
/// Teto global de elementos ativos somados nos conjuntos de bloqueio (`C11-36.1` / `C11-37.8`).
pub const MAX_BLOQUEIOS_GLOBAIS: usize = 65_536;
/// Versões anteriores mantidas para rollback em `atualizacao_aplicar_assinada` (`C3-32.3`).
pub const MAX_VERSOES_MANTIDAS_ROLLBACK: usize = 3;

/// Hierarquia OOM (`C3-30.3`): `servico`/`ajudante` (-500) < `motor` (0) < `sessao` (+200) < `filho` (+500).
pub const OOM_SERVICO_E_AJUDANTE: i32 = -500;
pub const OOM_MOTOR: i32 = 0;
pub const OOM_SESSAO_AGENTE: i32 = 200;
pub const OOM_COMANDO_FILHO: i32 = 500;

/// Receitas do catálogo `C8-17` delegáveis a `receita_aplicar` (`11ª`).
/// `firewall_base` (`13ª`), `proxy_warp_local` (`9ª`) e `playwright_chrome_compartilhado` (`10ª`)
/// jamais podem contornar suas operações especializadas.
pub const RECEITAS_PERMITIDAS_EM_RECEITA_APLICAR: &[&str] = &[
    "borda_tls_tunel",
    "systemd_hardening",
    "ditado_local_modelo",
];

// =========================================================================
// C3-28.3 — Verificação SO_PEERCRED e UID gerenciado
// =========================================================================

/// Valida a credencial `SO_PEERCRED` recebida no `accept()` do UDS do `ajudante` (`C3-28.3`).
pub fn validar_peer_ajudante(
    uid_peer: u32,
    uid_servico_autorizado: u32,
) -> Result<(), ErroProtocolo> {
    if uid_servico_autorizado == 0 {
        return Err(ErroProtocolo::proibido(
            "ajudante.config_uid_invalido",
            "uid_servico_autorizado não pode ser root (uid 0).",
        )
        .com_regra("C3-01.1"));
    }
    if uid_peer != uid_servico_autorizado {
        return Err(ErroProtocolo::proibido(
            "ajudante.peer_nao_autorizado",
            "Conexão UDS recusada: UID do peer diverge de uid_servico_autorizado.",
        )
        .com_regra("C3-28.3"));
    }
    Ok(())
}

/// Valida se um `uid` pertence a conta de usuário gerenciada (`uid >= 1000` e `!= uid_servico`).
pub fn validar_uid_gerenciado(uid: u32, uid_servico_autorizado: u32) -> Result<(), ErroProtocolo> {
    if uid < UID_MINIMO_GERENCIADO || uid == uid_servico_autorizado {
        return Err(ErroProtocolo::proibido(
            "ajudante.uid_nao_gerenciado",
            "Operação recusada: UID abaixo de 1000 ou pertencente ao processo servico.",
        )
        .com_regra("C3-29.3.2"));
    }
    Ok(())
}

// =========================================================================
// C3-29 / C3-31 — Envelope estrito (`deny_unknown_fields`), 6 origens e 15 operações
// =========================================================================

/// As `6` origens de autorização fechadas aceitas no envelope do `ajudante` (`C3-31.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemAutorizacaoAjudante {
    Nivel3Direto,
    Convite,
    VigiaSaudeWarp,
    AdminSessao,
    VigiaRede,
    ColetaRede,
}

/// Envelope estrito do protocolo UDS do `ajudante` (`C3-29.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequisicaoAjudante {
    pub v: u8,
    pub id_operacao: String,
    pub origem_autorizacao: OrigemAutorizacaoAjudante,
    #[serde(default)]
    pub convite_id: Option<String>,
    #[serde(default)]
    pub solicitante_pessoa: Option<String>,
    #[serde(default)]
    pub desafio_n3_hash: Option<String>,
    pub acao: AcaoAjudante,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoSuspensaoUsuario {
    Suspender,
    Reativar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoAreaAjudante {
    Criar,
    Arquivar,
    Desarquivar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoAppUnidade {
    Publicar,
    Reiniciar,
    Parar,
    Remover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoAtualizacao {
    Atualizar,
    Voltar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoIsolamento {
    Verificar,
    AplicarHidepid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoProxyWarp {
    Iniciar,
    Parar,
    Reiniciar,
    Recadastrar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoNavegadorRuntime {
    Instalar,
    Atualizar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlvoNavegadorRuntime {
    Playwright,
    Cloak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoReceita {
    Verificar,
    Aplicar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoBordaEndereco {
    AplicarProvisorio,
    Confirmar,
    Reverter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoRedeAplicar {
    Politica,
    BloqueioDelta,
    BloqueioAuto,
    UnidadesContadas,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoRedeConfirmar {
    Confirmar,
    Reverter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoRedeLer {
    Contadores,
    Estado,
    Conexoes,
    Exposicao,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemBloqueioDelta {
    pub cidr: String,
    #[serde(default)]
    pub prazo_s: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItensBloqueioDelta {
    #[serde(default)]
    pub adicionar: Vec<ItemBloqueioDelta>,
    #[serde(default)]
    pub remover: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemBloqueioAuto {
    pub cidr: String,
    pub prazo_s: u64,
}

/// Lista estritamente fechada das exatamente **`15` operações** permitidas no `ajudante` (`C3-29.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AcaoAjudanteWire", into = "AcaoAjudanteWire")]
#[allow(clippy::large_enum_variant)]
pub enum AcaoAjudante {
    /// 1ª operação: cria usuário Linux confinado (`uid >= 1000`, sem `sudo`).
    UsuarioCriar {
        usuario_so: String,
        grupo_principal: Option<String>,
        nome_exibicao_sanitizado: String,
    },
    /// 2ª operação: suspende ou reativa usuário Linux gerenciado (`usuario_suspender` / `usuario_reativar`).
    UsuarioSuspenderOuReativar {
        usuario_so: String,
        modo: ModoSuspensaoUsuario,
    },
    /// 3ª operação: cria, arquiva ou desarquiva pasta e grupo POSIX de área.
    AreaCriarOuArquivar {
        area_id: String,
        raiz_rel: String,
        modo: ModoAreaAjudante,
    },
    /// 4ª operação: aplica membros e ACLs POSIX de leitura/escrita em uma área.
    AreaAplicarAcessos {
        area_id: String,
        raiz_rel: String,
        usuarios_rw: Vec<String>,
        usuarios_ro: Vec<String>,
    },
    /// 5ª operação: gere exclusivamente template `orq-app@<app_slug>.service`.
    AppUnidadeGerir {
        app_slug: String,
        modo: ModoAppUnidade,
        memoria_max_mb: Option<u32>,
        cpu_quota_pct: Option<u16>,
    },
    /// 6ª operação: instala entre `1` e `20` pacotes da allowlist estática do `ajudante`.
    PacoteInstalarAllowlist { pacotes: Vec<String> },
    /// 7ª operação: aplica atualização ou rollback verificado criptograficamente (`C3-32`).
    AtualizacaoAplicarAssinada {
        artefato_rel: String,
        assinatura_rel: String,
        versao_alvo: String,
        modo: ModoAtualizacao,
    },
    /// 8ª operação: verifica conformidade de isolamento ou aplica `hidepid=2` em `/proc`.
    IsolamentoConferir { modo: ModoIsolamento },
    /// 9ª operação (`C7-13.2`): controla exclusivamente `orq-proxy-warp.service`.
    ProxyWarpGerir {
        modo: ModoProxyWarp,
        forcar_admin: bool,
    },
    /// 10ª operação (`C7-13.2`): instala/atualiza runtime compartilhado `playwright` ou `cloak`.
    NavegadorRuntimeGerir {
        modo: ModoNavegadorRuntime,
        alvo: AlvoNavegadorRuntime,
        versao: String,
        sha256_esperado: String,
        assinatura_ed25519: Option<String>,
    },
    /// 11ª operação (`C8-05.3`): executa passos compilados de receita fechada de `C8-17`.
    ReceitaAplicar {
        receita_id: String,
        modo: ModoReceita,
        parametros_tipados: BTreeMap<String, serde_json::Value>,
    },
    /// 12ª operação (`C8-05.3`): troca coordenada de endereço na borda com watchdog `<= 180 s`.
    BordaEnderecoGerir {
        troca_id: String,
        acao: AcaoBordaEndereco,
        portal: String,
        apps: String,
        publicados: String,
        prazo_reversao_s: u64,
    },
    /// 13ª operação (`C11-36.1`): aplica política, bloqueios delta/auto ou `IPAccounting`.
    RedeAplicar {
        modo: ModoRedeAplicar,
        versao: Option<u64>,
        documento_rel: Option<String>,
        hash_sha256: Option<String>,
        prazo_reversao_s: Option<u64>,
        diferenca_sem_risco_trancar: Option<bool>,
        itens: Option<ItensBloqueioDelta>,
        lote_rel: Option<String>,
        adicionar: Option<Vec<ItemBloqueioAuto>>,
        ligar: Option<Vec<String>>,
        desligar: Option<Vec<String>>,
    },
    /// 14ª operação (`C11-36.2`): confirma (com prova de acesso) ou reverte alteração de rede.
    RedeConfirmar {
        alteracao_id: String,
        acao: AcaoRedeConfirmar,
        origem: Option<String>,
    },
    /// 15ª operação (`C11-36.3`): leitura somente leitura de rede.
    RedeLer { escopo: EscopoRedeLer },
}

/// Representação de fio (`deny_unknown_fields`) que garante coerência estrita entre
/// `"tipo": "usuario_suspender"`/`"usuario_reativar"` e o campo `"modo"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
enum AcaoAjudanteWire {
    UsuarioCriar {
        usuario_so: String,
        #[serde(default)]
        grupo_principal: Option<String>,
        nome_exibicao_sanitizado: String,
    },
    UsuarioSuspender {
        usuario_so: String,
        modo: ModoSuspensaoUsuario,
    },
    UsuarioReativar {
        usuario_so: String,
        modo: ModoSuspensaoUsuario,
    },
    AreaCriarOuArquivar {
        area_id: String,
        raiz_rel: String,
        modo: ModoAreaAjudante,
    },
    AreaAplicarAcessos {
        area_id: String,
        raiz_rel: String,
        #[serde(default)]
        usuarios_rw: Vec<String>,
        #[serde(default)]
        usuarios_ro: Vec<String>,
    },
    AppUnidadeGerir {
        app_slug: String,
        modo: ModoAppUnidade,
        #[serde(default)]
        memoria_max_mb: Option<u32>,
        #[serde(default)]
        cpu_quota_pct: Option<u16>,
    },
    PacoteInstalarAllowlist {
        pacotes: Vec<String>,
    },
    AtualizacaoAplicarAssinada {
        artefato_rel: String,
        assinatura_rel: String,
        versao_alvo: String,
        modo: ModoAtualizacao,
    },
    IsolamentoConferir {
        modo: ModoIsolamento,
    },
    ProxyWarpGerir {
        modo: ModoProxyWarp,
        #[serde(default)]
        forcar_admin: bool,
    },
    NavegadorRuntimeGerir {
        modo: ModoNavegadorRuntime,
        alvo: AlvoNavegadorRuntime,
        versao: String,
        sha256_esperado: String,
        #[serde(default)]
        assinatura_ed25519: Option<String>,
    },
    ReceitaAplicar {
        receita_id: String,
        modo: ModoReceita,
        #[serde(default)]
        parametros_tipados: BTreeMap<String, serde_json::Value>,
    },
    BordaEnderecoGerir {
        troca_id: String,
        acao: AcaoBordaEndereco,
        portal: String,
        apps: String,
        publicados: String,
        prazo_reversao_s: u64,
    },
    RedeAplicar {
        modo: ModoRedeAplicar,
        #[serde(default)]
        versao: Option<u64>,
        #[serde(default)]
        documento_rel: Option<String>,
        #[serde(default)]
        hash_sha256: Option<String>,
        #[serde(default)]
        prazo_reversao_s: Option<u64>,
        #[serde(default)]
        diferenca_sem_risco_trancar: Option<bool>,
        #[serde(default)]
        itens: Option<ItensBloqueioDelta>,
        #[serde(default)]
        lote_rel: Option<String>,
        #[serde(default)]
        adicionar: Option<Vec<ItemBloqueioAuto>>,
        #[serde(default)]
        ligar: Option<Vec<String>>,
        #[serde(default)]
        desligar: Option<Vec<String>>,
    },
    RedeConfirmar {
        alteracao_id: String,
        acao: AcaoRedeConfirmar,
        #[serde(default)]
        origem: Option<String>,
    },
    RedeLer {
        escopo: EscopoRedeLer,
    },
}

impl TryFrom<AcaoAjudanteWire> for AcaoAjudante {
    type Error = String;

    fn try_from(wire: AcaoAjudanteWire) -> Result<Self, Self::Error> {
        Ok(match wire {
            AcaoAjudanteWire::UsuarioCriar {
                usuario_so,
                grupo_principal,
                nome_exibicao_sanitizado,
            } => Self::UsuarioCriar {
                usuario_so,
                grupo_principal,
                nome_exibicao_sanitizado,
            },
            AcaoAjudanteWire::UsuarioSuspender { usuario_so, modo } => {
                if modo != ModoSuspensaoUsuario::Suspender {
                    return Err(
                        "incoerência: tipo 'usuario_suspender' exige modo 'suspender'".to_owned(),
                    );
                }
                Self::UsuarioSuspenderOuReativar { usuario_so, modo }
            }
            AcaoAjudanteWire::UsuarioReativar { usuario_so, modo } => {
                if modo != ModoSuspensaoUsuario::Reativar {
                    return Err(
                        "incoerência: tipo 'usuario_reativar' exige modo 'reativar'".to_owned()
                    );
                }
                Self::UsuarioSuspenderOuReativar { usuario_so, modo }
            }
            AcaoAjudanteWire::AreaCriarOuArquivar {
                area_id,
                raiz_rel,
                modo,
            } => Self::AreaCriarOuArquivar {
                area_id,
                raiz_rel,
                modo,
            },
            AcaoAjudanteWire::AreaAplicarAcessos {
                area_id,
                raiz_rel,
                usuarios_rw,
                usuarios_ro,
            } => Self::AreaAplicarAcessos {
                area_id,
                raiz_rel,
                usuarios_rw,
                usuarios_ro,
            },
            AcaoAjudanteWire::AppUnidadeGerir {
                app_slug,
                modo,
                memoria_max_mb,
                cpu_quota_pct,
            } => Self::AppUnidadeGerir {
                app_slug,
                modo,
                memoria_max_mb,
                cpu_quota_pct,
            },
            AcaoAjudanteWire::PacoteInstalarAllowlist { pacotes } => {
                Self::PacoteInstalarAllowlist { pacotes }
            }
            AcaoAjudanteWire::AtualizacaoAplicarAssinada {
                artefato_rel,
                assinatura_rel,
                versao_alvo,
                modo,
            } => Self::AtualizacaoAplicarAssinada {
                artefato_rel,
                assinatura_rel,
                versao_alvo,
                modo,
            },
            AcaoAjudanteWire::IsolamentoConferir { modo } => Self::IsolamentoConferir { modo },
            AcaoAjudanteWire::ProxyWarpGerir { modo, forcar_admin } => {
                Self::ProxyWarpGerir { modo, forcar_admin }
            }
            AcaoAjudanteWire::NavegadorRuntimeGerir {
                modo,
                alvo,
                versao,
                sha256_esperado,
                assinatura_ed25519,
            } => Self::NavegadorRuntimeGerir {
                modo,
                alvo,
                versao,
                sha256_esperado,
                assinatura_ed25519,
            },
            AcaoAjudanteWire::ReceitaAplicar {
                receita_id,
                modo,
                parametros_tipados,
            } => Self::ReceitaAplicar {
                receita_id,
                modo,
                parametros_tipados,
            },
            AcaoAjudanteWire::BordaEnderecoGerir {
                troca_id,
                acao,
                portal,
                apps,
                publicados,
                prazo_reversao_s,
            } => Self::BordaEnderecoGerir {
                troca_id,
                acao,
                portal,
                apps,
                publicados,
                prazo_reversao_s,
            },
            AcaoAjudanteWire::RedeAplicar {
                modo,
                versao,
                documento_rel,
                hash_sha256,
                prazo_reversao_s,
                diferenca_sem_risco_trancar,
                itens,
                lote_rel,
                adicionar,
                ligar,
                desligar,
            } => Self::RedeAplicar {
                modo,
                versao,
                documento_rel,
                hash_sha256,
                prazo_reversao_s,
                diferenca_sem_risco_trancar,
                itens,
                lote_rel,
                adicionar,
                ligar,
                desligar,
            },
            AcaoAjudanteWire::RedeConfirmar {
                alteracao_id,
                acao,
                origem,
            } => Self::RedeConfirmar {
                alteracao_id,
                acao,
                origem,
            },
            AcaoAjudanteWire::RedeLer { escopo } => Self::RedeLer { escopo },
        })
    }
}

impl From<AcaoAjudante> for AcaoAjudanteWire {
    fn from(acao: AcaoAjudante) -> Self {
        match acao {
            AcaoAjudante::UsuarioCriar {
                usuario_so,
                grupo_principal,
                nome_exibicao_sanitizado,
            } => Self::UsuarioCriar {
                usuario_so,
                grupo_principal,
                nome_exibicao_sanitizado,
            },
            AcaoAjudante::UsuarioSuspenderOuReativar { usuario_so, modo } => match modo {
                ModoSuspensaoUsuario::Suspender => Self::UsuarioSuspender { usuario_so, modo },
                ModoSuspensaoUsuario::Reativar => Self::UsuarioReativar { usuario_so, modo },
            },
            AcaoAjudante::AreaCriarOuArquivar {
                area_id,
                raiz_rel,
                modo,
            } => Self::AreaCriarOuArquivar {
                area_id,
                raiz_rel,
                modo,
            },
            AcaoAjudante::AreaAplicarAcessos {
                area_id,
                raiz_rel,
                usuarios_rw,
                usuarios_ro,
            } => Self::AreaAplicarAcessos {
                area_id,
                raiz_rel,
                usuarios_rw,
                usuarios_ro,
            },
            AcaoAjudante::AppUnidadeGerir {
                app_slug,
                modo,
                memoria_max_mb,
                cpu_quota_pct,
            } => Self::AppUnidadeGerir {
                app_slug,
                modo,
                memoria_max_mb,
                cpu_quota_pct,
            },
            AcaoAjudante::PacoteInstalarAllowlist { pacotes } => {
                Self::PacoteInstalarAllowlist { pacotes }
            }
            AcaoAjudante::AtualizacaoAplicarAssinada {
                artefato_rel,
                assinatura_rel,
                versao_alvo,
                modo,
            } => Self::AtualizacaoAplicarAssinada {
                artefato_rel,
                assinatura_rel,
                versao_alvo,
                modo,
            },
            AcaoAjudante::IsolamentoConferir { modo } => Self::IsolamentoConferir { modo },
            AcaoAjudante::ProxyWarpGerir { modo, forcar_admin } => {
                Self::ProxyWarpGerir { modo, forcar_admin }
            }
            AcaoAjudante::NavegadorRuntimeGerir {
                modo,
                alvo,
                versao,
                sha256_esperado,
                assinatura_ed25519,
            } => Self::NavegadorRuntimeGerir {
                modo,
                alvo,
                versao,
                sha256_esperado,
                assinatura_ed25519,
            },
            AcaoAjudante::ReceitaAplicar {
                receita_id,
                modo,
                parametros_tipados,
            } => Self::ReceitaAplicar {
                receita_id,
                modo,
                parametros_tipados,
            },
            AcaoAjudante::BordaEnderecoGerir {
                troca_id,
                acao,
                portal,
                apps,
                publicados,
                prazo_reversao_s,
            } => Self::BordaEnderecoGerir {
                troca_id,
                acao,
                portal,
                apps,
                publicados,
                prazo_reversao_s,
            },
            AcaoAjudante::RedeAplicar {
                modo,
                versao,
                documento_rel,
                hash_sha256,
                prazo_reversao_s,
                diferenca_sem_risco_trancar,
                itens,
                lote_rel,
                adicionar,
                ligar,
                desligar,
            } => Self::RedeAplicar {
                modo,
                versao,
                documento_rel,
                hash_sha256,
                prazo_reversao_s,
                diferenca_sem_risco_trancar,
                itens,
                lote_rel,
                adicionar,
                ligar,
                desligar,
            },
            AcaoAjudante::RedeConfirmar {
                alteracao_id,
                acao,
                origem,
            } => Self::RedeConfirmar {
                alteracao_id,
                acao,
                origem,
            },
            AcaoAjudante::RedeLer { escopo } => Self::RedeLer { escopo },
        }
    }
}

impl AcaoAjudante {
    /// Devolve um dos exatamente `24` verbos canônicos gravados em `ajudante_operacoes` (`C3-40`).
    pub const fn verbo_canonico(&self) -> &'static str {
        match self {
            Self::UsuarioCriar { .. } => "usuario_criar",
            Self::UsuarioSuspenderOuReativar { modo, .. } => match modo {
                ModoSuspensaoUsuario::Suspender => "usuario_suspender",
                ModoSuspensaoUsuario::Reativar => "usuario_reativar",
            },
            Self::AreaCriarOuArquivar { .. } => "area_criar_ou_arquivar",
            Self::AreaAplicarAcessos { .. } => "area_aplicar_acessos",
            Self::AppUnidadeGerir { .. } => "app_unidade_gerir",
            Self::PacoteInstalarAllowlist { .. } => "pacote_instalar_allowlist",
            Self::AtualizacaoAplicarAssinada { .. } => "atualizacao_aplicar_assinada",
            Self::IsolamentoConferir { .. } => "isolamento_conferir",
            Self::ProxyWarpGerir { modo, .. } => match modo {
                ModoProxyWarp::Iniciar => "proxy_warp_iniciar",
                ModoProxyWarp::Parar => "proxy_warp_parar",
                ModoProxyWarp::Reiniciar => "proxy_warp_reiniciar",
                ModoProxyWarp::Recadastrar => "proxy_warp_recadastrar",
            },
            Self::NavegadorRuntimeGerir { modo, .. } => match modo {
                ModoNavegadorRuntime::Instalar => "navegador_runtime_instalar",
                ModoNavegadorRuntime::Atualizar => "navegador_runtime_atualizar",
            },
            Self::ReceitaAplicar { .. } => "receita_aplicar",
            Self::BordaEnderecoGerir { .. } => "borda_endereco_gerir",
            Self::RedeAplicar { modo, .. } => match modo {
                ModoRedeAplicar::Politica => "rede_politica",
                ModoRedeAplicar::BloqueioDelta => "rede_bloqueio_delta",
                ModoRedeAplicar::BloqueioAuto => "rede_bloqueio_auto",
                ModoRedeAplicar::UnidadesContadas => "rede_unidades_contadas",
            },
            Self::RedeConfirmar { acao, .. } => match acao {
                AcaoRedeConfirmar::Confirmar => "rede_confirmar",
                AcaoRedeConfirmar::Reverter => "rede_reverter",
            },
            Self::RedeLer { .. } => "rede_ler",
        }
    }

    /// Alvo resumido não secreto para auditoria em `ajudante_operacoes` (`C3-31.3`).
    pub fn alvo_auditoria(&self) -> String {
        match self {
            Self::UsuarioCriar { usuario_so, .. }
            | Self::UsuarioSuspenderOuReativar { usuario_so, .. } => usuario_so.clone(),
            Self::AreaCriarOuArquivar { area_id, .. }
            | Self::AreaAplicarAcessos { area_id, .. } => area_id.clone(),
            Self::AppUnidadeGerir { app_slug, .. } => format!("orq-app@{app_slug}.service"),
            Self::PacoteInstalarAllowlist { pacotes } => format!("pacotes:{}", pacotes.len()),
            Self::AtualizacaoAplicarAssinada { versao_alvo, .. } => versao_alvo.clone(),
            Self::IsolamentoConferir { modo } => match modo {
                ModoIsolamento::Verificar => "isolamento:verificar".to_owned(),
                ModoIsolamento::AplicarHidepid => "isolamento:aplicar_hidepid".to_owned(),
            },
            Self::ProxyWarpGerir { .. } => "orq-proxy-warp.service".to_owned(),
            Self::NavegadorRuntimeGerir { alvo, versao, .. } => match alvo {
                AlvoNavegadorRuntime::Playwright => format!("playwright:{versao}"),
                AlvoNavegadorRuntime::Cloak => format!("cloak:{versao}"),
            },
            Self::ReceitaAplicar { receita_id, .. } => receita_id.clone(),
            Self::BordaEnderecoGerir { troca_id, .. } => troca_id.clone(),
            Self::RedeAplicar { modo, .. } => match modo {
                ModoRedeAplicar::Politica => "rede:politica".to_owned(),
                ModoRedeAplicar::BloqueioDelta => "rede:bloqueio_delta".to_owned(),
                ModoRedeAplicar::BloqueioAuto => "rede:bloqueio_auto".to_owned(),
                ModoRedeAplicar::UnidadesContadas => "rede:unidades_contadas".to_owned(),
            },
            Self::RedeConfirmar { alteracao_id, .. } => alteracao_id.clone(),
            Self::RedeLer { escopo } => match escopo {
                EscopoRedeLer::Contadores => "rede:contadores".to_owned(),
                EscopoRedeLer::Estado => "rede:estado".to_owned(),
                EscopoRedeLer::Conexoes => "rede:conexoes".to_owned(),
                EscopoRedeLer::Exposicao => "rede:exposicao".to_owned(),
            },
        }
    }
}

/// Estado soberano e configuração estática do `ajudante` usados na dupla validação (`C3-31`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextoValidacaoAjudante {
    pub uid_servico_autorizado: u32,
    pub allowlist_pacotes: Vec<String>,
    pub apps_autorizados_pasta: Vec<String>,
    pub versao_nucleo_atual: String,
    pub versoes_mantidas_rollback: Vec<String>,
    pub agora_s: i64,
    #[serde(default)]
    pub ultimo_warp_reinicio_em: Option<i64>,
    #[serde(default)]
    pub ultimo_warp_recadastro_em: Option<i64>,
    #[serde(default)]
    pub alteracao_rede_aberta_n3: bool,
    #[serde(default)]
    pub bloqueios_auto_na_hora: usize,
    #[serde(default)]
    pub total_bloqueios_ativos: usize,
}

/// Decisão positiva da dupla validação do `ajudante` (`C3-31`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisaoAjudante {
    pub id_operacao: String,
    pub origem_autorizacao: OrigemAutorizacaoAjudante,
    pub verbo_canonico: String,
    pub alvo: String,
    /// `false` exclusivamente para `coleta_rede` (`rede_ler` `contadores`/`estado`, `C3-31.3`).
    pub grava_ajudante_operacoes: bool,
    /// Unidade systemd resolvida quando aplicável (`app_unidade_gerir` / `proxy_warp_gerir`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unidade_systemd_fixa: Option<String>,
}

/// Faz o parse estrito de um quadro JSON UTF-8 `<= 64 KiB` do `ajudante` (`C3-29.1`).
///
/// Recusa qualquer quadro acima de `64 KiB`, UTF-8 inválido, campo desconhecido
/// (`deny_unknown_fields`), versão diferente de `1` ou operação fora das `15` fechadas.
pub fn parsear_quadro_ajudante(quadro: &[u8]) -> Result<RequisicaoAjudante, ErroProtocolo> {
    if quadro.len() > MAX_QUADRO_AJUDANTE_BYTES {
        return Err(ErroProtocolo::grande_demais(
            "ajudante.quadro_grande_demais",
            "Quadro JSON do ajudante excede o limite de 64 KiB.",
        )
        .com_regra("C3-29.1"));
    }
    let texto = std::str::from_utf8(quadro).map_err(|_| {
        ErroProtocolo::invalido(
            "ajudante.quadro_utf8_invalido",
            "Quadro do ajudante não contém UTF-8 válido.",
        )
        .com_regra("C3-29.1")
    })?;
    let req: RequisicaoAjudante = serde_json::from_str(texto).map_err(|e| {
        ErroProtocolo::invalido(
            "ajudante.esquema_invalido",
            format!("Quadro JSON rejeitado pelo esquema estrito do ajudante: {e}"),
        )
        .com_regra("C3-29.1")
    })?;
    if req.v != VERSAO_PROTOCOLO_AJUDANTE {
        return Err(ErroProtocolo::invalido(
            "ajudante.versao_protocolo_invalida",
            "Versão do protocolo do ajudante deve ser 1.",
        )
        .com_regra("C3-29.1"));
    }
    validar_id_operacao(&req.id_operacao)?;
    Ok(req)
}

fn validar_id_operacao(id: &str) -> Result<(), ErroProtocolo> {
    let bytes = id.as_bytes();
    if !(16..=128).contains(&bytes.len())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(ErroProtocolo::invalido(
            "ajudante.id_operacao_invalido",
            "id_operacao deve ter entre 16 e 128 caracteres [A-Za-z0-9_-].",
        )
        .com_regra("C3-29.1"));
    }
    Ok(())
}

/// Valida integralmente a matriz `6 × 15` de dupla autorização (`C3-31.1`) e todos os parâmetros
/// da operação tipada (`C3-29.3`, `C3-30`, `C3-32`).
pub fn validar_requisicao_ajudante(
    req: &RequisicaoAjudante,
    ctx: &ContextoValidacaoAjudante,
) -> Result<DecisaoAjudante, ErroProtocolo> {
    if req.v != VERSAO_PROTOCOLO_AJUDANTE {
        return Err(ErroProtocolo::invalido(
            "ajudante.versao_protocolo_invalida",
            "Versão do protocolo do ajudante deve ser 1.",
        )
        .com_regra("C3-29.1"));
    }
    validar_id_operacao(&req.id_operacao)?;

    // 1. Validação dos campos de cabeçalho exigidos por cada uma das 6 origens fechadas
    validar_cabecalho_origem(req)?;

    // 2. Validação da matriz 6 × 15 (C3-31.1)
    let grava_ajudante_operacoes = validar_matriz_origem_acao(req, ctx)?;

    // 3. Validação rigorosa de todos os parâmetros específicos da ação
    let unidade_systemd_fixa = validar_parametros_acao(req, ctx)?;

    Ok(DecisaoAjudante {
        id_operacao: req.id_operacao.clone(),
        origem_autorizacao: req.origem_autorizacao,
        verbo_canonico: req.acao.verbo_canonico().to_owned(),
        alvo: req.acao.alvo_auditoria(),
        grava_ajudante_operacoes,
        unidade_systemd_fixa,
    })
}

fn validar_cabecalho_origem(req: &RequisicaoAjudante) -> Result<(), ErroProtocolo> {
    let pessoa_ok = req
        .solicitante_pessoa
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty() && s.len() <= 128);
    let convite_ok = req
        .convite_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty() && s.len() <= 128);
    let hash_ok = req.desafio_n3_hash.as_deref().is_some_and(eh_hex_64);

    match req.origem_autorizacao {
        OrigemAutorizacaoAjudante::Nivel3Direto => {
            if !pessoa_ok || !hash_ok || req.convite_id.is_some() {
                return Err(ErroProtocolo::proibido(
                    "ajudante.autorizacao_invalida",
                    "nivel3_direto exige solicitante_pessoa, desafio_n3_hash (64 hex) e convite_id ausente.",
                )
                .com_regra("C3-31.1"));
            }
        }
        OrigemAutorizacaoAjudante::Convite => {
            if !pessoa_ok || !convite_ok || !hash_ok {
                return Err(ErroProtocolo::proibido(
                    "ajudante.autorizacao_invalida",
                    "origem convite exige solicitante_pessoa, convite_id e desafio_n3_hash (64 hex).",
                )
                .com_regra("C3-31.1"));
            }
        }
        OrigemAutorizacaoAjudante::AdminSessao => {
            if !pessoa_ok || req.desafio_n3_hash.is_some() || req.convite_id.is_some() {
                return Err(ErroProtocolo::proibido(
                    "ajudante.autorizacao_invalida",
                    "admin_sessao exige solicitante_pessoa e proíbe desafio_n3_hash/convite_id.",
                )
                .com_regra("C3-31.1"));
            }
        }
        OrigemAutorizacaoAjudante::VigiaSaudeWarp
        | OrigemAutorizacaoAjudante::VigiaRede
        | OrigemAutorizacaoAjudante::ColetaRede => {
            if req.solicitante_pessoa.is_some()
                || req.desafio_n3_hash.is_some()
                || req.convite_id.is_some()
            {
                return Err(ErroProtocolo::proibido(
                    "ajudante.autorizacao_invalida",
                    "Origens automáticas internas exigem solicitante_pessoa, desafio_n3_hash e convite_id nulos.",
                )
                .com_regra("C3-31.1"));
            }
        }
    }
    Ok(())
}

fn validar_matriz_origem_acao(
    req: &RequisicaoAjudante,
    ctx: &ContextoValidacaoAjudante,
) -> Result<bool, ErroProtocolo> {
    let negar = |msg: &str| {
        ErroProtocolo::proibido("ajudante.origem_incompativel_acao", msg).com_regra("C3-31.1")
    };

    match req.origem_autorizacao {
        OrigemAutorizacaoAjudante::Nivel3Direto => {
            if matches!(
                req.acao,
                AcaoAjudante::RedeAplicar {
                    modo: ModoRedeAplicar::BloqueioAuto,
                    ..
                }
            ) {
                return Err(negar(
                    "rede_aplicar modo bloqueio_auto é exclusivo de vigia_rede (proibido em nivel3_direto).",
                ));
            }
            Ok(true)
        }
        OrigemAutorizacaoAjudante::Convite => match req.acao {
            AcaoAjudante::UsuarioCriar { .. } | AcaoAjudante::AreaAplicarAcessos { .. } => Ok(true),
            _ => Err(negar(
                "origem convite é restrita estritamente a usuario_criar e area_aplicar_acessos.",
            )),
        },
        OrigemAutorizacaoAjudante::VigiaSaudeWarp => match &req.acao {
            AcaoAjudante::ProxyWarpGerir { modo, forcar_admin } => {
                if *forcar_admin {
                    return Err(negar(
                        "vigia_saude_warp não pode passar forcar_admin: true.",
                    ));
                }
                if !matches!(modo, ModoProxyWarp::Reiniciar | ModoProxyWarp::Recadastrar) {
                    return Err(negar(
                        "vigia_saude_warp é restrita a proxy_warp_gerir nos modos reiniciar e recadastrar.",
                    ));
                }
                Ok(true)
            }
            _ => Err(negar(
                "vigia_saude_warp é restrita estritamente a proxy_warp_gerir (reiniciar/recadastrar).",
            )),
        },
        OrigemAutorizacaoAjudante::AdminSessao => match &req.acao {
            AcaoAjudante::RedeAplicar {
                modo: ModoRedeAplicar::Politica,
                prazo_reversao_s,
                diferenca_sem_risco_trancar,
                ..
            } => {
                if *diferenca_sem_risco_trancar != Some(true) || prazo_reversao_s.is_some() {
                    return Err(negar(
                        "admin_sessao só pode aplicar politica de rede sem risco de trancar acesso (sem duas fases).",
                    ));
                }
                Ok(true)
            }
            AcaoAjudante::RedeAplicar {
                modo: ModoRedeAplicar::BloqueioDelta,
                itens,
                lote_rel,
                ..
            } => {
                if lote_rel.is_some() {
                    return Err(negar(
                        "admin_sessao não aceita lote_rel amplo em bloqueio_delta; exige Nível 3.",
                    ));
                }
                let Some(dados) = itens else {
                    return Err(ErroProtocolo::invalido(
                        "rede.bloqueio_delta_vazio",
                        "bloqueio_delta sob admin_sessao exige itens explícitos.",
                    )
                    .com_regra("C3-31.1"));
                };
                for item in &dados.adicionar {
                    let cidr = parsear_cidr(&item.cidr)?;
                    if !cidr_especifico_bloqueio_delta(&cidr) {
                        return Err(negar(
                            "admin_sessao aceita apenas IPv4 >= /24 ou IPv6 >= /48 em bloqueio_delta.",
                        ));
                    }
                    if cidr_cobre_faixa_privada_ou_reservada(&cidr) {
                        return Err(negar(
                            "admin_sessao não pode bloquear faixa privada ou reservada (R12).",
                        ));
                    }
                    let Some(prazo) = item.prazo_s else {
                        return Err(negar(
                            "admin_sessao não permite bloqueio permanente (prazo_s <= 7 dias obrigatório).",
                        ));
                    };
                    if prazo == 0 || prazo > PRAZO_MAX_BLOQUEIO_DELTA_ADMIN_SESSAO_S {
                        return Err(negar(
                            "admin_sessao exige prazo_s em 1..=604800 s (<= 7 dias).",
                        ));
                    }
                }
                for rem in &dados.remover {
                    let cidr = parsear_cidr(rem)?;
                    if !cidr_especifico_bloqueio_delta(&cidr)
                        || cidr_cobre_faixa_privada_ou_reservada(&cidr)
                    {
                        return Err(negar(
                            "admin_sessao só pode remover bloqueio específico público (IPv4 >= /24 ou IPv6 >= /48).",
                        ));
                    }
                }
                Ok(true)
            }
            AcaoAjudante::RedeConfirmar { .. } => {
                if !ctx.alteracao_rede_aberta_n3 {
                    return Err(negar(
                        "rede_confirmar sob admin_sessao exige alteração previamente aberta com Nível 3.",
                    ));
                }
                Ok(true)
            }
            AcaoAjudante::RedeLer { .. } => Ok(true),
            _ => Err(negar(
                "admin_sessao é restrita a rede_aplicar (politica segura / bloqueio_delta), rede_confirmar e rede_ler.",
            )),
        },
        OrigemAutorizacaoAjudante::VigiaRede => match req.acao {
            AcaoAjudante::RedeAplicar {
                modo: ModoRedeAplicar::BloqueioAuto,
                ..
            } => Ok(true),
            _ => Err(negar(
                "vigia_rede é restrita exclusivamente a rede_aplicar modo bloqueio_auto.",
            )),
        },
        OrigemAutorizacaoAjudante::ColetaRede => match req.acao {
            AcaoAjudante::RedeLer {
                escopo: EscopoRedeLer::Contadores | EscopoRedeLer::Estado,
            } => Ok(false), // C3-31.3: única exceção com grava_ajudante_operacoes = false!
            _ => Err(negar(
                "coleta_rede é restrita estritamente a rede_ler nos escopos contadores e estado.",
            )),
        },
    }
}

fn validar_parametros_acao(
    req: &RequisicaoAjudante,
    ctx: &ContextoValidacaoAjudante,
) -> Result<Option<String>, ErroProtocolo> {
    match &req.acao {
        AcaoAjudante::UsuarioCriar {
            usuario_so,
            grupo_principal,
            nome_exibicao_sanitizado,
        } => {
            validar_usuario_so(usuario_so)?;
            if let Some(grupo) = grupo_principal {
                validar_grupo_principal(grupo, usuario_so)?;
            }
            validar_nome_exibicao_sanitizado(nome_exibicao_sanitizado)?;
            Ok(None)
        }
        AcaoAjudante::UsuarioSuspenderOuReativar { usuario_so, .. } => {
            validar_usuario_so(usuario_so)?;
            Ok(None)
        }
        AcaoAjudante::AreaCriarOuArquivar {
            area_id, raiz_rel, ..
        } => {
            validar_area_id(area_id)?;
            validar_raiz_rel(raiz_rel)?;
            Ok(None)
        }
        AcaoAjudante::AreaAplicarAcessos {
            area_id,
            raiz_rel,
            usuarios_rw,
            usuarios_ro,
        } => {
            validar_area_id(area_id)?;
            validar_raiz_rel(raiz_rel)?;
            for u in usuarios_rw.iter().chain(usuarios_ro.iter()) {
                validar_usuario_so(u)?;
            }
            Ok(None)
        }
        AcaoAjudante::AppUnidadeGerir {
            app_slug,
            memoria_max_mb,
            cpu_quota_pct,
            ..
        } => {
            let unidade = nome_unidade_app_permitida(app_slug)?;
            if !ctx.apps_autorizados_pasta.iter().any(|s| s == app_slug) {
                return Err(ErroProtocolo::proibido(
                    "ajudante.app_nao_autorizado",
                    "App não consta na pasta autorizada de apps configurada no ajudante.",
                )
                .com_regra("C3-29.3.5"));
            }
            if let Some(mem) = memoria_max_mb
                && *mem == 0
            {
                return Err(ErroProtocolo::invalido(
                    "ajudante.limite_invalido",
                    "memoria_max_mb deve ser maior que zero.",
                ));
            }
            if let Some(cpu) = cpu_quota_pct
                && *cpu == 0
            {
                return Err(ErroProtocolo::invalido(
                    "ajudante.limite_invalido",
                    "cpu_quota_pct deve ser maior que zero.",
                ));
            }
            Ok(Some(unidade))
        }
        AcaoAjudante::PacoteInstalarAllowlist { pacotes } => {
            validar_pacotes_allowlist(pacotes, &ctx.allowlist_pacotes)?;
            Ok(None)
        }
        AcaoAjudante::AtualizacaoAplicarAssinada {
            artefato_rel,
            assinatura_rel,
            versao_alvo,
            modo,
        } => {
            validar_caminho_relativo_seguro(artefato_rel, "atualizacao.caminho_invalido")?;
            validar_caminho_relativo_seguro(assinatura_rel, "atualizacao.caminho_invalido")?;
            validar_transicao_versao_atualizacao(
                &ctx.versao_nucleo_atual,
                versao_alvo,
                *modo,
                &ctx.versoes_mantidas_rollback,
            )?;
            Ok(None)
        }
        AcaoAjudante::IsolamentoConferir { .. } => Ok(None),
        AcaoAjudante::ProxyWarpGerir { modo, forcar_admin } => {
            validar_cooldown_warp(*modo, *forcar_admin, req.origem_autorizacao, ctx)?;
            Ok(Some("orq-proxy-warp.service".to_owned()))
        }
        AcaoAjudante::NavegadorRuntimeGerir {
            versao,
            sha256_esperado,
            ..
        } => {
            validar_versao_runtime(versao)?;
            if !eh_hex_64(sha256_esperado) {
                return Err(ErroProtocolo::invalido(
                    "ajudante.sha256_invalido",
                    "sha256_esperado deve conter exatamente 64 dígitos hexadecimais.",
                )
                .com_regra("C3-29.3.10"));
            }
            Ok(None)
        }
        AcaoAjudante::ReceitaAplicar { receita_id, .. } => {
            if !RECEITAS_PERMITIDAS_EM_RECEITA_APLICAR.contains(&receita_id.as_str()) {
                return Err(ErroProtocolo::proibido(
                    "ajudante.receita_nao_permitida",
                    "Receita fora da lista fechada de receita_aplicar (não pode contornar operações especializadas).",
                )
                .com_regra("C3-29.3.11"));
            }
            Ok(None)
        }
        AcaoAjudante::BordaEnderecoGerir {
            troca_id,
            portal,
            apps,
            publicados,
            prazo_reversao_s,
            ..
        } => {
            validar_id_curto(troca_id, "borda.troca_id_invalido")?;
            if *prazo_reversao_s == 0 || *prazo_reversao_s > MAX_PRAZO_REVERSAO_BORDA_S {
                return Err(ErroProtocolo::invalido(
                    "borda.prazo_reversao_invalido",
                    "prazo_reversao_s da borda deve ficar entre 1 e 180 segundos.",
                )
                .com_regra("C3-29.3.12"));
            }
            validar_tripla_hostnames_borda(portal, apps, publicados)?;
            Ok(None)
        }
        AcaoAjudante::RedeAplicar {
            modo,
            versao,
            documento_rel,
            hash_sha256,
            prazo_reversao_s,
            diferenca_sem_risco_trancar,
            itens,
            lote_rel,
            adicionar,
            ligar,
            desligar,
        } => {
            validar_rede_aplicar(
                *modo,
                *versao,
                documento_rel.as_deref(),
                hash_sha256.as_deref(),
                *prazo_reversao_s,
                *diferenca_sem_risco_trancar,
                itens.as_ref(),
                lote_rel.as_deref(),
                adicionar.as_deref(),
                ligar.as_deref(),
                desligar.as_deref(),
                ctx,
            )?;
            Ok(None)
        }
        AcaoAjudante::RedeConfirmar {
            alteracao_id,
            acao,
            origem,
        } => {
            validar_id_curto(alteracao_id, "rede.alteracao_id_invalido")?;
            if *acao == AcaoRedeConfirmar::Confirmar
                && let Some(orig_str) = origem.as_deref()
            {
                let ip: IpAddr = orig_str.trim().parse().map_err(|_| {
                    ErroProtocolo::invalido(
                        "rede.origem_prova_invalida",
                        "Endereço de origem da prova de acesso é inválido.",
                    )
                    .com_regra("C11-36.2")
                })?;
                if ip_privado_ou_reservado(ip) {
                    return Err(ErroProtocolo::invalido(
                        "rede.origem_prova_invalida",
                        "Origem em faixa reservada ou local não é aceita como prova de acesso.",
                    )
                    .com_regra("C11-36.2"));
                }
            }
            Ok(None)
        }
        AcaoAjudante::RedeLer { .. } => Ok(None),
    }
}

fn validar_grupo_principal(grupo: &str, usuario_so: &str) -> Result<(), ErroProtocolo> {
    if GRUPOS_SO_PRIVILEGIADOS.contains(&grupo) {
        return Err(ErroProtocolo::proibido(
            "ajudante.grupo_privilegiado_proibido",
            "Membro nunca pode ser vinculado a grupo privilegiado do sistema.",
        )
        .com_regra("C3-29.3.1"));
    }
    if grupo.starts_with("orq-area-") || grupo != usuario_so {
        return Err(ErroProtocolo::proibido(
            "ajudante.grupo_principal_invalido",
            "grupo_principal deve coincidir exatamente com usuario_so (nunca orq-area-* nem outro grupo).",
        )
        .com_regra("C3-29.3.1"));
    }
    validar_usuario_so(grupo)
}

fn validar_nome_exibicao_sanitizado(nome: &str) -> Result<(), ErroProtocolo> {
    let limpo = nome.trim();
    let qtd = limpo.chars().count();
    if !(1..=120).contains(&qtd)
        || limpo.bytes().any(|b| {
            b < 0x20
                || b == 0x7f
                || matches!(b, b':' | b',' | b';' | b'`' | b'$' | b'|' | b'&' | b'\\')
        })
    {
        return Err(ErroProtocolo::invalido(
            "ajudante.nome_exibicao_invalido",
            "Nome de exibição sanitizado vazio, longo demais ou com caractere proibido.",
        )
        .com_regra("C3-29.3.1"));
    }
    Ok(())
}

/// Valida `app_slug` (`^[a-z0-9][a-z0-9-]{0,31}$`) e devolve o único template systemd aceito
/// (`orq-app@<slug>.service`, `C3-29.3.5`).
pub fn nome_unidade_app_permitida(app_slug: &str) -> Result<String, ErroProtocolo> {
    let bytes = app_slug.as_bytes();
    if !(1..=32).contains(&bytes.len()) {
        return Err(ErroProtocolo::proibido(
            "ajudante.app_slug_invalido",
            "Slug de app deve ter entre 1 e 32 caracteres.",
        )
        .com_regra("C3-29.3.5"));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ErroProtocolo::proibido(
            "ajudante.app_slug_invalido",
            "Slug de app aceita apenas [a-z0-9-], sem nomes de unidade ou metacaracteres.",
        )
        .com_regra("C3-29.3.5"));
    }
    if matches!(
        app_slug,
        "sshd" | "systemd-journald" | "orquestrador-servico" | "orquestrador-ajudante"
    ) {
        return Err(ErroProtocolo::proibido(
            "ajudante.unidade_nao_permitida",
            "Nome reservado de serviço do sistema recusado em app_unidade_gerir.",
        )
        .com_regra("C3-29.3.5"));
    }
    Ok(format!("orq-app@{app_slug}.service"))
}

/// Verifica se um nome completo de unidade systemd pertence ao template fixo `orq-app@<slug>.service`.
pub fn validar_unidade_template_app(unidade: &str) -> Result<String, ErroProtocolo> {
    let Some(slug) = unidade
        .strip_prefix("orq-app@")
        .and_then(|r| r.strip_suffix(".service"))
    else {
        return Err(ErroProtocolo::proibido(
            "ajudante.unidade_nao_permitida",
            "Apenas o template orq-app@<slug>.service é permitido.",
        )
        .com_regra("C3-29.3.5"));
    };
    nome_unidade_app_permitida(slug)
}

/// Valida lista de pacotes em `pacote_instalar_allowlist` (`C3-29.3.6`):
/// `1..=20` itens, sem `-` inicial, sem `/`, `^[a-z0-9][a-z0-9+.-]{1,63}$` e presentes na allowlist.
pub fn validar_pacotes_allowlist(
    pacotes: &[String],
    allowlist_estatica: &[String],
) -> Result<(), ErroProtocolo> {
    if pacotes.is_empty() || pacotes.len() > MAX_PACOTES_ALLOWLIST_CHAMADA {
        return Err(ErroProtocolo::invalido(
            "ajudante.pacotes_quantidade_invalida",
            "pacote_instalar_allowlist exige entre 1 e 20 pacotes por chamada.",
        )
        .com_regra("C3-29.3.6"));
    }
    let permitidos: HashSet<&str> = allowlist_estatica.iter().map(String::as_str).collect();
    for pkg in pacotes {
        let bytes = pkg.as_bytes();
        if !(2..=64).contains(&bytes.len())
            || pkg.starts_with('-')
            || pkg.contains('/')
            || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            || !bytes[1..].iter().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || *b == b'+'
                    || *b == b'.'
                    || *b == b'-'
            })
        {
            return Err(ErroProtocolo::proibido(
                "ajudante.pacote_nao_permitido",
                "Nome de pacote inválido ou contendo flag/caminho proibido.",
            )
            .com_regra("C3-29.3.6"));
        }
        if !permitidos.contains(pkg.as_str()) {
            return Err(ErroProtocolo::proibido(
                "ajudante.pacote_nao_permitido",
                "Pacote ausente da allowlist estática do ajudante.",
            )
            .com_regra("C3-29.3.6")
            .com_detalhes(json!({ "pacote": pkg })));
        }
    }
    Ok(())
}

// =========================================================================
// C3-32 — Comparação SemVer estritamente crescente (anti-downgrade)
// =========================================================================

/// Versão semântica SemVer 2.0.0 (`major.minor.patch[-pre]`) com ordenação estrita (`C3-32.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_release: Option<String>,
}

impl SemVer {
    pub fn parsear(cru: &str) -> Result<Self, ErroProtocolo> {
        let s = cru.trim();
        if s.is_empty() || s.len() > 64 || s.contains('+') {
            return Err(ErroProtocolo::invalido(
                "atualizacao.versao_invalida",
                "Versão SemVer inválida.",
            )
            .com_regra("C3-32.3"));
        }
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => {
                if p.is_empty()
                    || !p.split('.').all(|id| {
                        !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    return Err(ErroProtocolo::invalido(
                        "atualizacao.versao_invalida",
                        "Identificador pre-release SemVer inválido.",
                    )
                    .com_regra("C3-32.3"));
                }
                (c, Some(p.to_owned()))
            }
            None => (s, None),
        };
        let mut partes = core.split('.');
        let (Some(a), Some(b), Some(c), None) =
            (partes.next(), partes.next(), partes.next(), partes.next())
        else {
            return Err(ErroProtocolo::invalido(
                "atualizacao.versao_invalida",
                "Versão deve seguir o formato MAJOR.MINOR.PATCH.",
            )
            .com_regra("C3-32.3"));
        };
        let major = parsear_num_semver(a)?;
        let minor = parsear_num_semver(b)?;
        let patch = parsear_num_semver(c)?;
        Ok(Self {
            major,
            minor,
            patch,
            pre_release: pre,
        })
    }
}

fn parsear_num_semver(seg: &str) -> Result<u64, ErroProtocolo> {
    if seg.is_empty() || (seg.len() > 1 && seg.starts_with('0')) {
        return Err(ErroProtocolo::invalido(
            "atualizacao.versao_invalida",
            "Componente numérico SemVer inválido (zero à esquerda proibido).",
        )
        .com_regra("C3-32.3"));
    }
    seg.parse::<u64>().map_err(|_| {
        ErroProtocolo::invalido(
            "atualizacao.versao_invalida",
            "Componente numérico SemVer inválido.",
        )
        .com_regra("C3-32.3")
    })
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre_release, &other.pre_release) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => comparar_pre_release(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn comparar_pre_release(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Valida transição de versão em `atualizacao_aplicar_assinada` (`C3-32.3`):
/// - `atualizar`: exige `versao_alvo > versao_atual` (`409 atualizacao.downgrade_recusado`);
/// - `voltar`: exige `versao_alvo` presente nas últimas 3 versões mantidas e diferente da atual.
pub fn validar_transicao_versao_atualizacao(
    versao_atual: &str,
    versao_alvo: &str,
    modo: ModoAtualizacao,
    versoes_mantidas: &[String],
) -> Result<(), ErroProtocolo> {
    let atual = SemVer::parsear(versao_atual)?;
    let alvo = SemVer::parsear(versao_alvo)?;
    match modo {
        ModoAtualizacao::Atualizar => {
            if alvo <= atual {
                return Err(ErroProtocolo::conflito(
                    "atualizacao.downgrade_recusado",
                    "Em modo atualizar, versao_alvo deve ser estritamente maior que a versão atual.",
                )
                .com_regra("C3-32.3"));
            }
            Ok(())
        }
        ModoAtualizacao::Voltar => {
            let mantidas_limitadas = versoes_mantidas
                .iter()
                .take(MAX_VERSOES_MANTIDAS_ROLLBACK)
                .any(|v| v == versao_alvo);
            if !mantidas_limitadas || alvo >= atual {
                return Err(ErroProtocolo::conflito(
                    "atualizacao.versao_rollback_indisponivel",
                    "Em modo voltar, versao_alvo deve constar entre as últimas 3 versões assinadas mantidas.",
                )
                .com_regra("C3-32.3"));
            }
            Ok(())
        }
    }
}

// =========================================================================
// Validadores auxiliares de WARP, Rede (CIDR / R12 / unidades) e Borda
// =========================================================================

fn validar_cooldown_warp(
    modo: ModoProxyWarp,
    forcar_admin: bool,
    origem: OrigemAutorizacaoAjudante,
    ctx: &ContextoValidacaoAjudante,
) -> Result<(), ErroProtocolo> {
    if forcar_admin && origem == OrigemAutorizacaoAjudante::Nivel3Direto {
        return Ok(());
    }
    match modo {
        ModoProxyWarp::Reiniciar => {
            if let Some(ultimo) = ctx.ultimo_warp_reinicio_em {
                let decorrido = ctx.agora_s.saturating_sub(ultimo);
                if decorrido < 0 {
                    return Err(ErroProtocolo::muitas_requisicoes(
                        "proxy.cooldown_reiniciar",
                        "Relógio recuado em relação ao último reinício WARP; cooldown mantido fail-closed.",
                        COOLDOWN_WARP_REINICIAR_S,
                    )
                    .com_regra("C3-31.1"));
                }
                let decorrido_u64 = u64::try_from(decorrido).unwrap_or(0);
                if decorrido_u64 < COOLDOWN_WARP_REINICIAR_S {
                    let falta = COOLDOWN_WARP_REINICIAR_S
                        .saturating_sub(decorrido_u64)
                        .max(1);
                    return Err(ErroProtocolo::muitas_requisicoes(
                        "proxy.cooldown_reiniciar",
                        "Cooldown soberano de 5 minutos ativo para reiniciar o proxy WARP.",
                        falta,
                    )
                    .com_regra("C3-31.1"));
                }
            }
        }
        ModoProxyWarp::Recadastrar => {
            if let Some(ultimo) = ctx.ultimo_warp_recadastro_em {
                let decorrido = ctx.agora_s.saturating_sub(ultimo);
                if decorrido < 0 {
                    return Err(ErroProtocolo::muitas_requisicoes(
                        "proxy.cooldown_recadastro",
                        "Relógio recuado em relação ao último recadastro WARP; cooldown mantido fail-closed.",
                        COOLDOWN_WARP_RECADASTRAR_S,
                    )
                    .com_regra("C3-31.1"));
                }
                let decorrido_u64 = u64::try_from(decorrido).unwrap_or(0);
                if decorrido_u64 < COOLDOWN_WARP_RECADASTRAR_S {
                    let falta = COOLDOWN_WARP_RECADASTRAR_S
                        .saturating_sub(decorrido_u64)
                        .max(1);
                    return Err(ErroProtocolo::muitas_requisicoes(
                        "proxy.cooldown_recadastro",
                        "Cooldown soberano de 6 horas (21.600 s) ativo para recadastrar o proxy WARP.",
                        falta,
                    )
                    .com_regra("C3-31.1"));
                }
            }
        }
        ModoProxyWarp::Iniciar | ModoProxyWarp::Parar => {}
    }
    Ok(())
}

fn validar_versao_runtime(versao: &str) -> Result<(), ErroProtocolo> {
    let bytes = versao.as_bytes();
    if !(1..=32).contains(&bytes.len())
        || !bytes[0].is_ascii_digit()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'-' || *b == b'_')
    {
        return Err(ErroProtocolo::invalido(
            "ajudante.versao_runtime_invalida",
            "Versão de runtime de navegador inválida.",
        )
        .com_regra("C3-29.3.10"));
    }
    Ok(())
}

fn validar_id_curto(id: &str, codigo: &str) -> Result<(), ErroProtocolo> {
    let bytes = id.as_bytes();
    if !(1..=128).contains(&bytes.len())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(ErroProtocolo::invalido(
            codigo,
            "Identificador deve conter entre 1 e 128 caracteres [A-Za-z0-9_-].",
        ));
    }
    Ok(())
}

fn validar_tripla_hostnames_borda(
    portal: &str,
    apps: &str,
    publicados: &str,
) -> Result<(), ErroProtocolo> {
    let hosts = [portal, apps, publicados];
    let mut vistos = HashSet::new();
    for h in hosts {
        if !(3..=253).contains(&h.len())
            || h != h.to_ascii_lowercase()
            || !h.contains('.')
            || h.parse::<IpAddr>().is_ok()
            || host_interno(h)
            || !h.split('.').all(|rotulo| {
                !rotulo.is_empty()
                    && rotulo.len() <= 63
                    && !rotulo.starts_with('-')
                    && !rotulo.ends_with('-')
                    && rotulo
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err(ErroProtocolo::invalido(
                "hospedagem.dominios_nao_distintos",
                "Hostname de borda inválido ou interno.",
            )
            .com_regra("C8-18"));
        }
        if !vistos.insert(h) {
            return Err(ErroProtocolo::invalido(
                "hospedagem.dominios_nao_distintos",
                "Os três domínios de borda (portal, apps, publicados) devem ser mutuamente distintos.",
            )
            .com_regra("C8-18"));
        }
    }
    Ok(())
}

/// CIDR parseado e normalizado para validações de rede do `ajudante` (`C11-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrValidado {
    V4 { rede: Ipv4Addr, prefixo: u8 },
    V6 { rede: Ipv6Addr, prefixo: u8 },
}

/// Parseia estritamente um CIDR IPv4 ou IPv6, rejeitando `/0` e sintaxe inválida.
pub fn parsear_cidr(cru: &str) -> Result<CidrValidado, ErroProtocolo> {
    let Some((ip_str, pref_str)) = cru.trim().split_once('/') else {
        return Err(ErroProtocolo::invalido(
            "rede.cidr_invalido",
            "CIDR deve estar no formato <ip>/<prefixo>.",
        )
        .com_regra("C11-36.1"));
    };
    let ip: IpAddr = ip_str.parse().map_err(|_| {
        ErroProtocolo::invalido("rede.cidr_invalido", "Endereço IP inválido no CIDR.")
            .com_regra("C11-36.1")
    })?;
    let prefixo: u8 = pref_str.parse().map_err(|_| {
        ErroProtocolo::invalido("rede.cidr_invalido", "Prefixo CIDR inválido.")
            .com_regra("C11-36.1")
    })?;
    if prefixo == 0 {
        return Err(ErroProtocolo::invalido(
            "rede.cidr_invalido",
            "Prefixo /0 é estritamente proibido.",
        )
        .com_regra("C11-37.2"));
    }
    match ip {
        IpAddr::V4(v4) => {
            if prefixo > 32 {
                return Err(ErroProtocolo::invalido(
                    "rede.cidr_invalido",
                    "Prefixo IPv4 deve ficar em 1..=32.",
                )
                .com_regra("C11-36.1"));
            }
            let mask = (!0u32)
                .checked_shl(32u32.saturating_sub(u32::from(prefixo)))
                .unwrap_or(0);
            let rede = Ipv4Addr::from(u32::from(v4) & mask);
            Ok(CidrValidado::V4 { rede, prefixo })
        }
        IpAddr::V6(v6) => {
            if prefixo > 128 {
                return Err(ErroProtocolo::invalido(
                    "rede.cidr_invalido",
                    "Prefixo IPv6 deve ficar em 1..=128.",
                )
                .com_regra("C11-36.1"));
            }
            let mask = (!0u128)
                .checked_shl(128u32.saturating_sub(u32::from(prefixo)))
                .unwrap_or(0);
            let rede = Ipv6Addr::from(u128::from(v6) & mask);
            Ok(CidrValidado::V6 { rede, prefixo })
        }
    }
}

fn cidr_especifico_bloqueio_delta(cidr: &CidrValidado) -> bool {
    match cidr {
        CidrValidado::V4 { prefixo, .. } => *prefixo >= 24,
        CidrValidado::V6 { prefixo, .. } => *prefixo >= 48,
    }
}

fn cidr_permitido_bloqueio_auto(cidr: &CidrValidado) -> bool {
    match cidr {
        CidrValidado::V4 { prefixo, .. } => *prefixo == 32,
        CidrValidado::V6 { prefixo, .. } => (64..=128).contains(prefixo),
    }
}

fn cidr_cobre_faixa_privada_ou_reservada(cidr: &CidrValidado) -> bool {
    match *cidr {
        CidrValidado::V4 { rede, prefixo } => {
            let inicio = u32::from(rede);
            let host_bits = 32u32.saturating_sub(u32::from(prefixo));
            let fim = if host_bits >= 32 {
                u32::MAX
            } else {
                inicio | ((1u32 << host_bits) - 1)
            };
            if ipv4_privado_ou_reservado(Ipv4Addr::from(inicio))
                || ipv4_privado_ou_reservado(Ipv4Addr::from(fim))
            {
                return true;
            }
            // Sobreposição explícita com blocos reservados RFC 6890
            const RESERVADOS_V4: [(u32, u32); 13] = [
                (0x0000_0000, 0x00ff_ffff), // 0.0.0.0/8
                (0x0a00_0000, 0x0aff_ffff), // 10.0.0.0/8
                (0x6440_0000, 0x647f_ffff), // 100.64.0.0/10
                (0x7f00_0000, 0x7fff_ffff), // 127.0.0.0/8
                (0xa9fe_0000, 0xa9fe_ffff), // 169.254.0.0/16
                (0xac10_0000, 0xac1f_ffff), // 172.16.0.0/12
                (0xc000_0000, 0xc000_00ff), // 192.0.0.0/24
                (0xc000_0200, 0xc000_02ff), // 192.0.2.0/24
                (0xc058_6300, 0xc058_63ff), // 192.88.99.0/24
                (0xc0a8_0000, 0xc0a8_ffff), // 192.168.0.0/16
                (0xc612_0000, 0xc613_ffff), // 198.18.0.0/15
                (0xc633_6400, 0xc633_64ff), // 198.51.100.0/24
                (0xcb00_7100, 0xcb00_71ff), // 203.0.113.0/24
            ];
            RESERVADOS_V4
                .iter()
                .any(|&(r_ini, r_fim)| inicio <= r_fim && fim >= r_ini)
                || fim >= 0xe000_0000
        }
        CidrValidado::V6 { rede, prefixo } => {
            let inicio = u128::from(rede);
            let host_bits = 128u32.saturating_sub(u32::from(prefixo));
            let fim = if host_bits >= 128 {
                u128::MAX
            } else {
                inicio | ((1u128 << host_bits) - 1)
            };
            ip_privado_ou_reservado(IpAddr::V6(Ipv6Addr::from(inicio)))
                || ip_privado_ou_reservado(IpAddr::V6(Ipv6Addr::from(fim)))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validar_rede_aplicar(
    modo: ModoRedeAplicar,
    versao: Option<u64>,
    documento_rel: Option<&str>,
    hash_sha256: Option<&str>,
    prazo_reversao_s: Option<u64>,
    diferenca_sem_risco_trancar: Option<bool>,
    itens: Option<&ItensBloqueioDelta>,
    lote_rel: Option<&str>,
    adicionar: Option<&[ItemBloqueioAuto]>,
    ligar: Option<&[String]>,
    desligar: Option<&[String]>,
    ctx: &ContextoValidacaoAjudante,
) -> Result<(), ErroProtocolo> {
    match modo {
        ModoRedeAplicar::Politica => {
            if itens.is_some()
                || lote_rel.is_some()
                || adicionar.is_some()
                || ligar.is_some()
                || desligar.is_some()
            {
                return Err(ErroProtocolo::invalido(
                    "ajudante.campo_incompativel_modo",
                    "Campos incompatíveis com rede_aplicar modo politica.",
                )
                .com_regra("C11-36.1"));
            }
            if versao.is_none() {
                return Err(ErroProtocolo::invalido(
                    "rede.politica_versao_ausente",
                    "rede_aplicar modo politica exige versao.",
                ));
            }
            let doc = documento_rel.ok_or_else(|| {
                ErroProtocolo::invalido(
                    "rede.documento_rel_ausente",
                    "rede_aplicar modo politica exige documento_rel.",
                )
            })?;
            validar_caminho_relativo_seguro(doc, "rede.documento_rel_invalido")?;
            let hash = hash_sha256.ok_or_else(|| {
                ErroProtocolo::invalido(
                    "rede.hash_ausente",
                    "rede_aplicar modo politica exige hash_sha256.",
                )
            })?;
            if !eh_hex_64(hash) {
                return Err(ErroProtocolo::invalido(
                    "rede.hash_invalido",
                    "hash_sha256 da política deve conter 64 dígitos hexadecimais.",
                ));
            }
            if prazo_reversao_s.is_none() && diferenca_sem_risco_trancar != Some(true) {
                return Err(ErroProtocolo::conflito(
                    "rede.exige_duas_fases",
                    "Alteração de política com risco de trancar acesso exige prazo_reversao_s.",
                )
                .com_regra("C11-36.1"));
            }
            Ok(())
        }
        ModoRedeAplicar::BloqueioDelta => {
            if versao.is_some()
                || documento_rel.is_some()
                || prazo_reversao_s.is_some()
                || diferenca_sem_risco_trancar.is_some()
                || adicionar.is_some()
                || ligar.is_some()
                || desligar.is_some()
            {
                return Err(ErroProtocolo::invalido(
                    "ajudante.campo_incompativel_modo",
                    "Campos incompatíveis com rede_aplicar modo bloqueio_delta.",
                )
                .com_regra("C11-36.1"));
            }
            match (itens, lote_rel) {
                (Some(dados), None) => {
                    // C11-36.1 (DeepSeek 1214 #27): `hash_sha256` só acompanha `lote_rel`;
                    // com `itens` no quadro ele é campo incompatível.
                    if hash_sha256.is_some() {
                        return Err(ErroProtocolo::invalido(
                            "ajudante.campo_incompativel_modo",
                            "hash_sha256 só é aceito com lote_rel em rede_aplicar modo bloqueio_delta.",
                        )
                        .com_regra("C11-36.1"));
                    }
                    let total_itens = dados.adicionar.len().saturating_add(dados.remover.len());
                    if total_itens == 0 || total_itens > MAX_ITENS_BLOQUEIO_DELTA_QUADRO {
                        return Err(ErroProtocolo::invalido(
                            "rede.bloqueio_delta_limite",
                            "bloqueio_delta no quadro aceita de 1 a 256 itens.",
                        )
                        .com_regra("C11-36.1"));
                    }
                    if ctx
                        .total_bloqueios_ativos
                        .saturating_add(dados.adicionar.len())
                        > MAX_BLOQUEIOS_GLOBAIS
                    {
                        return Err(ErroProtocolo::conflito(
                            "rede.bloqueios_maximo",
                            "Teto global de 65.536 bloqueios ativos excedido.",
                        )
                        .com_regra("C11-36.1"));
                    }
                    for item in &dados.adicionar {
                        let cidr = parsear_cidr(&item.cidr)?;
                        if !cidr_especifico_bloqueio_delta(&cidr) {
                            return Err(ErroProtocolo::invalido(
                                "rede.bloqueio_amplo_exige_politica",
                                "bloqueio_delta aceita apenas IPv4 >= /24 ou IPv6 >= /48.",
                            )
                            .com_regra("C11-36.1"));
                        }
                        if cidr_cobre_faixa_privada_ou_reservada(&cidr) {
                            return Err(ErroProtocolo::conflito(
                                "rede.bloqueio_faixa_reservada",
                                "Faixa privada ou reservada não pode ser bloqueada (R12).",
                            )
                            .com_regra("C11-37.2"));
                        }
                    }
                    for rem in &dados.remover {
                        let _ = parsear_cidr(rem)?;
                    }
                    Ok(())
                }
                (None, Some(lote)) => {
                    validar_caminho_relativo_seguro(lote, "rede.lote_rel_invalido")?;
                    let hash = hash_sha256.ok_or_else(|| {
                        ErroProtocolo::invalido(
                            "rede.hash_ausente",
                            "lote_rel em bloqueio_delta exige hash_sha256.",
                        )
                    })?;
                    if !eh_hex_64(hash) {
                        return Err(ErroProtocolo::invalido(
                            "rede.hash_invalido",
                            "hash_sha256 do lote deve conter 64 dígitos hexadecimais.",
                        ));
                    }
                    Ok(())
                }
                _ => Err(ErroProtocolo::invalido(
                    "rede.bloqueio_delta_invalido",
                    "bloqueio_delta deve fornecer exclusivamente itens ou lote_rel.",
                )
                .com_regra("C11-36.1")),
            }
        }
        ModoRedeAplicar::BloqueioAuto => {
            if versao.is_some()
                || documento_rel.is_some()
                || hash_sha256.is_some()
                || prazo_reversao_s.is_some()
                || diferenca_sem_risco_trancar.is_some()
                || itens.is_some()
                || lote_rel.is_some()
                || ligar.is_some()
                || desligar.is_some()
            {
                return Err(ErroProtocolo::invalido(
                    "ajudante.campo_incompativel_modo",
                    "Campos incompatíveis com rede_aplicar modo bloqueio_auto.",
                )
                .com_regra("C11-36.1"));
            }
            let lista = adicionar.ok_or_else(|| {
                ErroProtocolo::invalido(
                    "rede.bloqueio_auto_vazio",
                    "bloqueio_auto exige lista adicionar não vazia.",
                )
            })?;
            if lista.is_empty() || lista.len() > MAX_ITENS_BLOQUEIO_AUTO_CHAMADA {
                return Err(ErroProtocolo::invalido(
                    "rede.bloqueio_auto_limite_chamada",
                    "bloqueio_auto aceita entre 1 e 64 itens por chamada.",
                )
                .com_regra("C11-36.1"));
            }
            if ctx.bloqueios_auto_na_hora.saturating_add(lista.len()) > MAX_ITENS_BLOQUEIO_AUTO_HORA
            {
                return Err(ErroProtocolo::muitas_requisicoes(
                    "rede.bloqueio_auto_limite_hora",
                    "Teto soberano de 600 itens/hora excedido para bloqueio_auto.",
                    60,
                )
                .com_regra("C11-36.1"));
            }
            if ctx.total_bloqueios_ativos.saturating_add(lista.len()) > MAX_BLOQUEIOS_GLOBAIS {
                return Err(ErroProtocolo::conflito(
                    "rede.bloqueios_maximo",
                    "Teto global de 65.536 bloqueios ativos excedido.",
                )
                .com_regra("C11-37.8"));
            }
            for item in lista {
                if item.prazo_s == 0 || item.prazo_s > PRAZO_MAX_BLOQUEIO_AUTO_S {
                    return Err(ErroProtocolo::invalido(
                        "rede.bloqueio_auto_prazo_invalido",
                        "bloqueio_auto exige prazo_s em 1..=86400 s.",
                    )
                    .com_regra("C11-36.1"));
                }
                let cidr = parsear_cidr(&item.cidr)?;
                if !cidr_permitido_bloqueio_auto(&cidr) {
                    return Err(ErroProtocolo::invalido(
                        "rede.bloqueio_auto_prefixo_invalido",
                        "bloqueio_auto aceita exclusivamente /32 em IPv4 ou /64..=/128 em IPv6.",
                    )
                    .com_regra("C11-36.1"));
                }
                if cidr_cobre_faixa_privada_ou_reservada(&cidr) {
                    return Err(ErroProtocolo::conflito(
                        "rede.bloqueio_faixa_reservada",
                        "bloqueio_auto não pode bloquear faixa privada ou reservada (R12).",
                    )
                    .com_regra("C11-36.1"));
                }
            }
            Ok(())
        }
        ModoRedeAplicar::UnidadesContadas => {
            if versao.is_some()
                || documento_rel.is_some()
                || hash_sha256.is_some()
                || prazo_reversao_s.is_some()
                || diferenca_sem_risco_trancar.is_some()
                || itens.is_some()
                || lote_rel.is_some()
                || adicionar.is_some()
            {
                return Err(ErroProtocolo::invalido(
                    "ajudante.campo_incompativel_modo",
                    "Campos incompatíveis com rede_aplicar modo unidades_contadas.",
                )
                .com_regra("C11-36.1"));
            }
            let l = ligar.unwrap_or(&[]);
            let d = desligar.unwrap_or(&[]);
            if l.is_empty() && d.is_empty() {
                return Err(ErroProtocolo::invalido(
                    "rede.unidades_contadas_vazio",
                    "unidades_contadas exige ao menos uma unidade em ligar ou desligar.",
                ));
            }
            for u in l.iter().chain(d.iter()) {
                validar_nome_unidade_contada(u)?;
            }
            Ok(())
        }
    }
}

/// Valida nome de unidade em `unidades_contadas` (`^[a-zA-Z0-9@._-]{1,128}\.(service|scope|slice)$`).
pub fn validar_nome_unidade_contada(unidade: &str) -> Result<(), ErroProtocolo> {
    let base = unidade
        .strip_suffix(".service")
        .or_else(|| unidade.strip_suffix(".scope"))
        .or_else(|| unidade.strip_suffix(".slice"))
        .ok_or_else(|| {
            ErroProtocolo::invalido(
                "rede.unidade_invalida",
                "Unidade deve terminar com .service, .scope ou .slice.",
            )
            .com_regra("C11-36.1")
        })?;
    let bytes = base.as_bytes();
    if !(1..=128).contains(&bytes.len())
        || base.contains("..")
        || !bytes.iter().all(|b| {
            b.is_ascii_alphanumeric() || *b == b'@' || *b == b'.' || *b == b'_' || *b == b'-'
        })
    {
        return Err(ErroProtocolo::invalido(
            "rede.unidade_invalida",
            "Nome de unidade systemd contém caracteres inválidos.",
        )
        .com_regra("C11-36.1"));
    }
    Ok(())
}

// =========================================================================
// C3-30 — Hierarquia OOM e gerador de diretivas systemd confinadas
// =========================================================================

/// Classes de processo da hierarquia de OOM (`C3-30.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClasseOom {
    Servico,
    Ajudante,
    Motor,
    SessaoAgente,
    ComandoFilho,
}

/// Devolve o `OOMScoreAdjust` canônico para cada classe (`-500 < 0 < +200 < +500`, `C3-30.3`).
pub const fn oom_score_adjust(classe: ClasseOom) -> i32 {
    match classe {
        ClasseOom::Servico | ClasseOom::Ajudante => OOM_SERVICO_E_AJUDANTE,
        ClasseOom::Motor => OOM_MOTOR,
        ClasseOom::SessaoAgente => OOM_SESSAO_AGENTE,
        ClasseOom::ComandoFilho => OOM_COMANDO_FILHO,
    }
}

/// Limites de cgroup v2 aplicados às unidades gerenciadas (`C3-30.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitesCgroupUnidade {
    pub memory_max_mb: u32,
    pub cpu_quota_pct: u16,
    pub tasks_max: u32,
}

impl Default for LimitesCgroupUnidade {
    fn default() -> Self {
        Self {
            memory_max_mb: 1024,
            cpu_quota_pct: 200,
            tasks_max: 256,
        }
    }
}

/// Conjunto tipado de diretivas da seção `[Service]` geradas pelo `ajudante` (`C3-30.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiretivasUnidadeSystemd {
    pub nome_unidade: String,
    pub diretivas: Vec<(String, String)>,
}

impl DiretivasUnidadeSystemd {
    /// Renderiza determinísticamente o bloco `[Service]` sem nenhuma interpolação de shell.
    pub fn renderizar_secao_service(&self) -> String {
        let mut linhas = Vec::with_capacity(self.diretivas.len() + 1);
        linhas.push("[Service]".to_owned());
        for (chave, valor) in &self.diretivas {
            linhas.push(format!("{chave}={valor}"));
        }
        linhas.join("\n")
    }

    /// Consulta o valor de uma diretiva específica pelo nome exato.
    pub fn obter(&self, chave: &str) -> Option<&str> {
        self.diretivas
            .iter()
            .find(|(k, _)| k == chave)
            .map(|(_, v)| v.as_str())
    }
}

/// Gera diretivas systemd confinadas obrigatórias para `orq-motor@<usuario_so>.service` (ou
/// `orq-executor@<usuario_so>.service`) conforme `C3-30.1`, incluindo **`IPAccounting=yes`**.
///
/// Exige `raiz_areas_canonica` explícita (absoluta, canônica e fora de diretórios críticos do SO)
/// e valida que cada caminho de área autorizado resida estritamente sob essa raiz, recusando
/// `:`, `%`, `"`, `'`, `\`, travessias e metacaracteres em `BindPaths`.
pub fn gerar_diretivas_unidade_membro(
    papel_unidade: &str,
    usuario_so: &str,
    raiz_areas_canonica: &str,
    caminhos_areas_autorizadas: &[String],
    limites: &LimitesCgroupUnidade,
) -> Result<DiretivasUnidadeSystemd, ErroProtocolo> {
    if papel_unidade != "motor" && papel_unidade != "executor" {
        return Err(ErroProtocolo::invalido(
            "ajudante.papel_unidade_invalido",
            "Papel da unidade do membro deve ser 'motor' ou 'executor'.",
        )
        .com_regra("C3-30.1"));
    }
    validar_usuario_so(usuario_so)?;
    validar_raiz_areas_canonica_bind(raiz_areas_canonica)?;
    if limites.memory_max_mb == 0 || limites.cpu_quota_pct == 0 || limites.tasks_max == 0 {
        return Err(ErroProtocolo::invalido(
            "ajudante.limites_cgroup_invalidos",
            "Limites de cgroup (MemoryMax, CPUQuota, TasksMax) devem ser positivos.",
        )
        .com_regra("C3-30.1"));
    }

    let mut bind_paths = Vec::with_capacity(caminhos_areas_autorizadas.len() + 1);
    bind_paths.push(format!("/home/{usuario_so}"));
    for caminho in caminhos_areas_autorizadas {
        validar_caminho_area_bind(caminho, raiz_areas_canonica)?;
        bind_paths.push(caminho.clone());
    }

    let diretivas = vec![
        ("User".to_owned(), usuario_so.to_owned()),
        ("Group".to_owned(), usuario_so.to_owned()),
        ("NoNewPrivileges".to_owned(), "yes".to_owned()),
        ("RestrictSUIDSGID".to_owned(), "yes".to_owned()),
        ("CapabilityBoundingSet".to_owned(), String::new()),
        ("AmbientCapabilities".to_owned(), String::new()),
        ("ProtectSystem".to_owned(), "strict".to_owned()),
        ("PrivateTmp".to_owned(), "yes".to_owned()),
        ("ProtectKernelTunables".to_owned(), "yes".to_owned()),
        ("ProtectKernelModules".to_owned(), "yes".to_owned()),
        ("ProtectControlGroups".to_owned(), "yes".to_owned()),
        ("ProtectHome".to_owned(), "tmpfs".to_owned()),
        ("BindPaths".to_owned(), bind_paths.join(" ")),
        (
            "MemoryMax".to_owned(),
            format!("{}M", limites.memory_max_mb),
        ),
        ("MemorySwapMax".to_owned(), "0".to_owned()),
        ("CPUQuota".to_owned(), format!("{}%", limites.cpu_quota_pct)),
        ("TasksMax".to_owned(), limites.tasks_max.to_string()),
        ("IPAccounting".to_owned(), "yes".to_owned()),
        (
            "OOMScoreAdjust".to_owned(),
            oom_score_adjust(ClasseOom::Motor).to_string(),
        ),
    ];

    Ok(DiretivasUnidadeSystemd {
        nome_unidade: format!("orq-{papel_unidade}@{usuario_so}.service"),
        diretivas,
    })
}

/// Gera diretivas systemd confinadas para `orq-app@<app_slug>.service` com **`IPAccounting=yes`**
/// (`C3-29.3.5` / `C3-30.1`).
pub fn gerar_diretivas_unidade_app(
    app_slug: &str,
    limites: &LimitesCgroupUnidade,
) -> Result<DiretivasUnidadeSystemd, ErroProtocolo> {
    let nome_unidade = nome_unidade_app_permitida(app_slug)?;
    if limites.memory_max_mb == 0 || limites.cpu_quota_pct == 0 || limites.tasks_max == 0 {
        return Err(ErroProtocolo::invalido(
            "ajudante.limites_cgroup_invalidos",
            "Limites de cgroup da unidade de app devem ser positivos.",
        )
        .com_regra("C3-29.3.5"));
    }

    let diretivas = vec![
        ("NoNewPrivileges".to_owned(), "yes".to_owned()),
        ("RestrictSUIDSGID".to_owned(), "yes".to_owned()),
        ("CapabilityBoundingSet".to_owned(), String::new()),
        ("AmbientCapabilities".to_owned(), String::new()),
        ("ProtectSystem".to_owned(), "strict".to_owned()),
        ("PrivateTmp".to_owned(), "yes".to_owned()),
        ("ProtectHome".to_owned(), "yes".to_owned()),
        ("ProtectKernelTunables".to_owned(), "yes".to_owned()),
        ("ProtectKernelModules".to_owned(), "yes".to_owned()),
        ("ProtectControlGroups".to_owned(), "yes".to_owned()),
        (
            "MemoryMax".to_owned(),
            format!("{}M", limites.memory_max_mb),
        ),
        ("MemorySwapMax".to_owned(), "0".to_owned()),
        ("CPUQuota".to_owned(), format!("{}%", limites.cpu_quota_pct)),
        ("TasksMax".to_owned(), limites.tasks_max.to_string()),
        ("IPAccounting".to_owned(), "yes".to_owned()),
    ];

    Ok(DiretivasUnidadeSystemd {
        nome_unidade,
        diretivas,
    })
}

const RAIZES_PROIBIDAS_BIND: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/run",
    "/boot",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/home",
    "/var/lib/orquestrador",
    "/var/lib/orquestrador-ajudante",
];

fn tem_caractere_proibido_systemd_bind(caminho: &str) -> bool {
    !caminho.starts_with('/')
        || caminho.len() > 256
        || caminho.ends_with('/')
        || caminho.contains("//")
        || caminho.contains('\\')
        || caminho.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b';' | b'`' | b'$' | b':' | b'%' | b'"' | b'\'' | b'|' | b'&'
                )
        })
        || caminho
            .split('/')
            .skip(1)
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn eh_caminho_raiz_proibida_bind(caminho: &str) -> bool {
    RAIZES_PROIBIDAS_BIND
        .iter()
        .any(|p| caminho == *p || caminho.starts_with(&format!("{p}/")))
}

fn validar_raiz_areas_canonica_bind(raiz: &str) -> Result<(), ErroProtocolo> {
    if raiz == "/" || tem_caractere_proibido_systemd_bind(raiz) {
        return Err(ErroProtocolo::invalido(
            "ajudante.raiz_areas_invalida",
            "Raiz canônica de áreas inválida para BindPaths.",
        )
        .com_regra("C3-30.1"));
    }
    if eh_caminho_raiz_proibida_bind(raiz) {
        return Err(ErroProtocolo::proibido(
            "ajudante.raiz_areas_proibida",
            "Raiz de áreas não pode apontar para diretório crítico do sistema.",
        )
        .com_regra("C3-30.1"));
    }
    Ok(())
}

fn validar_caminho_area_bind(
    caminho: &str,
    raiz_areas_canonica: &str,
) -> Result<(), ErroProtocolo> {
    if tem_caractere_proibido_systemd_bind(caminho) {
        return Err(ErroProtocolo::invalido(
            "ajudante.bind_path_invalido",
            "Caminho em BindPaths contém caractere proibido (:, %, \", ', espaços ou travessia).",
        )
        .com_regra("C3-30.1"));
    }
    if eh_caminho_raiz_proibida_bind(caminho) {
        return Err(ErroProtocolo::proibido(
            "ajudante.bind_path_proibido",
            "Caminho em BindPaths não pode apontar para diretório crítico do sistema.",
        )
        .com_regra("C3-30.1"));
    }
    let prefixo = format!("{raiz_areas_canonica}/");
    let Some(rel) = caminho.strip_prefix(&prefixo) else {
        return Err(ErroProtocolo::proibido(
            "ajudante.bind_path_fora_raiz_areas",
            "Caminho em BindPaths deve residir estritamente sob a raiz canônica de áreas.",
        )
        .com_regra("C3-30.1"));
    };
    validar_raiz_rel(rel).map_err(|_| {
        ErroProtocolo::invalido(
            "ajudante.bind_path_invalido",
            "Segmento final da área em BindPaths deve ser um raiz_rel canônico válido.",
        )
        .com_regra("C3-30.1")
    })
}
