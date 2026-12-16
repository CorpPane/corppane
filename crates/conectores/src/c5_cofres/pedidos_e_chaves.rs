#![forbid(unsafe_code)]

//! Domínio puro de pedidos `pedir_chave`, gestão de chaves sem exposição, resolução determinística
//! `orq-chave` e redator automático de segredos (`C5-41` e `C5-42`):
//! - Validação estrita de `pedir_chave` (`nome` em `^[A-Z0-9_]{2,64}$` sem nenhum prefixo reservado
//!   conforme `EP10-11`, `servico` `1..=80`, `pra` `1..=240`, TTL `86_400 s` = `24 h`, zero controles/NUL/`M-73`);
//! - Validação de `guardar_pedido_chave` (`pessoa == pessoa_alvo`, `tipo_ator == pessoa`,
//!   `tela_segura_cm43 == true`; `app_slug.is_none()` → reautenticação do titular + aparelho `>= operacao`;
//!   `app_slug.is_some()` → Nível 3 administrativo + `EscopoCofre::Personalizado { escopo: "app", id: app }`;
//!   `valor` de linha única `1..=8_192` bytes em `Zeroizing<String>`);
//! - `calcular_sufixo_mascarado` exato (`••••<4 últimos chars>` somente se `chars >= 12`, senão `••••••••`)
//!   e `NotificacaoAgenteChaveGuardada` carregando exclusivamente `{ nome, guardada: true }`;
//! - Motor puro de resolução determinística `orq-chave` na ordem fechada
//!   `env → pessoal → restritos (prioridade, id) → time → chave solta`, com resolução recursiva
//!   limitada a profundidade máxima `2`, detecção de ciclos, códigos de saída CLI (`0`/`2`/`3`/`4`),
//!   auditoria sem valores e redator automático (`[SEGREDO_REDIGIDO:<NOME>]`) para literal, Base64
//!   e URL-encoded (`C5-42.4`).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::sync::OnceLock;

use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::c5_cofres::cofres::{
    CofreRegistro, EscopoCofreCadastro, EscopoReferenciaLocal, ProvedorCofre, ReferenciaChave,
    cofre_visivel_para_ator, nome_chave_valido_lexico,
};
use crate::c5_cofres::{
    AtorCofre, ERRO_ACESSO_NEGADO, ERRO_APARELHO_SOMENTE_LEITURA, ERRO_CHAVE_CICLO_REFERENCIA,
    ERRO_CHAVE_COFRE_INCOMPATIVEL, ERRO_CHAVE_NAO_ENCONTRADA, ERRO_CHAVE_NOME_INVALIDO,
    ERRO_CHAVE_PROFUNDIDADE_EXCEDIDA, ERRO_CHAVE_VALOR_INVALIDO, ERRO_CRIPTOGRAFIA_INDISPONIVEL,
    ERRO_PEDIDO_EXPIRADO, ERRO_PEDIDO_INVALIDO, ERRO_PEDIDO_JA_RESOLVIDO,
    ERRO_PEDIDO_TITULAR_DIVERGENTE, ERRO_SO_APPS_PROIBIDO, ERRO_TELA_SEGURA_EXIGIDA,
    ERRO_TESTE_CONEXAO_FALHOU, ErroC5Cofres, EscopoAcessoConta, EscopoAparelho, ProvaNivel3Admin,
    ProvaReautenticacaoTitular, base64_variantes_3_offsets, contem_controle_ou_m73,
    eh_char_controle_ou_m73, exigir_ator_pessoa_completo, identificador_pessoa_valido,
    pessoa_igual, validar_nivel3_administrativo, validar_reautenticacao_titular, validar_slug_app,
};

// ── Constantes normativas C5-41 e C5-42 ──────────────────────────────────────────────────────

/// TTL canônico de um pedido `pedir_chave` (`24 horas` = `86.400 s`, `C5-41.1`).
pub const TTL_PEDIDO_CHAVE_S: i64 = 86_400;

/// Comprimento mínimo e máximo de `nome` em `chaves_cofre` e `pedir_chave` (`^[A-Z0-9_]{2,64}$`).
pub const NOME_CHAVE_MIN: usize = 2;
pub const NOME_CHAVE_MAX: usize = 64;

/// Comprimentos máximos de texto livre de `pedir_chave` (`C5-41.1`).
pub const SERVICO_PEDIDO_MAX_CHARS: usize = 80;
pub const PRA_PEDIDO_MAX_CHARS: usize = 240;
pub const ONDE_PEDIDO_MAX_CHARS: usize = 240;

/// Faixa de tamanho em bytes de `valor` de chave em `guardar_pedido_chave` (`C5-41.2`).
pub const VALOR_CHAVE_MIN_BYTES: usize = 1;
pub const VALOR_CHAVE_MAX_BYTES: usize = 8_192;

/// Profundidade máxima estrita de resolução recursiva de referências (`C5-42.2`).
pub const PROFUNDIDADE_MAX_REFERENCIA: usize = 2;

/// Comprimento mínimo em bytes para registro de segredo no redator automático (`C5-42.4`).
pub const MIN_BYTES_REDACAO_SEGREDO: usize = 8;

/// Sufixo mascarado retornado quando `valor.chars().count() < 12` (`C5-41.2`).
pub const SUFIXO_MASCARADO_CURTO: &str = "••••••••";

// ── Validação de nomes e valores secretos (`C5-41`, `EP10-11`) ──────────────────────────────

/// Valida nome de chave (`^[A-Z0-9_]{2,64}$`).
/// Conforme `EP10-11` (`C5-40.4`, `C5-41.3`), **nenhum prefixo de nome é reservado**.
pub fn validar_nome_chave(nome: &str) -> Result<(), ErroC5Cofres> {
    if !nome_chave_valido_lexico(nome) {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_NOME_INVALIDO,
            "Nome de chave deve seguir estritamente ^[A-Z0-9_]{2,64}$.",
        )
        .com_regra("C5-41.1"));
    }
    Ok(())
}

/// Valor de chave secreta mantido exclusivamente em `Zeroizing<String>`, sem `Serialize` e com
/// `Debug` `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct ValorChaveSecreta {
    valor: Zeroizing<String>,
}

impl fmt::Debug for ValorChaveSecreta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValorChaveSecreta")
            .field("valor", &"[REDACTED]")
            .finish()
    }
}

impl ValorChaveSecreta {
    /// Valida e encapsula um valor secreto de linha única (`1..=8.192` bytes, sem `\r`, `\n` ou NUL).
    pub fn validar(bruto: &str) -> Result<Self, ErroC5Cofres> {
        if bruto.len() < VALOR_CHAVE_MIN_BYTES || bruto.len() > VALOR_CHAVE_MAX_BYTES {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_CHAVE_VALOR_INVALIDO,
                format!(
                    "Valor da chave deve ter entre {VALOR_CHAVE_MIN_BYTES} e {VALOR_CHAVE_MAX_BYTES} bytes."
                ),
            )
            .com_regra("C5-41.2"));
        }
        if bruto.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_CHAVE_VALOR_INVALIDO,
                "Valor da chave deve ser linha única sem \\r, \\n ou byte NUL.",
            )
            .com_regra("C5-41.2"));
        }
        Ok(Self {
            valor: Zeroizing::new(bruto.to_owned()),
        })
    }

    pub fn expor(&self) -> &str {
        self.valor.as_str()
    }
}

/// Calcula o sufixo mascarado exato de `C5-41.2`:
/// `"••••<4 últimos chars>"` somente se `valor.chars().count() >= 12`; caso contrário, `"••••••••"`.
pub fn calcular_sufixo_mascarado(valor: &str) -> String {
    let total = valor.chars().count();
    if total >= 12 {
        let ultimos: String = valor.chars().skip(total - 4).collect();
        format!("••••{ultimos}")
    } else {
        SUFIXO_MASCARADO_CURTO.to_owned()
    }
}

// ── Escopos e tipos de chave (`C5-41`, §8.1 `chaves_cofre`) ─────────────────────────────────

/// Escopo de armazenamento de uma chave em `chaves_cofre` (`§8.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoChave {
    Pessoal,
    Restrito,
    Time,
    App,
}

/// Tipo de valor armazenado em `chaves_cofre` (`§8.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoValorChave {
    SecretoLocal,
    ReferenciaExterna,
}

/// Operação sobre uma chave gerenciada (`C5-41.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperacaoChave {
    Listar,
    Criar,
    Rotacionar,
    Mover,
    Remover,
}

/// Metadado público de chave retornado em `GET /api/v1/conexoes/chaves` (nunca contém valor em claro).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ChavePublica {
    pub id: String,
    pub nome: String,
    pub escopo: EscopoChave,
    pub dono_ou_app_id: String,
    pub cofre_id: String,
    pub tipo_valor: TipoValorChave,
    pub sufixo_mascarado: String,
    pub servico: String,
    pub finalidade: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expira_em: Option<i64>,
    pub criado_em: i64,
    pub rotacionado_em: i64,
}

/// Deriva o `EscopoCofre` HKDF-R13 para cifrar/decifrar uma chave (`C5-41.1`, `C5-41.2`).
pub fn escopo_hkdf_para_chave(
    escopo: EscopoChave,
    dono_ou_app_id: &str,
) -> Result<EscopoCofre, ErroC5Cofres> {
    match escopo {
        EscopoChave::Pessoal => {
            if !identificador_pessoa_valido(dono_ou_app_id) {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_CHAVE_COFRE_INCOMPATIVEL,
                    "Chave pessoal exige dono_ou_app_id válido.",
                )
                .com_regra("C5-41.2"));
            }
            Ok(EscopoCofre::Pessoa(dono_ou_app_id.to_ascii_lowercase()))
        }
        EscopoChave::Time => {
            if dono_ou_app_id != "_" {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_CHAVE_COFRE_INCOMPATIVEL,
                    "Chave de escopo time exige dono_ou_app_id igual a '_'.",
                )
                .com_regra("C5-41.3"));
            }
            Ok(EscopoCofre::Time("_".to_owned()))
        }
        EscopoChave::Restrito => {
            if dono_ou_app_id.is_empty()
                || dono_ou_app_id != dono_ou_app_id.trim()
                || contem_controle_ou_m73(dono_ou_app_id)
            {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_CHAVE_COFRE_INCOMPATIVEL,
                    "Chave de escopo restrito exige cofre_id válido em dono_ou_app_id.",
                )
                .com_regra("C5-41.3"));
            }
            Ok(EscopoCofre::Personalizado {
                escopo: "restrito".to_owned(),
                id: dono_ou_app_id.to_owned(),
            })
        }
        EscopoChave::App => {
            if !validar_slug_app(dono_ou_app_id) {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_CHAVE_COFRE_INCOMPATIVEL,
                    "Chave de escopo app exige slug de aplicativo válido.",
                )
                .com_regra("C5-41.1"));
            }
            Ok(EscopoCofre::Personalizado {
                escopo: "app".to_owned(),
                id: dono_ou_app_id.to_owned(),
            })
        }
    }
}

/// Valida coerência entre chave e cofre de destino (espelho de `trg_chaves_coerencia_ins`/`upd`, §8.1).
pub fn validar_coerencia_chave_cofre(
    escopo: EscopoChave,
    dono_ou_app_id: &str,
    tipo_valor: TipoValorChave,
    cofre: &CofreRegistro,
) -> Result<(), ErroC5Cofres> {
    let escopo_ok = match escopo {
        EscopoChave::Pessoal => {
            cofre.escopo == EscopoCofreCadastro::Pessoal
                && cofre
                    .dono_pessoa
                    .as_deref()
                    .is_some_and(|d| pessoa_igual(d, dono_ou_app_id))
        }
        EscopoChave::Restrito => {
            cofre.escopo == EscopoCofreCadastro::Restrito && dono_ou_app_id == cofre.id
        }
        EscopoChave::Time => cofre.escopo == EscopoCofreCadastro::Time && dono_ou_app_id == "_",
        EscopoChave::App => {
            cofre.escopo == EscopoCofreCadastro::Time
                && cofre.provedor == ProvedorCofre::LocalHkdf
                && validar_slug_app(dono_ou_app_id)
        }
    };
    let tipo_ok = match tipo_valor {
        TipoValorChave::SecretoLocal => cofre.provedor == ProvedorCofre::LocalHkdf,
        TipoValorChave::ReferenciaExterna => cofre.provedor.eh_externo(),
    };
    if !escopo_ok || !tipo_ok {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_COFRE_INCOMPATIVEL,
            "Escopo, titular ou tipo de valor da chave é incompatível com o cofre de destino.",
        )
        .com_regra("C5-41.2"));
    }
    Ok(())
}

/// Avalia autorização para gestão direta de chaves (`C5-41.3`).
#[allow(clippy::too_many_arguments)]
pub fn autorizar_operacao_chave(
    ator: &AtorCofre,
    operacao: OperacaoChave,
    escopo: EscopoChave,
    dono_ou_app_id: &str,
    prova_titular: Option<&ProvaReautenticacaoTitular>,
    prova_nivel3: Option<&ProvaNivel3Admin>,
    hash_acao_esperado: &str,
    agora_s: i64,
) -> Result<(), ErroC5Cofres> {
    exigir_ator_pessoa_completo(ator, "C5-41.3")?;
    if operacao == OperacaoChave::Listar {
        return Ok(());
    }
    if ator.escopo_aparelho == EscopoAparelho::Leitura {
        return Err(ErroC5Cofres::proibido(
            ERRO_APARELHO_SOMENTE_LEITURA,
            "Aparelho leitura não pode criar, rotacionar, mover ou remover chaves.",
        )
        .com_regra("C5-41.3"));
    }
    match escopo {
        EscopoChave::Pessoal => {
            if !pessoa_igual(&ator.pessoa, dono_ou_app_id) {
                return Err(ErroC5Cofres::proibido(
                    ERRO_ACESSO_NEGADO,
                    "Apenas o titular pode gerir chaves do próprio escopo pessoal.",
                )
                .com_regra("C5-41.3"));
            }
            validar_reautenticacao_titular(
                ator,
                prova_titular,
                hash_acao_esperado,
                agora_s,
                "C5-41.3",
            )
        }
        EscopoChave::Restrito | EscopoChave::Time | EscopoChave::App => {
            validar_nivel3_administrativo(
                ator,
                prova_nivel3,
                hash_acao_esperado,
                agora_s,
                "C5-41.3",
            )
        }
    }
}

// ── Fluxo `pedir_chave` e `guardar_pedido_chave` (`C5-41.1`, `C5-41.2`) ─────────────────────

/// Estado de um pedido de chave (`§8.1 chaves_pedidos.estado`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoPedidoChave {
    Pendente,
    Guardada,
    Recusada,
    Expirada,
}

/// Parâmetros da ferramenta `pedir_chave { nome, servico, pra, onde?, app? }` (`C5-41.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaPedirChave {
    pub nome: String,
    pub servico: String,
    pub pra: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onde: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
}

/// Registro validado de `chaves_pedidos` (TTL `86.400 s` = `24 h`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PedidoChave {
    pub id: String,
    pub pessoa_alvo: String,
    pub sessao_id: String,
    pub agente: String,
    pub nome: String,
    pub servico: String,
    pub pra: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onde: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_slug: Option<String>,
    pub estado: EstadoPedidoChave,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolvido_em: Option<i64>,
}

/// Retorno imediato da ferramenta `pedir_chave` ao agente (`C5-41.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaFerramentaPedirChave {
    pub ok: bool,
    pub pedido_id: String,
    pub aguardando_pessoa: bool,
}

/// Evento SSE `chave.pedido` / `chave.resolvida` para `eventos_consumo` (zero valores, `§8.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EventoChavePedido {
    pub pedido_id: String,
    pub nome: String,
    pub servico: String,
    pub estado: EstadoPedidoChave,
}

/// Notificação devolvida à sessão do agente quando a pessoa guarda a chave (`C5-41.2`).
/// Carrega exclusivamente `{ nome, guardada: true }` — **nunca** o valor nem o sufixo mascarado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct NotificacaoAgenteChaveGuardada {
    pub nome: String,
    pub guardada: bool,
}

/// Resultado validado e cifrado de `guardar_pedido_chave` pronto para commit atômico (`C5-41.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct ResultadoGuardarPedidoChave {
    pub pedido_id: String,
    pub nome: String,
    pub escopo_chave: EscopoChave,
    pub dono_ou_app_id: String,
    pub cofre_id: String,
    pub tipo_valor: TipoValorChave,
    pub escopo_hkdf: EscopoCofre,
    pub valor_enc: String,
    pub sufixo_mascarado: String,
    pub resolvido_em: i64,
    pub notificacao_agente: NotificacaoAgenteChaveGuardada,
    pub evento_consumo: EventoChavePedido,
}

impl fmt::Debug for ResultadoGuardarPedidoChave {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResultadoGuardarPedidoChave")
            .field("pedido_id", &self.pedido_id)
            .field("nome", &self.nome)
            .field("escopo_chave", &self.escopo_chave)
            .field("dono_ou_app_id", &self.dono_ou_app_id)
            .field("cofre_id", &self.cofre_id)
            .field("tipo_valor", &self.tipo_valor)
            .field("valor_enc", &"[REDACTED]")
            .field("sufixo_mascarado", &self.sufixo_mascarado)
            .field("resolvido_em", &self.resolvido_em)
            .field("notificacao_agente", &self.notificacao_agente)
            .finish()
    }
}

fn validar_texto_campo_pedido(
    valor: &str,
    rotulo: &str,
    max_chars: usize,
) -> Result<(), ErroC5Cofres> {
    let qtd = valor.chars().count();
    if qtd == 0 || qtd > max_chars {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_PEDIDO_INVALIDO,
            format!("Campo {rotulo} deve ter entre 1 e {max_chars} caracteres."),
        )
        .com_regra("C5-41.1"));
    }
    if valor != valor.trim() {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_PEDIDO_INVALIDO,
            format!("Campo {rotulo} não pode conter espaços nas bordas."),
        )
        .com_regra("C5-41.1"));
    }
    if contem_controle_ou_m73(valor) || valor.contains('\0') {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_PEDIDO_INVALIDO,
            format!("Campo {rotulo} contém controles, NUL ou caracteres anômalos (M-73)."),
        )
        .com_regra("C5-41.1"));
    }
    Ok(())
}

/// Valida os argumentos de `pedir_chave` (`C5-41.1`, `EP10-11`).
pub fn validar_entrada_pedir_chave(entrada: &EntradaPedirChave) -> Result<(), ErroC5Cofres> {
    validar_nome_chave(&entrada.nome)?;
    validar_texto_campo_pedido(&entrada.servico, "servico", SERVICO_PEDIDO_MAX_CHARS)?;
    validar_texto_campo_pedido(&entrada.pra, "pra", PRA_PEDIDO_MAX_CHARS)?;
    if let Some(onde) = entrada.onde.as_deref() {
        validar_texto_campo_pedido(onde, "onde", ONDE_PEDIDO_MAX_CHARS)?;
    }
    if let Some(app) = entrada.app.as_deref()
        && !validar_slug_app(app)
    {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_PEDIDO_INVALIDO,
            "Campo app deve ser um slug válido (^[a-z0-9][a-z0-9-]{0,62}$).",
        )
        .com_regra("C5-41.1"));
    }
    Ok(())
}

/// Valida e cria o registro de pedido `pedir_chave` com TTL exato de `86.400 s` (`24 h`).
pub fn criar_pedido_chave(
    pedido_id: &str,
    pessoa_alvo: &str,
    sessao_id: &str,
    agente: &str,
    entrada: &EntradaPedirChave,
    agora_s: i64,
) -> Result<(PedidoChave, RespostaFerramentaPedirChave, EventoChavePedido), ErroC5Cofres> {
    validar_entrada_pedir_chave(entrada)?;
    validar_texto_campo_pedido(pedido_id, "pedido_id", 80)?;
    if !identificador_pessoa_valido(pessoa_alvo) {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_PEDIDO_INVALIDO,
            "pessoa_alvo inválida no pedido de chave.",
        )
        .com_regra("C5-41.1"));
    }
    validar_texto_campo_pedido(sessao_id, "sessao_id", 128)?;
    validar_texto_campo_pedido(agente, "agente", 80)?;

    let pedido = PedidoChave {
        id: pedido_id.to_owned(),
        pessoa_alvo: pessoa_alvo.to_owned(),
        sessao_id: sessao_id.to_owned(),
        agente: agente.to_owned(),
        nome: entrada.nome.clone(),
        servico: entrada.servico.clone(),
        pra: entrada.pra.clone(),
        onde: entrada.onde.clone(),
        app_slug: entrada.app.clone(),
        estado: EstadoPedidoChave::Pendente,
        criado_em: agora_s,
        expira_em: agora_s.saturating_add(TTL_PEDIDO_CHAVE_S),
        resolvido_em: None,
    };

    let resposta = RespostaFerramentaPedirChave {
        ok: true,
        pedido_id: pedido.id.clone(),
        aguardando_pessoa: true,
    };

    let evento = EventoChavePedido {
        pedido_id: pedido.id.clone(),
        nome: pedido.nome.clone(),
        servico: pedido.servico.clone(),
        estado: EstadoPedidoChave::Pendente,
    };

    Ok((pedido, resposta, evento))
}

/// Entrada para validação e gravação cifrada do cartão seguro `guardar_pedido_chave` (`C5-41.2`).
pub struct EntradaGuardarPedidoChave<'a> {
    pub pedido: &'a PedidoChave,
    pub cofre_destino: &'a CofreRegistro,
    pub valor_bruto: &'a str,
    pub tela_segura_cm43: bool,
    pub prova_titular: Option<&'a ProvaReautenticacaoTitular>,
    pub prova_nivel3: Option<&'a ProvaNivel3Admin>,
    pub hash_acao_esperado: &'a str,
    pub agora_s: i64,
}

/// Valida integralmente `guardar_pedido_chave` (`C5-41.2`), cifra via HKDF-R13 `v2` no escopo
/// apropriado e produz o payload de notificação ao agente sem jamais incluir valor nem sufixo.
pub fn guardar_pedido_chave(
    entrada: &EntradaGuardarPedidoChave<'_>,
    ator: &AtorCofre,
    cofre_hkdf: &Cofre,
) -> Result<ResultadoGuardarPedidoChave, ErroC5Cofres> {
    exigir_ator_pessoa_completo(ator, "C5-41.2")?;

    if !pessoa_igual(&ator.pessoa, &entrada.pedido.pessoa_alvo) {
        return Err(ErroC5Cofres::proibido(
            ERRO_PEDIDO_TITULAR_DIVERGENTE,
            "Somente a pessoa alvo do pedido pode responder ou guardar a chave.",
        )
        .com_regra("C5-41.2"));
    }
    if !entrada.tela_segura_cm43 {
        return Err(ErroC5Cofres::proibido(
            ERRO_TELA_SEGURA_EXIGIDA,
            "Cartão seguro pedir_chave exige tela protegida (CM-43.2).",
        )
        .com_regra("C5-41.2"));
    }
    if ator.escopo_aparelho == EscopoAparelho::Leitura {
        return Err(ErroC5Cofres::proibido(
            ERRO_APARELHO_SOMENTE_LEITURA,
            "Aparelho com escopo leitura não pode guardar chave em pedido.",
        )
        .com_regra("C5-41.2"));
    }

    if matches!(
        entrada.pedido.estado,
        EstadoPedidoChave::Guardada | EstadoPedidoChave::Recusada
    ) {
        return Err(ErroC5Cofres::conflito(
            ERRO_PEDIDO_JA_RESOLVIDO,
            "Pedido de chave já foi resolvido anteriormente.",
        )
        .com_regra("C5-41.2"));
    }
    if entrada.pedido.estado == EstadoPedidoChave::Expirada
        || entrada.agora_s > entrada.pedido.expira_em
    {
        return Err(ErroC5Cofres::expirado(
            ERRO_PEDIDO_EXPIRADO,
            "Pedido de chave expirado (TTL de 24 horas excedido).",
        )
        .com_regra("C5-41.1"));
    }

    let (escopo_chave, dono_ou_app_id) = if let Some(app_slug) = entrada.pedido.app_slug.as_deref()
    {
        validar_nivel3_administrativo(
            ator,
            entrada.prova_nivel3,
            entrada.hash_acao_esperado,
            entrada.agora_s,
            "C5-41.2",
        )?;
        (EscopoChave::App, app_slug.to_owned())
    } else {
        match entrada.cofre_destino.escopo {
            EscopoCofreCadastro::Pessoal => {
                if !entrada
                    .cofre_destino
                    .dono_pessoa
                    .as_deref()
                    .is_some_and(|d| pessoa_igual(d, &ator.pessoa))
                {
                    return Err(ErroC5Cofres::proibido(
                        ERRO_ACESSO_NEGADO,
                        "Cofre pessoal de destino pertence a outra pessoa.",
                    )
                    .com_regra("C5-41.2"));
                }
                validar_reautenticacao_titular(
                    ator,
                    entrada.prova_titular,
                    entrada.hash_acao_esperado,
                    entrada.agora_s,
                    "C5-41.2",
                )?;
                (EscopoChave::Pessoal, ator.pessoa.clone())
            }
            EscopoCofreCadastro::Restrito => {
                validar_nivel3_administrativo(
                    ator,
                    entrada.prova_nivel3,
                    entrada.hash_acao_esperado,
                    entrada.agora_s,
                    "C5-41.3",
                )?;
                (EscopoChave::Restrito, entrada.cofre_destino.id.clone())
            }
            EscopoCofreCadastro::Time => {
                validar_nivel3_administrativo(
                    ator,
                    entrada.prova_nivel3,
                    entrada.hash_acao_esperado,
                    entrada.agora_s,
                    "C5-41.3",
                )?;
                (EscopoChave::Time, "_".to_owned())
            }
        }
    };

    let tipo_valor = if entrada.cofre_destino.provedor.eh_externo() {
        TipoValorChave::ReferenciaExterna
    } else {
        TipoValorChave::SecretoLocal
    };
    validar_coerencia_chave_cofre(
        escopo_chave,
        &dono_ou_app_id,
        tipo_valor,
        entrada.cofre_destino,
    )?;

    let valor = ValorChaveSecreta::validar(entrada.valor_bruto)?;
    if tipo_valor == TipoValorChave::ReferenciaExterna {
        let referencia = ReferenciaChave::parsear(valor.expor())?;
        if referencia.provedor() != entrada.cofre_destino.provedor {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_CHAVE_COFRE_INCOMPATIVEL,
                "Referência externa não corresponde ao provedor do cofre de destino.",
            )
            .com_regra("C5-41.2"));
        }
    }

    if !cofre_hkdf.pronto() {
        return Err(ErroC5Cofres::indisponivel(
            ERRO_CRIPTOGRAFIA_INDISPONIVEL,
            "Cofre HKDF-R13 inativo; não é possível cifrar a chave.",
        )
        .com_regra("C5-41.2"));
    }

    let escopo_hkdf = escopo_hkdf_para_chave(escopo_chave, &dono_ou_app_id)?;
    let valor_enc = cofre_hkdf
        .cifrar_no_escopo(&escopo_hkdf, valor.expor())
        .map_err(|r| {
            ErroC5Cofres::indisponivel(ERRO_CRIPTOGRAFIA_INDISPONIVEL, r.mensagem)
                .com_regra("C5-41.2")
        })?;
    if !valor_enc.starts_with("v2:") {
        return Err(ErroC5Cofres::indisponivel(
            ERRO_CRIPTOGRAFIA_INDISPONIVEL,
            "Valor cifrado fora do formato HKDF-R13 v2 recusado.",
        )
        .com_regra("C5-39.1"));
    }

    let sufixo_mascarado = calcular_sufixo_mascarado(valor.expor());
    let notificacao_agente = NotificacaoAgenteChaveGuardada {
        nome: entrada.pedido.nome.clone(),
        guardada: true,
    };
    let evento_consumo = EventoChavePedido {
        pedido_id: entrada.pedido.id.clone(),
        nome: entrada.pedido.nome.clone(),
        servico: entrada.pedido.servico.clone(),
        estado: EstadoPedidoChave::Guardada,
    };

    Ok(ResultadoGuardarPedidoChave {
        pedido_id: entrada.pedido.id.clone(),
        nome: entrada.pedido.nome.clone(),
        escopo_chave,
        dono_ou_app_id,
        cofre_id: entrada.cofre_destino.id.clone(),
        tipo_valor,
        escopo_hkdf,
        valor_enc,
        sufixo_mascarado,
        resolvido_em: entrada.agora_s,
        notificacao_agente,
        evento_consumo,
    })
}

// ── Motor puro de resolução determinística `orq-chave` (`C5-42.2`, `C5-42.3`) ────────────────

/// Códigos de saída determinísticos da CLI `orq-chave` (`C5-42.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodigoSaidaOrqChave {
    Sucesso,
    NaoEncontrada,
    AcessoNegado,
    ErroProvedorOuTimeout,
}

impl CodigoSaidaOrqChave {
    pub const fn codigo_exit(self) -> u8 {
        match self {
            Self::Sucesso => 0,
            Self::NaoEncontrada => 2,
            Self::AcessoNegado => 3,
            Self::ErroProvedorOuTimeout => 4,
        }
    }
}

/// Origem efetiva onde a chave foi resolvida na ordem fechada `C5-42.2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemResolucaoChave {
    EnvSessao,
    CofrePessoalLocal,
    CofrePessoalExterno,
    CofreRestrito,
    CofreTime,
    ChaveSoltaArea,
    ReferenciaDireta,
}

/// Resultado de auditoria gravado em `eventos.db` para cada resolução `orq-chave` (`C5-42.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultadoAuditoriaOrqChave {
    Sucesso,
    NaoEncontrada,
    AcessoNegado,
    ErroProvedor,
    CicloDetectado,
    ProfundidadeExcedida,
    ReferenciaInvalida,
}

/// Metadado de auditoria de resolução `orq-chave` — **zero valor** por construção (`C5-42.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegistroAuditoriaOrqChave {
    pub pessoa: String,
    pub chave_nome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cofre_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessao_id: Option<String>,
    pub resultado: ResultadoAuditoriaOrqChave,
    pub codigo_saida: u8,
    pub ts: i64,
}

/// Política local aplicada à resolução `orq-chave` (`C5-42.1`, `C5-42.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PoliticaResolucaoOrqChave {
    pub permitir_env_sessao: bool,
    pub permitir_chave_solta_area: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessao_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid_esperado: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid_peer: Option<u32>,
}

impl Default for PoliticaResolucaoOrqChave {
    fn default() -> Self {
        Self {
            permitir_env_sessao: true,
            permitir_chave_solta_area: false,
            area_id: None,
            sessao_id: None,
            uid_esperado: None,
            uid_peer: None,
        }
    }
}

/// Erro devolvido por provedor de leitura durante resolução `orq-chave`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErroProvedorResolucao {
    Timeout,
    AcessoNegado(String),
    Indisponivel(String),
}

/// Fonte abstrata de valores para o motor puro de resolução `orq-chave`.
pub trait FonteResolucaoChaves {
    fn buscar_env_sessao(&self, nome: &str) -> Option<Zeroizing<String>>;

    fn buscar_no_cofre(
        &self,
        cofre_id: &str,
        nome: &str,
    ) -> Result<Option<Zeroizing<String>>, ErroProvedorResolucao>;

    fn buscar_referencia_externa(
        &self,
        cofre_id: &str,
        referencia: &ReferenciaChave,
    ) -> Result<Option<Zeroizing<String>>, ErroProvedorResolucao>;

    fn buscar_chave_solta_area(&self, area: &str, nome: &str) -> Option<Zeroizing<String>>;

    /// Consulta somente de metadado/índice em cofre `restrito`/`time` negado sem jamais ler o
    /// valor do segredo nem acionar provedor externo.
    fn contem_metadado_no_cofre(&self, _cofre_id: &str, _nome: &str) -> bool {
        false
    }

    /// Consulta somente de metadado/índice para referência externa em cofre `restrito`/`time`
    /// negado sem jamais ler o valor do segredo nem acionar provedor externo.
    fn contem_metadado_referencia_externa(
        &self,
        _cofre_id: &str,
        _referencia: &ReferenciaChave,
    ) -> bool {
        false
    }
}

/// Repositório determinístico em memória para resolução pura (armazena tudo em `Zeroizing<String>`
/// e redige valores em `Debug`).
#[derive(Default, Clone)]
pub struct RepositorioResolucaoMemoria {
    env_sessao: BTreeMap<String, Zeroizing<String>>,
    cofres_chaves: BTreeMap<(String, String), Zeroizing<String>>,
    referencias_externas: BTreeMap<(String, String), Zeroizing<String>>,
    chaves_soltas: BTreeMap<(String, String), Zeroizing<String>>,
    erros_cofre: BTreeMap<String, ErroProvedorResolucao>,
}

impl fmt::Debug for RepositorioResolucaoMemoria {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepositorioResolucaoMemoria")
            .field("env_sessao_qtd", &self.env_sessao.len())
            .field("cofres_chaves_qtd", &self.cofres_chaves.len())
            .field("referencias_externas_qtd", &self.referencias_externas.len())
            .field("chaves_soltas_qtd", &self.chaves_soltas.len())
            .field("valores", &"[REDACTED]")
            .finish()
    }
}

impl RepositorioResolucaoMemoria {
    pub fn novo() -> Self {
        Self::default()
    }

    pub fn inserir_env(&mut self, nome: impl Into<String>, valor: impl Into<String>) {
        self.env_sessao
            .insert(nome.into(), Zeroizing::new(valor.into()));
    }

    pub fn inserir_no_cofre(
        &mut self,
        cofre_id: impl Into<String>,
        nome: impl Into<String>,
        valor: impl Into<String>,
    ) {
        self.cofres_chaves
            .insert((cofre_id.into(), nome.into()), Zeroizing::new(valor.into()));
    }

    pub fn inserir_referencia_externa(
        &mut self,
        cofre_id: impl Into<String>,
        referencia_canonica: impl Into<String>,
        valor: impl Into<String>,
    ) {
        self.referencias_externas.insert(
            (cofre_id.into(), referencia_canonica.into()),
            Zeroizing::new(valor.into()),
        );
    }

    pub fn inserir_chave_solta(
        &mut self,
        area: impl Into<String>,
        nome: impl Into<String>,
        valor: impl Into<String>,
    ) {
        self.chaves_soltas
            .insert((area.into(), nome.into()), Zeroizing::new(valor.into()));
    }

    pub fn simular_erro_cofre(&mut self, cofre_id: impl Into<String>, erro: ErroProvedorResolucao) {
        self.erros_cofre.insert(cofre_id.into(), erro);
    }
}

impl FonteResolucaoChaves for RepositorioResolucaoMemoria {
    fn buscar_env_sessao(&self, nome: &str) -> Option<Zeroizing<String>> {
        self.env_sessao.get(nome).cloned()
    }

    fn buscar_no_cofre(
        &self,
        cofre_id: &str,
        nome: &str,
    ) -> Result<Option<Zeroizing<String>>, ErroProvedorResolucao> {
        if let Some(err) = self.erros_cofre.get(cofre_id) {
            return Err(err.clone());
        }
        Ok(self
            .cofres_chaves
            .get(&(cofre_id.to_owned(), nome.to_owned()))
            .cloned())
    }

    fn buscar_referencia_externa(
        &self,
        cofre_id: &str,
        referencia: &ReferenciaChave,
    ) -> Result<Option<Zeroizing<String>>, ErroProvedorResolucao> {
        if let Some(err) = self.erros_cofre.get(cofre_id) {
            return Err(err.clone());
        }
        Ok(self
            .referencias_externas
            .get(&(cofre_id.to_owned(), referencia.canonica()))
            .cloned())
    }

    fn buscar_chave_solta_area(&self, area: &str, nome: &str) -> Option<Zeroizing<String>> {
        self.chaves_soltas
            .get(&(area.to_owned(), nome.to_owned()))
            .cloned()
    }

    fn contem_metadado_no_cofre(&self, cofre_id: &str, nome: &str) -> bool {
        self.cofres_chaves
            .contains_key(&(cofre_id.to_owned(), nome.to_owned()))
    }

    fn contem_metadado_referencia_externa(
        &self,
        cofre_id: &str,
        referencia: &ReferenciaChave,
    ) -> bool {
        self.referencias_externas
            .contains_key(&(cofre_id.to_owned(), referencia.canonica()))
    }
}

/// Resultado da resolução `orq-chave` (contém o segredo em `ValorChaveSecreta` apenas quando
/// `codigo_saida == Sucesso`, sempre redatado em `Debug`, junto do registro de auditoria sem valor).
#[derive(Clone, PartialEq, Eq)]
pub struct ResultadoResolucaoOrqChave {
    pub valor: Option<ValorChaveSecreta>,
    pub codigo_saida: CodigoSaidaOrqChave,
    pub origem: Option<OrigemResolucaoChave>,
    pub cofre_id: Option<String>,
    pub profundidade_usada: usize,
    pub erro: Option<ErroC5Cofres>,
    pub auditoria: RegistroAuditoriaOrqChave,
}

impl fmt::Debug for ResultadoResolucaoOrqChave {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResultadoResolucaoOrqChave")
            .field("valor", &self.valor.as_ref().map(|_| "[REDACTED]"))
            .field("codigo_saida", &self.codigo_saida)
            .field("origem", &self.origem)
            .field("cofre_id", &self.cofre_id)
            .field("profundidade_usada", &self.profundidade_usada)
            .field("erro", &self.erro)
            .field("auditoria", &self.auditoria)
            .finish()
    }
}

/// Item de `orq-chave --listar` (apenas nomes e origens alcançáveis, zero valores, `C5-42.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ItemListagemOrqChave {
    pub nome: String,
    pub origem: OrigemResolucaoChave,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cofre_id: Option<String>,
}

struct PassoResolvido {
    valor: Zeroizing<String>,
    origem: OrigemResolucaoChave,
    cofre_id: Option<String>,
    chave_origem_unica: String,
}

enum FalhaPasso {
    NaoEncontrada,
    AcessoNegado(String),
    ErroProvedor(String),
}

/// Resolve uma chave simples (`NOME`) ou referência (`cofre://`, `pass://`, `op://`) seguindo
/// estritamente a ordem fechada `C5-42.2`, com profundidade recursiva máxima `2`, detecção de
/// ciclos, verificação de `SO_PEERCRED` (UID), códigos de saída `0`/`2`/`3`/`4` e auditoria sem valor.
pub fn resolver_orq_chave(
    consulta: &str,
    ator: &AtorCofre,
    cofres: &[CofreRegistro],
    politica: &PoliticaResolucaoOrqChave,
    fonte: &dyn FonteResolucaoChaves,
    agora_s: i64,
) -> ResultadoResolucaoOrqChave {
    let chave_nome_audit = sanitizar_nome_auditoria(consulta);

    // 1. Verificação de UID (SO_PEERCRED) no soquete Unix privado (`C5-42.1`, `C5-42.3`)
    if let Some(uid_esp) = politica.uid_esperado
        && politica.uid_peer != Some(uid_esp)
    {
        return resultado_erro(
            ator,
            chave_nome_audit,
            None,
            politica,
            agora_s,
            0,
            CodigoSaidaOrqChave::AcessoNegado,
            ResultadoAuditoriaOrqChave::AcessoNegado,
            ErroC5Cofres::proibido(
                ERRO_ACESSO_NEGADO,
                "UID do processo chamador diverge do titular autorizado (SO_PEERCRED).",
            )
            .com_regra("C5-42.1"),
        );
    }

    // 2. Bloqueio incondicional de contas `so_apps` e identificador inválido (`C5-40.3`, `C5-46`)
    if ator.escopo_acesso == EscopoAcessoConta::SoApps {
        return resultado_erro(
            ator,
            chave_nome_audit,
            None,
            politica,
            agora_s,
            0,
            CodigoSaidaOrqChave::AcessoNegado,
            ResultadoAuditoriaOrqChave::AcessoNegado,
            ErroC5Cofres::proibido(
                ERRO_SO_APPS_PROIBIDO,
                "Contas so_apps não podem resolver chaves via orq-chave.",
            )
            .com_regra("C5-40.3"),
        );
    }
    if !identificador_pessoa_valido(&ator.pessoa) {
        return resultado_erro(
            ator,
            chave_nome_audit,
            None,
            politica,
            agora_s,
            0,
            CodigoSaidaOrqChave::AcessoNegado,
            ResultadoAuditoriaOrqChave::AcessoNegado,
            ErroC5Cofres::proibido(
                ERRO_ACESSO_NEGADO,
                "Identificador de pessoa inválido em orq-chave.",
            )
            .com_regra("C5-42.3"),
        );
    }

    // 3. Classifica consulta inicial: referência URI ou nome simples
    let mut visitados: HashSet<String> = HashSet::new();
    let primeiro_passo = if consulta.contains("://") {
        let referencia = match ReferenciaChave::parsear(consulta) {
            Ok(r) => r,
            Err(err) => {
                return resultado_erro(
                    ator,
                    chave_nome_audit,
                    None,
                    politica,
                    agora_s,
                    0,
                    CodigoSaidaOrqChave::ErroProvedorOuTimeout,
                    ResultadoAuditoriaOrqChave::ReferenciaInvalida,
                    err,
                );
            }
        };
        visitados.insert(format!("ref:{}", referencia.canonica()));
        resolver_referencia(&referencia, ator, cofres, fonte)
    } else {
        if let Err(err) = validar_nome_chave(consulta) {
            return resultado_erro(
                ator,
                chave_nome_audit,
                None,
                politica,
                agora_s,
                0,
                CodigoSaidaOrqChave::ErroProvedorOuTimeout,
                ResultadoAuditoriaOrqChave::ReferenciaInvalida,
                err,
            );
        }
        resolver_nome_simples(consulta, ator, cofres, politica, fonte)
    };

    let mut atual = match primeiro_passo {
        Ok(passo) => passo,
        Err(falha) => {
            return mapear_falha_passo(falha, ator, chave_nome_audit, None, politica, agora_s, 0);
        }
    };
    visitados.insert(atual.chave_origem_unica.clone());

    let mut profundidade = 0usize;
    let mut ultimo_cofre_id = atual.cofre_id.clone();

    // 4. Loop de resolução recursiva (profundidade máxima estrita `2` + detecção de ciclos)
    loop {
        if !parece_referencia_chave(atual.valor.as_str()) {
            let secreto = match ValorChaveSecreta::validar(atual.valor.as_str()) {
                Ok(v) => v,
                Err(err) => {
                    return resultado_erro(
                        ator,
                        chave_nome_audit,
                        ultimo_cofre_id,
                        politica,
                        agora_s,
                        profundidade,
                        CodigoSaidaOrqChave::ErroProvedorOuTimeout,
                        ResultadoAuditoriaOrqChave::ErroProvedor,
                        err,
                    );
                }
            };
            let auditoria = RegistroAuditoriaOrqChave {
                pessoa: ator.pessoa.clone(),
                chave_nome: chave_nome_audit,
                cofre_id: ultimo_cofre_id.clone(),
                sessao_id: politica.sessao_id.clone(),
                resultado: ResultadoAuditoriaOrqChave::Sucesso,
                codigo_saida: CodigoSaidaOrqChave::Sucesso.codigo_exit(),
                ts: agora_s,
            };
            return ResultadoResolucaoOrqChave {
                valor: Some(secreto),
                codigo_saida: CodigoSaidaOrqChave::Sucesso,
                origem: Some(atual.origem),
                cofre_id: ultimo_cofre_id,
                profundidade_usada: profundidade,
                erro: None,
                auditoria,
            };
        }

        let prox_ref = match ReferenciaChave::parsear(atual.valor.as_str()) {
            Ok(r) => r,
            Err(err) => {
                return resultado_erro(
                    ator,
                    chave_nome_audit,
                    ultimo_cofre_id,
                    politica,
                    agora_s,
                    profundidade,
                    CodigoSaidaOrqChave::ErroProvedorOuTimeout,
                    ResultadoAuditoriaOrqChave::ReferenciaInvalida,
                    err,
                );
            }
        };

        let chave_ref = format!("ref:{}", prox_ref.canonica());
        if visitados.contains(&chave_ref) {
            return resultado_erro(
                ator,
                chave_nome_audit,
                ultimo_cofre_id,
                politica,
                agora_s,
                profundidade,
                CodigoSaidaOrqChave::ErroProvedorOuTimeout,
                ResultadoAuditoriaOrqChave::CicloDetectado,
                ErroC5Cofres::entrada_invalida(
                    ERRO_CHAVE_CICLO_REFERENCIA,
                    "Ciclo detectado na resolução recursiva de referências de chave.",
                )
                .com_regra("C5-42.2"),
            );
        }

        if profundidade >= PROFUNDIDADE_MAX_REFERENCIA {
            return resultado_erro(
                ator,
                chave_nome_audit,
                ultimo_cofre_id,
                politica,
                agora_s,
                profundidade,
                CodigoSaidaOrqChave::ErroProvedorOuTimeout,
                ResultadoAuditoriaOrqChave::ProfundidadeExcedida,
                ErroC5Cofres::entrada_invalida(
                    ERRO_CHAVE_PROFUNDIDADE_EXCEDIDA,
                    format!(
                        "Profundidade máxima de resolução recursiva ({PROFUNDIDADE_MAX_REFERENCIA}) excedida."
                    ),
                )
                .com_regra("C5-42.2"),
            );
        }

        profundidade += 1;
        visitados.insert(chave_ref);

        let proximo = match resolver_referencia(&prox_ref, ator, cofres, fonte) {
            Ok(p) => p,
            Err(falha) => {
                return mapear_falha_passo(
                    falha,
                    ator,
                    chave_nome_audit,
                    ultimo_cofre_id,
                    politica,
                    agora_s,
                    profundidade,
                );
            }
        };

        if visitados.contains(&proximo.chave_origem_unica) {
            return resultado_erro(
                ator,
                chave_nome_audit,
                proximo.cofre_id.or(ultimo_cofre_id),
                politica,
                agora_s,
                profundidade,
                CodigoSaidaOrqChave::ErroProvedorOuTimeout,
                ResultadoAuditoriaOrqChave::CicloDetectado,
                ErroC5Cofres::entrada_invalida(
                    ERRO_CHAVE_CICLO_REFERENCIA,
                    "Ciclo detectado ao resolver referência apontando para origem já visitada.",
                )
                .com_regra("C5-42.2"),
            );
        }
        visitados.insert(proximo.chave_origem_unica.clone());
        ultimo_cofre_id = proximo.cofre_id.clone();
        atual = proximo;
    }
}

fn parece_referencia_chave(valor: &str) -> bool {
    let prefixo: String = valor.chars().take(8).collect();
    let low = prefixo.to_ascii_lowercase();
    low.starts_with("cofre://") || low.starts_with("pass://") || low.starts_with("op://")
}

fn sanitizar_nome_auditoria(consulta: &str) -> String {
    if consulta.is_empty() || contem_controle_ou_m73(consulta) {
        return "[consulta_invalida]".to_owned();
    }
    consulta.chars().take(128).collect()
}

fn resolver_nome_simples(
    nome: &str,
    ator: &AtorCofre,
    cofres: &[CofreRegistro],
    politica: &PoliticaResolucaoOrqChave,
    fonte: &dyn FonteResolucaoChaves,
) -> Result<PassoResolvido, FalhaPasso> {
    // 1. Env da sessão (se não bloqueada pela política)
    if politica.permitir_env_sessao
        && let Some(val) = fonte.buscar_env_sessao(nome)
    {
        return Ok(PassoResolvido {
            valor: val,
            origem: OrigemResolucaoChave::EnvSessao,
            cofre_id: None,
            chave_origem_unica: format!("env:{nome}"),
        });
    }

    // 2. Cofre pessoal da pessoa (local_hkdf pessoal primeiro, depois externo pessoal por (prioridade, id))
    let mut pessoais: Vec<&CofreRegistro> = cofres
        .iter()
        .filter(|c| {
            c.escopo == EscopoCofreCadastro::Pessoal
                && c.dono_pessoa
                    .as_deref()
                    .is_some_and(|d| pessoa_igual(d, &ator.pessoa))
        })
        .collect();
    pessoais.sort_by(|a, b| {
        usize::from(a.provedor != ProvedorCofre::LocalHkdf)
            .cmp(&usize::from(b.provedor != ProvedorCofre::LocalHkdf))
            .then_with(|| a.prioridade.cmp(&b.prioridade))
            .then_with(|| a.id.cmp(&b.id))
    });
    for cofre in pessoais {
        match fonte.buscar_no_cofre(&cofre.id, nome) {
            Ok(Some(val)) => {
                let origem = if cofre.provedor == ProvedorCofre::LocalHkdf {
                    OrigemResolucaoChave::CofrePessoalLocal
                } else {
                    OrigemResolucaoChave::CofrePessoalExterno
                };
                return Ok(PassoResolvido {
                    valor: val,
                    origem,
                    cofre_id: Some(cofre.id.clone()),
                    chave_origem_unica: format!("cofre:{}:{nome}", cofre.id),
                });
            }
            Ok(None) => {}
            Err(err) => return Err(mapear_erro_provedor(err)),
        }
    }

    // 3. Cofres restritos autorizados para a pessoa (ou todos se admin), ordenados por (prioridade, id)
    let mut restritos_aut: Vec<&CofreRegistro> = Vec::new();
    let mut restritos_neg: Vec<&CofreRegistro> = Vec::new();
    for cofre in cofres
        .iter()
        .filter(|c| c.escopo == EscopoCofreCadastro::Restrito)
    {
        if cofre_visivel_para_ator(
            cofre.escopo,
            cofre.dono_pessoa.as_deref(),
            &cofre.lista_acesso,
            ator,
        ) {
            restritos_aut.push(cofre);
        } else {
            restritos_neg.push(cofre);
        }
    }
    restritos_aut.sort_by(|a, b| {
        a.prioridade
            .cmp(&b.prioridade)
            .then_with(|| a.id.cmp(&b.id))
    });
    for cofre in restritos_aut {
        match fonte.buscar_no_cofre(&cofre.id, nome) {
            Ok(Some(val)) => {
                return Ok(PassoResolvido {
                    valor: val,
                    origem: OrigemResolucaoChave::CofreRestrito,
                    cofre_id: Some(cofre.id.clone()),
                    chave_origem_unica: format!("cofre:{}:{nome}", cofre.id),
                });
            }
            Ok(None) => {}
            Err(err) => return Err(mapear_erro_provedor(err)),
        }
    }

    // 4. Cofre do time autorizado, ordenado por (prioridade, id)
    let mut time_aut: Vec<&CofreRegistro> = Vec::new();
    let mut time_neg: Vec<&CofreRegistro> = Vec::new();
    for cofre in cofres
        .iter()
        .filter(|c| c.escopo == EscopoCofreCadastro::Time)
    {
        if cofre_visivel_para_ator(
            cofre.escopo,
            cofre.dono_pessoa.as_deref(),
            &cofre.lista_acesso,
            ator,
        ) {
            time_aut.push(cofre);
        } else {
            time_neg.push(cofre);
        }
    }
    time_aut.sort_by(|a, b| {
        a.prioridade
            .cmp(&b.prioridade)
            .then_with(|| a.id.cmp(&b.id))
    });
    for cofre in time_aut {
        match fonte.buscar_no_cofre(&cofre.id, nome) {
            Ok(Some(val)) => {
                return Ok(PassoResolvido {
                    valor: val,
                    origem: OrigemResolucaoChave::CofreTime,
                    cofre_id: Some(cofre.id.clone()),
                    chave_origem_unica: format!("cofre:{}:{nome}", cofre.id),
                });
            }
            Ok(None) => {}
            Err(err) => return Err(mapear_erro_provedor(err)),
        }
    }

    // 5. Chave solta autorizada pela política da área (somente se habilitada)
    if politica.permitir_chave_solta_area
        && let Some(area) = politica.area_id.as_deref()
        && let Some(val) = fonte.buscar_chave_solta_area(area, nome)
    {
        return Ok(PassoResolvido {
            valor: val,
            origem: OrigemResolucaoChave::ChaveSoltaArea,
            cofre_id: None,
            chave_origem_unica: format!("solta:{area}:{nome}"),
        });
    }

    // Se a chave existir apenas em cofre restrito/time fora da lista de acesso da pessoa → exit 3
    // Usa exclusivamente metadado (nunca lê segredo nem aciona provedor em cofre proibido).
    for cofre in restritos_neg.into_iter().chain(time_neg) {
        if fonte.contem_metadado_no_cofre(&cofre.id, nome) {
            return Err(FalhaPasso::AcessoNegado(
                "Chave existe apenas em cofre restrito para o qual a pessoa não está autorizada."
                    .to_owned(),
            ));
        }
    }

    Err(FalhaPasso::NaoEncontrada)
}

fn resolver_referencia(
    referencia: &ReferenciaChave,
    ator: &AtorCofre,
    cofres: &[CofreRegistro],
    fonte: &dyn FonteResolucaoChaves,
) -> Result<PassoResolvido, FalhaPasso> {
    match referencia {
        ReferenciaChave::LocalHkdf { escopo, nome } => {
            if *escopo == EscopoReferenciaLocal::App && !ator.eh_administrador() {
                return Err(FalhaPasso::AcessoNegado(
                    "Resolução direta de chave de escopo app exige papel administrador.".to_owned(),
                ));
            }
            let escopo_cofre_alvo = match escopo {
                EscopoReferenciaLocal::Pessoal => EscopoCofreCadastro::Pessoal,
                EscopoReferenciaLocal::Restrito => EscopoCofreCadastro::Restrito,
                EscopoReferenciaLocal::Time | EscopoReferenciaLocal::App => {
                    EscopoCofreCadastro::Time
                }
            };
            let mut aut: Vec<&CofreRegistro> = Vec::new();
            let mut neg: Vec<&CofreRegistro> = Vec::new();
            for c in cofres
                .iter()
                .filter(|c| c.provedor == ProvedorCofre::LocalHkdf && c.escopo == escopo_cofre_alvo)
            {
                if cofre_visivel_para_ator(
                    c.escopo,
                    c.dono_pessoa.as_deref(),
                    &c.lista_acesso,
                    ator,
                ) {
                    aut.push(c);
                } else if c.escopo != EscopoCofreCadastro::Pessoal {
                    // Nunca incluir cofres pessoais de terceiros em `neg` (elimina oráculo e
                    // impede qualquer consulta a cofres pessoais alheios).
                    neg.push(c);
                }
            }
            aut.sort_by(|a, b| {
                a.prioridade
                    .cmp(&b.prioridade)
                    .then_with(|| a.id.cmp(&b.id))
            });
            for cofre in aut {
                match fonte.buscar_no_cofre(&cofre.id, nome) {
                    Ok(Some(val)) => {
                        return Ok(PassoResolvido {
                            valor: val,
                            origem: OrigemResolucaoChave::ReferenciaDireta,
                            cofre_id: Some(cofre.id.clone()),
                            chave_origem_unica: format!("cofre:{}:{nome}", cofre.id),
                        });
                    }
                    Ok(None) => {}
                    Err(err) => return Err(mapear_erro_provedor(err)),
                }
            }
            // Apenas metadado em cofres restrito/time negados — zero leitura de valor.
            for cofre in neg {
                if fonte.contem_metadado_no_cofre(&cofre.id, nome) {
                    return Err(FalhaPasso::AcessoNegado(
                        "Referência aponta para cofre sem autorização para a pessoa.".to_owned(),
                    ));
                }
            }
            Err(FalhaPasso::NaoEncontrada)
        }
        ReferenciaChave::ProtonPass { cofre: nome_v, .. }
        | ReferenciaChave::Onepassword { cofre: nome_v, .. } => {
            let provedor = referencia.provedor();
            let mut aut: Vec<&CofreRegistro> = Vec::new();
            let mut neg: Vec<&CofreRegistro> = Vec::new();
            for c in cofres.iter().filter(|c| c.provedor == provedor) {
                let visivel_no_provedor =
                    c.cofres_visiveis.is_empty() || c.cofres_visiveis.iter().any(|v| v == nome_v);
                if !visivel_no_provedor {
                    continue;
                }
                if cofre_visivel_para_ator(
                    c.escopo,
                    c.dono_pessoa.as_deref(),
                    &c.lista_acesso,
                    ator,
                ) {
                    aut.push(c);
                } else if c.escopo != EscopoCofreCadastro::Pessoal {
                    // Cofres pessoais de terceiros ficam completamente fora de `neg` (zero oráculo).
                    neg.push(c);
                }
            }
            aut.sort_by(|a, b| {
                ordem_escopo_externo(a.escopo)
                    .cmp(&ordem_escopo_externo(b.escopo))
                    .then_with(|| a.prioridade.cmp(&b.prioridade))
                    .then_with(|| a.id.cmp(&b.id))
            });
            for cofre in &aut {
                match fonte.buscar_referencia_externa(&cofre.id, referencia) {
                    Ok(Some(val)) => {
                        return Ok(PassoResolvido {
                            valor: val,
                            origem: OrigemResolucaoChave::ReferenciaDireta,
                            cofre_id: Some(cofre.id.clone()),
                            chave_origem_unica: format!(
                                "ext:{}:{}",
                                cofre.id,
                                referencia.canonica()
                            ),
                        });
                    }
                    Ok(None) => {}
                    Err(err) => return Err(mapear_erro_provedor(err)),
                }
            }
            if !neg.is_empty() {
                for cofre in &neg {
                    if fonte.contem_metadado_referencia_externa(&cofre.id, referencia) {
                        return Err(FalhaPasso::AcessoNegado(
                            "Referência externa pertence a cofre restrito sem autorização."
                                .to_owned(),
                        ));
                    }
                }
                if aut.is_empty()
                    && neg
                        .iter()
                        .any(|c| c.cofres_visiveis.iter().any(|v| v == nome_v))
                {
                    return Err(FalhaPasso::AcessoNegado(
                        "Cofre externo alvo pertence a cofre restrito sem autorização.".to_owned(),
                    ));
                }
            }
            Err(FalhaPasso::NaoEncontrada)
        }
    }
}

const fn ordem_escopo_externo(escopo: EscopoCofreCadastro) -> u8 {
    match escopo {
        EscopoCofreCadastro::Pessoal => 0,
        EscopoCofreCadastro::Restrito => 1,
        EscopoCofreCadastro::Time => 2,
    }
}

fn mapear_erro_provedor(err: ErroProvedorResolucao) -> FalhaPasso {
    match err {
        ErroProvedorResolucao::Timeout => {
            FalhaPasso::ErroProvedor("Timeout ao consultar provedor de cofre.".to_owned())
        }
        ErroProvedorResolucao::AcessoNegado(msg) => FalhaPasso::AcessoNegado(msg),
        ErroProvedorResolucao::Indisponivel(msg) => FalhaPasso::ErroProvedor(msg),
    }
}

fn mapear_falha_passo(
    falha: FalhaPasso,
    ator: &AtorCofre,
    chave_nome: String,
    cofre_id: Option<String>,
    politica: &PoliticaResolucaoOrqChave,
    agora_s: i64,
    profundidade: usize,
) -> ResultadoResolucaoOrqChave {
    match falha {
        FalhaPasso::NaoEncontrada => resultado_erro(
            ator,
            chave_nome,
            cofre_id,
            politica,
            agora_s,
            profundidade,
            CodigoSaidaOrqChave::NaoEncontrada,
            ResultadoAuditoriaOrqChave::NaoEncontrada,
            ErroC5Cofres::nao_encontrado(
                ERRO_CHAVE_NAO_ENCONTRADA,
                "Chave não encontrada em nenhuma origem autorizada.",
            )
            .com_regra("C5-42.3"),
        ),
        FalhaPasso::AcessoNegado(msg) => resultado_erro(
            ator,
            chave_nome,
            cofre_id,
            politica,
            agora_s,
            profundidade,
            CodigoSaidaOrqChave::AcessoNegado,
            ResultadoAuditoriaOrqChave::AcessoNegado,
            ErroC5Cofres::proibido(ERRO_ACESSO_NEGADO, msg).com_regra("C5-42.3"),
        ),
        FalhaPasso::ErroProvedor(msg) => resultado_erro(
            ator,
            chave_nome,
            cofre_id,
            politica,
            agora_s,
            profundidade,
            CodigoSaidaOrqChave::ErroProvedorOuTimeout,
            ResultadoAuditoriaOrqChave::ErroProvedor,
            ErroC5Cofres::erro_provedor(ERRO_TESTE_CONEXAO_FALHOU, msg).com_regra("C5-42.3"),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn resultado_erro(
    ator: &AtorCofre,
    chave_nome: String,
    cofre_id: Option<String>,
    politica: &PoliticaResolucaoOrqChave,
    agora_s: i64,
    profundidade_usada: usize,
    codigo_saida: CodigoSaidaOrqChave,
    resultado: ResultadoAuditoriaOrqChave,
    erro: ErroC5Cofres,
) -> ResultadoResolucaoOrqChave {
    let auditoria = RegistroAuditoriaOrqChave {
        pessoa: ator.pessoa.clone(),
        chave_nome,
        cofre_id: cofre_id.clone(),
        sessao_id: politica.sessao_id.clone(),
        resultado,
        codigo_saida: codigo_saida.codigo_exit(),
        ts: agora_s,
    };
    ResultadoResolucaoOrqChave {
        valor: None,
        codigo_saida,
        origem: None,
        cofre_id,
        profundidade_usada,
        erro: Some(erro),
        auditoria,
    }
}

/// Lista apenas os nomes e origens alcançáveis pelo ator para `orq-chave --listar` (zero valores).
/// Aplica as mesmas guardas de `resolver_orq_chave`: `SO_PEERCRED` (`uid_esperado == uid_peer`),
/// bloqueio de `so_apps` e validação estrita de `ator.pessoa`.
pub fn listar_nomes_alcancaveis_orq_chave(
    ator: &AtorCofre,
    cofres: &[CofreRegistro],
    politica: &PoliticaResolucaoOrqChave,
    nomes_env: &[String],
    chaves_por_cofre: &BTreeMap<String, Vec<String>>,
    nomes_soltas_area: &[String],
) -> Result<Vec<ItemListagemOrqChave>, ErroC5Cofres> {
    if let Some(uid_esp) = politica.uid_esperado
        && politica.uid_peer != Some(uid_esp)
    {
        return Err(ErroC5Cofres::proibido(
            ERRO_ACESSO_NEGADO,
            "UID do processo chamador diverge do titular autorizado (SO_PEERCRED).",
        )
        .com_regra("C5-42.1"));
    }
    if ator.escopo_acesso == EscopoAcessoConta::SoApps {
        return Err(ErroC5Cofres::proibido(
            ERRO_SO_APPS_PROIBIDO,
            "Contas so_apps não podem listar chaves via orq-chave.",
        )
        .com_regra("C5-40.3"));
    }
    if !identificador_pessoa_valido(&ator.pessoa) {
        return Err(ErroC5Cofres::proibido(
            ERRO_ACESSO_NEGADO,
            "Identificador de pessoa inválido em orq-chave --listar.",
        )
        .com_regra("C5-42.1"));
    }
    let mut vistos: HashSet<String> = HashSet::new();
    let mut saida: Vec<ItemListagemOrqChave> = Vec::new();

    if politica.permitir_env_sessao {
        let mut envs = nomes_env.to_vec();
        envs.sort();
        for nome in envs {
            if nome_chave_valido_lexico(&nome) && vistos.insert(nome.clone()) {
                saida.push(ItemListagemOrqChave {
                    nome,
                    origem: OrigemResolucaoChave::EnvSessao,
                    cofre_id: None,
                });
            }
        }
    }

    let mut cofres_ord: Vec<&CofreRegistro> = cofres
        .iter()
        .filter(|c| {
            cofre_visivel_para_ator(c.escopo, c.dono_pessoa.as_deref(), &c.lista_acesso, ator)
        })
        .collect();
    cofres_ord.sort_by(|a, b| {
        ordem_escopo_externo(a.escopo)
            .cmp(&ordem_escopo_externo(b.escopo))
            .then_with(|| {
                if a.escopo == EscopoCofreCadastro::Pessoal {
                    usize::from(a.provedor != ProvedorCofre::LocalHkdf)
                        .cmp(&usize::from(b.provedor != ProvedorCofre::LocalHkdf))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.prioridade.cmp(&b.prioridade))
            .then_with(|| a.id.cmp(&b.id))
    });

    for cofre in cofres_ord {
        let Some(chaves) = chaves_por_cofre.get(&cofre.id) else {
            continue;
        };
        let origem = match (cofre.escopo, cofre.provedor) {
            (EscopoCofreCadastro::Pessoal, ProvedorCofre::LocalHkdf) => {
                OrigemResolucaoChave::CofrePessoalLocal
            }
            (EscopoCofreCadastro::Pessoal, _) => OrigemResolucaoChave::CofrePessoalExterno,
            (EscopoCofreCadastro::Restrito, _) => OrigemResolucaoChave::CofreRestrito,
            (EscopoCofreCadastro::Time, _) => OrigemResolucaoChave::CofreTime,
        };
        let mut ordenadas = chaves.clone();
        ordenadas.sort();
        for nome in ordenadas {
            if nome_chave_valido_lexico(&nome) && vistos.insert(nome.clone()) {
                saida.push(ItemListagemOrqChave {
                    nome,
                    origem,
                    cofre_id: Some(cofre.id.clone()),
                });
            }
        }
    }

    if politica.permitir_chave_solta_area && politica.area_id.is_some() {
        let mut soltas = nomes_soltas_area.to_vec();
        soltas.sort();
        for nome in soltas {
            if nome_chave_valido_lexico(&nome) && vistos.insert(nome.clone()) {
                saida.push(ItemListagemOrqChave {
                    nome,
                    origem: OrigemResolucaoChave::ChaveSoltaArea,
                    cofre_id: None,
                });
            }
        }
    }

    Ok(saida)
}

// ── Redator automático de segredos em saídas (`C5-42.4`, `TC5-12`) ──────────────────────────

#[derive(Clone)]
struct EntradaRedacao {
    nome_idx: usize,
    padrao: Zeroizing<String>,
}

struct NoAc {
    filhas: Vec<(u8, u32)>,
    falha: u32,
    saidas: Vec<(usize, usize)>, // (comprimento_bytes, nome_idx)
}

impl NoAc {
    fn novo() -> Self {
        Self {
            filhas: Vec::new(),
            falha: 0,
            saidas: Vec::new(),
        }
    }

    fn buscar_filha(&self, b: u8) -> Option<u32> {
        self.filhas
            .binary_search_by_key(&b, |&(k, _)| k)
            .ok()
            .and_then(|idx| self.filhas.get(idx).map(|&(_, alvo)| alvo))
    }

    fn inserir_filha(&mut self, b: u8, alvo: u32) {
        match self.filhas.binary_search_by_key(&b, |&(k, _)| k) {
            Ok(idx) => {
                if let Some(slot) = self.filhas.get_mut(idx) {
                    slot.1 = alvo;
                }
            }
            Err(idx) => self.filhas.insert(idx, (b, alvo)),
        }
    }
}

/// Autômato Aho-Corasick em Rust puro (`O(N)` independente do número de segredos), com despacho
/// `O(1)` na raiz (`[u32; 256]`) e limpeza de transições no `Drop`.
struct AutomatoAc {
    raiz_trans: [u32; 256],
    nos: Vec<NoAc>,
}

impl Drop for AutomatoAc {
    fn drop(&mut self) {
        self.raiz_trans.zeroize();
        for no in &mut self.nos {
            for (b, alvo) in &mut no.filhas {
                b.zeroize();
                alvo.zeroize();
            }
            no.falha.zeroize();
            for (comp, nome_idx) in &mut no.saidas {
                comp.zeroize();
                nome_idx.zeroize();
            }
            no.saidas.clear();
        }
    }
}

impl AutomatoAc {
    fn construir(entradas: &[EntradaRedacao]) -> Self {
        let mut nos: Vec<NoAc> = vec![NoAc::novo()];
        let mut raiz_trans = [0u32; 256];

        for ent in entradas {
            let bytes = ent.padrao.as_bytes();
            if bytes.is_empty() {
                continue;
            }
            let mut atual = 0usize;
            for &b in bytes {
                let prox = if atual == 0 {
                    let r = raiz_trans[b as usize];
                    if r != 0 { Some(r) } else { None }
                } else {
                    nos.get(atual).and_then(|n| n.buscar_filha(b))
                };
                if let Some(p) = prox {
                    atual = p as usize;
                } else {
                    let novo_id = nos.len() as u32;
                    nos.push(NoAc::novo());
                    if atual == 0 {
                        raiz_trans[b as usize] = novo_id;
                    } else if let Some(n) = nos.get_mut(atual) {
                        n.inserir_filha(b, novo_id);
                    }
                    atual = novo_id as usize;
                }
            }
            if let Some(n) = nos.get_mut(atual) {
                n.saidas.push((bytes.len(), ent.nome_idx));
            }
        }

        // BFS para links de falha e propagação de saídas
        let mut fila: VecDeque<u32> = VecDeque::new();
        for &filho in &raiz_trans {
            if filho != 0 {
                if let Some(n) = nos.get_mut(filho as usize) {
                    n.falha = 0;
                }
                fila.push_back(filho);
            }
        }

        while let Some(u) = fila.pop_front() {
            let filhas: Vec<(u8, u32)> = nos
                .get(u as usize)
                .map(|n| n.filhas.clone())
                .unwrap_or_default();
            let u_falha = nos.get(u as usize).map_or(0, |n| n.falha);

            for (b, v) in filhas {
                let mut f = u_falha;
                let alvo_falha = loop {
                    if f == 0 {
                        break raiz_trans[b as usize];
                    }
                    if let Some(p) = nos.get(f as usize).and_then(|n| n.buscar_filha(b)) {
                        break p;
                    }
                    f = nos.get(f as usize).map_or(0, |n| n.falha);
                };
                let saidas_falha: Vec<(usize, usize)> = nos
                    .get(alvo_falha as usize)
                    .map(|n| n.saidas.clone())
                    .unwrap_or_default();
                if let Some(nv) = nos.get_mut(v as usize) {
                    nv.falha = alvo_falha;
                    nv.saidas.extend(saidas_falha);
                }
                fila.push_back(v);
            }
        }

        Self { raiz_trans, nos }
    }

    fn buscar_todos<F>(&self, texto: &[u8], mut ao_casar: F)
    where
        F: FnMut(usize, usize, usize), // (inicio_byte, fim_byte, nome_idx)
    {
        let mut estado = 0u32;
        for (pos, &b) in texto.iter().enumerate() {
            estado = if estado == 0 {
                self.raiz_trans[b as usize]
            } else {
                let mut e = estado;
                loop {
                    if e == 0 {
                        break self.raiz_trans[b as usize];
                    }
                    if let Some(p) = self.nos.get(e as usize).and_then(|n| n.buscar_filha(b)) {
                        break p;
                    }
                    e = self.nos.get(e as usize).map_or(0, |n| n.falha);
                }
            };
            if estado != 0
                && let Some(no) = self.nos.get(estado as usize)
            {
                for &(len, nome_idx) in &no.saidas {
                    let fim = pos + 1;
                    if let Some(inicio) = fim.checked_sub(len) {
                        ao_casar(inicio, fim, nome_idx);
                    }
                }
            }
        }
    }
}

/// Redator automático em memória (buffers `Zeroizing` de vida curta ligados à sessão/operação)
/// que substitui em passada única (`O(N)` via Aho-Corasick, sem cascata) ocorrências literais,
/// intercaladas com controles/`M-73`, Base64 nos 3 offsets (padrão e URL-safe, cobrindo Basic Auth)
/// e percent-encoding em qualquer caixa/mistura por `[SEGREDO_REDIGIDO:<NOME>]` (`C5-42.4`).
#[derive(Default)]
pub struct RedatorSegredos {
    nomes: Vec<String>,
    entradas: Vec<EntradaRedacao>,
    tem_espaco_em_segredo: bool,
    min_padrao_bytes: Option<usize>,
    automato: OnceLock<AutomatoAc>,
}

impl Clone for RedatorSegredos {
    fn clone(&self) -> Self {
        Self {
            nomes: self.nomes.clone(),
            entradas: self.entradas.clone(),
            tem_espaco_em_segredo: self.tem_espaco_em_segredo,
            min_padrao_bytes: self.min_padrao_bytes,
            automato: OnceLock::new(),
        }
    }
}

impl fmt::Debug for RedatorSegredos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedatorSegredos")
            .field("padroes_qtd", &self.entradas.len())
            .field("valores", &"[REDACTED]")
            .finish()
    }
}

fn eh_char_intercalacao_redacao(c: char) -> bool {
    c != '\n' && eh_char_controle_ou_m73(c)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn construir_visao_percent_decodificada(
    norm_bytes: &[u8],
    mapa_inicio: Option<&[usize]>,
    mapa_fim: Option<&[usize]>,
    mais_como_espaco: bool,
) -> (Zeroizing<Vec<u8>>, Vec<usize>, Vec<usize>) {
    let mut dec = Zeroizing::new(Vec::with_capacity(norm_bytes.len()));
    let mut dec_ini = Vec::with_capacity(norm_bytes.len());
    let mut dec_fim = Vec::with_capacity(norm_bytes.len());

    let map_i =
        |idx: usize| -> usize { mapa_inicio.and_then(|m| m.get(idx).copied()).unwrap_or(idx) };
    let map_f = |idx: usize| -> usize {
        mapa_fim
            .and_then(|m| m.get(idx).copied())
            .unwrap_or(idx + 1)
    };

    let mut i = 0usize;
    let n = norm_bytes.len();
    while i < n {
        if norm_bytes[i] == b'%'
            && i + 2 < n
            && let (Some(hi), Some(lo)) =
                (hex_nibble(norm_bytes[i + 1]), hex_nibble(norm_bytes[i + 2]))
        {
            dec.push((hi << 4) | lo);
            dec_ini.push(map_i(i));
            dec_fim.push(map_f(i + 2));
            i += 3;
            continue;
        }
        let b = if mais_como_espaco && norm_bytes[i] == b'+' {
            b' '
        } else {
            norm_bytes[i]
        };
        dec.push(b);
        dec_ini.push(map_i(i));
        dec_fim.push(map_f(i));
        i += 1;
    }

    (dec, dec_ini, dec_fim)
}

fn json_escapado_sem_aspas(valor: &str) -> Option<Zeroizing<String>> {
    let serializado = Zeroizing::new(serde_json::to_string(valor).ok()?);
    let interno = serializado.strip_prefix('"')?.strip_suffix('"')?;
    if interno == valor {
        None
    } else {
        Some(Zeroizing::new(interno.to_owned()))
    }
}

impl RedatorSegredos {
    pub fn novo() -> Self {
        Self::default()
    }

    /// Registra um segredo resolvido (`>= 8` bytes), sua forma JSON-escapada (sem aspas externas)
    /// e suas fatias Base64 nos 3 offsets (padrão e URL-safe). Variantes percent-encoded
    /// (inclusive caixa mista e `/` crua) e intercalações `M-73`/controle são cobertas diretamente na
    /// passagem de redação.
    pub fn registrar(&mut self, nome: &str, valor: &str) {
        self.registrar_com_minimo(
            nome,
            valor,
            MIN_BYTES_REDACAO_SEGREDO,
            MIN_BYTES_REDACAO_SEGREDO,
        );
    }

    /// Registra também segredos curtos (`1..=7` bytes) para contextos pontuais de saída única
    /// (como `orq.http`), mantendo `min_chars = MIN_BYTES_REDACAO_SEGREDO` nas fatias Base64 para
    /// evitar falsos positivos curtos.
    pub fn registrar_incluso_curto(&mut self, nome: &str, valor: &str) {
        self.registrar_com_minimo(
            nome,
            valor,
            VALOR_CHAVE_MIN_BYTES,
            MIN_BYTES_REDACAO_SEGREDO,
        );
    }

    fn registrar_com_minimo(
        &mut self,
        nome: &str,
        valor: &str,
        min_bytes: usize,
        min_base64: usize,
    ) {
        let min_bytes = min_bytes.max(VALOR_CHAVE_MIN_BYTES);
        if valor.len() < min_bytes {
            return;
        }
        let rotulo = if nome_chave_valido_lexico(nome) {
            nome.to_owned()
        } else {
            "SEGREDO".to_owned()
        };
        let nome_idx = if let Some(pos) = self.nomes.iter().position(|n| n == &rotulo) {
            pos
        } else {
            let idx = self.nomes.len();
            self.nomes.push(rotulo);
            idx
        };

        if valor.contains(' ') {
            self.tem_espaco_em_segredo = true;
        }

        let mut variantes: Vec<Zeroizing<String>> = vec![Zeroizing::new(valor.to_owned())];
        if valor.chars().any(eh_char_intercalacao_redacao) {
            let norm_seg = Zeroizing::new(
                valor
                    .chars()
                    .filter(|&c| !eh_char_intercalacao_redacao(c))
                    .collect::<String>(),
            );
            if norm_seg.len() >= min_bytes {
                variantes.push(norm_seg);
            }
        }
        if let Some(json_escapado) = json_escapado_sem_aspas(valor)
            && json_escapado.len() >= min_bytes
        {
            variantes.push(json_escapado);
        }
        variantes.extend(base64_variantes_3_offsets(valor.as_bytes(), min_base64));

        let mut mudou = false;
        for var in variantes {
            if var.len() < min_bytes {
                continue;
            }
            if !self
                .entradas
                .iter()
                .any(|e| e.padrao.as_str() == var.as_str())
            {
                let comp = var.len();
                self.min_padrao_bytes =
                    Some(self.min_padrao_bytes.map_or(comp, |atual| atual.min(comp)));
                self.entradas.push(EntradaRedacao {
                    nome_idx,
                    padrao: var,
                });
                mudou = true;
            }
        }
        if mudou {
            self.automato = OnceLock::new();
        }
    }

    fn obter_automato(&self) -> &AutomatoAc {
        self.automato
            .get_or_init(|| AutomatoAc::construir(&self.entradas))
    }

    /// Redige um texto em passada única sem cascata (fundindo intervalos sobrepostos),
    /// retornando `Cow::Borrowed` (0 alocações) em miss.
    pub fn redigir_texto_cow<'a>(&self, texto: &'a str) -> Cow<'a, str> {
        let Some(min_bytes) = self.min_padrao_bytes else {
            return Cow::Borrowed(texto);
        };
        if self.entradas.is_empty() || texto.len() < min_bytes {
            return Cow::Borrowed(texto);
        }

        let automato = self.obter_automato();
        let precisa_normalizar = !texto
            .bytes()
            .all(|b| (0x20..0x7F).contains(&b) || b == b'\n')
            && texto.chars().any(eh_char_intercalacao_redacao);

        let mut intervalos: Vec<(usize, usize, usize)> = Vec::new();

        // 1. Passada direta sobre os bytes originais (cobre também segredos contendo `\t` ou
        //    outro caractere filtrado em `norm`).
        let bytes = texto.as_bytes();
        automato.buscar_todos(bytes, |ini, fim, nome_idx| {
            intervalos.push((ini, fim, nome_idx));
        });

        if bytes.contains(&b'%') {
            let (dec, dec_ini, dec_fim) =
                construir_visao_percent_decodificada(bytes, None, None, false);
            automato.buscar_todos(&dec, |ini, fim, nome_idx| {
                if let (Some(&oi), Some(&of)) = (dec_ini.get(ini), dec_fim.get(fim - 1)) {
                    intervalos.push((oi, of, nome_idx));
                }
            });
        }
        if self.tem_espaco_em_segredo && bytes.contains(&b'+') {
            let (dec, dec_ini, dec_fim) =
                construir_visao_percent_decodificada(bytes, None, None, true);
            automato.buscar_todos(&dec, |ini, fim, nome_idx| {
                if let (Some(&oi), Some(&of)) = (dec_ini.get(ini), dec_fim.get(fim - 1)) {
                    intervalos.push((oi, of, nome_idx));
                }
            });
        }

        // 2. Quando houver controles/bidi/largura-zero, executa também a passada normalizada
        //    com mapeamento de volta ao espaço de índices original (anti-intercalação).
        if precisa_normalizar {
            let mut norm = Zeroizing::new(Vec::<u8>::with_capacity(texto.len()));
            let mut mapa_ini: Vec<usize> = Vec::with_capacity(texto.len());
            let mut mapa_fim: Vec<usize> = Vec::with_capacity(texto.len());
            let mut buf_utf8 = [0u8; 4];

            for (pos, ch) in texto.char_indices() {
                if eh_char_intercalacao_redacao(ch) {
                    continue;
                }
                let encoded = ch.encode_utf8(&mut buf_utf8).as_bytes();
                let fim_ch = pos + encoded.len();
                for &b in encoded {
                    norm.push(b);
                    mapa_ini.push(pos);
                    mapa_fim.push(fim_ch);
                }
            }

            automato.buscar_todos(&norm, |ini, fim, nome_idx| {
                if let (Some(&oi), Some(&of)) = (mapa_ini.get(ini), mapa_fim.get(fim - 1)) {
                    intervalos.push((oi, of, nome_idx));
                }
            });

            if norm.contains(&b'%') {
                let (dec, dec_ini, dec_fim) = construir_visao_percent_decodificada(
                    &norm,
                    Some(&mapa_ini),
                    Some(&mapa_fim),
                    false,
                );
                automato.buscar_todos(&dec, |ini, fim, nome_idx| {
                    if let (Some(&oi), Some(&of)) = (dec_ini.get(ini), dec_fim.get(fim - 1)) {
                        intervalos.push((oi, of, nome_idx));
                    }
                });
            }
            if self.tem_espaco_em_segredo && norm.contains(&b'+') {
                let (dec, dec_ini, dec_fim) = construir_visao_percent_decodificada(
                    &norm,
                    Some(&mapa_ini),
                    Some(&mapa_fim),
                    true,
                );
                automato.buscar_todos(&dec, |ini, fim, nome_idx| {
                    if let (Some(&oi), Some(&of)) = (dec_ini.get(ini), dec_fim.get(fim - 1)) {
                        intervalos.push((oi, of, nome_idx));
                    }
                });
            }
        }

        if intervalos.is_empty() {
            return Cow::Borrowed(texto);
        }

        // Ordena por início crescente e, em empate, maior comprimento primeiro.
        intervalos.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| (b.1.saturating_sub(b.0)).cmp(&(a.1.saturating_sub(a.0))))
                .then_with(|| a.2.cmp(&b.2))
        });

        // Funde intervalos sobrepostos ou adjacentes (`ini <= cur_fim` -> `cur_fim = cur_fim.max(fim)`)
        // para que nenhum sufixo de segredo parcialmente sobreposto escape em claro.
        let mut fundidos: Vec<(usize, usize, usize)> = Vec::with_capacity(intervalos.len());
        for (ini, fim, nome_idx) in intervalos {
            if ini >= fim
                || fim > texto.len()
                || !texto.is_char_boundary(ini)
                || !texto.is_char_boundary(fim)
            {
                continue;
            }
            if let Some(ultimo) = fundidos.last_mut()
                && ini <= ultimo.1
            {
                if fim > ultimo.1 {
                    ultimo.1 = fim;
                }
                continue;
            }
            fundidos.push((ini, fim, nome_idx));
        }

        if fundidos.is_empty() {
            return Cow::Borrowed(texto);
        }

        let mut saida = String::with_capacity(texto.len());
        let mut cursor = 0usize;
        for (ini, fim, nome_idx) in fundidos {
            saida.push_str(&texto[cursor..ini]);
            saida.push_str("[SEGREDO_REDIGIDO:");
            if let Some(nome) = self.nomes.get(nome_idx) {
                saida.push_str(nome);
            } else {
                saida.push_str("SEGREDO");
            }
            saida.push(']');
            cursor = fim;
        }
        saida.push_str(&texto[cursor..]);
        Cow::Owned(saida)
    }

    /// Substitui todas as ocorrências de segredos registrados por `[SEGREDO_REDIGIDO:<NOME>]`.
    pub fn redigir_texto(&self, texto: &str) -> String {
        self.redigir_texto_cow(texto).into_owned()
    }

    /// Redige recursivamente strings e chaves de um `serde_json::Value`. Retorna `true` se alterou.
    pub fn redigir_json(&self, valor: &mut Value) -> bool {
        match valor {
            Value::String(s) => match self.redigir_texto_cow(s) {
                Cow::Borrowed(_) => false,
                Cow::Owned(novo) => {
                    *s = novo;
                    true
                }
            },
            Value::Array(itens) => {
                let mut mudou = false;
                for item in itens {
                    mudou |= self.redigir_json(item);
                }
                mudou
            }
            Value::Object(mapa) => {
                let mut mudou = false;
                let chaves: Vec<String> = mapa.keys().cloned().collect();
                for k in chaves {
                    if let Some(mut v) = mapa.remove(&k) {
                        mudou |= self.redigir_json(&mut v);
                        match self.redigir_texto_cow(&k) {
                            Cow::Borrowed(_) => {
                                mapa.insert(k, v);
                            }
                            Cow::Owned(k_novo) => {
                                mudou = true;
                                mapa.insert(k_novo, v);
                            }
                        }
                    }
                }
                mudou
            }
            _ => false,
        }
    }
}
