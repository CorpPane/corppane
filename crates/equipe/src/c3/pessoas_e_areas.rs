//! Regras puras de pessoas, papéis `S-4`, convites, máquina de rebaixamento `completo -> so_apps`,
//! isolamento de nó `A7`, namespaces de `derrubar` e ciclo de vida de múltiplas áreas + `ARQ-34`
//! (`C3-17`, `C3-18.3`, `C3-19`, `C3-20`, `C3-21`, `C3-24..C3-26`).

use std::collections::HashSet;

use nucleo_fundacao::ssrf::{EsquemaHttp, validar_url_sintaxe};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::c3::{
    ErroC3, EscopoAcesso, EstadoConta, PapelContaS4, eh_hex_64, validar_area_id,
    validar_caminho_relativo_seguro, validar_raiz_rel, validar_usuario_so,
};

/// Validade mínima de convite em horas (24 h, `C3-19.1`).
pub const VALIDADE_CONVITE_MIN_HORAS: u32 = 24;
/// Validade máxima de convite em horas (7 dias = 168 h, `C3-19.1`).
pub const VALIDADE_CONVITE_MAX_HORAS: u32 = 168;
/// Validade padrão de convite em horas (`C3-19.1`).
pub const VALIDADE_CONVITE_PADRAO_HORAS: u32 = 24;
/// Comprimento mínimo da senha local em caracteres UTF-8 (`C3-06.2` / `C3-19.2`).
pub const SENHA_MIN_CHARS: usize = 12;
/// Comprimento máximo da senha local em caracteres UTF-8 (`C3-06.2` / `C3-19.2`).
pub const SENHA_MAX_CHARS: usize = 128;
/// Comprimento máximo do nome de exibição de área na API (`C3-23.1`).
pub const AREA_NOME_MAX_CHARS: usize = 60;
/// Comprimento máximo da descrição de área (`C3-40`).
pub const AREA_DESCRICAO_MAX_CHARS: usize = 500;

/// Nomes reservados que não podem ser usados como `raiz_rel` de área (`C3-24.1`).
const RAIZES_AREA_RESERVADAS: &[&str] = &[
    "apps",
    "publicados",
    "backups",
    "tmp",
    "bin",
    "etc",
    "proc",
    "sys",
    "dev",
    "root",
    "home",
    "var",
    "run",
];

/// Segmentos sensíveis `C5-07.3` (`PS-A6`) proibidos em qualquer nível de `promover_pasta`.
const SEGMENTOS_SENSIVEIS_PASTA: &[&str] = &[
    ".git",
    ".secrets",
    ".env",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
];

/// Comprimento máximo do e-mail compatível com `auth_contas.pessoa` e namespace `derrubar` (`128 B`).
pub const EMAIL_MAX_BYTES: usize = 128;

// =========================================================================
// C3-17 — Papéis S-4, escopo_acesso, último administrador e auto-alteração
// =========================================================================

/// Valida a combinação fechada `(papel, escopo_acesso)` (`C3-17.1`, `C3-17.2`).
pub fn validar_combinacao_papel_escopo(
    papel: PapelContaS4,
    escopo_acesso: EscopoAcesso,
) -> Result<(), ErroC3> {
    if papel == PapelContaS4::Administrador && escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroC3::conflito(
            "conta.administrador_so_apps_proibido",
            "Administrador nunca pode possuir escopo_acesso so_apps.",
        )
        .com_regra("C3-17.2"));
    }
    Ok(())
}

/// Valida alteração de papel ou estado da conta impondo `C3-17.3`:
/// - Auto-rebaixamento ou auto-suspensão → `409 conta.auto_alteracao_proibida`;
/// - Rebaixamento, suspensão ou exclusão do último administrador ativo → `409 conta.ultimo_administrador`.
pub fn validar_alteracao_papel_ou_estado(
    ator_pessoa: &str,
    alvo_pessoa: &str,
    papel_atual: PapelContaS4,
    estado_atual: EstadoConta,
    novo_papel: PapelContaS4,
    novo_estado: EstadoConta,
    total_admins_ativos: usize,
) -> Result<(), ErroC3> {
    let eh_proprio = ator_pessoa.trim().eq_ignore_ascii_case(alvo_pessoa.trim());
    let rebaixando_admin =
        papel_atual == PapelContaS4::Administrador && novo_papel != PapelContaS4::Administrador;
    let suspendendo_ativa =
        estado_atual == EstadoConta::Ativa && novo_estado == EstadoConta::Suspensa;
    let perde_admin_ativo = papel_atual == PapelContaS4::Administrador
        && estado_atual == EstadoConta::Ativa
        && (novo_papel != PapelContaS4::Administrador || novo_estado != EstadoConta::Ativa);

    // Quando o próprio administrador tenta se auto-rebaixar ou se auto-suspender:
    // se ainda há outro admin, é explicitamente auto-alteração; se era o único admin,
    // também bloqueia por auto-alteração/último admin.
    if eh_proprio && (rebaixando_admin || suspendendo_ativa) {
        if total_admins_ativos <= 1 && perde_admin_ativo {
            return Err(ErroC3::conflito(
                "conta.ultimo_administrador",
                "Não é possível rebaixar ou suspender o último administrador ativo da instalação.",
            )
            .com_regra("C3-17.3")
            .com_detalhes(json!({ "auto_alteracao": true })));
        }
        return Err(ErroC3::conflito(
            "conta.auto_alteracao_proibida",
            "Administrador não pode rebaixar o próprio papel nem suspender a própria conta.",
        )
        .com_regra("C3-17.3"));
    }

    if perde_admin_ativo && total_admins_ativos <= 1 {
        return Err(ErroC3::conflito(
            "conta.ultimo_administrador",
            "Não é possível rebaixar ou suspender o último administrador ativo da instalação.",
        )
        .com_regra("C3-17.3"));
    }

    Ok(())
}

/// Valida exclusão de conta contra a trava do último administrador ativo (`C3-17.3`).
pub fn validar_exclusao_conta(
    papel_alvo: PapelContaS4,
    estado_alvo: EstadoConta,
    total_admins_ativos: usize,
) -> Result<(), ErroC3> {
    if papel_alvo == PapelContaS4::Administrador
        && estado_alvo == EstadoConta::Ativa
        && total_admins_ativos <= 1
    {
        return Err(ErroC3::conflito(
            "conta.ultimo_administrador",
            "Não é possível excluir o último administrador ativo da instalação.",
        )
        .com_regra("C3-17.3"));
    }
    Ok(())
}

// =========================================================================
// C3-19 — Convites, edição de e-mail, senha UTF-8 e links com fragmento `#token=`
// =========================================================================

/// Resumo de uma conta existente usado nas validações de convite e edição de e-mail (`C3-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContaResumoEmail {
    pub pessoa: String,
    pub email: String,
    pub estado: EstadoConta,
    pub tem_senha: bool,
    pub areas_vinculadas: usize,
}

/// Vínculo inicial de área proposto em convite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AreaConviteEntrada {
    pub area_id: String,
    pub papel_area: PapelArea,
}

/// Vínculo inicial de app proposto em convite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConviteEntrada {
    pub app_slug: String,
    pub papel_app: String,
}

/// Entrada de criação de convite (`POST /api/v1/config/convites`, `C3-19.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaCriarConvite {
    pub email: String,
    pub nome_sugerido: String,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    #[serde(default)]
    pub usuario_so_sugerido: Option<String>,
    #[serde(default)]
    pub areas: Vec<AreaConviteEntrada>,
    #[serde(default)]
    pub apps: Vec<AppConviteEntrada>,
    #[serde(default)]
    pub validade_horas: Option<u32>,
    pub desafio_n3_hash: String,
}

/// Resultado validado e normalizado de criação de convite (`C3-19.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConviteValidado {
    pub email_normalizado: String,
    pub nome_sugerido: String,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    pub usuario_so_sugerido: Option<String>,
    pub validade_horas: u32,
    pub validade_segundos: i64,
    pub atualiza_conta_provisoria: bool,
}

/// Valida e normaliza endereço de e-mail (`length 3..=128`, `@` único, sem `:`, controles ou espaços).
pub fn validar_email(email: &str) -> Result<String, ErroC3> {
    let limpo = email.trim().to_ascii_lowercase();
    let len = limpo.len();
    if !(3..=EMAIL_MAX_BYTES).contains(&len) {
        return Err(ErroC3::invalido(
            "conta.email_invalido",
            "Endereço de e-mail deve ter entre 3 e 128 bytes.",
        )
        .com_regra("C3-19"));
    }
    if limpo
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'<' || b == b'>' || b == b':')
    {
        return Err(ErroC3::invalido(
            "conta.email_invalido",
            "Endereço de e-mail contém ':', espaços ou caracteres de controle.",
        )
        .com_regra("C3-19"));
    }
    let Some((local, dominio)) = limpo.split_once('@') else {
        return Err(
            ErroC3::invalido("conta.email_invalido", "Endereço de e-mail inválido.")
                .com_regra("C3-19"),
        );
    };
    if local.is_empty() || dominio.is_empty() || dominio.contains('@') {
        return Err(ErroC3::invalido(
            "conta.email_invalido",
            "Endereço de e-mail deve conter exatamente um '@'.",
        )
        .com_regra("C3-19"));
    }
    Ok(limpo)
}

/// Valida comprimento da senha local em caracteres UTF-8 (`12..=128`, `C3-06.2` / `C3-19.2`).
pub fn validar_senha_comprimento(senha: &str) -> Result<(), ErroC3> {
    let qtd_chars = senha.chars().count();
    if !(SENHA_MIN_CHARS..=SENHA_MAX_CHARS).contains(&qtd_chars) {
        return Err(ErroC3::invalido(
            "auth.senha_tamanho_invalido",
            "Senha deve conter entre 12 e 128 caracteres UTF-8.",
        )
        .com_regra("C3-06.2"));
    }
    Ok(())
}

/// Valida criação de convite conforme `C3-19.1` (incluindo conta provisória `C3-40.5`).
pub fn validar_criacao_convite(
    req: &EntradaCriarConvite,
    conta_existente: Option<&ContaResumoEmail>,
) -> Result<ConviteValidado, ErroC3> {
    let email_normalizado = validar_email(&req.email)?;
    let nome_sugerido = req.nome_sugerido.trim().to_owned();
    let nome_chars = nome_sugerido.chars().count();
    if !(1..=120).contains(&nome_chars) {
        return Err(ErroC3::invalido(
            "convite.nome_invalido",
            "Nome sugerido deve ter entre 1 e 120 caracteres.",
        )
        .com_regra("C3-19.1"));
    }

    validar_combinacao_papel_escopo(req.papel, req.escopo_acesso)?;

    let validade_horas = req.validade_horas.unwrap_or(VALIDADE_CONVITE_PADRAO_HORAS);
    if !(VALIDADE_CONVITE_MIN_HORAS..=VALIDADE_CONVITE_MAX_HORAS).contains(&validade_horas) {
        return Err(ErroC3::invalido(
            "convite.validade_invalida",
            "Validade do convite deve ficar entre 24 e 168 horas.",
        )
        .com_regra("C3-19.1"));
    }

    if !eh_hex_64(&req.desafio_n3_hash) {
        return Err(ErroC3::invalido(
            "convite.desafio_n3_invalido",
            "Convite exige desafio_n3_hash SHA-256 de 64 caracteres hexadecimais.",
        )
        .com_regra("C3-19.1"));
    }

    if req.escopo_acesso == EscopoAcesso::SoApps {
        if req.usuario_so_sugerido.is_some() {
            return Err(ErroC3::conflito(
                "conta.so_apps_vinculos_residuais",
                "Convite so_apps não pode definir usuario_so_sugerido.",
            )
            .com_regra("C3-19.1"));
        }
        if !req.areas.is_empty() {
            return Err(ErroC3::conflito(
                "conta.so_apps_vinculos_residuais",
                "Convite so_apps não pode incluir vínculos de área.",
            )
            .com_regra("C3-19.1"));
        }
    }

    if let Some(ref usuario_so) = req.usuario_so_sugerido {
        validar_usuario_so(usuario_so)?;
    }

    for area in &req.areas {
        validar_area_id(&area.area_id)?;
    }

    let mut atualiza_conta_provisoria = false;
    if let Some(existente) = conta_existente {
        match existente.estado {
            EstadoConta::Ativa | EstadoConta::Suspensa => {
                return Err(ErroC3::conflito(
                    "conta.email_em_uso",
                    "Já existe conta ativa ou suspensa usando este e-mail.",
                )
                .com_regra("C3-19.1"));
            }
            EstadoConta::ConvitePendente => {
                if existente.tem_senha {
                    return Err(ErroC3::conflito(
                        "conta.email_em_uso",
                        "Conta pendente já possui credencial definida.",
                    )
                    .com_regra("C3-19.1"));
                }
                if req.escopo_acesso == EscopoAcesso::SoApps && existente.areas_vinculadas > 0 {
                    return Err(ErroC3::conflito(
                        "conta.so_apps_vinculos_residuais",
                        "Conta provisória possui vínculos em areas_membros e não pode receber convite so_apps.",
                    )
                    .com_regra("C3-19.1"));
                }
                atualiza_conta_provisoria = true;
            }
        }
    }

    Ok(ConviteValidado {
        email_normalizado,
        nome_sugerido,
        papel: req.papel,
        escopo_acesso: req.escopo_acesso,
        usuario_so_sugerido: req.usuario_so_sugerido.clone(),
        validade_horas,
        validade_segundos: i64::from(validade_horas) * 3_600,
        atualiza_conta_provisoria,
    })
}

/// Valida edição de e-mail em `PATCH /api/v1/config/pessoas/{pessoa}` (`C3-19.3`):
/// - Conta `ativa` ou `suspensa` (ou já com senha) → `409 conta.email_imutavel`;
/// - E-mail já usado por outra conta → `409 conta.email_em_uso`.
pub fn validar_edicao_email_conta(
    conta_alvo: &ContaResumoEmail,
    novo_email: &str,
    email_em_uso_por_outra: bool,
) -> Result<String, ErroC3> {
    if conta_alvo.estado != EstadoConta::ConvitePendente || conta_alvo.tem_senha {
        return Err(ErroC3::conflito(
            "conta.email_imutavel",
            "E-mail de conta ativa ou suspensa não pode ser alterado por esta rota.",
        )
        .com_regra("C3-19.3"));
    }
    let email_norm = validar_email(novo_email)?;
    if email_em_uso_por_outra {
        return Err(ErroC3::conflito(
            "conta.email_em_uso",
            "Outra conta já utiliza este endereço de e-mail.",
        )
        .com_regra("C3-19.3"));
    }
    Ok(email_norm)
}

/// Gera link de convite colocando o token **exclusivamente no fragmento `#token=`** (nunca `?token=`).
pub fn gerar_link_convite(origem_publica: &str, token: &str) -> Result<String, ErroC3> {
    gerar_link_fragmento_token(origem_publica, "/convite", token)
}

/// Gera link de redefinição de senha com o token **exclusivamente no fragmento `#token=`** (`C3-14.2`).
pub fn gerar_link_redefinicao_senha(origem_publica: &str, token: &str) -> Result<String, ErroC3> {
    gerar_link_fragmento_token(origem_publica, "/redefinir-senha", token)
}

fn gerar_link_fragmento_token(
    origem_publica: &str,
    rota: &str,
    token: &str,
) -> Result<String, ErroC3> {
    let base = origem_publica.trim().trim_end_matches('/');
    if base.is_empty()
        || base.contains('?')
        || base.contains('#')
        || base.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ErroC3::invalido(
            "link.origem_invalida",
            "Origem pública inválida para geração de link.",
        )
        .com_regra("C3-19.1"));
    }
    if !origem_publica_link_permitida(base) {
        return Err(
            ErroC3::invalido("link.origem_insegura", "Origem pública deve usar HTTPS (ou loopback exato localhost/127.0.0.1/[::1] em desenvolvimento).")
                .com_regra("C3-19.1"),
        );
    }
    let tok = token.trim();
    if tok.len() < 16
        || tok
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#' || b == b'&')
    {
        return Err(ErroC3::invalido(
            "link.token_invalido",
            "Token inválido para geração de link em fragmento.",
        )
        .com_regra("C3-19.1"));
    }
    Ok(format!("{base}{rota}#token={tok}"))
}

fn origem_publica_link_permitida(base: &str) -> bool {
    if let Some(rest) = base.strip_prefix("https://") {
        let autoridade = rest.split('/').next().unwrap_or("");
        return !autoridade.is_empty() && !autoridade.contains('@');
    }
    if let Some(rest) = base.strip_prefix("http://") {
        // Exige somente origem (sem path) e host exato loopback (localhost, 127.0.0.1 ou [::1])
        if rest.contains('/') || rest.contains('@') {
            return false;
        }
        let (host, porta_opt) = if let Some(apos_colchete) = rest.strip_prefix('[') {
            let Some((h_v6, resto_porta)) = apos_colchete.split_once(']') else {
                return false;
            };
            let porta = if resto_porta.is_empty() {
                None
            } else if let Some(p) = resto_porta.strip_prefix(':') {
                Some(p)
            } else {
                return false;
            };
            (format!("[{h_v6}]"), porta)
        } else if let Some((h, p)) = rest.split_once(':') {
            (h.to_owned(), Some(p))
        } else {
            (rest.to_owned(), None)
        };
        if let Some(p_str) = porta_opt {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let Ok(porta) = p_str.parse::<u16>() else {
                return false;
            };
            if porta == 0 {
                return false;
            }
        }
        return host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
    }
    false
}

/// Sanitiza destino pós-login `?retornar=...` contra Open Redirect (`C3-06.3`, `TC3-05`).
pub fn sanitizar_destino_pos_login(retornar: Option<&str>, escopo: EscopoAcesso) -> String {
    let padrao = match escopo {
        EscopoAcesso::Completo => "/caixa",
        EscopoAcesso::SoApps => "/apps",
    };
    let Some(cru) = retornar.map(str::trim) else {
        return padrao.to_owned();
    };
    if !cru.starts_with('/')
        || cru.starts_with("//")
        || cru.starts_with("/\\")
        || cru.contains('\\')
        || cru.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return padrao.to_owned();
    }
    let baixo = cru.to_ascii_lowercase();
    if baixo.contains("http:") || baixo.contains("https:") || baixo.contains("javascript:") {
        return padrao.to_owned();
    }
    cru.to_owned()
}

// =========================================================================
// C3-18.3 — Máquina pura de rebaixamento `completo -> so_apps` com compensação
// =========================================================================

/// Causa de recusa/rollback da transação no passo 3 de `C3-18.3` (corrida pós-passo 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "motivo", rename_all = "snake_case")]
pub enum MotivoCorridaRebaixamento {
    VinculosResiduais { detalhes: Vec<String> },
    AgendaAtiva { detalhes: Vec<String> },
    RecursosNavegadorAtivos { detalhes: Vec<String> },
    ContasDeAgentes { detalhes: Vec<String> },
    ErroBanco { mensagem: String },
}

/// Entradas observadas para executar a máquina pura de rebaixamento `completo -> so_apps` (`C3-18.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextoRebaixamentoSoApps {
    pub pessoa: String,
    #[serde(default)]
    pub usuario_so: Option<String>,
    #[serde(default)]
    pub areas_afetadas: Vec<String>,
    /// Passo 1a: impedimentos do Caderno 10 (`trg_auth_contas_rebaixar_so_apps_c10`).
    #[serde(default)]
    pub impedimentos_c10_contas_agentes: Vec<String>,
    /// Passo 1b: recursos de agenda (`C6-05.2`) encontrados para limpeza.
    #[serde(default)]
    pub recursos_c6_para_limpar: Vec<String>,
    /// Passo 1b: recursos de navegador/proxy/extensão (`C7-05`) encontrados para limpeza.
    #[serde(default)]
    pub recursos_c7_para_limpar: Vec<String>,
    /// Passo 1c: sobras de agenda após execução de 1b.
    #[serde(default)]
    pub sobras_c6_pos_limpeza: Vec<String>,
    /// Passo 1c: sobras de navegador/proxy após execução de 1b.
    #[serde(default)]
    pub sobras_c7_pos_limpeza: Vec<String>,
    /// Passo 2: erro eventual retornado pelo `ajudante` ao suspender usuário OS.
    #[serde(default)]
    pub erro_ajudante_suspender: Option<String>,
    /// Passo 3: corrida/recusa `409` ou erro de banco após o passo 2 já ter suspendido o SO.
    #[serde(default)]
    pub corrida_transacao_passo3: Option<MotivoCorridaRebaixamento>,
    /// Se a própria compensação (`usuario_reativar` + `area_aplicar_acessos`) falhou.
    #[serde(default)]
    pub compensacao_falhou: bool,
}

/// Etapas ordenadas registradas pela máquina de rebaixamento `C3-18.3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "passo", rename_all = "snake_case")]
pub enum PassoRebaixamentoExecutado {
    Passo1aVerificacaoC10,
    Passo1bLimpezaC6Agenda { itens_limpos: usize },
    Passo1bLimpezaC7Navegador { itens_limpos: usize },
    Passo1cReconferenciaPosLimpeza,
    Passo2AjudanteUsuarioSuspender { usuario_so: String },
    Passo2AjudanteAreaAplicarAcessos { areas: Vec<String> },
    Passo3TransacaoAtomicaBanco,
    Passo3CompensacaoUsuarioReativar { usuario_so: String },
    Passo3CompensacaoAreaAplicarAcessos { areas: Vec<String> },
    Passo4DerrubarCascata { namespace: String },
}

/// Plano explícito de compensação disparado se o passo 3 falhar após o passo 2 (`C3-18.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoCompensacaoRebaixamento {
    pub usuario_so_reativar: String,
    pub areas_reaplicar_acessos: Vec<String>,
    pub limpeza_passo_1b_nao_desfeita: bool,
    pub alerta_critico_admin_obrigatorio: bool,
}

/// Desfecho completo e auditável da máquina de rebaixamento `completo -> so_apps` (`C3-18.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoRebaixamentoSoApps {
    pub concluido: bool,
    pub erro: Option<ErroC3>,
    pub passos_executados: Vec<PassoRebaixamentoExecutado>,
    pub limpou_passo_1b: bool,
    pub chamou_ajudante_suspender: bool,
    pub usuario_so_anulado_no_banco: bool,
    pub versao_seguranca_incrementada: bool,
    pub registro_diario_a5: Option<String>,
    pub namespace_derrubado: Option<String>,
    pub compensacao: Option<PlanoCompensacaoRebaixamento>,
}

/// Executa a máquina de estados estrita de rebaixamento `completo -> so_apps` (`C3-18.3`).
///
/// Ordem garantida:
/// 1a. Checa `C10` (impedimento aborta com `409 conta.so_apps_contas_de_agentes` sem limpar nada);
/// 1b. Limpa `C6-05.2` (agenda) e `C7-05` (navegador/proxy/extensão);
/// 1c. Reconfere sobras (`409 conta.so_apps_agenda_ativa` / `409 conta.so_apps_recursos_navegador_ativos`,
///     sem desfazer 1b e sem chamar o `ajudante`);
/// 2. Aciona `ajudante` (`usuario_suspender` + `area_aplicar_acessos`) **antes** de anular `usuario_so`;
///    falha no `ajudante` aborta sem anular `usuario_so`;
/// 3. Limpeza atômica no banco; se corrida/recusa `409` ocorrer após passo 2, gera e executa plano de
///    compensação (`usuario_reativar` + `area_aplicar_acessos`, preservando nota de que 1b não é
///    desfeito) antes de devolver `409`;
/// 4. Dispara `derrubar("pessoa:<pessoa>")`.
pub fn executar_rebaixamento_so_apps(
    ctx: &ContextoRebaixamentoSoApps,
) -> ResultadoRebaixamentoSoApps {
    let mut passos = Vec::new();

    // Passo 1a — Contas de agentes (C10): sem limpar nada e sem chamar ajudante!
    passos.push(PassoRebaixamentoExecutado::Passo1aVerificacaoC10);
    if !ctx.impedimentos_c10_contas_agentes.is_empty() {
        let erro = ErroC3::conflito(
            "conta.so_apps_contas_de_agentes",
            "Existem contas de agente ou fluxos ativos que impedem o rebaixamento para so_apps.",
        )
        .com_regra("C3-18.3")
        .com_detalhes(json!({
            "pendentes": ctx.impedimentos_c10_contas_agentes,
            "limpeza_executada": false,
        }));
        return ResultadoRebaixamentoSoApps {
            concluido: false,
            erro: Some(erro),
            passos_executados: passos,
            limpou_passo_1b: false,
            chamou_ajudante_suspender: false,
            usuario_so_anulado_no_banco: false,
            versao_seguranca_incrementada: false,
            registro_diario_a5: None,
            namespace_derrubado: None,
            compensacao: None,
        };
    }

    // Passo 1b — Limpezas C6-05.2 (agenda) e C7-05 (navegador/proxy/extensão)
    passos.push(PassoRebaixamentoExecutado::Passo1bLimpezaC6Agenda {
        itens_limpos: ctx.recursos_c6_para_limpar.len(),
    });
    passos.push(PassoRebaixamentoExecutado::Passo1bLimpezaC7Navegador {
        itens_limpos: ctx.recursos_c7_para_limpar.len(),
    });

    // Passo 1c — Reconferência do que sobrou após 1b (sem chamar ajudante; 1b não é desfeito)
    passos.push(PassoRebaixamentoExecutado::Passo1cReconferenciaPosLimpeza);
    if !ctx.sobras_c6_pos_limpeza.is_empty() {
        let erro = ErroC3::conflito(
            "conta.so_apps_agenda_ativa",
            "Restam itens de agenda ativos após a limpeza; o que já foi limpo no passo 1b não é desfeito.",
        )
        .com_regra("C3-18.3")
        .com_detalhes(json!({
            "restantes": ctx.sobras_c6_pos_limpeza,
            "limpeza_passo_1b_mantida": true,
        }));
        return ResultadoRebaixamentoSoApps {
            concluido: false,
            erro: Some(erro),
            passos_executados: passos,
            limpou_passo_1b: true,
            chamou_ajudante_suspender: false,
            usuario_so_anulado_no_banco: false,
            versao_seguranca_incrementada: false,
            registro_diario_a5: None,
            namespace_derrubado: None,
            compensacao: None,
        };
    }
    if !ctx.sobras_c7_pos_limpeza.is_empty() {
        let erro = ErroC3::conflito(
            "conta.so_apps_recursos_navegador_ativos",
            "Restam recursos ativos de navegador ou proxy após a limpeza; o que já foi limpo no passo 1b não é desfeito.",
        )
        .com_regra("C3-18.3")
        .com_detalhes(json!({
            "restantes": ctx.sobras_c7_pos_limpeza,
            "limpeza_passo_1b_mantida": true,
        }));
        return ResultadoRebaixamentoSoApps {
            concluido: false,
            erro: Some(erro),
            passos_executados: passos,
            limpou_passo_1b: true,
            chamou_ajudante_suspender: false,
            usuario_so_anulado_no_banco: false,
            versao_seguranca_incrementada: false,
            registro_diario_a5: None,
            namespace_derrubado: None,
            compensacao: None,
        };
    }

    // Passo 2 — Suspensão no SO via ajudante ANTES de anular usuario_so no banco
    let mut suspendeu_usuario_so: Option<String> = None;
    if let Some(ref usuario_so) = ctx.usuario_so {
        passos.push(PassoRebaixamentoExecutado::Passo2AjudanteUsuarioSuspender {
            usuario_so: usuario_so.clone(),
        });
        if let Some(ref motivo_falha) = ctx.erro_ajudante_suspender {
            let erro = ErroC3::indisponivel(
                "ajudante.falha_usuario_suspender",
                "Falha ao suspender usuário Linux no ajudante; usuario_so mantido intacto no banco.",
            )
            .com_regra("C3-18.3")
            .com_detalhes(json!({
                "motivo": motivo_falha,
                "usuario_so_preservado": usuario_so,
                "limpeza_passo_1b_mantida": true,
            }));
            return ResultadoRebaixamentoSoApps {
                concluido: false,
                erro: Some(erro),
                passos_executados: passos,
                limpou_passo_1b: true,
                chamou_ajudante_suspender: true,
                usuario_so_anulado_no_banco: false,
                versao_seguranca_incrementada: false,
                registro_diario_a5: None,
                namespace_derrubado: None,
                compensacao: None,
            };
        }
        suspendeu_usuario_so = Some(usuario_so.clone());
        if !ctx.areas_afetadas.is_empty() {
            passos.push(
                PassoRebaixamentoExecutado::Passo2AjudanteAreaAplicarAcessos {
                    areas: ctx.areas_afetadas.clone(),
                },
            );
        }
    }

    // Passo 3 — Limpeza atômica no banco + plano explícito de compensação em corrida/recusa
    passos.push(PassoRebaixamentoExecutado::Passo3TransacaoAtomicaBanco);
    if let Some(ref corrida) = ctx.corrida_transacao_passo3 {
        let compensacao = suspendeu_usuario_so.as_ref().map(|usuario_so| {
            passos.push(
                PassoRebaixamentoExecutado::Passo3CompensacaoUsuarioReativar {
                    usuario_so: usuario_so.clone(),
                },
            );
            passos.push(
                PassoRebaixamentoExecutado::Passo3CompensacaoAreaAplicarAcessos {
                    areas: ctx.areas_afetadas.clone(),
                },
            );
            PlanoCompensacaoRebaixamento {
                usuario_so_reativar: usuario_so.clone(),
                areas_reaplicar_acessos: ctx.areas_afetadas.clone(),
                limpeza_passo_1b_nao_desfeita: true,
                alerta_critico_admin_obrigatorio: ctx.compensacao_falhou,
            }
        });

        let (codigo, mensagem, detalhes_lista) = match corrida {
            MotivoCorridaRebaixamento::VinculosResiduais { detalhes } => (
                "conta.so_apps_vinculos_residuais",
                "Corrida na transação: vínculos residuais impediram o rebaixamento; acesso SO compensado, mas o passo 1b não é desfeito.",
                json!(detalhes),
            ),
            MotivoCorridaRebaixamento::AgendaAtiva { detalhes } => (
                "conta.so_apps_agenda_ativa",
                "Corrida na transação: item de agenda ativo surgiu após o passo 1; acesso SO compensado, mas o passo 1b não é desfeito.",
                json!(detalhes),
            ),
            MotivoCorridaRebaixamento::RecursosNavegadorAtivos { detalhes } => (
                "conta.so_apps_recursos_navegador_ativos",
                "Corrida na transação: recurso de navegador/proxy ativo surgiu após o passo 1; acesso SO compensado, mas o passo 1b não é desfeito.",
                json!(detalhes),
            ),
            MotivoCorridaRebaixamento::ContasDeAgentes { detalhes } => (
                "conta.so_apps_contas_de_agentes",
                "Corrida na transação: conta de agente surgiu após o passo 1a; acesso SO compensado, mas o passo 1b não é desfeito.",
                json!(detalhes),
            ),
            MotivoCorridaRebaixamento::ErroBanco { mensagem } => (
                "conta.so_apps_transacao_falhou",
                "Falha transacional no rebaixamento; acesso SO compensado, mas o passo 1b não é desfeito.",
                json!(mensagem),
            ),
        };

        let erro = ErroC3::conflito(codigo, mensagem)
            .com_regra("C3-18.3")
            .com_detalhes(json!({
                "causa": detalhes_lista,
                "compensacao_aplicada": compensacao.is_some(),
                "compensacao_falhou": ctx.compensacao_falhou,
                "limpeza_passo_1b_mantida": true,
            }));
        return ResultadoRebaixamentoSoApps {
            concluido: false,
            erro: Some(erro),
            passos_executados: passos,
            limpou_passo_1b: true,
            chamou_ajudante_suspender: suspendeu_usuario_so.is_some(),
            usuario_so_anulado_no_banco: false,
            versao_seguranca_incrementada: false,
            registro_diario_a5: None,
            namespace_derrubado: None,
            compensacao,
        };
    }

    // Passo 4 — Cascata imediata derrubar("pessoa:<pessoa>")
    // Se o identificador não produzir namespace válido, falha fechado acionando compensação!
    let namespace = match NamespaceDerrubar::pessoa(&ctx.pessoa) {
        Ok(ns) => ns.formatar(),
        Err(err_ns) => {
            let compensacao = suspendeu_usuario_so.as_ref().map(|usuario_so| {
                passos.push(
                    PassoRebaixamentoExecutado::Passo3CompensacaoUsuarioReativar {
                        usuario_so: usuario_so.clone(),
                    },
                );
                passos.push(
                    PassoRebaixamentoExecutado::Passo3CompensacaoAreaAplicarAcessos {
                        areas: ctx.areas_afetadas.clone(),
                    },
                );
                PlanoCompensacaoRebaixamento {
                    usuario_so_reativar: usuario_so.clone(),
                    areas_reaplicar_acessos: ctx.areas_afetadas.clone(),
                    limpeza_passo_1b_nao_desfeita: true,
                    alerta_critico_admin_obrigatorio: ctx.compensacao_falhou,
                }
            });
            let erro = err_ns.com_detalhes(json!({
                "etapa": "passo_4_derrubar",
                "compensacao_aplicada": compensacao.is_some(),
                "compensacao_falhou": ctx.compensacao_falhou,
                "limpeza_passo_1b_mantida": true,
            }));
            return ResultadoRebaixamentoSoApps {
                concluido: false,
                erro: Some(erro),
                passos_executados: passos,
                limpou_passo_1b: true,
                chamou_ajudante_suspender: suspendeu_usuario_so.is_some(),
                usuario_so_anulado_no_banco: false,
                versao_seguranca_incrementada: false,
                registro_diario_a5: None,
                namespace_derrubado: None,
                compensacao,
            };
        }
    };
    passos.push(PassoRebaixamentoExecutado::Passo4DerrubarCascata {
        namespace: namespace.clone(),
    });

    ResultadoRebaixamentoSoApps {
        concluido: true,
        erro: None,
        passos_executados: passos,
        limpou_passo_1b: true,
        chamou_ajudante_suspender: suspendeu_usuario_so.is_some(),
        usuario_so_anulado_no_banco: true,
        versao_seguranca_incrementada: true,
        registro_diario_a5: Some("alterar_escopo_acesso".to_owned()),
        namespace_derrubado: Some(namespace),
        compensacao: None,
    }
}

// =========================================================================
// C3-20 / C3-21 — Isolamento de nó `A7` e os 4 namespaces de `derrubar`
// =========================================================================

/// Registro imutável de um nó pareado (`nos_usuarios_so`, `C3-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroNoUsuarioSo {
    pub no_id: String,
    pub dono_pessoa: String,
    pub usuario_so_fixado: String,
    #[serde(default)]
    pub uid_so_fixado: Option<u32>,
    pub sistema_op: String,
    pub revogado: bool,
}

/// Pessoa proposta em `PUT /api/v1/nos/{no}/autorizados` (`C3-20.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropostaAutorizadoNo {
    pub pessoa: String,
    pub escopo_acesso: EscopoAcesso,
    #[serde(default)]
    pub usuario_so: Option<String>,
    #[serde(default)]
    pub uid_so: Option<u32>,
}

/// Valida reconexão de nó pareado contra o usuário OS e UID fixados (`C3-20.3`).
pub fn validar_reconexao_no_a7(
    no: &RegistroNoUsuarioSo,
    usuario_so_declarado: &str,
    uid_so_declarado: Option<u32>,
) -> Result<(), ErroC3> {
    if no.revogado {
        return Err(
            ErroC3::nao_autenticado("no.revogado", "Nó revogado não pode reconectar.")
                .com_regra("C3-20.2"),
        );
    }
    let usuario_ok = usuario_so_declarado == no.usuario_so_fixado;
    let uid_ok = match (no.uid_so_fixado, uid_so_declarado) {
        (Some(fixado), Some(declarado)) => fixado == declarado,
        (Some(_), None) => false,
        (None, Some(_)) => false,
        (None, None) => true,
    };
    if !usuario_ok || !uid_ok {
        return Err(ErroC3::proibido(
            "conexao.usuario_so_divergente",
            "Usuário OS ou UID declarado na reconexão diverge do valor fixado no pareamento.",
        )
        .com_regra("C3-20.3")
        .com_detalhes(json!({
            "no_id": no.no_id,
            "fechar_canal": true,
            "auditoria_critica": true,
            "avisar_dono_e_admins": true,
        })));
    }
    Ok(())
}

/// Valida `PUT /api/v1/nos/{no}/autorizados` sob a trava `A7` (`C3-20.4`).
///
/// Recusa com `403 no.isolamento_usuario_so` qualquer tentativa de autorizar pessoa cujo usuário OS
/// (ou UID) não corresponda exatamente ao fixado no nó.
pub fn validar_autorizados_no_a7(
    no: &RegistroNoUsuarioSo,
    propostas: &[PropostaAutorizadoNo],
) -> Result<(), ErroC3> {
    if no.revogado {
        return Err(ErroC3::conflito(
            "no.revogado",
            "Não é possível alterar autorizados de nó revogado.",
        )
        .com_regra("C3-20.4"));
    }
    for prop in propostas {
        if prop.escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroC3::proibido(
                "no.isolamento_usuario_so",
                "Conta so_apps não possui usuário OS e não pode ser autorizada em nó.",
            )
            .com_regra("C3-20.4"));
        }
        let usuario_igual = prop.usuario_so.as_deref() == Some(no.usuario_so_fixado.as_str());
        let uid_igual = match no.uid_so_fixado {
            Some(uid_fixado) => prop.uid_so == Some(uid_fixado),
            None => true,
        };
        if !usuario_igual || !uid_igual {
            return Err(ErroC3::proibido(
                "no.isolamento_usuario_so",
                "Isolamento A7 proíbe autorizar pessoa pertencente a outro usuário do sistema operacional.",
            )
            .com_regra("C3-20.4")
            .com_detalhes(json!({
                "no_id": no.no_id,
                "pessoa_recusada": prop.pessoa,
            })));
        }
    }
    Ok(())
}

/// Valida exclusão de nó quando há perfis ou resíduos pendentes de conta do time (`C3-20.5`).
pub fn validar_remocao_no_perfis_time(perfis_time_pendentes: &[String]) -> Result<(), ErroC3> {
    if !perfis_time_pendentes.is_empty() {
        return Err(ErroC3::conflito(
            "no.perfis_do_time_pendentes",
            "Nó possui perfis ou resíduos pendentes de contas do time e não pode ser apagado.",
        )
        .com_regra("C3-20.5")
        .com_detalhes(json!({ "pendentes": perfis_time_pendentes })));
    }
    Ok(())
}

/// Valida troca de `dono_pessoa` de um nó quando existem perfis vinculados (`C3-20.5`).
pub fn validar_troca_dono_no_perfis(perfis_vinculados: &[String]) -> Result<(), ErroC3> {
    if !perfis_vinculados.is_empty() {
        return Err(ErroC3::conflito(
            "no.dono_com_perfis",
            "Não é possível trocar dono_pessoa enquanto houver perfis vinculados ao nó.",
        )
        .com_regra("C3-20.5")
        .com_detalhes(json!({ "perfis": perfis_vinculados })));
    }
    Ok(())
}

/// Os exatamente `4` namespaces suportados pelo barramento interno `derrubar` (`C3-21.1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum NamespaceDerrubar {
    Web { sessao_hash: String },
    Dev { aparelho_id: String },
    Pessoa { pessoa: String },
    PessoaAparelhos { pessoa: String },
}

impl NamespaceDerrubar {
    /// Constrói o namespace `web:<sessao_hash>`.
    pub fn web(sessao_hash: impl Into<String>) -> Result<Self, ErroC3> {
        let valor = validar_token_namespace(&sessao_hash.into())?;
        Ok(Self::Web { sessao_hash: valor })
    }

    /// Constrói o namespace `dev:<aparelho_id>`.
    pub fn dev(aparelho_id: impl Into<String>) -> Result<Self, ErroC3> {
        let valor = validar_token_namespace(&aparelho_id.into())?;
        Ok(Self::Dev { aparelho_id: valor })
    }

    /// Constrói o namespace `pessoa:<pessoa>`.
    pub fn pessoa(pessoa: impl Into<String>) -> Result<Self, ErroC3> {
        let valor = validar_token_namespace(&pessoa.into())?;
        Ok(Self::Pessoa { pessoa: valor })
    }

    /// Constrói o namespace `pessoa:<pessoa>:aparelhos`.
    pub fn pessoa_aparelhos(pessoa: impl Into<String>) -> Result<Self, ErroC3> {
        let valor = validar_token_namespace(&pessoa.into())?;
        Ok(Self::PessoaAparelhos { pessoa: valor })
    }

    /// Formata no identificador canônico de barramento `C3-21.1`.
    pub fn formatar(&self) -> String {
        match self {
            Self::Web { sessao_hash } => format!("web:{sessao_hash}"),
            Self::Dev { aparelho_id } => format!("dev:{aparelho_id}"),
            Self::Pessoa { pessoa } => format!("pessoa:{pessoa}"),
            Self::PessoaAparelhos { pessoa } => format!("pessoa:{pessoa}:aparelhos"),
        }
    }

    /// Interpreta uma string de canal estritamente em um dos 4 namespaces fechados.
    pub fn parsear(canal: &str) -> Result<Self, ErroC3> {
        if let Some(rest) = canal.strip_prefix("web:") {
            return Self::web(rest);
        }
        if let Some(rest) = canal.strip_prefix("dev:") {
            return Self::dev(rest);
        }
        if let Some(rest) = canal.strip_prefix("pessoa:") {
            if let Some(pessoa) = rest.strip_suffix(":aparelhos") {
                return Self::pessoa_aparelhos(pessoa);
            }
            return Self::pessoa(rest);
        }
        Err(ErroC3::invalido(
            "derrubar.namespace_invalido",
            "Namespace de barramento fora dos 4 formatos fechados (web, dev, pessoa, pessoa:aparelhos).",
        )
        .com_regra("C3-21.1"))
    }
}

fn validar_token_namespace(cru: &str) -> Result<String, ErroC3> {
    let limpo = cru.trim();
    if limpo.is_empty()
        || limpo.len() > 128
        || limpo.contains(':')
        || limpo.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ErroC3::invalido(
            "derrubar.identificador_invalido",
            "Identificador do namespace derrubar não pode ser vazio, conter ':' ou caracteres de controle.",
        )
        .com_regra("C3-21.1"));
    }
    Ok(limpo.to_owned())
}

// =========================================================================
// C3-23..C3-26 — Múltiplas áreas, membros, arquivamento, área ativa e ARQ-34
// =========================================================================

/// Conjunto fechado de papéis em `areas_membros.papel_area` (`C3-23.1`, nunca `"admin"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelArea {
    Administrador,
    Operador,
    SomenteLeitura,
}

/// Paleta fechada de 8 cores de área (`C3-23.1` / `EM-T2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CorArea {
    #[default]
    Neutro,
    Azul,
    Verde,
    Ambar,
    Coral,
    Roxo,
    Ciano,
    Rosa,
}

/// Política de acesso da área (`C3-23.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaAcessoArea {
    #[default]
    Lista,
    TodosMembros,
    SomenteAdmins,
}

/// Origem na criação de área (`POST /api/v1/areas`, `C3-24.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origem", rename_all = "snake_case")]
pub enum OrigemCriacaoArea {
    Vazia,
    Repositorio {
        repo_url: String,
    },
    PromoverPasta {
        area_origem_id: String,
        pasta_origem_rel: String,
    },
}

/// Membro proposto para inclusão na área.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembroAreaProposto {
    pub pessoa: String,
    pub escopo_acesso: EscopoAcesso,
    pub papel_area: PapelArea,
}

/// Entrada de criação de área (`POST /api/v1/areas`, `C3-24.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaCriarArea {
    pub id: String,
    pub nome: String,
    #[serde(default)]
    pub descricao: String,
    #[serde(default)]
    pub cor: CorArea,
    #[serde(default)]
    pub politica_acesso: PoliticaAcessoArea,
    pub origem: OrigemCriacaoArea,
    #[serde(default)]
    pub membros: Vec<MembroAreaProposto>,
    #[serde(default)]
    pub cota_bytes: Option<u64>,
}

/// Representação validada da área pronta para persistência e provisionamento no `ajudante`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AreaCriacaoValidada {
    pub id: String,
    pub raiz_rel: String,
    pub grupo_so: String,
    pub nome: String,
    pub descricao: String,
    pub cor: CorArea,
    pub politica_acesso: PoliticaAcessoArea,
    pub cota_bytes: Option<u64>,
}

/// Estado atual de uma área para validação de `PATCH /api/v1/areas/{id}` (`C3-24.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoAreaAtual {
    pub id: String,
    pub raiz_rel: String,
    pub etag: String,
    pub arquivada: bool,
}

/// Entrada de edição lógica de área (`PATCH /api/v1/areas/{id}`, `C3-24.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaPatchArea {
    pub etag_base: String,
    /// Se enviado pelo cliente tentando renomear `id` → recusado (`id` é imutável!).
    #[serde(default)]
    pub id_tentativa: Option<String>,
    /// Se enviado pelo cliente tentando mover `raiz_rel` → recusado (`raiz_rel` é imutável!).
    #[serde(default)]
    pub raiz_rel_tentativa: Option<String>,
    #[serde(default)]
    pub nome: Option<String>,
    #[serde(default)]
    pub descricao: Option<String>,
    #[serde(default)]
    pub cor: Option<CorArea>,
    #[serde(default)]
    pub politica_acesso: Option<PoliticaAcessoArea>,
    #[serde(default)]
    pub cota_bytes: Option<Option<u64>>,
}

/// Resumo de membro ativo de uma área para avaliação de `ARQ-34` (`C3-26.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembroAreaAtivo {
    pub pessoa: String,
    pub papel_conta: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    pub estado_conta: EstadoConta,
    pub papel_area: PapelArea,
}

/// Valida `repo_url` em criação de área `origem == "repositorio"` (`C3-24.1` + `R12`):
/// exige `https://`, recusa `@` (credencial embutida) e aplica guarda SSRF única `R12`.
pub fn validar_repo_url_area(repo_url: &str) -> Result<String, ErroC3> {
    let limpo = repo_url.trim();
    if limpo.contains('@') {
        return Err(ErroC3::invalido(
            "area.repo_url_credencial_proibida",
            "URL de repositório não pode conter '@' ou credenciais embutidas.",
        )
        .com_regra("C3-24.1"));
    }
    let validada = validar_url_sintaxe(limpo).map_err(|r| {
        ErroC3::invalido("area.repo_url_ssrf_recusada", r.mensagem).com_regra("C3-24.1")
    })?;
    if validada.esquema != EsquemaHttp::Https {
        return Err(ErroC3::invalido(
            "area.repo_url_https_obrigatorio",
            "URL de repositório da área deve usar estritamente https://.",
        )
        .com_regra("C3-24.1"));
    }
    Ok(validada.url.to_string())
}

/// Valida criação de área (`POST /api/v1/areas`, `C3-23.1`, `C3-24.1`).
pub fn validar_criacao_area(
    req: &EntradaCriarArea,
    ids_existentes: &[String],
    raizes_existentes: &[String],
) -> Result<AreaCriacaoValidada, ErroC3> {
    validar_area_id(&req.id)?;
    let raiz_rel = req.id.clone();
    validar_raiz_rel(&raiz_rel)?;

    if RAIZES_AREA_RESERVADAS.contains(&raiz_rel.as_str()) {
        return Err(ErroC3::invalido(
            "area.raiz_rel_reservada",
            "Identificador colide com diretório reservado do sistema.",
        )
        .com_regra("C3-24.1"));
    }

    let ids_set: HashSet<&str> = ids_existentes.iter().map(String::as_str).collect();
    if ids_set.contains(req.id.as_str()) {
        return Err(ErroC3::conflito(
            "area.id_ja_existe",
            "Já existe uma área cadastrada com este identificador.",
        )
        .com_regra("C3-24.1"));
    }
    let raizes_set: HashSet<&str> = raizes_existentes.iter().map(String::as_str).collect();
    if raizes_set.contains(raiz_rel.as_str()) {
        return Err(ErroC3::conflito(
            "area.raiz_rel_colisao",
            "Já existe uma área usando este caminho relativo.",
        )
        .com_regra("C3-24.1"));
    }

    let nome = req.nome.trim().to_owned();
    let nome_chars = nome.chars().count();
    if !(1..=AREA_NOME_MAX_CHARS).contains(&nome_chars) {
        return Err(ErroC3::invalido(
            "area.nome_invalido",
            "Nome da área deve ter entre 1 e 60 caracteres.",
        )
        .com_regra("C3-23.1"));
    }

    let descricao = req.descricao.trim().to_owned();
    if descricao.chars().count() > AREA_DESCRICAO_MAX_CHARS {
        return Err(ErroC3::invalido(
            "area.descricao_grande_demais",
            "Descrição da área não pode ultrapassar 500 caracteres.",
        )
        .com_regra("C3-23.1"));
    }

    if let Some(cota) = req.cota_bytes
        && cota == 0
    {
        return Err(ErroC3::invalido(
            "area.cota_invalida",
            "Cota em bytes da área deve ser maior que zero.",
        )
        .com_regra("C3-24.1"));
    }

    match &req.origem {
        OrigemCriacaoArea::Vazia => {}
        OrigemCriacaoArea::Repositorio { repo_url } => {
            let _ = validar_repo_url_area(repo_url)?;
        }
        OrigemCriacaoArea::PromoverPasta {
            area_origem_id,
            pasta_origem_rel,
        } => {
            validar_area_id(area_origem_id)?;
            validar_caminho_relativo_seguro(pasta_origem_rel, "area.pasta_origem_invalida")?;
            if contem_caminho_sensivel_c5_07_3(pasta_origem_rel) {
                return Err(ErroC3::proibido(
                    "area.pasta_origem_sensivel",
                    "Pasta sensível (C5-07.3) não pode ser promovida como área.",
                )
                .com_regra("C3-24.1"));
            }
        }
    }

    for membro in &req.membros {
        validar_vinculo_membro_area(membro.escopo_acesso, membro.papel_area)?;
    }

    Ok(AreaCriacaoValidada {
        grupo_so: format!("orq-area-{}", req.id),
        id: req.id.clone(),
        raiz_rel,
        nome,
        descricao,
        cor: req.cor,
        politica_acesso: req.politica_acesso,
        cota_bytes: req.cota_bytes,
    })
}

/// Valida edição lógica (`PATCH /api/v1/areas/{id}`, `C3-24.2`): impõe imutabilidade estrita de
/// `id` e `raiz_rel` e controle otimista por `etag_base`.
pub fn validar_patch_area(atual: &EstadoAreaAtual, patch: &EntradaPatchArea) -> Result<(), ErroC3> {
    if let Some(ref id_tent) = patch.id_tentativa
        && id_tent != &atual.id
    {
        return Err(ErroC3::conflito(
            "area.id_imutavel",
            "O identificador da área é imutável após a criação.",
        )
        .com_regra("C3-24.2"));
    }
    if let Some(ref raiz_tent) = patch.raiz_rel_tentativa
        && raiz_tent != &atual.raiz_rel
    {
        return Err(ErroC3::conflito(
            "area.raiz_rel_imutavel",
            "O caminho raiz_rel da área é imutável após a criação.",
        )
        .com_regra("C3-24.2"));
    }
    if patch.etag_base.trim() != atual.etag.trim() {
        return Err(ErroC3::conflito(
            "area.etag_divergente",
            "A área foi alterada concorrentemente; recarregue e tente novamente.",
        )
        .com_regra("C3-24.2"));
    }
    if let Some(ref nome) = patch.nome {
        let qtd = nome.trim().chars().count();
        if !(1..=AREA_NOME_MAX_CHARS).contains(&qtd) {
            return Err(ErroC3::invalido(
                "area.nome_invalido",
                "Nome da área deve ter entre 1 e 60 caracteres.",
            )
            .com_regra("C3-23.1"));
        }
    }
    if let Some(ref desc) = patch.descricao
        && desc.trim().chars().count() > AREA_DESCRICAO_MAX_CHARS
    {
        return Err(ErroC3::invalido(
            "area.descricao_grande_demais",
            "Descrição da área não pode ultrapassar 500 caracteres.",
        )
        .com_regra("C3-23.1"));
    }
    if let Some(Some(cota)) = patch.cota_bytes
        && cota == 0
    {
        return Err(ErroC3::invalido(
            "area.cota_invalida",
            "Cota em bytes da área deve ser maior que zero.",
        )
        .com_regra("C3-24.2"));
    }
    Ok(())
}

/// Valida vínculo em `areas_membros` (`C3-24.3`): recusa `so_apps` com `409 area.so_apps_proibido`.
pub fn validar_vinculo_membro_area(
    escopo_acesso: EscopoAcesso,
    _papel_area: PapelArea,
) -> Result<(), ErroC3> {
    if escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroC3::conflito(
            "area.so_apps_proibido",
            "Conta com escopo so_apps não pode ser vinculada em areas_membros.",
        )
        .com_regra("C3-24.3"));
    }
    Ok(())
}

/// Versão da lista de membros de uma área (CAS do `PUT /api/v1/areas/{id}/membros`), derivada
/// do conteúdo: `SHA-256` de `pessoa\tpapel_area\n` por membro, em ordem de `pessoa`, cortado em
/// 24 hex e entre aspas, como a `etag` da área. Gira quando alguém entra, sai ou muda de papel;
/// não depende de `adicionado_em`/`adicionado_por` nem da ordem de entrada. Separada da `etag` da
/// área de propósito: aquela é a versão de nome/descrição/cor (CAS do `PATCH`) e não muda aqui.
pub fn etag_membros_area<'a>(membros: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut linhas: Vec<(&str, &str)> = membros.into_iter().collect();
    linhas.sort_unstable();
    let mut base = String::from("membros-v1\n");
    for (pessoa, papel) in linhas {
        base.push_str(pessoa);
        base.push('\t');
        base.push_str(papel);
        base.push('\n');
    }
    let hex = crate::c3::autenticacao_2fa::sha256_hex(base.as_bytes());
    format!("\"m-{}\"", hex.get(..24).unwrap_or(hex.as_str()))
}

/// Trava contra arquivamento ou exclusão da última área ativa (`C3-25.1` → `409 area.ultima_ativa`).
pub fn validar_arquivamento_area(
    area_ja_arquivada: bool,
    total_areas_ativas: usize,
) -> Result<(), ErroC3> {
    if !area_ja_arquivada && total_areas_ativas <= 1 {
        return Err(ErroC3::conflito(
            "area.ultima_ativa",
            "Não é possível arquivar ou remover a última área ativa da instalação.",
        )
        .com_regra("C3-25.1"));
    }
    Ok(())
}

/// Transição automática de `area_ativa_id` (`PES-17` / `C3-25.3`).
///
/// - `so_apps` recebe sempre `None`;
/// - se a área ativa atual continua autorizada e ativa, é preservada;
/// - se foi arquivada ou revogada, transita automaticamente para a próxima área ativa autorizada
///   (ou `None` se não houver nenhuma), evitando que a pessoa fique presa em erro.
pub fn resolver_area_ativa_automatica(
    escopo_acesso: EscopoAcesso,
    area_ativa_atual: Option<&str>,
    areas_ativas_autorizadas: &[String],
) -> Option<String> {
    if escopo_acesso == EscopoAcesso::SoApps {
        return None;
    }
    if let Some(atual) = area_ativa_atual
        && areas_ativas_autorizadas.iter().any(|a| a == atual)
    {
        return Some(atual.to_owned());
    }
    areas_ativas_autorizadas.first().cloned()
}

/// Valida `PUT /api/v1/sessao-web/area-ativa` (`C3-25.3`, sem oráculo de áreas inexistentes).
pub fn validar_troca_area_ativa(
    escopo_acesso: EscopoAcesso,
    area_id_desejada: &str,
    areas_ativas_autorizadas: &[String],
) -> Result<String, ErroC3> {
    if escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroC3::proibido(
            "acesso.somente_apps",
            "Conta so_apps não possui área ativa.",
        )
        .com_regra("C3-25.3"));
    }
    if areas_ativas_autorizadas
        .iter()
        .any(|a| a == area_id_desejada)
    {
        return Ok(area_id_desejada.to_owned());
    }
    Err(ErroC3::proibido(
        "area.acesso_negado",
        "Área indisponível ou sem permissão de acesso.",
    )
    .com_regra("C3-25.3"))
}

/// Determina se a proteção de histórico `ARQ-34` está automaticamente ativa na área (`C3-26.1`).
///
/// Ativa-se automaticamente quando `politica_acesso == TodosMembros` ou quando existe ao menos
/// um membro não-administrador (`papel_conta == Usuario`, `escopo_acesso == Completo`, `estado == Ativa`).
pub fn arq34_ativo_na_area(
    politica_acesso: PoliticaAcessoArea,
    membros_ativos: &[MembroAreaAtivo],
) -> bool {
    if politica_acesso == PoliticaAcessoArea::TodosMembros {
        return true;
    }
    membros_ativos.iter().any(|m| {
        m.papel_conta == PapelContaS4::Usuario
            && m.escopo_acesso == EscopoAcesso::Completo
            && m.estado_conta == EstadoConta::Ativa
    })
}

/// Verifica se o caminho relativo de `promover_pasta` atinge qualquer segmento ou subcaminho
/// sensível da lista completa `C5-07.3` (`.git`, `.secrets`, `.env*`, `.ssh`, `.gnupg`, `.aws`,
/// `.azure`, `.kube`, `.docker`, `.password-store`, `.config/gcloud`).
pub fn contem_caminho_sensivel_c5_07_3(caminho_rel: &str) -> bool {
    let segmentos: Vec<String> = caminho_rel
        .split('/')
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if segmentos
        .iter()
        .any(|seg| SEGMENTOS_SENSIVEIS_PASTA.contains(&seg.as_str()) || seg.starts_with(".env"))
    {
        return true;
    }
    segmentos
        .windows(2)
        .any(|par| par[0] == ".config" && par[1] == "gcloud")
}
