//! Tabela de particularidades por agente e versão (M-61), lida de
//! `dados/agentes.toml`.
//!
//! Particularidade de agente é dado. O código do motor pergunta à tabela
//! (qual variável leva a chave, qual modo é qual classe, o que tirar do
//! ambiente) e não testa nome de agente em lugar nenhum.
//!
//! Requisitos: M-61, M-40, M-14, M-44, M-51, M-55, M-63.

use std::collections::BTreeMap;

use serde::Deserialize;

/// A tabela que vai embutida no executável.
pub const TABELA_EMBUTIDA: &str = include_str!("../dados/agentes.toml");

/// Classe de um modo de permissão, comum a todos os agentes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClasseModo {
    PerguntaSempre,
    AceitaEdicoes,
    Planejamento,
    Automatico,
    SemPermissao,
    Desconhecido,
}

impl ClasseModo {
    pub fn nome(self) -> &'static str {
        match self {
            ClasseModo::PerguntaSempre => "pergunta_sempre",
            ClasseModo::AceitaEdicoes => "aceita_edicoes",
            ClasseModo::Planejamento => "planejamento",
            ClasseModo::Automatico => "automatico",
            ClasseModo::SemPermissao => "sem_permissao",
            ClasseModo::Desconhecido => "desconhecido",
        }
    }

    /// M-14: modos em que nenhuma pessoa responde às permissões só valem
    /// com liberação explícita na política. `automatico` entra aqui por
    /// regra (P-3: o agente decide sozinho), e
    /// `desconhecido` também.
    pub fn exige_liberacao_explicita(self) -> bool {
        matches!(
            self,
            ClasseModo::SemPermissao | ClasseModo::Automatico | ClasseModo::Desconhecido
        )
    }
}

/// Tipo de perfil de credencial (M-40, EP10-01).
pub use crate::contrato::TipoCredencial;
pub use motor_provedor_interno::grupos::ConfigGruposCota;

/// Transporte que conduz o processo do agente (`EP12-02`, `ADR-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransporteAgente {
    #[default]
    AcpV1,
    AdaptadorInterno,
}

/// Capacidade real de aprovação por ferramenta do agente (`EP12-02`, `C12-20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AprovacaoAgente {
    #[default]
    NativaPorFerramenta,
    SomenteAutomatico,
    SomenteSemPermissao,
}

/// Capacidade comprovada de retomada nativa de sessão (`ADR-002`, `ADR-003`, `C12-04.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetomadaAgente {
    SessionLoad,
    SessionResume,
    SomenteAnfitriaoVivo,
}

fn capacidades_rotinas_padrao() -> bool {
    true
}

fn protocolo_acp_padrao() -> u16 {
    motor_acp::VERSAO_ACP
}

/// Bloco `[agente.capacidades]` da tabela de agentes (`EP12-02`, `ADR-003`).
#[derive(Debug, Clone, Deserialize)]
pub struct CapacidadesAgente {
    #[serde(default)]
    pub transporte: TransporteAgente,
    #[serde(default)]
    pub aprovacao: AprovacaoAgente,
    #[serde(default)]
    pub retomada: Option<RetomadaAgente>,
    #[serde(default)]
    pub injecao_no_turno: bool,
    #[serde(default = "capacidades_rotinas_padrao")]
    pub rotinas_suportadas: bool,
    /// O agente recebe o lembrete que a própria conversa deixou (`sessao.enviar` de origem
    /// `rotina` com `lembrete_proprio: true`), mesmo sem `rotinas_suportadas`. Não libera
    /// rotina. Padrão `false`.
    #[serde(default)]
    pub lembrete_proprio_suportado: bool,
    #[serde(default)]
    pub verificacao_exige_sonda_turno: bool,
    #[serde(default)]
    pub uso_programatico_habilitado: bool,
    #[serde(default)]
    pub identidade_conhecida: Option<bool>,
}

impl Default for CapacidadesAgente {
    fn default() -> Self {
        Self {
            transporte: TransporteAgente::AcpV1,
            aprovacao: AprovacaoAgente::NativaPorFerramenta,
            retomada: None,
            injecao_no_turno: false,
            rotinas_suportadas: true,
            lembrete_proprio_suportado: false,
            verificacao_exige_sonda_turno: false,
            uso_programatico_habilitado: false,
            identidade_conhecida: None,
        }
    }
}

/// Arquivo JSON relativo ao perfil gravado com valores fixos pela tabela (`C12-16.1`).
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigPerfilJson {
    pub caminho: String,
    pub valores: toml::Table,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Tabela {
    pub versao_tabela: u32,
    #[serde(rename = "agente")]
    pub agentes: Vec<Entrada>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Entrada {
    pub id: String,
    pub nome: String,
    pub fornecedor: String,
    pub pacote: String,
    pub executavel: String,
    #[serde(default)]
    pub argumentos: Vec<String>,
    pub versao_minima: String,
    pub versao_maxima_exclusiva: String,
    #[serde(default)]
    pub versoes_medidas: Vec<String>,
    /// Onde a versão está no resultado do `initialize` (ponteiro JSON, RFC
    /// 6901), para agente que não manda `agentInfo`. Sem o campo, vale
    /// `agentInfo.version`. Vale para todas as entradas do mesmo agente.
    #[serde(default)]
    pub versao_anunciada: Option<String>,
    /// Entrada que a tabela ainda não valida para abrir sessão: o motor
    /// faz o aperto de mão (sondagem), mas recusa a sessão com este motivo
    /// até a medição que falta.
    #[serde(default)]
    pub desligada: Option<String>,
    #[serde(default = "protocolo_acp_padrao")]
    pub protocolo_acp: u16,
    /// EP12-02 / ADR-003: capacidades declaradas do provedor (transporte,
    /// aprovação, retomada, injeção no turno, rotinas, sonda de verificação).
    #[serde(default)]
    pub capacidades: CapacidadesAgente,
    /// EP12-02 / C12-12: regras declarativas de resolução de `grupo_cota`.
    #[serde(default)]
    pub grupos_cota: ConfigGruposCota,
    /// C12-03.2: SHA-256 opcional do executável pinado (além de `<dados>/clis_instaladas.json`).
    #[serde(default)]
    pub sha256_binario: Option<String>,
    pub credenciais: Credenciais,
    #[serde(default)]
    pub ambiente: Ambiente,
    /// REC-23: política de retenção longa de histórico e desligamento de
    /// limpeza automática / auto-compactação ociosa.
    #[serde(default)]
    pub retencao: RetencaoHistorico,
    pub sessao: OpcoesSessao,
    /// Identificador do modo no agente -> classe.
    pub modos: BTreeMap<String, ClasseModo>,
    #[serde(default)]
    pub config_imposta: ConfigImposta,
    /// C10-08.4 / EP10-08: resultado medido de renovação simultânea (`"segura"` | `"insegura"`).
    /// Ausente significa não medida (vale a partida serializada).
    #[serde(default)]
    pub renovacao_concorrente: Option<String>,
    /// F8 (`docs/contas-compartilhadas.md` §2.9): configuração de repasse de chave de API via
    /// ouvinte local, sem credencial no nó. Ausente = agente não suporta perfil de repasse.
    #[serde(default)]
    pub repasse: Option<ConfigRepasseAgente>,
    #[serde(default)]
    pub fatos_medidos: toml::Table,
}

/// Configuração de repasse de chave de API para um agente (`dados/agentes.toml`, F8 §2.9).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConfigRepasseAgente {
    /// Variável de ambiente usada pelo agente para substituir a URL base da API (ex.: `ANTHROPIC_BASE_URL`).
    pub base_url_variavel: String,
    /// Lista fechada (em minúsculas) de cabeçalhos HTTP que o ouvinte local encaminha ao servidor.
    #[serde(default)]
    pub cabecalhos_permitidos: Vec<String>,
}

/// M-56, P-6: onde o agente procura configuração gerenciada pela máquina.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConfigImposta {
    #[serde(default)]
    pub caminhos: Vec<String>,
    /// O agente pode receber configuração gerenciada pela rede, que o motor
    /// não vê.
    #[serde(default)]
    pub remota_possivel: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Credenciais {
    pub tipos: Vec<TipoCredencial>,
    pub login_no_agente_permitido: bool,
    pub chave_api_variavel: Option<String>,
    /// Mapeamento opcional `variante -> variável de ambiente` (ex.: `gemini` -> `GEMINI_API_KEY`
    /// no OpenCode V2). Quando ausente ou variante vazia/não mapeada, vale `chave_api_variavel`.
    #[serde(default)]
    pub chave_api_variaveis_por_variante: BTreeMap<String, String>,
    #[serde(default)]
    pub provedores_chave_api: Vec<String>,
    /// P-4 (mudança do M-40): fora desta versão; o motor ignora.
    #[serde(default)]
    pub provedores_nuvem_previstos: Vec<String>,
    pub pasta_config_variavel: Option<String>,
    /// M-44, para agente que espalha o que guarda por mais de uma pasta
    /// (as do XDG, por exemplo): variável -> subpasta. As persistentes ficam
    /// na pasta do perfil; as listadas em `pastas_novas` ficam isoladas por
    /// sessão na pasta de execução (M-47).
    #[serde(default)]
    pub pastas_extras: BTreeMap<String, String>,
    /// Das `pastas_extras`, as que nascem vazias e isoladas por sessão (na
    /// pasta de execução da sessão, apagadas ao encerrar, sem tocar no perfil
    /// compartilhado — M-47): configuração que o agente leria por cima da
    /// política do motor não sobrevive nem interfere entre sessões no mesmo
    /// perfil.
    #[serde(default)]
    pub pastas_novas: Vec<String>,
    /// Entrega 9 (P-26 (a)): o fluxo de login do agente oficial, que a
    /// pessoa roda no terminal dela por `motor perfil login`. Executável e
    /// argumentos vêm só daqui, sem shell.
    #[serde(default)]
    pub login: Option<ComandoLogin>,
    /// EP10-08: forma fechada de login conduzido (`link_codigo_colado`,
    /// `codigo_dispositivo`, `terminal_da_pessoa`).
    #[serde(default)]
    pub login_forma: Option<crate::contrato::FormaLogin>,
    /// EP10-08 / C10-14: domínios oficiais permitidos para o endereço de login.
    #[serde(default)]
    pub login_dominios: Vec<crate::url_login::DominioLogin>,
    /// EP10-08 / C10-14: domínios extras permitidos em parâmetros de retorno.
    #[serde(default)]
    pub login_retornos: Vec<crate::url_login::DominioLogin>,
    /// EP10-08 / C10-25.4: padrões fechados de leitura da saída da CLI de login.
    #[serde(default)]
    pub login_padroes: Option<PadroesLogin>,
    /// EP10-08 / C10-25.5: `Some(false)` declara que a CLI de login não imprime
    /// credencial na saída (pré-condição obrigatória para login conduzido).
    #[serde(default)]
    pub login_imprime_credencial: Option<bool>,
    /// EP10-08 / C10-26.3: comando oficial de estado da conta (fonte (a) de `perfil.conferir`).
    #[serde(default)]
    pub estado: Option<ComandoEstado>,
    /// EP10-08 / C10-26.3: se `true`, resposta positiva de `session/new` sem
    /// prompt comprova autenticação (`autenticado = true`).
    #[serde(default)]
    pub sessao_exige_login: bool,
    /// EP10-08: comando fixo de saída no fornecedor (melhor esforço ao remover perfil).
    #[serde(default)]
    pub logout: Option<ComandoLogin>,
    /// EP10-08 / C10-07.8: variáveis extras para forçar guarda em arquivo (fora do cofre do SO).
    #[serde(default)]
    pub guarda_em_arquivo: BTreeMap<String, String>,
    /// EP12-02 / C12-18.2: flags de linha de comando que apontam para subpastas
    /// persistentes `0700` do perfil (ex.: `--gemini-dir` -> `"gemini"`).
    /// Estritamente separado de `sessao.flag_log_sessao`.
    #[serde(default)]
    pub pasta_config_flags: BTreeMap<String, String>,
    /// EP10-08 / M12-10: prova de isolamento por pasta confirmada nesta plataforma.
    #[serde(default)]
    pub isolamento_por_pasta: Option<bool>,
    /// C10-18.2: teto sugerido de contas pessoais por provedor.
    #[serde(default)]
    pub teto_pessoais: Option<u32>,
}

/// Padrões fechados para interpretar a saída do pseudoterminal no login conduzido (C10-25.4).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PadroesLogin {
    /// Regex cuja captura 1 (ou casamento inteiro) é o endereço de login.
    #[serde(default)]
    pub endereco: Option<String>,
    /// Regex cuja captura 1 (ou casamento inteiro) é o código de dispositivo.
    #[serde(default)]
    pub codigo_dispositivo: Option<String>,
    /// Regex indicando que a CLI aguarda a colagem do código.
    #[serde(default)]
    pub pede_codigo: Option<String>,
    /// Regex indicando pergunta interativa inesperada (encerra com `forma_desconhecida`).
    #[serde(default)]
    pub pergunta_inesperada: Option<String>,
    /// Regex indicando que o código colado foi recusado pela CLI.
    #[serde(default)]
    pub codigo_recusado: Option<String>,
}

/// Comando oficial de estado da conta (EP10-08 / C10-26.3).
#[derive(Debug, Clone, Deserialize)]
pub struct ComandoEstado {
    pub executavel: String,
    #[serde(default)]
    pub argumentos: Vec<String>,
    /// `"json"` (padrão), `"codigo_saida"` ou `"lista_integracoes_json"` (ex.: `opencode auth list --format json`).
    #[serde(default = "formato_estado_padrao")]
    pub formato: String,
    /// Para `formato = "lista_integracoes_json"`: identificador da integração exigida (ex.: `"google-ai-plan"`).
    #[serde(default)]
    pub integracao_id: Option<String>,
    /// Para `formato = "lista_integracoes_json"`: tipo de conexão exigido em `connections[].type` (ex.: `"credential"`).
    #[serde(default)]
    pub tipo_conexao: Option<String>,
    #[serde(default)]
    pub campo_autenticado: Option<String>,
    #[serde(default)]
    pub campo_rotulo: Option<String>,
    #[serde(default)]
    pub campo_plano: Option<String>,
    #[serde(default)]
    pub campo_verificacao_pendente: Option<String>,
    #[serde(default)]
    pub campo_host_verificacao: Option<String>,
}

fn formato_estado_padrao() -> String {
    "json".into()
}

/// O comando de login do próprio agente (M-40, M-42, M-45).
#[derive(Debug, Clone, Deserialize)]
pub struct ComandoLogin {
    pub executavel: String,
    #[serde(default)]
    pub argumentos: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Ambiente {
    #[serde(default)]
    pub remover: Vec<String>,
    #[serde(default)]
    pub fixar: BTreeMap<String, String>,
}

/// REC-23 (revisão 30/11/2026): retenção longa de histórico e janela de auto-compactação ativa.
#[derive(Debug, Clone, Deserialize)]
pub struct RetencaoHistorico {
    #[serde(default = "retencao_dias_padrao")]
    pub dias: u32,
    #[serde(default)]
    pub desligar_auto_compactacao: bool,
    #[serde(default = "retencao_janela_compactacao_padrao")]
    pub janela_auto_compactacao_tokens: Option<u64>,
    #[serde(default = "retencao_verdade")]
    pub desligar_limpeza_automatica: bool,
}

fn retencao_dias_padrao() -> u32 {
    crate::padroes::RETENCAO_HISTORICO_DIAS
}

fn retencao_janela_compactacao_padrao() -> Option<u64> {
    Some(crate::padroes::JANELA_AUTO_COMPACTACAO_TOKENS)
}

fn retencao_verdade() -> bool {
    true
}

impl Default for RetencaoHistorico {
    fn default() -> Self {
        Self {
            dias: retencao_dias_padrao(),
            desligar_auto_compactacao: false,
            janela_auto_compactacao_tokens: retencao_janela_compactacao_padrao(),
            desligar_limpeza_automatica: true,
        }
    }
}

/// Leo: modo "sem permissão" de um agente que não tem esse modo no ACP. Para o agente,
/// a sessão roda no modo `base`; o motor responde "permitir" sozinho a todo pedido de
/// permissão que chegar (`Sessao::nova_permissao`), sem fila para a pessoa. Só abre com a
/// classe `sem_permissao` liberada na política local (M-14), como qualquer outro modo.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModoSemPermissaoMotor {
    /// Id do modo no contrato (tem de estar em `modos` com a classe `sem_permissao`).
    pub id: String,
    /// Modo do agente em que a sessão roda de fato (tem de estar em `modos`).
    pub base: String,
    /// Nome mostrado na lista de modos da sessão.
    #[serde(default)]
    pub nome: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpcoesSessao {
    /// Caminho, com pontos, das opções próprias do adaptador no `_meta` da
    /// criação da sessão. Vazio: o agente não recebe `_meta` nenhum.
    pub opcoes_meta: String,
    /// Para agente que não anuncia modo nenhum pelo ACP (nem `modes`, nem
    /// opção de configuração de categoria `mode`): o modo em que ele roda,
    /// do jeito que a entrada o sobe. Tem de estar em `modos`. A sessão só
    /// abre na classe dele.
    #[serde(default)]
    pub modo_fixo: Option<String>,
    /// M-55, P-7: campo das opções que lista as fontes de configuração.
    pub campo_fontes_config: Option<String>,
    #[serde(default)]
    pub fontes_config_pessoal: Vec<String>,
    #[serde(default)]
    pub fontes_config_do_projeto: Vec<String>,
    pub opcoes_sem_modo_sem_permissao: toml::Table,
    #[serde(default)]
    pub opcoes_proibidas: Vec<String>,
    /// Leo: modo "sem permissão" feito pelo motor (ver [`ModoSemPermissaoMotor`]).
    #[serde(default)]
    pub modo_sem_permissao_pelo_motor: Option<ModoSemPermissaoMotor>,
    /// Flag repetível da CLI para adicionar diretórios permitidos pela política local ao
    /// workspace do agente no spawn (ex.: `--add-dir` no Antigravity), quando a sessão abre
    /// numa subpasta dentro de `politica.pastas_permitidas`.
    #[serde(default)]
    pub flag_pasta_adicional: Option<String>,
    /// Flag da CLI para auto-aprovar ferramentas no próprio agente (ex.:
    /// `--dangerously-skip-permissions` no Antigravity), injetada no spawn SOMENTE quando a
    /// sessão está em `ClasseModo::SemPermissao` e a política local libera `sem_permissao`.
    #[serde(default)]
    pub flag_sem_permissao: Option<String>,
    /// P-23: chave do `_meta` do `usage_update` em que o agente diz o
    /// modelo da resposta. Sem ela, o `uso` não traz modelo.
    #[serde(default)]
    pub uso_modelo_meta: Option<String>,
    /// P-22 / M-11: o "permitir sempre" deste agente grava regra persistente
    /// fora da sessão (ex.: banco do perfil), liberando sessões futuras em
    /// `pergunta_sempre` sem o motor ver. Quando ligado, o motor retém
    /// `permitir_sempre` (como `permitir_sempre_proibido`) em todo pedido.
    #[serde(default)]
    pub permitir_sempre_persiste: bool,
    /// EP12-02 / C12-05.2: flag dedicada para o log efêmero por sessão
    /// (`<dados>/logs-sessao/<sessao>/acp.log`), separada de `pasta_config_flags`.
    /// Omitida quando a CLI não abre com `O_APPEND` em sessões contínuas.
    #[serde(default)]
    pub flag_log_sessao: Option<String>,
    /// C12-05.2 / M12-07: indica se a CLI abre o arquivo de `flag_log_sessao`
    /// com `O_APPEND`, permitindo `ftruncate(0)` seguro em `Ocioso`.
    #[serde(default)]
    pub log_suporta_o_append: bool,
    /// C12-16.1 / M12-07: arquivo JSON relativo dentro da pasta do perfil onde o
    /// motor fixa chaves obrigatórias (ex.: `useG1Credits = false`) antes de subir.
    #[serde(default)]
    pub config_perfil_json: Option<ConfigPerfilJson>,
    /// C12-14 / M12-06: comando oficial de leitura programática de uso (`/usage` JSON),
    /// executado apenas quando `capacidades.uso_programatico_habilitado = true`.
    #[serde(default)]
    pub comando_uso: Option<ComandoLogin>,
    /// T3 da virada (ping periódico de conta): pasta, relativa à pasta de config do
    /// perfil, onde a CLI grava o log de cada processo (`*-<pid>.log`). O ping de conta
    /// lê dali o desfecho da partida, que a CLI não devolve por RPC. Omitida: o ping
    /// decide só pelo `session/new`.
    #[serde(default)]
    pub log_cli_pasta: Option<String>,
}

#[derive(Debug)]
pub enum ErroTabela {
    Formato(String),
    Inconsistente(String),
}

impl std::fmt::Display for ErroTabela {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErroTabela::Formato(m) => write!(f, "tabela de agentes mal formada: {m}"),
            ErroTabela::Inconsistente(m) => write!(f, "tabela de agentes inconsistente: {m}"),
        }
    }
}

impl std::error::Error for ErroTabela {}

/// Caminho relativo sem `..`, sem `.`, sem barra inicial e sem segmento vazio.
fn caminho_relativo_seguro(cam: &str) -> bool {
    !cam.is_empty()
        && !cam.starts_with('/')
        && !cam.contains('\\')
        && !cam.contains('\0')
        && cam
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Versão numérica `x.y.z` (pré-lançamento não é aceito: só versão publicada
/// e medida entra na tabela).
pub fn versao_numerica(v: &str) -> Option<(u64, u64, u64)> {
    let mut p = v.trim().split('.');
    let a = p.next()?.parse().ok()?;
    let b = p.next()?.parse().ok()?;
    let c = p.next()?.parse().ok()?;
    if p.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

/// Extrai a primeira versão numérica `x.y.z` (aceitando prefixo `v`/`V`) de uma
/// saída de `--version` (ex.: `"1.19.6"` ou `"opencode v2.5.1"`).
pub fn extrair_semver_saida(saida: &str) -> Option<String> {
    for tok in saida.split_whitespace() {
        let limpo = tok
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
            .trim_start_matches(['v', 'V']);
        if versao_numerica(limpo).is_some() {
            return Some(limpo.to_owned());
        }
    }
    None
}

fn detectar_versao_executavel(exe: &std::path::Path) -> Option<String> {
    use std::collections::HashMap;
    use std::io::Read;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    type ChaveCache = (PathBuf, u64, u64);
    static CACHE: OnceLock<Mutex<HashMap<ChaveCache, Option<String>>>> = OnceLock::new();

    let meta = std::fs::metadata(exe).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let chave = (exe.to_path_buf(), mtime, meta.len());

    let mapa = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = mapa.lock()
        && let Some(cached) = guard.get(&chave)
    {
        return cached.clone();
    }

    let mut filho = Command::new(exe)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let prazo = Instant::now() + Duration::from_secs(3);
    let ok = loop {
        match filho.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) if Instant::now() < prazo => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = filho.kill();
                let _ = filho.wait();
                break false;
            }
        }
    };
    let versao = if ok {
        let mut buf = Vec::new();
        if let Some(mut out) = filho.stdout.take() {
            let _ = out.by_ref().take(4096).read_to_end(&mut buf);
        }
        extrair_semver_saida(&String::from_utf8_lossy(&buf))
    } else {
        None
    };

    if let Ok(mut guard) = mapa.lock() {
        guard.insert(chave, versao.clone());
    }
    versao
}

impl Tabela {
    pub fn ler(texto: &str) -> Result<Self, ErroTabela> {
        let t: Tabela = toml::from_str(texto).map_err(|e| ErroTabela::Formato(e.to_string()))?;
        t.conferir()?;
        Ok(t)
    }

    pub fn embutida() -> Self {
        Self::ler(TABELA_EMBUTIDA).expect("a tabela embutida é conferida pelos testes")
    }

    /// O agente tem entrada na tabela e todas elas aceitam o lembrete da própria conversa
    /// (`lembrete_proprio_suportado`). É a conferência da sessão sem agente de pé (dormindo ou
    /// em erro), quando ainda não se sabe qual entrada (faixa de versões) vai valer ao acordar:
    /// na dúvida, recusa.
    pub fn lembrete_proprio_em_todas(&self, agente: &str) -> bool {
        let mut entradas = self.agentes.iter().filter(|e| e.id == agente).peekable();
        entradas.peek().is_some() && entradas.all(Entrada::suporta_lembrete_proprio)
    }

    fn conferir(&self) -> Result<(), ErroTabela> {
        let errado = |m: String| Err(ErroTabela::Inconsistente(m));
        for e in &self.agentes {
            let (Some(min), Some(max)) = (
                versao_numerica(&e.versao_minima),
                versao_numerica(&e.versao_maxima_exclusiva),
            ) else {
                return errado(format!("{}: faixa de versões ilegível", e.id));
            };
            if min >= max {
                return errado(format!("{}: faixa de versões vazia", e.id));
            }
            if e.capacidades.transporte == TransporteAgente::AcpV1
                && e.protocolo_acp != motor_acp::VERSAO_ACP
            {
                return errado(format!(
                    "{}: protocolo ACP {} não suportado",
                    e.id, e.protocolo_acp
                ));
            }
            // M-40 / EP10-08: se a entrada aceita chave de API, ela continua sendo
            // o primeiro tipo; entradas sem chave de API (ex.: só assinatura ou
            // sem_credencial) só valem quando declaram ao menos um tipo válido.
            if e.credenciais.tipos.contains(&TipoCredencial::ChaveApi) {
                if e.credenciais.tipos.first() != Some(&TipoCredencial::ChaveApi) {
                    return errado(format!("{}: chave de API tem de ser o primeiro tipo", e.id));
                }
            } else if e.credenciais.tipos.is_empty() {
                return errado(format!("{}: nenhum tipo de credencial declarado", e.id));
            }
            if e.credenciais.tipos.contains(&TipoCredencial::LoginNoAgente)
                != e.credenciais.login_no_agente_permitido
            {
                return errado(format!("{}: login no agente incoerente", e.id));
            }
            let tem_pasta_perfil = e.credenciais.pasta_config_variavel.is_some()
                || !e.credenciais.pasta_config_flags.is_empty();
            // Login no agente pede a pasta do perfil (M-44 / EP12-02) e o comando de
            // login do próprio agente; sem login permitido, não há comando.
            if e.credenciais.login_no_agente_permitido
                != (e.credenciais.login.is_some() && tem_pasta_perfil)
            {
                return errado(format!(
                    "{}: login no agente sem pasta do perfil ou sem comando de login",
                    e.id
                ));
            }
            // C10-06.5 / TC10-08: argumentos proibidos no comando de login.
            if let Some(login) = &e.credenciais.login {
                const PROIBIDOS_LOGIN: &[&str] = &[
                    "--console",
                    "--oauth",
                    "--with-api-key",
                    "--with-access-token",
                    "setup-token",
                ];
                for arg in &login.argumentos {
                    if PROIBIDOS_LOGIN.contains(&arg.as_str()) {
                        return errado(format!(
                            "{}: argumento proibido no comando de login ({arg})",
                            e.id
                        ));
                    }
                }
            }
            if let Some(rc) = e.renovacao_concorrente.as_deref()
                && rc != "segura"
                && rc != "insegura"
            {
                return errado(format!(
                    "{}: renovacao_concorrente inválida ({rc}; esperado 'segura' ou 'insegura')",
                    e.id
                ));
            }
            // M-11 / EP12-02: todo agente precisa de um modo que sempre pergunta,
            // salvo adaptador interno medido em `somente_automatico` (que exige
            // ao menos um modo `automatico` e liberação explícita na política M-14).
            let excecao_somente_automatico = e.capacidades.transporte
                == TransporteAgente::AdaptadorInterno
                && e.capacidades.aprovacao == AprovacaoAgente::SomenteAutomatico;
            if excecao_somente_automatico {
                if !e.modos.values().any(|c| *c == ClasseModo::Automatico) {
                    return errado(format!(
                        "{}: somente_automatico sem modo de classe automatico",
                        e.id
                    ));
                }
            } else if !e.modos.values().any(|c| *c == ClasseModo::PerguntaSempre) {
                return errado(format!("{}: sem modo que sempre pergunta", e.id));
            }
            if e.modos.values().any(|c| *c == ClasseModo::Desconhecido) {
                return errado(format!("{}: classe 'desconhecido' não se declara", e.id));
            }
            if e.versao_anunciada
                .as_deref()
                .is_some_and(|p| !p.starts_with('/'))
            {
                return errado(format!(
                    "{}: versao_anunciada tem de ser um ponteiro JSON (começa com /)",
                    e.id
                ));
            }
            if let Some(m) = &e.sessao.modo_fixo
                && !e.modos.contains_key(m)
            {
                return errado(format!("{}: modo fixo {m} fora da tabela de modos", e.id));
            }
            if let Some(v) = &e.sessao.modo_sem_permissao_pelo_motor {
                if e.modos.get(&v.id) != Some(&ClasseModo::SemPermissao) {
                    return errado(format!(
                        "{}: modo sem permissão do motor {} fora da tabela de modos ou de outra classe",
                        e.id, v.id
                    ));
                }
                match e.modos.get(&v.base) {
                    Some(c) if *c != ClasseModo::SemPermissao && v.base != v.id => {}
                    _ => {
                        return errado(format!(
                            "{}: base {} do modo sem permissão do motor fora da tabela de modos",
                            e.id, v.base
                        ));
                    }
                }
            }
            if let Some(ref f) = e.sessao.flag_pasta_adicional
                && (!f.starts_with('-')
                    || f.len() < 2
                    || f.chars().any(char::is_whitespace)
                    || matches!(
                        f.as_str(),
                        "--dangerously-skip-permissions"
                            | "--allow-dangerously-skip-permissions"
                            | "--yolo"
                            | "--trust"
                    ))
            {
                return errado(format!("{}: flag_pasta_adicional inválida ({f:?})", e.id));
            }
            if let Some(ref f) = e.sessao.flag_sem_permissao {
                if !f.starts_with('-') || f.len() < 2 || f.chars().any(char::is_whitespace) {
                    return errado(format!("{}: flag_sem_permissao inválida ({f:?})", e.id));
                }
                if !e.modos.values().any(|c| *c == ClasseModo::SemPermissao) {
                    return errado(format!(
                        "{}: flag_sem_permissao declarada sem modo de classe sem_permissao",
                        e.id
                    ));
                }
            }
            if !e.credenciais.pastas_extras.is_empty() && !tem_pasta_perfil {
                return errado(format!("{}: pastas extras sem a pasta do perfil", e.id));
            }
            for var in &e.credenciais.pastas_novas {
                if !e.credenciais.pastas_extras.contains_key(var) {
                    return errado(format!("{}: pasta nova {var} fora das pastas extras", e.id));
                }
            }
            if let Some(rep) = &e.repasse {
                if rep.base_url_variavel.trim().is_empty() {
                    return errado(format!("{}: repasse sem base_url_variavel", e.id));
                }
                if !e.aceita(TipoCredencial::ChaveApi) || e.credenciais.chave_api_variavel.is_none()
                {
                    return errado(format!(
                        "{}: repasse exige suporte a chave_api e chave_api_variavel",
                        e.id
                    ));
                }
                if !e
                    .ambiente
                    .remover
                    .iter()
                    .any(|r| r == &rep.base_url_variavel)
                {
                    return errado(format!(
                        "{}: repasse.base_url_variavel ({}) precisa constar em ambiente.remover",
                        e.id, rep.base_url_variavel
                    ));
                }
                const CABECALHOS_PROIBIDOS: &[&str] = &[
                    "authorization",
                    "proxy-authorization",
                    "x-api-key",
                    "x-goog-api-key",
                    "cookie",
                    "host",
                    "connection",
                    "content-length",
                    "transfer-encoding",
                ];
                for cab in &rep.cabecalhos_permitidos {
                    if cab.is_empty()
                        || cab != &cab.to_ascii_lowercase()
                        || CABECALHOS_PROIBIDOS.contains(&cab.as_str())
                        || !cab
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    {
                        return errado(format!(
                            "{}: cabeçalho de repasse inválido ou proibido ({cab})",
                            e.id
                        ));
                    }
                }
            }
            if e.desligada.as_deref().is_some_and(|m| m.trim().is_empty()) {
                return errado(format!("{}: entrada desligada sem motivo", e.id));
            }
            for (var, sub) in &e.credenciais.pastas_extras {
                let sub_ok =
                    !sub.is_empty() && sub != "." && sub != ".." && !sub.contains(['/', '\\']);
                if var.is_empty()
                    || !sub_ok
                    || e.credenciais.pasta_config_variavel.as_deref() == Some(var.as_str())
                {
                    return errado(format!("{}: pasta extra inválida ({var})", e.id));
                }
            }
            for (flag, sub) in &e.credenciais.pasta_config_flags {
                let flag_ok = flag.starts_with("--")
                    && flag.len() > 2
                    && !flag.chars().any(char::is_whitespace);
                let sub_ok =
                    !sub.is_empty() && sub != "." && sub != ".." && !sub.contains(['/', '\\']);
                if !flag_ok || !sub_ok {
                    return errado(format!(
                        "{}: pasta_config_flags inválida ({flag} -> {sub})",
                        e.id
                    ));
                }
            }
            if let Some(flag_log) = &e.sessao.flag_log_sessao {
                let ok = flag_log.starts_with("--")
                    && flag_log.len() > 2
                    && !flag_log.chars().any(char::is_whitespace)
                    && !e.credenciais.pasta_config_flags.contains_key(flag_log);
                if !ok {
                    return errado(format!("{}: flag_log_sessao inválida ({flag_log})", e.id));
                }
            }
            if let Some(cam) = &e.sessao.log_cli_pasta
                && !caminho_relativo_seguro(cam)
            {
                return errado(format!("{}: log_cli_pasta inválida ({cam})", e.id));
            }
            if let Some(cfg_json) = &e.sessao.config_perfil_json {
                let cam = &cfg_json.caminho;
                let ok = !cam.is_empty()
                    && !cam.starts_with('/')
                    && !cam.contains('\\')
                    && !cam.contains('\0')
                    && cam
                        .split('/')
                        .all(|seg| !seg.is_empty() && seg != "." && seg != "..");
                if !ok {
                    return errado(format!(
                        "{}: config_perfil_json com caminho inseguro ({cam})",
                        e.id
                    ));
                }
            }
            for (var_nome, env_var) in &e.credenciais.chave_api_variaveis_por_variante {
                let k_ok = !var_nome.is_empty()
                    && var_nome.len() <= 32
                    && var_nome.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                    });
                let v_ok = !env_var.is_empty()
                    && env_var
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
                if !k_ok || !v_ok {
                    return errado(format!(
                        "{}: chave_api_variaveis_por_variante inválida ({var_nome} -> {env_var})",
                        e.id
                    ));
                }
                // Leo: a variável de uma variante nunca vem do ambiente do motor.
                if !e.ambiente.remover.iter().any(|r| r == env_var) {
                    return errado(format!(
                        "{}: {env_var} (variante {var_nome}) precisa constar em ambiente.remover",
                        e.id
                    ));
                }
            }
            if let Err(msg) = e.grupos_cota.conferir() {
                return errado(format!("{}: {msg}", e.id));
            }
        }
        Ok(())
    }

    /// A entrada que vale para o agente `id` na versão instalada. `None`
    /// se o agente é desconhecido ou a versão está fora de toda faixa.
    pub fn entrada(&self, id: &str, versao: &str) -> Option<&Entrada> {
        let v = versao_numerica(versao)?;
        self.agentes.iter().find(|e| {
            e.id == id
                && versao_numerica(&e.versao_minima).is_some_and(|min| v >= min)
                && versao_numerica(&e.versao_maxima_exclusiva).is_some_and(|max| v < max)
        })
    }

    /// Entrada mais recente (maior `versao_minima`) para o agente `id`.
    /// Alinha com `CatalogoAgentes` do servidor quando há mais de uma faixa de versão.
    pub fn entrada_atual(&self, id: &str) -> Option<&Entrada> {
        self.agentes
            .iter()
            .filter(|e| e.id == id)
            .max_by_key(|e| versao_numerica(&e.versao_minima).unwrap_or((0, 0, 0)))
    }

    /// Resolve a entrada do agente `id` conforme o executável instalado neste nó.
    /// Quando há só uma faixa na tabela, retorna imediatamente sem chamar subprocesso.
    /// Quando há várias faixas (ex.: OpenCode V1 e V2), consulta `<exe> --version`
    /// (com cache por `(caminho, mtime, tamanho)`) e cai em `entrada_atual(id)` se
    /// o executável não estiver instalado ou não casar com nenhuma faixa.
    pub fn entrada_para_instalada(&self, id: &str) -> Option<&Entrada> {
        let mut candidatas = self.agentes.iter().filter(|e| e.id == id);
        let primeira = candidatas.next()?;
        if candidatas.next().is_none() {
            return Some(primeira);
        }
        if let Some(exe) = crate::processo::achar_executavel(&primeira.executavel)
            && let Some(ver) = detectar_versao_executavel(&exe)
            && let Some(casada) = self.entrada(id, &ver)
        {
            return Some(casada);
        }
        self.entrada_atual(id)
    }

    /// A tabela embutida mais a tabela local do dono da máquina (mesma
    /// regra de dono da política, M-69). Devolve o aviso quando a local não vale.
    pub fn com_local(arquivo: &std::path::Path) -> (Self, Option<String>) {
        let mut t = Self::embutida();
        if !arquivo.exists() {
            return (t, None);
        }
        match crate::caminhos::ler_arquivo_do_dono(arquivo) {
            Err(m) => (t, Some(m)),
            Ok(txt) => match Self::ler(&txt) {
                Ok(local) => {
                    t.agentes.extend(local.agentes);
                    (t, None)
                }
                Err(e) => (t, Some(e.to_string())),
            },
        }
    }

    /// Alguma entrada para este agente, em qualquer versão.
    pub fn conhece(&self, id: &str) -> bool {
        self.agentes.iter().any(|e| e.id == id)
    }
}

impl Entrada {
    /// Leo: o id que vai ao agente (`session/set_mode` ou a opção de modo). O modo
    /// "sem permissão" feito pelo motor vira o `base`; os outros passam iguais.
    pub fn modo_no_agente<'a>(&'a self, id_modo: &'a str) -> &'a str {
        match &self.sessao.modo_sem_permissao_pelo_motor {
            Some(v) if v.id == id_modo => v.base.as_str(),
            _ => id_modo,
        }
    }

    /// Classe de um modo anunciado pelo agente.
    pub fn classe_do_modo(&self, id_modo: &str) -> ClasseModo {
        self.modos
            .get(id_modo)
            .copied()
            .unwrap_or(ClasseModo::Desconhecido)
    }

    /// Identificador do modo do agente para uma classe.
    pub fn modo_da_classe(&self, classe: ClasseModo) -> Option<&str> {
        self.modos
            .iter()
            .find(|(_, c)| **c == classe)
            .map(|(id, _)| id.as_str())
    }

    pub fn aceita(&self, tipo: TipoCredencial) -> bool {
        self.credenciais.tipos.contains(&tipo)
    }

    /// Resolve a variável de ambiente de chave de API para a variante informada.
    /// Variante vazia/ausente ou sem mapeamento específico usa `chave_api_variavel`.
    pub fn variavel_chave_api(&self, variante: Option<&str>) -> Option<&str> {
        if let Some(v) = variante.map(str::trim).filter(|s| !s.is_empty()) {
            let low = v.to_ascii_lowercase();
            if let Some(var) = self.credenciais.chave_api_variaveis_por_variante.get(&low) {
                return Some(var.as_str());
            }
        }
        self.credenciais.chave_api_variavel.as_deref()
    }

    /// F8 (§2.9): indica se o agente aceita perfil de repasse de chave de API via ouvinte local.
    pub fn suporta_repasse(&self) -> bool {
        self.repasse.is_some()
            && self.aceita(TipoCredencial::ChaveApi)
            && self.credenciais.chave_api_variavel.is_some()
    }

    /// Confere se esta entrada aceita um perfil (incluindo perfil de repasse `sem_credencial`
    /// quando o agente suporta repasse, F8 §2.9).
    pub fn aceita_perfil(&self, tipo: TipoCredencial, repasse: bool) -> bool {
        if repasse {
            tipo == TipoCredencial::SemCredencial && self.suporta_repasse()
        } else {
            self.aceita(tipo)
        }
    }

    /// EP12-02: indica se este provedor usa o crate isolado `motor-provedor-interno`.
    pub fn usa_adaptador_interno(&self) -> bool {
        self.capacidades.transporte == TransporteAgente::AdaptadorInterno
    }

    /// C12-04.2: indica se a tabela libera hibernação por retomada nativa.
    pub fn retomada_nativa_habilitada(
        &self,
        retoma_anunciado: bool,
        carrega_anunciado: bool,
    ) -> bool {
        match self.capacidades.retomada {
            Some(RetomadaAgente::SomenteAnfitriaoVivo) => false,
            Some(RetomadaAgente::SessionResume) => retoma_anunciado,
            Some(RetomadaAgente::SessionLoad) => carrega_anunciado,
            None => retoma_anunciado || carrega_anunciado,
        }
    }

    /// C12-04.3: indica se o provedor aceita pedidos com `origem == "rotina"`.
    pub fn suporta_rotinas(&self) -> bool {
        self.capacidades.rotinas_suportadas
    }

    /// Indica se o provedor aceita o lembrete que a própria conversa deixou (`sessao.enviar`
    /// de origem `rotina` com `lembrete_proprio: true`). É marca à parte de
    /// [`Self::suporta_rotinas`]: uma não liga a outra.
    pub fn suporta_lembrete_proprio(&self) -> bool {
        self.capacidades.lembrete_proprio_suportado
    }

    /// C12-05.2: indica se a sessão longa tem pasta de perfil configurada por variável ou flag.
    pub fn tem_pasta_perfil(&self) -> bool {
        self.credenciais.pasta_config_variavel.is_some()
            || !self.credenciais.pasta_config_flags.is_empty()
    }

    /// A versão que o agente anunciou no `initialize`: `agentInfo.version`,
    /// ou o que estiver no ponteiro `versao_anunciada`. Vazia se não veio.
    pub fn versao_de(&self, a: &motor_acp::cliente::Anuncio) -> String {
        let v = match &self.versao_anunciada {
            Some(p) => a.resultado.pointer(p),
            None => a.agente.get("version"),
        };
        v.and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn tabela_embutida_le_e_confere() {
        let t = Tabela::embutida();
        assert_eq!(t.versao_tabela, 1);
        assert!(t.conhece("claude"));
    }

    #[test]
    fn claude_pelo_adaptador_publico() {
        let t = Tabela::embutida();
        let e = t
            .entrada("claude", "0.112.0")
            .expect("versão medida está na tabela");
        assert_eq!(e.executavel, "claude-agent-acp");
        assert_eq!(e.protocolo_acp, 1);
        // M-40: chave de API por padrão (primeiro tipo); login no agente
        // aceito pela tabela desde a nona entrega (P-26 (a)).
        assert!(e.aceita(TipoCredencial::ChaveApi));
        assert_eq!(e.credenciais.tipos.first(), Some(&TipoCredencial::ChaveApi));
        assert!(e.aceita(TipoCredencial::LoginNoAgente));
        // M-14 / M-11.
        assert_eq!(
            e.classe_do_modo("bypassPermissions"),
            ClasseModo::SemPermissao
        );
        assert_eq!(
            e.modo_da_classe(ClasseModo::PerguntaSempre),
            Some("default")
        );
        assert_eq!(
            e.classe_do_modo("modo_que_ninguem_viu"),
            ClasseModo::Desconhecido
        );
        // M-51: CLI apontado por fora mandaria a configuração pela linha de comando.
        assert!(
            e.ambiente
                .remover
                .iter()
                .any(|v| v == "CLAUDE_CODE_EXECUTABLE")
        );
        assert_eq!(
            e.ambiente
                .fixar
                .get("CLAUDE_AGENT_ACP_PROTOCOL")
                .map(String::as_str),
            Some("v1")
        );
        // Entrega 3: atualização automática e modo de depuração desligados.
        assert_eq!(
            e.ambiente
                .fixar
                .get("DISABLE_AUTOUPDATER")
                .map(String::as_str),
            Some("1")
        );
        // Entrypoint próprio (evita fallback sdk-ts) e bloqueio de MCP externo do claude.ai (M-55/P-7).
        assert_eq!(
            e.ambiente
                .fixar
                .get("CLAUDE_CODE_ENTRYPOINT")
                .map(String::as_str),
            Some("orquestrador")
        );
        assert_eq!(
            e.ambiente
                .fixar
                .get("ENABLE_CLAUDEAI_MCP_SERVERS")
                .map(String::as_str),
            Some("false")
        );
        for v in [
            "DEBUG",
            "CLAUDE_CODE_DEBUG_LOGS_DIR",
            "CLAUDE_AGENT_LOGS",
            "ANTHROPIC_LOG",
        ] {
            assert!(e.ambiente.remover.iter().any(|x| x == v), "{v}");
        }
        // M-55, P-7: nenhuma fonte por padrão; pessoal e projeto à parte.
        assert_eq!(
            e.sessao.campo_fontes_config.as_deref(),
            Some("settingSources")
        );
        assert_eq!(e.sessao.fontes_config_pessoal, ["user"]);
        assert_eq!(e.sessao.fontes_config_do_projeto, ["project", "local"]);
        // P-6: caminhos da configuração gerenciada no Linux.
        assert!(
            e.config_imposta
                .caminhos
                .iter()
                .any(|c| c == "/etc/claude-code/managed-settings.json")
        );
        assert!(e.config_imposta.remota_possivel);
        // M-18: o fato registrado é o visto na entrega 3 (auto, classe automatico; P-20).
        assert_eq!(
            e.fatos_medidos.get("modo_inicial").and_then(|v| v.as_str()),
            Some("automatico")
        );
        // P-21: dois processos com settingSources vazio.
        assert_eq!(
            e.fatos_medidos
                .get("processos_por_sessao")
                .and_then(|v| v.as_integer()),
            Some(2)
        );
        // P-22: "permitir sempre" em escrita liga o modo que aceita edições.
        assert_eq!(
            e.fatos_medidos
                .get("permitir_sempre_em_escrita_liga")
                .and_then(|v| v.as_str()),
            Some("aceita_edicoes")
        );
        // P-23: o modelo de cada resposta vem no `_meta` do usage_update, e
        // não há garantia de modelo nas chamadas internas.
        assert_eq!(e.sessao.uso_modelo_meta.as_deref(), Some("_claude/model"));
        assert_eq!(
            e.fatos_medidos
                .get("modelo_das_chamadas_internas_garantido")
                .and_then(|v| v.as_bool()),
            Some(false)
        );
        // M-40, P-26 (a) (nona entrega, muda a P-4): chave de API e login
        // no próprio agente; nenhum tipo de token repassado pelo motor.
        assert_eq!(
            e.credenciais.tipos,
            [TipoCredencial::ChaveApi, TipoCredencial::LoginNoAgente]
        );
        assert!(e.credenciais.login_no_agente_permitido);
        // O fluxo de login é o do CLI oficial, não o `setup-token`.
        let l = e.credenciais.login.as_ref().expect("comando de login");
        assert_eq!(l.executavel, "claude");
        assert_eq!(l.argumentos, ["auth", "login"]);
        assert!(!l.argumentos.iter().any(|a| a == "setup-token"));
        assert_eq!(
            e.credenciais.pasta_config_variavel.as_deref(),
            Some("CLAUDE_CONFIG_DIR")
        );
        // Com login no agente, nenhuma variável de credencial passa ao agente.
        for v in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        ] {
            assert!(e.ambiente.remover.iter().any(|x| x == v), "{v}");
        }
    }

    #[test]
    fn versao_fora_da_faixa_e_desconhecida() {
        let t = Tabela::embutida();
        assert!(t.entrada("claude", "0.111.9").is_none());
        assert!(t.entrada("claude", "0.119.2").is_some());
        assert!(t.entrada("claude", "0.120.0").is_none());
        assert!(t.entrada("claude", "0.112.1-preview.2").is_none());
        assert!(t.entrada("outro", "1.0.0").is_none());
    }

    #[test]
    fn opencode_lyber_por_variante_nas_duas_geracoes() {
        // Leo: conta chave_api com variante `lyber` põe a chave em LYBER_API_KEY nas
        // duas gerações; a variável sai do ambiente do motor.
        let t = Tabela::embutida();
        for versao in ["1.19.6", "2.5.1"] {
            let e = t.entrada("opencode", versao).expect("opencode");
            assert_eq!(
                e.variavel_chave_api(Some("lyber")),
                Some("LYBER_API_KEY"),
                "{versao}"
            );
            assert_eq!(
                e.variavel_chave_api(Some(" Lyber ")),
                Some("LYBER_API_KEY"),
                "{versao}"
            );
            assert_eq!(
                e.variavel_chave_api(None),
                Some("OPENCODE_API_KEY"),
                "{versao}"
            );
            assert_eq!(
                e.variavel_chave_api(Some("opencode")),
                Some("OPENCODE_API_KEY"),
                "{versao}"
            );
            assert!(
                e.credenciais
                    .provedores_chave_api
                    .iter()
                    .any(|p| p == "lyber"),
                "{versao}"
            );
            assert!(
                !e.credenciais
                    .chave_api_variaveis_por_variante
                    .contains_key("openrouter"),
                "{versao}"
            );
            for var in e.credenciais.chave_api_variaveis_por_variante.values() {
                assert!(
                    e.ambiente.remover.iter().any(|r| r == var),
                    "{versao}: {var} fora de ambiente.remover"
                );
            }
            // Sem destino de repasse: a conta Lyber não vai por concessão (F8, §2.9).
            assert!(!e.suporta_repasse(), "{versao}");
        }
        let v2 = t.entrada("opencode", "2.5.1").expect("opencode v2");
        assert_eq!(
            v2.grupos_cota
                .resolver("lyber/deepseek-v4.1-flash-1214-abliterated", None)
                .grupo,
            "lyber"
        );
        // V2: o provedor ainda não entra na configuração (formato `providers`, não medido).
        let cfg2: serde_json::Value =
            serde_json::from_str(&v2.ambiente.fixar["OPENCODE_CONFIG_CONTENT"]).expect("JSON V2");
        assert!(cfg2.get("providers").is_none() && cfg2.get("provider").is_none());
    }

    #[test]
    fn opencode_v1_traz_o_provedor_lyber_em_linha_sem_chave() {
        // Leo: medido na 1.19.6. O provedor vem na configuração fixada e lê a chave
        // só de `{env:LYBER_API_KEY}`; a política continua no mesmo JSON.
        let t = Tabela::embutida();
        let v1 = t.entrada("opencode", "1.19.6").expect("opencode v1");
        let txt = &v1.ambiente.fixar["OPENCODE_CONFIG_CONTENT"];
        let cfg: serde_json::Value = serde_json::from_str(txt).expect("JSON V1");
        let ly = &cfg["provider"]["lyber"];
        assert_eq!(ly["npm"], "@ai-sdk/openai-compatible");
        assert_eq!(ly["options"]["baseURL"], "https://api.lyber.ai/v1");
        assert_eq!(ly["options"]["apiKey"], "{env:LYBER_API_KEY}");
        let mut chaves_modelos = ly["models"]
            .as_object()
            .map(|m| m.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        chaves_modelos.sort();
        assert_eq!(
            chaves_modelos,
            vec![
                "cyberseek-1214".to_owned(),
                "deepseek-v4.1-flash-1214-abliterated".to_owned(),
                "kimi-k31-pro-abliterated".to_owned(),
                "qwen4-35b-a3b-abliterated".to_owned(),
            ]
        );
        // `ergo-abliterated` fica fora do opencode (`qualified_clients: []` na Lyber).
        assert!(ly["models"].get("ergo-abliterated").is_none());

        // `thinking_token_budget` vai apenas nos dois modelos que aceitam o parâmetro na Lyber.
        for id in ["deepseek-v4.1-flash-1214-abliterated", "cyberseek-1214"] {
            let m = &ly["models"][id];
            assert_eq!(m["limit"]["output"], 40000, "{id}");
            assert_eq!(m["options"]["thinking_token_budget"], 24000, "{id}");
            assert_eq!(m["options"]["reasoningEffort"], "high", "{id}");
            let saida = m["limit"]["output"].as_u64().unwrap_or(0);
            let pensar = m["options"]["thinking_token_budget"]
                .as_u64()
                .unwrap_or(u64::MAX);
            assert!(pensar + 8000 <= saida, "{id}");
        }
        for id in ["kimi-k31-pro-abliterated", "qwen4-35b-a3b-abliterated"] {
            let m = &ly["models"][id];
            assert_eq!(m["limit"]["output"], 40000, "{id}");
            assert_eq!(m["options"]["reasoningEffort"], "high", "{id}");
            assert!(
                m["options"].get("thinking_token_budget").is_none(),
                "{id} não deve enviar thinking_token_budget"
            );
        }
        // Teto de saída do opencode acompanha o `limit.output`.
        assert_eq!(
            v1.ambiente
                .fixar
                .get("OPENCODE_EXPERIMENTAL_OUTPUT_TOKEN_MAX")
                .map(String::as_str),
            Some("40000")
        );
        // A política não mudou com o provedor.
        assert_eq!(cfg["permission"]["*"], "ask");
        assert_eq!(cfg["permission"]["task"], "deny");
        assert_eq!(cfg["agent"]["build"]["permission"]["*"], "ask");
        // Nenhuma chave escrita: só a referência à variável.
        assert_eq!(txt.matches("{env:").count(), 1);
        assert!(v1.ambiente.remover.iter().any(|r| r == "LYBER_API_KEY"));
    }

    #[test]
    fn variante_fora_do_remover_e_recusada() {
        // Leo: tirar LYBER_API_KEY do `remover` de qualquer entrada do opencode
        // recusa a tabela (a chave de fora passaria ao agente).
        let linha = "  \"LYBER_API_KEY\",                # Leo: só a do perfil (variante lyber)\n";
        assert_eq!(TABELA_EMBUTIDA.matches(linha).count(), 2);
        let sem_v1 = TABELA_EMBUTIDA.replacen(linha, "", 1);
        let erro = Tabela::ler(&sem_v1).err().map(|e| e.to_string());
        assert!(
            erro.as_deref()
                .is_some_and(|m| m.contains("LYBER_API_KEY") && m.contains("remover")),
            "{erro:?}"
        );
        let i = TABELA_EMBUTIDA.rfind(linha).expect("linha da V2");
        let sem_v2 = format!(
            "{}{}",
            &TABELA_EMBUTIDA[..i],
            &TABELA_EMBUTIDA[i + linha.len()..]
        );
        let erro = Tabela::ler(&sem_v2).err().map(|e| e.to_string());
        assert!(
            erro.as_deref()
                .is_some_and(|m| m.contains("LYBER_API_KEY") && m.contains("remover")),
            "{erro:?}"
        );
        assert!(Tabela::ler(TABELA_EMBUTIDA).is_ok());
    }

    #[test]
    fn classes_que_exigem_liberacao() {
        assert!(ClasseModo::SemPermissao.exige_liberacao_explicita());
        assert!(ClasseModo::Automatico.exige_liberacao_explicita());
        assert!(ClasseModo::Desconhecido.exige_liberacao_explicita());
        assert!(!ClasseModo::PerguntaSempre.exige_liberacao_explicita());
    }

    #[test]
    fn tabela_incoerente_e_recusada() {
        let ruim = TABELA_EMBUTIDA.replace(
            "default = \"pergunta_sempre\"",
            "default = \"aceita_edicoes\"",
        );
        assert!(Tabela::ler(&ruim).is_err());
        let ruim = TABELA_EMBUTIDA.replace(
            "login_no_agente_permitido = true",
            "login_no_agente_permitido = false",
        );
        assert!(Tabela::ler(&ruim).is_err());
        let ruim = TABELA_EMBUTIDA.replace(
            "tipos = [\"chave_api\", \"login_no_agente\"]",
            "tipos = [\"chave_api\"]",
        );
        assert!(Tabela::ler(&ruim).is_err());
        // Login permitido sem comando de login: incoerente.
        let ruim = TABELA_EMBUTIDA.replace(
            "login = { executavel = \"claude\", argumentos = [\"auth\", \"login\"] }",
            "",
        );
        assert!(Tabela::ler(&ruim).is_err());
        // Chave de API deixa de ser o tipo padrão: recusada.
        let ruim = TABELA_EMBUTIDA.replace(
            "tipos = [\"chave_api\", \"login_no_agente\"]",
            "tipos = [\"login_no_agente\", \"chave_api\"]",
        );
        assert!(Tabela::ler(&ruim).is_err());
        // Leo: o modo sem permissão do motor tem de estar nos modos, na classe
        // sem_permissao, e o base também, em outra classe.
        assert!(Tabela::ler(TABELA_EMBUTIDA).is_ok());
        for (de, para) in [
            ("base = \"default\", nome", "base = \"nao-ha\", nome"),
            (
                "id = \"sem-permissao\", base = \"build\"",
                "id = \"livre\", base = \"build\"",
            ),
            ("base = \"build\", nome", "base = \"sem-permissao\", nome"),
        ] {
            let ruim = TABELA_EMBUTIDA.replacen(de, para, 1);
            assert_ne!(ruim, TABELA_EMBUTIDA, "{de}");
            assert!(Tabela::ler(&ruim).is_err(), "{para}");
        }
    }

    fn anuncio(r: serde_json::Value) -> motor_acp::cliente::Anuncio {
        motor_acp::cliente::Anuncio {
            protocolo: 1,
            agente: r
                .get("agentInfo")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
            capacidades: serde_json::json!({}),
            metodos_autenticacao: serde_json::json!([]),
            carrega_sessao: false,
            retoma_sessao: false,
            instrucoes: false,
            resultado: r,
        }
    }

    /// Lote 2: OpenCode e Grok entram pela tabela, com as particularidades
    /// como dado (modo por opção, modo fixo, versão por ponteiro, pastas
    /// extras do perfil e a política que faz o OpenCode perguntar).
    #[test]
    fn opencode_e_grok_na_tabela() {
        let t = Tabela::embutida();
        let oc = t.entrada("opencode", "1.19.6").expect("opencode na tabela");
        assert_eq!(oc.executavel, "opencode");
        assert_eq!(oc.argumentos, ["acp"]);
        assert_eq!(oc.classe_do_modo("build"), ClasseModo::PerguntaSempre);
        assert_eq!(oc.classe_do_modo("plan"), ClasseModo::Planejamento);
        assert_eq!(oc.classe_do_modo("revisor"), ClasseModo::Desconhecido);
        assert!(oc.sessao.modo_fixo.is_none());
        assert!(oc.sessao.opcoes_meta.is_empty());
        assert!(
            oc.sessao.permitir_sempre_persiste,
            "P-22: allow_always do OpenCode persiste em opencode.db e deve ser retido"
        );
        assert!(
            !t.entrada("claude", "0.112.0")
                .expect("claude")
                .sessao
                .permitir_sempre_persiste
        );
        let politica: serde_json::Value =
            serde_json::from_str(&oc.ambiente.fixar["OPENCODE_CONFIG_CONTENT"]).expect("JSON");
        // M-11 (auditoria do Lote 2): tudo pergunta, no topo e em cada agente;
        // subagente não entra pela `task`; `.env` pergunta antes de ler.
        let topo = &politica["permission"];
        for p in std::iter::once(topo).chain(
            ["build", "plan", "general", "explore"]
                .iter()
                .map(|a| &politica["agent"][*a]["permission"]),
        ) {
            assert_eq!(p["*"], "ask", "{p}");
            assert_eq!(p["task"], "deny", "{p}");
            assert_eq!(p["read"]["*.env"], "ask", "{p}");
        }
        assert_eq!(politica["agent"]["plan"]["permission"]["edit"], "deny");
        assert_eq!(
            oc.credenciais.tipos,
            [TipoCredencial::ChaveApi, TipoCredencial::SemCredencial]
        );
        assert!(
            oc.credenciais.login.is_none(),
            "sem login: sem conta de organização"
        );
        assert_eq!(oc.credenciais.pastas_novas, ["XDG_CONFIG_HOME", "HOME"]);
        assert_eq!(
            oc.credenciais.pastas_extras.get("HOME").map(String::as_str),
            Some("casa")
        );
        assert_eq!(
            oc.ambiente
                .fixar
                .get("OPENCODE_DISABLE_DEFAULT_PLUGINS")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            oc.ambiente
                .fixar
                .get("OPENCODE_DISABLE_PROJECT_CONFIG")
                .map(String::as_str),
            Some("1")
        );
        assert!(
            oc.ambiente
                .remover
                .iter()
                .any(|v| v == "OPENCODE_AUTH_CONTENT")
        );
        assert!(
            oc.ambiente
                .remover
                .iter()
                .any(|v| v == "OPENCODE_AUTO_SHARE")
        );
        assert_eq!(
            oc.credenciais.pasta_config_variavel.as_deref(),
            Some("XDG_DATA_HOME")
        );
        assert_eq!(oc.credenciais.pastas_extras.len(), 4);
        assert!(oc.desligada.is_none());
        assert!(t.entrada("opencode", "1.20.0").is_none());

        let g = t.entrada("grok", "1.0.92").expect("grok na tabela");
        assert!(t.entrada("grok", "1.0.104").is_some());
        assert_eq!(g.argumentos, ["agent", "--no-leader", "stdio"]);
        assert!(
            !g.argumentos
                .iter()
                .any(|a| a.contains("always-approve") || a == "--yolo" || a == "--trust")
        );
        assert_eq!(g.sessao.modo_fixo.as_deref(), Some("default"));
        assert_eq!(g.classe_do_modo("default"), ClasseModo::PerguntaSempre);
        assert_eq!(g.versao_anunciada.as_deref(), Some("/_meta/agentVersion"));
        assert_eq!(
            g.credenciais.pasta_config_variavel.as_deref(),
            Some("GROK_HOME")
        );
        assert_eq!(
            g.credenciais.chave_api_variavel.as_deref(),
            Some("XAI_API_KEY")
        );
        assert!(g.ambiente.remover.iter().any(|v| v == "GROK_FOLDER_TRUST"));
        assert!(
            g.ambiente
                .remover
                .iter()
                .any(|v| v == "GROK_AUTO_PERMISSION_MODE")
        );
        assert!(g.desligada.is_none(), "grok habilitado no catálogo");
        assert!(g.suporta_repasse(), "grok aceita repasse xAI");
        assert!(t.entrada("grok", "1.2.0").is_none());

        let cx = t.entrada("codex", "0.16.0").expect("codex na tabela");
        assert_eq!(cx.executavel, "codex-acp");
        assert_eq!(cx.classe_do_modo("default"), ClasseModo::PerguntaSempre);
        assert_eq!(
            cx.credenciais.pasta_config_variavel.as_deref(),
            Some("CODEX_HOME")
        );
        assert_eq!(
            cx.credenciais.chave_api_variavel.as_deref(),
            Some("OPENAI_API_KEY")
        );
        assert!(cx.desligada.is_none());
        assert!(cx.suporta_repasse());
        assert!(!cx.capacidades.rotinas_suportadas);

        let gm = t.entrada("gemini", "0.71.1").expect("gemini na tabela");
        assert_eq!(gm.executavel, "gemini");
        assert_eq!(gm.argumentos, ["--acp", "--approval-mode", "default"]);
        assert_eq!(gm.classe_do_modo("default"), ClasseModo::PerguntaSempre);
        assert_eq!(
            gm.credenciais.pasta_config_variavel.as_deref(),
            Some("GEMINI_CLI_HOME")
        );
        assert_eq!(
            gm.credenciais.chave_api_variavel.as_deref(),
            Some("GEMINI_API_KEY")
        );
        assert!(gm.desligada.is_none());
        assert!(gm.suporta_repasse());
        assert!(!gm.capacidades.rotinas_suportadas);
    }

    #[test]
    fn versao_pelo_ponteiro_do_anuncio() {
        let t = Tabela::embutida();
        let por = |id: &str| t.agentes.iter().find(|e| e.id == id).expect("entrada");
        let sem_info =
            anuncio(serde_json::json!({"protocolVersion": 1, "_meta": {"agentVersion": "1.0.92"}}));
        assert_eq!(por("grok").versao_de(&sem_info), "1.0.92");
        assert_eq!(por("claude").versao_de(&sem_info), "");
        let com_info = anuncio(
            serde_json::json!({"protocolVersion": 1, "agentInfo": {"name": "x", "version": "0.112.0"}}),
        );
        assert_eq!(por("claude").versao_de(&com_info), "0.112.0");
        assert_eq!(
            por("grok").versao_de(&com_info),
            "",
            "o grok lê só o ponteiro dele"
        );
    }

    #[test]
    fn regras_novas_da_tabela() {
        // Modo fixo que a tabela de modos não tem.
        let ruim = TABELA_EMBUTIDA.replace("modo_fixo = \"default\"", "modo_fixo = \"ask\"");
        assert!(Tabela::ler(&ruim).is_err());
        // Ponteiro de versão que não é ponteiro JSON.
        let ruim = TABELA_EMBUTIDA.replace(
            "versao_anunciada = \"/_meta/agentVersion\"",
            "versao_anunciada = \"_meta.agentVersion\"",
        );
        assert!(Tabela::ler(&ruim).is_err());
        // Pasta extra que sai da pasta do perfil, ou que repete a principal.
        for troca in [
            "XDG_STATE_HOME = \"../fora\"",
            "XDG_STATE_HOME = \"a/b\"",
            "XDG_DATA_HOME = \"estado\"",
        ] {
            let ruim = TABELA_EMBUTIDA.replace("XDG_STATE_HOME = \"estado\"", troca);
            assert!(Tabela::ler(&ruim).is_err(), "{troca}");
        }
        // Pastas extras sem a pasta principal do perfil.
        let ruim = TABELA_EMBUTIDA.replace("pasta_config_variavel = \"XDG_DATA_HOME\"\n", "");
        assert!(Tabela::ler(&ruim).is_err());
        // Pasta nova que não está entre as extras.
        let ruim = TABELA_EMBUTIDA.replace(
            "pastas_novas = [\"XDG_CONFIG_HOME\", \"HOME\"]",
            "pastas_novas = [\"XDG_CONFIG_HOME\", \"TMPDIR\"]",
        );
        assert!(Tabela::ler(&ruim).is_err());
        // Entrada desligada sem motivo.
        let ruim =
            TABELA_EMBUTIDA.replacen("id = \"grok\"\n", "id = \"grok\"\ndesligada = \" \"\n", 1);
        assert!(Tabela::ler(&ruim).is_err());
        // flag_pasta_adicional inválida ou tentando disfarçar bypass.
        for ruim_flag in [
            "flag_pasta_adicional = \"add-dir\"",
            "flag_pasta_adicional = \"--add dir\"",
            "flag_pasta_adicional = \"--dangerously-skip-permissions\"",
            "flag_pasta_adicional = \"--yolo\"",
        ] {
            let ruim = TABELA_EMBUTIDA.replace("flag_pasta_adicional = \"--add-dir\"", ruim_flag);
            assert!(Tabela::ler(&ruim).is_err(), "{ruim_flag}");
        }
        // flag_sem_permissao inválida.
        for ruim_flag in [
            "flag_sem_permissao = \"dangerously-skip-permissions\"",
            "flag_sem_permissao = \"--skip perm\"",
        ] {
            let ruim = TABELA_EMBUTIDA.replace(
                "flag_sem_permissao = \"--dangerously-skip-permissions\"",
                ruim_flag,
            );
            assert!(Tabela::ler(&ruim).is_err(), "{ruim_flag}");
        }
    }

    #[test]
    fn entrada_antigravity_medida_b1_e_regras_ep12_02() {
        let t = Tabela::embutida();
        let a = t
            .entrada("antigravity", "1.5.17")
            .expect("antigravity 1.5.17");
        assert!(a.usa_adaptador_interno());
        assert_eq!(a.capacidades.transporte, TransporteAgente::AdaptadorInterno);
        assert_eq!(a.capacidades.aprovacao, AprovacaoAgente::SomenteAutomatico);
        assert_eq!(a.capacidades.retomada, Some(RetomadaAgente::SessionResume));
        assert!(!a.capacidades.injecao_no_turno);
        assert!(!a.capacidades.rotinas_suportadas);
        // Dúvida #102989: só o lembrete da própria conversa; rotina segue fora.
        assert!(a.capacidades.lembrete_proprio_suportado);
        assert!(a.suporta_lembrete_proprio() && !a.suporta_rotinas());
        assert!(t.lembrete_proprio_em_todas("antigravity"));
        for e in &t.agentes {
            assert_eq!(
                e.suporta_lembrete_proprio(),
                e.id == "antigravity",
                "{} {}: a marca do lembrete próprio vale em toda entrada do antigravity e só nelas",
                e.id,
                e.versao_minima
            );
            if e.id != "antigravity" {
                assert!(!t.lembrete_proprio_em_todas(&e.id), "{}", e.id);
            }
        }
        assert!(
            !t.lembrete_proprio_em_todas("nao-existe"),
            "agente fora da tabela falha fechado"
        );
        assert!(!a.capacidades.verificacao_exige_sonda_turno);
        assert!(!a.capacidades.uso_programatico_habilitado);
        assert_eq!(a.capacidades.identidade_conhecida, Some(false));
        assert_eq!(a.credenciais.tipos, vec![TipoCredencial::LoginNoAgente]);
        assert!(a.credenciais.login_no_agente_permitido);
        assert_eq!(
            a.credenciais.login_forma,
            Some(crate::contrato::FormaLogin::TerminalDaPessoa)
        );
        assert!(a.credenciais.sessao_exige_login);
        assert_eq!(a.credenciais.isolamento_por_pasta, Some(true));
        assert_eq!(a.credenciais.teto_pessoais, Some(1000));
        assert_eq!(a.credenciais.pasta_config_variavel.as_deref(), Some("HOME"));
        assert!(a.credenciais.pastas_novas.is_empty());
        assert_eq!(a.renovacao_concorrente.as_deref(), Some("segura"));
        assert_eq!(a.argumentos, vec!["acp", "--stdio", "--disable-telemetry"]);
        assert!(!a.argumentos.iter().any(|x| x == "--process-per-session"));
        assert!(
            !a.argumentos
                .iter()
                .any(|x| x == "--dangerously-skip-permissions")
        );
        assert!(a.sessao.flag_log_sessao.is_none());
        assert!(a.sessao.permitir_sempre_persiste);
        assert_eq!(a.classe_do_modo("default"), ClasseModo::Automatico);
        // Leo: "sem permissão" feito pelo motor sobre o `default` do agente.
        assert_eq!(a.classe_do_modo("sem-permissao"), ClasseModo::SemPermissao);
        assert_eq!(
            a.modo_da_classe(ClasseModo::SemPermissao),
            Some("sem-permissao")
        );
        assert_eq!(a.modo_no_agente("sem-permissao"), "default");
        assert_eq!(a.modo_no_agente("plan"), "plan");
        assert_eq!(a.sessao.flag_pasta_adicional.as_deref(), Some("--add-dir"));
        assert_eq!(
            a.sessao.flag_sem_permissao.as_deref(),
            Some("--dangerously-skip-permissions")
        );
        assert_eq!(
            a.ambiente
                .fixar
                .get("AGY_CLI_AUTO_COMPACT_OVERRIDE")
                .map(String::as_str),
            Some("400000")
        );
        assert_eq!(
            a.sessao
                .config_perfil_json
                .as_ref()
                .map(|c| c.caminho.as_str()),
            Some(".gemini/antigravity-cli/settings.json")
        );
        assert_eq!(
            a.grupos_cota.resolver("gemini-2.5-pro", None).grupo,
            "gemini"
        );
        assert_eq!(
            a.grupos_cota.resolver("claude-sonnet-4-5", None).grupo,
            "claude_gpt"
        );
        assert!(a.grupos_cota.resolver("desconhecido-x", None).desconhecido);

        // EP12-02: transporte acp_v1 continua exigindo PerguntaSempre (sem exceção).
        let ruim_acp = TABELA_EMBUTIDA.replacen(
            "transporte = \"adaptador_interno\"",
            "transporte = \"acp_v1\"",
            1,
        );
        assert!(Tabela::ler(&ruim_acp).is_err());

        // EP12-02: config_perfil_json não aceita travessia de diretório.
        let ruim_cfg = TABELA_EMBUTIDA.replacen(
            ".gemini/antigravity-cli/settings.json",
            "../fora/settings.json",
            1,
        );
        assert!(Tabela::ler(&ruim_cfg).is_err());
    }

    /// Sessão sem agente de pé (dormindo ou em erro): o lembrete da própria conversa só vale
    /// se toda faixa de versões do agente tiver a marca. Uma faixa sem ela basta para recusar,
    /// e a marca de um agente não vale para outro.
    #[test]
    fn lembrete_proprio_em_todas_exige_a_marca_em_toda_faixa_do_agente() {
        let mut t = Tabela::embutida();
        let faixas = t.agentes.iter().filter(|e| e.id == "opencode").count();
        assert!(faixas >= 2, "o teste precisa de um agente com duas faixas");
        assert!(!t.lembrete_proprio_em_todas("opencode"));
        // Só uma faixa com a marca: segue recusado.
        t.agentes
            .iter_mut()
            .find(|e| e.id == "opencode")
            .expect("opencode na tabela")
            .capacidades
            .lembrete_proprio_suportado = true;
        assert!(
            !t.lembrete_proprio_em_todas("opencode"),
            "uma faixa sem a marca basta para recusar"
        );
        // Todas as faixas com a marca: vale.
        for e in t.agentes.iter_mut().filter(|e| e.id == "opencode") {
            e.capacidades.lembrete_proprio_suportado = true;
        }
        assert!(t.lembrete_proprio_em_todas("opencode"));
        assert!(
            !t.lembrete_proprio_em_todas("claude"),
            "a marca de um agente não vale para outro"
        );
        // A marca não liga rotina, nem a rotina liga a marca.
        for e in &t.agentes {
            if e.id == "opencode" {
                assert!(e.suporta_lembrete_proprio() && e.suporta_rotinas());
            }
            if e.id == "claude" {
                assert!(!e.suporta_lembrete_proprio() && e.suporta_rotinas());
            }
        }
    }

    /// DeepSeek Harness (`dsh --profile acp`): ACP v1, só chave de API (DeepSeek e variante
    /// Lyber), permissão pedida ao cliente (`read-only` + escalada), sem telemetria.
    #[test]
    fn deepseek_pelo_dsh_acp() {
        let t = Tabela::embutida();
        let e = t
            .entrada("deepseek", "0.0.1")
            .expect("versão anunciada pelo adaptador ACP");
        assert_eq!(e.executavel, "dsh");
        assert_eq!(e.argumentos, ["--profile", "acp"]);
        assert_eq!(e.protocolo_acp, 1);
        assert_eq!(e.capacidades.retomada, Some(RetomadaAgente::SessionResume));
        // Fail-closed até medir turno real e estabilidade (H12).
        assert!(!e.suporta_rotinas());
        assert!(e.desligada.is_none());
        // A versão da CLI traz sufixo `-rc.N`, que a tabela não aceita; a faixa é a do adaptador.
        assert!(t.entrada("deepseek", "0.3.0-rc.4").is_none());
        assert!(t.entrada("deepseek", "0.1.0").is_none());
        assert!(t.entrada_atual("deepseek").is_some());
        assert!(t.conhece("deepseek"));

        // Só chave de API: o login da conta DeepSeek pelo navegador fica fora.
        assert_eq!(e.credenciais.tipos, [TipoCredencial::ChaveApi]);
        assert!(!e.credenciais.login_no_agente_permitido);
        assert!(e.credenciais.login.is_none());
        assert_eq!(
            e.credenciais.pasta_config_variavel.as_deref(),
            Some("DSH_HOME")
        );
        // As skills de usuário do `dsh` (`~/.agents/skills`) vêm de uma subpasta do perfil, não do HOME
        // do serviço; persistente (nenhuma pasta nova por sessão).
        assert_eq!(
            e.credenciais
                .pastas_extras
                .get("DSH_AGENTS_HOME")
                .map(String::as_str),
            Some("agentes")
        );
        assert_eq!(e.credenciais.pastas_extras.len(), 1);
        assert!(e.credenciais.pastas_novas.is_empty());
        assert_eq!(e.variavel_chave_api(None), Some("DEEPSEEK_API_KEY"));
        assert_eq!(
            e.variavel_chave_api(Some("deepseek")),
            Some("DEEPSEEK_API_KEY")
        );
        assert_eq!(e.variavel_chave_api(Some("lyber")), Some("LYBER_API_KEY"));
        assert_eq!(e.variavel_chave_api(Some(" Lyber ")), Some("LYBER_API_KEY"));
        assert_eq!(e.credenciais.provedores_chave_api, ["deepseek", "lyber"]);
        for var in e.credenciais.chave_api_variaveis_por_variante.values() {
            assert!(
                e.ambiente.remover.iter().any(|r| r == var),
                "{var} fora de ambiente.remover"
            );
        }
        // Sem endereço base por variável e sem destino de repasse (a rota do Lyber é do lançador).
        assert!(!e.suporta_repasse());

        // Permissão: o `dsh` sobe em read-only e escala pelo ACP; sem telemetria; nada de `DSH_*`
        // de fora (pasta, modo, rotas), salvo o que a tabela fixa.
        assert_eq!(
            e.ambiente
                .fixar
                .get("DSH_PERMISSION_MODE")
                .map(String::as_str),
            Some("read-only")
        );
        assert_eq!(
            e.ambiente
                .fixar
                .get("DSH_TELEMETRY_MODE")
                .map(String::as_str),
            Some("DISABLED")
        );
        assert_eq!(
            e.ambiente
                .fixar
                .get("DSH_TELEMETRY_DISABLED")
                .map(String::as_str),
            Some("1")
        );
        assert!(e.ambiente.remover.iter().any(|r| r == "DSH_*"));
        assert_eq!(e.sessao.modo_fixo.as_deref(), Some("default"));
        assert_eq!(e.classe_do_modo("default"), ClasseModo::PerguntaSempre);
        assert_eq!(e.classe_do_modo("sem-permissao"), ClasseModo::SemPermissao);
        let sp = e
            .sessao
            .modo_sem_permissao_pelo_motor
            .as_ref()
            .expect("sem permissão pelo motor");
        assert_eq!(
            (sp.id.as_str(), sp.base.as_str()),
            ("sem-permissao", "default")
        );
        assert!(e.sessao.flag_sem_permissao.is_none());
        assert!(e.sessao.opcoes_meta.is_empty());
    }

    /// Os modelos do `dsh` chegam como `rota:modelo` ([`motor_acp::cliente::canonizar_valor_opcao`]);
    /// o prefixo da rota decide o grupo de cota: `lyber:` é a variante `lyber` (chave do Lyber),
    /// a rota oficial da DeepSeek é o grupo `deepseek`.
    #[test]
    fn deepseek_grupo_de_cota_pela_rota_do_modelo() {
        let t = Tabela::embutida();
        let e = t.entrada("deepseek", "0.0.1").expect("deepseek");
        for (modelo, grupo) in [
            ("lyber:kimi-k31-pro-abliterated", "lyber"),
            ("lyber:cyberseek-1214", "lyber"),
            ("lyber:deepseek-v4.1-flash-1214-abliterated", "lyber"),
            ("lyber:ergo-abliterated", "lyber"),
            ("lyber:qwen4-35b-a3b-abliterated", "lyber"),
            ("lyber:deepseek-v4.1-flash-1017-abliterated", "lyber"),
            ("lyber:hy4-abliterated", "lyber"),
            ("deepseek-official:deepseek-v4-flash", "deepseek"),
            ("outra-rota:qualquer", "deepseek"),
        ] {
            assert_eq!(
                e.grupos_cota.resolver(modelo, None).grupo,
                grupo,
                "{modelo}"
            );
        }
    }

    /// : o Claude confere e prova o isolamento pelo `claude auth status --json` (campo
    /// `loggedIn`), não pela sessão ACP, que não diz se há login e fazia a prova reprovar sempre.
    /// A prova aprovar no perfil vazio por esse caminho está em `tc10_35` (agente falso com a
    /// mesma saída: `{"loggedIn": false}` e código 1).
    #[test]
    fn claude_confere_pelo_auth_status_json() {
        let t = Tabela::embutida();
        let c = t.entrada_atual("claude").expect("claude na tabela");
        let est = c.credenciais.estado.as_ref().expect("estado do claude");
        assert_eq!(est.executavel, "claude");
        assert_eq!(est.argumentos, ["auth", "status", "--json"]);
        assert_eq!(est.formato, "json");
        assert_eq!(est.campo_autenticado.as_deref(), Some("loggedIn"));
        assert_eq!(est.campo_rotulo.as_deref(), Some("email"));
        assert_eq!(est.campo_plano.as_deref(), Some("subscriptionType"));
        assert_eq!(
            c.credenciais.pasta_config_variavel.as_deref(),
            Some("CLAUDE_CONFIG_DIR")
        );
        assert!(
            c.credenciais.isolamento_por_pasta != Some(true),
            "isolamento_por_pasta só com medição real"
        );
    }

    #[test]
    fn opencode_v2_google_ai_plan_e_variantes_na_tabela() {
        let t = Tabela::embutida();
        let v1 = t.entrada("opencode", "1.19.6").expect("opencode v1");
        let v2 = t.entrada("opencode", "2.5.1").expect("opencode v2");
        assert_eq!(
            t.entrada_atual("opencode")
                .map(|e| e.versao_minima.as_str()),
            Some("2.5.1")
        );
        assert_eq!(v1.versao_minima, "1.19.6");
        assert_eq!(v2.versao_minima, "2.5.1");
        assert!(t.entrada("opencode", "2.6.0").is_none());

        assert_eq!(
            v2.credenciais.tipos,
            [
                TipoCredencial::ChaveApi,
                TipoCredencial::LoginNoAgente,
                TipoCredencial::SemCredencial,
            ]
        );
        assert!(v2.credenciais.login_no_agente_permitido);
        assert_eq!(
            v2.credenciais.login_forma,
            Some(crate::contrato::FormaLogin::LinkCodigoColado)
        );
        assert_eq!(v2.credenciais.isolamento_por_pasta, Some(true));
        let login = v2.credenciais.login.as_ref().expect("login opencode v2");
        assert_eq!(login.executavel, "opencode");
        assert_eq!(
            login.argumentos,
            [
                "--standalone",
                "auth",
                "login",
                "google-ai-plan",
                "--method",
                "google"
            ]
        );
        let estado = v2.credenciais.estado.as_ref().expect("estado opencode v2");
        assert_eq!(estado.formato, "lista_integracoes_json");
        assert_eq!(estado.integracao_id.as_deref(), Some("google-ai-plan"));
        assert_eq!(estado.tipo_conexao.as_deref(), Some("credential"));

        // Variantes de chave de API: Gemini/Google usam GEMINI_API_KEY; padrão/opencode usa OPENCODE_API_KEY.
        assert_eq!(v2.variavel_chave_api(None), Some("OPENCODE_API_KEY"));
        assert_eq!(v2.variavel_chave_api(Some("")), Some("OPENCODE_API_KEY"));
        assert_eq!(
            v2.variavel_chave_api(Some("opencode")),
            Some("OPENCODE_API_KEY")
        );
        assert_eq!(
            v2.variavel_chave_api(Some("gemini")),
            Some("GEMINI_API_KEY")
        );
        assert_eq!(
            v2.variavel_chave_api(Some("GOOGLE")),
            Some("GEMINI_API_KEY")
        );

        // Política V2 nativa: `agents` (plural), `permissions` (array) e `policies`.
        let cfg: serde_json::Value =
            serde_json::from_str(&v2.ambiente.fixar["OPENCODE_CONFIG_CONTENT"]).expect("JSON V2");
        assert!(cfg["permissions"].is_array());
        assert!(cfg["agents"]["build"]["permissions"].is_array());
        assert!(cfg["agents"]["plan"]["permissions"].is_array());
        assert!(cfg["policies"].is_array());
        assert_eq!(
            v2.fatos_medidos
                .get("servidor_http_interno_exige_senha")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            v2.fatos_medidos
                .get("servidor_http_interno_senha_var")
                .and_then(|v| v.as_str()),
            Some("OPENCODE_SERVER_PASSWORD")
        );
        assert!(v2.sessao.permitir_sempre_persiste);

        // Grupos de cota: Google AI Ultra piloto é um pool único separado da API Gemini e OpenCode.
        assert_eq!(
            v2.grupos_cota
                .resolver("google-ai-plan/gemini-4-carbon", None)
                .grupo,
            "google_ai_plan"
        );
        assert_eq!(
            v2.grupos_cota
                .resolver("google-ai-plan/gemini-4-hydrogen", None)
                .grupo,
            "google_ai_plan"
        );
        assert_eq!(
            v2.grupos_cota.resolver("google/gemini-4-neon", None).grupo,
            "google_api"
        );
        assert_eq!(
            v2.grupos_cota.resolver("opencode/minimax-m2.5", None).grupo,
            "opencode"
        );
    }

    #[test]
    fn extrai_semver_de_saidas_reais() {
        assert_eq!(extrair_semver_saida("1.19.6\n").as_deref(), Some("1.19.6"));
        assert_eq!(
            extrair_semver_saida("opencode v2.5.1\n").as_deref(),
            Some("2.5.1")
        );
        assert_eq!(
            extrair_semver_saida("CLI V2.5.1 (linux-x64)").as_deref(),
            Some("2.5.1")
        );
        assert_eq!(extrair_semver_saida("opencode v2.5.1-beta.1"), None);
        assert_eq!(extrair_semver_saida("sem versao"), None);
    }

    #[test]
    fn f8_repasse_config_e_validacao() {
        let t = Tabela::embutida();
        let cl = t.entrada("claude", "0.112.0");
        assert!(cl.is_some_and(Entrada::suporta_repasse));
        assert!(cl.is_some_and(|e| e.aceita_perfil(TipoCredencial::SemCredencial, true)));
        assert!(cl.is_some_and(|e| !e.aceita_perfil(TipoCredencial::SemCredencial, false)));
        assert!(cl.is_some_and(|e| !e.aceita_perfil(TipoCredencial::ChaveApi, true)));

        let oc = t.entrada("opencode", "1.19.6");
        assert!(oc.is_some_and(|e| !e.suporta_repasse()));
        assert!(oc.is_some_and(|e| !e.aceita_perfil(TipoCredencial::SemCredencial, true)));

        let ag = t.entrada("antigravity", "1.5.17");
        assert!(ag.is_some_and(|e| !e.suporta_repasse()));

        // Cabeçalho de autenticação na lista permitida deve falhar a leitura da tabela.
        let ruim_cab = TABELA_EMBUTIDA.replace("\"anthropic-version\"", "\"x-api-key\"");
        assert!(Tabela::ler(&ruim_cab).is_err());
    }

    #[test]
    fn todo_agente_com_login_conduzido_declara_login_imprime_credencial_false() {
        let t = Tabela::embutida();
        for e in &t.agentes {
            if matches!(
                e.credenciais.login_forma,
                Some(
                    crate::contrato::FormaLogin::LinkCodigoColado
                        | crate::contrato::FormaLogin::CodigoDispositivo
                )
            ) {
                assert_eq!(
                    e.credenciais.login_imprime_credencial,
                    Some(false),
                    "agente `{}` ({}) com login conduzido precisa declarar login_imprime_credencial = false",
                    e.id,
                    e.versao_minima
                );
                assert!(
                    e.credenciais.login.is_some(),
                    "agente `{}` ({}) com login conduzido precisa declarar comando login",
                    e.id,
                    e.versao_minima
                );
            }
        }
    }
}
