//! Configuração do servidor (arquivo TOML).
//!
//! Tokens da interface de consumo (S-5, provedor 1) ficam só como resumo
//! SHA-256 (`resumo = "sha256:<hex>"`). Fora do laço local (`127.0.0.1` ou
//! `::1`), os dois ouvintes usam TLS 1.3 (P-36); sem isso o servidor não
//! sobe.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Pasta de dados (`0700`): bancos, chave do servidor, endereços.
    pub pasta_dados: PathBuf,
    /// Canal dos nós: WebSocket sobre TLS 1.3 (S-10).
    pub endereco_nos: SocketAddr,
    /// Nome no certificado, usado no `endereco` devolvido em `pareado`.
    #[serde(default = "nome_padrao")]
    pub nome_publico: String,
    /// Endereço `wss://` que vai em `pareado.endereco`, quando o nó chega
    /// por outro caminho (por exemplo, um repassador). Padrão: o ouvinte.
    #[serde(default)]
    pub endereco_publico: Option<String>,
    pub certificado: PathBuf,
    pub chave_tls: PathBuf,
    /// Interface de consumo (HTTP JSON e fluxo ao vivo).
    pub endereco_api: SocketAddr,
    /// S-16: validade da credencial de conexão (padrão 600, máximo 900).
    #[serde(default = "validade_padrao")]
    pub validade_conexao_s: u64,
    /// S-12: validade do código de pareamento.
    #[serde(default = "validade_codigo_padrao")]
    pub validade_codigo_s: u64,
    /// S-31: prazo de espera de um comando (30 s; `sessao.abrir`, 60 s).
    #[serde(default = "prazo_padrao")]
    pub prazo_comando_s: u64,
    #[serde(default = "prazo_abrir_padrao")]
    pub prazo_abrir_s: u64,
    #[serde(default)]
    pub token: Vec<Token>,
    /// S-6: origens permitidas (`esquema://host[:porta]`, comparação exata).
    #[serde(default)]
    pub origens_permitidas: Vec<String>,
    /// S-45: limites de entrada e de taxa.
    #[serde(default)]
    pub limites: Limites,
    /// S-5, item 2: proxy confiável com HMAC-SHA256 (desligado por padrão).
    #[serde(default)]
    pub proxy_confiavel: Option<ProxyConfiavel>,
    /// P-36: TLS 1.3 na interface de consumo. Obrigatório fora do laço
    /// local; pode ser ligado também nele.
    #[serde(default)]
    pub tls_consumo: Option<TlsConsumo>,
    /// S-25: lista branca de servidores de ferramentas `(nome, url)`.
    #[serde(default)]
    pub servidor_ferramentas: Vec<ServidorFerramentas>,
    /// S-27: resumo (`sha256:<hex>`) do segredo dos servidores de
    /// ferramentas confiáveis que consultam a introspecção.
    #[serde(default)]
    pub introspeccao_resumo: Option<String>,
    /// S-26: validade das credenciais de ferramentas (600, máximo 900).
    #[serde(default = "validade_padrao")]
    pub validade_credencial_s: u64,
    /// S-38: retenção e limpeza.
    #[serde(default)]
    pub retencao: crate::retencao::Retencao,
    /// PS-A1: raiz canônica permitida para criar/registrar áreas via API.
    #[serde(default)]
    pub raiz_areas: Option<PathBuf>,
    /// PS-A1: raízes proibidas a mais, desta instalação (ex.: a pasta de dados do host).
    /// Só acrescenta às do sistema; nunca tira nenhuma (como a lista do PS-A6).
    #[serde(default)]
    pub raizes_proibidas_extras: Vec<PathBuf>,
    /// Área padrão inicial (padrão: "trabalho").
    #[serde(default)]
    pub area_padrao: Option<String>,
    /// Seed declarativo de áreas reais de trabalho (PS-A1, PS-C1).
    #[serde(default)]
    pub area: Vec<AreaConfig>,
    /// Onda 3 (`PS-N1..N5`): configuração do navegador interno (daemon UDS e cotas).
    #[serde(default)]
    pub navegador: NavegadorConfig,
    /// Onda 3 (`PS-C1..C5`): configuração do terminal PTY da VPS.
    #[serde(default)]
    pub terminal: TerminalConfig,
    /// Onda 3 (`C4` / `CM-22`): configuração de apps no palco e ponte.
    #[serde(default)]
    pub apps: AppsConfig,
    /// Onda 3 (`PS-C4`): lista fechada de origens permitidas para `frame-src` e iframes de apps.
    #[serde(default)]
    pub origens_apps_permitidas: Vec<String>,
    /// C-4, C-7: `--pasta-ativos` (só pela linha de comando; desligado).
    #[serde(skip)]
    pub pasta_ativos: Option<PathBuf>,
    /// CM-3.1: pedido de `[[token]]` com `tipo_ator = "pessoa"` (testes). Nunca vem do arquivo
    /// (`serde(skip)` + `deny_unknown_fields` recusam a chave): ou o código dos testes liga, ou
    /// [`Config::ler`] resolve uma vez pela variável `ORQ_TESTE_TOKEN_PESSOA=1` em endereço local.
    /// Quem decide é sempre [`Config::token_pessoa_teste_permitido`], nunca o campo cru.
    #[serde(skip)]
    pub permitir_token_pessoa_teste: bool,
    /// I-2 (`[cadernos.<módulo>]`): opções das fatias dos cadernos 3 a 7 e 11. Cada fatia mexe só
    /// na subconfiguração do próprio arquivo (`config_cadernos.rs`).
    #[serde(default)]
    pub cadernos: crate::config_cadernos::ConfigCadernos,
    /// `[instalacao]`: nome da instância e raiz TLS do canal dos nós para o convite
    /// (`docs/multi-instalacao.md`, I1 e I3). Tudo opcional: sem a seção, nada muda.
    #[serde(default)]
    pub instalacao: crate::instancia::ConfigInstalacao,
    /// `[distribuicao]`: trabalho entre nós (`docs/distribuicao-entre-nos.md`, D5). Desligada
    /// por padrão: sem a seção, nada muda.
    #[serde(default)]
    pub distribuicao: crate::distribuicao_abertura::ConfigDistribuicao,
    /// `[gasto]`: base do `%` do semanal 20x no fim de turno. Sem a seção, nada muda.
    #[serde(default)]
    pub gasto: GastoConfig,
}

/// `[gasto]` do `servico.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GastoConfig {
    /// Equivalente em US$ do semanal de uma conta Claude Max 20x. Só vale quando não há conta 20x
    /// calibrada (`gasto_semanal.rs`). Sem padrão: ausente, o `%` some.
    pub semanal_20x_usd: Option<f64>,
}

/// Faixa plausível de `[gasto] semanal_20x_usd` (US$ por semana); fora dela só avisa.
pub const SEMANAL_20X_FAIXA_USD: (f64, f64) = (100.0, 100_000.0);

impl GastoConfig {
    /// Recusa valor não finito ou ≤ 0; ausente não é erro (o `%` some).
    pub fn conferir(&self) -> Result<(), String> {
        match self.semanal_20x_usd {
            Some(v) if !v.is_finite() || v <= 0.0 => Err(format!(
                "gasto.semanal_20x_usd = {v}: tem de ser um número finito maior que zero (US$ por semana)"
            )),
            _ => Ok(()),
        }
    }

    /// Avisos que não impedem a subida (valor fora de 100–100000).
    pub fn avisos(&self) -> Vec<String> {
        let (min, max) = SEMANAL_20X_FAIXA_USD;
        match self.semanal_20x_usd {
            Some(v) if v.is_finite() && v > 0.0 && !(min..=max).contains(&v) => vec![format!(
                "aviso: gasto.semanal_20x_usd = {v} fora da faixa esperada ({min} a {max} US$ por semana); confira o valor"
            )],
            _ => Vec::new(),
        }
    }

    /// Linha do `servico conferir` sobre a base do `%` da semana 20x.
    pub fn resumo(&self) -> String {
        match self.semanal_20x_usd {
            Some(v) => format!(
                "gasto.semanal_20x_usd = {v} (base do % da semana 20x quando não há conta 20x calibrada)"
            ),
            None => "gasto.semanal_20x_usd ausente: o % da semana 20x só aparece com conta 20x calibrada".to_owned(),
        }
    }
}

/// Lista fechada de 8 chaves de cor para áreas (CADERNO-3 §7.1 / zero inline style).
pub const CORES_AREA: &[&str] = &[
    "neutro", "azul", "verde", "ambar", "coral", "roxo", "ciano", "rosa",
];

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AreaConfig {
    pub id: String,
    pub nome: String,
    #[serde(default)]
    pub descricao: String,
    pub caminho: PathBuf,
    #[serde(default = "cor_area_padrao")]
    pub cor: String,
    #[serde(default)]
    pub arquivada: bool,
    #[serde(default)]
    pub membros: Vec<String>,
}

fn cor_area_padrao() -> String {
    "azul".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    /// `sha256:<64 hex>`.
    pub resumo: String,
    pub pessoa: String,
    pub nome: String,
    pub papel: Papel,
    pub tipo_ator: TipoAtor,
    /// Escopos explícitos para credencial de serviço (ex.: `agentes:limites:ler`, `C6-24`).
    #[serde(default)]
    pub escopos: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Papel {
    Administrador,
    Usuario,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtor {
    Pessoa,
    Servico,
}

/// S-45 (todos configuráveis).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limites {
    /// Corpo HTTP nas rotas gerais (2 MiB).
    pub corpo_bytes: usize,
    /// Corpo de `sessao.abrir` e `sessao.enviar`, com anexos (16 MiB).
    pub corpo_anexos_bytes: usize,
    /// `texto` de pedido (200.000 bytes UTF-8).
    pub texto_bytes: usize,
    pub aberturas_por_minuto: usize,
    pub escritas_por_minuto: usize,
    /// Onda 3 (`PS-N3`): taxa dedicada para entrada interativa de navegador e terminal (`1.200/min`).
    pub entrada_interativa_por_minuto: usize,
    pub fluxos_por_pessoa: usize,
    pub comandos_em_voo_por_no: usize,
    /// S-42: fila em memória de cada assinante do fluxo ao vivo.
    pub fila_fluxo: usize,
    /// Contas de IA pessoais por pessoa e provedor. Padrão: o próprio teto do banco
    /// ([`crate::agentes_catalogo::TETO_BANCO_CONTAS_PESSOAIS`]), porque o pedido é não ter limite
    /// de contas; vale de 1 até esse teto. O catálogo do provedor pode baixar, nunca subir.
    /// Não protege memória nem vagas (isso é das sessões acordadas e dos tetos de login).
    pub contas_pessoais_por_provedor: usize,
    /// Contas de IA do time por provedor. Padrão: o teto do banco
    /// ([`crate::agentes_catalogo::TETO_BANCO_CONTAS_TIME`]); vale de 1 até ele.
    pub contas_time_por_provedor: usize,
    /// Leo: ocupação máxima do volume dos uploads (anexos, ditado, arquivos da área) para
    /// aceitar um upload novo. Padrão 85 (C5-11.4); vale de 50 a 98. Quem guarda os uploads no
    /// disco inteiro da máquina, que vive acima de 85% por outros motivos, sobe aqui.
    pub uploads_ocupacao_max_pct: u64,
}

impl Default for Limites {
    fn default() -> Self {
        Limites {
            corpo_bytes: 2 * 1024 * 1024,
            corpo_anexos_bytes: 16 * 1024 * 1024,
            texto_bytes: 200_000,
            aberturas_por_minuto: 30,
            escritas_por_minuto: 120,
            entrada_interativa_por_minuto: 1_200,
            fluxos_por_pessoa: 16,
            comandos_em_voo_por_no: 64,
            fila_fluxo: 1024,
            contas_pessoais_por_provedor: crate::agentes_catalogo::TETO_BANCO_CONTAS_PESSOAIS,
            contas_time_por_provedor: crate::agentes_catalogo::TETO_BANCO_CONTAS_TIME,
            uploads_ocupacao_max_pct:
                nucleo_arquivos_eventos::c5::arquivos_e_previas::TETO_OCUPACAO_VOLUME_PCT,
        }
    }
}

impl Limites {
    /// Tetos de contas de IA dentro do que o banco aceita (`docs/contas-compartilhadas.md`, 1.6).
    pub fn conferir_contas(&self) -> Result<(), String> {
        use crate::agentes_catalogo::{TETO_BANCO_CONTAS_PESSOAIS, TETO_BANCO_CONTAS_TIME};
        if !(1..=TETO_BANCO_CONTAS_PESSOAIS).contains(&self.contas_pessoais_por_provedor) {
            return Err(format!(
                "limites.contas_pessoais_por_provedor: de 1 a {TETO_BANCO_CONTAS_PESSOAIS}"
            ));
        }
        if !(1..=TETO_BANCO_CONTAS_TIME).contains(&self.contas_time_por_provedor) {
            return Err(format!(
                "limites.contas_time_por_provedor: de 1 a {TETO_BANCO_CONTAS_TIME}"
            ));
        }
        Ok(())
    }

    /// Leo: teto de ocupação do volume dos uploads dentro da faixa do C5.
    pub fn conferir_uploads(&self) -> Result<(), String> {
        use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
            TETO_OCUPACAO_VOLUME_PCT_MAX, TETO_OCUPACAO_VOLUME_PCT_MIN,
        };
        if !(TETO_OCUPACAO_VOLUME_PCT_MIN..=TETO_OCUPACAO_VOLUME_PCT_MAX)
            .contains(&self.uploads_ocupacao_max_pct)
        {
            return Err(format!(
                "limites.uploads_ocupacao_max_pct: de {TETO_OCUPACAO_VOLUME_PCT_MIN} a {TETO_OCUPACAO_VOLUME_PCT_MAX}"
            ));
        }
        Ok(())
    }
}

/// Onda 3 (`PS-N1..N5`): parâmetros do navegador interno servido sobre UDS pelo daemon dedicado.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct NavegadorConfig {
    /// Habilitação explícita; quando ausente (`None`), acompanha a presença de `socket_daemon`.
    pub habilitado: Option<bool>,
    /// Caminho absoluto do socket UDS (`0660`) do daemon `nucleo-navegador`.
    pub socket_daemon: Option<PathBuf>,
    /// Máximo de abas simultâneas por perfil (`1..=8`, padrão `8`).
    pub teto_abas: usize,
    /// Máximo de perfis simultâneos ligados (`1..=8`, padrão `2`).
    pub teto_perfis: usize,
    /// Ociosidade antes do desligamento automático de perfil persistente (`2..=120`, padrão `15`).
    pub ocioso_min: u32,
    /// Pasta temporária `0700` para uploads vindos do aparelho; padrão: `<pasta_dados>/nav-uploads`.
    pub pasta_uploads_tmp: Option<PathBuf>,
    /// Grupo (gid) que lê os uploads (U1, navegador em contêiner irmão): com ele, pastas `0750`
    /// e arquivos `0640` com esse grupo; sem ele (padrão), `0700`/`0600` só do servico. O
    /// servico precisa ser membro do grupo; o daemon só lê (o volume é `:ro` no irmão).
    pub uploads_grupo: Option<u32>,
    /// Cliente único (R1 do navegador em contêiner): o servico gera um segredo só em memória,
    /// registra-se no daemon (que tem de subir com `--cliente-unico`) antes de abrir a API,
    /// confere o registro a cada segundo e fica não-"dumpable" (`PR_SET_DUMPABLE 0`) para o
    /// mesmo uid não ler a memória dele. Desligado por padrão.
    pub cliente_unico: bool,
}

impl Default for NavegadorConfig {
    fn default() -> Self {
        Self {
            habilitado: None,
            socket_daemon: None,
            teto_abas: 8,
            teto_perfis: 2,
            ocioso_min: 15,
            pasta_uploads_tmp: None,
            uploads_grupo: None,
            cliente_unico: false,
        }
    }
}

impl NavegadorConfig {
    pub fn ativo(&self) -> bool {
        self.habilitado.unwrap_or(self.socket_daemon.is_some())
    }

    /// `uploads_grupo = 0` abriria os uploads ao grupo root: recusado na carga.
    pub fn conferir_uploads_grupo(&self) -> Result<(), String> {
        if self.uploads_grupo == Some(0) {
            return Err(
                "navegador.uploads_grupo: o grupo 0 (root) não serve para os uploads".into(),
            );
        }
        Ok(())
    }
}

/// Onda 3 (`PS-C1..C5`): parâmetros do terminal PTY da VPS (`POST + SSE`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct TerminalConfig {
    /// Desligado por padrão (fail-closed) até habilitação explícita em `servico.toml`.
    /// Atenção: ligar o terminal dá **shell irrestrito como o usuário do serviço** a quem abrir
    /// uma sessão (o `cwd` nasce confinado à área, mas o processo não é). Por isso o padrão de
    /// [`Self::exigir_admin`] é `true`.
    pub habilitado: bool,
    /// Shell executado dentro do PTY (padrão: `/bin/bash` se existir, senão `/bin/sh`).
    pub shell: Option<PathBuf>,
    /// Máximo de sessões PTY simultâneas por pessoa (`1..=32`, padrão `8`).
    pub teto_sessoes_pessoa: usize,
    /// Tempo máximo sem atividade antes de encerrar o PTY (`30..=28800`, padrão `1800` = 30 min).
    pub ocioso_s: u64,
    /// Limite de bytes por chamada `POST .../entrada` (`256..=65536`, padrão `16384`).
    pub max_entrada_bytes: usize,
    /// Quando `true` (**padrão**), só administradores humanos abrem o terminal PTY. Pôr `false`
    /// entrega shell como o usuário do serviço a todo membro com escrita na área: só com decisão
    /// explícita de quem administra a instalação (revisão da Onda 3, achado A2, 05/12/2026).
    pub exigir_admin: bool,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            habilitado: false,
            shell: None,
            teto_sessoes_pessoa: 8,
            ocioso_s: 1_800,
            max_entrada_bytes: 16_384,
            exigir_admin: true,
        }
    }
}

/// Onda 3 (`C4` / `CM-22`): parâmetros do palco de apps e ponte de rascunhos.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct AppsConfig {
    /// Habilitação explícita; quando `None`, acompanha `origens_apps_permitidas` ou `dominio_apps`.
    pub habilitado: Option<bool>,
    /// Domínio base do portal (ex.: `portal.exemplo.com`), usado para montar links de rascunho.
    pub dominio_portal: Option<String>,
    /// Domínio base dos apps (ex.: `apps.exemplo.com`), usado na emissão de bilhetes quando não configurado no banco.
    pub dominio_apps: Option<String>,
}

impl AppsConfig {
    pub fn ativo(&self, origens_apps_permitidas: &[String]) -> bool {
        self.habilitado
            .unwrap_or(!origens_apps_permitidas.is_empty() || self.dominio_apps.is_some())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfiavel {
    /// Arquivo `0600` com a chave compartilhada dedicada (≥ 32 bytes).
    pub chave: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConsumo {
    pub certificado: PathBuf,
    /// Chave privada, arquivo `0600`.
    pub chave: PathBuf,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServidorFerramentas {
    pub nome: String,
    pub url: String,
}

fn nome_padrao() -> String {
    "localhost".into()
}
fn validade_padrao() -> u64 {
    600
}
fn validade_codigo_padrao() -> u64 {
    600
}
fn prazo_padrao() -> u64 {
    30
}
fn prazo_abrir_padrao() -> u64 {
    60
}

impl Config {
    pub fn ler(caminho: &Path) -> Result<Config, String> {
        let t = std::fs::read_to_string(caminho)
            .map_err(|e| format!("configuração {}: {e}", caminho.display()))?;
        let mut c: Config =
            toml::from_str(&t).map_err(|e| format!("configuração inválida: {e}"))?;
        // Apelido dos 3 nomes antigos de cor só na leitura do servico.toml, com aviso no
        // registro, para um arquivo já gravado no volume não derrubar a subida (C3 §7.1).
        for a in &mut c.area {
            let nova = match a.cor.as_str() {
                "ouro" => Some("ambar"),
                "laranja" => Some("coral"),
                "ardosia" => Some("neutro"),
                _ => None,
            };
            if let Some(cor_c3) = nova {
                crate::util::registrar(&format!(
                    "aviso: area {:?}: cor legada {:?} mapeada para {:?} na leitura do servico.toml; atualize o arquivo",
                    a.id, a.cor, cor_c3
                ));
                a.cor = cor_c3.to_owned();
            }
        }
        // Resolvido uma vez, na carga: a variável de ambiente só vale em endereço local.
        c.permitir_token_pessoa_teste = resolver_token_pessoa_teste(
            c.endereco_api,
            std::env::var_os("ORQ_TESTE_TOKEN_PESSOA").as_deref(),
        );
        c.conferir()?;
        Ok(c)
    }

    /// Regra única do token de pessoa de teste (CM-3.1), usada na carga, na subida (`Srv::novo`) e
    /// nos pedidos (`seguranca`, `terminal`, `navegador`, `servidores_rotas`): desligado por padrão
    /// e nunca fora do laço local, mesmo com o campo ligado em código.
    pub fn token_pessoa_teste_permitido(&self) -> bool {
        token_pessoa_teste_valido(self.permitir_token_pessoa_teste, self.endereco_api)
    }

    /// Confere a configuração sem abrir nada na rede (`servico conferir`
    /// usa só isto; P-36).
    pub fn conferir(&self) -> Result<(), String> {
        // P-36: só 127.0.0.1 e ::1 contam como laço local. Fora dele, TLS
        // 1.3 nos dois ouvintes: o dos nós é sempre TLS (S-10), e o de
        // consumo exige `tls_consumo`. Sem TLS o servidor não sobe, e não
        // há ouvinte em claro para redirecionar.
        if !local(self.endereco_api) && self.tls_consumo.is_none() {
            return Err(
                "endereco_api fora do laço local (127.0.0.1 ou ::1) exige tls_consumo com TLS 1.3 (P-36)"
                    .into(),
            );
        }
        // S-5, item 2: o proxy confiável só com os dois ouvintes no laço
        // local. Ligar TLS não o habilita fora dele (P-36).
        if let Some(p) = &self.proxy_confiavel {
            if !local(self.endereco_api) || !local(self.endereco_nos) {
                return Err(
                    "proxy_confiavel: só com o servidor escutando apenas em 127.0.0.1 ou ::1 (S-5)"
                        .into(),
                );
            }
            ler_chave_proxy(&p.chave)?;
        }
        chave_privada(&self.chave_tls)?;
        if let Some(t) = &self.tls_consumo {
            chave_privada(&t.chave)?;
            // P-36: não reaproveita o certificado nem a chave dos nós.
            if mesmo_arquivo(&t.chave, &self.chave_tls)
                || mesmo_arquivo(&t.certificado, &self.certificado)
            {
                return Err(
                    "tls_consumo: certificado e chave próprios, não os do canal dos nós (P-36)"
                        .into(),
                );
            }
        }
        for o in &self.origens_permitidas {
            if !origem_valida(o) {
                return Err(format!(
                    "origens_permitidas: {o:?} não é esquema://host[:porta]"
                ));
            }
        }
        for o in &self.origens_apps_permitidas {
            if !origem_app_valida(o) {
                return Err(format!(
                    "origens_apps_permitidas: {o:?} deve ser origem fechada http(s)://host[:porta] sem curinga ou delimitador CSP (PS-C4)"
                ));
            }
        }
        for f in &self.servidor_ferramentas {
            if !crate::util::id_valido(&f.nome) {
                return Err("servidor_ferramentas: nome inválido".into());
            }
            if !f.url.starts_with("https://") || f.url.len() > 2048 {
                return Err(format!(
                    "servidor_ferramentas {}: só https:// (S-25)",
                    f.nome
                ));
            }
        }
        if let Some(r) = &self.introspeccao_resumo
            && !resumo_valido(r)
        {
            return Err("introspeccao_resumo: sha256:<64 hex minúsculos>".into());
        }
        if self.retencao.intervalo_s == 0 {
            return Err("retencao.intervalo_s: pelo menos 1 (S-38)".into());
        }
        self.cadernos.conferir()?;
        if self.validade_credencial_s == 0 || self.validade_credencial_s > 900 {
            return Err("validade_credencial_s: de 1 a 900 (S-26)".into());
        }
        let l = &self.limites;
        if l.corpo_bytes == 0
            || l.corpo_anexos_bytes < l.corpo_bytes
            || l.texto_bytes == 0
            || l.fila_fluxo == 0
            || l.comandos_em_voo_por_no == 0
            || l.fluxos_por_pessoa == 0
            || l.aberturas_por_minuto == 0
            || l.escritas_por_minuto == 0
            || l.entrada_interativa_por_minuto == 0
        {
            return Err("limites: valores fora do aceitável (S-45)".into());
        }
        l.conferir_contas()?;
        l.conferir_uploads()?;
        if self
            .endereco_publico
            .as_ref()
            .is_some_and(|e| !e.starts_with("wss://"))
        {
            return Err("endereco_publico: só wss:// (S-10)".into());
        }
        if self.validade_conexao_s == 0 || self.validade_conexao_s > 900 {
            return Err("validade_conexao_s: de 1 a 900 (S-16)".into());
        }
        if self.validade_codigo_s == 0 || self.validade_codigo_s > 600 {
            return Err("validade_codigo_s: de 1 a 600 (S-12)".into());
        }
        self.instalacao.conferir()?;
        self.distribuicao
            .conferir()
            .map_err(|e| format!("distribuicao: {e}"))?;
        self.gasto.conferir()?;
        let permite_pessoa_teste = self.token_pessoa_teste_permitido();
        for t in &self.token {
            if t.tipo_ator == TipoAtor::Pessoa && !permite_pessoa_teste {
                return Err(format!(
                    "token de {}: [[token]] com tipo_ator = \"pessoa\" foi desativado (CM-3.1); use conta local com sessão de navegador ou token de serviço (tipo_ator = \"servico\")",
                    t.pessoa
                ));
            }
            if !resumo_valido(&t.resumo) {
                return Err(format!(
                    "token de {}: resumo tem de ser sha256:<64 hex minúsculos>",
                    t.pessoa
                ));
            }
            if !crate::util::pessoa_valida(&t.pessoa) {
                return Err("token: identificador de pessoa inválido (S-4)".into());
            }
            if t.nome.is_empty() || t.nome.chars().count() > 120 {
                return Err(format!(
                    "token de {}: nome de 1 a 120 caracteres (S-4)",
                    t.pessoa
                ));
            }
        }
        for extra in &self.raizes_proibidas_extras {
            if normalizar_lexico(extra).is_none() {
                return Err(format!(
                    "raizes_proibidas_extras: {} precisa ser absoluto e sem `..` (PS-A1)",
                    extra.display()
                ));
            }
        }
        // As extras valem já para as áreas desta config (e, depois, para a API).
        acrescentar_raizes_proibidas(&self.raizes_proibidas_extras);
        if let Some(ra) = &self.raiz_areas {
            validar_caminho_area(ra, "raiz_areas")?;
            // C-B6 (R B-1): raiz que ainda não existe não tem caminho real para conferir.
            if !ra.is_dir() {
                return Err(format!(
                    "raiz_areas: {} não existe ou não é uma pasta (PS-A1)",
                    ra.display()
                ));
            }
        }
        if let Some(ap) = &self.area_padrao
            && !validar_area_id(ap)
        {
            return Err(format!(
                "area_padrao: identificador inválido {ap:?} (PS-A1: ^[a-z0-9][a-z0-9-]{{0,30}}$)"
            ));
        }
        let mut ids_areas = std::collections::HashSet::new();
        for a in &self.area {
            if !validar_area_id(&a.id) {
                return Err(format!(
                    "area: id inválido {:?} (PS-A1: ^[a-z0-9][a-z0-9-]{{0,30}}$)",
                    a.id
                ));
            }
            if !ids_areas.insert(a.id.as_str()) {
                return Err(format!("area: id duplicado {:?}", a.id));
            }
            let nome_len = a.nome.trim().chars().count();
            if nome_len == 0 || nome_len > 60 {
                return Err(format!("area {}: nome deve ter de 1 a 60 caracteres", a.id));
            }
            if !validar_cor_area(&a.cor) {
                return Err(format!(
                    "area {}: cor {:?} fora da lista fechada ({})",
                    a.id,
                    a.cor,
                    CORES_AREA.join(", ")
                ));
            }
            validar_caminho_area(&a.caminho, &format!("area {}", a.id))?;
        }
        // C-B6 (R B-2): o mesmo diretório em duas áreas (escrito de outro jeito, com barra
        // final ou por link) e uma área dentro da outra são erro aqui, não no seed calado.
        let caminhos: Vec<(&str, PathBuf)> = self
            .area
            .iter()
            .map(|a| (a.id.as_str(), normalizar_caminho_area(&a.caminho)))
            .collect();
        for (i, (id_a, cam_a)) in caminhos.iter().enumerate() {
            for (id_b, cam_b) in caminhos.iter().skip(i + 1) {
                if cam_a == cam_b {
                    return Err(format!(
                        "area {id_a} e area {id_b}: o mesmo caminho {} (PS-A1)",
                        cam_a.display()
                    ));
                }
                if cam_a.starts_with(cam_b) || cam_b.starts_with(cam_a) {
                    return Err(format!(
                        "area {id_a} e area {id_b}: uma pasta fica dentro da outra (PS-A1)"
                    ));
                }
            }
        }
        // Validações da Onda 3 (navegador interno, terminal PTY e apps/domínios).
        if !(1..=8).contains(&self.navegador.teto_abas) {
            return Err("navegador.teto_abas: de 1 a 8 (C7-06)".into());
        }
        if !(1..=8).contains(&self.navegador.teto_perfis) {
            return Err("navegador.teto_perfis: de 1 a 8 (C7-06)".into());
        }
        if !(2..=120).contains(&self.navegador.ocioso_min) {
            return Err("navegador.ocioso_min: de 2 a 120 minutos (C7-06)".into());
        }
        if let Some(sock) = &self.navegador.socket_daemon
            && normalizar_lexico(sock).is_none()
        {
            return Err(format!(
                "navegador.socket_daemon: {} precisa ser caminho absoluto sem `..`",
                sock.display()
            ));
        }
        if let Some(tmp) = &self.navegador.pasta_uploads_tmp
            && normalizar_lexico(tmp).is_none()
        {
            return Err(format!(
                "navegador.pasta_uploads_tmp: {} precisa ser caminho absoluto sem `..`",
                tmp.display()
            ));
        }
        self.navegador.conferir_uploads_grupo()?;
        if !(1..=32).contains(&self.terminal.teto_sessoes_pessoa) {
            return Err("terminal.teto_sessoes_pessoa: de 1 a 32".into());
        }
        if !(30..=28_800).contains(&self.terminal.ocioso_s) {
            return Err("terminal.ocioso_s: de 30 a 28800 segundos".into());
        }
        if !(256..=65_536).contains(&self.terminal.max_entrada_bytes) {
            return Err("terminal.max_entrada_bytes: de 256 a 65536 bytes".into());
        }
        if let Some(sh) = &self.terminal.shell
            && normalizar_lexico(sh).is_none()
        {
            return Err(format!(
                "terminal.shell: {} precisa ser caminho absoluto sem `..`",
                sh.display()
            ));
        }
        for (campo, dom_opt) in [
            ("apps.dominio_portal", self.apps.dominio_portal.as_deref()),
            ("apps.dominio_apps", self.apps.dominio_apps.as_deref()),
        ] {
            if let Some(d) = dom_opt {
                let d_norm = d.trim();
                let ok = !d_norm.is_empty()
                    && d_norm.len() <= 253
                    && !d_norm.contains("://")
                    && d_norm
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
                if !ok {
                    return Err(format!("{campo}: domínio inválido {d:?}"));
                }
            }
        }
        // : host só de webhook nunca é o portal nem fica sob o domínio de apps.
        for h in self.cadernos.borda.hosts_webhook_normalizados() {
            for (campo, dom_opt) in [
                ("apps.dominio_portal", self.apps.dominio_portal.as_deref()),
                ("apps.dominio_apps", self.apps.dominio_apps.as_deref()),
            ] {
                if let Some(d) = dom_opt {
                    let d = crate::borda_access::host_webhook_normalizado(d);
                    if crate::borda_access::host_igual_ou_sob(&h, &d)
                        || crate::borda_access::host_igual_ou_sob(&d, &h)
                    {
                        return Err(format!(
                            "cadernos.borda.hosts_webhook: {h} colide com {campo} ({d})"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// PS-A1: `^[a-z0-9][a-z0-9-]{0,30}$`.
pub fn validar_area_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.is_empty() || b.len() > 31 {
        return false;
    }
    let primeiro_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    primeiro_ok
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Cor de área restrita às 8 chaves fechadas.
pub fn validar_cor_area(cor: &str) -> bool {
    CORES_AREA.contains(&cor)
}

/// PS-A1: caminhos que uma raiz de área não pode ser, nem ficar dentro, nem conter.
/// A pasta de dados do host entra por `raizes_proibidas_extras` no `servico.toml` da
/// instalação (gate P10/P14: nenhum caminho do host no código do produto).
const RAIZES_PROIBIDAS: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/var/run/docker.sock",
    "/run/docker.sock",
];

/// Raízes proibidas a mais, vindas do `servico.toml` (`raizes_proibidas_extras`). O
/// registro só cresce: quem confere a config acrescenta, ninguém tira.
static RAIZES_EXTRAS: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// Acrescenta raízes proibidas ao registro do processo (normalizadas por componente).
pub fn acrescentar_raizes_proibidas(extras: &[PathBuf]) {
    let mut g = RAIZES_EXTRAS.write().unwrap_or_else(|e| e.into_inner());
    for p in extras {
        if let Some(n) = normalizar_lexico(p) {
            let t = n.to_string_lossy().trim_end_matches('/').to_owned();
            if !t.is_empty() && !g.contains(&t) {
                g.push(t);
            }
        }
    }
}

fn raizes_extras() -> Vec<String> {
    RAIZES_EXTRAS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// PS-A6 (C-B6): componente oculto (`.git`) ou trancado que não pode aparecer no caminho
/// de uma raiz de área. Dentro da raiz, os caminhos relativos não têm mais o segmento, e
/// a lista do PS-A6 deixaria de achá-lo. Sem diferenciar maiúsculas. `anterior` é o
/// componente de cima (para `.config/gcloud`).
pub fn componente_trancado(nome: &str, anterior: Option<&str>) -> bool {
    const EXATOS: &[&str] = &[
        ".git",
        ".secrets",
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".password-store",
        ".envrc",
        ".npmrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "auth.json",
    ];
    const EXTENSOES: &[&str] = &[
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".cookies",
    ];
    let n = nome.to_ascii_lowercase();
    if EXATOS.contains(&n.as_str()) || EXTENSOES.iter().any(|e| n.ends_with(e)) {
        return true;
    }
    if n == "gcloud" && anterior.is_some_and(|a| a.eq_ignore_ascii_case(".config")) {
        return true;
    }
    if let Some(resto) = n.strip_prefix(".env.") {
        return !matches!(resto, "example" | "sample" | "template" | "dist");
    }
    let json = n.ends_with(".json");
    json && (n.starts_with("credentials")
        || n.ends_with("-credentials.json")
        || n.starts_with("service-account")
        || n.starts_with("token")
        || n.starts_with("cookies")
        || n.starts_with("storage-state")
        || n.starts_with("storagestate"))
}

/// Caminho absoluto normalizado por componente (C-B6, R B-1): sem `.`, sem barra
/// repetida, sem barra final. `None` se for relativo ou tiver `..`.
pub fn normalizar_lexico(p: &Path) -> Option<PathBuf> {
    if !p.is_absolute() {
        return None;
    }
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(s) => out.push(s),
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// O caminho real: o ancestral existente mais profundo vai por `canonicalize` (resolve
/// os links) e o resto, que ainda não existe, é emendado por cima (C-B6, G B-03.3).
fn canonicalizar_ancestral(p: &Path) -> Option<PathBuf> {
    let mut atual = p.to_path_buf();
    let mut resto: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(c) = std::fs::canonicalize(&atual) {
            let mut out = c;
            for r in resto.iter().rev() {
                out.push(r);
            }
            return Some(out);
        }
        resto.push(atual.file_name()?.to_owned());
        if !atual.pop() {
            return None;
        }
    }
}

/// O caminho de uma raiz de área como ele é comparado e gravado: por componente e com
/// os links resolvidos até onde a pasta existe. Relativo ou com `..` volta como veio.
pub fn normalizar_caminho_area(p: &Path) -> PathBuf {
    let Some(lexico) = normalizar_lexico(p) else {
        return p.to_path_buf();
    };
    canonicalizar_ancestral(&lexico).unwrap_or(lexico)
}

/// PS-A1: recusa as raízes proibidas da norma (`/`, `/etc`, `/home`, a pasta de dados
/// e a de configuração do host, a `.config` da home e tudo dentro dela, o socket do Docker e as
/// pastas de credencial da home: `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`). Também recusa a
/// raiz que **contém** um desses caminhos (`/var`, `/run`, a home de alguém), porque
/// expor a pasta de cima expõe o que está dentro dela. Confere o caminho normalizado
/// por componente (`/./root` e `//root` são `/root`) e o real (ancestral existente
/// mais profundo canonicalizado), e recusa componente oculto ou trancado do PS-A6.
pub fn caminho_raiz_proibido(p: &Path) -> bool {
    let Some(lexico) = normalizar_lexico(p) else {
        return true;
    };
    let checar = |cand: &Path| -> bool {
        let s = cand.to_string_lossy();
        // `/` vira vazio aqui, e vazio é recusado.
        let t = s.trim_end_matches('/');
        if t.is_empty() || t == "/home" {
            return true;
        }
        let extras = raizes_extras();
        for pref in RAIZES_PROIBIDAS
            .iter()
            .copied()
            .chain(extras.iter().map(String::as_str))
        {
            if t == pref || t.starts_with(&format!("{pref}/")) || pref.starts_with(&format!("{t}/"))
            {
                return true;
            }
        }
        // Pasta de configuração de usuário (`<home>/.config`), onde moram as pastas de
        // chaves das ferramentas instaladas: a própria `.config`, qualquer coisa dentro
        // dela e a home inteira (`/home/<x>`). Regra genérica, sem nome de ferramenta;
        // pasta sensível fora daí entra por `raizes_proibidas_extras`.
        if t.contains("/.config/") || t.ends_with("/.config") || t.contains("docker.sock") {
            return true;
        }
        if let Some(resto) = t.strip_prefix("/home/")
            && !resto.is_empty()
            && !resto.contains('/')
        {
            return true;
        }
        // PS-A6: nenhum componente oculto ou trancado (`.git`, `.secrets`, `.ssh`…).
        let mut anterior: Option<String> = None;
        for c in cand.components() {
            if let std::path::Component::Normal(nome) = c {
                let nome = nome.to_string_lossy();
                if componente_trancado(&nome, anterior.as_deref()) {
                    return true;
                }
                anterior = Some(nome.into_owned());
            }
        }
        false
    };
    if checar(&lexico) {
        return true;
    }
    match canonicalizar_ancestral(&lexico) {
        Some(real) => checar(&real),
        // Nem a raiz `/` resolve: não dá pra saber onde o caminho cai.
        None => true,
    }
}

pub fn validar_caminho_area(p: &Path, contexto: &str) -> Result<(), String> {
    if !p.is_absolute() {
        return Err(format!("{contexto}: caminho precisa ser absoluto (PS-A1)"));
    }
    if caminho_raiz_proibido(p) {
        return Err(format!(
            "{contexto}: caminho {} recusado pela política PS-A1",
            p.display()
        ));
    }
    Ok(())
}

/// Leitura da variável `ORQ_TESTE_TOKEN_PESSOA` na carga: só `"1"` exato e só com `endereco_api`
/// no laço local liga o token de pessoa de teste.
fn resolver_token_pessoa_teste(endereco_api: SocketAddr, env: Option<&std::ffi::OsStr>) -> bool {
    local(endereco_api) && env.is_some_and(|v| v == "1")
}

/// O pedido (campo) só vale com `endereco_api` no laço local.
fn token_pessoa_teste_valido(pedido: bool, endereco_api: SocketAddr) -> bool {
    pedido && local(endereco_api)
}

/// P-36: laço local é só `127.0.0.1` e `::1` (`0.0.0.0` e `::` não são).
pub fn local(a: SocketAddr) -> bool {
    match a.ip() {
        std::net::IpAddr::V4(v) => v == std::net::Ipv4Addr::LOCALHOST,
        std::net::IpAddr::V6(v) => v == std::net::Ipv6Addr::LOCALHOST,
    }
}

pub fn resumo_valido(r: &str) -> bool {
    r.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    })
}

fn mesmo_arquivo(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// `http(s)://host[:porta]`, sem caminho, como no cabeçalho `Origin`.
pub fn origem_valida(o: &str) -> bool {
    let resto = o
        .strip_prefix("https://")
        .or_else(|| o.strip_prefix("http://"));
    resto.is_some_and(|r| {
        !r.is_empty()
            && r.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c))
    })
}

/// Origem fechada para `frame-src` e iframes de apps (`PS-C4`): `http(s)://host[:porta]`,
/// sem curinga, sem caminho, sem espaço e sem delimitadores CSP (`;`, `\r`, `\n`).
pub fn origem_app_valida(o: &str) -> bool {
    origem_valida(o)
        && !o.contains('*')
        && !o.contains(';')
        && !o.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

/// Arquivo de chave privada: `0600` ou mais fechado (P-36).
pub fn chave_privada(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(p).map_err(|e| format!("chave {}: {e}", p.display()))?;
    if m.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "a chave {} tem de ser 0600 (permissão mais aberta recusada)",
            p.display()
        ));
    }
    Ok(())
}

/// Chave do proxy confiável: arquivo `0600` com pelo menos 32 bytes.
pub fn ler_chave_proxy(p: &Path) -> Result<Vec<u8>, String> {
    chave_privada(p)?;
    let b = std::fs::read(p).map_err(|e| format!("proxy_confiavel.chave: {e}"))?;
    let b: Vec<u8> = match std::str::from_utf8(&b) {
        Ok(t) => t.trim().as_bytes().to_vec(),
        Err(_) => b,
    };
    if b.len() < 32 {
        return Err("proxy_confiavel.chave: pelo menos 32 bytes".into());
    }
    Ok(b)
}

#[cfg(test)]
mod testes_token_pessoa_teste {
    use super::*;
    use std::ffi::OsStr;

    fn ender(s: &str) -> SocketAddr {
        s.parse()
            .unwrap_or_else(|_| SocketAddr::from(([203, 0, 113, 1], 0)))
    }

    #[test]
    fn variavel_so_liga_em_endereco_local_e_com_um_exato() {
        let um = Some(OsStr::new("1"));
        assert!(resolver_token_pessoa_teste(ender("127.0.0.1:7000"), um));
        assert!(resolver_token_pessoa_teste(ender("[::1]:7000"), um));
        assert!(!resolver_token_pessoa_teste(ender("0.0.0.0:7000"), um));
        assert!(!resolver_token_pessoa_teste(ender("10.0.0.5:7000"), um));
        assert!(!resolver_token_pessoa_teste(ender("127.0.0.1:7000"), None));
        assert!(!resolver_token_pessoa_teste(
            ender("127.0.0.1:7000"),
            Some(OsStr::new("true"))
        ));
        assert!(!resolver_token_pessoa_teste(
            ender("127.0.0.1:7000"),
            Some(OsStr::new(""))
        ));
    }

    #[test]
    fn campo_ligado_em_codigo_nunca_vale_fora_do_laco_local() {
        assert!(token_pessoa_teste_valido(true, ender("127.0.0.1:0")));
        assert!(token_pessoa_teste_valido(true, ender("[::1]:0")));
        assert!(!token_pessoa_teste_valido(true, ender("0.0.0.0:0")));
        assert!(!token_pessoa_teste_valido(true, ender("[::]:0")));
        assert!(!token_pessoa_teste_valido(true, ender("192.0.2.7:443")));
        assert!(!token_pessoa_teste_valido(false, ender("127.0.0.1:0")));
    }

    #[test]
    fn arquivo_de_config_nao_liga_o_token_de_pessoa() {
        let e = toml::from_str::<Config>("permitir_token_pessoa_teste = true\n")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(e.contains("permitir_token_pessoa_teste"), "{e}");
    }
}

#[cfg(test)]
mod testes_tetos_contas {
    use super::*;
    use crate::agentes_catalogo::{
        CatalogoAgentes, TETO_BANCO_CONTAS_PESSOAIS, TETO_BANCO_CONTAS_TIME,
    };

    #[test]
    fn padrao_e_o_teto_do_banco() {
        let l = Limites::default();
        assert_eq!(l.contas_pessoais_por_provedor, TETO_BANCO_CONTAS_PESSOAIS);
        assert_eq!(l.contas_time_por_provedor, TETO_BANCO_CONTAS_TIME);
        assert!(l.conferir_contas().is_ok());
    }

    #[test]
    fn fora_do_intervalo_recusa() {
        for (p, t) in [
            (0, 20),
            (TETO_BANCO_CONTAS_PESSOAIS + 1, 20),
            (10, 0),
            (10, TETO_BANCO_CONTAS_TIME + 1),
        ] {
            let l = Limites {
                contas_pessoais_por_provedor: p,
                contas_time_por_provedor: t,
                ..Limites::default()
            };
            assert!(l.conferir_contas().is_err(), "{p} {t}");
        }
    }

    #[test]
    fn arquivo_de_config_le_os_tetos() {
        let l: Limites =
            toml::from_str("contas_pessoais_por_provedor = 12\ncontas_time_por_provedor = 3\n")
                .expect("limites");
        assert_eq!(
            (l.contas_pessoais_por_provedor, l.contas_time_por_provedor),
            (12, 3)
        );
    }

    #[test]
    fn uploads_ocupacao_padrao_faixa_e_arquivo_5845() {
        use nucleo_arquivos_eventos::c5::arquivos_e_previas::TETO_OCUPACAO_VOLUME_PCT;
        let padrao = Limites::default();
        assert_eq!(padrao.uploads_ocupacao_max_pct, TETO_OCUPACAO_VOLUME_PCT);
        assert!(padrao.conferir_uploads().is_ok());
        let lido: Limites = toml::from_str("uploads_ocupacao_max_pct = 95\n").unwrap();
        assert_eq!(lido.uploads_ocupacao_max_pct, 95);
        assert!(lido.conferir_uploads().is_ok());
        for ruim in [0, 49, 99, 100] {
            let l = Limites {
                uploads_ocupacao_max_pct: ruim,
                ..Limites::default()
            };
            let e = l.conferir_uploads().unwrap_err();
            assert!(e.contains("uploads_ocupacao_max_pct"), "{ruim}: {e}");
        }
    }

    #[test]
    fn catalogo_so_baixa_o_teto_configurado() {
        let cat = CatalogoAgentes::global();
        // Sem `teto_pessoais` no catálogo, vale o configurado.
        assert_eq!(cat.teto_pessoais("claude", 50), 50);
        assert_eq!(cat.teto_pessoais("claude", 10), 10);
        // Configuração acima do banco é cortada no teto do banco.
        assert_eq!(
            cat.teto_pessoais("claude", 5_000),
            TETO_BANCO_CONTAS_PESSOAIS
        );
        assert_eq!(TETO_BANCO_CONTAS_PESSOAIS, 1000);
        // Antigravity declara o teto no catálogo: não sobe acima do configurado.
        assert_eq!(cat.teto_pessoais("antigravity", 7), 7);
        // Provedor desconhecido: o configurado, dentro do banco.
        assert_eq!(cat.teto_pessoais("nao-existe", 0), 1);
        // Leo #104672: OpenCode sem teto próprio (era 20), vale o configurado.
        assert_eq!(cat.teto_pessoais("opencode", 50), 50);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod testes_gasto {
    use super::GastoConfig;

    fn ler(t: &str) -> Result<GastoConfig, String> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raiz {
            #[serde(default)]
            gasto: GastoConfig,
        }
        let r: Raiz = toml::from_str(t).map_err(|e| e.to_string())?;
        r.gasto.conferir()?;
        Ok(r.gasto)
    }

    #[test]
    fn semanal_20x_presente_ausente_e_invalido() {
        let g = ler("[gasto]\nsemanal_20x_usd = 2100\n").unwrap();
        assert_eq!(g.semanal_20x_usd, Some(2100.0));
        assert!(g.avisos().is_empty());
        assert!(g.resumo().contains("= 2100"));
        let g = ler("").unwrap();
        assert_eq!(g.semanal_20x_usd, None);
        assert!(g.avisos().is_empty());
        assert!(g.resumo().contains("ausente"));
        for ruim in ["0", "-5", "nan", "inf"] {
            let e = ler(&format!("[gasto]\nsemanal_20x_usd = {ruim}\n")).unwrap_err();
            assert!(e.contains("gasto.semanal_20x_usd"), "{ruim}: {e}");
        }
        assert!(ler("[gasto]\nsemanal_20x_usd = \"2100\"\n").is_err());
        assert!(ler("[gasto]\nsemanal_20x = 2100\n").is_err());
        assert_eq!(
            ler("[gasto]\nsemanal_20x_usd = 50\n")
                .unwrap()
                .avisos()
                .len(),
            1
        );
        assert_eq!(
            ler("[gasto]\nsemanal_20x_usd = 250000\n")
                .unwrap()
                .avisos()
                .len(),
            1
        );
        assert!(
            ler("[gasto]\nsemanal_20x_usd = 100000\n")
                .unwrap()
                .avisos()
                .is_empty()
        );
    }
}
