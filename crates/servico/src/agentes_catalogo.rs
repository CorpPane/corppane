#![forbid(unsafe_code)]
//! Catálogo embutido de provedores de agentes (`dados/agentes.toml`),
//! regras de elegibilidade (`C10-06`, `C10-11`, `C10-18.2`), capacidades (`EP12-02`)
//! e mapeamento de grupos de cota (`C6-19`, `EP12-03`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::agentes_url::DominioLogin;

const TOML_AGENTES: &str = include_str!("../../../dados/agentes.toml");

/// Teto de contas pessoais por pessoa e provedor que o banco aceita (`trg_ag_contas_teto_pessoal`,
/// migração 074). `[limites] contas_pessoais_por_provedor` não passa disso.
pub const TETO_BANCO_CONTAS_PESSOAIS: usize =
    nucleo_fundacao::esquema::TETO_BANCO_CONTAS_POR_PROVEDOR;
/// Teto de contas do time por provedor que o banco aceita (`trg_ag_contas_teto_time`, migração 074).
pub const TETO_BANCO_CONTAS_TIME: usize = nucleo_fundacao::esquema::TETO_BANCO_CONTAS_POR_PROVEDOR;

pub const PROVEDORES_CONHECIDOS: &[&str] = &[
    "claude",
    "codex",
    "grok",
    "opencode",
    "antigravity",
    "gemini",
    "deepseek",
];

#[derive(Debug, Clone, Deserialize)]
struct ArquivoTabela {
    #[serde(default)]
    agente: Vec<EntradaAgente>,
    #[serde(default)]
    repasse_destinos: BTreeMap<String, DestinoRepasse>,
}

/// Destino permitido para repasse de chave de API compartilhada (`dados/agentes.toml`, F8 §2.9).
/// Lido apenas do catálogo embutido, nunca de configuração da pessoa.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DestinoRepasse {
    pub host: String,
    #[serde(default)]
    pub caminhos: Vec<String>,
    #[serde(default)]
    pub consultas_permitidas: Vec<String>,
    #[serde(default)]
    pub cabecalhos_permitidos: Vec<String>,
    pub auth_cabecalho: String,
    #[serde(default)]
    pub auth_prefixo: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RevisorCatalogo {
    #[serde(default)]
    pub executavel: String,
    #[serde(default)]
    pub versoes_provadas: Vec<String>,
    #[serde(default)]
    pub versao_candidata: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EntradaAgente {
    pub id: String,
    #[serde(default)]
    pub nome: String,
    #[serde(default)]
    pub fornecedor: String,
    #[serde(default)]
    pub pacote: String,
    #[serde(default)]
    pub executavel: String,
    #[serde(default)]
    pub versao_minima: String,
    #[serde(default)]
    pub versao_maxima_exclusiva: String,
    #[serde(default)]
    pub versoes_medidas: Vec<String>,
    #[serde(default)]
    pub desligada: Option<String>,
    #[serde(default)]
    pub capacidades: CapacidadesAgente,
    #[serde(default)]
    pub credenciais: CredenciaisAgente,
    #[serde(default)]
    pub grupos_cota: GruposCotaAgente,
    #[serde(default)]
    pub revisor: Option<RevisorCatalogo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CapacidadesAgente {
    #[serde(default = "transporte_padrao")]
    pub transporte: String,
    #[serde(default = "rotinas_suportadas_padrao")]
    pub rotinas_suportadas: bool,
    /// Dúvida #102989: o agente recebe o lembrete que a própria conversa deixou
    /// (`orq_agendar`, uma ocorrência só), mesmo sem `rotinas_suportadas`. Padrão `false`.
    #[serde(default)]
    pub lembrete_proprio_suportado: bool,
    #[serde(default)]
    pub verificacao_exige_sonda_turno: bool,
    #[serde(default = "identidade_conhecida_padrao")]
    pub identidade_conhecida: bool,
}

fn transporte_padrao() -> String {
    "acp".to_owned()
}
fn rotinas_suportadas_padrao() -> bool {
    true
}
fn identidade_conhecida_padrao() -> bool {
    true
}

impl Default for CapacidadesAgente {
    fn default() -> Self {
        Self {
            transporte: transporte_padrao(),
            rotinas_suportadas: true,
            lembrete_proprio_suportado: false,
            verificacao_exige_sonda_turno: false,
            identidade_conhecida: true,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CredenciaisAgente {
    #[serde(default)]
    pub tipos: Vec<String>,
    #[serde(default)]
    pub login_no_agente_permitido: bool,
    #[serde(default)]
    pub login_forma: Option<String>,
    #[serde(default)]
    pub login_imprime_credencial: Option<bool>,
    #[serde(default)]
    pub login_dominios: Vec<DominioLogin>,
    #[serde(default)]
    pub login_retornos: Vec<DominioLogin>,
    #[serde(default)]
    pub isolamento_por_pasta: Option<bool>,
    #[serde(default)]
    pub teto_pessoais: Option<usize>,
    #[serde(default)]
    pub chave_api_variaveis_por_variante: BTreeMap<String, String>,
    #[serde(default)]
    pub provedores_chave_api: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GruposCotaAgente {
    #[serde(default)]
    pub padrao_desconhecido: Option<String>,
    #[serde(default)]
    pub prefixos: BTreeMap<String, String>,
    #[serde(default)]
    pub apelidos: BTreeMap<String, String>,
}

impl EntradaAgente {
    /// Mapeia tipos declarados no `dados/agentes.toml` (`login_no_agente`, `chave_api`) para
    /// os tipos lógicos do `CADERNO-10` (`login_assinatura`, `chave_api`, `sem_conta`).
    pub fn tipos_c10(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for t in &self.credenciais.tipos {
            match t.as_str() {
                "login_no_agente" if self.credenciais.login_no_agente_permitido => {
                    if !out.contains(&"login_assinatura") {
                        out.push("login_assinatura");
                    }
                }
                "chave_api" if !out.contains(&"chave_api") => {
                    out.push("chave_api");
                }
                "sem_credencial" if !out.contains(&"sem_conta") => {
                    out.push("sem_conta");
                }
                _ => {}
            }
        }
        if self.id == "opencode" && !out.contains(&"sem_conta") {
            out.push("sem_conta");
        }
        out
    }

    pub fn aceita_tipo_c10(&self, tipo: &str) -> bool {
        self.tipos_c10().contains(&tipo)
    }

    /// Teto de contas pessoais deste provedor: o configurado na instalação
    /// (`[limites] contas_pessoais_por_provedor`); o `teto_pessoais` do catálogo só baixa.
    pub fn teto_pessoais(&self, configurado: usize) -> usize {
        let teto = configurado.clamp(1, TETO_BANCO_CONTAS_PESSOAIS);
        self.credenciais
            .teto_pessoais
            .map_or(teto, |t| t.clamp(1, teto))
    }

    pub fn forma_login(&self) -> Option<&str> {
        self.credenciais.login_forma.as_deref()
    }

    /// Pacote npm declarado em `dados/agentes.toml` (quando `pacote = "npm:..."`).
    pub fn pacote_npm(&self) -> Option<&str> {
        self.pacote
            .trim()
            .strip_prefix("npm:")
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Maior versão já medida no catálogo para o adaptador/executável principal (fallback: `versao_minima`).
    pub fn versao_referencia_adaptador(&self) -> Option<&str> {
        self.versoes_medidas
            .iter()
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .max_by_key(|v| versao_numerica(v))
            .or_else(|| {
                let m = self.versao_minima.trim();
                (!m.is_empty()).then_some(m)
            })
    }

    /// Maior versão provada para a CLI do revisor (ex.: Claude Code CLI em `[agente.revisor]`).
    pub fn versao_referencia_revisor(&self) -> Option<&str> {
        let rev = self.revisor.as_ref()?;
        rev.versoes_provadas
            .iter()
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .max_by_key(|v| versao_numerica(v))
            .or_else(|| {
                rev.versao_candidata
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }

    pub fn grupos_cota_conhecidos(&self) -> Vec<String> {
        let mut grupos: Vec<String> = Vec::new();
        for g in self.grupos_cota.prefixos.values() {
            if !grupos.contains(g) {
                grupos.push(g.clone());
            }
        }
        for g in self.grupos_cota.apelidos.values() {
            if !grupos.contains(g) {
                grupos.push(g.clone());
            }
        }
        if grupos.is_empty() {
            grupos.push("padrao".to_owned());
        } else {
            grupos.sort();
        }
        grupos
    }

    pub fn resolver_grupo_cota(&self, modelo_ou_grupo: Option<&str>) -> String {
        let Some(bruto) = modelo_ou_grupo.map(str::trim).filter(|s| !s.is_empty()) else {
            let conhecidos = self.grupos_cota_conhecidos();
            if conhecidos.len() == 1
                && let Some(unico) = conhecidos.into_iter().next()
            {
                return unico;
            }
            return self
                .grupos_cota
                .padrao_desconhecido
                .clone()
                .unwrap_or_else(|| "padrao".to_owned());
        };
        if let Some(g) = self.grupos_cota.apelidos.get(bruto) {
            return g.clone();
        }
        let low = bruto.to_ascii_lowercase();
        for (k, v) in &self.grupos_cota.apelidos {
            if k.eq_ignore_ascii_case(&low) {
                return v.clone();
            }
        }
        if self.grupos_cota_conhecidos().iter().any(|g| g == &low) {
            return low;
        }
        for (pref, grupo) in &self.grupos_cota.prefixos {
            if low.starts_with(&pref.to_ascii_lowercase()) {
                return grupo.clone();
            }
        }
        self.grupos_cota
            .padrao_desconhecido
            .clone()
            .unwrap_or_else(|| "padrao".to_owned())
    }
}

pub struct CatalogoAgentes {
    entradas: BTreeMap<String, EntradaAgente>,
    repasse_destinos: BTreeMap<String, DestinoRepasse>,
}

fn versao_numerica(v: &str) -> (u64, u64, u64) {
    let mut p = v.trim().split('.');
    let a = p.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let b = p.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let c = p.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    (a, b, c)
}

impl CatalogoAgentes {
    pub fn global() -> &'static CatalogoAgentes {
        static INST: OnceLock<CatalogoAgentes> = OnceLock::new();
        INST.get_or_init(|| {
            let mut entradas: BTreeMap<String, EntradaAgente> = BTreeMap::new();
            let mut repasse_destinos = BTreeMap::new();
            if let Ok(arq) = toml::from_str::<ArquivoTabela>(TOML_AGENTES) {
                for e in arq.agente {
                    let substituir = match entradas.get(&e.id) {
                        None => true,
                        Some(atual) => {
                            versao_numerica(&e.versao_minima)
                                >= versao_numerica(&atual.versao_minima)
                        }
                    };
                    if substituir {
                        entradas.insert(e.id.clone(), e);
                    }
                }
                repasse_destinos = arq.repasse_destinos;
            }
            CatalogoAgentes {
                entradas,
                repasse_destinos,
            }
        })
    }

    pub fn entrada(&self, provedor: &str) -> Option<&EntradaAgente> {
        self.entradas.get(provedor)
    }

    pub fn entradas_ordenadas(&self) -> Vec<&EntradaAgente> {
        self.entradas.values().collect()
    }

    /// Destino permitido para repasse de chave de API (`F8`, §2.9). Provedor fora da lista
    /// (`opencode`, `antigravity`, desconhecido) retorna `None` → `repasse.destino_proibido`.
    pub fn destino_repasse(&self, provedor: &str) -> Option<&DestinoRepasse> {
        self.repasse_destinos.get(provedor)
    }

    pub fn todos_provedores(&self) -> &'static [&'static str] {
        PROVEDORES_CONHECIDOS
    }

    /// Verifica elegibilidade estática do provedor e tipo (`C10-06`, `C10-11`, `TC10-10`).
    /// Devolve `Err((codigo_erro, motivo, mensagem))` para responder `422`.
    pub fn conferir_provedor_e_tipo(
        &self,
        provedor: &str,
        tipo: &str,
        _prova_ok_no_no: bool,
    ) -> Result<&EntradaAgente, (&'static str, &'static str, &'static str)> {
        if tipo == "token_longo" {
            return Err((
                "conta.tipo_desligado",
                "tipo_desligado",
                "O tipo token_longo está desligado nesta versão (C10-11).",
            ));
        }
        let Some(e) = self.entradas.get(provedor) else {
            return Err((
                "conta.provedor_desligado",
                "sem_entrada",
                "Provedor sem entrada habilitada na tabela de agentes.",
            ));
        };
        if e.desligada.is_some() {
            return Err((
                "conta.provedor_desligado",
                "entrada_desligada",
                "Este provedor está desligado na tabela de agentes.",
            ));
        }
        if !e.aceita_tipo_c10(tipo) {
            return Err((
                "conta.provedor_desligado",
                "tipo_nao_aceito",
                "Este provedor não aceita este tipo de conta na tabela de agentes.",
            ));
        }
        Ok(e)
    }

    /// H12: falha fechado (`false`) para provedores ausentes ou desligados na tabela de agentes.
    pub fn rotinas_suportadas(&self, provedor: &str) -> bool {
        self.entradas
            .get(provedor)
            .is_some_and(|e| e.desligada.is_none() && e.capacidades.rotinas_suportadas)
    }

    /// Dúvida #102989: o provedor recebe o lembrete que a própria conversa deixou (origem
    /// `rotina` com `lembrete_proprio: true` no `sessao.enviar`), mesmo sem rotinas. Falha
    /// fechado (`false`) para provedor ausente, desligado ou sem a marca. Não libera rotina:
    /// [`Self::rotinas_suportadas`] segue valendo para tudo o que repete.
    pub fn lembrete_proprio_suportado(&self, provedor: &str) -> bool {
        self.entradas
            .get(provedor)
            .is_some_and(|e| e.desligada.is_none() && e.capacidades.lembrete_proprio_suportado)
    }

    /// : provedores que rodam item de rotina (o roteador não escolhe os outros).
    pub fn provedores_com_rotinas(&self) -> Vec<String> {
        self.entradas
            .keys()
            .filter(|p| self.rotinas_suportadas(p))
            .cloned()
            .collect()
    }

    pub fn verificacao_exige_sonda_turno(&self, provedor: &str) -> bool {
        self.entradas
            .get(provedor)
            .is_some_and(|e| e.capacidades.verificacao_exige_sonda_turno)
    }

    pub fn dominios_login(&self, provedor: &str) -> (&[DominioLogin], &[DominioLogin]) {
        match self.entradas.get(provedor) {
            Some(e) => (&e.credenciais.login_dominios, &e.credenciais.login_retornos),
            None => (&[], &[]),
        }
    }

    pub fn grupos_cota(&self, provedor: &str) -> Vec<String> {
        match self.entradas.get(provedor) {
            Some(e) => e.grupos_cota_conhecidos(),
            None => vec!["padrao".to_owned()],
        }
    }

    pub fn resolver_grupo_cota(&self, provedor: &str, modelo_ou_grupo: Option<&str>) -> String {
        match self.entradas.get(provedor) {
            Some(e) => e.resolver_grupo_cota(modelo_ou_grupo),
            None => modelo_ou_grupo
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| "padrao".to_owned()),
        }
    }

    pub fn teto_pessoais(&self, provedor: &str, configurado: usize) -> usize {
        self.entradas.get(provedor).map_or_else(
            || configurado.clamp(1, TETO_BANCO_CONTAS_PESSOAIS),
            |e| e.teto_pessoais(configurado),
        )
    }
}

pub fn provedor_valido(s: &str) -> bool {
    PROVEDORES_CONHECIDOS.contains(&s)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn catalogo_opencode_seleciona_v2_com_google_ai_plan_e_variantes() {
        let cat = CatalogoAgentes::global();
        let oc = cat.entrada("opencode").expect("opencode no catálogo");
        assert_eq!(oc.versao_minima, "2.5.1");
        assert_eq!(
            oc.tipos_c10(),
            vec!["chave_api", "login_assinatura", "sem_conta"]
        );
        assert_eq!(oc.forma_login(), Some("link_codigo_colado"));
        assert_eq!(oc.credenciais.isolamento_por_pasta, Some(true));
        assert_eq!(
            oc.credenciais
                .chave_api_variaveis_por_variante
                .get("gemini")
                .map(String::as_str),
            Some("GEMINI_API_KEY")
        );
        // Leo: variante `lyber` (LYBER_API_KEY) e grupo de cota próprio.
        assert_eq!(
            oc.credenciais
                .chave_api_variaveis_por_variante
                .get("lyber")
                .map(String::as_str),
            Some("LYBER_API_KEY")
        );
        assert!(
            oc.credenciais
                .provedores_chave_api
                .iter()
                .any(|p| p == "lyber")
        );
        assert_eq!(
            cat.resolver_grupo_cota(
                "opencode",
                Some("lyber/deepseek-v4.1-flash-1214-abliterated")
            ),
            "lyber"
        );
        assert!(cat.grupos_cota("opencode").iter().any(|g| g == "lyber"));
        // Sem destino de repasse: conta Lyber não vai por concessão (F8, §2.9).
        assert!(cat.destino_repasse("opencode").is_none());
        assert_eq!(
            cat.resolver_grupo_cota("opencode", Some("google-ai-plan/gemini-4-carbon")),
            "google_ai_plan"
        );
        assert_eq!(
            cat.resolver_grupo_cota("opencode", Some("google/gemini-4-neon")),
            "google_api"
        );
        assert!(
            cat.conferir_provedor_e_tipo("opencode", "login_assinatura", false)
                .is_ok()
        );
        assert!(
            cat.conferir_provedor_e_tipo("opencode", "chave_api", false)
                .is_ok()
        );
    }

    #[test]
    fn catalogo_habilita_deepseek_so_com_chave_de_api() {
        let cat = CatalogoAgentes::global();
        assert!(cat.todos_provedores().contains(&"deepseek"));
        let ent = cat.entrada("deepseek").expect("deepseek");
        assert!(ent.desligada.is_none(), "deepseek habilitado");
        assert!(
            !cat.rotinas_suportadas("deepseek"),
            "H12: deepseek sem rotinas fail-closed"
        );
        // A rota do Lyber é do lançador; sem endereço base por variável não há repasse (F8, §2.9).
        assert!(cat.destino_repasse("deepseek").is_none());
        assert!(
            cat.conferir_provedor_e_tipo("deepseek", "chave_api", false)
                .is_ok()
        );
        for tipo in ["login_assinatura", "sem_conta", "token_longo"] {
            assert!(
                cat.conferir_provedor_e_tipo("deepseek", tipo, true)
                    .is_err(),
                "deepseek não aceita {tipo}"
            );
        }
        let grupos = cat.grupos_cota("deepseek");
        assert!(grupos.iter().any(|g| g == "deepseek"), "{grupos:?}");
        assert!(grupos.iter().any(|g| g == "lyber"), "{grupos:?}");
        assert_eq!(
            cat.resolver_grupo_cota("deepseek", Some("lyber:hy4-abliterated")),
            "lyber"
        );
        assert_eq!(
            cat.resolver_grupo_cota("deepseek", Some("deepseek-official:deepseek-v4-flash")),
            "deepseek"
        );
    }

    #[test]
    fn catalogo_habilita_codex_grok_e_gemini() {
        let cat = CatalogoAgentes::global();
        for prov in ["codex", "grok", "gemini"] {
            let ent = cat.entrada(prov).expect(prov);
            assert!(ent.desligada.is_none(), "{prov} habilitado");
            assert!(
                !cat.rotinas_suportadas(prov),
                "H12: {prov} sem rotinas fail-closed"
            );
            assert!(
                cat.destino_repasse(prov).is_some(),
                "{prov} possui destino_repasse"
            );
            assert!(
                cat.conferir_provedor_e_tipo(prov, "chave_api", false)
                    .is_ok(),
                "{prov} aceita chave_api direto"
            );
            assert!(
                cat.conferir_provedor_e_tipo(prov, "login_assinatura", false)
                    .is_ok(),
                "{prov} aceita login_assinatura direto sem prova prévia"
            );
            assert!(
                cat.conferir_provedor_e_tipo(prov, "login_assinatura", true)
                    .is_ok(),
                "{prov} aceita login_assinatura com prova de isolamento"
            );
        }
    }

    /// Dúvida #102989 + liberação 28/12/2026: a marca do lembrete da própria conversa vale só no
    /// `antigravity`, que agora também tem `rotinas_suportadas = true`. Os outros provedores sem
    /// rotinas (`codex`, `gemini`, `grok`, `deepseek`) seguem sem rotinas e sem a marca.
    #[test]
    fn catalogo_libera_lembrete_proprio_so_no_antigravity_e_mantem_outros_sem_rotina() {
        let cat = CatalogoAgentes::global();
        assert!(cat.lembrete_proprio_suportado("antigravity"));
        assert!(
            cat.rotinas_suportadas("antigravity"),
            "antigravity liberado para rotinas em 28/12/2026"
        );
        for prov in cat.todos_provedores().iter().copied() {
            if prov != "antigravity" {
                assert!(
                    !cat.lembrete_proprio_suportado(prov),
                    "{prov} não tem a marca do lembrete próprio"
                );
            }
        }
        for prov in ["claude", "opencode", "codex", "gemini", "grok", "deepseek"] {
            assert!(cat.entrada(prov).is_some(), "{prov} na tabela");
            assert!(!cat.lembrete_proprio_suportado(prov), "{prov}");
        }
        for prov in ["codex", "gemini", "grok", "deepseek"] {
            assert!(
                !cat.rotinas_suportadas(prov),
                "C12-04.3: rotina agendada segue fora de {prov}"
            );
        }
        assert!(cat.rotinas_suportadas("claude"), "claude segue com rotinas");
        assert!(
            !cat.lembrete_proprio_suportado("nao-existe"),
            "provedor ausente falha fechado"
        );
    }

    #[test]
    fn catalogo_expoe_versoes_e_pacotes_para_radar_de_atualizacoes() {
        let cat = CatalogoAgentes::global();
        let cl = cat.entrada("claude").expect("claude");
        assert_eq!(
            cl.pacote_npm(),
            Some("@agentclientprotocol/claude-agent-acp")
        );
        assert!(cl.versao_referencia_adaptador().is_some());
        assert!(cl.versao_referencia_revisor().is_some());
        assert!(!cl.versao_maxima_exclusiva.is_empty());

        let oc = cat.entrada("opencode").expect("opencode");
        assert_eq!(oc.versao_referencia_adaptador(), Some("2.5.1"));
        assert_eq!(oc.versao_maxima_exclusiva, "2.6.0");

        let cx = cat.entrada("codex").expect("codex");
        assert_eq!(cx.pacote_npm(), Some("@zed-industries/codex-acp"));
        assert_eq!(cx.versao_referencia_adaptador(), Some("0.16.0"));
    }
}
