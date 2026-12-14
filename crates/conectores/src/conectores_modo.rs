//! Modo do conector: código (padrão) ou direto (migração 086, `conector_modos`).
//!
//! No modo código o conector só aparece no índice de `orq_conectores` e é usado pelo script. No
//! modo direto, até [`MAX_FERRAMENTAS_DIRETAS`] ferramentas escolhidas por quem administra entram
//! no `tools/list` da conversa como `c_<slug>_<ferramenta>`. Três níveis, o mais específico
//! ganha: conversa > área > conector. A chamada direta passa pelo mesmo `usar_pelo_chat` (nível,
//! aprovação, teto de uso e cerca do resultado).

use super::*;

/// Teto de ferramentas de um conector no modo direto (também no banco).
pub const MAX_FERRAMENTAS_DIRETAS: usize = 8;
/// Prefixo do nome das ferramentas diretas no `tools/list`.
pub const PREFIXO_FERRAMENTA_DIRETA: &str = "c_";
/// Tamanho máximo do nome de ferramenta MCP.
pub const MAX_NOME_FERRAMENTA_DIRETA: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModoConector {
    Codigo,
    Direto,
}

impl ModoConector {
    pub fn como_texto(self) -> &'static str {
        match self {
            Self::Codigo => "codigo",
            Self::Direto => "direto",
        }
    }

    pub fn do_texto(t: &str) -> Option<Self> {
        match t.trim().to_lowercase().as_str() {
            "codigo" | "código" => Some(Self::Codigo),
            "direto" => Some(Self::Direto),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NivelModo {
    Conector,
    Area,
    Conversa,
}

impl NivelModo {
    pub fn como_texto(self) -> &'static str {
        match self {
            Self::Conector => "conector",
            Self::Area => "area",
            Self::Conversa => "conversa",
        }
    }

    pub fn do_texto(t: &str) -> Option<Self> {
        match t.trim().to_lowercase().as_str() {
            "conector" => Some(Self::Conector),
            "area" | "área" => Some(Self::Area),
            "conversa" => Some(Self::Conversa),
            _ => None,
        }
    }
}

/// Uma linha de `conector_modos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegraModo {
    pub nivel: NivelModo,
    /// Vazio no nível conector; a área ou o número da conversa nos outros.
    pub alvo: String,
    pub modo: ModoConector,
    pub ferramentas: Vec<String>,
}

/// A regra que vale para a conversa (conversa > área > conector); `None` = modo código.
pub fn resolver_modo<'a>(
    regras: &'a [RegraModo],
    area: &str,
    conversa_id: i64,
) -> Option<&'a RegraModo> {
    let conv = conversa_id.to_string();
    let casa = |r: &&RegraModo| match r.nivel {
        NivelModo::Conversa => r.alvo == conv,
        NivelModo::Area => !area.is_empty() && r.alvo == area,
        NivelModo::Conector => r.alvo.is_empty(),
    };
    regras.iter().filter(casa).max_by_key(|r| r.nivel)
}

/// `c_<slug>_<ferramenta>` só com `[A-Za-z0-9_-]`, até 64 caracteres.
pub fn nome_ferramenta_direta(slug: &str, ferramenta: &str) -> String {
    let limpo: String = format!("{PREFIXO_FERRAMENTA_DIRETA}{slug}_{ferramenta}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    limpo.chars().take(MAX_NOME_FERRAMENTA_DIRETA).collect()
}

/// Ferramenta de conector anunciada no `tools/list` da conversa.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FerramentaDireta {
    pub nome: String,
    pub conector: String,
    pub ferramenta: String,
    pub descricao: String,
    pub esquema: Value,
    pub leitura: bool,
}

/// Pedido de mudança de modo (tela de quem administra).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaModoConector {
    pub nivel: String,
    #[serde(default)]
    pub alvo: Option<String>,
    /// `codigo`, `direto` ou `null` para tirar a regra deste nível.
    #[serde(default)]
    pub modo: Option<String>,
    #[serde(default)]
    pub ferramentas: Vec<String>,
}

fn regra_da_linha(nivel: &str, alvo: String, modo: &str, f: &str) -> Option<RegraModo> {
    Some(RegraModo {
        nivel: NivelModo::do_texto(nivel)?,
        alvo,
        modo: ModoConector::do_texto(modo)?,
        ferramentas: serde_json::from_str(f).unwrap_or_default(),
    })
}

impl ServicoConectores {
    /// Regras de modo de um conector, do nível mais geral ao mais específico.
    pub async fn modos_do_conector(&self, conector_id: i64) -> Result<Vec<RegraModo>, Recusa> {
        let linhas: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT nivel, alvo, modo, ferramentas_json FROM conector_modos \
             WHERE conector_id = ?1 ORDER BY nivel, alvo",
        )
        .bind(conector_id)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let mut v: Vec<RegraModo> = linhas
            .into_iter()
            .filter_map(|(n, a, m, f)| regra_da_linha(&n, a, &m, &f))
            .collect();
        v.sort_by(|a, b| a.nivel.cmp(&b.nivel).then_with(|| a.alvo.cmp(&b.alvo)));
        Ok(v)
    }

    /// Regras de todos os conectores (para a tela), por conector.
    pub async fn todos_os_modos(&self) -> Result<BTreeMap<i64, Vec<RegraModo>>, Recusa> {
        let linhas: Vec<(i64, String, String, String, String)> = sqlx::query_as(
            "SELECT conector_id, nivel, alvo, modo, ferramentas_json FROM conector_modos \
             ORDER BY conector_id, nivel, alvo",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let mut mapa: BTreeMap<i64, Vec<RegraModo>> = BTreeMap::new();
        for (id, n, a, m, f) in linhas {
            if let Some(r) = regra_da_linha(&n, a, &m, &f) {
                mapa.entry(id).or_default().push(r);
            }
        }
        for v in mapa.values_mut() {
            v.sort_by(|a, b| a.nivel.cmp(&b.nivel).then_with(|| a.alvo.cmp(&b.alvo)));
        }
        Ok(mapa)
    }

    /// Grava (ou tira, com `modo: null`) a regra de um nível. Quem administra é conferido na
    /// rota. `direto` pede de 1 a 8 ferramentas que o conector tem; a nona é recusada.
    pub async fn definir_modo(
        &self,
        p: &PessoaConector,
        conector_id: i64,
        entrada: &EntradaModoConector,
        agora_ms: i64,
    ) -> Result<Vec<RegraModo>, Recusa> {
        let c = self.um_conector(conector_id).await?;
        let nivel = NivelModo::do_texto(&entrada.nivel).ok_or_else(|| {
            Recusa::entrada_invalida("nivel: \"conector\", \"area\" ou \"conversa\".")
        })?;
        let alvo = entrada
            .alvo
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        match nivel {
            NivelModo::Conector if !alvo.is_empty() => {
                return Err(Recusa::entrada_invalida("No nível conector não há alvo."));
            }
            NivelModo::Area
                if alvo.is_empty()
                    || alvo.chars().count() > 64
                    || alvo.chars().any(char::is_control) =>
            {
                return Err(Recusa::entrada_invalida(
                    "alvo: a área (até 64 caracteres).",
                ));
            }
            NivelModo::Conversa if !alvo.parse::<i64>().is_ok_and(|n| n > 0) => {
                return Err(Recusa::entrada_invalida("alvo: o número da conversa."));
            }
            _ => {}
        }
        let Some(modo_txt) = entrada.modo.as_deref() else {
            sqlx::query(
                "DELETE FROM conector_modos WHERE conector_id = ?1 AND nivel = ?2 AND alvo = ?3",
            )
            .bind(c.id)
            .bind(nivel.como_texto())
            .bind(&alvo)
            .execute(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            return self.modos_do_conector(c.id).await;
        };
        let modo = ModoConector::do_texto(modo_txt)
            .ok_or_else(|| Recusa::entrada_invalida("modo: \"codigo\" ou \"direto\"."))?;
        let mut ferramentas: Vec<String> = Vec::new();
        for f in &entrada.ferramentas {
            let f = f.trim();
            if !f.is_empty() && !ferramentas.iter().any(|x| x == f) {
                ferramentas.push(f.to_owned());
            }
        }
        match modo {
            ModoConector::Codigo if !ferramentas.is_empty() => {
                return Err(Recusa::entrada_invalida(
                    "No modo código não se escolhem ferramentas.",
                ));
            }
            ModoConector::Direto if ferramentas.is_empty() => {
                return Err(Recusa::entrada_invalida(
                    "No modo direto, escolha de 1 a 8 ferramentas.",
                ));
            }
            ModoConector::Direto if ferramentas.len() > MAX_FERRAMENTAS_DIRETAS => {
                return Err(Recusa::nova(
                    422,
                    format!(
                        "O modo direto tem teto de {MAX_FERRAMENTAS_DIRETAS} ferramentas por conector ({} pedidas). Para mais, use o modo código.",
                        ferramentas.len()
                    ),
                ));
            }
            _ => {}
        }
        let tem: Vec<String> = ferramentas_de(&c.ferramentas)
            .into_iter()
            .map(|f| f.nome)
            .collect();
        if let Some(falta) = ferramentas.iter().find(|f| !tem.contains(f)) {
            return Err(Recusa::entrada_invalida(format!(
                "O conector {} não tem a ferramenta \"{}\" (teste o conector para atualizar a lista).",
                c.slug,
                cortar_chars(falta, 80, true)
            )));
        }
        let ferramentas_json =
            serde_json::to_string(&ferramentas).map_err(|e| Recusa::erro_interno(e.to_string()))?;
        sqlx::query(
            "INSERT INTO conector_modos (conector_id, nivel, alvo, modo, ferramentas_json, \
                                         definido_por, definido_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (conector_id, nivel, alvo) DO UPDATE SET \
                modo = excluded.modo, ferramentas_json = excluded.ferramentas_json, \
                definido_por = excluded.definido_por, definido_em = excluded.definido_em",
        )
        .bind(c.id)
        .bind(nivel.como_texto())
        .bind(&alvo)
        .bind(modo.como_texto())
        .bind(&ferramentas_json)
        .bind(p.email.trim().to_ascii_lowercase())
        .bind(agora_ms)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        self.modos_do_conector(c.id).await
    }

    /// Ferramentas diretas desta conversa: de cada conector liberado e ligado cuja regra
    /// vencedora é `direto`, as escolhidas que o vínculo permite (no máximo 8 por conector).
    pub async fn ferramentas_diretas(
        &self,
        conv: &ConversaConector,
    ) -> Result<Vec<FerramentaDireta>, Recusa> {
        let meus = self
            .carregar_conectores_do_funcionario(conv.funcionario_id.unwrap_or(0))
            .await?;
        if meus.is_empty() {
            return Ok(Vec::new());
        }
        let area = self.area_da_conversa(conv.id).await?;
        let mut out: Vec<FerramentaDireta> = Vec::new();
        for (c, v, nivel) in &meus {
            if c.estado != "ok" {
                continue;
            }
            let regras = self.modos_do_conector(c.id).await?;
            let Some(regra) = resolver_modo(&regras, &area, conv.id) else {
                continue;
            };
            if regra.modo != ModoConector::Direto {
                continue;
            }
            let perm = permitidas_de(&v.permitidas);
            let todas = ferramentas_de(&c.ferramentas);
            for nome in regra.ferramentas.iter().take(MAX_FERRAMENTAS_DIRETAS) {
                let Some(f) = todas.iter().find(|f| &f.nome == nome) else {
                    continue;
                };
                // Fora da lista do vínculo, ou que muda coisa num vínculo só de leitura: a
                // chamada seria sempre recusada, então não se anuncia.
                if !ferramenta_permitida(&perm, &f.nome)
                    || (!f.eh_leitura() && *nivel == NivelConector::Leitura)
                {
                    continue;
                }
                let nome_mcp = nome_ferramenta_direta(&c.slug, &f.nome);
                if out.iter().any(|x| x.nome == nome_mcp) {
                    continue;
                }
                let esquema = if f.esquema.is_object() {
                    f.esquema.clone()
                } else {
                    json!({ "type": "object" })
                };
                out.push(FerramentaDireta {
                    nome: nome_mcp,
                    conector: c.slug.clone(),
                    ferramenta: f.nome.clone(),
                    descricao: format!(
                        "[{}] {}",
                        c.slug,
                        cortar_chars(
                            &f.descricao.split_whitespace().collect::<Vec<_>>().join(" "),
                            300,
                            true
                        )
                    ),
                    esquema,
                    leitura: f.eh_leitura(),
                });
            }
        }
        Ok(out)
    }

    /// Chama uma ferramenta direta pelo nome do `tools/list`. Só vale o que a conversa anuncia
    /// agora; o resto segue o `usar_pelo_chat`.
    pub async fn usar_direta(
        &self,
        p: &PessoaConector,
        conv: &ConversaConector,
        nome: &str,
        argumentos: Map<String, Value>,
        agora_ms: i64,
    ) -> Result<String, Recusa> {
        if conv.email != p.email {
            return Err(Recusa::proibido("Esta conversa pertence a outra pessoa."));
        }
        let diretas = self.ferramentas_diretas(conv).await?;
        let Some(f) = diretas.into_iter().find(|f| f.nome == nome) else {
            return Err(Recusa::nao_encontrado(format!(
                "A ferramenta \"{}\" não está no modo direto desta conversa. Use orq_codigo (conectores.<slug>.<ferramenta>()).",
                cortar_chars(nome, 64, true)
            )));
        };
        self.usar_pelo_chat(
            p,
            conv,
            &EntradaUsarConector {
                conector: Some(f.conector),
                ferramenta: Some(f.ferramenta),
                argumentos: Some(argumentos),
                pedido: None,
            },
            agora_ms,
        )
        .await
    }
}

#[cfg(test)]
mod testes_modo {
    use super::*;

    fn r(nivel: NivelModo, alvo: &str, modo: ModoConector) -> RegraModo {
        RegraModo {
            nivel,
            alvo: alvo.to_owned(),
            modo,
            ferramentas: if modo == ModoConector::Direto {
                vec!["f".to_owned()]
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn sem_regra_e_modo_codigo() {
        assert!(resolver_modo(&[], "trabalho", 7).is_none());
    }

    #[test]
    fn conversa_ganha_de_area_que_ganha_de_conector() {
        let regras = vec![
            r(NivelModo::Conector, "", ModoConector::Direto),
            r(NivelModo::Area, "trabalho", ModoConector::Codigo),
            r(NivelModo::Conversa, "7", ModoConector::Direto),
        ];
        let modo = |area: &str, conv: i64| resolver_modo(&regras, area, conv).map(|x| x.modo);
        assert_eq!(modo("trabalho", 7), Some(ModoConector::Direto));
        assert_eq!(modo("trabalho", 8), Some(ModoConector::Codigo));
        assert_eq!(modo("casa", 8), Some(ModoConector::Direto));
        assert_eq!(modo("", 8), Some(ModoConector::Direto));
    }

    #[test]
    fn codigo_na_conversa_desliga_direto_da_area() {
        let regras = vec![
            r(NivelModo::Area, "trabalho", ModoConector::Direto),
            r(NivelModo::Conversa, "7", ModoConector::Codigo),
        ];
        assert_eq!(
            resolver_modo(&regras, "trabalho", 7).map(|x| x.modo),
            Some(ModoConector::Codigo)
        );
        assert_eq!(
            resolver_modo(&regras, "trabalho", 9).map(|x| x.modo),
            Some(ModoConector::Direto)
        );
        assert!(resolver_modo(&regras, "outra", 9).is_none());
    }

    #[test]
    fn nome_direto_limpo_e_curto() {
        assert_eq!(nome_ferramenta_direta("docs", "buscar"), "c_docs_buscar");
        assert_eq!(nome_ferramenta_direta("docs", "a.b c"), "c_docs_a_b_c");
        let longo = nome_ferramenta_direta("docs", &"x".repeat(200));
        assert_eq!(longo.chars().count(), MAX_NOME_FERRAMENTA_DIRETA);
    }
}
