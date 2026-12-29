//! Distribuição de trabalho entre nós, fatia D5 (`docs/distribuicao-entre-nos.md` 3.3, 3.5 e
//! 5.6): liga a decisão pura de [`crate::distribuicao`] à abertura de sessão.
//!
//! Quem usa: o despachante da equipe (`nucleo_despachante::abrir` e o subchat sem mãe do
//! servidor) e a rota `POST /api/v1/sessoes` sem `no`. Tudo só com `[distribuicao] ligada = true`
//! e o núcleo ligado; desligada, nenhum caminho muda.
//!
//! Regras desta fatia:
//! - **Fatos** de cada nó que a pessoa pode usar ([`juntar`]): acesso e estado, vínculo com a
//!   área (`nos_areas`), raiz da área no nó dentro de `politica.pastas_permitidas`, agente
//!   instalado e permitido com provedor ligado, conta com perfil pronto **naquele** nó (só
//!   leitura: a decisão nunca cria perfil), teto da área no nó, nó de casa, conexão e carga
//!   (com o histórico de cada nó guardado no `Srv`).
//! - **Auditoria antes do envio**: cada nó tentado leva uma linha em `distribuicao_decisoes`
//!   (migração 069) gravada antes de o comando sair. Sem linha gravada não há redistribuição: a
//!   abertura cai no caminho de hoje (despachante) ou só segue se a escolha foi por afinidade.
//!   A sessão mora em outro banco (`SESSOES`), por isso a linha não fica na mesma transação da
//!   sessão: `ref` é a chave lógica da abertura, não o id da sessão.
//! - **Sem dobra**: a mesma abertura lógica (mesma `ref`) que já tem nó escolhido volta para
//!   esse nó, sem nova decisão. Assim uma abertura que ficou incerta (202, prazo) nunca nasce
//!   em dois nós.
//! - **Retentativa** só com recusa certa, antes de a sessão nascer ([`recusa_certa`]), só no
//!   modo automático, no máximo `max_nos_por_abertura` nós. 5xx, prazo e queda depois do envio
//!   não passam ao próximo nó.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::autenticacao::Ator;
use crate::banco::{NOS, SESSOES};
use crate::canal::No;
use crate::distribuicao::{
    self, Afinidade, Candidato, Decisao, EstadoCarga, Limiares, Modo, MotivoSaturado, Pedido,
    Resultado, Retrato, VinculoArea, motivo,
};
use crate::{Srv, travar, util};

/// Versão da regra gravada em cada decisão (`distribuicao_decisoes.versao_regra`).
pub const VERSAO_REGRA: i64 = 1;

/// `[distribuicao]` no `servico.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigDistribuicao {
    /// Desligada até a D5 juntar e ser ligada de propósito: desligada, nada muda.
    pub ligada: bool,
    /// Nós tentados por abertura, contando o primeiro (3.5).
    pub max_nos_por_abertura: u8,
    /// Graça depois da queda do nó antes da espera (3.5; usada a partir da D8).
    pub graca_queda_min: u32,
    /// Sessões que a pessoa pode ter em nós de que não é dona (3.6).
    pub teto_redistribuicao_por_pessoa: u32,
    /// Redistribuir proativamente novas conversas (sem `no_referencia`) quando o nó de `Casa`
    /// já está `Ocupado` e há outro nó elegível `Livre`.
    pub balancear_ocupado: bool,
    /// Limiares da carga (3.2).
    pub limiares: Limiares,
}

impl Default for ConfigDistribuicao {
    fn default() -> Self {
        Self {
            ligada: false,
            max_nos_por_abertura: 3,
            graca_queda_min: 10,
            teto_redistribuicao_por_pessoa: 4,
            balancear_ocupado: true,
            limiares: Limiares::default(),
        }
    }
}

impl ConfigDistribuicao {
    pub fn conferir(&self) -> Result<(), String> {
        if !(1..=8).contains(&self.max_nos_por_abertura) {
            return Err("max_nos_por_abertura deve ficar entre 1 e 8".into());
        }
        if !(1..=1440).contains(&self.graca_queda_min) {
            return Err("graca_queda_min deve ficar entre 1 e 1440".into());
        }
        if self.teto_redistribuicao_por_pessoa > 1000 {
            return Err("teto_redistribuicao_por_pessoa deve ficar entre 0 e 1000".into());
        }
        let l = &self.limiares;
        let fracao = |x: f64| x.is_finite() && (0.0..=1.0).contains(&x);
        if l.frescor_ms < 1_000
            || !fracao(l.livre_min_fracao)
            || !fracao(l.ocupado_fracao_sessoes)
            || !fracao(l.ocupado_mem_fracao)
            || !(l.psi_mem_max.is_finite() && l.psi_mem_max >= 0.0)
            || !(l.carga_por_cpu_max.is_finite() && l.carga_por_cpu_max > 0.0)
            || !(l.ocupado_cpu_pct.is_finite() && (0.0..=100.0).contains(&l.ocupado_cpu_pct))
            || l.batidas_cpu == 0
            || l.batidas_saida == 0
        {
            return Err("limiares fora da faixa".into());
        }
        Ok(())
    }
}

/// Recusa do nó (ou da abertura no servidor) que garante que a sessão **não** nasceu e que
/// outro nó pode aceitar (3.5). Fecha falhando: código desconhecido não passa adiante.
/// `no_desconectado` fica de fora de propósito: o mesmo código sai quando o nó cai depois do
/// envio (incerto), e o nó desconectado antes já sai pelo filtro `conexao` da decisão.
pub fn recusa_certa(codigo: &str) -> bool {
    codigo.starts_with("politica.")
        || matches!(
            codigo,
            "no.eventos_retidos"
                | "no.armazenamento_cheio"
                | "sessao.abertura_em_andamento"
                | "sessao.pasta_inexistente"
                | "provedor.desligado_no_no"
                | "perfil.sem_login"
                | "perfil.nao_encontrado"
                | "perfil.tipo_nao_aceito"
                | "perfil.em_manutencao"
                | "perfil.credencial_indisponivel"
                | "conta.nenhuma_elegivel"
                | "agente.nao_instalado"
                | "agente.falhou_ao_iniciar"
                | "agente.versao_desconhecida"
                | "agente.protocolo_incompativel"
                | "agente.proibido"
                | "agente.recurso_nao_suportado"
                | "agente.modo_indisponivel"
        )
}

/// O que a abertura pede, para juntar os fatos de cada nó.
pub struct Abertura<'a> {
    /// Área já resolvida do trabalho.
    pub area: &'a str,
    /// Agente pedido (vazio = o padrão do nó).
    pub agente: &'a str,
    pub modelo: Option<&'a str>,
    /// Conta ou perfil escolhidos pela pessoa (só pela rota, nunca pelo serviço).
    pub conta_id: Option<&'a str>,
    pub perfil: Option<&'a str>,
    /// Pasta pedida, como chegou (achado 7): conferida em cada nó pelo
    /// caminho que ela teria lá (traduzida pela raiz da área no nó, ou como está).
    pub pasta: Option<&'a str>,
    /// Nó da sessão de referência (mãe, delegação, bastão).
    pub no_referencia: Option<&'a str>,
    /// `abertura` ou `subchat` (a retentativa grava `retentativa`).
    pub tipo: &'static str,
    /// Chave lógica da abertura (sem caminho, até 128).
    pub chave: &'a str,
    /// Quando `true` (rotinas da VPS sem destino PC explícito), mantém a abertura na `Casa`
    /// configurada da área (`Modo::Fixo`), esperando a vez nela em vez de redirecionar para um
    /// nó secundário cujo disco pode não ter os arquivos/segredos locais da VPS.
    pub fixar_casa: bool,
    /// Quando `true` (conversa aberta por outra conversa: consulta, sub chat, repasse, bastão),
    /// torna obrigatória a afinidade de referência (`Modo::Fixo` em `no_referencia`), esperando a
    /// vez na máquina da conversa que abriu em vez de redistribuir para outro nó onde o material
    /// local (ramos, worktrees, arquivos) não existe.
    pub fixar_referencia: bool,
}

/// Por que não há nó.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemNo {
    /// A decisão recusou (`motivo::*`).
    Recusado(&'static str),
    /// A auditoria não gravou e a escolha não era por afinidade: use o caminho de hoje.
    Legado,
    /// A mesma abertura lógica já foi decidida para **outra área** (achado 4):
    /// nunca reaproveita o nó; a rota responde `409 contrato.conflito_idempotencia`.
    Conflito,
    /// Não deu para ler a decisão anterior (achado 5): fecha falhando, sem
    /// abrir em nó nenhum (nem pelo caminho de hoje), para não dobrar uma abertura incerta.
    Falha,
}

/// Uma abertura distribuída em curso: dá o próximo nó a tentar e diz se a falha deixa seguir.
pub struct Distribuidor<'a> {
    srv: &'a Arc<Srv>,
    a: &'a Ator,
    ab: Abertura<'a>,
    tentados: Vec<String>,
    /// O nó veio de uma decisão anterior da mesma abertura lógica: nunca troca.
    preso: bool,
    modo_auto: bool,
    fatos: Option<(Pedido, Vec<Candidato>)>,
}

impl<'a> Distribuidor<'a> {
    /// `None`: distribuição desligada ou núcleo desligado (o chamador segue como hoje).
    pub fn novo(srv: &'a Arc<Srv>, a: &'a Ator, ab: Abertura<'a>) -> Option<Self> {
        if !srv.cfg.distribuicao.ligada || srv.nucleo().is_none() {
            return None;
        }
        Some(Self {
            srv,
            a,
            ab,
            tentados: Vec::new(),
            preso: false,
            modo_auto: true,
            fatos: None,
        })
    }

    /// Mensagem da recusa com contexto dos candidatos já juntados (quando disponível).
    pub fn mensagem_recusa_detalhada(&self, motivo_recusa: &str) -> String {
        match self.fatos.as_ref() {
            Some((pedido, candidatos)) => mensagem_recusa_para_alvo(
                motivo_recusa,
                no_fixado_do_modo(&pedido.modo),
                candidatos,
                self.ab.agente,
                self.ab.modelo,
            ),
            None => mensagem_recusa(motivo_recusa),
        }
    }

    /// Verdadeiro quando a recusa desta decisão aconteceu exclusivamente por falta de conta
    /// elegível (no modo automático ou no nó fixado), sem mascarar falhas de conexão, acesso,
    /// área, pasta, agente ou teto da área cheio.
    pub fn recusa_foi_so_por_conta(&self, motivo_recusa: &str) -> bool {
        match self.fatos.as_ref() {
            Some((pedido, candidatos)) => {
                recusa_foi_so_por_conta(motivo_recusa, no_fixado_do_modo(&pedido.modo), candidatos)
            }
            None => false,
        }
    }

    /// Nós já tentados nesta abertura, em ordem.
    pub fn tentados(&self) -> &[String] {
        &self.tentados
    }

    /// A falha com este código deixa tentar outro nó?
    pub fn pode_seguir(&self, codigo: Option<&str>) -> bool {
        !self.preso
            && self.modo_auto
            && codigo.is_some_and(recusa_certa)
            && self.tentados.len() < usize::from(self.srv.cfg.distribuicao.max_nos_por_abertura)
    }

    /// Decisão anterior da mesma abertura lógica (mesma `ref`): o nó dela, que prende esta
    /// abertura (sem dobra). Erro de leitura fecha falhando (achado 5); área diferente é
    /// conflito e nunca reaproveita o nó (achado 4).
    async fn anterior(&mut self) -> Result<Option<String>, SemNo> {
        let linha: Option<(String, String)> = sqlx::query_as(
            "SELECT no_escolhido, area_id FROM distribuicao_decisoes \
              WHERE ref = ?1 AND pessoa = ?2 AND tipo IN (?3, 'retentativa') \
                AND no_escolhido IS NOT NULL \
              ORDER BY id DESC LIMIT 1",
        )
        .bind(self.ab.chave)
        .bind(&self.a.pessoa)
        .bind(self.ab.tipo)
        .fetch_optional(self.srv.banco.pool_nucleo())
        .await
        .map_err(|_| SemNo::Falha)?;
        let Some((no, area)) = linha else {
            return Ok(None);
        };
        if area != self.ab.area {
            return Err(SemNo::Conflito);
        }
        self.preso = true;
        self.tentados.push(no.clone());
        Ok(Some(no))
    }

    /// O próximo nó. `Ok(None)`: acabou (nenhum nó novo); o chamador devolve a última falha.
    pub async fn proximo(&mut self) -> Result<Option<String>, SemNo> {
        if !self.tentados.is_empty()
            && self.tentados.len() >= usize::from(self.srv.cfg.distribuicao.max_nos_por_abertura)
        {
            return Ok(None);
        }
        let srv: &'a Arc<Srv> = self.srv;
        // Achado 5: a primeira tentativa (ler a anterior, juntar, decidir e gravar) corre sob
        // a trava da abertura lógica. Duas tentativas da mesma `ref` nunca decidem juntas: a
        // segunda espera e encontra a linha da primeira (mesmo nó).
        let _trava = if self.tentados.is_empty() {
            let t = srv
                .trava_de_decisao(&self.a.pessoa, self.ab.chave)
                .lock()
                .await;
            if let Some(no) = self.anterior().await? {
                return Ok(Some(no));
            }
            Some(t)
        } else if self.preso {
            return Ok(None);
        } else {
            None
        };
        if self.fatos.is_none() {
            let f = juntar(self.srv, self.a, &self.ab)
                .await
                .map_err(|_| SemNo::Legado)?;
            self.modo_auto = f.0.modo == Modo::Automatico;
            self.fatos = Some(f);
        }
        let Some((pedido, candidatos)) = self.fatos.as_mut() else {
            return Err(SemNo::Legado);
        };
        // Nó que recusou com certeza conta como saturado: sai das alternativas e, se ainda
        // for o de afinidade, vira fila nele (e aí acabou, porque já foi tentado).
        for c in candidatos.iter_mut() {
            if self.tentados.contains(&c.no) {
                c.carga = EstadoCarga::Saturado(MotivoSaturado::DoNo);
            }
        }
        let decisao = distribuicao::decidir(pedido, candidatos);
        let tipo = if self.tentados.is_empty() {
            self.ab.tipo
        } else {
            "retentativa"
        };
        let no = match &decisao.resultado {
            Resultado::Recusado { motivo } => {
                let _ = gravar(self.srv, self.a, &self.ab, tipo, pedido, &decisao).await;
                // Na retentativa, quem responde é a recusa do último nó tentado.
                return if self.tentados.is_empty() {
                    Err(SemNo::Recusado(motivo))
                } else {
                    Ok(None)
                };
            }
            r => r.no().unwrap_or_default().to_owned(),
        };
        if self.tentados.contains(&no) {
            return Ok(None);
        }
        if gravar(self.srv, self.a, &self.ab, tipo, pedido, &decisao)
            .await
            .is_err()
        {
            // 4.4: sem auditoria não há redistribuição; afinidade é o caminho de hoje. Vale o
            // motivo da decisão (achado 8), nunca a afinidade do candidato: um nó de casa
            // escolhido por redistribuição continua sendo redistribuição.
            let por_afinidade = escolha_por_afinidade(&decisao.resultado);
            if !self.tentados.is_empty() {
                return Ok(None);
            }
            if !por_afinidade {
                return Err(SemNo::Legado);
            }
            self.preso = true;
        }
        self.tentados.push(no.clone());
        Ok(Some(no))
    }
}

/// A escolha seguiu a afinidade ou o nó fixado (o caminho de hoje), pelo **motivo** da decisão
/// (achado 8). Redistribuição e escolha automática nunca contam, mesmo quando o
/// nó escolhido também é a casa da pessoa.
fn escolha_por_afinidade(r: &Resultado) -> bool {
    match r {
        Resultado::Escolhido { motivo: m, .. } | Resultado::Fila { motivo: m, .. } => matches!(
            *m,
            motivo::AFINIDADE
                | motivo::AFINIDADE_SATURADA
                | motivo::FIXADO
                | motivo::FIXADO_SATURADO
                | motivo::FIXADO_INDISPONIVEL
        ),
        Resultado::Recusado { .. } => false,
    }
}

/// Grava a decisão (só inserção; o gatilho da 069 leva à auditoria central).
async fn gravar(
    srv: &Srv,
    a: &Ator,
    ab: &Abertura<'_>,
    tipo: &str,
    pedido: &Pedido,
    d: &Decisao,
) -> Result<(), String> {
    let preferido = match &pedido.modo {
        Modo::Fixo(n) | Modo::SoEste(n) => Some(n.clone()),
        Modo::Automatico => d
            .candidatos
            .iter()
            .filter(|c| c.afinidade != Afinidade::Nenhuma && c.excluido_por.is_none())
            .min_by(|x, y| x.afinidade.cmp(&y.afinidade).then_with(|| x.no.cmp(&y.no)))
            .or_else(|| {
                d.candidatos
                    .iter()
                    .filter(|c| c.afinidade != Afinidade::Nenhuma)
                    .min_by(|x, y| x.afinidade.cmp(&y.afinidade).then_with(|| x.no.cmp(&y.no)))
            })
            .map(|c| c.no.clone()),
    };
    let (motivo, no_escolhido) = match &d.resultado {
        Resultado::Escolhido { no, motivo } | Resultado::Fila { no, motivo } => {
            (*motivo, Some(no.clone()))
        }
        Resultado::Recusado { motivo } => (*motivo, None),
    };
    let candidatos = json!(candidatos_json(d)).to_string();
    sqlx::query(
        "INSERT INTO distribuicao_decisoes \
         (criado_em, pessoa, area_id, tipo, ref, modo, no_preferido, no_escolhido, resultado, \
          motivo, candidatos_json, versao_regra) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )
    .bind(crate::nucleo::agora_ms())
    .bind(&a.pessoa)
    .bind(ab.area)
    .bind(tipo)
    .bind(ab.chave)
    .bind(pedido.modo.codigo())
    .bind(preferido)
    .bind(no_escolhido)
    .bind(d.resultado.codigo())
    .bind(motivo)
    .bind(candidatos)
    .bind(VERSAO_REGRA)
    .execute(srv.banco.pool_nucleo())
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// Teto de `candidatos_json` na 069 (`CHECK (length(candidatos_json) <= 8192)`).
const TETO_CANDIDATOS_JSON: usize = 8192;

/// Até 32 candidatos, sem caminho: `{no, elegivel, afinidade, excluido_por, estado_carga, folga}`.
/// Para antes de passar do teto da 069 (achado 10): com 32 nós de `no` longo o
/// JSON passaria de 8192 bytes e a linha não gravaria.
fn candidatos_json(d: &Decisao) -> Vec<Value> {
    let mut out = Vec::new();
    // `[` e `]`, mais uma vírgula entre itens.
    let mut tamanho = 2usize;
    for c in d.candidatos.iter().take(32) {
        let item = json!({
            "no": c.no,
            "elegivel": c.excluido_por.is_none(),
            "afinidade": c.afinidade.codigo(),
            "excluido_por": c.excluido_por.map(|e| e.codigo()),
            "estado_carga": c.carga.codigo(),
            "folga": c.carga.folga(),
        });
        let n = item.to_string().len() + usize::from(!out.is_empty());
        if tamanho + n > TETO_CANDIDATOS_JSON {
            break;
        }
        tamanho += n;
        out.push(item);
    }
    out
}

/// `caminho` cai dentro de `raiz` (mesmo caminho ou abaixo dele, por componente), no mesmo
/// estilo (Windows ou Unix) e sem `..`.
fn dentro(caminho: &str, raiz: &str) -> bool {
    if caminho.split(['/', '\\']).any(|s| s == "..") {
        return false;
    }
    let win_r = crate::api::pasta_windows(raiz);
    let win_c = crate::api::pasta_windows(caminho);
    if win_r != win_c {
        return false;
    }
    if win_r {
        let r = raiz.replace('/', "\\");
        let r = r.trim_end_matches('\\');
        if r.is_empty() {
            return false;
        }
        let c = caminho.replace('/', "\\");
        if c.len() == r.len() {
            return c.eq_ignore_ascii_case(r);
        }
        return c
            .get(..r.len())
            .is_some_and(|pref| pref.eq_ignore_ascii_case(r))
            && c.get(r.len()..)
                .is_some_and(|resto| resto.starts_with('\\'));
    }
    let r = raiz.trim_end_matches('/');
    if r.is_empty() {
        return raiz.starts_with('/') && caminho.starts_with('/');
    }
    caminho == r
        || caminho
            .strip_prefix(r)
            .is_some_and(|resto| resto.starts_with('/'))
}

/// Lista de texto de um campo do retrato (`None` = o nó não disse).
fn lista_texto(v: &Value) -> Option<Vec<String>> {
    v.as_array().map(|l| {
        l.iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect()
    })
}

/// A política do retrato diz que é inválida (`valida: false`): o motor recusa toda abertura.
fn politica_invalida(estado: &Value) -> bool {
    estado["politica"].is_object() && estado["politica"]["valida"] == false
}

/// O agente cabe no nó pelo retrato: instalado (quando o nó lista) e permitido (quando a
/// política lista). Sem a informação (campo ausente no retrato reduzido), passa: a recusa do nó
/// é de política e conta como certa. Lista presente vale como no motor (achado
/// 12): comparação exata e lista vazia não permite nada; política inválida não permite nada.
fn agente_no_retrato(estado: &Value, agente: &str) -> bool {
    if let Some(l) = estado["agentes"].as_array()
        && !l
            .iter()
            .any(|x| x["agente"].as_str() == Some(agente) && x["instalado"] != false)
    {
        return false;
    }
    if politica_invalida(estado) {
        return false;
    }
    match lista_texto(&estado["politica"]["agentes_permitidos"]) {
        Some(l) => l.iter().any(|x| x == agente),
        None => true,
    }
}

/// A pasta que a sessão teria no nó cai nas pastas permitidas da política (quando ela lista;
/// lista vazia não permite nada; política inválida não permite nada, achado 12).
fn pasta_no_retrato(estado: &Value, pasta_no: &str) -> bool {
    if politica_invalida(estado) {
        return false;
    }
    match lista_texto(&estado["politica"]["pastas_permitidas"]) {
        Some(l) => l.iter().any(|p| dentro(pasta_no, p)),
        None => true,
    }
}

/// Conta escolhida pela pessoa pronta neste nó, só lendo, com as mesmas portas de
/// `validar_conta_explicita` (achado 2): alcance da pessoa, conta pessoal só da
/// própria dona, mesmo provedor, fora de remoção, sem pausa e sem estado que recusa. Conta
/// `sem_conta` ou `chave_api` vale em qualquer nó (o perfil nasce na abertura); as outras, com
/// perfil `pronto` **naquele** nó. Sem alcance a resposta é a mesma em todos os nós (nada
/// distingue conta alheia de conta que não existe).
async fn conta_explicita_pronta(
    pool: &sqlx::SqlitePool,
    pessoa: &str,
    no: &str,
    provedor: &str,
    conta_id: &str,
) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_contas c \
           JOIN agentes_contas_alcance v ON v.conta_id = c.conta_id AND v.pessoa = ?2 \
          WHERE c.conta_id = ?1 \
            AND c.provedor = ?4 \
            AND NOT (c.escopo_conta = 'pessoal' AND COALESCE(c.dono_pessoa, '') != ?2) \
            AND c.ciclo != 'removendo' \
            AND c.pausada = 0 \
            AND c.estado_conta = 'ativa' \
            AND (c.tipo IN ('sem_conta', 'chave_api') \
                 OR EXISTS (SELECT 1 FROM agentes_contas_perfis p \
                             WHERE p.conta_id = c.conta_id AND p.no_id = ?3 \
                               AND p.estado_local = 'pronto'))",
    )
    .bind(conta_id)
    .bind(pessoa)
    .bind(no)
    .bind(provedor)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .is_some()
}

/// Conta pronta neste nó, só lendo (nunca cria perfil nem fala com o nó).
async fn conta_pronta(pool: &sqlx::SqlitePool, pessoa: &str, no: &str, ab: &Abertura<'_>) -> bool {
    use crate::agentes_contas as ac;
    // Como `resolver_conta_para_abertura`: agente fora do catálogo não passa por conta.
    if ab.agente.is_empty() || !crate::agentes_catalogo::provedor_valido(ab.agente) {
        return true;
    }
    if let Some(cid) = ab.conta_id {
        return conta_explicita_pronta(pool, pessoa, no, ab.agente, cid).await;
    }
    if let Some(p) = ab.perfil {
        // Como `resolver_conta_para_abertura` (caso 2): perfil registrado naquele nó vale pela
        // conta dele; sem registro, só passa com o módulo de contas desligado para o provedor
        // (perfil local do nó;, achado 1).
        let cid: Option<String> = match sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas_perfis WHERE no_id = ?1 AND perfil_nome = ?2",
        )
        .bind(no)
        .bind(p)
        .fetch_optional(pool)
        .await
        {
            Ok(c) => c,
            Err(_) => return false,
        };
        return match cid {
            Some(cid) => conta_explicita_pronta(pool, pessoa, no, ab.agente, &cid).await,
            None => matches!(
                ac::modulo_contas_ativo_para_provedor(pool, ab.agente).await,
                Ok(false)
            ),
        };
    }
    match ac::modulo_contas_ativo_para_provedor(pool, ab.agente).await {
        Ok(false) => true,
        Ok(true) => ac::resolver_conta_automatica(pool, pessoa, no, ab.agente, ab.modelo)
            .await
            .is_ok(),
        Err(_) => false,
    }
}

/// Junta os fatos de cada nó que a pessoa pode usar e monta o pedido.
pub async fn juntar(
    srv: &Arc<Srv>,
    a: &Ator,
    ab: &Abertura<'_>,
) -> Result<(Pedido, Vec<Candidato>), String> {
    let cfg = &srv.cfg.distribuicao;
    let pool = srv.banco.pool_nucleo();
    let nos: Vec<No> = srv
        .banco
        .listar::<No>(NOS)
        .map_err(|e| format!("listar os nós: {e}"))?
        .into_iter()
        .map(|(_, n)| n)
        .filter(|n| crate::api::pode_usar_no(a, n))
        .collect();

    let ligados: Vec<(String, String, Option<i64>)> =
        sqlx::query_as("SELECT no_id, raiz_no, teto_sessoes FROM nos_areas WHERE area_id = ?1")
            .bind(ab.area)
            .fetch_all(pool)
            .await
            .map_err(|e| e.to_string())?;
    let ligados: HashMap<String, (String, Option<i64>)> = ligados
        .into_iter()
        .map(|(no, raiz, teto)| (no, (raiz, teto)))
        .collect();
    let com_vinculo: HashSet<String> =
        sqlx::query_scalar::<_, String>("SELECT DISTINCT no_id FROM nos_areas")
            .fetch_all(pool)
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .collect();

    let pref: Option<(String, Option<String>, Option<String>, i64)> = sqlx::query_as(
        "SELECT modo, no_fixo, no_casa, incluir_autorizados FROM distribuicao_preferencias \
          WHERE pessoa = ?1 AND area_id = ?2",
    )
    .bind(&a.pessoa)
    .bind(ab.area)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let (modo, casa, incluir_autorizados) = match pref {
        Some((m, fixo, casa, incl)) => {
            let modo = match (m.as_str(), fixo) {
                ("fixo", Some(n)) => Modo::Fixo(n),
                ("so_este", Some(n)) => Modo::SoEste(n),
                _ => Modo::Automatico,
            };
            (modo, casa, incl == 1)
        }
        None => (Modo::Automatico, None, false),
    };
    let modo = if ab.fixar_referencia
        && modo == Modo::Automatico
        && let Some(no_ref) = ab.no_referencia
    {
        Modo::Fixo(no_ref.to_owned())
    } else if ab.fixar_casa
        && modo == Modo::Automatico
        && let Some(no_casa) = casa.as_ref()
    {
        Modo::Fixo(no_casa.clone())
    } else {
        modo
    };

    // Sessões vivas: teto da área por nó e vagas em nós alheios. Só lê se algo usa.
    let precisa_sessoes = incluir_autorizados || ligados.values().any(|(_, t)| t.is_some());
    let mut por_no_area: HashMap<String, i64> = HashMap::new();
    let mut em_alheios: u32 = 0;
    if precisa_sessoes {
        let donos: HashMap<&str, &str> = nos
            .iter()
            .map(|n| (n.no.as_str(), n.dono.as_str()))
            .collect();
        let sessoes: Vec<(String, Value)> = srv
            .banco
            .listar::<Value>(SESSOES)
            .map_err(|e| format!("listar as sessões: {e}"))?;
        for (_, s) in sessoes {
            if matches!(s["estado"].as_str(), Some("fechada" | "erro")) {
                continue;
            }
            let no = s["no"].as_str().unwrap_or_default();
            if s["area"].as_str() == Some(ab.area) {
                *por_no_area.entry(no.to_owned()).or_default() += 1;
            }
            if s["dono_sessao"].as_str() == Some(a.pessoa.as_str())
                && donos.get(no).is_some_and(|d| *d != a.pessoa)
            {
                em_alheios = em_alheios.saturating_add(1);
            }
        }
    }

    let agora = crate::nucleo::agora_ms();
    let raiz_srv = raiz_srv_da_area(srv, ab.area);
    let mut candidatos = Vec::with_capacity(nos.len());
    for n in &nos {
        let dono = n.dono == a.pessoa;
        let estado = n.ultimo_no_estado.clone().unwrap_or(Value::Null);
        let (area, raiz, teto) = match ligados.get(&n.no) {
            Some((raiz, teto)) => (VinculoArea::Ligado, Some(raiz.as_str()), *teto),
            None if dono && !com_vinculo.contains(&n.no) => (VinculoArea::LegadoDoDono, None, None),
            None => (VinculoArea::Nao, None, None),
        };
        let conectado = srv.conectado(&n.no);
        let retrato = Retrato::de_valor(&estado);
        let carga = {
            let mut mapa = travar(&srv.historico_carga);
            let h = mapa.entry(n.no.clone()).or_default();
            let (e, novo) =
                distribuicao::avaliar_carga(&retrato, conectado, agora, h, &cfg.limiares);
            *h = novo;
            e
        };
        let agente = !politica_invalida(&estado)
            && (ab.agente.is_empty()
                || (agente_no_retrato(&estado, ab.agente)
                    && !crate::agentes_contas::estado_provedor_no_no(pool, &n.no, ab.agente)
                        .await
                        .map(|(desligado, _, _)| desligado)
                        .unwrap_or(true)));
        // Achados 3 e 7: a pasta pedida conferida pelo caminho que ela teria neste nó; sem pasta,
        // a raiz da área nele.
        let pasta = pasta_para_candidato(raiz, raiz_srv.as_deref(), ab.pasta, a.admin(), &estado);
        candidatos.push(Candidato {
            no: n.no.clone(),
            acesso: n.estado == "ativo",
            dono,
            area,
            pasta,
            agente,
            conta: conta_pronta(pool, &a.pessoa, &n.no, ab).await,
            teto_area_cheio: teto
                .is_some_and(|t| por_no_area.get(&n.no).copied().unwrap_or(0) >= t),
            casa: casa.as_deref() == Some(n.no.as_str()),
            conectado,
            carga,
        });
    }
    let pedido = Pedido {
        modo,
        no_referencia: ab.no_referencia.map(str::to_owned),
        incluir_autorizados,
        vagas_em_nos_alheios: cfg
            .teto_redistribuicao_por_pessoa
            .saturating_sub(em_alheios),
        balancear_casa_ocupada: cfg.balancear_ocupado,
    };
    Ok((pedido, candidatos))
}

/// Pasta da abertura levada à raiz da área **no nó** (3.3 item 3). `pasta` é o caminho real
/// no servidor ([`pasta_real`]) e `raiz_srv` a raiz real da área no servidor. `Ok(None)`: a
/// pasta não está sob a raiz do servidor (nada a traduzir). `Err`: o resto sairia da raiz no nó
/// (achado 6: `\` é letra comum no Linux e separador no Windows, e `..` nunca
/// passa, em nenhum dos dois).
pub fn pasta_no_no(
    raiz_no: &str,
    raiz_srv: &str,
    pasta: &str,
) -> Result<Option<String>, &'static str> {
    let raiz_srv = raiz_srv.trim_end_matches('/');
    if raiz_srv.is_empty() {
        return Ok(None);
    }
    let resto = if pasta == raiz_srv {
        ""
    } else {
        match pasta
            .strip_prefix(raiz_srv)
            .and_then(|r| r.strip_prefix('/'))
        {
            Some(r) => r,
            None => return Ok(None),
        }
    };
    if resto.contains('\\') {
        return Err(ERRO_PASTA_NO_NO);
    }
    let partes = partes_limpas(resto, no_windows(raiz_no)).ok_or(ERRO_PASTA_NO_NO)?;
    Ok(Some(montar_no_no(raiz_no, &partes)))
}

const ERRO_PASTA_NO_NO: &str = "A pasta sairia da pasta da área no nó escolhido (PS-A1).";

/// O nó é Windows pela raiz da área nele (`C:\...` ou `\\servidor\...`).
fn no_windows(raiz_no: &str) -> bool {
    !raiz_no.starts_with('/')
}

/// Partes de um caminho relativo, recusando o que sairia da raiz em qualquer sistema:
/// caractere de controle, `.` e `..` (separando por `/` e por `\`), e `:` no Windows.
fn partes_limpas(resto: &str, windows: bool) -> Option<Vec<&str>> {
    if resto.chars().any(char::is_control) {
        return None;
    }
    let partes: Vec<&str> = resto.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    if partes
        .iter()
        .any(|s| *s == ".." || *s == "." || (windows && s.contains(':')))
    {
        return None;
    }
    Some(partes)
}

/// `raiz_no` mais as partes, no separador do nó.
fn montar_no_no(raiz_no: &str, partes: &[&str]) -> String {
    let base = raiz_no.trim_end_matches(['/', '\\']);
    if partes.is_empty() {
        return if base.is_empty() {
            raiz_no.to_owned()
        } else if base.len() == 2 && base.ends_with(':') {
            format!("{base}\\")
        } else {
            base.to_owned()
        };
    }
    let sep = if no_windows(raiz_no) { "\\" } else { "/" };
    format!("{base}{sep}{}", partes.join(sep))
}

/// A pasta pedida já é um caminho da área **no nó** (achado 3): absoluta, no
/// estilo do nó, dentro de `raiz_no` por componente (sem caixa no Windows), sem `..` nem
/// caractere de controle. Devolve a forma limpa.
pub fn pasta_na_raiz_do_no(pasta: &str, raiz_no: &str) -> Option<String> {
    let windows = no_windows(raiz_no);
    let base = raiz_no.trim_end_matches(['/', '\\']);
    if base.is_empty() || windows != crate::api::pasta_windows(pasta) {
        return None;
    }
    let resto = if windows {
        let p = pasta.replace('/', "\\");
        let b = base.replace('/', "\\");
        if !p.get(..b.len())?.eq_ignore_ascii_case(&b) {
            return None;
        }
        p.get(b.len()..)?.to_owned()
    } else {
        if !pasta.starts_with('/') || pasta.contains('\\') {
            return None;
        }
        pasta.strip_prefix(base)?.to_owned()
    };
    if !(resto.is_empty() || resto.starts_with(['/', '\\'])) {
        return None;
    }
    let partes = partes_limpas(&resto, windows)?;
    Some(montar_no_no(raiz_no, &partes))
}

/// O caminho real da pasta no servidor, para comparar com a raiz real da área (achado 6: a
/// pasta que chega pelo link da raiz). Caminho Windows fica como está.
pub fn pasta_real(pasta: &str) -> String {
    if crate::api::pasta_windows(pasta) {
        return pasta.to_owned();
    }
    crate::config::normalizar_caminho_area(std::path::Path::new(pasta))
        .to_string_lossy()
        .into_owned()
}

/// A raiz real da área no servidor (vazia = sem raiz).
pub fn raiz_srv_da_area(srv: &Srv, area: &str) -> Option<String> {
    srv.nucleo().and_then(|n| {
        n.areas_srv
            .raizes_sync()
            .into_iter()
            .find(|(id, r)| id == area && !r.is_empty())
            .map(|(_, r)| pasta_real(&r))
    })
}

/// A raiz da área no nó (`nos_areas`), quando o nó está ligado a ela.
pub async fn raiz_no_da_area(srv: &Srv, no: &str, area: &str) -> Result<Option<String>, String> {
    sqlx::query_scalar("SELECT raiz_no FROM nos_areas WHERE no_id = ?1 AND area_id = ?2")
        .bind(no)
        .bind(area)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| e.to_string())
}

/// O caminho que a pasta pedida tem no nó (3.3 item 3; achados 3, 6 e 7):
/// - sem raiz da área no nó: como chegou;
/// - sob a raiz da área no servidor: traduzida pela raiz no nó;
/// - já dentro da raiz no nó: a forma limpa;
/// - senão (worktree do admin, caminho Windows): como chegou; quem decide confere o estilo
///   com [`estilo_do_no`].
///
/// `Err`: a tradução sairia da raiz no nó.
pub fn pasta_efetiva(
    raiz_no: Option<&str>,
    raiz_srv: Option<&str>,
    pasta: &str,
) -> Result<String, &'static str> {
    let Some(rn) = raiz_no else {
        return Ok(pasta.to_owned());
    };
    if let Some(rs) = raiz_srv
        && let Some(t) = pasta_no_no(rn, rs, &pasta_real(pasta))?
    {
        return Ok(t);
    }
    Ok(pasta_na_raiz_do_no(pasta, rn).unwrap_or_else(|| pasta.to_owned()))
}

/// A pasta tem o estilo do nó (Windows com Windows, Unix com Unix), pela raiz da área nele.
fn estilo_do_no(raiz_no: &str, pasta: &str) -> bool {
    no_windows(raiz_no) == crate::api::pasta_windows(pasta)
}

/// A pasta pedida (ou a raiz da área no nó, quando `pasta` é `None`) cabe neste candidato
/// (achados 3, 6, 7 e 12):
/// - sob a raiz da área no servidor: traduzida pela `raiz_no` do nó;
/// - já dentro da `raiz_no` deste nó: aceita neste nó (também para conta restrita);
/// - fora das duas raízes: só passa se a conta for da empresa toda (`admin`) ou caminho Windows,
///   e no estilo do nó — conta restrita com caminho Unix de outro nó seria barrada com 403 lá.
fn pasta_para_candidato(
    raiz_no: Option<&str>,
    raiz_srv: Option<&str>,
    pasta: Option<&str>,
    admin: bool,
    estado: &Value,
) -> bool {
    if politica_invalida(estado) {
        return false;
    }
    let Some(p) = pasta else {
        return raiz_no.is_none_or(|r| pasta_no_retrato(estado, r));
    };
    let Some(rn) = raiz_no else {
        return pasta_no_retrato(estado, p);
    };
    if let Some(rs) = raiz_srv {
        match pasta_no_no(rn, rs, &pasta_real(p)) {
            Ok(Some(trad)) => return pasta_no_retrato(estado, &trad),
            Err(_) => return false,
            Ok(None) => {}
        }
    }
    if let Some(limpa) = pasta_na_raiz_do_no(p, rn) {
        return pasta_no_retrato(estado, &limpa);
    }
    if !admin && !crate::api::pasta_windows(p) {
        return false;
    }
    estilo_do_no(rn, p) && pasta_no_retrato(estado, p)
}

/// Campo de texto não vazio do corpo.
fn texto<'v>(d: &'v Value, k: &str) -> Option<&'v str> {
    d[k].as_str().map(str::trim).filter(|x| !x.is_empty())
}

/// A resposta da abertura com o código estável do erro (S-44), quando houver; o corpo lido é
/// devolvido intacto.
async fn com_codigo(r: crate::api::R) -> (crate::api::R, Option<String>) {
    let resp = match r {
        Err(e) => {
            let c = e.codigo.clone();
            return (Err(e), Some(c));
        }
        Ok(resp) => resp,
    };
    let st = resp.status();
    if !(st.is_client_error() || st.is_server_error()) {
        return (Ok(resp), None);
    }
    let (partes, corpo) = resp.into_parts();
    match axum::body::to_bytes(corpo, 4 * 1024 * 1024).await {
        Ok(b) => {
            let cod = serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| v["erro"]["codigo"].as_str().map(str::to_owned));
            (
                Ok(axum::response::Response::from_parts(
                    partes,
                    axum::body::Body::from(b),
                )),
                cod,
            )
        }
        Err(_) => (
            Err(crate::api::ErroApi::interno(
                "distribuição: corpo da abertura",
            )),
            None,
        ),
    }
}

/// `POST /api/v1/sessoes` sem `no` (D5): decide o nó, abre pela mesma
/// `abrir_sessao_da_rota` e, só com recusa certa, tenta o próximo. Com `Idempotency-Key`, a
/// repetição volta ao nó já escolhido; com anexo não há retentativa (o pedido pode já ter
/// saído para a sessão aberta).
pub(crate) async fn abrir_pela_rota(
    srv: Arc<Srv>,
    a: Ator,
    c: axum::http::HeaderMap,
    d: Value,
) -> crate::api::R {
    use crate::api::ErroApi;
    // A área conferida como na abertura (PS-C1), antes de qualquer leitura de nó.
    let n = srv
        .nucleo()
        .ok_or_else(|| ErroApi::novo(503, "servidor.indisponivel", "Núcleo desligado.", true))?;
    // Revisão, achado 11: tudo o que a abertura recusaria por forma (área, chave,
    // conta escolhida pelo serviço) é recusado **antes** de gravar decisão ou prender a chave.
    let pedida = match d.get("area").filter(|x| !x.is_null()) {
        Some(v) => v
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ErroApi::invalido("area inválida."))?
            .to_owned(),
        None => n.areas_srv.area_ativa_efetiva(&a).await?.0,
    };
    let area = n.areas_srv.autorizar_ativa(&a, &pedida, true).await?.0.id;
    // A área decidida vai fixa no corpo: a abertura nunca rotula outra (achado 11).
    let mut d = d;
    if let Some(o) = d.as_object_mut() {
        o.insert("area".to_owned(), json!(area));
    }
    let d = d;
    let cliente_chave = c.get("idempotency-key").and_then(|v| v.to_str().ok());
    if let Some(k) = cliente_chave {
        crate::comandos::validar_chave_http(k)?;
    }
    let conta_id = match d.get("conta_id").filter(|x| !x.is_null()) {
        Some(v) => Some(
            v.as_str()
                .filter(|s| util::id_valido(s))
                .ok_or_else(|| ErroApi::invalido("conta_id inválido."))?,
        ),
        None => None,
    };
    let perfil = d["perfil"].as_str();
    let pasta = match d.get("pasta").filter(|x| !x.is_null()) {
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| ErroApi::invalido("pasta inválida."))?,
        )
        .filter(|s| !s.trim().is_empty()),
        None => None,
    };
    // C10-21.5 / TC10-07, como em `resolver_conta_para_abertura`, antes de decidir (achado 2):
    // a decisão nunca serve de oráculo de conta para o serviço.
    if !a.humano() && (conta_id.is_some() || perfil.is_some()) {
        return Err(ErroApi::novo(
            403,
            "conta.escolha_so_pessoa",
            "Credencial de serviço não pode escolher conta ou perfil explicitamente.",
            false,
        ));
    }
    let chave = match cliente_chave {
        Some(k) => chave_logica("rota-abertura", &json!([a.pessoa, k])),
        None => {
            let unica = util::novo_id("dist").map_err(|e| ErroApi::interno(&e))?;
            chave_logica("rota-abertura", &json!([a.pessoa, unica]))
        }
    };
    let com_anexo = d["primeiro_pedido"]
        .get("anexos_ids")
        .is_some_and(|v| !v.is_null());
    let sem_no = |m: &str| ErroApi::novo(409, "distribuicao.sem_no", &mensagem_recusa(m), true);
    let Some(mut dist) = Distribuidor::novo(
        &srv,
        &a,
        Abertura {
            area: &area,
            agente: texto(&d, "agente").unwrap_or_default(),
            modelo: texto(&d, "modelo"),
            conta_id,
            perfil,
            pasta,
            no_referencia: None,
            tipo: "abertura",
            chave: &chave,
            fixar_casa: d["primeiro_pedido"]["origem"].as_str() == Some("rotina"),
            fixar_referencia: false,
        },
    ) else {
        return Err(ErroApi::invalido("Falta no."));
    };
    let mut ultima: Option<crate::api::R> = None;
    loop {
        let no = match dist.proximo().await {
            Ok(Some(no)) => no,
            Ok(None) => return ultima.unwrap_or_else(|| Err(sem_no(""))),
            Err(SemNo::Recusado(m)) => {
                let mut err = ErroApi::novo(
                    409,
                    "distribuicao.sem_no",
                    &dist.mensagem_recusa_detalhada(m),
                    true,
                );
                if dist.recusa_foi_so_por_conta(m) {
                    err = err.com_detalhes(json!({
                        "motivo": m,
                        "causa": "sem_conta_elegivel",
                    }));
                }
                return Err(err);
            }
            Err(SemNo::Conflito) => {
                return Err(ErroApi::novo(
                    409,
                    "contrato.conflito_idempotencia",
                    "Esta Idempotency-Key já foi usada para abrir em outra área.",
                    false,
                ));
            }
            Err(SemNo::Legado | SemNo::Falha) => {
                return Err(ErroApi::novo(
                    503,
                    "servidor.indisponivel",
                    "A decisão do nó não pôde ser lida ou registrada; tente de novo ou escolha o nó.",
                    true,
                ));
            }
        };
        let r = crate::api::abrir_sessao_da_rota(srv.clone(), a.clone(), c.clone(), no, d.clone())
            .await;
        let (r, cod) = com_codigo(r).await;
        if !com_anexo && dist.pode_seguir(cod.as_deref()) {
            ultima = Some(r);
            continue;
        }
        return r;
    }
}

/// Chave lógica curta (`<tipo>-<sha256>`) para `ref`, sem caminho nem texto do pedido cru.
pub fn chave_logica(tipo: &str, partes: &Value) -> String {
    format!("{tipo}-{}", util::sha256_hex(partes.to_string().as_bytes()))
}

/// Mensagem da recusa da decisão, para o despachante e a rota.
pub fn mensagem_recusa(motivo_recusa: &str) -> String {
    match motivo_recusa {
        motivo::FIXADO_INEXISTENTE | motivo::FIXADO_INELEGIVEL => {
            "O nó fixado em \"Onde roda\" para esta área não pode abrir este trabalho (sem \
             acesso, fora da área, sem a pasta, o agente ou a conta)."
                .to_owned()
        }
        _ => "Nenhum servidor está ligado a esta área para escolha automática. Ligue um servidor em Conexões › Máquinas (botão Áreas) ou escolha o servidor manualmente.".to_owned(),
    }
}

fn no_fixado_do_modo(modo: &Modo) -> Option<&str> {
    match modo {
        Modo::Fixo(n) | Modo::SoEste(n) => Some(n.as_str()),
        Modo::Automatico => None,
    }
}

fn sufixo_alvo_recusa(agente: &str, modelo: Option<&str>) -> String {
    let ag = agente.trim();
    let md = modelo.map(str::trim).filter(|s| !s.is_empty());
    match (ag.is_empty(), md) {
        (false, Some(m)) => format!(" [{ag} · {m}]"),
        (false, None) => format!(" [{ag}]"),
        (true, Some(m)) => format!(" [{m}]"),
        (true, None) => String::new(),
    }
}

/// Verdadeiro quando o candidato `c` tem acesso, está conectado, tem vínculo de área, pasta e
/// agente válidos e não atingiu o teto da área, falhando exclusivamente por `!c.conta`.
fn falhou_exclusivamente_por_conta(c: &Candidato) -> bool {
    c.acesso
        && c.conectado
        && c.area != VinculoArea::Nao
        && c.pasta
        && c.agente
        && !c.teto_area_cheio
        && !c.conta
}

/// Verdadeiro quando a recusa da decisão aconteceu exclusivamente por falta de conta elegível
/// (em `escolha_servidor` nos nós próprios conectados, ou em `fixado_inelegivel` no nó fixado),
/// sem mascarar falhas reais de conexão, acesso, área, pasta, agente ou teto da área cheio.
pub fn recusa_foi_so_por_conta(
    motivo_recusa: &str,
    no_fixado: Option<&str>,
    candidatos: &[Candidato],
) -> bool {
    match motivo_recusa {
        motivo::FIXADO_INELEGIVEL => {
            let fixado = match no_fixado {
                Some(no) => candidatos.iter().find(|c| c.no == no),
                None if candidatos.len() == 1 => candidatos.first(),
                None => None,
            };
            fixado.is_some_and(falhou_exclusivamente_por_conta)
        }
        motivo::ESCOLHA_SERVIDOR => {
            let proprios: Vec<&Candidato> = candidatos
                .iter()
                .filter(|c| c.acesso && c.dono && c.conectado)
                .collect();
            if proprios.is_empty() {
                return false;
            }
            let tem_elegivel_conta = proprios.iter().any(|c| {
                c.area != VinculoArea::Nao && c.pasta && c.agente && !c.teto_area_cheio && c.conta
            });
            let faltou_so_conta = proprios
                .iter()
                .copied()
                .any(falhou_exclusivamente_por_conta);
            faltou_so_conta && !tem_elegivel_conta
        }
        _ => false,
    }
}

/// Refina a recusa `escolha_servidor` ou `fixado_inelegivel` quando a falha aconteceu
/// exclusivamente por falta de conta elegível (ou, em `escolha_servidor`, por falta de agente).
pub fn mensagem_recusa_para_alvo(
    motivo_recusa: &str,
    no_fixado: Option<&str>,
    candidatos: &[Candidato],
    agente: &str,
    modelo: Option<&str>,
) -> String {
    let alvo = sufixo_alvo_recusa(agente, modelo);
    if recusa_foi_so_por_conta(motivo_recusa, no_fixado, candidatos) {
        return if motivo_recusa == motivo::FIXADO_INELEGIVEL {
            format!(
                "Nenhuma conta elegível disponível agora no nó fixado para o agente/modelo escolhido{alvo} (cota esgotada, modelo não oferecido ou sem perfil pronto)."
            )
        } else {
            format!(
                "Nenhuma conta elegível disponível agora para o agente/modelo escolhido{alvo} (cota esgotada, modelo em limite ou sem perfil pronto nos servidores conectados)."
            )
        };
    }
    if motivo_recusa == motivo::ESCOLHA_SERVIDOR {
        let proprios: Vec<&Candidato> = candidatos
            .iter()
            .filter(|c| c.acesso && c.dono && c.conectado)
            .collect();
        if !proprios.is_empty() {
            let tem_elegivel_agente = proprios
                .iter()
                .any(|c| c.area != VinculoArea::Nao && c.pasta && c.agente);
            let faltou_agente = proprios
                .iter()
                .any(|c| c.area != VinculoArea::Nao && c.pasta && !c.agente);
            if faltou_agente && !tem_elegivel_agente {
                return format!(
                    "O agente escolhido{alvo} não está instalado ou liberado nos servidores conectados."
                );
            }
        }
    }
    mensagem_recusa(motivo_recusa)
}

/// Refina a recusa `escolha_servidor` quando todos os servidores próprios conectados já têm
/// área e pasta válidas, mas falharam só por falta de conta elegível ou agente instalado.
pub fn mensagem_recusa_candidatos(motivo_recusa: &str, candidatos: &[Candidato]) -> String {
    mensagem_recusa_candidatos_com_alvo(motivo_recusa, candidatos, "", None)
}

/// Variante de [`mensagem_recusa_candidatos`] que inclui o agente/modelo pedidos no aviso,
/// facilitando diagnosticar qual provedor ou variante ficou sem conta pronta.
pub fn mensagem_recusa_candidatos_com_alvo(
    motivo_recusa: &str,
    candidatos: &[Candidato],
    agente: &str,
    modelo: Option<&str>,
) -> String {
    mensagem_recusa_para_alvo(motivo_recusa, None, candidatos, agente, modelo)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn recusa_certa_so_antes_de_a_sessao_nascer() {
        for c in [
            "politica.teto_sessoes",
            "politica.teto_memoria",
            "politica.pasta_nao_permitida",
            "no.eventos_retidos",
            "sessao.abertura_em_andamento",
            "agente.recurso_nao_suportado",
            "agente.modo_indisponivel",
        ] {
            assert!(recusa_certa(c), "{c}");
        }
        for c in [
            "no_desconectado",
            "no.interno",
            "servidor.indisponivel",
            "no.tempo_esgotado",
            "contrato.conflito_idempotencia",
            "",
        ] {
            assert!(!recusa_certa(c), "{c}");
        }
    }

    #[test]
    fn dentro_por_componente() {
        assert!(dentro("/a/b", "/a"));
        assert!(dentro("/a", "/a/"));
        assert!(!dentro("/ab", "/a"));
        assert!(dentro("/a/b", "/"));
        assert!(!dentro("C:\\x\\y", "/"));
        assert!(!dentro("/a/../b", "/a"));
        assert!(dentro("C:\\x\\y", "C:\\x"));
        assert!(dentro("c:/x/y", "C:\\x"));
        assert!(!dentro("C:\\xy", "C:\\x"));
        assert!(!dentro("C:\\x\\..\\y", "C:\\x"));
    }

    #[test]
    fn agente_e_pasta_pelo_retrato() {
        let e = json!({
            "agentes": [{"agente": "claude", "instalado": true}, {"agente": "codex", "instalado": false}],
            "politica": {"agentes_permitidos": ["claude", "codex"], "pastas_permitidas": ["/srv/areas"]}
        });
        assert!(agente_no_retrato(&e, "claude"));
        assert!(!agente_no_retrato(&e, "codex"));
        assert!(!agente_no_retrato(&e, "gemini"));
        assert!(agente_no_retrato(&Value::Null, "gemini"));
        assert!(pasta_no_retrato(&e, "/srv/areas/trabalho"));
        assert!(!pasta_no_retrato(&e, "/home/x"));
        assert!(pasta_no_retrato(&Value::Null, "/home/x"));
    }

    #[test]
    fn config_padrao_desligada_e_confere() {
        let c = ConfigDistribuicao::default();
        assert!(!c.ligada);
        assert_eq!(c.max_nos_por_abertura, 3);
        assert_eq!(c.graca_queda_min, 10);
        assert!(c.conferir().is_ok());
        let r: Result<ConfigDistribuicao, _> =
            toml::from_str("ligada = true\n[limiares]\nfrescor_ms = 90000\n");
        assert!(
            r.as_ref()
                .is_ok_and(|c| c.ligada && c.limiares.frescor_ms == 90_000),
            "{r:?}"
        );
        let r: Result<ConfigDistribuicao, _> = toml::from_str("inventado = 1\n");
        assert!(r.is_err());
        let ruim = ConfigDistribuicao {
            max_nos_por_abertura: 0,
            ..ConfigDistribuicao::default()
        };
        assert!(ruim.conferir().is_err());
    }

    /// Revisão, achado 12: lista presente vale como no motor (vazia não permite nada) e
    /// política inválida não permite nada; só o campo ausente passa.
    #[test]
    fn politica_vazia_ou_invalida_nao_permite() {
        let vazia = json!({"politica": {"valida": true, "agentes_permitidos": [], "pastas_permitidas": []}});
        assert!(!agente_no_retrato(&vazia, "claude"));
        assert!(!pasta_no_retrato(&vazia, "/srv/areas/trabalho"));
        let invalida = json!({"politica": {"valida": false}});
        assert!(!agente_no_retrato(&invalida, "claude"));
        assert!(!pasta_no_retrato(&invalida, "/srv/areas/trabalho"));
        let curinga = json!({"politica": {"valida": true, "agentes_permitidos": ["*"]}});
        assert!(
            !agente_no_retrato(&curinga, "claude"),
            "o motor compara exato"
        );
        let reduzido = json!({"politica": {"valida": true}});
        assert!(agente_no_retrato(&reduzido, "claude"));
        assert!(pasta_no_retrato(&reduzido, "/x"));
    }

    /// Achado 6: a tradução nunca atravessa a raiz no nó (`..`, `\` do Linux virando separador
    /// no Windows, `:` no Windows, caractere de controle).
    #[test]
    fn pasta_no_no_nunca_atravessa() {
        let rs = "/srv/areas/trabalho";
        assert_eq!(
            pasta_no_no("/srv/nob/trabalho", rs, "/srv/areas/trabalho/sub/x"),
            Ok(Some("/srv/nob/trabalho/sub/x".to_owned()))
        );
        assert_eq!(
            pasta_no_no("C:\\areas\\trabalho", rs, "/srv/areas/trabalho/sub/x"),
            Ok(Some("C:\\areas\\trabalho\\sub\\x".to_owned()))
        );
        assert_eq!(
            pasta_no_no("/srv/nob/trabalho", rs, rs),
            Ok(Some("/srv/nob/trabalho".to_owned()))
        );
        assert_eq!(
            pasta_no_no("/srv/nob/trabalho", rs, "/home/pessoa/wt/x"),
            Ok(None)
        );
        assert_eq!(
            pasta_no_no("/srv/nob/trabalho", rs, "/srv/areas/trabalhox"),
            Ok(None)
        );
        for ruim in [
            "/srv/areas/trabalho/..\\outra",
            "/srv/areas/trabalho/a\\..\\..\\b",
            "/srv/areas/trabalho/a/../b",
            "/srv/areas/trabalho/a\u{1}b",
        ] {
            assert!(
                pasta_no_no("C:\\areas\\trabalho", rs, ruim).is_err(),
                "{ruim}"
            );
            assert!(
                pasta_no_no("/srv/nob/trabalho", rs, ruim).is_err(),
                "{ruim}"
            );
        }
        assert!(pasta_no_no("C:\\areas\\trabalho", rs, "/srv/areas/trabalho/d:x").is_err());
        assert!(pasta_no_no("/srv/nob/trabalho", rs, "/srv/areas/trabalho/d:x").is_ok());
    }

    /// Achado 6: a pasta que chega pelo link da raiz da área é traduzida pelo caminho real.
    #[test]
    fn pasta_pelo_link_da_raiz_e_traduzida() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir_all(real.join("trabalho").join("sub")).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let raiz_srv = pasta_real(&real.join("trabalho").to_string_lossy());
        let pelo_link = link.join("trabalho").join("sub");
        assert_eq!(
            pasta_efetiva(
                Some("/srv/nob/trabalho"),
                Some(&raiz_srv),
                &pelo_link.to_string_lossy()
            ),
            Ok("/srv/nob/trabalho/sub".to_owned())
        );
    }

    /// Achados 3 e 7: a pasta que já está na raiz da área no nó vale como está (limpa), e a que
    /// está fora das duas raízes fica como chegou (quem decide confere o estilo do nó).
    #[test]
    fn pasta_na_raiz_do_no_e_estilo() {
        assert_eq!(
            pasta_na_raiz_do_no("/srv/nob/trabalho/x", "/srv/nob/trabalho"),
            Some("/srv/nob/trabalho/x".to_owned())
        );
        assert_eq!(
            pasta_na_raiz_do_no("/srv/nob/trabalho", "/srv/nob/trabalho/"),
            Some("/srv/nob/trabalho".to_owned())
        );
        assert_eq!(
            pasta_na_raiz_do_no("/srv/nob/trabalhox", "/srv/nob/trabalho"),
            None
        );
        assert_eq!(
            pasta_na_raiz_do_no("/srv/nob/trabalho/../outra", "/srv/nob/trabalho"),
            None
        );
        assert_eq!(
            pasta_na_raiz_do_no("/srv/nob/trabalho/a\\b", "/srv/nob/trabalho"),
            None
        );
        assert_eq!(
            pasta_na_raiz_do_no("c:/Areas/Trabalho/x", "C:\\areas\\trabalho"),
            Some("C:\\areas\\trabalho\\x".to_owned())
        );
        assert_eq!(
            pasta_na_raiz_do_no("C:\\areas\\trabalho\\..\\outra", "C:\\areas\\trabalho"),
            None
        );
        assert_eq!(
            pasta_na_raiz_do_no("/srv/nob/trabalho", "C:\\areas\\trabalho"),
            None
        );
        assert!(estilo_do_no("C:\\areas\\trabalho", "C:\\Projetos\\app"));
        assert!(!estilo_do_no("/srv/nob/trabalho", "C:\\Projetos\\app"));
        assert!(!estilo_do_no("C:\\areas\\trabalho", "/home/pessoa/wt/foo"));
        assert_eq!(
            pasta_efetiva(
                Some("/srv/nob/trabalho"),
                Some("/srv/areas/trabalho"),
                "C:\\Projetos\\app"
            ),
            Ok("C:\\Projetos\\app".to_owned())
        );
        // Conta restrita com pasta da raiz de outro nó só passa no nó dono dela; admin passa no
        // nó do mesmo estilo se a política permitir.
        assert!(!pasta_para_candidato(
            Some("/srv/noa/trabalho"),
            Some("/srv/areas/trabalho"),
            Some("/srv/nob/trabalho/sub"),
            false,
            &Value::Null
        ));
        assert!(pasta_para_candidato(
            Some("/srv/nob/trabalho"),
            Some("/srv/areas/trabalho"),
            Some("/srv/nob/trabalho/sub"),
            false,
            &Value::Null
        ));
        assert!(pasta_para_candidato(
            Some("/srv/noa/trabalho"),
            Some("/srv/areas/trabalho"),
            Some("/home/pessoa/wt/foo"),
            true,
            &Value::Null
        ));
        assert!(!pasta_para_candidato(
            Some("C:\\areas\\trabalho"),
            Some("/srv/areas/trabalho"),
            Some("/home/pessoa/wt/foo"),
            true,
            &Value::Null
        ));
    }

    /// Achado 8: o que conta como afinidade é o motivo da decisão, nunca a afinidade do nó.
    #[test]
    fn afinidade_pelo_motivo() {
        let e = |m| Resultado::Escolhido {
            no: "no-b".to_owned(),
            motivo: m,
        };
        assert!(escolha_por_afinidade(&e(motivo::AFINIDADE)));
        assert!(escolha_por_afinidade(&e(motivo::FIXADO)));
        assert!(escolha_por_afinidade(&Resultado::Fila {
            no: "no-a".to_owned(),
            motivo: motivo::AFINIDADE_SATURADA
        }));
        assert!(!escolha_por_afinidade(&e(motivo::REDISTRIBUIDO)));
        assert!(!escolha_por_afinidade(&e(motivo::AUTOMATICO)));
        assert!(!escolha_por_afinidade(&Resultado::Recusado {
            motivo: motivo::ESCOLHA_SERVIDOR
        }));
    }

    /// Achado 10: com 32 nós de `no` de 128 bytes, o JSON fica dentro do teto da 069.
    #[test]
    fn candidatos_json_cabe_no_teto_da_069() {
        let candidatos = (0..32)
            .map(|i| distribuicao::Avaliado {
                no: format!("{i:02}{}", "n".repeat(126)),
                afinidade: Afinidade::UnicoProprio,
                excluido_por: Some(distribuicao::Exclusao::SoAfinidade),
                carga: EstadoCarga::Desconhecido(distribuicao::MotivoDesconhecido::RetratoVelho),
            })
            .collect();
        let d = Decisao {
            resultado: Resultado::Recusado {
                motivo: motivo::ESCOLHA_SERVIDOR,
            },
            candidatos,
        };
        let itens = candidatos_json(&d);
        let texto = json!(itens).to_string();
        assert!(texto.len() <= TETO_CANDIDATOS_JSON, "{}", texto.len());
        assert!(!itens.is_empty() && itens.len() < 32, "{}", itens.len());
    }

    #[test]
    fn recusa_certa_cobre_falhas_pre_sessao_em_nos_heterogeneos() {
        for c in [
            "sessao.pasta_inexistente",
            "perfil.nao_encontrado",
            "perfil.tipo_nao_aceito",
            "perfil.em_manutencao",
            "perfil.credencial_indisponivel",
            "conta.nenhuma_elegivel",
            "agente.versao_desconhecida",
            "agente.falhou_ao_iniciar",
            "agente.protocolo_incompativel",
            "agente.proibido",
            "no.armazenamento_cheio",
        ] {
            assert!(recusa_certa(c), "{c}");
        }
    }

    #[test]
    fn distribuicao_dois_nos_heterogeneos_vps_e_pc_docker() {
        let estado_vps = json!({
            "agentes": [{"agente": "claude", "instalado": true}],
            "politica": {
                "valida": true,
                "agentes_permitidos": ["claude", "opencode"],
                "pastas_permitidas": ["/srv/areas/trabalho"]
            }
        });
        let estado_pc = json!({
            "agentes": [{"agente": "claude", "instalado": true}],
            "politica": {
                "valida": true,
                "agentes_permitidos": ["claude", "opencode"],
                "pastas_permitidas": ["/workspaces/Nerd-ofertas-SO", "/workspaces/wt"]
            }
        });

        assert!(agente_no_retrato(&estado_vps, "claude"));
        assert!(agente_no_retrato(&estado_pc, "claude"));
        assert!(pasta_para_candidato(
            Some("/srv/areas/trabalho"),
            Some("/srv/areas/trabalho"),
            Some("/srv/areas/trabalho/sub"),
            true,
            &estado_vps,
        ));
        assert!(pasta_para_candidato(
            Some("/workspaces/Nerd-ofertas-SO"),
            Some("/srv/areas/trabalho"),
            Some("/srv/areas/trabalho/sub"),
            true,
            &estado_pc,
        ));

        let vps_livre = Candidato {
            no: "srv800068".to_owned(),
            acesso: true,
            dono: true,
            area: VinculoArea::Ligado,
            pasta: true,
            agente: true,
            conta: true,
            teto_area_cheio: false,
            casa: false,
            conectado: true,
            carga: EstadoCarga::Ocupado { folga: 0.30 },
        };
        let pc_livre = Candidato {
            no: "pc-principal-win".to_owned(),
            acesso: true,
            dono: true,
            area: VinculoArea::Ligado,
            pasta: true,
            agente: true,
            conta: true,
            teto_area_cheio: false,
            casa: false,
            conectado: true,
            carga: EstadoCarga::Livre { folga: 0.88 },
        };

        // 1. Modo automático sem preferência: escolhe o nó com maior folga (PC).
        let pedido_auto = Pedido {
            modo: Modo::Automatico,
            no_referencia: None,
            incluir_autorizados: false,
            vagas_em_nos_alheios: 4,
            balancear_casa_ocupada: false,
        };
        let d_auto = distribuicao::decidir(&pedido_auto, &[vps_livre.clone(), pc_livre.clone()]);
        assert_eq!(
            d_auto.resultado,
            Resultado::Escolhido {
                no: "pc-principal-win".to_owned(),
                motivo: motivo::AUTOMATICO,
            }
        );

        // 2. Com casa na VPS (ocupada, não saturada): mantém na VPS por afinidade.
        let mut vps_casa = vps_livre.clone();
        vps_casa.casa = true;
        let d_casa = distribuicao::decidir(&pedido_auto, &[vps_casa.clone(), pc_livre.clone()]);
        assert_eq!(
            d_casa.resultado,
            Resultado::Escolhido {
                no: "srv800068".to_owned(),
                motivo: motivo::AFINIDADE,
            }
        );

        // 3. VPS saturada: redistribui automaticamente para o PC.
        let mut vps_saturada = vps_casa;
        vps_saturada.carga = EstadoCarga::Saturado(MotivoSaturado::MemoriaHost);
        let d_redis = distribuicao::decidir(&pedido_auto, &[vps_saturada, pc_livre.clone()]);
        assert_eq!(
            d_redis.resultado,
            Resultado::Escolhido {
                no: "pc-principal-win".to_owned(),
                motivo: motivo::REDISTRIBUIDO,
            }
        );

        // 4. PC como casa desconectado: cai de volta na VPS.
        let mut pc_casa_off = pc_livre;
        pc_casa_off.casa = true;
        pc_casa_off.conectado = false;
        pc_casa_off.carga =
            EstadoCarga::Desconhecido(distribuicao::MotivoDesconhecido::Desconectado);
        let d_off = distribuicao::decidir(&pedido_auto, &[vps_livre, pc_casa_off]);
        assert_eq!(
            d_off.resultado,
            Resultado::Escolhido {
                no: "srv800068".to_owned(),
                motivo: motivo::REDISTRIBUIDO,
            }
        );
    }

    #[test]
    fn mensagem_recusa_candidatos_distingue_conta_e_area() {
        let base = Candidato {
            no: "srv-1".to_owned(),
            acesso: true,
            dono: true,
            area: VinculoArea::LegadoDoDono,
            pasta: true,
            agente: true,
            conta: false,
            teto_area_cheio: false,
            casa: false,
            conectado: true,
            carga: EstadoCarga::Livre { folga: 0.9 },
        };
        let msg_conta =
            mensagem_recusa_candidatos(motivo::ESCOLHA_SERVIDOR, std::slice::from_ref(&base));
        assert!(msg_conta.contains("Nenhuma conta elegível"), "{msg_conta}");

        let msg_alvo = mensagem_recusa_candidatos_com_alvo(
            motivo::ESCOLHA_SERVIDOR,
            std::slice::from_ref(&base),
            "deepseek",
            Some("lyber:kimi-k31-pro-abliterated"),
        );
        assert!(msg_alvo.contains("Nenhuma conta elegível"), "{msg_alvo}");
        assert!(
            msg_alvo.contains("[deepseek · lyber:kimi-k31-pro-abliterated]"),
            "{msg_alvo}"
        );

        let mut c1 = base.clone();
        c1.conta = true;
        let mut c2 = c1.clone();
        c2.no = "srv-2".to_owned();
        let msg_area = mensagem_recusa_candidatos(motivo::ESCOLHA_SERVIDOR, &[c1, c2]);
        assert!(msg_area.contains("Conexões › Máquinas"), "{msg_area}");
    }

    #[test]
    fn fixado_inelegivel_so_por_conta_devolve_diagnostico_sem_conta() {
        let casa_saturada_sem_conta = Candidato {
            no: "no-0G0bCwSIUt2PVpQk".to_owned(),
            acesso: true,
            dono: true,
            area: VinculoArea::Ligado,
            pasta: true,
            agente: true,
            conta: false,
            teto_area_cheio: false,
            casa: true,
            conectado: true,
            carga: EstadoCarga::Saturado(MotivoSaturado::TetoMemoria),
        };
        let outro_no = Candidato {
            no: "no-z8ft4aWTfnXjFgXI".to_owned(),
            casa: false,
            carga: EstadoCarga::Livre { folga: 0.75 },
            ..casa_saturada_sem_conta.clone()
        };

        assert!(recusa_foi_so_por_conta(
            motivo::FIXADO_INELEGIVEL,
            Some("no-0G0bCwSIUt2PVpQk"),
            &[casa_saturada_sem_conta.clone(), outro_no.clone()],
        ));

        let msg_multi = mensagem_recusa_para_alvo(
            motivo::FIXADO_INELEGIVEL,
            Some("no-0G0bCwSIUt2PVpQk"),
            &[casa_saturada_sem_conta.clone(), outro_no],
            "antigravity",
            Some("gemini-helium"),
        );
        assert!(
            msg_multi.contains("Nenhuma conta elegível disponível agora no nó fixado"),
            "{msg_multi}"
        );
        assert!(
            msg_multi.contains("[antigravity · gemini-helium]"),
            "{msg_multi}"
        );

        let msg_unico = mensagem_recusa_candidatos_com_alvo(
            motivo::FIXADO_INELEGIVEL,
            std::slice::from_ref(&casa_saturada_sem_conta),
            "antigravity",
            Some("gemini-helium"),
        );
        assert!(msg_unico.contains("Nenhuma conta elegível"), "{msg_unico}");
        assert!(
            msg_unico.contains("[antigravity · gemini-helium]"),
            "{msg_unico}"
        );
    }

    #[test]
    fn fixado_inelegivel_nao_mascara_falhas_reais_do_no_fixado() {
        let base_sem_conta = Candidato {
            no: "no-casa".to_owned(),
            acesso: true,
            dono: true,
            area: VinculoArea::Ligado,
            pasta: true,
            agente: true,
            conta: false,
            teto_area_cheio: false,
            casa: true,
            conectado: true,
            carga: EstadoCarga::Livre { folga: 0.8 },
        };

        let casos: [(&str, Candidato); 6] = [
            (
                "desconectado",
                Candidato {
                    conectado: false,
                    ..base_sem_conta.clone()
                },
            ),
            (
                "sem_acesso",
                Candidato {
                    acesso: false,
                    ..base_sem_conta.clone()
                },
            ),
            (
                "fora_da_area",
                Candidato {
                    area: VinculoArea::Nao,
                    ..base_sem_conta.clone()
                },
            ),
            (
                "sem_pasta",
                Candidato {
                    pasta: false,
                    ..base_sem_conta.clone()
                },
            ),
            (
                "sem_agente",
                Candidato {
                    agente: false,
                    ..base_sem_conta.clone()
                },
            ),
            (
                "teto_area_cheio",
                Candidato {
                    teto_area_cheio: true,
                    ..base_sem_conta.clone()
                },
            ),
        ];

        for (nome, cand) in casos {
            assert!(
                !recusa_foi_so_por_conta(
                    motivo::FIXADO_INELEGIVEL,
                    Some("no-casa"),
                    std::slice::from_ref(&cand),
                ),
                "não pode classificar {nome} como falta exclusiva de conta"
            );
            let msg = mensagem_recusa_para_alvo(
                motivo::FIXADO_INELEGIVEL,
                Some("no-casa"),
                std::slice::from_ref(&cand),
                "antigravity",
                Some("gemini-helium"),
            );
            assert!(msg.contains("Onde roda"), "{nome}: {msg}");
        }

        // Nó fixado falhou por pasta (`conta = true`), enquanto outro nó falhou por conta:
        // nunca pode confundir os nós.
        let fixado_sem_pasta = Candidato {
            pasta: false,
            conta: true,
            ..base_sem_conta.clone()
        };
        let outro_sem_conta = Candidato {
            no: "no-outro".to_owned(),
            casa: false,
            ..base_sem_conta
        };
        assert!(!recusa_foi_so_por_conta(
            motivo::FIXADO_INELEGIVEL,
            Some("no-casa"),
            &[fixado_sem_pasta.clone(), outro_sem_conta.clone()],
        ));
        let msg_conf = mensagem_recusa_para_alvo(
            motivo::FIXADO_INELEGIVEL,
            Some("no-casa"),
            &[fixado_sem_pasta, outro_sem_conta.clone()],
            "antigravity",
            Some("gemini-helium"),
        );
        assert!(msg_conf.contains("Onde roda"), "{msg_conf}");

        // Nó fixado inexistente não vira falta de conta.
        assert!(!recusa_foi_so_por_conta(
            motivo::FIXADO_INEXISTENTE,
            Some("no-sumido"),
            &[outro_sem_conta],
        ));
    }
}
