//! : a origem estrutural da fala de outra conversa (`de_conversa`), gravada pelo servidor.
//!
//! O texto que vai ao agente continua cercado (cabeçalho + `<mensagem-de-outra-conversa>` + regra,
//!  C5), mas a tela não tira nada dele: quem entrega (o adaptador do despachante) registra,
//! antes de mandar, a origem pelo hash do texto exato que vai ao nó; quando o nó devolve o
//! `turno.inicio` com `origem: "colega"` e esse texto em `pedido.texto` (o motor ecoa o texto do
//! item como recebeu), o canal põe `dados.de_conversa` no envelope **antes de gravar**. Assim o
//! fluxo ao vivo e a releitura do histórico trazem o mesmo objeto. O item da fila (`fila.mudou` e
//! `fila.listar`) ganha o mesmo `de_conversa`.
//!
//! `origem: "colega"` sozinho não basta (a delegação antiga usa a mesma origem): só o
//! `de_conversa` diz que veio de outra conversa do Orquestrador. Sem registro (serviço reiniciado
//! entre o envio e o turno, texto alterado) o evento fica sem `de_conversa`, e a tela o trata como
//! `colega` comum: o lado seguro.
//!
//! O registro é da mesma pessoa: só anota sessão cujo dono resolve para o e-mail que registrou.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use nucleo_equipe::trocas::RemetenteConversa;
use serde_json::{Value, json};

use crate::{Srv, travar, util};

/// Quanto tempo um registro espera o `turno.inicio` (a fila do destino pode segurar horas).
const VALIDADE: Duration = Duration::from_secs(24 * 3600);
/// Teto de registros vivos (os mais velhos saem primeiro).
const TETO: usize = 4096;

/// Uma origem à espera do `turno.inicio` (ou do item da fila) que a leva.
#[derive(Debug, Clone)]
pub struct OrigemPendente {
    id: u64,
    email: String,
    ///  item 3: a sessão destino. `None` só enquanto a abertura de um sub chat não
    /// devolveu a sessão; [`vincular`] a fixa assim que ela volta.
    sessao: Option<String>,
    de: Value,
    expira: Instant,
    ///  P3: o texto apareceu na fila da sessão (`fila.mudou` ou `fila.listar`).
    visto_na_fila: bool,
    ///  P3: um `turno.inicio` próprio levou o texto (não foi absorvido no meio de outro).
    levado_em_turno: bool,
}

/// Por onde o texto registrado foi visto na sessão.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Visto {
    Fila,
    Turno,
}

/// O registro: por hash do texto entregue, as origens (uma por sessão destino).
#[derive(Debug, Default)]
pub struct RegistroOrigens {
    proximo: u64,
    por_texto: HashMap<String, Vec<OrigemPendente>>,
}

/// O registro em memória do `Srv`.
pub type Origens = std::sync::Mutex<RegistroOrigens>;

fn chave(texto: &str) -> String {
    util::sha256_hex(texto.as_bytes())
}

impl RegistroOrigens {
    fn total(&self) -> usize {
        self.por_texto.values().map(Vec::len).sum()
    }

    fn podar(&mut self, agora: Instant) {
        self.por_texto.retain(|_, l| {
            l.retain(|o| o.expira > agora);
            !l.is_empty()
        });
        while self.total() >= TETO {
            let Some((k, id)) = self
                .por_texto
                .iter()
                .flat_map(|(k, l)| l.iter().map(move |o| (k, o)))
                .min_by_key(|(_, o)| o.expira)
                .map(|(k, o)| (k.clone(), o.id))
            else {
                break;
            };
            if let Some(l) = self.por_texto.get_mut(&k) {
                l.retain(|o| o.id != id);
                if l.is_empty() {
                    self.por_texto.remove(&k);
                }
            }
        }
    }
}

/// O `de_conversa` do contrato a partir do remetente do domínio; `None` quando o remetente não é
/// uma conversa do Orquestrador (sem `tipo`).
pub fn de_conversa(de: &RemetenteConversa) -> Option<Value> {
    let tipo = de.tipo.as_deref().filter(|t| !t.is_empty())?;
    let mut v = json!({
        "conversa_id": de.conversa_id,
        "troca": de.troca,
        "tipo": tipo,
        "espera_resposta": de.espera_resposta.unwrap_or(false),
        "funcionario_slug": de.funcionario_slug,
    });
    if let Some(t) = de.titulo.as_deref().filter(|t| !t.trim().is_empty()) {
        v["titulo"] = json!(t.chars().take(120).collect::<String>());
    }
    if let Some(a) = de
        .assunto
        .as_deref()
        .map(assunto_limpo)
        .filter(|a| !a.is_empty())
    {
        v["assunto"] = json!(a);
    }
    if !de.retornos.is_empty() {
        v["retornos"] = json!(de.retornos);
    }
    //  P1: no `sem_resposta`, o estado real de quem não respondeu.
    if let Some(e) = de.estado.as_deref().filter(|e| !e.is_empty()) {
        v["estado"] = json!(e);
    }
    Some(v)
}

/// Teto do `assunto` em `de_conversa` (o mesmo da troca).
pub const TETO_ASSUNTO: usize = 160;

/// Largura zero e marcas de direção (U+200B–200F, U+202A–202E, U+2066–2069, U+FEFF).
fn invisivel(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
    )
}

///  item 1: o assunto pronto para a tela: sem caractere de controle nem de direção
/// (vira espaço), espaços juntados, cortado em [`TETO_ASSUNTO`] caracteres.
pub fn assunto_limpo(bruto: &str) -> String {
    let limpo: String = bruto
        .chars()
        .map(|c| {
            if c.is_control() || invisivel(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    limpo
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(TETO_ASSUNTO)
        .collect()
}

/// Registra a origem do `texto` que vai agora à `sessao` de `email`. Na abertura de um sub
/// chat a sessão ainda não existe (`None`): o número devolvido serve para [`vincular`].
/// O mesmo texto para a mesma sessão troca a origem anterior; para outra sessão, convive.
pub fn registrar(
    srv: &Srv,
    email: &str,
    sessao: Option<&str>,
    texto: &str,
    de: Option<&RemetenteConversa>,
) -> Option<u64> {
    let v = de.and_then(de_conversa)?;
    let agora = Instant::now();
    let mut r = travar(&srv.origens_de_conversa);
    r.podar(agora);
    r.proximo += 1;
    let id = r.proximo;
    let lista = r.por_texto.entry(chave(texto)).or_default();
    if let Some(s) = sessao {
        lista.retain(|o| o.sessao.as_deref() != Some(s));
    }
    lista.push(OrigemPendente {
        id,
        email: email.to_owned(),
        sessao: sessao.map(str::to_owned),
        de: v,
        expira: agora + VALIDADE,
        visto_na_fila: false,
        levado_em_turno: false,
    });
    Some(id)
}

/// Fixa a sessão de uma origem registrada sem ela (a abertura devolveu a sessão).
pub fn vincular(srv: &Srv, id: u64, sessao: &str) {
    let mut r = travar(&srv.origens_de_conversa);
    let Some(lista) = r
        .por_texto
        .values_mut()
        .find(|l| l.iter().any(|o| o.id == id))
    else {
        return;
    };
    lista.retain(|o| o.id == id || o.sessao.as_deref() != Some(sessao));
    if let Some(o) = lista.iter_mut().find(|o| o.id == id) {
        o.sessao = Some(sessao.to_owned());
    }
}

/// O `de_conversa` registrado para `texto` na `sessao` de `dono` (a pessoa dona da sessão).
/// Vale o registro desta sessão; sem ele, um único registro ainda sem sessão da mesma pessoa
/// (a abertura cujo primeiro turno chegou antes da resposta), que fica então vinculado a ela.
/// Dois sem sessão com o mesmo texto: nenhum (não se adivinha qual é qual).
///  P3: o registro achado guarda por onde foi visto (`visto`).
fn achar(srv: &Srv, dono: &str, sessao: &str, texto: &str, visto: Visto) -> Option<Value> {
    let n = srv.nucleo()?;
    let email = n.areas_srv.resolver_identidade_sync(dono).ok()?.email;
    let agora = Instant::now();
    let mut r = travar(&srv.origens_de_conversa);
    let lista = r.por_texto.get_mut(&chave(texto))?;
    let da_pessoa = |o: &OrigemPendente| o.expira > agora && o.email.eq_ignore_ascii_case(&email);
    let marcar = |o: &mut OrigemPendente| match visto {
        Visto::Fila => o.visto_na_fila = true,
        Visto::Turno => o.levado_em_turno = true,
    };
    if let Some(o) = lista
        .iter_mut()
        .find(|o| da_pessoa(o) && o.sessao.as_deref() == Some(sessao))
    {
        marcar(o);
        return Some(o.de.clone());
    }
    let mut soltas = lista
        .iter_mut()
        .filter(|o| da_pessoa(o) && o.sessao.is_none());
    let o = soltas.next()?;
    if soltas.next().is_some() {
        return None;
    }
    o.sessao = Some(sessao.to_owned());
    marcar(o);
    Some(o.de.clone())
}

fn dono_da_sessao(srv: &Srv, sessao: &str) -> Option<String> {
    let s: Value = srv
        .banco
        .ler(crate::banco::SESSOES, sessao)
        .ok()
        .flatten()?;
    s["dono_sessao"].as_str().map(str::to_owned)
}

/// Põe `de_conversa` nos itens `colega` de uma fila (`{itens: [...]}`) da sessão.
pub fn anotar_fila(srv: &Srv, sessao: &str, fila: &mut Value) {
    let Some(itens) = fila.get_mut("itens").and_then(Value::as_array_mut) else {
        return;
    };
    if !itens.iter().any(|i| i["origem"] == "colega") {
        return;
    }
    let Some(dono) = dono_da_sessao(srv, sessao) else {
        return;
    };
    for it in itens.iter_mut().filter(|i| i["origem"] == "colega") {
        if let Some(t) = it["texto"].as_str()
            && let Some(de) = achar(srv, &dono, sessao, t, Visto::Fila)
        {
            it["de_conversa"] = de;
        }
    }
}

/// No canal, antes de gravar o lote: `turno.inicio` com `origem: "colega"` e `fila.mudou`
/// ganham `de_conversa` quando o texto bate com uma entrega registrada da mesma pessoa.
pub fn anotar_evento(srv: &Srv, ev: &mut Value) {
    let Some(sessao) = ev["sessao"].as_str().map(str::to_owned) else {
        return;
    };
    match ev["nome"].as_str() {
        Some("turno.inicio") => {
            let d = &ev["dados"];
            if d["origem"] != "colega" {
                return;
            }
            let Some(texto) = d["pedido"]["texto"].as_str().map(str::to_owned) else {
                return;
            };
            let Some(dono) = dono_da_sessao(srv, &sessao) else {
                return;
            };
            if let Some(de) = achar(srv, &dono, &sessao, &texto, Visto::Turno)
                && let Some(obj) = ev["dados"].as_object_mut()
            {
                obj.insert("de_conversa".to_owned(), de);
            }
        }
        Some("fila.mudou") => anotar_fila(srv, &sessao, &mut ev["dados"]),
        Some("sessao.info") => {
            let ej = &ev["dados"]["entrar_ja"];
            if ej["origem"] != "colega" {
                return;
            }
            let Some(texto) = ej["texto"].as_str().map(str::to_owned) else {
                return;
            };
            let Some(dono) = dono_da_sessao(srv, &sessao) else {
                return;
            };
            if let Some(de) = achar(srv, &dono, &sessao, &texto, Visto::Fila)
                && let Some(obj) = ev["dados"]["entrar_ja"].as_object_mut()
            {
                obj.insert("de_conversa".to_owned(), de);
            }
        }
        _ => {}
    }
}

/// Os itens da fila no projetado da sessão (as duas formas do `fila.mudou`).
fn itens_da_fila(sess: &Value) -> &[Value] {
    sess["fila"]["itens"]
        .as_array()
        .or_else(|| sess["fila"]["fila"]["itens"].as_array())
        .map(Vec::as_slice)
        .unwrap_or_default()
}

///  item 3: o item da fila que veio de outra conversa não é texto da pessoa; `editar`
/// recusa (sobra `tirar`, que descarta). Pelo projetado da sessão (`fila.mudou`).
pub fn item_de_colega(sess: &Value, item: &str) -> bool {
    itens_da_fila(sess)
        .iter()
        .any(|i| i["item"] == item && i["origem"] == "colega")
}

///  P3: o que a fila da sessão diz, no fim de um turno, das trocas entregues a ela.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilaNoFimDoTurno {
    /// Passaram pela fila e saíram dela sem `turno.inicio` próprio: o nó as absorveu no turno
    /// que acabou, então a resposta final dele é a delas.
    pub absorvidas: Vec<i64>,
    /// Seguem na fila: esperam o turno delas.
    pub na_fila: Vec<i64>,
    /// Há item de outra conversa (`colega`) na fila sem registro (serviço reiniciado): não se
    /// sabe de que troca é.
    pub colega_sem_registro: bool,
}

///  P3: pelo registro de origem desta sessão (a chave por sessão do), quais trocas
/// o turno que acabou absorveu e quais seguem na fila. Só conta o que o registro viu: registro
/// perdido não vira "absorvida" (a troca fica para o prazo de resposta, P1). As absorvidas
/// saem marcadas como levadas (um turno só responde por elas).
pub fn fila_no_fim_do_turno(
    srv: &Srv,
    email: &str,
    sessao: &str,
    sess: &Value,
) -> FilaNoFimDoTurno {
    let itens = itens_da_fila(sess);
    let chaves_na_fila: std::collections::HashSet<String> = itens
        .iter()
        .filter_map(|i| i["texto"].as_str())
        .map(chave)
        .collect();
    let agora = Instant::now();
    let mut r = travar(&srv.origens_de_conversa);
    let mut out = FilaNoFimDoTurno::default();
    let colegas_na_fila: Vec<String> = itens
        .iter()
        .filter(|i| i["origem"] == "colega")
        .filter_map(|i| i["texto"].as_str())
        .map(chave)
        .collect();
    for (k, lista) in &mut r.por_texto {
        let na_fila = chaves_na_fila.contains(k);
        for o in lista.iter_mut().filter(|o| {
            o.expira > agora
                && o.sessao.as_deref() == Some(sessao)
                && o.email.eq_ignore_ascii_case(email)
        }) {
            let Some(troca) = o.de["troca"].as_i64() else {
                continue;
            };
            if na_fila {
                out.na_fila.push(troca);
            } else if o.visto_na_fila && !o.levado_em_turno {
                o.levado_em_turno = true;
                out.absorvidas.push(troca);
            }
        }
    }
    out.colega_sem_registro = colegas_na_fila.iter().any(|k| {
        !r.por_texto.get(k).is_some_and(|l| {
            l.iter().any(|o| {
                o.expira > agora
                    && o.sessao.as_deref() == Some(sessao)
                    && o.email.eq_ignore_ascii_case(email)
            })
        })
    });
    out.absorvidas.sort_unstable();
    out.absorvidas.dedup();
    out.na_fila.sort_unstable();
    out.na_fila.dedup();
    out
}
