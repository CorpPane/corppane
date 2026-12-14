//!  item 5: `orq_wiki` `ler`, `buscar` e `escrever` para o agente de uma conversa.
//!
//! - Escopo: o chamador é a conversa (`chamador_da_conversa`: a área de trabalho dela e a conta
//!   da dona); o domínio da Wiki resolve o projeto só entre os que essa área lê (escrever pede
//!   escrita na área).
//! - Cerca: o texto vindo da Wiki volta entre `<conteudo-de-wiki …>` com o aviso de dado
//!   (`cercar_wiki`, o mesmo do Orquestrador de hoje), e os atributos da marca vão limpos.
//! - Identidade: `escrever` só pela pessoa dona da sessão da conversa chamadora (a sessão
//!   existe, é desta conversa, e o dono dela resolve para o mesmo e-mail do chamador).
//! - Auditoria: as três ações deixam `wiki-agente-<ação>` no `registro` com o número da
//!   conversa (o salvar deixa também o `wiki-pagina-salvar` do domínio).

use nucleo_arquivos_eventos::drive::ChamadorArea;
use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_equipe::empresa::ServicoEquipe;
use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::ContextoChamadaMcp;
use nucleo_wiki::wiki::{
    ArquivoLidoWiki, EntradaBuscarWiki, PessoaWiki, ServicoWiki, TEXTO_CHAT_MAX, cercar_wiki,
};
use serde_json::{Value, json};

use crate::servidores_rotas::VinculoSrv;

/// Teto de resultados de `buscar` pedido pelo agente.
const MAX_LIMITE_BUSCA: u64 = 50;

fn texto(args: &Value, k: &str) -> Option<String> {
    args.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Valor seguro para atributo da marca: sem aspas, sinais de marca nem controle.
fn atributo(s: &str) -> String {
    let limpo: String = s
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '"' | '<' | '>' | '&') {
                ' '
            } else {
                c
            }
        })
        .collect();
    cortar_chars(limpo.trim(), 200, true)
}

fn cortado_para_chat(s: &str) -> String {
    if s.chars().count() > TEXTO_CHAT_MAX {
        format!(
            "{}\n…[cortado no limite do chat; leia o resto no disco]",
            cortar_chars(s, TEXTO_CHAT_MAX, false)
        )
    } else {
        s.to_owned()
    }
}

/// O texto de `ler`: o cabeçalho (do servidor) fora; o conteúdo da Wiki cercado.
pub(crate) fn texto_lido(r: &ArquivoLidoWiki) -> String {
    let cab = match (&r.pagina, &r.fonte) {
        (Some(p), _) => format!(
            "Página: {} ({} · tipo={} · {} palavras)\nNo disco: {}\nFontes: {}\nBacklinks: {}",
            r.caminho,
            atributo(&p.titulo),
            atributo(&p.tipo),
            p.palavras,
            r.no_disco.display(),
            if p.fontes.is_empty() {
                "(nenhuma)".to_owned()
            } else {
                p.fontes.join(", ")
            },
            if r.backlinks.is_empty() {
                "(nenhum)".to_owned()
            } else {
                r.backlinks
                    .iter()
                    .map(|b| b.caminho.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
        (None, Some(f)) => format!(
            "Fonte: {} ({} · estado={})\nNo disco: {}",
            r.caminho,
            atributo(&f.titulo),
            f.estado,
            r.no_disco.display()
        ),
        (None, None) => format!("Arquivo: {}\nNo disco: {}", r.caminho, r.no_disco.display()),
    };
    match &r.conteudo {
        None => format!("{cab}\n{}", r.aviso.as_deref().unwrap_or_default()),
        Some(c) => format!(
            "{cab}\n\n{}",
            cercar_wiki(
                &atributo(&r.projeto),
                &atributo(&r.caminho),
                &cortado_para_chat(c)
            )
        ),
    }
}

/// O pedido de `orq_wiki` de uma conversa: a Wiki, o chamador preso à área da conversa, a
/// pessoa, o projeto pedido (ou o padrão legível) e os argumentos.
pub(crate) struct Contexto<'a> {
    pub wiki: &'a ServicoWiki,
    pub ac: &'a ChamadorArea,
    pub pw: &'a PessoaWiki,
    pub projeto: Option<&'a str>,
    pub args: &'a Value,
    pub t: i64,
}

impl Contexto<'_> {
    pub(crate) async fn ler(&self, conversa_id: i64) -> Result<String, Recusa> {
        let caminho = texto(self.args, "caminho").ok_or_else(|| {
            Recusa::entrada_invalida("Informe \"caminho\" para ler uma página ou fonte do Wiki.")
        })?;
        let r = self
            .wiki
            .ler_arquivo_na_area(self.ac, self.pw, self.projeto, &caminho, self.t)
            .await?;
        self.wiki
            .anotar_pelo_agente(
                self.pw,
                conversa_id,
                "wiki-agente-ler",
                &format!("{}:{}", r.projeto, r.caminho),
                self.t,
            )
            .await?;
        Ok(texto_lido(&r))
    }

    pub(crate) async fn buscar(&self, conversa_id: i64) -> Result<String, Recusa> {
        let consulta = texto(self.args, "consulta")
            .ok_or_else(|| Recusa::entrada_invalida("Informe \"consulta\" para buscar no Wiki."))?;
        let limite = self
            .args
            .get("limite")
            .and_then(Value::as_u64)
            .unwrap_or(10)
            .clamp(1, MAX_LIMITE_BUSCA);
        let r = self
            .wiki
            .buscar_na_area(
                self.ac,
                self.pw,
                self.projeto,
                EntradaBuscarWiki {
                    q: consulta.clone(),
                    limite: usize::try_from(limite).unwrap_or(10),
                    expandir_grafo: true,
                    orcamento_tokens: 10_000,
                    incluir_fontes: false,
                },
                self.t,
            )
            .await?;
        self.wiki
            .anotar_pelo_agente(
                self.pw,
                conversa_id,
                "wiki-agente-buscar",
                &format!("{}:{}", r.projeto, cortar_chars(&consulta, 80, true)),
                self.t,
            )
            .await?;
        // Títulos, trechos e citações vêm das páginas: tudo dentro da cerca.
        let cab = serde_json::to_string_pretty(&json!({
            "projeto": r.projeto,
            "modo": r.modo,
            "totalDiretos": r.total_diretos,
            "totalExpandidosGrafo": r.total_expandidos_grafo,
            "resultados": r.resultados,
            "fontesEncontradas": r.fontes_encontradas,
            "citacoes": r.citacoes,
        }))
        .unwrap_or_else(|_| "{}".to_owned());
        let corpo = if r.contexto_numerado.is_empty() {
            cab
        } else {
            format!("{cab}\n\n{}", r.contexto_numerado)
        };
        Ok(cercar_wiki(
            &atributo(&r.projeto),
            &atributo(&format!("busca:{}", cortar_chars(&consulta, 40, false))),
            &cortado_para_chat(&corpo),
        ))
    }

    pub(crate) async fn escrever(
        &self,
        equipe: &ServicoEquipe,
        vinculo: &VinculoSrv,
        ctx: &ContextoChamadaMcp,
    ) -> Result<String, Recusa> {
        let falta = || {
            Recusa::entrada_invalida("Informe \"caminho\" e \"conteudo\" para escrever a página.")
        };
        let caminho = texto(self.args, "caminho").ok_or_else(falta)?;
        let conteudo = self
            .args
            .get("conteudo")
            .and_then(Value::as_str)
            .filter(|c| !c.trim().is_empty())
            .ok_or_else(falta)?;
        let nota = texto(self.args, "nota").unwrap_or_default();
        exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
        let pag = self
            .wiki
            .salvar_pagina_na_area(
                self.ac,
                self.pw,
                self.projeto,
                &caminho,
                conteudo,
                &nota,
                self.t,
            )
            .await?;
        self.wiki
            .anotar_pelo_agente(
                self.pw,
                ctx.conversa_id,
                "wiki-agente-escrever",
                &format!("{}:{}", self.projeto.unwrap_or("padrao"), pag.caminho),
                self.t,
            )
            .await?;
        Ok(serde_json::to_string_pretty(&json!({
            "ok": true,
            "caminho": pag.caminho,
            "titulo": pag.titulo,
            "tipo": pag.tipo,
        }))
        .unwrap_or_else(|_| "{\"ok\":true}".to_owned()))
    }
}

/// A pessoa por trás do chamador é a dona da sessão desta conversa?
async fn exigir_dona_da_sessao(
    equipe: &ServicoEquipe,
    vinculo: &VinculoSrv,
    ctx: &ContextoChamadaMcp,
) -> Result<(), Recusa> {
    let recusa = || {
        Recusa::proibido(
            "Escrever na Wiki pelo agente pede a pessoa dona da sessão desta conversa: nada foi gravado.",
        )
    };
    let email = ctx.email.trim().to_ascii_lowercase();
    let origem = equipe.conversa_do_chat(&email, ctx.conversa_id).await?;
    let sessao = origem
        .sessao
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(recusa)?;
    let srv = vinculo
        .get()
        .and_then(std::sync::Weak::upgrade)
        .ok_or_else(|| Recusa::indisponivel("Servidor ainda não iniciado."))?;
    let sess: Value = srv
        .banco
        .ler(crate::banco::SESSOES, &sessao)
        .ok()
        .flatten()
        .ok_or_else(recusa)?;
    let dono = sess["dono_sessao"].as_str().ok_or_else(recusa)?;
    let n = srv
        .nucleo()
        .ok_or_else(|| Recusa::indisponivel("Núcleo indisponível."))?;
    let ident = n
        .areas_srv
        .resolver_identidade_sync(dono)
        .map_err(|_| recusa())?;
    if ident.email.eq_ignore_ascii_case(&email) {
        Ok(())
    } else {
        Err(recusa())
    }
}
