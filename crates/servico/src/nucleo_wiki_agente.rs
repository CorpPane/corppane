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
//! - (rotina `so-wiki-ingerir`, Leo dúvida 102263): as ações da ingestão em 2 passos e da
//!   fila de Revisão do Orquestrador de hoje (`ingerir`, `ingestao_atualizar`, `revarrer`,
//!   `salvar_pagina`, `adicionar_fonte`, `capturar_url`, `apagar_pagina`, `criar_revisao`,
//!   `resolver_revisao`; `revisoes` lê) vão às funções do domínio que a tela já usa, com a mesma
//!   trava de escrita do `escrever` (dona da sessão) e a mesma auditoria. `ingerir` só abre job
//!   `direto` (desta conversa, fechado por `ingestao_atualizar`) ou `estrutural` (local, na
//!   hora): o modo `agente` dependia de um despachante para a Caixa que o núcleo não tem, e um
//!   job `na_fila` sem ninguém para pegá-lo seria sucesso falso.

use nucleo_arquivos_eventos::drive::ChamadorArea;
use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_equipe::empresa::ServicoEquipe;
use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::ContextoChamadaMcp;
use nucleo_wiki::wiki::{
    ArquivoLidoWiki, EntradaAtualizarIngestao, EntradaBuscarWiki, EntradaCriarRevisao,
    EntradaFonteTexto, EntradaIngerir, PessoaWiki, ServicoWiki, TEXTO_CHAT_MAX, cercar_wiki,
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

fn inteiro(args: &Value, k: &str) -> Option<i64> {
    args.get(k).and_then(Value::as_i64).filter(|n| *n > 0)
}

fn sim(args: &Value, k: &str) -> bool {
    args.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// Lista de textos (vazios fora); `None` sem o campo.
fn lista(args: &Value, k: &str) -> Option<Vec<String>> {
    args.get(k).and_then(Value::as_array).map(|a| {
        a.iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect()
    })
}

fn em_json(v: &impl serde::Serialize) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".to_owned())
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

impl Contexto<'_> {
    /// `revisoes` (e o `revisar` do esquema): a fila de Revisão, só leitura.
    pub(crate) async fn revisoes(&self) -> Result<String, Recusa> {
        let estado = texto(self.args, "estado").unwrap_or_else(|| "aberta".to_owned());
        let tipo = texto(self.args, "tipo");
        let limite = self
            .args
            .get("limite")
            .and_then(Value::as_i64)
            .unwrap_or(50)
            .clamp(1, 50);
        let r = self
            .wiki
            .listar_revisoes_na_area(
                self.ac,
                self.pw,
                self.projeto,
                &estado,
                tipo.as_deref(),
                limite,
                self.t,
            )
            .await?;
        Ok(em_json(&r))
    }

    /// `lint`: só leitura; com `reconstruir_index` ou `abrir_revisoes` grava, e pede a dona.
    pub(crate) async fn lint(
        &self,
        equipe: &ServicoEquipe,
        vinculo: &VinculoSrv,
        ctx: &ContextoChamadaMcp,
    ) -> Result<String, Recusa> {
        let reconstruir = sim(self.args, "reconstruir_index");
        let abrir = sim(self.args, "abrir_revisoes");
        if reconstruir || abrir {
            exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
        }
        let r = self
            .wiki
            .rodar_lint_na_area(self.ac, self.pw, self.projeto, reconstruir, abrir, self.t)
            .await?;
        if reconstruir || abrir {
            self.wiki
                .anotar_pelo_agente(
                    self.pw,
                    ctx.conversa_id,
                    "wiki-agente-lint",
                    &r.projeto,
                    self.t,
                )
                .await?;
        }
        Ok(em_json(&r))
    }

    /// As ações que gravam: a dona da sessão, o domínio na área da conversa e a
    /// auditoria `wiki-agente-<ação>`. `acao` é uma das que o despacho manda para cá.
    pub(crate) async fn gravar(
        &self,
        acao: &str,
        equipe: &ServicoEquipe,
        vinculo: &VinculoSrv,
        ctx: &ContextoChamadaMcp,
    ) -> Result<String, Recusa> {
        let (resposta, alvo) = match acao {
            "ingerir" => {
                let modo = texto(self.args, "modo").unwrap_or_else(|| "direto".to_owned());
                if !matches!(modo.as_str(), "direto" | "estrutural") {
                    return Err(Recusa::entrada_invalida(
                        "modo de ingestão: \"direto\" (o job é desta conversa; feche com \
                         ingestao_atualizar) ou \"estrutural\" (índice local na hora).",
                    ));
                }
                exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
                let entrada = EntradaIngerir {
                    fonte_id: inteiro(self.args, "fonte_id"),
                    caminho_fonte: texto(self.args, "caminho"),
                    modo,
                    funcionario: None,
                    forcar: sim(self.args, "forcar"),
                };
                let r = self
                    .wiki
                    .enfileirar_ingestao_na_area(self.ac, self.pw, self.projeto, entrada, self.t)
                    .await?;
                let alvo = format!("#{} {}", r.ingestao.id, r.ingestao.caminho_fonte);
                (em_json(&r), alvo)
            }
            "ingestao_atualizar" => {
                let (Some(id), Some(estado)) = (
                    inteiro(self.args, "ingestao_id"),
                    texto(self.args, "estado"),
                ) else {
                    return Err(Recusa::entrada_invalida(
                        "Informe \"ingestao_id\" e \"estado\".",
                    ));
                };
                exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
                let entrada = EntradaAtualizarIngestao {
                    estado,
                    analise_resumo: self
                        .args
                        .get("analise_resumo")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    paginas_geradas: lista(self.args, "paginas_geradas"),
                    erro: texto(self.args, "erro"),
                };
                let r = self
                    .wiki
                    .atualizar_ingestao_na_area(self.ac, self.pw, self.projeto, id, entrada, self.t)
                    .await?;
                let alvo = format!("#{} {}", r.id, r.estado);
                (em_json(&r), alvo)
            }
            "revarrer" => {
                exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
                let r = self
                    .wiki
                    .revarrer_projeto_na_area(self.ac, self.pw, self.projeto, self.t)
                    .await?;
                let mut v = serde_json::to_value(&r).unwrap_or_else(|_| json!({}));
                if let Some(o) = v.as_object_mut() {
                    o.insert("ok".to_owned(), json!(true));
                    o.insert("projeto".to_owned(), json!(self.projeto));
                }
                (em_json(&v), self.projeto.unwrap_or("padrao").to_owned())
            }
            "adicionar_fonte" => {
                let conteudo = self
                    .args
                    .get("conteudo")
                    .and_then(Value::as_str)
                    .filter(|c| !c.trim().is_empty())
                    .ok_or_else(|| {
                        Recusa::entrada_invalida("Informe \"conteudo\" para adicionar fonte.")
                    })?;
                exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
                let entrada = EntradaFonteTexto {
                    caminho: texto(self.args, "caminho"),
                    titulo: texto(self.args, "titulo"),
                    conteudo: conteudo.to_owned(),
                    origem: "chat".to_owned(),
                    url_origem: texto(self.args, "url").unwrap_or_default(),
                    ingerir: Some(texto(self.args, "ingerir").unwrap_or_else(|| "nao".to_owned())),
                };
                let r = self
                    .wiki
                    .adicionar_fonte_texto_na_area(
                        self.ac,
                        self.pw,
                        self.projeto,
                        entrada,
                        None,
                        false,
                        self.t,
                    )
                    .await?;
                let alvo = format!("{}:{}", r.projeto, r.fonte.caminho);
                (em_json(&r), alvo)
            }
            "capturar_url" => {
                let url = texto(self.args, "url").ok_or_else(|| {
                    Recusa::entrada_invalida("Informe \"url\" para capturar página web.")
                })?;
                exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
                let r = self
                    .wiki
                    .capturar_url_fonte_na_area(
                        self.ac,
                        self.pw,
                        self.projeto,
                        &url,
                        "",
                        Some(texto(self.args, "ingerir").unwrap_or_else(|| "nao".to_owned())),
                        self.t,
                    )
                    .await?;
                let alvo = format!("{}:{}", r.projeto, r.fonte.caminho);
                (em_json(&r), alvo)
            }
            "apagar_pagina" => {
                let caminho = texto(self.args, "caminho").ok_or_else(|| {
                    Recusa::entrada_invalida("Informe \"caminho\" para apagar página.")
                })?;
                exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
                let r = self
                    .wiki
                    .apagar_pagina_na_area(self.ac, self.pw, self.projeto, &caminho, self.t)
                    .await?;
                let alvo = r.removida.clone();
                (em_json(&r), alvo)
            }
            "criar_revisao" => {
                let titulo = texto(self.args, "titulo").ok_or_else(|| {
                    Recusa::entrada_invalida("Informe \"titulo\" para criar revisão.")
                })?;
                exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
                let entrada = EntradaCriarRevisao {
                    tipo: texto(self.args, "tipo").unwrap_or_else(|| "lacuna".to_owned()),
                    titulo,
                    detalhe: texto(self.args, "detalhe").unwrap_or_default(),
                    acao_sugerida: texto(self.args, "acao_sugerida")
                        .unwrap_or_else(|| "atualizar".to_owned()),
                    paginas: lista(self.args, "paginas").unwrap_or_default(),
                    consultas: lista(self.args, "consultas").unwrap_or_default(),
                    origem: "agente".to_owned(),
                };
                let r = self
                    .wiki
                    .criar_revisao_na_area(self.ac, self.pw, self.projeto, entrada, self.t)
                    .await?;
                let alvo = format!("#{} {}", r.id, r.tipo);
                (em_json(&r), alvo)
            }
            "resolver_revisao" => {
                let id = inteiro(self.args, "revisao_id")
                    .ok_or_else(|| Recusa::entrada_invalida("Informe \"revisao_id\"."))?;
                let estado = texto(self.args, "estado").unwrap_or_else(|| "resolvida".to_owned());
                let resolucao = texto(self.args, "resolucao").unwrap_or_default();
                exigir_dona_da_sessao(equipe, vinculo, ctx).await?;
                self.wiki
                    .resolver_revisao_na_area(
                        self.ac,
                        self.pw,
                        self.projeto,
                        id,
                        &estado,
                        &resolucao,
                        self.t,
                    )
                    .await?;
                let v = json!({ "ok": true, "revisao_id": id, "estado": estado });
                (em_json(&v), format!("#{id} {estado}"))
            }
            outra => {
                return Err(Recusa::entrada_invalida(format!(
                    "Ação de escrita da Wiki desconhecida: {}",
                    cortar_chars(outra, 40, false)
                )));
            }
        };
        self.wiki
            .anotar_pelo_agente(
                self.pw,
                ctx.conversa_id,
                &format!("wiki-agente-{acao}"),
                &cortar_chars(&alvo, 300, true),
                self.t,
            )
            .await?;
        Ok(resposta)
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
