//! Comentário confiável canônico do `.minisig` (`C8-06.3`):
//! `produto=… versao=… versao_seq=… canal=… sha256=…`.
//!
//! O parser estrito saiu de `TrustedCommentCanonica::parsear`
//! (`nucleo_redesenho::atualizacao_p11::manifesto`, `D2-C`) sem mudar uma mensagem; lá ele
//! agora chama este. A ligação com o manifesto (`de_manifesto`, `conferir_contra_manifesto`)
//! continua lá.

use nucleo_recusa::Recusa;

use crate::CanalAtualizacao;
use crate::base::{eh_hex_exato, tem_sinal_m73};

/// Campos do comentário confiável, já validados.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComentarioConfiavel {
    pub produto: String,
    pub versao: String,
    pub versao_seq: i64,
    pub canal: CanalAtualizacao,
    pub sha256: String,
}

impl ComentarioConfiavel {
    pub fn formatar(&self) -> String {
        format!(
            "produto={} versao={} versao_seq={} canal={} sha256={}",
            self.produto,
            self.versao,
            self.versao_seq,
            self.canal.como_str(),
            self.sha256
        )
    }

    /// Parseia estritamente os `5` pares `k=v` obrigatórios separados por espaço ASCII único (`' '`),
    /// sem extras, duplicatas, omissões, TAB/whitespace Unicode ou `versao_seq` não-canônico (`#11`).
    pub fn parsear(bruto: &str) -> Result<Self, Recusa> {
        if tem_sinal_m73(bruto)
            || bruto.contains('\n')
            || bruto.contains('\r')
            || bruto.contains('\t')
            || bruto.chars().any(|c| c.is_whitespace() && c != ' ')
        {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: trusted comment contém controles ou whitespace não-canônico",
            ));
        }
        let tokens: Vec<&str> = bruto.split(' ').collect();
        if tokens.len() != 5 || tokens.iter().any(|t| t.is_empty()) {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: trusted comment deve conter exatamente 5 pares canônicos separados por espaço único",
            ));
        }

        let mut produto: Option<String> = None;
        let mut versao: Option<String> = None;
        let mut versao_seq: Option<i64> = None;
        let mut canal: Option<CanalAtualizacao> = None;
        let mut sha256: Option<String> = None;

        for tok in tokens {
            let Some((k, v)) = tok.split_once('=') else {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.assinatura_invalida: par malformado no trusted comment",
                ));
            };
            if v.is_empty() {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.assinatura_invalida: valor vazio no trusted comment",
                ));
            }
            match k {
                "produto" => {
                    if produto.replace(v.to_owned()).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo produto duplicado no trusted comment",
                        ));
                    }
                }
                "versao" => {
                    if versao.replace(v.to_owned()).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo versao duplicado no trusted comment",
                        ));
                    }
                }
                "versao_seq" => {
                    if !v.bytes().all(|b| b.is_ascii_digit()) || v.starts_with('0') {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: versao_seq deve ser inteiro positivo canônico sem sinal nem zero à esquerda",
                        ));
                    }
                    let parsed = v.parse::<i64>().map_err(|_| {
                        Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: versao_seq inválido no trusted comment",
                        )
                    })?;
                    if parsed < 1 {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: versao_seq deve ser >= 1",
                        ));
                    }
                    if versao_seq.replace(parsed).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo versao_seq duplicado no trusted comment",
                        ));
                    }
                }
                "canal" => {
                    let c = CanalAtualizacao::de_str(v).ok_or_else(|| {
                        Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: canal inválido no trusted comment",
                        )
                    })?;
                    if canal.replace(c).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo canal duplicado no trusted comment",
                        ));
                    }
                }
                "sha256" => {
                    if !eh_hex_exato(v, 64, true) {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: sha256 inválido no trusted comment",
                        ));
                    }
                    if sha256.replace(v.to_owned()).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo sha256 duplicado no trusted comment",
                        ));
                    }
                }
                _ => {
                    return Err(Recusa::nova(
                        422,
                        "atualizacao.assinatura_invalida: campo desconhecido no trusted comment",
                    ));
                }
            }
        }

        match (produto, versao, versao_seq, canal, sha256) {
            (Some(produto), Some(versao), Some(versao_seq), Some(canal), Some(sha256)) => {
                Ok(Self {
                    produto,
                    versao,
                    versao_seq,
                    canal,
                    sha256,
                })
            }
            _ => Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: trusted comment incompleto",
            )),
        }
    }
}
