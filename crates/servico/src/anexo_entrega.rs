//! Entrega ao nó dos anexos que a pessoa mandou num pedido (`anexos_ids`).
//!
//! O arquivo está na pasta de dados do servidor; o agente roda no nó, que pode ser outra
//! máquina. O servidor manda o arquivo em fatias com `sessao.anexo_gravar` (contrato do motor,
//! revisão 8) e o pedido segue com `arquivo_na_pasta` apontando para o caminho que o nó
//! devolveu.
//!
//! Quando a entrega não acontece (nó anterior à revisão 8, pasta de trabalho que não aceita
//! gravação, sem espaço, arquivo acima do teto, transferência que falhou), o pedido **não** é
//! recusado: o anexo vai como nota de texto dizendo ao agente que o conteúdo não chegou, com
//! `entregue: false` e o `motivo`, e a tela mostra isso no selo. Nada finge entrega.
//!
//! Tetos conferidos aqui antes de mandar (o nó confere de novo ao receber): 100 MiB por
//! arquivo, 10 arquivos e 200 MiB por pedido. O de 1 GiB por sessão é do nó, que é quem vê a
//! pasta.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use motor_contrato::contrato as ct;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::Srv;
use crate::api::ErroApi;
use crate::banco::NOS;
use crate::comandos::{self, Resultado};
use crate::m1_midias::AnexoDoPedido;

/// Prazo de cada passo da transferência (um `inicio`, uma fatia ou o `fim`).
const PRAZO_PASSO: Duration = Duration::from_secs(60);

/// Por que um anexo não chegou ao agente. `motivo` vai no item do pedido e a tela o traduz;
/// `frase` entra na nota que o agente lê.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NaoEntregue {
    pub(crate) motivo: &'static str,
    pub(crate) frase: &'static str,
    /// Verdadeiro quando o motivo vale para todos os anexos do pedido (não adianta tentar os
    /// outros: o nó não aceita o comando, a pasta não aceita gravação, acabou o espaço).
    pub(crate) para_todos: bool,
}

const NO_SEM_SUPORTE: NaoEntregue = NaoEntregue {
    motivo: "no_sem_suporte",
    frase: "o computador onde o agente roda ainda não recebe anexos",
    para_todos: true,
};
const PASTA_INDISPONIVEL: NaoEntregue = NaoEntregue {
    motivo: "pasta_indisponivel",
    frase: "a pasta de trabalho não aceita a gravação do anexo",
    para_todos: true,
};
const SEM_ESPACO: NaoEntregue = NaoEntregue {
    motivo: "sem_espaco",
    frase: "não há espaço para o anexo na pasta de trabalho",
    para_todos: true,
};
const GRANDE_DEMAIS: NaoEntregue = NaoEntregue {
    motivo: "grande_demais",
    frase: "o arquivo passa do tamanho que pode ser entregue",
    para_todos: false,
};
const FALHA: NaoEntregue = NaoEntregue {
    motivo: "falha_na_entrega",
    frase: "a transferência falhou",
    para_todos: false,
};

/// Código de erro do nó virado em motivo. O que não é conhecido é falha só deste arquivo.
pub(crate) fn motivo_do_no(codigo: &str) -> NaoEntregue {
    if codigo == ct::COMANDO_DESCONHECIDO.codigo {
        NO_SEM_SUPORTE
    } else if codigo == ct::ANEXO_PASTA_INDISPONIVEL.codigo {
        PASTA_INDISPONIVEL
    } else if codigo == ct::ANEXO_SEM_ESPACO.codigo {
        SEM_ESPACO
    } else if codigo == ct::ANEXO_GRANDE_DEMAIS.codigo {
        GRANDE_DEMAIS
    } else {
        FALHA
    }
}

/// `Some(false)` quando o último `no.estado` do nó não anuncia o comando; `None` quando ainda
/// não há retrato (aí o servidor tenta e o nó antigo responde `contrato.comando_desconhecido`).
fn no_anuncia(srv: &Srv, no: &str) -> Option<bool> {
    let estado = srv
        .banco
        .ler::<crate::canal::No>(NOS, no)
        .ok()
        .flatten()?
        .ultimo_no_estado?;
    Some(recursos_anunciam(&estado))
}

fn recursos_anunciam(estado: &Value) -> bool {
    estado["recursos"]
        .as_array()
        .is_some_and(|r| r.iter().any(|x| x == ct::RECURSO_ANEXO_GRAVAR))
}

/// O que a entrega dos anexos de um pedido deixou.
pub(crate) struct Entrega {
    /// Itens de anexo do pedido, na ordem dos ids.
    pub(crate) itens: Vec<Value>,
    /// Nomes (no nó) dos arquivos que **este** pedido criou. Arquivo que já estava lá por um
    /// pedido anterior não entra: se este pedido for recusado, só o que ele criou é apagado.
    pub(crate) novos: Vec<String>,
}

/// Resolve `anexos_ids`, entrega cada arquivo ao nó e devolve os itens de anexo do pedido, na
/// ordem em que vieram. Erro só quando o pedido é inválido (lista malformada, soma acima do
/// teto) ou o nó não está alcançável; anexo que não pôde ser entregue vira nota, não erro.
pub(crate) async fn anexos_do_pedido(
    srv: &Arc<Srv>,
    pessoa: &str,
    no: &str,
    sessao: &str,
    ids: &Value,
) -> Result<Entrega, ErroApi> {
    let anexos = crate::m1_midias::anexos_por_referencia(srv, pessoa, ids).await?;
    let mut novos = Vec::new();
    if anexos.is_empty() {
        return Ok(Entrega {
            itens: Vec::new(),
            novos,
        });
    }
    let soma: u64 = anexos.iter().map(|a| a.tamanho).sum();
    if soma > ct::ANEXO_MAX_PEDIDO_BYTES {
        return Err(ErroApi::novo(
            413,
            "anexos.grandes_demais",
            "Os anexos deste pedido somam mais de 200 MiB.",
            false,
        ));
    }
    let mut parou = match no_anuncia(srv, no) {
        Some(false) => Some(NO_SEM_SUPORTE),
        _ => None,
    };
    let mut itens = Vec::with_capacity(anexos.len());
    let (mut entregues, mut nao_entregues) = (0u32, 0u32);
    let mut motivos: Vec<&'static str> = Vec::new();
    for a in &anexos {
        let falha = if let Some(m) = parou {
            Some(m)
        } else if a.tamanho > ct::ANEXO_MAX_ARQUIVO_BYTES {
            Some(GRANDE_DEMAIS)
        } else {
            match entregar_ao_no(srv, no, sessao, a).await? {
                Ok(feito) => {
                    itens.push(a.entregue(&feito.caminho));
                    novos.extend(feito.nome_novo);
                    entregues += 1;
                    None
                }
                Err(m) => {
                    if m.para_todos {
                        parou = Some(m);
                    }
                    Some(m)
                }
            }
        };
        if let Some(m) = falha {
            itens.push(a.nao_entregue(m.motivo, m.frase));
            nao_entregues += 1;
            if !motivos.contains(&m.motivo) {
                motivos.push(m.motivo);
            }
        }
    }
    srv.banco.auditar(json!({
        "tipo": "sessao.anexos", "pessoa": pessoa, "sessao": sessao, "no": no,
        "entregues": entregues, "nao_entregues": nao_entregues, "motivos": motivos,
    }));
    Ok(Entrega { itens, novos })
}

/// O pedido foi recusado depois da entrega: apaga do nó o que ele criou (`passo: "apagar"`).
/// Melhor esforço; se o nó não responder, o arquivo fica até a sessão fechar e conta no teto.
pub(crate) async fn desfazer_entrega(srv: &Arc<Srv>, no: &str, sessao: &str, novos: &[String]) {
    if novos.is_empty() {
        return;
    }
    let dados = json!({"sessao": sessao, "passo": "apagar", "nomes": novos});
    let apagou = matches!(passo_do_anexo(srv, no, dados).await, Ok(Ok(_)));
    srv.banco.auditar(json!({
        "tipo": "sessao.anexos_desfeitos", "sessao": sessao, "no": no,
        "arquivos": novos.len(), "apagou": apagou,
    }));
}

/// Um arquivo entregue: o caminho no nó e, quando foi esta entrega que o criou, o nome dele.
struct Entregue {
    caminho: String,
    nome_novo: Option<String>,
}

/// Um passo de `sessao.anexo_gravar`. Fora: nó inalcançável. Dentro: o resultado ou o código
/// de erro que o nó respondeu.
async fn passo_do_anexo(
    srv: &Arc<Srv>,
    no: &str,
    dados: Value,
) -> Result<Result<Value, String>, ErroApi> {
    match comandos::encaminhar(srv, no, ct::RECURSO_ANEXO_GRAVAR, dados, None, PRAZO_PASSO).await? {
        Resultado::Resposta(v) if v["ok"] == true => Ok(Ok(v["resultado"].clone())),
        Resultado::Resposta(v) => Ok(Err(v["erro"]["codigo"]
            .as_str()
            .unwrap_or("no.interno")
            .to_owned())),
        Resultado::EmAndamento { .. } => Ok(Err("no.sem_resposta".to_owned())),
    }
}

/// Lê `tamanho` bytes a partir de `inicio`. `None` quando o arquivo acabou antes (mudou de
/// tamanho depois de conferido).
fn ler_pedaco(arquivo: &File, inicio: u64, tamanho: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut pedaco = vec![0u8; tamanho];
    let mut lido = 0usize;
    while lido < tamanho {
        match arquivo.read_at(&mut pedaco[lido..], inicio + lido as u64) {
            Ok(0) => return Ok(None),
            Ok(n) => lido += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Some(pedaco))
}

/// `sha256` do arquivo, em hexadecimal minúsculo. `None` quando o tamanho lido não é o esperado.
fn sha256_do_arquivo(arquivo: &File, tamanho: u64) -> std::io::Result<Option<String>> {
    let mut contas = Sha256::new();
    let mut em = 0u64;
    while em < tamanho {
        let n = (tamanho - em).min(1024 * 1024) as usize;
        let Some(pedaco) = ler_pedaco(arquivo, em, n)? else {
            return Ok(None);
        };
        contas.update(&pedaco);
        em += n as u64;
    }
    let mut hexa = String::with_capacity(64);
    for b in &contas.finalize()[..] {
        hexa.push_str(&format!("{b:02x}"));
    }
    Ok(Some(hexa))
}

async fn ler_do_disco<T: Send + 'static>(
    f: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T, ErroApi> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ErroApi::interno("anexo_entrega: tarefa de disco interrompida"))?
        .map_err(|e| ErroApi::interno(&format!("anexo_entrega: leitura: {:?}", e.kind())))
}

/// Cancela a transferência no nó. Melhor esforço: o próximo `inicio` da sessão apagaria o
/// parcial de qualquer jeito.
async fn cancelar_no_no(srv: &Arc<Srv>, no: &str, sessao: &str, anexo: &str) {
    let dados = json!({"sessao": sessao, "passo": "cancelar", "anexo": anexo});
    let _ = passo_do_anexo(srv, no, dados).await;
}

/// Entrega um arquivo: `inicio`, fatias em ordem, `fim`. Devolve o caminho no nó.
async fn entregar_ao_no(
    srv: &Arc<Srv>,
    no: &str,
    sessao: &str,
    a: &AnexoDoPedido,
) -> Result<Result<Entregue, NaoEntregue>, ErroApi> {
    let tamanho = a.tamanho;
    if tamanho == 0 {
        return Ok(Err(FALHA));
    }
    let arquivo = a.arquivo.clone();
    let Some(sha256) = ler_do_disco(move || sha256_do_arquivo(&arquivo, tamanho)).await? else {
        return Ok(Err(FALHA));
    };
    let inicio = json!({
        "sessao": sessao, "passo": "inicio", "nome": a.nome, "tamanho": tamanho, "sha256": sha256,
    });
    let r = match passo_do_anexo(srv, no, inicio).await? {
        Ok(r) => r,
        Err(codigo) => return Ok(Err(motivo_do_no(&codigo))),
    };
    let Some(anexo) = r["anexo"].as_str().map(str::to_owned) else {
        return Ok(Err(FALHA));
    };
    let fatia = r["fatia_max"]
        .as_u64()
        .map_or(ct::ANEXO_MAX_FATIA_BYTES, |f| f as usize)
        .clamp(1, ct::ANEXO_MAX_FATIA_BYTES);
    let mut em = 0u64;
    while em < tamanho {
        let n = (tamanho - em).min(fatia as u64) as usize;
        let arquivo = a.arquivo.clone();
        let Some(pedaco) = ler_do_disco(move || ler_pedaco(&arquivo, em, n)).await? else {
            cancelar_no_no(srv, no, sessao, &anexo).await;
            return Ok(Err(FALHA));
        };
        let dados = json!({
            "sessao": sessao, "passo": "fatia", "anexo": anexo, "deslocamento": em,
            "dados_b64": URL_SAFE_NO_PAD.encode(&pedaco),
        });
        drop(pedaco);
        match passo_do_anexo(srv, no, dados).await? {
            Ok(r) if r["recebido"].as_u64() == Some(em + n as u64) => {}
            Ok(_) => {
                cancelar_no_no(srv, no, sessao, &anexo).await;
                return Ok(Err(FALHA));
            }
            Err(codigo) => {
                cancelar_no_no(srv, no, sessao, &anexo).await;
                return Ok(Err(motivo_do_no(&codigo)));
            }
        }
        em += n as u64;
    }
    let fim = json!({"sessao": sessao, "passo": "fim", "anexo": anexo});
    match passo_do_anexo(srv, no, fim).await? {
        Ok(r) => match r["caminho"].as_str() {
            Some(c) if !c.is_empty() && c.len() <= 4096 => Ok(Ok(Entregue {
                caminho: c.to_owned(),
                nome_novo: r["nome"]
                    .as_str()
                    .filter(|_| r["novo"] == true)
                    .map(str::to_owned),
            })),
            _ => Ok(Err(FALHA)),
        },
        Err(codigo) => Ok(Err(motivo_do_no(&codigo))),
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::io::Write;

    #[test]
    fn codigo_do_no_vira_motivo_e_diz_se_vale_para_todos() {
        for (codigo, motivo, para_todos) in [
            ("contrato.comando_desconhecido", "no_sem_suporte", true),
            ("anexo.pasta_indisponivel", "pasta_indisponivel", true),
            ("anexo.sem_espaco", "sem_espaco", true),
            ("anexo.grande_demais", "grande_demais", false),
            ("anexo.resumo_nao_confere", "falha_na_entrega", false),
            ("anexo.fatia_invalida", "falha_na_entrega", false),
            ("sessao.fechada", "falha_na_entrega", false),
            ("no.sem_resposta", "falha_na_entrega", false),
        ] {
            let m = motivo_do_no(codigo);
            assert_eq!((m.motivo, m.para_todos), (motivo, para_todos), "{codigo}");
            assert!(!m.frase.is_empty() && !m.frase.contains(['[', ']']));
        }
    }

    #[test]
    fn no_anuncia_o_comando_pelo_campo_recursos() {
        assert!(recursos_anunciam(
            &json!({"recursos": ["sessao.anexo_gravar"]})
        ));
        assert!(recursos_anunciam(
            &json!({"recursos": ["outro", "sessao.anexo_gravar"]})
        ));
        // Nó da revisão 7: sem o campo.
        assert!(!recursos_anunciam(&json!({"motor": "1.0.0"})));
        assert!(!recursos_anunciam(&json!({"recursos": []})));
        assert!(!recursos_anunciam(
            &json!({"recursos": "sessao.anexo_gravar"})
        ));
    }

    #[test]
    fn resumo_e_pedacos_leem_do_arquivo_aberto() {
        let caminho = std::env::temp_dir().join(format!(
            "servico-anexo-entrega-{}-{}",
            std::process::id(),
            crate::util::agora_unix()
        ));
        let dados: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::File::create(&caminho)
            .unwrap()
            .write_all(&dados)
            .unwrap();
        let f = File::open(&caminho).unwrap();
        let esperado: String = Sha256::digest(&dados)[..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            sha256_do_arquivo(&f, dados.len() as u64)
                .unwrap()
                .as_deref(),
            Some(esperado.as_str())
        );
        assert_eq!(
            ler_pedaco(&f, 2_999_990, 10).unwrap().as_deref(),
            Some(&dados[2_999_990..])
        );
        // O arquivo encolheu depois de conferido: não inventa bytes.
        assert_eq!(ler_pedaco(&f, 2_999_990, 11).unwrap(), None);
        assert_eq!(sha256_do_arquivo(&f, dados.len() as u64 + 1).unwrap(), None);
        let _ = std::fs::remove_file(&caminho);
    }
}
