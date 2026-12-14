use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value};

use crate::erro::Erro;
use crate::js;
use crate::plano::{
    Estado, NoDisco, Plano, TipoItem, juntar, ler_sem_atalho, no_disco, tem_linha, validar_raiz,
};

/// Insere a linha no fim da tabela que vem logo depois do marcador (ou logo depois dele, se não
/// houver tabela). `None` se o marcador não está no texto. Linha já presente: devolve o texto.
pub fn inserir_no_indice(texto: &str, marcador: &str, linha: &str) -> Option<String> {
    let nl = if texto.contains("\r\n") { "\r\n" } else { "\n" };
    if tem_linha(texto, linha) {
        return Some(texto.to_string());
    }
    let mut ls = js::linhas(texto);
    let i = ls.iter().position(|l| js::trim(l) == marcador)?;
    let mut j = i + 1;
    while j < ls.len() && js::trim_inicio(ls[j]).starts_with('|') {
        j += 1;
    }
    ls.insert(j, linha);
    Some(ls.join(nl))
}

/// Acrescenta `chave: valor` ao objeto. Chave que já existe não muda (nem o valor). Se as chaves
/// estavam em ordem (comparação simples de texto), a nova entra no lugar dela; senão, no fim.
pub fn registrar(objeto: &mut Map<String, Value>, chave: &str, valor: Value) {
    if objeto.contains_key(chave) {
        return;
    }
    let chaves = js::chaves(objeto);
    let ordenado = chaves
        .windows(2)
        .all(|w| js::comparar(&w[0], &w[1]) != std::cmp::Ordering::Greater);
    if !ordenado {
        objeto.insert(chave.to_string(), valor);
        return;
    }
    let mut novo = Map::new();
    let mut valor = Some(valor);
    for k in chaves {
        if js::comparar(chave, &k) == std::cmp::Ordering::Less
            && let Some(v) = valor.take()
        {
            novo.insert(chave.to_string(), v);
        }
        if let Some(x) = objeto.remove(&k) {
            novo.insert(k, x);
        }
    }
    if let Some(v) = valor.take() {
        novo.insert(chave.to_string(), v);
    }
    *objeto = novo;
}

/// Cria as pastas do caminho, uma por uma, sem seguir atalho e sem passar por arquivo.
fn criar_pastas(raiz: &Path, rel: &str) -> Result<(), Erro> {
    if rel.is_empty() {
        return Ok(());
    }
    let mut feito = String::new();
    for parte in rel.split('/') {
        if !feito.is_empty() {
            feito.push('/');
        }
        feito.push_str(parte);
        match no_disco(raiz, &feito) {
            NoDisco::Pasta => {}
            NoDisco::Falta => {
                let p = juntar(raiz, &feito);
                match fs::create_dir(&p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                        if no_disco(raiz, &feito) != NoDisco::Pasta {
                            return Err(Erro::Disco(format!(
                                "{feito} apareceu no meio e não é pasta"
                            )));
                        }
                    }
                    Err(e) => return Err(Erro::io(p.to_string_lossy(), e)),
                }
            }
            NoDisco::Atalho => {
                return Err(Erro::Disco(format!("atalho (link) no caminho: {feito}")));
            }
            NoDisco::Arquivo | NoDisco::ArquivoNoCaminho => {
                return Err(Erro::Disco(format!(
                    "um arquivo ocupa o lugar de uma pasta: {feito}"
                )));
            }
        }
    }
    Ok(())
}

fn pai(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("")
}

/// Cria o arquivo só se não existir (`O_CREAT|O_EXCL`, que não segue atalho no último nome).
/// `Ok(false)` se já existia.
fn criar_exclusivo(raiz: &Path, rel: &str, texto: &str) -> Result<bool, Erro> {
    criar_pastas(raiz, pai(rel))?;
    let p = juntar(raiz, rel);
    let mut f = match OpenOptions::new().write(true).create_new(true).open(&p) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(Erro::io(p.to_string_lossy(), e)),
    };
    f.write_all(texto.as_bytes())
        .map_err(|e| Erro::io(p.to_string_lossy(), e))?;
    Ok(true)
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Grava num temporário ao lado e troca (`rename`): quem lê vê o arquivo velho ou o novo, nunca
/// pela metade. O `rename` troca o nome, não segue atalho.
fn gravar_atomico(raiz: &Path, rel: &str, texto: &str) -> Result<(), Erro> {
    criar_pastas(raiz, pai(rel))?;
    let alvo = juntar(raiz, rel);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut nome_tmp = alvo.clone().into_os_string();
    nome_tmp.push(format!(".tmp-{}-{n}", std::process::id()));
    let tmp = std::path::PathBuf::from(nome_tmp);
    let resultado = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| Erro::io(tmp.to_string_lossy(), e))?;
        f.write_all(texto.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| Erro::io(tmp.to_string_lossy(), e))?;
        fs::rename(&tmp, &alvo).map_err(|e| Erro::io(alvo.to_string_lossy(), e))
    })();
    if resultado.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    resultado
}

/// O JSON como o `JSON.stringify(j, null, 2) + '\n'` do Node.
fn json_texto(v: &Value) -> Result<String, Erro> {
    let mut t =
        serde_json::to_string_pretty(v).map_err(|e| Erro::Modelo(format!("registro: {e}")))?;
    t.push('\n');
    Ok(t)
}

/// Aplica um plano. Com conflito não escreve nada (`aplicado: Some(false)`). Devolve o plano com
/// o estado final de cada item (`criado`, `ja_existe`, `aviso`).
pub fn aplicar(mut plano: Plano) -> Result<Plano, Erro> {
    if plano.tem_conflito() {
        plano.aplicado = Some(false);
        return Ok(plano);
    }
    let raiz = plano.destino.clone();
    validar_raiz(&raiz)?;
    for it in plano.itens.iter_mut() {
        match (it.tipo, it.estado) {
            (TipoItem::Pasta, Estado::Criar) => {
                criar_pastas(&raiz, &it.caminho)?;
                it.estado = Estado::Criado;
            }
            (TipoItem::Arquivo, Estado::Criar | Estado::CriarComRegistro) => {
                let texto = it.conteudo.clone().unwrap_or_default();
                it.estado = if criar_exclusivo(&raiz, &it.caminho, &texto)? {
                    Estado::Criado
                } else {
                    Estado::JaExiste
                };
            }
            _ => {}
        }
    }
    for it in plano.itens.iter_mut() {
        match (it.tipo, it.estado) {
            (TipoItem::Registro, Estado::Criar) => {
                let texto = match no_disco(&raiz, &it.caminho) {
                    NoDisco::Arquivo => ler_sem_atalho(&raiz, &it.caminho)?.unwrap_or_default(),
                    NoDisco::Falta => it.base_texto.clone().ok_or_else(|| {
                        Erro::Modelo(format!("registro em {} sem texto base", it.caminho))
                    })?,
                    _ => {
                        return Err(Erro::Disco(format!(
                            "{} deixou de ser um arquivo comum",
                            it.caminho
                        )));
                    }
                };
                let objeto = it.objeto.clone().unwrap_or_default();
                let chave = it.chave.clone().unwrap_or_default();
                let mut j = js::normalizar(
                    serde_json::from_str::<Value>(&texto)
                        .map_err(|e| Erro::Disco(format!("{}: JSON inválido: {e}", it.caminho)))?,
                );
                let Some(Value::Object(o)) = j.get_mut(&objeto) else {
                    return Err(Erro::Disco(format!(
                        "{}: sem objeto \"{objeto}\"",
                        it.caminho
                    )));
                };
                registrar(o, &chave, it.valor.clone().unwrap_or(Value::Null));
                let j = js::normalizar(j);
                gravar_atomico(&raiz, &it.caminho, &json_texto(&j)?)?;
                it.estado = Estado::Criado;
            }
            (TipoItem::Indice, Estado::Criar) => {
                let texto = ler_sem_atalho(&raiz, &it.caminho)?.ok_or_else(|| {
                    Erro::Disco(format!("índice {} sumiu ou virou atalho", it.caminho))
                })?;
                let marcador = it.marcador.clone().unwrap_or_default();
                let linha = it.linha.clone().unwrap_or_default();
                match inserir_no_indice(&texto, &marcador, &linha) {
                    None => {
                        it.estado = Estado::Aviso;
                        it.motivo =
                            Some("índice sem o marcador: acrescente a linha à mão".to_string());
                    }
                    Some(novo) => {
                        gravar_atomico(&raiz, &it.caminho, &novo)?;
                        it.estado = Estado::Criado;
                    }
                }
            }
            _ => {}
        }
    }
    plano.aplicado = Some(true);
    Ok(plano)
}
