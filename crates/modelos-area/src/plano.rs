use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};

use crate::Dados;
use crate::erro::Erro;
use crate::js;
use crate::modelo::{Data, Modelo, Vars, preencher, resolver_variaveis, validar_caminho};

/// O que o plano faz com cada item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Estado {
    Criar,
    /// Arquivo que nasce do modelo e recebe um registro logo depois (mesmo plano).
    CriarComRegistro,
    JaExiste,
    Conflito,
    Aviso,
    /// Depois do aplicar.
    Criado,
}

impl Estado {
    pub fn como_str(self) -> &'static str {
        match self {
            Estado::Criar => "criar",
            Estado::CriarComRegistro => "criar_com_registro",
            Estado::JaExiste => "ja_existe",
            Estado::Conflito => "conflito",
            Estado::Aviso => "aviso",
            Estado::Criado => "criado",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TipoItem {
    Pasta,
    Arquivo,
    Registro,
    Indice,
}

impl TipoItem {
    pub fn como_str(self) -> &'static str {
        match self {
            TipoItem::Pasta => "pasta",
            TipoItem::Arquivo => "arquivo",
            TipoItem::Registro => "registro",
            TipoItem::Indice => "indice",
        }
    }
}

/// Um item do plano. `conteudo` e `base_texto` não saem no JSON (são o texto a gravar).
#[derive(Debug, Clone)]
pub struct ItemPlano {
    pub tipo: TipoItem,
    pub caminho: String,
    pub estado: Estado,
    pub motivo: Option<String>,
    /// Registro: a chave e o valor que entram em `objeto`.
    pub chave: Option<String>,
    pub valor: Option<Value>,
    pub objeto: Option<String>,
    /// Índice: a linha e o marcador.
    pub linha: Option<String>,
    pub marcador: Option<String>,
    pub(crate) conteudo: Option<String>,
    pub(crate) base_texto: Option<String>,
}

impl ItemPlano {
    fn novo(tipo: TipoItem, caminho: String, estado: Estado) -> ItemPlano {
        ItemPlano {
            tipo,
            caminho,
            estado,
            motivo: None,
            chave: None,
            valor: None,
            objeto: None,
            linha: None,
            marcador: None,
            conteudo: None,
            base_texto: None,
        }
    }

    pub fn para_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("tipo".into(), self.tipo.como_str().into());
        m.insert("caminho".into(), self.caminho.clone().into());
        m.insert("estado".into(), self.estado.como_str().into());
        let opc = [
            ("motivo", self.motivo.clone().map(Value::String)),
            ("chave", self.chave.clone().map(Value::String)),
            ("valor", self.valor.clone()),
            ("objeto", self.objeto.clone().map(Value::String)),
            ("linha", self.linha.clone().map(Value::String)),
            ("marcador", self.marcador.clone().map(Value::String)),
        ];
        for (k, v) in opc {
            if let Some(v) = v {
                m.insert(k.into(), v);
            }
        }
        Value::Object(m)
    }
}

/// O plano de uma parte numa raiz. Nada foi escrito enquanto `aplicado` não for `Some(true)`.
#[derive(Debug, Clone)]
pub struct Plano {
    pub parte: String,
    pub destino: PathBuf,
    pub vars: Vars,
    pub itens: Vec<ItemPlano>,
    pub aplicado: Option<bool>,
}

impl Plano {
    pub fn tem_conflito(&self) -> bool {
        self.itens.iter().any(|i| i.estado == Estado::Conflito)
    }

    /// Quantos itens em cada estado, na ordem em que aparecem.
    pub fn resumo(&self) -> Vec<(Estado, usize)> {
        let mut r: Vec<(Estado, usize)> = Vec::new();
        for i in &self.itens {
            match r.iter_mut().find(|(e, _)| *e == i.estado) {
                Some(par) => par.1 += 1,
                None => r.push((i.estado, 1)),
            }
        }
        r
    }

    /// O plano pra máquina, no mesmo formato do `--json` do leitor Node.
    pub fn para_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("parte".into(), self.parte.clone().into());
        m.insert(
            "destino".into(),
            self.destino.to_string_lossy().into_owned().into(),
        );
        m.insert("vars".into(), self.vars.para_json());
        m.insert(
            "itens".into(),
            Value::Array(self.itens.iter().map(ItemPlano::para_json).collect()),
        );
        if let Some(a) = self.aplicado {
            m.insert("aplicado".into(), a.into());
        }
        m.insert(
            "resumo".into(),
            Value::Object(
                self.resumo()
                    .into_iter()
                    .map(|(e, n)| (e.como_str().to_string(), Value::from(n)))
                    .collect(),
            ),
        );
        Value::Object(m)
    }
}

/// A raiz tem que ser absoluta, um diretório real (não atalho) e já canônica.
pub fn validar_raiz(raiz: &Path) -> Result<(), Erro> {
    let texto = raiz.to_string_lossy();
    if !raiz.is_absolute() {
        return Err(Erro::Raiz(format!("raiz não é absoluta: {texto}")));
    }
    let meta = fs::symlink_metadata(raiz)
        .map_err(|e| Erro::Raiz(format!("raiz não existe: {texto} ({e})")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Erro::Raiz(format!("raiz não é um diretório real: {texto}")));
    }
    let canonica =
        fs::canonicalize(raiz).map_err(|e| Erro::Raiz(format!("raiz ilegível: {texto} ({e})")))?;
    if canonica != raiz {
        return Err(Erro::Raiz(format!("raiz não é canônica: {texto}")));
    }
    Ok(())
}

/// Estado de um caminho dentro da raiz, sem seguir atalho em nenhum componente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoDisco {
    Falta,
    Pasta,
    Arquivo,
    Atalho,
    ArquivoNoCaminho,
}

pub(crate) fn juntar(raiz: &Path, rel: &str) -> PathBuf {
    let mut p = raiz.to_path_buf();
    p.extend(rel.split('/'));
    p
}

pub(crate) fn no_disco(raiz: &Path, rel: &str) -> NoDisco {
    let mut atual = raiz.to_path_buf();
    let partes: Vec<&str> = rel.split('/').collect();
    for (i, parte) in partes.iter().enumerate() {
        // Um componente que não é nome comum (`..`, raiz) nunca é seguido.
        let mut comps = Path::new(parte).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => {}
            _ => return NoDisco::ArquivoNoCaminho,
        }
        atual.push(parte);
        let Ok(meta) = fs::symlink_metadata(&atual) else {
            return NoDisco::Falta;
        };
        if meta.file_type().is_symlink() {
            return NoDisco::Atalho;
        }
        if i + 1 == partes.len() {
            return if meta.is_dir() {
                NoDisco::Pasta
            } else {
                NoDisco::Arquivo
            };
        }
        if !meta.is_dir() {
            return NoDisco::ArquivoNoCaminho;
        }
    }
    NoDisco::Falta
}

fn motivo_de(e: NoDisco, quer_pasta: bool) -> Option<String> {
    let m = match (e, quer_pasta) {
        (NoDisco::Atalho, _) => "atalho (link) no caminho: o script não segue atalho",
        (NoDisco::ArquivoNoCaminho, _) => "um arquivo ocupa o lugar de uma pasta no caminho",
        (NoDisco::Pasta, false) => "existe uma pasta com esse nome",
        (NoDisco::Arquivo, true) => "existe um arquivo com esse nome",
        _ => return None,
    };
    Some(m.to_string())
}

/// Lê um texto dentro da raiz sem seguir atalho (`None` se não é arquivo comum alcançável).
pub(crate) fn ler_sem_atalho(raiz: &Path, rel: &str) -> Result<Option<String>, Erro> {
    if no_disco(raiz, rel) != NoDisco::Arquivo {
        return Ok(None);
    }
    let p = juntar(raiz, rel);
    let bytes = fs::read(&p).map_err(|e| Erro::io(p.to_string_lossy(), e))?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// A primeira célula de uma linha de tabela (ou a linha aparada, se não for tabela).
fn celula(l: &str) -> &str {
    let t = js::trim(l);
    if t.starts_with('|') {
        js::trim(t.split('|').nth(1).unwrap_or(""))
    } else {
        t
    }
}

/// A linha já está no índice se alguma linha tem a mesma primeira célula (a chave: pasta ou nome),
/// com outro texto ou não.
pub fn tem_linha(texto: &str, linha: &str) -> bool {
    let k = celula(linha);
    let alvo = js::trim(linha);
    js::linhas(texto).into_iter().any(|l| {
        let t = js::trim(l);
        t == alvo || (t.starts_with('|') && celula(l) == k)
    })
}

/// O plano de uma parte (`base`, `produto`, `marca`) na raiz. Nada é escrito aqui.
pub fn planejar(
    modelo: &Modelo,
    parte: &str,
    dados: &Dados,
    raiz: &Path,
    data: Data,
) -> Result<Plano, Erro> {
    let p = modelo.parte(parte)?;
    validar_raiz(raiz)?;
    let vars = resolver_variaveis(&p.variaveis, dados, data)?;
    let mut itens: Vec<ItemPlano> = Vec::new();
    let mut vistos: HashSet<(TipoItem, String, String)> = HashSet::new();
    let mut add = |itens: &mut Vec<ItemPlano>, it: ItemPlano| {
        let k = (
            it.tipo,
            it.caminho.clone(),
            it.linha.clone().unwrap_or_default(),
        );
        if vistos.insert(k) {
            itens.push(it);
        }
    };

    for pasta in &p.pastas {
        let c = validar_caminho(&preencher(pasta, &vars)?)?;
        let e = no_disco(raiz, &c);
        let estado = match e {
            NoDisco::Falta => Estado::Criar,
            NoDisco::Pasta => Estado::JaExiste,
            _ => Estado::Conflito,
        };
        let mut it = ItemPlano::novo(TipoItem::Pasta, c, estado);
        it.motivo = motivo_de(e, true);
        add(&mut itens, it);
    }
    for a in &p.arquivos {
        let c = validar_caminho(&preencher(&a.caminho, &vars)?)?;
        let e = no_disco(raiz, &c);
        let estado = match e {
            NoDisco::Falta => Estado::Criar,
            NoDisco::Arquivo => Estado::JaExiste,
            _ => Estado::Conflito,
        };
        let mut it = ItemPlano::novo(TipoItem::Arquivo, c, estado);
        it.motivo = motivo_de(e, false);
        if estado == Estado::Criar {
            let bruto = match (&a.texto, &a.de) {
                (Some(t), _) => t.clone(),
                (None, Some(de)) => modelo.conteudo(de)?,
                (None, None) => {
                    return Err(Erro::Modelo(format!(
                        "arquivo {} sem texto nem de",
                        a.caminho
                    )));
                }
            };
            it.conteudo = Some(preencher(&bruto, &vars)?);
        }
        add(&mut itens, it);
    }
    for r in &p.registros {
        let c = validar_caminho(&preencher(&r.arquivo, &vars)?)?;
        let chave = preencher(&r.chave, &vars)?;
        // Como o Node: o valor vira texto JSON, troca as variáveis e volta a ser JSON.
        let valor_texto = serde_json::to_string(&r.valor)
            .map_err(|e| Erro::Modelo(format!("valor de registro ilegível: {e}")))?;
        let valor: Value = serde_json::from_str(&preencher(&valor_texto, &vars)?)
            .map_err(|e| Erro::Modelo(format!("valor de registro ilegível: {e}")))?;
        let mut it = ItemPlano::novo(TipoItem::Registro, c.clone(), Estado::Criar);
        it.chave = Some(chave.clone());
        it.valor = Some(valor);
        it.objeto = Some(r.objeto.clone());
        match no_disco(raiz, &c) {
            NoDisco::Falta => {
                if let Some(planejado) = itens
                    .iter_mut()
                    .find(|x| x.caminho == c && x.estado == Estado::Criar)
                {
                    it.base_texto = planejado.conteudo.clone();
                    planejado.estado = Estado::CriarComRegistro;
                } else {
                    it.base_texto = Some(preencher(&modelo.conteudo(&r.base)?, &vars)?);
                }
            }
            NoDisco::Arquivo => {
                let texto = ler_sem_atalho(raiz, &c)?.unwrap_or_default();
                match serde_json::from_str::<Value>(&texto) {
                    Err(e) => {
                        it.estado = Estado::Conflito;
                        it.motivo = Some(format!("JSON inválido: {e}"));
                    }
                    Ok(Value::Null) => {
                        it.estado = Estado::Conflito;
                        it.motivo = Some(format!(
                            "JSON inválido: Cannot read properties of null (reading '{}')",
                            r.objeto
                        ));
                    }
                    Ok(j) => match j.get(&r.objeto) {
                        Some(Value::Object(o)) => {
                            if o.contains_key(&chave) {
                                it.estado = Estado::JaExiste;
                            }
                        }
                        _ => {
                            it.estado = Estado::Conflito;
                            it.motivo = Some(format!("sem objeto \"{}\"", r.objeto));
                        }
                    },
                }
            }
            outro => {
                it.estado = Estado::Conflito;
                it.motivo = motivo_de(outro, false);
            }
        }
        add(&mut itens, it);
    }
    for ix in &p.indices {
        let c = validar_caminho(&preencher(&ix.arquivo, &vars)?)?;
        let linha = preencher(&ix.linha, &vars)?;
        let mut it = ItemPlano::novo(TipoItem::Indice, c.clone(), Estado::Criar);
        it.linha = Some(linha.clone());
        it.marcador = Some(ix.marcador.clone());
        let planejado = itens
            .iter()
            .find(|x| x.caminho == c && x.conteudo.is_some())
            .and_then(|x| x.conteudo.clone());
        let texto = match planejado {
            Some(t) => Some(t),
            None => ler_sem_atalho(raiz, &c)?,
        };
        match texto {
            None => {
                it.estado = Estado::Aviso;
                it.motivo = Some("índice não existe: acrescente a linha à mão".to_string());
            }
            Some(t) if tem_linha(&t, &linha) => it.estado = Estado::JaExiste,
            Some(t) if !js::linhas(&t).iter().any(|l| js::trim(l) == ix.marcador) => {
                it.estado = Estado::Aviso;
                it.motivo = Some("índice sem o marcador: acrescente a linha à mão".to_string());
            }
            Some(_) => {}
        }
        add(&mut itens, it);
    }
    Ok(Plano {
        parte: parte.to_string(),
        destino: raiz.to_path_buf(),
        vars,
        itens,
        aplicado: None,
    })
}
