//! De onde vem a chave-mestra do cofre e como ele sobe com rotação.
//!
//! - Cada versão mora num arquivo próprio: `cofre.key` (versão 1) e `cofre-v<N>.key` (as outras).
//! - Procura primeiro na credencial do systemd (`$CREDENTIALS_DIRECTORY`, `LoadCredential=`), que
//!   fica fora da pasta de dados; depois na pasta de dados (o arquivo de hoje).
//! - Só a versão 1, e só na pasta de dados, é gerada quando falta (o comportamento de antes).
//! - Versão ativa e anteriores vêm da configuração; a ativa cifra, as anteriores só abrem, até a
//!   re-cifra em lotes zerar o que falta.
//! - Chave curta (menos de 32 caracteres) recusa a subida com mensagem; nunca nasce inativo.
//!
//! A leitura e a gravação do arquivo ficam com quem chama (no servidor: `O_NOFOLLOW`, `0600`).

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::cofre::{Cofre, conferir_chave_mestra};
use crate::recusa::Recusa;

/// Variável que o systemd põe no ambiente do serviço com `LoadCredential=`.
pub const VAR_CREDENCIAIS_SYSTEMD: &str = "CREDENTIALS_DIRECTORY";

/// Nome do arquivo da chave-mestra de uma versão.
pub fn nome_arquivo_chave(versao: u16) -> String {
    if versao == 1 {
        "cofre.key".to_owned()
    } else {
        format!("cofre-v{versao}.key")
    }
}

/// O que a subida sabe para montar o cofre.
#[derive(Debug, Clone)]
pub struct FonteChaveMestra<'a> {
    /// Versão que cifra (padrão 1).
    pub versao_ativa: u16,
    /// Versões que só abrem, até a re-cifra terminar.
    pub anteriores: &'a [u16],
    /// `$CREDENTIALS_DIRECTORY`, se houver.
    pub pasta_credenciais: Option<&'a Path>,
    pub pasta_dados: &'a Path,
    /// Chave dada direto na configuração (testes e instalações antigas): vale para a ativa.
    pub chave_inline: Option<&'a str>,
}

/// De onde veio cada versão (para o registro da subida; nunca o valor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrigemChave {
    pub versao: u16,
    pub origem: String,
    pub gerada: bool,
}

/// Lê um arquivo de chave: `Ok(None)` se não existe.
pub type LerChave<'a> = &'a dyn Fn(&Path) -> Result<Option<Zeroizing<String>>, Recusa>;
/// Gera e grava a chave nova no caminho dado.
pub type GerarChave<'a> = &'a dyn Fn(&Path) -> Result<Zeroizing<String>, Recusa>;

fn procurar(
    fonte: &FonteChaveMestra<'_>,
    versao: u16,
    ler: LerChave<'_>,
) -> Result<Option<(Zeroizing<String>, PathBuf)>, Recusa> {
    let nome = nome_arquivo_chave(versao);
    let pastas = fonte
        .pasta_credenciais
        .into_iter()
        .chain(std::iter::once(fonte.pasta_dados));
    for pasta in pastas {
        let caminho = pasta.join(&nome);
        if let Some(v) = ler(&caminho)? {
            return Ok(Some((v, caminho)));
        }
    }
    Ok(None)
}

/// Monta o cofre com a versão ativa e as anteriores. Erro com mensagem quando uma versão pedida
/// falta ou é curta.
pub fn montar_cofre(
    fonte: &FonteChaveMestra<'_>,
    ler: LerChave<'_>,
    gerar: GerarChave<'_>,
) -> Result<(Cofre, Vec<OrigemChave>), Recusa> {
    let ativa_v = fonte.versao_ativa;
    if ativa_v == 0 {
        return Err(Recusa::indisponivel(
            "cofre.versao_ativa tem de ser 1 ou mais.",
        ));
    }
    if fonte.anteriores.contains(&ativa_v) {
        return Err(Recusa::indisponivel(format!(
            "cofre: a versão {ativa_v} é a ativa e não pode estar também nas anteriores."
        )));
    }
    let mut origens = Vec::with_capacity(1 + fonte.anteriores.len());

    let inline = fonte.chave_inline.map(str::trim).filter(|c| !c.is_empty());
    let ativa: Zeroizing<String> = if let Some(c) = inline {
        conferir_chave_mestra(c, "configuração (chave_cofre)")?;
        origens.push(OrigemChave {
            versao: ativa_v,
            origem: "configuração".to_owned(),
            gerada: false,
        });
        Zeroizing::new(c.to_owned())
    } else if let Some((v, caminho)) = procurar(fonte, ativa_v, ler)? {
        let origem = caminho.display().to_string();
        conferir_chave_mestra(&v, &origem)?;
        origens.push(OrigemChave {
            versao: ativa_v,
            origem,
            gerada: false,
        });
        v
    } else if ativa_v == 1 {
        let caminho = fonte.pasta_dados.join(nome_arquivo_chave(1));
        let v = gerar(&caminho)?;
        conferir_chave_mestra(&v, &caminho.display().to_string())?;
        origens.push(OrigemChave {
            versao: 1,
            origem: caminho.display().to_string(),
            gerada: true,
        });
        v
    } else {
        return Err(Recusa::indisponivel(format!(
            "A chave-mestra ativa v{ativa_v} do cofre não foi encontrada: grave {} na credencial do systemd ou na pasta de dados.",
            nome_arquivo_chave(ativa_v)
        )));
    };

    let mut anteriores: Vec<(u16, Zeroizing<String>)> = Vec::with_capacity(fonte.anteriores.len());
    for &v in fonte.anteriores {
        let Some((texto, caminho)) = procurar(fonte, v, ler)? else {
            return Err(Recusa::indisponivel(format!(
                "A chave-mestra anterior v{v} do cofre não foi encontrada ({}). Sem ela os valores ainda não re-cifrados não abrem.",
                nome_arquivo_chave(v)
            )));
        };
        let origem = caminho.display().to_string();
        conferir_chave_mestra(&texto, &origem)?;
        origens.push(OrigemChave {
            versao: v,
            origem,
            gerada: false,
        });
        anteriores.push((v, texto));
    }
    let refs: Vec<(u16, &str)> = anteriores.iter().map(|(v, t)| (*v, t.as_str())).collect();
    let cofre = Cofre::com_rotacao((ativa_v, ativa.as_str()), &refs)?;
    Ok((cofre, origens))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use std::collections::HashMap;

    use super::*;

    const K1: &str = "chave-de-teste-versao-um-com-mais-de-32-caracteres";
    const K2: &str = "chave-de-teste-versao-dois-com-mais-de-32-caracteres";

    fn leitor(
        arquivos: HashMap<PathBuf, &'static str>,
    ) -> impl Fn(&Path) -> Result<Option<Zeroizing<String>>, Recusa> {
        move |p: &Path| Ok(arquivos.get(p).map(|v| Zeroizing::new((*v).to_owned())))
    }

    fn sem_gerar(_: &Path) -> Result<Zeroizing<String>, Recusa> {
        Err(Recusa::erro_interno("não devia gerar"))
    }

    #[test]
    fn nomes_dos_arquivos() {
        assert_eq!(nome_arquivo_chave(1), "cofre.key");
        assert_eq!(nome_arquivo_chave(2), "cofre-v2.key");
    }

    #[test]
    fn chave_inline_curta_recusa_a_subida() {
        let dados = PathBuf::from("/dados");
        let fonte = FonteChaveMestra {
            versao_ativa: 1,
            anteriores: &[],
            pasta_credenciais: None,
            pasta_dados: &dados,
            chave_inline: Some("abcdefghij0123456789"),
        };
        let e = montar_cofre(&fonte, &leitor(HashMap::new()), &sem_gerar).unwrap_err();
        assert!(e.mensagem.contains("20 caracteres"), "{}", e.mensagem);
        assert!(!e.mensagem.contains("abcdefghij"));
    }

    #[test]
    fn credencial_do_systemd_vem_antes_da_pasta_de_dados() {
        let dados = PathBuf::from("/dados");
        let cred = PathBuf::from("/run/credentials/nucleo");
        let arquivos = HashMap::from([(cred.join("cofre.key"), K1), (dados.join("cofre.key"), K2)]);
        let fonte = FonteChaveMestra {
            versao_ativa: 1,
            anteriores: &[],
            pasta_credenciais: Some(&cred),
            pasta_dados: &dados,
            chave_inline: None,
        };
        let (cofre, origens) = montar_cofre(&fonte, &leitor(arquivos), &sem_gerar).unwrap();
        assert_eq!(
            origens[0].origem,
            cred.join("cofre.key").display().to_string()
        );
        let c = Cofre::novo(K1);
        let cifrado = c.cifrar("x").unwrap();
        assert_eq!(cofre.abrir(&cifrado).as_deref(), Some("x"));
    }

    #[test]
    fn so_a_versao_um_na_pasta_de_dados_e_gerada() {
        let dados = PathBuf::from("/dados");
        let gerar = |p: &Path| {
            assert_eq!(p, Path::new("/dados/cofre.key"));
            Ok(Zeroizing::new(K1.to_owned()))
        };
        let fonte = FonteChaveMestra {
            versao_ativa: 1,
            anteriores: &[],
            pasta_credenciais: None,
            pasta_dados: &dados,
            chave_inline: None,
        };
        let (_, origens) = montar_cofre(&fonte, &leitor(HashMap::new()), &gerar).unwrap();
        assert!(origens[0].gerada);

        let fonte = FonteChaveMestra {
            versao_ativa: 2,
            ..fonte
        };
        let e = montar_cofre(&fonte, &leitor(HashMap::new()), &gerar).unwrap_err();
        assert!(e.mensagem.contains("cofre-v2.key"), "{}", e.mensagem);
    }

    #[test]
    fn rotacao_troca_a_versao_sem_perder_valor() {
        let dados = PathBuf::from("/dados");
        let arquivos = HashMap::from([
            (dados.join("cofre.key"), K1),
            (dados.join("cofre-v2.key"), K2),
        ]);
        let antes = FonteChaveMestra {
            versao_ativa: 1,
            anteriores: &[],
            pasta_credenciais: None,
            pasta_dados: &dados,
            chave_inline: None,
        };
        let (c1, _) = montar_cofre(&antes, &leitor(arquivos.clone()), &sem_gerar).unwrap();
        let escopo = crate::cofre::EscopoCofre::Time("_".to_owned());
        let velho = c1.cifrar_no_escopo(&escopo, "valor").unwrap();

        let depois = FonteChaveMestra {
            versao_ativa: 2,
            anteriores: &[1],
            ..antes
        };
        let (c2, origens) = montar_cofre(&depois, &leitor(arquivos.clone()), &sem_gerar).unwrap();
        assert_eq!(origens.len(), 2);
        assert_eq!(c2.versao_ativa(), Some(2));
        assert_eq!(
            c2.abrir_no_escopo(&escopo, &velho).as_deref(),
            Some("valor")
        );
        let novo = c2.recifrar_no_escopo(&escopo, &velho).unwrap().unwrap();
        assert_eq!(crate::cofre::versao_do_cifrado(&novo), Some(2));
        assert_eq!(c2.recifrar_no_escopo(&escopo, &novo).unwrap(), None);

        // Sem a anterior, o novo abre e o velho não.
        let so_dois = FonteChaveMestra {
            versao_ativa: 2,
            anteriores: &[],
            ..antes
        };
        let (c3, _) = montar_cofre(&so_dois, &leitor(arquivos.clone()), &sem_gerar).unwrap();
        assert_eq!(c3.abrir_no_escopo(&escopo, &novo).as_deref(), Some("valor"));
        assert!(c3.abrir_no_escopo(&escopo, &velho).is_none());
        assert!(c3.recifrar_no_escopo(&escopo, &velho).is_err());

        // Anterior pedida e ausente: recusa com o nome do arquivo.
        let falta = FonteChaveMestra {
            versao_ativa: 2,
            anteriores: &[3],
            ..antes
        };
        let e = montar_cofre(&falta, &leitor(arquivos), &sem_gerar).unwrap_err();
        assert!(e.mensagem.contains("cofre-v3.key"), "{}", e.mensagem);
    }

    #[test]
    fn ativa_nas_anteriores_recusa() {
        let dados = PathBuf::from("/dados");
        let fonte = FonteChaveMestra {
            versao_ativa: 2,
            anteriores: &[2],
            pasta_credenciais: None,
            pasta_dados: &dados,
            chave_inline: None,
        };
        assert!(montar_cofre(&fonte, &leitor(HashMap::new()), &sem_gerar).is_err());
    }
}
