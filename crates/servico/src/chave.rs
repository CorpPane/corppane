//! Identidade do servidor (S-9): identificador estável `servidor` e par
//! Ed25519 próprio. A semente fica em `identidade/servidor.chave`, arquivo
//! `0600` numa pasta `0700`. No banco só vão o identificador e a chave
//! pública. A semente nunca vai a registro, erro nem banco.

use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use motor_contrato::identidade::ParDoNo;

use crate::banco::{self, Banco, META};
use crate::util;

pub fn carregar_ou_gerar(pasta: &Path, b: &Banco) -> Result<(ParDoNo, String), String> {
    let (par, srv, _) = carregar_ou_gerar_com_semente(pasta, b)?;
    Ok((par, srv))
}

pub fn carregar_ou_gerar_com_semente(
    pasta: &Path,
    b: &Banco,
) -> Result<(ParDoNo, String, zeroize::Zeroizing<[u8; 32]>), String> {
    let dir = pasta.join("identidade");
    banco::pasta_privada(&dir)?;
    let arq = dir.join("servidor.chave");
    let semente: [u8; 32] = if arq.exists() {
        banco::arquivo_privado(&arq)?;
        let mut f = std::fs::File::open(&arq)
            .map_err(|_| "não consegui abrir a chave do servidor".to_owned())?;
        let mut v = Vec::new();
        f.read_to_end(&mut v)
            .map_err(|_| "não consegui ler a chave do servidor".to_owned())?;
        v.try_into()
            .map_err(|_| "arquivo da chave do servidor com tamanho errado".to_owned())?
    } else {
        let s: [u8; 32] = util::aleatorio()?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&arq)
            .map_err(|_| "não consegui criar a chave do servidor".to_owned())?;
        f.write_all(&s)
            .and_then(|_| f.sync_all())
            .map_err(|_| "não consegui gravar a chave do servidor".to_owned())?;
        s
    };
    let par = ParDoNo::da_semente(&semente);
    let servidor = match b.ler::<String>(META, "servidor")? {
        Some(s) => s,
        None => {
            let s = util::novo_id("srv")?;
            b.gravar(META, "servidor", &s)?;
            s
        }
    };
    b.gravar(META, "chave_publica", &util::b64(&par.publica()))?;
    Ok((par, servidor, zeroize::Zeroizing::new(semente)))
}
