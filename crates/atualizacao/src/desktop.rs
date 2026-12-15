//! Peças do atualizador da casca desktop (`atualizador.rs`, `D-25`) que dão para testar
//! no Linux: chave pública a partir da linha do `minisign`, `versao_seq` do build, URL do
//! `.minisig` ao lado do pacote e o estado local da maior `versao_seq` já vista.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use minisign_verify::PublicKey;
use nucleo_recusa::Recusa;
use serde::{Deserialize, Serialize};

use crate::chaves::ChavePublicaMinisignPinada;

/// Teto do arquivo de estado local (um objeto JSON pequeno).
pub const MAX_ESTADO_LOCAL_BYTES: u64 = 4 * 1024;

fn nao_configurada(m: &str) -> Recusa {
    Recusa::nova(503, format!("atualizacao.nao_configurada: {m}"))
}

/// Lê a chave pública como o `minisign -G` a grava (a 2ª linha do `.pub`, base64 de
/// `Ed` + id de 8 bytes + chave de 32): o `key_id` sai do próprio texto, em 16 hex minúsculos
/// (`u64` little-endian, como o `minisign` mostra).
pub fn chave_pinada_de_linha_minisign(linha: &str) -> Result<ChavePublicaMinisignPinada, Recusa> {
    let linha = linha.trim();
    PublicKey::from_base64(linha)
        .map_err(|_| nao_configurada("chave pública Minisign ilegível"))?;
    let bytes = STANDARD
        .decode(linha)
        .map_err(|_| nao_configurada("chave pública Minisign não é base64"))?;
    let id: [u8; 8] = bytes
        .get(2..10)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| nao_configurada("chave pública Minisign curta"))?;
    Ok(ChavePublicaMinisignPinada {
        key_id: format!("{:016x}", u64::from_le_bytes(id)),
        chave_publica_b64: linha.to_owned(),
    })
}

/// `versao_seq` gravada no build (variável `CORPPANE_VERSAO_SEQ` da release): inteiro
/// canônico `>= 1`. Sem ela, o atualizador fica desligado.
pub fn versao_seq_de_build(bruto: Option<&str>) -> Result<i64, Recusa> {
    let Some(v) = bruto else {
        return Err(nao_configurada("build sem CORPPANE_VERSAO_SEQ"));
    };
    if v.is_empty() || v.starts_with('0') || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(nao_configurada(
            "CORPPANE_VERSAO_SEQ fora do inteiro canônico",
        ));
    }
    v.parse::<i64>()
        .map_err(|_| nao_configurada("CORPPANE_VERSAO_SEQ fora do inteiro canônico"))
}

/// URL do `.minisig` publicada ao lado do pacote no feed: `<feed>/<arquivo>.minisig`.
/// O feed tem de ser `https://` sem query nem fragmento, e o nome do pacote, um `.nupkg` simples
/// (letras, dígitos, `.`, `-`, `_`; sem barra nem `..`), como o Velopack o nomeia.
pub fn url_minisig_do_pacote(feed: &str, arquivo: &str) -> Result<String, Recusa> {
    let feed_ok = feed.starts_with("https://")
        && !feed.contains(['?', '#', '\\', ' '])
        && feed.len() > "https://".len()
        && feed.is_ascii();
    if !feed_ok {
        return Err(nao_configurada(
            "feed de atualização fora de https:// simples",
        ));
    }
    let nome_ok = arquivo.len() <= 200
        && arquivo.ends_with(".nupkg")
        && !arquivo.starts_with('.')
        && !arquivo.contains("..")
        && arquivo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !nome_ok {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: nome do pacote fora da forma",
        ));
    }
    Ok(format!("{}/{arquivo}.minisig", feed.trim_end_matches('/')))
}

/// Estado local do atualizador: a maior `versao_seq` já aprovada. Impede voltar a uma versão
/// assinada mais velha depois de uma mais nova ter sido aceita (anti-downgrade, `P11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstadoLocalAtualizacao {
    pub maior_versao_seq_vista: i64,
}

impl EstadoLocalAtualizacao {
    /// Lê o estado; sem arquivo, começa da versão instalada. Arquivo ilegível, grande demais ou
    /// com valor abaixo de 1 é recusado (não vira "zero" calado, que abriria o downgrade).
    pub fn carregar(caminho: &Path, versao_seq_instalada: i64) -> Result<Self, Recusa> {
        let arquivo = match fs::File::open(caminho) {
            Ok(a) => a,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    maior_versao_seq_vista: versao_seq_instalada,
                });
            }
            Err(e) => {
                return Err(Recusa::erro_interno(format!(
                    "atualizacao.estado_invalido: não li o estado local: {e}"
                )));
            }
        };
        let mut bruto = Vec::new();
        arquivo
            .take(MAX_ESTADO_LOCAL_BYTES + 1)
            .read_to_end(&mut bruto)
            .map_err(|e| {
                Recusa::erro_interno(format!("atualizacao.estado_invalido: leitura: {e}"))
            })?;
        if bruto.len() as u64 > MAX_ESTADO_LOCAL_BYTES {
            return Err(Recusa::erro_interno(
                "atualizacao.estado_invalido: estado local grande demais",
            ));
        }
        let lido: Self = serde_json::from_slice(&bruto).map_err(|_| {
            Recusa::erro_interno("atualizacao.estado_invalido: estado local ilegível")
        })?;
        if lido.maior_versao_seq_vista < 1 {
            return Err(Recusa::erro_interno(
                "atualizacao.estado_invalido: maior_versao_seq_vista < 1",
            ));
        }
        // O binário instalado pode ser mais novo que o estado (instalação manual): vale o maior.
        Ok(Self {
            maior_versao_seq_vista: lido.maior_versao_seq_vista.max(versao_seq_instalada),
        })
    }

    /// Sobe a marca (nunca desce).
    pub fn registrar_aprovada(&mut self, versao_seq: i64) {
        self.maior_versao_seq_vista = self.maior_versao_seq_vista.max(versao_seq);
    }

    /// Grava de forma atômica: arquivo temporário ao lado, `sync` e `rename`.
    pub fn salvar_atomico(&self, caminho: &Path) -> Result<(), Recusa> {
        let erro = |e: std::io::Error| {
            Recusa::erro_interno(format!("atualizacao.estado_invalido: gravação: {e}"))
        };
        if let Some(pasta) = caminho.parent() {
            fs::create_dir_all(pasta).map_err(erro)?;
        }
        let json = serde_json::to_vec(self).map_err(|_| {
            Recusa::erro_interno("atualizacao.estado_invalido: serialização do estado")
        })?;
        let tmp = caminho.with_extension("tmp");
        {
            let mut f = fs::File::create(&tmp).map_err(erro)?;
            f.write_all(&json).map_err(erro)?;
            f.sync_all().map_err(erro)?;
        }
        fs::rename(&tmp, caminho).map_err(erro)
    }
}
