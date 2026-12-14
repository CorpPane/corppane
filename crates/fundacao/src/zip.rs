//! Gerador PKZIP 2.0 mínimo em Rust puro (store ou deflate nível 6 + CRC-32 IEEE).

use std::io::Write;

use flate2::Compression;
use flate2::write::DeflateEncoder;

use crate::cron::partes_utc;
use crate::recusa::Recusa;

/// Data padrão usada quando a entrada não informa `mtime_ms`: 2026-11-24T00:00:00Z.
pub const MTIME_PADRAO_MS: i64 = 1_795_478_400_000;

const TABELA_CRC: [u32; 256] = {
    let mut tabela = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        tabela[i] = c;
        i += 1;
    }
    tabela
};

pub fn crc32(dados: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in dados {
        c = TABELA_CRC[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

#[derive(Debug, Clone, Copy)]
pub struct EntradaZip<'a> {
    pub nome: &'a str,
    pub dados: &'a [u8],
    pub mtime_ms: Option<i64>,
}

fn comprimir_deflate_cru(dados: &[u8]) -> Result<Vec<u8>, Recusa> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::new(6));
    enc.write_all(dados)
        .map_err(|e| Recusa::erro_interno(format!("falha ao comprimir entrada ZIP: {e}")))?;
    enc.finish()
        .map_err(|e| Recusa::erro_interno(format!("falha ao finalizar deflate ZIP: {e}")))
}

fn empacotar_data_dos(mtime_ms: i64) -> (u16, u16) {
    let p = partes_utc(mtime_ms);
    let dos_tempo = ((u16::from(p.ho) & 0x1f) << 11)
        | ((u16::from(p.mi) & 0x3f) << 5)
        | ((u16::from(p.seg) >> 1) & 0x1f);
    let ano_dos = (p.ano.max(1980) - 1980) as u16;
    let dos_data =
        ((ano_dos & 0x7f) << 9) | ((u16::from(p.me) & 0x0f) << 5) | (u16::from(p.dm) & 0x1f);
    (dos_tempo, dos_data)
}

fn validar_e_normalizar_nome(nome: &str) -> Result<String, Recusa> {
    if nome.contains('\0') {
        return Err(Recusa::entrada_invalida(
            "nome de entrada ZIP contém byte nulo",
        ));
    }
    let nome_normalizado = nome.replace('\\', "/");
    let nome_limpo = nome_normalizado.trim_start_matches('/');
    if nome_limpo.is_empty() {
        return Err(Recusa::entrada_invalida("nome de entrada ZIP vazio"));
    }
    let b = nome_limpo.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err(Recusa::entrada_invalida(
            "nome de entrada ZIP não pode conter prefixo de drive",
        ));
    }
    if nome_limpo.split('/').any(|seg| seg == "..") {
        return Err(Recusa::entrada_invalida(
            "nome de entrada ZIP não pode conter componente '..'",
        ));
    }
    Ok(nome_limpo.to_owned())
}

pub fn criar_zip(entradas: &[EntradaZip<'_>]) -> Result<Vec<u8>, Recusa> {
    let qtd_u16 = u16::try_from(entradas.len()).map_err(|_| {
        Recusa::entrada_invalida("quantidade de entradas excede o limite PKZIP 2.0")
    })?;

    let mut locais: Vec<u8> = Vec::new();
    let mut centrais: Vec<u8> = Vec::new();

    for e in entradas {
        let nome_limpo = validar_e_normalizar_nome(e.nome)?;
        let nome_bytes = nome_limpo.as_bytes();
        let nome_len = u16::try_from(nome_bytes.len())
            .map_err(|_| Recusa::entrada_invalida("nome de arquivo excede 65535 bytes no ZIP"))?;
        let orig_len = u32::try_from(e.dados.len())
            .map_err(|_| Recusa::entrada_invalida("arquivo excede 4 GiB (limite PKZIP 2.0)"))?;
        let offset = u32::try_from(locais.len())
            .map_err(|_| Recusa::entrada_invalida("arquivo ZIP excede 4 GiB"))?;

        let crc = crc32(e.dados);
        let comprimido = comprimir_deflate_cru(e.dados)?;
        let usar_deflate = comprimido.len() < e.dados.len();
        let corpo: &[u8] = if usar_deflate { &comprimido } else { e.dados };
        let corpo_len = u32::try_from(corpo.len())
            .map_err(|_| Recusa::entrada_invalida("corpo comprimido excede limite PKZIP 2.0"))?;
        let metodo: u16 = if usar_deflate { 8 } else { 0 };
        let (dos_tempo, dos_data) = empacotar_data_dos(e.mtime_ms.unwrap_or(MTIME_PADRAO_MS));

        // Cabeçalho local (30 + nome_len)
        locais.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        locais.extend_from_slice(&20u16.to_le_bytes());
        locais.extend_from_slice(&0x0800u16.to_le_bytes());
        locais.extend_from_slice(&metodo.to_le_bytes());
        locais.extend_from_slice(&dos_tempo.to_le_bytes());
        locais.extend_from_slice(&dos_data.to_le_bytes());
        locais.extend_from_slice(&crc.to_le_bytes());
        locais.extend_from_slice(&corpo_len.to_le_bytes());
        locais.extend_from_slice(&orig_len.to_le_bytes());
        locais.extend_from_slice(&nome_len.to_le_bytes());
        locais.extend_from_slice(&0u16.to_le_bytes());
        locais.extend_from_slice(nome_bytes);
        locais.extend_from_slice(corpo);

        // Cabeçalho do diretório central (46 + nome_len)
        centrais.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        centrais.extend_from_slice(&20u16.to_le_bytes());
        centrais.extend_from_slice(&20u16.to_le_bytes());
        centrais.extend_from_slice(&0x0800u16.to_le_bytes());
        centrais.extend_from_slice(&metodo.to_le_bytes());
        centrais.extend_from_slice(&dos_tempo.to_le_bytes());
        centrais.extend_from_slice(&dos_data.to_le_bytes());
        centrais.extend_from_slice(&crc.to_le_bytes());
        centrais.extend_from_slice(&corpo_len.to_le_bytes());
        centrais.extend_from_slice(&orig_len.to_le_bytes());
        centrais.extend_from_slice(&nome_len.to_le_bytes());
        centrais.extend_from_slice(&0u16.to_le_bytes());
        centrais.extend_from_slice(&0u16.to_le_bytes());
        centrais.extend_from_slice(&0u16.to_le_bytes());
        centrais.extend_from_slice(&0u16.to_le_bytes());
        centrais.extend_from_slice(&0u32.to_le_bytes());
        centrais.extend_from_slice(&offset.to_le_bytes());
        centrais.extend_from_slice(nome_bytes);
    }

    let offset_central = u32::try_from(locais.len())
        .map_err(|_| Recusa::entrada_invalida("arquivo ZIP excede 4 GiB"))?;
    let central_len = u32::try_from(centrais.len())
        .map_err(|_| Recusa::entrada_invalida("diretório central excede limite PKZIP 2.0"))?;

    let mut saida = Vec::with_capacity(locais.len() + centrais.len() + 22);
    saida.extend_from_slice(&locais);
    saida.extend_from_slice(&centrais);
    saida.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    saida.extend_from_slice(&0u16.to_le_bytes());
    saida.extend_from_slice(&0u16.to_le_bytes());
    saida.extend_from_slice(&qtd_u16.to_le_bytes());
    saida.extend_from_slice(&qtd_u16.to_le_bytes());
    saida.extend_from_slice(&central_len.to_le_bytes());
    saida.extend_from_slice(&offset_central.to_le_bytes());
    saida.extend_from_slice(&0u16.to_le_bytes());
    Ok(saida)
}
