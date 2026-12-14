//! Validadores de nome e caminho do Caderno 3 que o protocolo do `ajudante` usa. Moram aqui
//! (e não em `nucleo_equipe::c3`) para o binário root não depender do `nucleo-equipe`; o
//! `nucleo_equipe::c3` reexporta as constantes e embrulha as funções devolvendo `ErroC3`.

use crate::erro::ErroProtocolo;

/// Nomes de usuário Linux estritamente reservados (`C3-29.3.1`).
pub const USUARIOS_SO_RESERVADOS: &[&str] = &[
    "root", "admin", "daemon", "bin", "sys", "sync", "nobody", "www-data", "sudo", "wheel",
    "docker", "servico", "ajudante",
];

/// Grupos privilegiados de sistema nos quais membros nunca podem entrar (`C3-29.3.1`).
pub const GRUPOS_SO_PRIVILEGIADOS: &[&str] =
    &["sudo", "wheel", "adm", "docker", "shadow", "disk", "root"];

/// Confere se `valor` possui exatamente 64 caracteres hexadecimais ASCII (SHA-256).
pub fn eh_hex_64(valor: &str) -> bool {
    valor.len() == 64 && valor.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Valida nome de usuário Linux gerenciado (`^[a-z][a-z0-9_-]{1,30}$`) e recusa reservados.
pub fn validar_usuario_so(usuario: &str) -> Result<(), ErroProtocolo> {
    let bytes = usuario.as_bytes();
    if !(2..=31).contains(&bytes.len()) {
        return Err(ErroProtocolo::invalido(
            "usuario_so.invalido",
            "Nome de usuário do sistema operacional deve ter entre 2 e 31 caracteres.",
        )
        .com_regra("C3-29.3.1"));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(ErroProtocolo::invalido(
            "usuario_so.invalido",
            "Nome de usuário do sistema operacional deve começar com letra minúscula ASCII.",
        )
        .com_regra("C3-29.3.1"));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(ErroProtocolo::invalido(
            "usuario_so.invalido",
            "Nome de usuário do sistema operacional contém caractere proibido.",
        )
        .com_regra("C3-29.3.1"));
    }
    if usuario.starts_with("systemd-") || USUARIOS_SO_RESERVADOS.contains(&usuario) {
        return Err(ErroProtocolo::proibido(
            "usuario_so.reservado",
            "Nome de usuário reservado do sistema não pode ser gerenciado.",
        )
        .com_regra("C3-29.3.1"));
    }
    Ok(())
}

/// Valida identificador de área (`^[a-z0-9][a-z0-9-]{0,30}$`, `1..=31` chars, `C3-23.1`).
pub fn validar_area_id(area_id: &str) -> Result<(), ErroProtocolo> {
    let bytes = area_id.as_bytes();
    if !(1..=31).contains(&bytes.len()) {
        return Err(ErroProtocolo::invalido(
            "area.id_invalido",
            "Identificador de área deve ter entre 1 e 31 caracteres.",
        )
        .com_regra("C3-23.1"));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ErroProtocolo::invalido(
            "area.id_invalido",
            "Identificador de área deve começar com letra minúscula ou dígito ASCII.",
        )
        .com_regra("C3-23.1"));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ErroProtocolo::invalido(
            "area.id_invalido",
            "Identificador de área contém caractere inválido.",
        )
        .com_regra("C3-23.1"));
    }
    Ok(())
}

/// Valida `raiz_rel` de uma área: segmento relativo único, sem `/`, `..`, `\` nem controles (`C3-29.3.3`).
pub fn validar_raiz_rel(raiz_rel: &str) -> Result<(), ErroProtocolo> {
    let bytes = raiz_rel.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(ErroProtocolo::invalido(
            "area.raiz_rel_invalida",
            "Caminho relativo da área deve ter entre 1 e 64 bytes.",
        )
        .com_regra("C3-29.3.3"));
    }
    if raiz_rel == "." || raiz_rel == ".." || raiz_rel.starts_with('.') || raiz_rel.contains("..") {
        return Err(ErroProtocolo::invalido(
            "area.raiz_rel_invalida",
            "Caminho relativo da área não pode conter ponto inicial ou '..'.",
        )
        .com_regra("C3-29.3.3"));
    }
    if bytes
        .iter()
        .any(|&b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return Err(ErroProtocolo::invalido(
            "area.raiz_rel_invalida",
            "Caminho relativo da área não pode conter '/', '\\\\' ou caracteres de controle.",
        )
        .com_regra("C3-29.3.3"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(ErroProtocolo::invalido(
            "area.raiz_rel_invalida",
            "Caminho relativo da área aceita apenas [a-z0-9_-].",
        )
        .com_regra("C3-29.3.3"));
    }
    Ok(())
}

/// Valida caminho relativo multi-segmento seguro (sem `/` inicial, sem `..`, sem `\`, sem controles).
pub fn validar_caminho_relativo_seguro(
    caminho: &str,
    codigo_erro: &str,
) -> Result<(), ErroProtocolo> {
    let bytes = caminho.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return Err(ErroProtocolo::invalido(
            codigo_erro,
            "Caminho relativo deve ter entre 1 e 256 bytes.",
        ));
    }
    if caminho.starts_with('/') || caminho.ends_with('/') {
        return Err(ErroProtocolo::invalido(
            codigo_erro,
            "Caminho relativo não pode começar nem terminar com '/'.",
        ));
    }
    if bytes.iter().any(|&b| b == b'\\' || b < 0x20 || b == 0x7f) {
        return Err(ErroProtocolo::invalido(
            codigo_erro,
            "Caminho relativo contém barra invertida ou caractere de controle.",
        ));
    }
    for segmento in caminho.split('/') {
        if segmento.is_empty() || segmento == "." || segmento == ".." {
            return Err(ErroProtocolo::invalido(
                codigo_erro,
                "Caminho relativo contém segmento vazio, '.' ou '..'.",
            ));
        }
    }
    Ok(())
}
