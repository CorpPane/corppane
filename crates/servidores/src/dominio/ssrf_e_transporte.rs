//! Validação anti-SSRF (herdando `nucleo_fundacao::ssrf`), cadeia `proxy_jump`, `cloudflared_access`,
//! chave de pool e negociação SSH com mitigação Terrapin (`C13-07`, `C13-09`, `C13-11`, `TC13-02`, `TC13-08`).

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{host_interno, ip_privado_ou_reservado};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::modelo::{
    EstadoServidor, ModoTransporte, validar_host_sintaxe, validar_hostname_access,
};

/// Profundidade máxima permitida de saltos `proxy_jump` (`C13-07.3`).
pub const MAX_SALTOS_PROXY_JUMP: usize = 2;
/// Tamanho mínimo permitido (em bits) para chaves RSA quando `rsa-sha2-*` estiver habilitado (`TC13-02(e)`).
pub const MIN_BITS_CHAVE_RSA: u32 = 2048;
/// Teto do payload de Cloudflare Access Service Token lido do Cofre (`4 KiB`).
pub const MAX_CF_ACCESS_TOKEN_BYTES: usize = 4 * 1024;
/// Faixa de tamanho de `CF-Access-Client-Id`.
pub const MIN_CF_ACCESS_CLIENT_ID_BYTES: usize = 4;
pub const MAX_CF_ACCESS_CLIENT_ID_BYTES: usize = 256;
/// Faixa de tamanho de `CF-Access-Client-Secret`.
pub const MIN_CF_ACCESS_CLIENT_SECRET_BYTES: usize = 8;
pub const MAX_CF_ACCESS_CLIENT_SECRET_BYTES: usize = 512;

/// Endereços IP bloqueados INCONDICIONALMENTE mesmo quando `permitir_destino_privado == true` (`C13-09.2` / Achado #4).
pub fn ip_bloqueio_absoluto(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_bloqueio_absoluto(v4),
        IpAddr::V6(v6) => ipv6_bloqueio_absoluto(v6),
    }
}

fn ipv4_bloqueio_absoluto(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    // 0.0.0.0/8 (unspecified / rede atual)
    if a == 0 {
        return true;
    }
    // 169.254.0.0/16 (link-local + AWS/GCP/Azure IMDS 169.254.169.254)
    if a == 169 && b == 254 {
        return true;
    }
    // 100.100.100.200/32 (Alibaba Cloud metadata)
    if a == 100 && b == 100 && c == 100 && d == 200 {
        return true;
    }
    // 192.0.0.0/24 (RFC 6890 IETF Protocol Assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.88.99.0/24 (6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return true;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 224.0.0.0/4 (multicast) e 240.0.0.0/4 (reservado + broadcast)
    if a >= 224 {
        return true;
    }
    false
}

fn ipv6_bloqueio_absoluto(ip: Ipv6Addr) -> bool {
    // ::1 (loopback) é controlado separadamente por `permitir_loopback`
    if ip.is_loopback() {
        return false;
    }
    if ip.is_unspecified() {
        return true;
    }
    let segs = ip.segments();
    // AWS IMDSv2 IPv6 (fd00:ec2::254/128)
    if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return true;
    }
    // Todo o bloco 0000::/8 (exceto ::1 já tratado) é reservado pela IANA/RFC 4291:
    // cobre ::/128, ::/96, ::ffff:0:0/96, ::ffff:0:0:0/96 (SIIT), ::ffff:0:0:0:1 e NAT64 64:ff9b::
    if (segs[0] & 0xff00) == 0x0000 {
        return true;
    }
    // 6to4 (2002::/16)
    if segs[0] == 0x2002 {
        return true;
    }
    // Teredo (2001::/32), Benchmarking (2001:2::/48), ORCHID (2001:10::/28, 2001:20::/28)
    if segs[0] == 0x2001
        && (segs[1] == 0x0000
            || (segs[1] == 0x0002 && segs[2] == 0x0000)
            || (segs[1] & 0xfff0) == 0x0010
            || (segs[1] & 0xfff0) == 0x0020)
    {
        return true;
    }
    // Discard-only (100::/64)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // Link-local (fe80::/10)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Site-local obsoleto (fec0::/10)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Multicast (ff00::/8)
    if (segs[0] & 0xff00) == 0xff00 {
        return true;
    }
    false
}

fn eh_privado_optin_permitido(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Hostnames de metadados de nuvem bloqueados mesmo com `permitir_destino_privado = true` (`C13-09.2`).
pub fn hostname_metadados_absoluto(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == "metadata.google.internal"
        || h.ends_with(".metadata.google.internal")
        || h == "metadata.goog"
        || h.ends_with(".metadata.goog")
        || h == "metadata.azure.com"
        || h.ends_with(".metadata.azure.com")
        || h == "instance-data"
        || h.starts_with("instance-data.")
        || h.ends_with(".instance-data")
}

/// Valida um endereço IP resolvido para destino SSH sob `nucleo_fundacao::ssrf` + `C13-09`.
pub fn validar_ip_destino_ssh(
    ip: IpAddr,
    permitir_destino_privado: bool,
    permitir_loopback: bool,
) -> Result<(), Recusa> {
    if ip_bloqueio_absoluto(ip) {
        return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
    }
    if ip.is_loopback() {
        if permitir_destino_privado && permitir_loopback {
            return Ok(());
        }
        return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
    }
    if ip_privado_ou_reservado(ip) {
        if permitir_destino_privado && eh_privado_optin_permitido(ip) {
            return Ok(());
        }
        return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
    }
    Ok(())
}

/// Valida `host` e TODOS os IPs resolvidos (anti-DNS-rebinding em toda reconexão do pool, `C13-09.3`),
/// devolvendo o IP pinado aprovado.
pub fn validar_host_e_ips_destino(
    host: &str,
    ips_resolvidos: &[IpAddr],
    permitir_destino_privado: bool,
    permitir_loopback: bool,
) -> Result<IpAddr, Recusa> {
    validar_host_sintaxe(host)?;
    if hostname_metadados_absoluto(host) {
        return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
    }
    let sem_colchetes = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip_literal) = IpAddr::from_str(sem_colchetes) {
        validar_ip_destino_ssh(ip_literal, permitir_destino_privado, permitir_loopback)?;
        return Ok(ip_literal);
    }

    let lower = sem_colchetes.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        if !(permitir_destino_privado && permitir_loopback) {
            return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
        }
    } else if host_interno(sem_colchetes) && !permitir_destino_privado {
        return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
    }

    if ips_resolvidos.is_empty() {
        return Err(Recusa::nova(502, "servidor.dns_sem_enderecos"));
    }
    for &ip in ips_resolvidos {
        validar_ip_destino_ssh(ip, permitir_destino_privado, permitir_loopback)?;
    }
    Ok(ips_resolvidos[0])
}

/// Para `proxy_jump` (`C13-07.3` / Achado #4):
/// - se `permitir_destino_privado == false`, exige resolução local validada e passa o IP literal ao bastion;
/// - se `permitir_destino_privado == true`, ainda valida IP literal via `validar_ip_destino_ssh` e bloqueia
///   `localhost`/`*.localhost` sem `permitir_loopback` MESMO quando `ips_resolvidos` for vazio!
pub fn resolver_destino_para_proxy_jump(
    host: &str,
    ips_resolvidos: &[IpAddr],
    permitir_destino_privado: bool,
    permitir_loopback: bool,
) -> Result<String, Recusa> {
    if !permitir_destino_privado {
        let ip_pinado = validar_host_e_ips_destino(host, ips_resolvidos, false, false)?;
        Ok(ip_pinado.to_string())
    } else {
        validar_host_sintaxe(host)?;
        if hostname_metadados_absoluto(host) {
            return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
        }
        let sem_colchetes = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip_literal) = IpAddr::from_str(sem_colchetes) {
            validar_ip_destino_ssh(ip_literal, true, permitir_loopback)?;
            return Ok(ip_literal.to_string());
        }
        let lower = sem_colchetes.trim_end_matches('.').to_ascii_lowercase();
        if (lower == "localhost" || lower.ends_with(".localhost")) && !permitir_loopback {
            return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
        }
        if !ips_resolvidos.is_empty() {
            let ip_pinado = validar_host_e_ips_destino(
                host,
                ips_resolvidos,
                permitir_destino_privado,
                permitir_loopback,
            )?;
            return Ok(ip_pinado.to_string());
        }
        Ok(host.to_owned())
    }
}

/// Metadados de um salto na cadeia `proxy_jump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaltoProxyJump {
    pub servidor_id: String,
    pub bastion_id: Option<String>,
    pub estado_conexao: EstadoServidor,
    pub host_key_sha256: Option<String>,
    pub chave_cofre_id: String,
}

/// Valida cadeia `proxy_jump` (profundidade `<= 2`, encadeamento coerente entre saltos consecutivos,
/// sem ciclos, todos os saltos pinados e ativos) e devolve assinatura canônica (`C13-07.3`, Achado #12).
pub fn validar_cadeia_proxy_jump(
    alvo_id: &str,
    saltos_ordenados: &[SaltoProxyJump],
) -> Result<String, Recusa> {
    if saltos_ordenados.is_empty() || saltos_ordenados.len() > MAX_SALTOS_PROXY_JUMP {
        return Err(Recusa::conflito("servidor.salto_invalido"));
    }
    let mut visitados = HashSet::new();
    visitados.insert(alvo_id);
    let mut partes_assinatura = Vec::with_capacity(saltos_ordenados.len());

    for (idx, salto) in saltos_ordenados.iter().enumerate() {
        if !visitados.insert(salto.servidor_id.as_str()) {
            return Err(Recusa::conflito("servidor.salto_invalido"));
        }
        if salto.estado_conexao.bloqueado_para_operacao() {
            return Err(Recusa::conflito("servidor.salto_indisponivel"));
        }
        let Some(ref fp) = salto.host_key_sha256 else {
            return Err(Recusa::conflito("servidor.aguardando_host_key"));
        };
        // Verifica encadeamento consecutivo: salto[i].bastion_id == Some(salto[i+1].servidor_id)
        if let Some(proximo) = saltos_ordenados.get(idx + 1)
            && salto.bastion_id.as_deref() != Some(proximo.servidor_id.as_str())
        {
            return Err(Recusa::conflito("servidor.salto_invalido"));
        }
        partes_assinatura.push(format!(
            "{}:{}:{}",
            salto.servidor_id, salto.chave_cofre_id, fp
        ));
    }

    if let Some(ultimo) = saltos_ordenados.last()
        && ultimo.bastion_id.is_some()
    {
        return Err(Recusa::conflito("servidor.salto_invalido"));
    }

    Ok(partes_assinatura.join("->"))
}

/// Monta o `argv` fixo de `cloudflared_access` sem shell (`C13-07.2`).
/// Credenciais de Cloudflare Access Service Token **nunca** entram em `argv` (ficam expostas
/// em `/proc/<pid>/cmdline` e `ps`); entram somente por variáveis de ambiente via
/// [`montar_env_cloudflared`].
pub fn montar_argv_cloudflared(hostname_access: &str) -> Result<Vec<String>, Recusa> {
    validar_hostname_access(hostname_access)?;
    Ok(vec![
        "access".to_owned(),
        "ssh".to_owned(),
        "--hostname".to_owned(),
        hostname_access.to_owned(),
    ])
}

/// Par Cloudflare Access Service Token (`CF-Access-Client-Id` + `CF-Access-Client-Secret`),
/// mantido em memória zerada (`Zeroizing`) apenas durante o disparo do processo `cloudflared`.
#[derive(Clone, PartialEq, Eq)]
pub struct CloudflaredServiceToken {
    pub client_id: Zeroizing<String>,
    pub client_secret: Zeroizing<String>,
}

impl fmt::Debug for CloudflaredServiceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflaredServiceToken")
            .field("client_id", &"[REDIGIDO]")
            .field("client_secret", &"[REDIGIDO]")
            .finish()
    }
}

fn apenas_ascii_imprimivel_sem_espaco(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Valida `CF-Access-Client-Id` sem jamais ecoar o valor no erro.
pub fn validar_cf_access_client_id(id: &str) -> Result<(), Recusa> {
    if !(MIN_CF_ACCESS_CLIENT_ID_BYTES..=MAX_CF_ACCESS_CLIENT_ID_BYTES).contains(&id.len())
        || id.starts_with('-')
        || !apenas_ascii_imprimivel_sem_espaco(id)
    {
        return Err(Recusa::nova(422, "servidor.cf_access_token_invalido"));
    }
    Ok(())
}

/// Valida `CF-Access-Client-Secret` sem jamais ecoar o valor no erro.
pub fn validar_cf_access_client_secret(secret: &str) -> Result<(), Recusa> {
    if !(MIN_CF_ACCESS_CLIENT_SECRET_BYTES..=MAX_CF_ACCESS_CLIENT_SECRET_BYTES)
        .contains(&secret.len())
        || !apenas_ascii_imprimivel_sem_espaco(secret)
    {
        return Err(Recusa::nova(422, "servidor.cf_access_token_invalido"));
    }
    Ok(())
}

fn deserializar_zeroizing<'de, D>(d: D) -> Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(d).map(Zeroizing::new)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CfAccessTokenJson {
    #[serde(deserialize_with = "deserializar_zeroizing")]
    client_id: Zeroizing<String>,
    #[serde(deserialize_with = "deserializar_zeroizing")]
    client_secret: Zeroizing<String>,
}

fn remover_aspas_par(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Interpreta o segredo decifrado do Cofre contendo o Service Token Cloudflare Access.
///
/// Formatos aceitos:
/// 1. JSON estrito `{"client_id": "...", "client_secret": "..."}`;
/// 2. Duas linhas `chave=valor` ou `chave: valor` com `CF-Access-Client-Id` /
///    `CF_ACCESS_CLIENT_ID` / `TUNNEL_SERVICE_TOKEN_ID` / `client_id` e
///    `CF-Access-Client-Secret` / `CF_ACCESS_CLIENT_SECRET` / `TUNNEL_SERVICE_TOKEN_SECRET` /
///    `client_secret`.
///
/// Nunca inclui conteúdo do material nem detalhes do parser na `Recusa` (evita vazamento em logs).
pub fn parsear_cf_access_service_token(
    material: &[u8],
) -> Result<CloudflaredServiceToken, Recusa> {
    let invalido = || Recusa::nova(422, "servidor.cf_access_token_invalido");
    if material.is_empty() || material.len() > MAX_CF_ACCESS_TOKEN_BYTES {
        return Err(invalido());
    }
    let bruto = std::str::from_utf8(material).map_err(|_| invalido())?;
    let limpo = Zeroizing::new(bruto.trim().to_owned());
    if limpo.is_empty() || limpo.to_ascii_uppercase().contains("PRIVATE KEY") {
        return Err(invalido());
    }

    let (client_id, client_secret) = if limpo.starts_with('{') {
        let parsed: CfAccessTokenJson = serde_json::from_str(&limpo).map_err(|_| invalido())?;
        (
            Zeroizing::new(parsed.client_id.trim().to_owned()),
            Zeroizing::new(parsed.client_secret.trim().to_owned()),
        )
    } else {
        let mut id: Option<Zeroizing<String>> = None;
        let mut secret: Option<Zeroizing<String>> = None;
        for linha in limpo.lines() {
            let l = linha.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let sep = l
                .find('=')
                .into_iter()
                .chain(l.find(':'))
                .min()
                .ok_or_else(invalido)?;
            let chave = l[..sep].trim().to_ascii_lowercase();
            let valor = remover_aspas_par(&l[sep + 1..]);
            match chave.as_str() {
                "client_id"
                | "cf-access-client-id"
                | "cf_access_client_id"
                | "tunnel_service_token_id" => {
                    if id.is_some() {
                        return Err(invalido());
                    }
                    id = Some(Zeroizing::new(valor.to_owned()));
                }
                "client_secret"
                | "cf-access-client-secret"
                | "cf_access_client_secret"
                | "tunnel_service_token_secret" => {
                    if secret.is_some() {
                        return Err(invalido());
                    }
                    secret = Some(Zeroizing::new(valor.to_owned()));
                }
                _ => return Err(invalido()),
            }
        }
        let (Some(cid), Some(csec)) = (id, secret) else {
            return Err(invalido());
        };
        (cid, csec)
    };

    validar_cf_access_client_id(&client_id)?;
    validar_cf_access_client_secret(&client_secret)?;
    Ok(CloudflaredServiceToken {
        client_id,
        client_secret,
    })
}

/// Monta o ambiente mínimo do processo `cloudflared` (após `env_clear()`).
/// Quando há Service Token, injeta somente `TUNNEL_SERVICE_TOKEN_ID` e
/// `TUNNEL_SERVICE_TOKEN_SECRET` (lidos nativamente por `cloudflared access ssh`, sem expor
/// segredos em `argv`/`/proc/<pid>/cmdline`).
pub fn montar_env_cloudflared(
    token: Option<&CloudflaredServiceToken>,
) -> Vec<(&'static str, Zeroizing<String>)> {
    let mut env = vec![
        ("PATH", Zeroizing::new("/usr/local/bin:/usr/bin:/bin".to_owned())),
        ("HOME", Zeroizing::new("/nonexistent".to_owned())),
        ("NO_COLOR", Zeroizing::new("1".to_owned())),
    ];
    if let Some(t) = token {
        env.push(("TUNNEL_SERVICE_TOKEN_ID", t.client_id.clone()));
        env.push(("TUNNEL_SERVICE_TOKEN_SECRET", t.client_secret.clone()));
    }
    env
}

/// Verifica integridade de permissões, propriedade `root` (`uid == 0`) e ausência de symlinks
/// no binário `cloudflared` e em todos os seus diretórios ancestrais (`C13-07.2` / Achado #4).
pub fn validar_binario_cloudflared_caminho(caminho: &Path) -> Result<(), Recusa> {
    validar_binario_cloudflared_caminho_opcoes(caminho, true)
}

pub fn validar_binario_cloudflared_caminho_opcoes(
    caminho: &Path,
    exigir_uid_root: bool,
) -> Result<(), Recusa> {
    if !caminho.is_absolute() {
        return Err(Recusa::proibido("servidor.cloudflared_caminho_invalido"));
    }
    let meta = fs::symlink_metadata(caminho)
        .map_err(|_| Recusa::proibido("servidor.cloudflared_ausente"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(Recusa::proibido("servidor.cloudflared_caminho_invalido"));
    }
    #[cfg(unix)]
    {
        if exigir_uid_root && meta.uid() != 0 {
            return Err(Recusa::proibido("servidor.cloudflared_permissao_insegura"));
        }
        let modo = meta.permissions().mode();
        if (modo & 0o022) != 0 {
            return Err(Recusa::proibido("servidor.cloudflared_permissao_insegura"));
        }
        let mut ancestral = caminho.parent();
        while let Some(dir) = ancestral {
            if dir.as_os_str().is_empty() {
                break;
            }
            let dmeta = fs::symlink_metadata(dir)
                .map_err(|_| Recusa::proibido("servidor.cloudflared_permissao_insegura"))?;
            if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() {
                return Err(Recusa::proibido("servidor.cloudflared_caminho_invalido"));
            }
            if exigir_uid_root && dmeta.uid() != 0 {
                return Err(Recusa::proibido("servidor.cloudflared_permissao_insegura"));
            }
            let dmodo = dmeta.permissions().mode();
            if (dmodo & 0o022) != 0 {
                return Err(Recusa::proibido("servidor.cloudflared_permissao_insegura"));
            }
            ancestral = dir.parent();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = exigir_uid_root;
    }
    Ok(())
}

/// Chave canônica do pool de conexões SSH (`C13-08.1` / Achado #12: inclui `chave_rotacionado_em`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChavePoolSsh {
    pub servidor_id: String,
    pub transporte: ModoTransporte,
    pub host_efetivo: String,
    pub porta: u16,
    pub usuario_remoto: String,
    pub chave_cofre_id: String,
    pub chave_rotacionado_em: i64,
    pub host_key_sha256: String,
    pub cadeia_transporte_assinatura: String,
    pub usuario_so_ponte: Option<String>,
}

/// Oferta de algoritmos anunciada pelo servidor remoto durante o `KEXINIT` SSH (`C13-11` / `TC13-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct OfertaAlgoritmosSsh {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub cifras: Vec<String>,
    pub macs: Vec<String>,
    pub kex_strict_servidor: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoliticaAlgoritmosSsh {
    pub permitir_rsa_sha2: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegociacaoSshAprovada {
    pub kex: String,
    pub host_key: String,
    pub cifra: String,
    pub mac: Option<String>,
    pub kex_strict_ativo: bool,
}

/// Ordem exata da tabela `C13-11` (Achado #12).
const KEX_PERMITIDOS: &[&str] = &[
    "mlkem768x25519-sha256",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
];

/// Ordem exata da tabela `C13-11`: `aes256-gcm` > `aes128-gcm` > `chacha20-poly1305` > `aes256-ctr` > `aes128-ctr`.
const CIFRAS_COM_KEX_STRICT: &[&str] = &[
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "chacha20-poly1305@openssh.com",
    "aes256-ctr",
    "aes128-ctr",
];

/// Sem `kex-strict-s-v00@openssh.com` (Terrapin CVE-2023-48795): recusa `chacha20-poly1305`!
const CIFRAS_SEM_KEX_STRICT: &[&str] = &[
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes128-ctr",
];

const MACS_COM_KEX_STRICT: &[&str] = &[
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
];

/// Sem `kex-strict-s-v00@openssh.com`: recusa TODOS os MACs `*-etm@openssh.com` (Terrapin)!
const MACS_SEM_KEX_STRICT: &[&str] = &["hmac-sha2-256", "hmac-sha2-512"];

fn primeiro_comum(preferidos: &[&str], oferecidos: &[String]) -> Option<String> {
    for &p in preferidos {
        if oferecidos.iter().any(|o| o == p) {
            return Some(p.to_owned());
        }
    }
    None
}

fn eh_cifra_aead(cifra: &str) -> bool {
    matches!(
        cifra,
        "chacha20-poly1305@openssh.com" | "aes256-gcm@openssh.com" | "aes128-gcm@openssh.com"
    )
}

/// Valida o tamanho mínimo de chave RSA (`>= 2048` bits — `TC13-02(e)` / Achado #12).
pub fn validar_tamanho_chave_rsa(bits: u32) -> Result<(), Recusa> {
    if bits < MIN_BITS_CHAVE_RSA {
        return Err(Recusa::nova(422, "servidor.algoritmo_inseguro"));
    }
    Ok(())
}

/// Negocia algoritmos SSH pré-autenticação com mitigação completa Terrapin (`C13-11`, `TC13-02`).
pub fn negociar_algoritmos_ssh(
    oferta: &OfertaAlgoritmosSsh,
    politica: &PoliticaAlgoritmosSsh,
) -> Result<NegociacaoSshAprovada, Recusa> {
    let Some(kex) = primeiro_comum(KEX_PERMITIDOS, &oferta.kex) else {
        return Err(Recusa::nova(422, "servidor.algoritmo_inseguro"));
    };

    let host_keys_permitidos: &[&str] = if politica.permitir_rsa_sha2 {
        &[
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "rsa-sha2-512",
            "rsa-sha2-256",
        ]
    } else {
        &["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384"]
    };
    let Some(host_key) = primeiro_comum(host_keys_permitidos, &oferta.host_keys) else {
        return Err(Recusa::nova(422, "servidor.algoritmo_inseguro"));
    };

    let cifras_candidatas = if oferta.kex_strict_servidor {
        CIFRAS_COM_KEX_STRICT
    } else {
        CIFRAS_SEM_KEX_STRICT
    };
    let macs_candidatos = if oferta.kex_strict_servidor {
        MACS_COM_KEX_STRICT
    } else {
        MACS_SEM_KEX_STRICT
    };

    for &cifra in cifras_candidatas {
        if !oferta.cifras.iter().any(|c| c == cifra) {
            continue;
        }
        if eh_cifra_aead(cifra) {
            return Ok(NegociacaoSshAprovada {
                kex,
                host_key,
                cifra: cifra.to_owned(),
                mac: None,
                kex_strict_ativo: oferta.kex_strict_servidor,
            });
        }
        if let Some(mac) = primeiro_comum(macs_candidatos, &oferta.macs) {
            return Ok(NegociacaoSshAprovada {
                kex,
                host_key,
                cifra: cifra.to_owned(),
                mac: Some(mac),
                kex_strict_ativo: oferta.kex_strict_servidor,
            });
        }
    }

    Err(Recusa::nova(422, "servidor.algoritmo_inseguro"))
}

/// Aplica a regra estrita pré-`NEWKEYS` de `kex-strict` (`CVE-2023-48795`, `TC13-02 (f)`).
pub fn validar_sequencia_pre_newkeys(
    kex_strict_ativo: bool,
    recebeu_pacote_ignorado_pre_newkeys: bool,
) -> Result<(), Recusa> {
    if kex_strict_ativo && recebeu_pacote_ignorado_pre_newkeys {
        return Err(Recusa::nova(422, "servidor.algoritmo_inseguro"));
    }
    Ok(())
}
