//! Cópia fiel das quatro funções puras de `nucleo_fundacao::ssrf` que o protocolo usa
//! (`ipv4_privado_ou_reservado`, `ipv6_privado_ou_reservado`, `ip_privado_ou_reservado`,
//! `host_interno`). Copiadas para o binário root não puxar a fundação (`sqlx`, `tokio`, `url`).
//! O teste `ip_reservado_igual_ao_da_fundacao` em `crates/equipe/tests/` confere as duas cópias
//! numa varredura; quem mudar uma muda a outra na mesma revisão.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Retorna `true` para qualquer endereço IPv4 privado, loopback, link-local, CGNAT, protocolo,
/// benchmark, documentação, multicast, broadcast ou reservado (RFC 6890 / R12).
pub fn ipv4_privado_ou_reservado(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 0.0.0.0/8 (rede atual / unspecified)
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local + metadados de nuvem 169.254.169.254)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    // 192.0.0.0/24 (RFC 6890 IETF Protocol Assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && c == 2 {
        return true;
    }
    // 192.88.99.0/24 (6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return true;
    }
    // 198.18.0.0/15 (RFC 2544 benchmark)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && b == 51 && c == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) e 240.0.0.0/4 (reservado + broadcast 255.255.255.255)
    if a >= 224 {
        return true;
    }
    false
}

/// Retorna `true` para qualquer endereço IPv6 privado, reservado, loopback, link-local (`fe80::/10`),
/// ULA (`fc00::/7`), multicast, documentação, Teredo, ou qualquer formato com IPv4 embutido privado
/// (`::ffff:0:0/96`, `::/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`).
pub fn ipv6_privado_ou_reservado(ip: Ipv6Addr) -> bool {
    // IPv4-mapped (::ffff:0:0/96): desembrulha e valida como IPv4
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_privado_ou_reservado(v4);
    }
    let segs = ip.segments();
    // IPv4-translated / SIIT RFC 2765 (::ffff:0:0:0/96 -> 0:0:0:0:ffff:0:x:y)
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return true;
    }
    // Unspecified (::) e Loopback (::1)
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }
    // IPv4-compatible obsoleto (::/96 -> 0:0:0:0:0:0:x:y)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return ipv4_privado_ou_reservado(v4);
    }
    // NAT64 well-known (64:ff9b::/96) e local (64:ff9b:1::/48)
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        if segs[2] == 0x0001 {
            return true;
        }
        if segs[2..6] == [0, 0, 0, 0] {
            let v4 = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return ipv4_privado_ou_reservado(v4);
        }
    }
    // 6to4 (2002::/16): extrai o IPv4 embutido e valida
    if segs[0] == 0x2002 {
        let v4 = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        return ipv4_privado_ou_reservado(v4);
    }
    // Discard-only (100::/64)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // Teredo (2001::/32), Benchmarking (2001:2::/48), ORCHID (2001:10::/28, 2001:20::/28),
    // Documentação (2001:db8::/32)
    if segs[0] == 0x2001
        && (segs[1] == 0x0000
            || (segs[1] == 0x0002 && segs[2] == 0x0000)
            || segs[1] == 0x0db8
            || (segs[1] & 0xfff0) == 0x0010
            || (segs[1] & 0xfff0) == 0x0020)
    {
        return true;
    }
    // ULA (fc00::/7)
    if (segs[0] & 0xfe00) == 0xfc00 {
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

/// Retorna `true` se o endereço IP (v4 ou v6) for privado, local ou reservado.
pub fn ip_privado_ou_reservado(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_privado_ou_reservado(v4),
        IpAddr::V6(v6) => ipv6_privado_ou_reservado(v6),
    }
}

/// Retorna `true` para nomes de host reconhecidamente internos ou locais.
pub fn host_interno(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
        || h == "metadata.google.internal"
}
