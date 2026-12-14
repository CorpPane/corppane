//! A cópia das funções de IP reservado em `nucleo_ajudante_fio::ip_reservado` (o binário root
//! não puxa a fundação) tem que responder igual à original de `nucleo_fundacao::ssrf`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nucleo_ajudante_fio::ip_reservado as copia;
use nucleo_fundacao::ssrf as original;

#[test]
fn ipv4_igual_ao_da_fundacao() {
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            for c in [0u8, 1, 2, 88, 99, 100, 113, 168, 254, 255] {
                for d in [0u8, 1, 254, 255] {
                    let ip = Ipv4Addr::new(a, b, c, d);
                    assert_eq!(
                        copia::ipv4_privado_ou_reservado(ip),
                        original::ipv4_privado_ou_reservado(ip),
                        "{ip}"
                    );
                }
            }
        }
    }
}

#[test]
fn ipv6_igual_ao_da_fundacao() {
    let v4s: Vec<Ipv4Addr> = (0..=255u8)
        .flat_map(|a| [0u8, 64, 127, 168, 254].map(|b| Ipv4Addr::new(a, b, 2, 1)))
        .collect();
    let mut amostra: Vec<Ipv6Addr> = Vec::new();
    for s0 in 0..=0xffffu16 {
        amostra.push(Ipv6Addr::new(s0, 0, 0, 0, 0, 0, 0, 1));
        amostra.push(Ipv6Addr::new(s0, 0x0db8, 0, 0, 0, 0, 0, 1));
    }
    for s1 in 0..=0xffffu16 {
        amostra.push(Ipv6Addr::new(0x2001, s1, 0, 0, 0, 0, 0, 1));
        amostra.push(Ipv6Addr::new(0x0064, 0xff9b, s1, 0, 0, 0, 0, 1));
    }
    for v4 in &v4s {
        let [a, b, c, d] = v4.octets();
        let (hi, lo) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
        amostra.push(v4.to_ipv6_mapped());
        amostra.push(Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo));
        amostra.push(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, hi, lo));
        amostra.push(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, hi, lo));
        amostra.push(Ipv6Addr::new(0x2002, hi, lo, 0, 0, 0, 0, 1));
        amostra.push(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, hi, lo));
    }
    amostra.push(Ipv6Addr::UNSPECIFIED);
    amostra.push(Ipv6Addr::LOCALHOST);
    for ip in amostra {
        assert_eq!(
            copia::ipv6_privado_ou_reservado(ip),
            original::ipv6_privado_ou_reservado(ip),
            "{ip}"
        );
        assert_eq!(
            copia::ip_privado_ou_reservado(IpAddr::V6(ip)),
            original::ip_privado_ou_reservado(IpAddr::V6(ip)),
            "{ip}"
        );
    }
}

#[test]
fn host_interno_igual_ao_da_fundacao() {
    for h in [
        "",
        " ",
        "localhost",
        "LOCALHOST.",
        "a.localhost",
        "impressora.local",
        "x.internal",
        "casa.home.arpa",
        "metadata.google.internal",
        "exemplo.com",
        "local",
        "internal.exemplo.com",
        "exemplo.com.",
        "home.arpa.exemplo",
    ] {
        assert_eq!(copia::host_interno(h), original::host_interno(h), "{h:?}");
    }
}
