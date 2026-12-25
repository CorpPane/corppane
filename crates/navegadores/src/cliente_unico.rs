#![forbid(unsafe_code)]

//! Cliente único do daemon UDS `nucleo-navegador` (achado R1 do contêiner de teste).
//!
//! O socket do daemon é `0660` e qualquer processo do grupo dele conecta. Na pilha em contêiner o
//! servico, o motor, o agente e o shell do terminal partilham uid e grupos, então o modo do
//! arquivo não separa o servico dos outros. Com o cliente único ligado, o daemon:
//!
//! 1. nasce **sem dono**; a primeira conexão que se registrar com um segredo de 32 bytes vira a
//!    dona até o daemon reiniciar (o daemon guarda só o SHA-256 do segredo);
//! 2. exige, como **primeira linha de toda conexão**, um aperto de mão `autenticar` (ou
//!    `registrar`, enquanto não há dono) antes de qualquer um dos 20 comandos;
//! 3. recusa outro segredo com `navegador.cliente_ja_registrado` e registra a tentativa no stderr
//!    com uid/pid do par (`SO_PEERCRED`), **nunca** o segredo.
//!
//! O segredo nasce na memória do servico ([`SegredoClienteUds::gerar`]), não vai a disco, log nem
//! ambiente. Quando o daemon reinicia, a instância muda e fica sem dono: o cliente registra de
//! novo sozinho e emite [`EventoClienteUnico::DaemonReiniciado`]; se outro processo registrou
//! antes (a janela entre o reinício e a próxima conferência do servico), o cliente emite
//! [`EventoClienteUnico::Tomado`] e passa a recusar todo comando com `navegador.cliente_tomado`.
//! A tomada é detectada, não impedida.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::c7::ErroC7;

pub const ERRO_CLIENTE_NAO_REGISTRADO: &str = "navegador.cliente_nao_registrado";
pub const ERRO_CLIENTE_JA_REGISTRADO: &str = "navegador.cliente_ja_registrado";
pub const ERRO_AUTENTICACAO_UDS: &str = "navegador.autenticacao_recusada";
pub const ERRO_CLIENTE_TOMADO: &str = "navegador.cliente_tomado";

/// Teto da linha de aperto de mão (a linha legítima tem ~110 bytes).
pub const MAX_LINHA_HANDSHAKE_BYTES: usize = 1024;
/// Tempo máximo para a primeira linha chegar numa conexão nova.
pub const TIMEOUT_HANDSHAKE_S: u64 = 10;

const TAM_SEGREDO: usize = 32;

/// Segredo de sessão do cliente único (32 bytes aleatórios). Zerado ao sair de escopo; `Debug`
/// não mostra o valor.
#[derive(Clone)]
pub struct SegredoClienteUds(Zeroizing<[u8; TAM_SEGREDO]>);

impl SegredoClienteUds {
    /// Gera um segredo novo com a entropia do sistema.
    pub fn gerar() -> Result<Self, ErroC7> {
        let mut bytes = Zeroizing::new([0u8; TAM_SEGREDO]);
        getrandom::fill(bytes.as_mut()).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_AUTENTICACAO_UDS,
                format!("Falha ao gerar o segredo do cliente único: {e}"),
            )
            .com_regra("PS-N1")
        })?;
        Ok(Self(bytes))
    }

    /// Segredo a partir de bytes conhecidos (testes).
    pub fn de_bytes(bytes: [u8; TAM_SEGREDO]) -> Self {
        let mut b = bytes;
        let s = Self(Zeroizing::new(b));
        b.zeroize();
        s
    }

    fn hex(&self) -> Zeroizing<String> {
        let mut s = Zeroizing::new(String::with_capacity(TAM_SEGREDO * 2));
        for b in self.0.iter() {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        s
    }
}

impl fmt::Debug for SegredoClienteUds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SegredoClienteUds([REDACTED])")
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn valor_hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Decodifica exatamente 64 dígitos hex minúsculos em 32 bytes (zerados ao sair de escopo).
fn decodificar_segredo(texto: &str) -> Option<Zeroizing<[u8; TAM_SEGREDO]>> {
    let b = texto.as_bytes();
    if b.len() != TAM_SEGREDO * 2 {
        return None;
    }
    let mut saida = Zeroizing::new([0u8; TAM_SEGREDO]);
    for (i, par) in b.as_chunks::<2>().0.iter().enumerate() {
        saida[i] = (valor_hex(par[0])? << 4) | valor_hex(par[1])?;
    }
    Some(saida)
}

fn resumo(segredo: &[u8; TAM_SEGREDO]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"nucleo-navegador/cliente-unico/v1\0");
    h.update(segredo);
    h.finalize().into()
}

/// Modo do aperto de mão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoHandshake {
    Registrar,
    Autenticar,
}

/// Primeira linha de toda conexão com o cliente único ligado.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoHandshakeUds {
    pub handshake: ModoHandshake,
    pub segredo: String,
}

impl Drop for PedidoHandshakeUds {
    fn drop(&mut self) {
        self.segredo.zeroize();
    }
}

impl PedidoHandshakeUds {
    pub(crate) fn novo(modo: ModoHandshake, segredo: &SegredoClienteUds) -> Self {
        let hex = segredo.hex();
        Self {
            handshake: modo,
            segredo: String::from(hex.as_str()),
        }
    }
}

/// Resultado aceito do aperto de mão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeAceito {
    /// Identificador aleatório desta vida do daemon (muda a cada partida).
    pub instancia: String,
    /// `true` quando esta conexão acabou de registrar o dono.
    pub registrou: bool,
}

/// Estado do lado do daemon: instância e dono (só o resumo do segredo).
#[derive(Debug)]
pub struct RegistroClienteUnico {
    instancia: String,
    dono: std::sync::Mutex<Option<[u8; 32]>>,
}

impl RegistroClienteUnico {
    pub fn novo() -> Result<Self, ErroC7> {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_AUTENTICACAO_UDS,
                format!("Falha ao gerar a instância do daemon: {e}"),
            )
        })?;
        let mut instancia = String::with_capacity(16);
        for x in b {
            instancia.push(char::from(HEX[usize::from(x >> 4)]));
            instancia.push(char::from(HEX[usize::from(x & 0x0f)]));
        }
        Ok(Self {
            instancia,
            dono: std::sync::Mutex::new(None),
        })
    }

    pub fn instancia(&self) -> &str {
        &self.instancia
    }

    pub fn tem_dono(&self) -> bool {
        self.dono.lock().map(|g| g.is_some()).unwrap_or(true)
    }

    /// Decide um pedido de aperto de mão. Registrar de novo com o MESMO segredo é aceito
    /// (conexões concorrentes do mesmo servico); com outro segredo, recusado.
    pub fn tratar(&self, pedido: &PedidoHandshakeUds) -> Result<HandshakeAceito, ErroC7> {
        let Some(segredo) = decodificar_segredo(&pedido.segredo) else {
            return Err(ErroC7::proibido(
                ERRO_AUTENTICACAO_UDS,
                "Aperto de mão recusado: segredo malformado.",
            )
            .com_regra("PS-N1"));
        };
        let r = resumo(&segredo);
        let mut dono = self.dono.lock().map_err(|_| {
            ErroC7::indisponivel(
                ERRO_AUTENTICACAO_UDS,
                "Registro do cliente único indisponível.",
            )
        })?;
        match (pedido.handshake, dono.as_ref()) {
            (ModoHandshake::Autenticar, None) => Err(ErroC7::nao_autenticado(
                ERRO_CLIENTE_NAO_REGISTRADO,
                "Daemon sem cliente registrado nesta instância.",
            )
            .com_regra("PS-N1")),
            (ModoHandshake::Registrar, None) => {
                *dono = Some(r);
                Ok(HandshakeAceito {
                    instancia: self.instancia.clone(),
                    registrou: true,
                })
            }
            (_, Some(atual)) => {
                if bool::from(atual.ct_eq(&r)) {
                    Ok(HandshakeAceito {
                        instancia: self.instancia.clone(),
                        registrou: false,
                    })
                } else {
                    // Registrar ou autenticar com outro segredo: esta instância já tem outro
                    // dono. O mesmo código nos dois modos deixa o servico perceber a tomada
                    // mesmo quando o intruso se registrou antes do primeiro `autenticar` dele.
                    Err(ErroC7::conflito(
                        ERRO_CLIENTE_JA_REGISTRADO,
                        "Daemon já tem outro cliente registrado nesta instância.",
                    )
                    .com_regra("PS-N1"))
                }
            }
        }
    }
}

/// O que o cliente percebeu no registro (para o servico auditar).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "evento", rename_all = "snake_case")]
pub enum EventoClienteUnico {
    /// Primeiro registro do servico (no boot).
    Registrado { instancia: String },
    /// O daemon reiniciou (instância nova) e o servico registrou de novo.
    DaemonReiniciado { anterior: String, instancia: String },
    /// Outro processo registrou antes do servico nesta instância: navegador desligado.
    Tomado { instancia: Option<String> },
}

/// Estado do lado do cliente.
#[derive(Debug, Default)]
pub(crate) struct EstadoClienteUnico {
    pub instancia: Option<String>,
    pub tomado: bool,
    pub eventos: Vec<EventoClienteUnico>,
}

impl EstadoClienteUnico {
    /// Anota um aperto de mão aceito e devolve se a instância mudou.
    pub fn aceito(&mut self, h: &HandshakeAceito) {
        match self.instancia.as_deref() {
            None => {
                self.eventos.push(EventoClienteUnico::Registrado {
                    instancia: h.instancia.clone(),
                });
            }
            Some(ant) if ant != h.instancia => {
                self.eventos.push(EventoClienteUnico::DaemonReiniciado {
                    anterior: ant.to_owned(),
                    instancia: h.instancia.clone(),
                });
            }
            Some(_) => {}
        }
        self.instancia = Some(h.instancia.clone());
    }

    pub fn tomou(&mut self) {
        if !self.tomado {
            self.tomado = true;
            self.eventos.push(EventoClienteUnico::Tomado {
                instancia: self.instancia.clone(),
            });
        }
    }
}

pub(crate) fn erro_tomado() -> ErroC7 {
    ErroC7::indisponivel(
        ERRO_CLIENTE_TOMADO,
        "Outro processo registrou-se no daemon do navegador antes do servico; navegador desligado até reiniciar o daemon e o servico.",
    )
    .com_regra("PS-N1")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod testes {
    use super::*;

    fn pedido(modo: ModoHandshake, s: &SegredoClienteUds) -> PedidoHandshakeUds {
        PedidoHandshakeUds::novo(modo, s)
    }

    #[test]
    fn hex_ida_e_volta_e_debug_sem_valor() {
        let s = SegredoClienteUds::de_bytes([0xab; 32]);
        let h = s.hex();
        assert_eq!(h.len(), 64);
        assert_eq!(&*decodificar_segredo(&h).unwrap(), &[0xab; 32]);
        assert!(!format!("{s:?}").contains("ab"));
        assert!(
            decodificar_segredo(&"AB".repeat(32)).is_none(),
            "só minúsculas"
        );
        assert!(decodificar_segredo(&"a".repeat(63)).is_none());
    }

    #[test]
    fn primeiro_registra_mesmo_segredo_repete_outro_recusado() {
        let reg = RegistroClienteUnico::novo().unwrap();
        let a = SegredoClienteUds::de_bytes([1; 32]);
        let b = SegredoClienteUds::de_bytes([2; 32]);
        let e = reg
            .tratar(&pedido(ModoHandshake::Autenticar, &a))
            .unwrap_err();
        assert_eq!(e.codigo, ERRO_CLIENTE_NAO_REGISTRADO);
        assert!(!reg.tem_dono());
        let ok = reg.tratar(&pedido(ModoHandshake::Registrar, &a)).unwrap();
        assert!(ok.registrou);
        assert_eq!(ok.instancia, reg.instancia());
        let de_novo = reg.tratar(&pedido(ModoHandshake::Registrar, &a)).unwrap();
        assert!(!de_novo.registrou);
        assert!(reg.tratar(&pedido(ModoHandshake::Autenticar, &a)).is_ok());
        let e = reg
            .tratar(&pedido(ModoHandshake::Registrar, &b))
            .unwrap_err();
        assert_eq!(e.codigo, ERRO_CLIENTE_JA_REGISTRADO);
        let e = reg
            .tratar(&pedido(ModoHandshake::Autenticar, &b))
            .unwrap_err();
        assert_eq!(e.codigo, ERRO_CLIENTE_JA_REGISTRADO);
        assert!(
            !format!("{e:?}").contains("0202"),
            "erro não carrega o segredo"
        );
    }

    #[test]
    fn segredo_malformado_recusado_sem_registrar() {
        let reg = RegistroClienteUnico::novo().unwrap();
        let p = PedidoHandshakeUds {
            handshake: ModoHandshake::Registrar,
            segredo: "zz".to_owned(),
        };
        assert_eq!(reg.tratar(&p).unwrap_err().codigo, ERRO_AUTENTICACAO_UDS);
        assert!(!reg.tem_dono());
    }

    #[test]
    fn estado_do_cliente_emite_eventos_uma_vez() {
        let mut e = EstadoClienteUnico::default();
        let h1 = HandshakeAceito {
            instancia: "aa".into(),
            registrou: true,
        };
        e.aceito(&h1);
        e.aceito(&h1);
        let h2 = HandshakeAceito {
            instancia: "bb".into(),
            registrou: true,
        };
        e.aceito(&h2);
        e.tomou();
        e.tomou();
        assert_eq!(
            e.eventos,
            vec![
                EventoClienteUnico::Registrado {
                    instancia: "aa".into()
                },
                EventoClienteUnico::DaemonReiniciado {
                    anterior: "aa".into(),
                    instancia: "bb".into()
                },
                EventoClienteUnico::Tomado {
                    instancia: Some("bb".into())
                },
            ]
        );
    }
}
