//! Barreira portável da atualização (`D1-A`, `D2-C`): antes de qualquer pacote chegar ao
//! instalador, a assinatura Minisign tem de conferir contra uma das **2 chaves públicas fixadas**
//! no binário, o comentário confiável tem de bater com o pacote (produto, canal, SHA-256) e a
//! `versao_seq` tem de ser estritamente maior que a instalada (anti-downgrade, `P11`).
//!
//! Compila no Linux e no Windows (`x86_64-pc-windows-msvc`): sem `std::os::unix`, sem SQLite,
//! sem rede e sem os crates do núcleo que não são portáveis. O `Recusa` é o do crate
//! `nucleo-recusa`, o mesmo que `nucleo_fundacao::Recusa`.
//!
//! O `nucleo-redesenho` (`atualizacao_p11::manifesto`) reexporta daqui as chaves fixadas, o
//! contrato do verificador e o canal, e usa o parser do comentário confiável: os tipos são os
//! mesmos dos dois lados.

pub mod barreira;
#[doc(hidden)]
pub mod base;
pub mod canal;
pub mod chaves;
pub mod comentario;
pub mod desktop;
pub mod minisign;

pub use barreira::{
    DecisaoPacote, EsperadoPacote, MAX_PACOTE_BYTES, PacoteAprovado, aprovar_pacote,
};
pub use canal::CanalAtualizacao;
pub use chaves::{
    AssinaturaMinisignVerificada, ChavePublicaMinisignPinada, ChavesPublicasPinadas,
    VerificadorAssinaturaMinisign,
};
pub use comentario::ComentarioConfiavel;
pub use desktop::{
    EstadoLocalAtualizacao, MAX_ESTADO_LOCAL_BYTES, chave_pinada_de_linha_minisign,
    url_minisig_do_pacote, versao_seq_de_build,
};
pub use minisign::{MAX_MINISIG_BYTES, VerificadorMinisign};
pub use nucleo_recusa::Recusa;
