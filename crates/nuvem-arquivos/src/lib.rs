//! Sincronização e armazenamento em nuvem para o CorpPane (Cloudflare R2, Google Drive e GitHub).
//!
//! - `dominio`: tipos, validação estrita de caminhos/configurações/credenciais, classificação de
//!   sensíveis e pastas virtuais.
//! - `repositorio`: persistência tipada (`sqlx`) sobre `nucleo.db` (`nuvem_destinos`,
//!   `nuvem_vinculos`, `nuvem_politicas`, `nuvem_trabalhos`).
//! - `http_ssrf`: transporte HTTPS sobre `nucleo_fundacao::ssrf` (R12 + DNS pinning + TLS +
//!   cabeçalhos em `Zeroizing` + redação de segredos em erros).
//! - `r2`: adaptador nativo Cloudflare R2 / S3 (AWS Signature V4, multipart, `Range`, listagem).
//! - `google_drive`: adaptador nativo Google Drive API v3 (OAuth 2.0 refresh + Service Account
//!   JWT RS256 via `ring`, upload resumível, `Range`, listagem paginada).
//! - `github`: adaptador nativo GitHub (Contents/Blobs/Releases API + executor `orq-envio` C5-24
//!   com neutralização de hooks C5-18).
//! - `motor`: orquestração segura de envio, descarregamento (só remove local após hash conferido),
//!   hidratação (`trazer` com SHA-256 e gravação atômica), indexação de pastas remotas já
//!   existentes e avaliação de políticas automáticas.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

pub mod dominio;
pub mod github;
pub mod google_drive;
pub mod http_ssrf;
pub mod motor;
pub mod r2;
pub mod repositorio;
