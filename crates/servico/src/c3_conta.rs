//! I-2b: C3 a própria conta (sessões, TOTP, códigos de recuperação, passkeys) e o login forte.
//!
//! Fatia I-2b do PLANO-I2 (§4): as rotas do esqueleto da zero ligadas ao `RepositorioC3`
//! (`nucleo.c3`). O conjunto (método, caminho) de `rotas()` continua igual a `ROTAS`; as rotas que
//! ainda não dá para ligar seguem em `i2_comum::nao_ligado`/`nao_ligado_publico` (`501
//! servidor.nao_ligado`), com o porquê em "Ainda em 501". Configuração só em `ConfigC3Conta`
//! (`[cadernos.c3_conta]`). Repositório só por `nucleo.c3`, nunca `aplicar_esquema_*`.
//!
//! Dona também de `sessao_web.rs` na I-2: `entrar` abre o desafio pré-2FA (sem cookie) quando a
//! conta tem TOTP ativo; o cookie só sai em `POST /api/v1/sessao-web/dois-passos/verificar`, pela
//! mesma `sessao_web::abrir_sessao` de sempre.
//!
//! ## Ligadas
//!
//! - `GET /api/v1/config/conta` (C3:160, A3): só a própria pessoa (inclusive `so_apps` e aparelho
//!   de leitura), `no-store`; sem segredo (nada de `senha_hash`, segredo TOTP, pendente ou códigos):
//!   nome, e-mail mascarado, papel, escopo, origem do login, `dois_passos {ativo,
//!   codigos_restantes}` e a contagem de Passkeys ativas. Ver [`ler_conta`].
//! - `PATCH /api/v1/config/conta`: só `nome` (o esquema não tem coluna de tema; campo
//!   desconhecido → `400`).
//! - `GET /api/v1/config/conta/sessoes`: sessões web ativas da pessoa (com `id` público derivado do
//!   resumo, nunca o resumo) e aparelhos lembrados (sem `token_hash`).
//! - `DELETE /api/v1/config/conta/sessoes/{id}`: só sessão da própria pessoa; revoga no C3, derruba
//!   os fluxos ao vivo dela (`EstadoWeb::derrubar`) e os bilhetes/sessões de app dela (C4).
//! - `POST /api/v1/config/conta/dois-passos/{iniciar,confirmar}`: só com
//!   `[cadernos.c3_conta] dois_passos_habilitado = true` (padrão `false`, `501` até a tela de login
//!   tratar o segundo passo; a de hoje não trata). `iniciar`: primeira ativação (conta sem fator). Com
//!   fator ativo o C3 recusa `403 auth.reauth_titular_obrigatoria` (reconfigurar pede
//!   `titular_reauth`: com `desafio_id`, Z6). O segredo só sai aqui, antes da ativação, sob `no-store`.
//! - `POST /api/v1/config/conta/dois-passos/confirmar`: ativa e devolve os códigos de recuperação
//!   uma única vez (`no-store`); com outras sessões/aparelhos vivos, o C3 sobe a
//!   `versao_seguranca` preservando a sessão atual e esta rota derruba os fluxos das revogadas.
//! - `GET /api/v1/config/conta/passkeys`: metadados públicos (`MetadadosPasskeyPublicos`).
//! - `POST /api/v1/sessao-web/dois-passos/verificar`: TOTP (anti-replay CAS do C3) ou código de
//!   recuperação (uso único CAS, varredura em tempo constante do C3); desafio pré-2FA ligado a
//!   `(pessoa, Origin, IP)`, queimado na 5ª falha; mesmo orçamento do `entrar` (5 por par
//!   pessoa+IP, 30 por IP em 15 min, `EstadoWeb::limitador`), reservado ANTES de verificar o
//!   fator (`Limitador::reservar`, C3-04.3) e devolvido só no acerto. Desafio inexistente conta só
//!   no teto por IP (`falhou_ip`), sem chave por valor inventado. Abrir desafio novo fecha o
//!   anterior da mesma pessoa; `metodos` traz `recuperacao` só se houver código não usado.
//! - `POST /api/v1/sessao-web/redefinir-senha`: token só no corpo (`?token=` → `401`), só por
//!   `SHA-256`, uso único CAS no C3; Argon2id só depois de o token existir e valer (sem custo de
//!   CPU para token inventado); cascata: `versao_seguranca += 1`, sessões, aparelhos e lembrados
//!   (C3), fluxos ao vivo (`derrubar`) e bilhetes/sessões de app (C4 `PorPessoa`).
//! - `POST /api/v1/sessao-web/recuperar-senha`: `404 auth.recuperacao_indisponivel` com o e-mail de
//!   envio desligado (decidido antes de olhar conta: nada a enumerar). Ligado → ver "Ainda em 501".
//!
//! - Z6 (N2) WebAuthn, com `[cadernos.c3_conta.webauthn]` preenchido (vazio = `501`): cadastro
//!   (`passkeys/registrar/{iniciar,concluir}`, com `titular_reauth`) e login por Passkey
//!   (`sessao-web/passkey/{iniciar,concluir}`, pré-login, pede `pessoa`). Verificação só por
//!   `i2_comum::passkey` (assinatura, UP e UV, `clientDataJSON`, `rpIdHash`, `signCount`);
//!   política e persistência pelo C3 (`criar_desafio_webauthn_db`, `registrar_passkey`,
//!   `autenticar_passkey_webauthn`). Ver "Z6: WebAuthn" no corpo.
//! - Z6 (N4) com `titular_reauth` central (`i2_comum::exigir_titular`, `desafio_id` no corpo ou em
//!   `?desafio_id=`): `DELETE .../sessoes` e `.../sessoes/outras` (`conta.sessoes_outras`),
//!   `POST .../dois-passos/desativar` (`conta.dois_passos_desativar`, mais o código TOTP atual),
//!   `POST .../codigos-recuperacao/regenerar` (`conta.codigos_regenerar`),
//!   `DELETE .../passkeys/{id}` (`conta.passkey_remover`, `alvo {"id"}`) e o `iniciar` do TOTP com
//!   fator ativo (`conta.dois_passos_reconfigurar`).
//! - Z13b: `POST /api/v1/config/conta/senha` (`C3-12.2`): `titular_reauth`
//!   (`conta.senha_trocar`, `alvo` `{}`) + `trocar_senha_titular` do C3 (preserva a sessão web
//!   atual, derruba as outras) + a cascata `Leve` de `c3_pessoas`. Ver `trocar_senha`.
//! - Z13b: Passkey em duas metades (`validar_autenticacao_passkey_sem_consumir` → CAS do C3 →
//!   `consumir_autenticacao_passkey_atomica`: memória + `webauthn_challenges_consumidos`) no login
//!   e no `/confirmar` de `c3_pessoas`.
//!
//! ## IP
//!
//! Z6 (F1/F2): o IP de toda conta de tentativa é o que o filtro resolveu (`IpCliente`,
//! `seguranca::ip_do_cliente`: o soquete, ou o cabeçalho do proxy confiável configurado em
//! `[cadernos.ip_cliente]`). As chaves por IP são `seguranca::chave_ip` (`/32` ou o `/64` do IPv6),
//! inclusive o vínculo `ip_prefixo` do desafio pré-2FA.
//!
//! ## Ainda em 501
//!
//! - Passkey com `[cadernos.c3_conta.webauthn]` vazio (padrão).
//! - `POST /api/v1/sessao-web/recuperar-senha` com e-mail ligado: não existe envio real de e-mail
//!   (SMTP/HTTPS) no repositório; criar token que não chega a ninguém não serve.
//!
//! ## Assinaturas usadas (conferidas por leitura)
//!
//! `crates/equipe/src/c3/repositorio.rs`: `pool_nucleo() -> &SqlitePool` :2354;
//! `revogar_sessao_web(&str, i64) -> bool` :3443;
//! `iniciar_totp_pendente(&Cofre, &str, &str, &[u8; 20], bool, i64) -> TotpPendenteIniciado` :3794;
//! `confirmar_totp_pendente(&Cofre, &ParametrosConfirmarTotpDb) -> (EfeitoConfirmacaoTotp,
//! LoteCodigosRecuperacao)` :3845; `verificar_e_consumir_totp(&Cofre, &str, &str, i64) -> i64` :3955;
//! `consumir_codigo_recuperacao_cas(&[u8], &str, &str, i64) -> ResultadoConsumoCodigoRecuperacao` :4106;
//! `listar_passkeys_publicas(&str) -> Vec<MetadadosPasskeyPublicos>` :4500;
//! `criar_desafio_pre_2fa_db(&NovoDesafioPre2faDb) -> DesafioPre2fa` :4712;
//! `verificar_e_consumir_desafio_pre_2fa_db(&str, Option<&str>, &str, &str, bool, i64)` :4748;
//! `obter_config_email_envio_publica() -> ConfigEmailEnvioPublica` :5733;
//! `consumir_token_recuperacao_e_trocar_senha(&str, &str, Option<&ChaveDiarioA5>, i64) ->
//! EfeitoRedefinicaoSenha` :5836. Tipos: `ParametrosConfirmarTotpDb` :1532, `NovoDesafioPre2faDb`
//! :1706. `autenticacao_2fa.rs`: `TOTP_SEGREDO_BYTES` :94, `CODIGOS_RECUPERACAO_PADRAO` :111,
//! `TipoDesafioPre2fa`/`MetodoPre2fa` :1964/:1982, `TotpPendenteIniciado` :2434,
//! `LoteCodigosRecuperacao` :2826, `SegredoTexto::expor` :161.
//! C4 `revogar_sessoes_e_bilhetes(&EscopoRevogacaoSessoes, &str, i64)` (`subir/src/c4/repositorio.rs:5169`).
//! `servico`: `nucleo::estado::carregar_ou_gerar_segredo_0600` (`nucleo_estado.rs:220`),
//! `sessao_web::{abrir_sessao, derivar, senha_no_tamanho, Conta}`, `EstadoWeb::{limitador, derrubar}`.
//!
//! SQL direto (provado com `sqlite3` sobre `046..052`): `auth_contas` (ler `totp_ativo`, gravar
//! `nome`), `auth_desafios` (ler o desafio `pre_2fa_web` aberto), `sessoes_web` (listar e achar as
//! revogadas), `auth_aparelhos_confiaveis` (listar), `auth_recuperacao_senha` (o token vale?).
//!
//! ## Peças de segredo
//!
//! - Cofre: `nucleo.cofre` (o mesmo `cofre.key` do núcleo), para o segredo TOTP `v2:`.
//! - Pepper dos códigos de recuperação (HKDF, `C3-10.2`): `<pasta_dados>/c3-recuperacao.pepper`,
//!   `0600`, gerado na primeira vez por `carregar_ou_gerar_segredo_0600`. Perdê-lo invalida os
//!   códigos já emitidos (a pessoa gera outro lote).
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-3-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas.
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/config/conta` | login | Autenticada tipo_ator == pessoa (incl. so_apps) | Nome, preferências de tema; sem segredo, no-store (A3). | C3:160 |
//! | PATCH | `/api/v1/config/conta` | login | Autenticada tipo_ator == pessoa (incl. so_apps) | Nome, preferências de tema; POST /api/v1/config/conta/senha exige reauth titular + versao_seguranca += 1. | C3:160 |
//! | POST | `/api/v1/config/conta/senha` | login | ver PLANO-I2 §4 I-2b | (sem linha própria na tabela do caderno) | — |
//! | GET | `/api/v1/config/conta/sessoes` | login | Autenticada tipo_ator == pessoa (incl. so_apps) | Lista sessões web e aparelhos lembrados; DELETE /{id} derruba em ≤ 2 s; DELETE /outras exige reauth titular. | C3:161 |
//! | DELETE | `/api/v1/config/conta/sessoes` | login | Autenticada tipo_ator == pessoa (incl. so_apps) | Lista sessões web e aparelhos lembrados; DELETE /{id} derruba em ≤ 2 s; DELETE /outras exige reauth titular. | C3:161 |
//! | DELETE | `/api/v1/config/conta/sessoes/outras` | login | ver PLANO-I2 §4 I-2b | (sem linha própria na tabela do caderno) | — |
//! | DELETE | `/api/v1/config/conta/sessoes/{id}` | login | ver PLANO-I2 §4 I-2b | (sem linha própria na tabela do caderno) | — |
//! | POST | `/api/v1/config/conta/dois-passos/iniciar` | login | tipo_ator == pessoa (incl. so_apps); desativar/reconfigurar exige reauth titular | iniciar → { otpauth_uri, segredo_manual }; confirmar → ativa + devolve 1× códigos de recuperação; desativar → 409 se obrigatório. | C3:162 |
//! | POST | `/api/v1/config/conta/dois-passos/confirmar` | login | tipo_ator == pessoa (incl. so_apps); desativar/reconfigurar exige reauth titular | iniciar → { otpauth_uri, segredo_manual }; confirmar → ativa + devolve 1× códigos de recuperação; desativar → 409 se obrigatório. | C3:162 |
//! | POST | `/api/v1/config/conta/dois-passos/desativar` | login | tipo_ator == pessoa (incl. so_apps); desativar/reconfigurar exige reauth titular | iniciar → { otpauth_uri, segredo_manual }; confirmar → ativa + devolve 1× códigos de recuperação; desativar → 409 se obrigatório. | C3:162 |
//! | POST | `/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar` | login | tipo_ator == pessoa + reauth titular (CM-43.2) | Revoga lote anterior e devolve novo lote 1× sob no-store. 403. | C3:163 |
//! | GET | `/api/v1/config/conta/passkeys` | login | tipo_ator == pessoa (incl. so_apps) + reauth titular em mutações | Cadastro (registrar/{iniciar,concluir}), listagem segura e remoção (409 se último fator obrigatório). | C3:164 |
//! | DELETE | `/api/v1/config/conta/passkeys/{id}` | login | tipo_ator == pessoa (incl. so_apps) + reauth titular em mutações | Cadastro (registrar/{iniciar,concluir}), listagem segura e remoção (409 se último fator obrigatório). | C3:164 |
//! | POST | `/api/v1/config/conta/passkeys/registrar/iniciar` | login | tipo_ator == pessoa (incl. so_apps) + reauth titular em mutações | Cadastro (registrar/{iniciar,concluir}), listagem segura e remoção (409 se último fator obrigatório). | C3:164 |
//! | POST | `/api/v1/config/conta/passkeys/registrar/concluir` | login | tipo_ator == pessoa (incl. so_apps) + reauth titular em mutações | Cadastro (registrar/{iniciar,concluir}), listagem segura e remoção (409 se último fator obrigatório). | C3:164 |
//! | POST | `/api/v1/sessao-web/dois-passos/verificar` | público | Pré-auth (Origin origens_permitidas, mesmo orçamento C3-04) | { desafio_id, codigo_totp? / codigo_recuperacao?, lembrar_aparelho? } → 200 + __Host-motor_web. Queima na 5ª falha. 401, 403, 429. | C3:153 |
//! | POST | `/api/v1/sessao-web/passkey/iniciar` | público | Pré-auth (Origin origens_permitidas, 403 em origens_nativas) | { pessoa? } → 200 { desafio_id, opcoes_webauthn, expira_em }. 403, 429. | C3:154 |
//! | POST | `/api/v1/sessao-web/passkey/concluir` | público | Pré-auth (Origin origens_permitidas) | { desafio_id, resposta_webauthn } → 200 + __Host-motor_web. Verifica UV e sign_count. 401, 403, 429. | C3:155 |
//! | POST | `/api/v1/sessao-web/recuperar-senha` | público | Pré-auth (Origin, 3/conta/h + 10/IP/h, só se e-mail ligado) | { email } → 200 neutro sempre. 404 se desligado, 429 + Retry-After. | C3:158 |
//! | POST | `/api/v1/sessao-web/redefinir-senha` | público | Pré-auth (Origin, token só no corpo JSON) | { token, nova_senha } → 200 + versao_seguranca += 1 + cascata ≤ 2 s. 400, 401, 429. | C3:159 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use nucleo_equipe::c3::autenticacao_2fa::{
    AssercaoWebAuthn, CODIGOS_RECUPERACAO_PADRAO, ConfigWebAuthn as ConfigWebAuthnC3, MetodoPre2fa,
    PasskeyRegistrada as PasskeyC3, TOTP_SEGREDO_BYTES, TipoDesafioPre2fa, TipoDesafioWebAuthn,
    gerar_lote_codigos_recuperacao,
};
use nucleo_equipe::c3::repositorio::{
    EntradaTrocaSenhaTitular, NovoDesafioPre2faDb, NovoDesafioWebAuthnDb, ParametrosConfirmarTotpDb,
};
use nucleo_fundacao::{EscopoCofre, Recusa};
use nucleo_subir::c4::repositorio::EscopoRevogacaoSessoes;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use zeroize::Zeroizing;

use crate::Srv;
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::banco::CONTAS;
use crate::i2_comum::{ComRegra, erro_c3, exigir_acao, exigir_humano, json_corpo, passkey};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade, IpCliente};
use crate::{sessao_web, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2b de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/config/conta"),
    ("PATCH", "/api/v1/config/conta"),
    ("POST", "/api/v1/config/conta/senha"),
    ("GET", "/api/v1/config/conta/sessoes"),
    ("DELETE", "/api/v1/config/conta/sessoes"),
    ("DELETE", "/api/v1/config/conta/sessoes/outras"),
    ("DELETE", "/api/v1/config/conta/sessoes/{id}"),
    ("POST", "/api/v1/config/conta/dois-passos/iniciar"),
    ("POST", "/api/v1/config/conta/dois-passos/confirmar"),
    ("POST", "/api/v1/config/conta/dois-passos/desativar"),
    (
        "POST",
        "/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar",
    ),
    ("GET", "/api/v1/config/conta/passkeys"),
    ("DELETE", "/api/v1/config/conta/passkeys/{id}"),
    ("POST", "/api/v1/config/conta/passkeys/registrar/iniciar"),
    ("POST", "/api/v1/config/conta/passkeys/registrar/concluir"),
    ("POST", "/api/v1/sessao-web/dois-passos/verificar"),
    ("POST", "/api/v1/sessao-web/passkey/iniciar"),
    ("POST", "/api/v1/sessao-web/passkey/concluir"),
    ("POST", "/api/v1/sessao-web/recuperar-senha"),
    ("POST", "/api/v1/sessao-web/redefinir-senha"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[
    ("POST", "/api/v1/sessao-web/dois-passos/verificar"),
    ("POST", "/api/v1/sessao-web/passkey/iniciar"),
    ("POST", "/api/v1/sessao-web/passkey/concluir"),
    ("POST", "/api/v1/sessao-web/recuperar-senha"),
    ("POST", "/api/v1/sessao-web/redefinir-senha"),
];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/config/conta", get(ler_conta).patch(alterar_conta))
        // Z13b: troca de senha pelo titular (`C3-12.2`, `trocar_senha_titular`).
        .route("/api/v1/config/conta/senha", post(trocar_senha))
        // DELETE da coleção: tratado como `/outras` (C3:161), com `titular_reauth`.
        .route(
            "/api/v1/config/conta/sessoes",
            get(listar_sessoes).delete(encerrar_outras_sessoes),
        )
        .route(
            "/api/v1/config/conta/sessoes/outras",
            delete(encerrar_outras_sessoes),
        )
        .route("/api/v1/config/conta/sessoes/{id}", delete(encerrar_sessao))
        .route(
            "/api/v1/config/conta/dois-passos/iniciar",
            post(iniciar_totp),
        )
        .route(
            "/api/v1/config/conta/dois-passos/confirmar",
            post(confirmar_totp),
        )
        .route(
            "/api/v1/config/conta/dois-passos/desativar",
            post(desativar_totp),
        )
        .route(
            "/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar",
            post(regenerar_codigos),
        )
        .route("/api/v1/config/conta/passkeys", get(listar_passkeys))
        .route(
            "/api/v1/config/conta/passkeys/{id}",
            delete(remover_passkey),
        )
        // Z6 (N2): WebAuthn pelo verificador de `i2_comum::passkey`; desligado = 501.
        .route(
            "/api/v1/config/conta/passkeys/registrar/iniciar",
            post(registrar_passkey_iniciar),
        )
        .route(
            "/api/v1/config/conta/passkeys/registrar/concluir",
            post(registrar_passkey_concluir),
        )
        .route(
            "/api/v1/sessao-web/dois-passos/verificar",
            post(verificar_dois_passos),
        )
        .route(
            "/api/v1/sessao-web/passkey/iniciar",
            post(passkey_login_iniciar),
        )
        .route(
            "/api/v1/sessao-web/passkey/concluir",
            post(passkey_login_concluir),
        )
        .route("/api/v1/sessao-web/recuperar-senha", post(recuperar_senha))
        .route("/api/v1/sessao-web/redefinir-senha", post(redefinir_senha))
}

/// Configuração da fatia (`[cadernos.c3_conta]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC3Conta {
    /// Emissor mostrado no aplicativo autenticador (`otpauth://totp/<emissor>:<pessoa>`).
    #[serde(default = "emissor_totp_padrao")]
    pub emissor_totp: String,
    /// Liga `dois-passos/{iniciar,confirmar}`. Desligado (padrão) até a tela de login tratar
    /// `{requer_dois_passos, desafio_id}`: a tela de hoje (`web/ativos/js/main.js:405`) não trata,
    /// e quem ativasse TOTP ficaria sem entrar pelo navegador. O segundo passo e o desafio no
    /// `entrar` valem sempre (conta com TOTP ativo nunca entra só com a senha).
    #[serde(default)]
    pub dois_passos_habilitado: bool,
    /// Z6 (N2): Relying Party WebAuthn (`C3-11.1`: `rp_id` e origem fixos, nunca de `Host` ou
    /// `Origin`). Vazio (padrão) = Passkey desligada: as rotas de Passkey e a confirmação por
    /// Passkey respondem `501` (falha fechada).
    #[serde(default)]
    pub webauthn: ConfigWebAuthnConta,
}

/// `[cadernos.c3_conta.webauthn]` (Z6, N2).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigWebAuthnConta {
    /// Host exato do RP (minúsculas, sem porta), por exemplo `portal.exemplo.com`.
    pub rp_id: String,
    /// Nome mostrado pelo autenticador.
    pub rp_name: String,
    /// A origem do portal (`https://<host>`), a única aceita no `clientDataJSON` e no `Origin`.
    pub origem: String,
}

impl ConfigWebAuthnConta {
    /// Passkey ligada? Só com os três campos preenchidos.
    pub fn ligada(&self) -> bool {
        !self.rp_id.trim().is_empty()
            && !self.rp_name.trim().is_empty()
            && !self.origem.trim().is_empty()
    }

    /// As duas configurações que o código usa: a do verificador (`i2_comum::passkey`) e a da
    /// política do C3 (`autenticacao_2fa::ConfigWebAuthn`).
    fn montar(&self) -> (passkey::ConfigWebAuthn, ConfigWebAuthnC3) {
        let origem = self.origem.trim().to_owned();
        (
            passkey::ConfigWebAuthn {
                rp_id: self.rp_id.trim().to_owned(),
                rp_name: self.rp_name.trim().to_owned(),
                origens_permitidas: vec![origem.clone()],
                ttl_cerimonia_s: passkey::WEBAUTHN_TTL_PADRAO_S,
            },
            ConfigWebAuthnC3 {
                rp_id: self.rp_id.trim().to_owned(),
                rp_origin: origem.clone(),
                origens_permitidas: vec![origem],
                origens_nativas: Vec::new(),
                permitir_localhost_teste: false,
            },
        )
    }

    /// Conferência na subida: vazio vale (desligada); meio preenchido ou inválido recusa.
    fn conferir(&self) -> Result<(), String> {
        let vazios = [&self.rp_id, &self.rp_name, &self.origem]
            .iter()
            .filter(|c| c.trim().is_empty())
            .count();
        if vazios == 3 {
            return Ok(());
        }
        if vazios != 0 {
            return Err("webauthn: rp_id, rp_name e origem vão juntos (ou nenhum)".into());
        }
        let (nativo, c3) = self.montar();
        nativo
            .validar()
            .map_err(|e| format!("webauthn: {}", e.mensagem))?;
        nucleo_equipe::c3::autenticacao_2fa::validar_config_webauthn(&c3)
            .map_err(|e| format!("webauthn: {}", e.mensagem))
    }
}

fn emissor_totp_padrao() -> String {
    "Nucleo".to_owned()
}

impl Default for ConfigC3Conta {
    fn default() -> Self {
        ConfigC3Conta {
            emissor_totp: emissor_totp_padrao(),
            dois_passos_habilitado: false,
            webauthn: ConfigWebAuthnConta::default(),
        }
    }
}

impl ConfigC3Conta {
    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        let e = self.emissor_totp.trim();
        if e.is_empty() || e.chars().count() > 64 || e.chars().any(char::is_control) {
            return Err("emissor_totp: de 1 a 64 caracteres, sem caractere de controle".into());
        }
        self.webauthn.conferir()
    }
}

/// Chamada uma vez, na primeira volta do laço `i2_manutencao` (núcleo já aberto).
/// Nada a fazer: o pepper é lido (ou gerado) na hora do uso.
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`. Sem tarefa própria: desafios, tokens e TOTP
/// pendente vencem dentro das funções de consumo do C3. O dreno do `eventos_outbox` do C3 fica
/// com a fatia Z (adendo 2b do pedido comum).
pub(crate) async fn manutencao(
    _srv: &Srv,
    _nucleo: &NucleoDominio,
    _agora_ms: i64,
) -> Vec<(String, u64)> {
    Vec::new()
}

// ------------------------------------------------------------ peças comuns

/// Corpo das rotas pré-login (`{desafio_id, codigo}`, `{token, nova_senha}`, `{email}`).
const CORPO_PRE_LOGIN_MAX: usize = 4096;
/// Pepper dos códigos de recuperação, dentro de `nucleo.pasta_dados`.
const ARQUIVO_PEPPER: &str = "c3-recuperacao.pepper";
fn ok_json(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

/// Resposta com segredo de uma vez só (segredo TOTP, códigos, desafio): `no-store`.
fn sem_cache(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `429` no formato S-44 com `Retry-After` (como `sessao_web::taxa_excedida`).
fn taxa_excedida(espera_s: u64) -> Response {
    let mut r = ErroApi::novo(
        429,
        "acesso.taxa_excedida",
        "Tentativas demais; espere antes de tentar de novo.",
        true,
    )
    .into_response();
    if let Ok(v) = HeaderValue::from_str(&espera_s.max(1).to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

fn grande_demais() -> ErroApi {
    ErroApi::novo(
        413,
        "pedido.grande_demais",
        "Corpo do pedido acima do limite.",
        false,
    )
}

fn credenciais_invalidas() -> ErroApi {
    erro_c3(nucleo_equipe::c3::autenticacao_2fa::erro_credenciais_invalidas())
}

fn token_recuperacao_invalido() -> ErroApi {
    ErroApi::novo(
        401,
        "auth.token_recuperacao_invalido",
        "Token de recuperação inválido, consumido ou expirado.",
        false,
    )
}

fn indisponivel() -> ErroApi {
    ErroApi::novo(
        503,
        "servidor.indisponivel",
        "Domínio do núcleo indisponível.",
        true,
    )
}

fn erro_banco(oque: &str, e: sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("c3_conta {oque}: {e}"))
}

/// Pessoa autenticada (inclusive `so_apps`, C3:160-164) e o domínio; em mutação, aparelho de
/// `leitura` → `403` (C3 §8, linha "Gerir própria conta").
fn exigir_titular_conta<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    mutacao: bool,
) -> Result<(Ator, &'a Arc<NucleoDominio>), ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    if mutacao && cred.escopo_aparelho.as_deref() == Some("leitura") {
        return Err(ErroApi::proibido(
            "Aparelho de leitura não altera a própria conta.",
        ));
    }
    Ok((ator, nucleo))
}

/// Pepper (`>= 32 B`) dos códigos de recuperação; `std::fs` dentro de `spawn_blocking`
/// (o `servico` não liga `tokio::fs`).
async fn pepper(nucleo: &NucleoDominio) -> Result<Zeroizing<String>, ErroApi> {
    let caminho = nucleo.pasta_dados.join(ARQUIVO_PEPPER);
    tokio::task::spawn_blocking(move || {
        crate::nucleo::estado::carregar_ou_gerar_segredo_0600(&caminho)
    })
    .await
    .map_err(|_| ErroApi::interno("c3_conta pepper: tarefa interrompida"))?
    .map_err(|_| ErroApi::interno("c3_conta pepper: arquivo indisponível"))
}

/// `id` público de uma sessão web: não revela o resumo guardado (que é a chave da busca).
fn id_publico_sessao(sessao_hash: &str) -> String {
    let h = util::sha256_hex(format!("c3-sessao-publica:v1\0{sessao_hash}").as_bytes());
    h.chars().take(32).collect()
}

fn id_publico_valido(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Depois de uma revogação do C3: derruba os fluxos ao vivo (SSE/WS, ≤ 2 s) de cada sessão web
/// da pessoa revogada a partir de `desde` e as sessões/bilhetes de app delas (C4). Com
/// `c4_por_pessoa`, o C4 revoga tudo da pessoa de uma vez (redefinição de senha). Falha do C4
/// não desfaz o C3 (a conta já mudou): vai para o registro, só com o código estável.
async fn derrubar_revogadas(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    desde: i64,
    c4_por_pessoa: bool,
) -> u64 {
    let hashes: Vec<String> = match sqlx::query_scalar::<_, String>(
        "SELECT sessao_hash FROM sessoes_web \
          WHERE pessoa = ?1 AND revogada_em IS NOT NULL AND revogada_em >= ?2",
    )
    .bind(pessoa)
    .bind(desde)
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    {
        Ok(v) => v,
        Err(_) => {
            util::registrar("c3_conta: listar sessões revogadas falhou");
            Vec::new()
        }
    };
    let agora = util::agora_unix();
    for h in &hashes {
        srv.web.derrubar(h);
        if !c4_por_pessoa
            && let Err(e) = nucleo
                .c4
                .revogar_sessoes_e_bilhetes(
                    &EscopoRevogacaoSessoes::PorSessaoOrigem {
                        origem_tipo: "web".to_owned(),
                        sessao_origem_ref: h.clone(),
                    },
                    pessoa,
                    agora,
                )
                .await
        {
            util::registrar(&format!("c3_conta: cascata C4 por sessão: {}", e.codigo));
        }
    }
    if c4_por_pessoa
        && let Err(e) = nucleo
            .c4
            .revogar_sessoes_e_bilhetes(
                &EscopoRevogacaoSessoes::PorPessoa {
                    pessoa: pessoa.to_owned(),
                },
                pessoa,
                agora,
            )
            .await
    {
        util::registrar(&format!("c3_conta: cascata C4 por pessoa: {}", e.codigo));
    }
    hashes.len() as u64
}

// ------------------------------------------------------------ pré-2FA no `entrar`

/// `entrar` (sessao_web.rs) pergunta depois de a senha conferir: a conta tem TOTP ativo ou
/// Passkey ativa? Falha de banco → erro (falha fechada: nunca abre sessão sem saber).
pub(crate) async fn segundo_fator_exigido(srv: &Srv, pessoa: &str) -> Result<bool, ErroApi> {
    let pessoa_norm = pessoa.trim().to_ascii_lowercase();
    let row: Option<(i64, bool)> = sqlx::query_as(
        "SELECT c.totp_ativo, \
                EXISTS(SELECT 1 FROM auth_passkeys p WHERE p.pessoa = c.pessoa AND p.revogada_em IS NULL) AS tem_passkey \
           FROM auth_contas c \
          WHERE lower(c.pessoa) = ?1 \
          LIMIT 1",
    )
    .bind(&pessoa_norm)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| erro_banco("segundo_fator_exigido", e))?;
    Ok(matches!(row, Some((totp, passkey)) if totp == 1 || passkey))
}

/// `entrar` com senha certa e TOTP ativo (`C3-08.1`): abre o desafio `pre_2fa_web` (300 s, ligado a
/// pessoa, `Origin` e IP) e responde `200` SEM `Set-Cookie`.
pub(crate) async fn abrir_desafio_pre_2fa(
    srv: &Srv,
    pessoa: &str,
    origem: Option<&str>,
    ip: IpAddr,
) -> Result<Response, ErroApi> {
    let nucleo = srv.nucleo().ok_or_else(indisponivel)?;
    let origem = origem.filter(|o| !o.trim().is_empty()).ok_or_else(|| {
        ErroApi::novo(
            403,
            "acesso.origem_proibida",
            "Entrada exige Origin.",
            false,
        )
    })?;
    let pessoa_norm = pessoa.trim().to_ascii_lowercase();
    let agora = util::agora_unix();
    // Um desafio aberto por pessoa: abrir outro fecha o anterior (o C3 não o faz sozinho). O
    // orçamento de código fica no limitador (par pessoa+IP); isto só impede acumular desafios.
    // Corrida de dois `entrar` paralelos pode deixar dois abertos (cada um preso ao seu IP).
    sqlx::query(
        "UPDATE auth_desafios SET estado = 'expirado' \
          WHERE pessoa = ?1 AND tipo = 'pre_2fa_web' AND estado = 'aberto'",
    )
    .bind(&pessoa_norm)
    .execute(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("fechar desafio pré-2FA anterior", e))?;
    // `metodos` reflete o estado real: TOTP ativo, Passkeys ativas e recuperação com código ainda
    // não usado. Só quem acertou a senha vê esta resposta, então não é oráculo de conta.
    let totp_ativo = sqlx::query_scalar::<_, i64>(
        "SELECT totp_ativo FROM auth_contas WHERE lower(pessoa) = ?1 LIMIT 1",
    )
    .bind(&pessoa_norm)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("totp_ativo pré-2FA", e))?
        == Some(1);
    let passkeys = passkeys_da_pessoa(nucleo, &pessoa_norm).await?;
    let tem_passkey = !passkeys.is_empty();
    let tem_codigos = !nucleo
        .c3
        .listar_codigos_recuperacao_ativos(&pessoa_norm)
        .await
        .map_err(erro_c3)?
        .is_empty();
    let mut metodos = Vec::new();
    let mut metodos_txt = Vec::new();
    if totp_ativo {
        metodos.push(MetodoPre2fa::Totp);
        metodos_txt.push("totp");
    }
    if tem_passkey {
        metodos.push(MetodoPre2fa::Passkey);
        metodos_txt.push("passkey");
    }
    if tem_codigos {
        metodos.push(MetodoPre2fa::Recuperacao);
        metodos_txt.push("recuperacao");
    }
    if metodos.is_empty() {
        metodos.push(MetodoPre2fa::Passkey);
        metodos_txt.push("passkey");
    }
    let id = util::b64(&util::aleatorio::<32>().map_err(|e| ErroApi::interno(&e))?);
    let desafio = nucleo
        .c3
        .criar_desafio_pre_2fa_db(&NovoDesafioPre2faDb {
            id_opaco: id,
            tipo: TipoDesafioPre2fa::Pre2faWeb,
            pessoa: Some(pessoa.to_owned()),
            origem_http: origem.to_owned(),
            // Z6 (F2): o vínculo é a chave de IP (`/32` ou o `/64` do IPv6), a mesma do `verificar`.
            ip_prefixo: crate::seguranca::chave_ip(ip),
            metodos,
            agora_s: agora,
        })
        .await
        .map_err(erro_c3)?;
    let mut resposta = json!({
        "ok": true,
        "requer_dois_passos": true,
        "desafio_id": desafio.id,
        "expira_em": desafio.expira_em,
        "metodos": metodos_txt,
    });
    if tem_passkey
        && let Ok((nativo, c3cfg)) = rp_webauthn(srv)
        && conferir_origem_rp(origem, &c3cfg).is_ok()
    {
        let ids: Vec<String> = passkeys
            .iter()
            .map(|p| p.registrada.credencial_id_b64url.clone())
            .collect();
        let (opcoes, estado) = passkey::iniciar_autenticacao_passkey(
            &nativo,
            &nucleo.cofre,
            &pessoa_norm,
            &ids,
            None,
            agora,
        )
        .map_err(|e| erro_passkey(&e))?;
        let webauthn_id = id_cerimonia()?;
        let d_wa = nucleo
            .c3
            .criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
                id_opaco: &webauthn_id,
                tipo: TipoDesafioWebAuthn::WebauthnLogin,
                pessoa: Some(&pessoa_norm),
                origem_requisicao: origem,
                cfg: &c3cfg,
                estado_webauthn_enc: Some(&estado),
                agora_s: agora,
            })
            .await
            .map_err(erro_c3)?;
        resposta["webauthn_desafio_id"] = json!(d_wa.id);
        resposta["opcoes_webauthn"] = json!(opcoes);
    }
    Ok(sem_cache(ok_json(resposta)))
}

// ------------------------------------------------------------ conta

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConta {
    #[serde(default)]
    nome: Option<String>,
}

/// E-mail para a tela da própria conta: primeira letra do usuário, primeira letra do domínio e o
/// último rótulo (`ana@exemplo.com` → `a***@e***.com`). Sem `@` (não acontece: `CHECK` da 049) ou
/// com parte vazia: `***`.
fn mascarar_email(email: &str) -> String {
    let Some((usuario, dominio)) = email.rsplit_once('@') else {
        return "***".to_owned();
    };
    let (Some(u), Some(d)) = (usuario.chars().next(), dominio.chars().next()) else {
        return "***".to_owned();
    };
    match dominio.rsplit_once('.') {
        Some((_, tld)) if !tld.is_empty() => format!("{u}***@{d}***.{tld}"),
        _ => format!("{u}***@{d}***"),
    }
}

/// `GET /api/v1/config/conta` (C3:160; filtro `so_apps` em `middleware_e_ip.rs:1629`).
///
/// Só a própria pessoa (a conta sai de `ator.pessoa`, nunca de parâmetro); vale para `so_apps` e
/// para aparelho de leitura (não muda nada). Lê `auth_contas` com lista fechada de colunas: nunca
/// `senha_hash`, `totp_segredo_enc`, `totp_pendente_enc`, `versao_seguranca` nem os resumos dos
/// códigos de recuperação (só a contagem dos não usados e não revogados). Conta fora de `ativa`:
/// `404 conta.nao_encontrada`, como o `PATCH`. `no-store`: a resposta é dado pessoal.
async fn ler_conta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, false)?;
    let linha = sqlx::query(
        "SELECT c.nome, c.email, c.papel, c.escopo_acesso, c.origem_auth, c.totp_ativo, \
                c.criado_em, c.atualizado_em, \
                (SELECT COUNT(*) FROM auth_passkeys p \
                  WHERE p.pessoa = c.pessoa AND p.revogada_em IS NULL) AS passkeys, \
                (SELECT COUNT(*) FROM auth_codigos_recuperacao r \
                  WHERE r.pessoa = c.pessoa AND r.usado_em IS NULL AND r.revogado_em IS NULL) \
                  AS codigos_restantes \
           FROM auth_contas c \
          WHERE c.pessoa = ?1 AND c.estado = 'ativa'",
    )
    .bind(&ator.pessoa)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("ler conta", e))?;
    let Some(l) = linha else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta ativa não encontrada.",
            false,
        ));
    };
    let campo = |e| erro_banco("conta", e);
    let nome: String = l.try_get("nome").map_err(campo)?;
    let email: String = l.try_get("email").map_err(campo)?;
    let papel: String = l.try_get("papel").map_err(campo)?;
    let escopo_acesso: String = l.try_get("escopo_acesso").map_err(campo)?;
    let origem_auth: String = l.try_get("origem_auth").map_err(campo)?;
    let totp_ativo: i64 = l.try_get("totp_ativo").map_err(campo)?;
    let criado_em: i64 = l.try_get("criado_em").map_err(campo)?;
    let atualizado_em: i64 = l.try_get("atualizado_em").map_err(campo)?;
    let passkeys: i64 = l.try_get("passkeys").map_err(campo)?;
    let codigos: i64 = l.try_get("codigos_restantes").map_err(campo)?;
    let ativo = totp_ativo == 1;
    Ok(sem_cache(ok_json(json!({
        "ok": true,
        "pessoa": ator.pessoa,
        "nome": nome,
        "email_mascarado": mascarar_email(&email),
        "papel": papel,
        "escopo_acesso": escopo_acesso,
        "origem_auth": origem_auth,
        "dois_passos": {
            "ativo": ativo,
            "codigos_restantes": if ativo { codigos } else { 0 },
        },
        "passkeys": passkeys,
        "criado_em": criado_em,
        "atualizado_em": atualizado_em,
    }))))
}

/// `PATCH /api/v1/config/conta` (C3:160): só `nome`.
async fn alterar_conta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    let c: CorpoConta = json_corpo(&corpo)?;
    let Some(nome) = c.nome else {
        return Err(ErroApi::invalido("Nada para alterar (campo aceito: nome)."));
    };
    let nome = nome.trim().to_owned();
    let n = nome.chars().count();
    if n == 0 || n > 120 || nome.chars().any(char::is_control) {
        return Err(ErroApi::invalido(
            "Nome de 1 a 120 caracteres, sem caractere de controle.",
        ));
    }
    let r = sqlx::query(
        "UPDATE auth_contas SET nome = ?1, atualizado_em = ?2 \
          WHERE pessoa = ?3 AND estado = 'ativa'",
    )
    .bind(&nome)
    .bind(util::agora_unix())
    .bind(&ator.pessoa)
    .execute(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("alterar nome", e))?;
    if r.rows_affected() != 1 {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta ativa não encontrada.",
            false,
        ));
    }
    Ok(ok_json(
        json!({ "ok": true, "pessoa": ator.pessoa, "nome": nome }),
    ))
}

// ------------------------------------------------------------ senha do titular (Z13b)

const ACAO_SENHA_TROCAR: &str = "conta.senha_trocar";

/// Corpo de `POST /api/v1/config/conta/senha`: a senha nova e a prova do titular. Sem `Debug`
/// (a senha nunca vai a registro); `senha_nova` vira `Zeroizing` logo ao sair do JSON.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTrocarSenha {
    senha_nova: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /api/v1/config/conta/senha` (C3:160, `C3-12.2`, Z13b item 1). Ordem:
///
/// 1. Travas baratas, ANTES da prova (recusa aqui não queima o `desafio_id`): pessoa autenticada
///    fora de aparelho `leitura`, `X-Nucleo-Acao`, corpo (`senha_nova` de 12 a 128 caracteres,
///    `sessao_web::senha_no_tamanho`, a mesma regra do `entrar`, da redefinição e do CLI) e conta
///    `ativa` de origem `local` (conta de login externo → `409 conta.senha_nao_local` sem gastar a
///    prova; o C3 reconfere na transação).
/// 2. Prova `titular_reauth` central (`exigir_titular`, `conta.senha_trocar`, `alvo` `{}` montado
///    aqui: nem a senha nem o hash dela entram no `alvo`).
/// 3. Argon2id da senha nova (`sessao_web::derivar`, como `redefinir-senha` e o CLI), em
///    `spawn_blocking`. Fica depois da prova: sem prova ninguém gasta Argon2id do servidor.
/// 4. `trocar_senha_titular` (C3): `senha_hash`, `versao_seguranca += 1`, revoga sessões web,
///    aparelhos, lembrados, tokens e desafios abertos, preservando a sessão web de onde veio o
///    pedido (promovida à versão nova). Diário A5: `None`, como na redefinição por token (a chave
///    do diário ainda não está no `servico`).
/// 5. Cascata em memória e nos outros cadernos, a mesma da troca de papel
///    (`c3_pessoas::cascata`, nível `Leve`, `C7-05.1` cita a troca de senha): fluxos ao vivo das
///    sessões revogadas, fluxos de área da pessoa (a sessão preservada reconecta), C4
///    `PorPessoa`, C5 terminais + PTYs vivos da pessoa, C7 `Leve`. PTY não guarda a sessão de
///    origem: os da sessão atual também caem (fecha; a pessoa abre outro terminal).
///
/// Sem `com_idempotencia`, de propósito: o corpo traz a senha e nada dele vai para o guarda de
/// idempotência nem para o registro. A repetição não reaplica nada: a prova é de uso único, então
/// o segundo pedido com o mesmo `desafio_id` recebe `403 auth.desafio_expirado`.
async fn trocar_senha(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    if corpo.len() > CORPO_PRE_LOGIN_MAX {
        return Err(grande_demais());
    }
    let c: CorpoTrocarSenha =
        json_corpo(&corpo).map_err(|_| ErroApi::invalido("Mande senha_nova e desafio_id."))?;
    let senha_nova = Zeroizing::new(c.senha_nova);
    if !sessao_web::senha_no_tamanho(&senha_nova) {
        return Err(ErroApi::invalido("Senha de 12 a 128 caracteres."));
    }
    let pessoa = ator.pessoa.trim().to_ascii_lowercase();
    // Conta conferida antes da prova (falha barata): o C3 reconfere dentro da transação.
    let conta = nucleo
        .c3
        .obter_conta(&pessoa)
        .await
        .map_err(erro_c3)?
        .ok_or_else(|| {
            ErroApi::novo(404, "conta.nao_encontrada", "Conta não encontrada.", false)
        })?;
    if conta.estado != nucleo_equipe::c3::EstadoConta::Ativa {
        return Err(ErroApi::novo(
            409,
            "conta.nao_ativa",
            "A senha só pode ser trocada em conta ativa.",
            false,
        ));
    }
    if conta.origem_auth != "local" {
        return Err(ErroApi::novo(
            409,
            "conta.senha_nao_local",
            "Esta conta entra por login externo e não tem senha local.",
            false,
        ));
    }
    let prova = crate::i2_comum::exigir_titular(
        &srv,
        nucleo,
        &ator,
        &cred,
        ACAO_SENHA_TROCAR,
        &json!({}),
        c.desafio_id.as_deref(),
    )
    .await?;
    let novo_hash = Zeroizing::new(
        tokio::task::spawn_blocking(move || sessao_web::derivar(&senha_nova))
            .await
            .map_err(|_| ErroApi::interno("c3_conta: derivação interrompida"))?
            .map_err(|e| ErroApi::interno(&e))?,
    );
    let agora = util::agora_unix();
    let efeito = nucleo
        .c3
        .trocar_senha_titular(
            &EntradaTrocaSenhaTitular {
                pessoa: pessoa.clone(),
                novo_senha_hash: novo_hash.as_str().to_owned(),
                preservar_sessao_hash: cred.sessao_web.clone(),
                desafio_id: prova.desafio_id,
                acao_hash: prova.acao_hash,
                via: "web".to_owned(),
                agora_s: agora,
            },
            None,
        )
        .await
        .map_err(erro_c3)?;
    if efeito.auditoria_id.is_none() {
        util::registrar("c3_conta: troca de senha valeu, auditoria do C3 falhou");
    }
    let revogadas = sessoes_revogadas_desde(nucleo, &efeito.pessoa, agora).await;
    let cascata = crate::c3_pessoas::cascata(
        &srv,
        nucleo,
        &efeito.pessoa,
        &efeito.pessoa,
        &revogadas,
        crate::c3_pessoas::NivelCascata::Leve,
        agora,
    )
    .await;
    srv.banco.auditar(json!({
        "tipo": "conta.senha_trocada",
        "pessoa": efeito.pessoa,
        "versao_seguranca": efeito.nova_versao_seguranca,
        "sessoes_web_revogadas": efeito.sessoes_web_revogadas,
    }));
    Ok(sem_cache(ok_json(json!({
        "ok": true,
        "versao_seguranca": efeito.nova_versao_seguranca,
        "sessoes_encerradas": efeito.sessoes_web_revogadas,
        "aparelhos_revogados": efeito.aparelhos_confiaveis_revogados + efeito.dispositivos_revogados,
        "sessao_atual_preservada": cred.sessao_web.is_some(),
        "cascata": cascata,
    }))))
}

/// Sessões web da pessoa revogadas a partir de `desde` (para derrubar os fluxos ao vivo delas).
/// Falha de leitura vira lista vazia registrada: a conta já mudou e as sessões já não valem.
async fn sessoes_revogadas_desde(nucleo: &NucleoDominio, pessoa: &str, desde: i64) -> Vec<String> {
    match sqlx::query_scalar::<_, String>(
        "SELECT sessao_hash FROM sessoes_web \
          WHERE pessoa = ?1 AND revogada_em IS NOT NULL AND revogada_em >= ?2",
    )
    .bind(pessoa)
    .bind(desde)
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    {
        Ok(v) => v,
        Err(_) => {
            util::registrar("c3_conta: listar sessões revogadas falhou");
            Vec::new()
        }
    }
}

// ------------------------------------------------------------ sessões

/// `GET /api/v1/config/conta/sessoes` (C3:161): sessões web vivas e aparelhos lembrados.
async fn listar_sessoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, false)?;
    let agora = util::agora_unix();
    let pool = nucleo.c3.pool_nucleo();
    let linhas = sqlx::query(
        "SELECT sessao_hash, criado_em, ultimo_uso_em, expira_em, ip_criacao, ip_ultimo, \
                ua_resumo, mfa_metodo \
           FROM sessoes_web \
          WHERE pessoa = ?1 AND revogada_em IS NULL AND expira_em > ?2 \
          ORDER BY ultimo_uso_em DESC LIMIT 200",
    )
    .bind(&ator.pessoa)
    .bind(agora)
    .fetch_all(pool)
    .await
    .map_err(|e| erro_banco("listar sessões", e))?;
    let mut sessoes = Vec::with_capacity(linhas.len());
    for l in &linhas {
        let hash: String = l
            .try_get("sessao_hash")
            .map_err(|e| erro_banco("sessão", e))?;
        let criado_em: i64 = l
            .try_get("criado_em")
            .map_err(|e| erro_banco("sessão", e))?;
        let ultimo_uso_em: i64 = l
            .try_get("ultimo_uso_em")
            .map_err(|e| erro_banco("sessão", e))?;
        let expira_em: i64 = l
            .try_get("expira_em")
            .map_err(|e| erro_banco("sessão", e))?;
        // Mesma regra de `sessao_web`: teto absoluto ou 14 dias sem uso.
        let fim = expira_em.min(ultimo_uso_em.saturating_add(sessao_web::INATIVIDADE_S));
        if agora >= fim {
            continue;
        }
        let ip_criacao: String = l
            .try_get("ip_criacao")
            .map_err(|e| erro_banco("sessão", e))?;
        let ip_ultimo: String = l
            .try_get("ip_ultimo")
            .map_err(|e| erro_banco("sessão", e))?;
        let ua_resumo: String = l
            .try_get("ua_resumo")
            .map_err(|e| erro_banco("sessão", e))?;
        let mfa_metodo: Option<String> = l
            .try_get("mfa_metodo")
            .map_err(|e| erro_banco("sessão", e))?;
        sessoes.push(json!({
            "id": id_publico_sessao(&hash),
            "atual": cred.sessao_web.as_deref() == Some(hash.as_str()),
            "criado_em": criado_em,
            "ultimo_uso_em": ultimo_uso_em,
            "expira_em": fim,
            "ip_criacao": ip_criacao,
            "ip_ultimo": ip_ultimo,
            "ua_resumo": ua_resumo,
            "mfa_metodo": mfa_metodo,
        }));
    }
    let lembrados = sqlx::query(
        "SELECT criado_em, expira_em, ua_resumo FROM auth_aparelhos_confiaveis \
          WHERE pessoa = ?1 AND revogado_em IS NULL AND expira_em > ?2 \
          ORDER BY criado_em DESC LIMIT 50",
    )
    .bind(&ator.pessoa)
    .bind(agora)
    .fetch_all(pool)
    .await
    .map_err(|e| erro_banco("listar aparelhos lembrados", e))?;
    let mut aparelhos = Vec::with_capacity(lembrados.len());
    for l in &lembrados {
        let criado_em: i64 = l
            .try_get("criado_em")
            .map_err(|e| erro_banco("lembrado", e))?;
        let expira_em: i64 = l
            .try_get("expira_em")
            .map_err(|e| erro_banco("lembrado", e))?;
        let ua_resumo: String = l
            .try_get("ua_resumo")
            .map_err(|e| erro_banco("lembrado", e))?;
        aparelhos.push(json!({
            "criado_em": criado_em,
            "expira_em": expira_em,
            "ua_resumo": ua_resumo,
        }));
    }
    Ok(ok_json(json!({
        "ok": true,
        "sessoes": sessoes,
        "aparelhos_lembrados": aparelhos,
    })))
}

/// `DELETE /api/v1/config/conta/sessoes/{id}` (C3:161): derruba uma sessão da própria pessoa.
async fn encerrar_sessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    if !id_publico_valido(&id) {
        return Err(ErroApi::invalido("Identificador de sessão inválido."));
    }
    let agora = util::agora_unix();
    // Só as sessões da própria pessoa entram na busca: `id` de outra pessoa dá 404.
    let hashes: Vec<String> = sqlx::query_scalar::<_, String>(
        "SELECT sessao_hash FROM sessoes_web WHERE pessoa = ?1 AND revogada_em IS NULL",
    )
    .bind(&ator.pessoa)
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("achar sessão", e))?;
    let Some(hash) = hashes.into_iter().find(|h| id_publico_sessao(h) == id) else {
        return Err(ErroApi::nao_encontrado("Sessão não encontrada."));
    };
    let revogada = nucleo
        .c3
        .revogar_sessao_web(&hash, agora)
        .await
        .map_err(erro_c3)?;
    if !revogada {
        return Err(ErroApi::nao_encontrado("Sessão não encontrada."));
    }
    srv.web.derrubar(&hash);
    if let Err(e) = nucleo
        .c4
        .revogar_sessoes_e_bilhetes(
            &EscopoRevogacaoSessoes::PorSessaoOrigem {
                origem_tipo: "web".to_owned(),
                sessao_origem_ref: hash.clone(),
            },
            &ator.pessoa,
            agora,
        )
        .await
    {
        util::registrar(&format!("c3_conta: cascata C4 por sessão: {}", e.codigo));
    }
    srv.banco.auditar(json!({
        "tipo": "conta.sessao_encerrada",
        "pessoa": ator.pessoa,
        "sessao": id,
    }));
    Ok(ok_json(json!({
        "ok": true,
        "id": id,
        "atual": cred.sessao_web.as_deref() == Some(hash.as_str()),
    })))
}

// ------------------------------------------------------------ TOTP

/// `POST /api/v1/config/conta/dois-passos/iniciar` (C3:162, `C3-09.4`).
async fn iniciar_totp(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    uri: Uri,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    if !srv.cfg.cadernos.c3_conta.dois_passos_habilitado {
        // Desligado até a tela de login tratar o segundo passo (ver `ConfigC3Conta`).
        return Err(crate::i2_comum::erro_nao_ligado());
    }
    // Z6 (N4): com `desafio_id` (reconfigurar quem já tem fator), a prova do titular central
    // (`conta.dois_passos_reconfigurar`, `alvo` `{}`) e só então `titular_reauth_validado = true`.
    // Sem ela vai `false`: com fator já ativo o C3 recusa (`403 auth.reauth_titular_obrigatoria`)
    // e o segredo de uma conta com 2FA ativo nunca sai daqui.
    let (desafio, resto) = desafio_e_resto(&corpo, &uri)?;
    if !resto.is_empty() {
        return Err(ErroApi::invalido("Esta rota só aceita desafio_id."));
    }
    let reauth = match desafio.as_deref() {
        Some(d) => {
            crate::i2_comum::exigir_titular(
                &srv,
                nucleo,
                &ator,
                &cred,
                ACAO_TOTP_RECONFIGURAR,
                &json!({}),
                Some(d),
            )
            .await?;
            true
        }
        None => false,
    };
    let segredo: Zeroizing<[u8; TOTP_SEGREDO_BYTES]> =
        Zeroizing::new(util::aleatorio::<TOTP_SEGREDO_BYTES>().map_err(|e| ErroApi::interno(&e))?);
    let ini = nucleo
        .c3
        .iniciar_totp_pendente(
            &nucleo.cofre,
            &ator.pessoa,
            srv.cfg.cadernos.c3_conta.emissor_totp.trim(),
            &segredo,
            reauth,
            util::agora_unix(),
        )
        .await
        .map_err(erro_c3)?;
    Ok(sem_cache(ok_json(json!({
        "ok": true,
        "otpauth_uri": ini.otpauth_uri.expor(),
        "segredo_manual": ini.segredo_manual.expor(),
        "expira_em": ini.expira_em,
    }))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConfirmarTotp {
    codigo: String,
}

fn codigo_totp_bem_formado(c: &str) -> bool {
    c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit())
}

/// `POST /api/v1/config/conta/dois-passos/confirmar` (C3:162): ativa e devolve 1× os códigos.
async fn confirmar_totp(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    if !srv.cfg.cadernos.c3_conta.dois_passos_habilitado {
        // Desligado até a tela de login tratar o segundo passo (ver `ConfigC3Conta`).
        return Err(crate::i2_comum::erro_nao_ligado());
    }
    let c: CorpoConfirmarTotp = json_corpo(&corpo)?;
    let codigo = c.codigo.trim();
    if !codigo_totp_bem_formado(codigo) {
        return Err(ErroApi::invalido("Código de 6 dígitos."));
    }
    let pepper = pepper(nucleo).await?;
    let lote_id = util::novo_id("lote").map_err(|e| ErroApi::interno(&e))?;
    let agora = util::agora_unix();
    let (efeito, lote) = nucleo
        .c3
        .confirmar_totp_pendente(
            &nucleo.cofre,
            &ParametrosConfirmarTotpDb {
                pessoa: &ator.pessoa,
                codigo_totp: codigo,
                lote_id: &lote_id,
                quantidade_codigos: CODIGOS_RECUPERACAO_PADRAO,
                pepper_mestre: pepper.as_bytes(),
                preservar_sessao_hash: cred.sessao_web.as_deref(),
                agora_s: agora,
            },
        )
        .await
        .map_err(erro_c3)?;
    let derrubadas = if efeito.incrementar_versao_seguranca {
        derrubar_revogadas(&srv, nucleo, &ator.pessoa, agora, false).await
    } else {
        0
    };
    srv.banco.auditar(json!({
        "tipo": "conta.dois_passos_ativado",
        "pessoa": ator.pessoa,
        "sessoes_web_revogadas": derrubadas,
    }));
    let codigos: Vec<&str> = lote
        .codigos_exibir_uma_vez
        .iter()
        .map(|s| s.expor())
        .collect();
    Ok(sem_cache(ok_json(json!({
        "ok": true,
        "ativo": true,
        "codigos_recuperacao": codigos,
        "sessoes_encerradas": derrubadas,
    }))))
}

// ------------------------------------------------------------ passkeys

/// `GET /api/v1/config/conta/passkeys` (C3:164, `C3-11.5`): metadados públicos.
async fn listar_passkeys(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, false)?;
    let lista = nucleo
        .c3
        .listar_passkeys_publicas(&ator.pessoa)
        .await
        .map_err(erro_c3)?;
    Ok(ok_json(json!({ "ok": true, "passkeys": lista })))
}

// ------------------------------------------------------------ Z6: WebAuthn (N2)
//
// Verificação criptográfica só por `i2_comum::passkey` (lista fechada do verificador de
// `clientes-nativos`; nunca `concluir_autenticacao_passkey_atomica`, que consome antes da política
// do C3). Persistência só pelo C3:
// `criar_desafio_webauthn_db` (estado da cerimônia `v2:` em `auth_desafios.estado_webauthn_enc`),
// `registrar_passkey` (CAS do desafio `webauthn_registro` + `auth_passkeys`) e
// `autenticar_passkey_webauthn` (política `C3-11.3`: CAS do desafio `webauthn_login` e do
// `sign_count`, revogação por clonagem). A Passkey registrada (chave pública COSE decodificada,
// sem segredo) vai cifrada em `auth_passkeys.passkey_json_enc` no escopo
// `Personalizado { "passkey", pessoa }` do cofre do núcleo (`C3-11.2`); o `sign_count` que vale é
// o da coluna. Uso único do challenge também em memória (`RegistroChallengesWebAuthn`) e, desde a
// `057` (M1-WIRE-1b-a), durável em `webauthn_challenges_consumidos`
// (`consumir_autenticacao_passkey_atomica`, depois do CAS do C3).

/// Escopo do cofre da Passkey guardada (`C3-11.2`: `Personalizado { "passkey", pessoa }`;
/// separado do escopo `webauthn` da cerimônia).
fn escopo_passkey(pessoa: &str) -> EscopoCofre {
    EscopoCofre::Personalizado {
        escopo: "passkey".to_owned(),
        id: pessoa.to_owned(),
    }
}

/// Uso único dos challenges WebAuthn no processo (anti-replay mesmo com `signCount = 0`).
pub(crate) fn challenges_usados() -> &'static passkey::RegistroChallengesWebAuthn {
    static R: std::sync::OnceLock<passkey::RegistroChallengesWebAuthn> = std::sync::OnceLock::new();
    R.get_or_init(passkey::RegistroChallengesWebAuthn::novo)
}

/// As configurações do RP; Passkey desligada (`[cadernos.c3_conta.webauthn]` vazio) → `501`.
pub(crate) fn rp_webauthn(
    srv: &Srv,
) -> Result<(passkey::ConfigWebAuthn, ConfigWebAuthnC3), ErroApi> {
    let cfg = &srv.cfg.cadernos.c3_conta.webauthn;
    if !cfg.ligada() {
        return Err(ErroApi::novo(
            501,
            crate::i2_comum::CODIGO_NAO_LIGADO,
            "Passkey não configurada nesta instalação ([cadernos.c3_conta.webauthn]).",
            false,
        ));
    }
    Ok(cfg.montar())
}

/// Erro do verificador para quem já está autenticado (o motivo estável vai em `detalhes`;
/// nunca o conteúdo da asserção). `5xx` do verificador vira `503`.
pub(crate) fn erro_passkey(e: &passkey::ErroClienteNativo) -> ErroApi {
    if e.status >= 500 {
        return ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Verificação de Passkey indisponível.",
            true,
        );
    }
    ErroApi::novo(
        403,
        "auth.passkey_invalida",
        "A Passkey não confirmou; tente de novo.",
        false,
    )
    .com_detalhes(json!({ "motivo": e.codigo }))
}

/// Uma Passkey ativa da pessoa: o id da linha em `auth_passkeys` e a registrada (verificador),
/// com o `sign_count` da coluna.
pub(crate) struct PasskeyGuardada {
    pub id: String,
    pub registrada: passkey::PasskeyRegistrada,
}

/// Passkeys ativas da pessoa (`auth_passkeys`, SELECT direto: o C3 só lista metadados públicos).
/// Linha que não abre no escopo dela (adulterada ou de outra pessoa) é ignorada e registrada.
pub(crate) async fn passkeys_da_pessoa(
    nucleo: &NucleoDominio,
    pessoa: &str,
) -> Result<Vec<PasskeyGuardada>, ErroApi> {
    let linhas = sqlx::query(
        "SELECT id, passkey_json_enc, sign_count FROM auth_passkeys \
          WHERE pessoa = ?1 AND revogada_em IS NULL ORDER BY criado_em ASC LIMIT 32",
    )
    .bind(pessoa)
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("listar passkeys", e))?;
    let mut saida = Vec::with_capacity(linhas.len());
    for l in &linhas {
        let id: String = l.try_get("id").map_err(|e| erro_banco("passkey", e))?;
        let enc: String = l
            .try_get("passkey_json_enc")
            .map_err(|e| erro_banco("passkey", e))?;
        let contador: i64 = l
            .try_get("sign_count")
            .map_err(|e| erro_banco("passkey", e))?;
        let aberta = nucleo
            .cofre
            .abrir_no_escopo(&escopo_passkey(pessoa), &enc)
            .map(Zeroizing::new);
        let Some(registrada) = aberta
            .and_then(|t| serde_json::from_str::<passkey::PasskeyRegistrada>(t.as_str()).ok())
        else {
            util::registrar("c3_conta: passkey guardada não abre no escopo da pessoa");
            continue;
        };
        if !registrada.pessoa.eq_ignore_ascii_case(pessoa) {
            util::registrar("c3_conta: passkey guardada com outra pessoa dentro");
            continue;
        }
        let mut registrada = registrada;
        registrada.pessoa = pessoa.to_owned();
        registrada.sign_count = u32::try_from(contador).unwrap_or(u32::MAX);
        saida.push(PasskeyGuardada { id, registrada });
    }
    Ok(saida)
}

/// Avança o `sign_count` da Passkey usada numa confirmação (CAS monotônico, como o C3 faz no
/// login: `sign_count = 0 OR sign_count < novo`). Linha revogada ou contador que não avança →
/// `403` (o verificador já recusou regressão; aqui é a corrida com outro uso).
pub(crate) async fn avancar_sign_count(
    nucleo: &NucleoDominio,
    id: &str,
    pessoa: &str,
    novo: u32,
    agora: i64,
) -> Result<(), ErroApi> {
    let r = sqlx::query(
        "UPDATE auth_passkeys SET sign_count = ?1, ultimo_uso_em = ?2 \
          WHERE id = ?3 AND pessoa = ?4 AND revogada_em IS NULL \
            AND (sign_count = 0 OR sign_count < ?1)",
    )
    .bind(i64::from(novo))
    .bind(agora)
    .bind(id)
    .bind(pessoa)
    .execute(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("avançar sign_count", e))?;
    if r.rows_affected() != 1 {
        return Err(ErroApi::novo(
            403,
            "auth.passkey_invalida",
            "A Passkey não confirmou; tente de novo.",
            false,
        )
        .com_detalhes(json!({ "motivo": "passkey_contador" })));
    }
    Ok(())
}

/// `Origin` do pedido, obrigatório nas cerimônias (o C3 confere contra a origem do RP).
fn origem_do_pedido(cab: &HeaderMap) -> Result<String, ErroApi> {
    cab.get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|o| o.trim().to_owned())
        .filter(|o| !o.is_empty())
        .ok_or_else(|| {
            ErroApi::novo(
                403,
                "acesso.origem_proibida",
                "Esta rota exige Origin.",
                false,
            )
        })
}

/// `C3-11.1`/`C3-11.3`: a origem do pedido tem que ser a origem estática do RP. Conferida antes de
/// qualquer ramo que dependa da conta, com o mesmo erro neutro (o `iniciar` do login não pode
/// recusar a origem só quando a conta tem Passkey, o que enumeraria contas).
fn conferir_origem_rp(origem: &str, cfg: &ConfigWebAuthnC3) -> Result<(), ErroApi> {
    let o = origem.trim();
    if o.is_empty() || o.eq_ignore_ascii_case("null") || o != cfg.rp_origin.trim() {
        return Err(ErroApi::novo(
            403,
            "passkey.origem_divergente",
            "Origem do pedido diverge da origem do portal.",
            false,
        )
        .com_regra_texto("C3-11.1"));
    }
    Ok(())
}

fn id_cerimonia() -> Result<String, ErroApi> {
    Ok(util::b64(
        &util::aleatorio::<32>().map_err(|e| ErroApi::interno(&e))?,
    ))
}

/// `desafio_id` de prova do titular: no corpo JSON (`{"desafio_id": ...}`) ou, nas rotas sem
/// corpo, em `?desafio_id=`. O resto do corpo volta como objeto (vira o `alvo`).
fn desafio_e_resto(
    corpo: &Bytes,
    uri: &Uri,
) -> Result<(Option<String>, serde_json::Map<String, Value>), ErroApi> {
    let mut mapa = match json_corpo::<Value>(corpo)? {
        Value::Object(m) => m,
        _ => return Err(ErroApi::invalido("O corpo deve ser um objeto JSON.")),
    };
    let do_corpo = match mapa.remove("desafio_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(t),
        Some(_) => return Err(ErroApi::invalido("desafio_id deve ser texto.")),
    };
    let da_consulta = uri.query().and_then(|q| {
        q.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == "desafio_id").then(|| v.to_owned())
        })
    });
    Ok((do_corpo.or(da_consulta), mapa))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRegistrarConcluir {
    desafio_id: String,
    resposta: passkey::RespostaRegistroPasskey,
    #[serde(default)]
    apelido: Option<String>,
}

/// `POST /api/v1/config/conta/passkeys/registrar/iniciar` (C3:164, `C3-11.2`): reautenticação do
/// titular (`conta.passkey_registrar`, `alvo` = corpo sem `desafio_id`), depois as opções
/// `PublicKeyCredentialCreationOptions` (UV obrigatório) e o desafio `webauthn_registro` no C3
/// com o estado cifrado. Passkey desligada: `501` antes de pedir a prova.
async fn registrar_passkey_iniciar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    uri: Uri,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    let (nativo, c3cfg) = rp_webauthn(&srv)?;
    let origem = origem_do_pedido(&cab)?;
    // Antes da prova do titular: origem errada não queima o desafio.
    conferir_origem_rp(&origem, &c3cfg)?;
    let (desafio, resto) = desafio_e_resto(&corpo, &uri)?;
    crate::i2_comum::exigir_titular(
        &srv,
        nucleo,
        &ator,
        &cred,
        ACAO_PASSKEY_REGISTRAR,
        &Value::Object(resto),
        desafio.as_deref(),
    )
    .await?;
    let pessoa = ator.pessoa.trim().to_ascii_lowercase();
    let existentes: Vec<String> = passkeys_da_pessoa(nucleo, &pessoa)
        .await?
        .into_iter()
        .map(|p| p.registrada.credencial_id_b64url)
        .collect();
    let nome = nucleo
        .c3
        .obter_conta(&pessoa)
        .await
        .map_err(erro_c3)?
        .map(|c| c.nome)
        .unwrap_or_else(|| pessoa.clone());
    let agora = util::agora_unix();
    let (opcoes, estado) = passkey::iniciar_registro_passkey(
        &nativo,
        &nucleo.cofre,
        &pessoa,
        &nome,
        &existentes,
        agora,
    )
    .map_err(|e| erro_passkey(&e))?;
    let id = id_cerimonia()?;
    let d = nucleo
        .c3
        .criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
            id_opaco: &id,
            tipo: TipoDesafioWebAuthn::WebauthnRegistro,
            pessoa: Some(&pessoa),
            origem_requisicao: &origem,
            cfg: &c3cfg,
            estado_webauthn_enc: Some(&estado),
            agora_s: agora,
        })
        .await
        .map_err(erro_c3)?;
    Ok(sem_cache(ok_json(json!({
        "ok": true,
        "desafio_id": d.id,
        "opcoes_webauthn": opcoes,
        "expira_em": d.expira_em,
    }))))
}

/// `POST /api/v1/config/conta/passkeys/registrar/concluir` (C3:164, `C3-11.2`): confere o atestado
/// (UP, UV e AT, `clientDataJSON`, `rpIdHash`) contra o estado do desafio da própria pessoa e grava
/// pela CAS do C3 (`registrar_passkey`, uso único do desafio).
async fn registrar_passkey_concluir(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    let (nativo, _c3cfg) = rp_webauthn(&srv)?;
    let c: CorpoRegistrarConcluir = json_corpo(&corpo)?;
    let desafio_id = c.desafio_id.trim().to_owned();
    if !desafio_id_bem_formado(&desafio_id) {
        return Err(ErroApi::invalido("desafio_id inválido."));
    }
    let apelido = c
        .apelido
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .unwrap_or("Passkey")
        .to_owned();
    if apelido.chars().count() > 60 || apelido.chars().any(char::is_control) {
        return Err(ErroApi::invalido(
            "apelido de até 60 caracteres, sem caractere de controle.",
        ));
    }
    let pessoa = ator.pessoa.trim().to_ascii_lowercase();
    let agora = util::agora_unix();
    let estado: Option<String> = sqlx::query_scalar(
        "SELECT estado_webauthn_enc FROM auth_desafios \
          WHERE id = ?1 AND tipo = 'webauthn_registro' AND pessoa = ?2 \
            AND estado = 'aberto' AND expira_em > ?3",
    )
    .bind(&desafio_id)
    .bind(&pessoa)
    .bind(agora)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("ler desafio de registro", e))?
    .flatten();
    let Some(estado) = estado else {
        return Err(ErroApi::novo(
            403,
            "auth.desafio_expirado",
            "O registro da Passkey venceu ou já foi usado; comece de novo.",
            false,
        ));
    };
    let nova = passkey::concluir_registro_passkey(
        &nativo,
        &nucleo.cofre,
        &pessoa,
        &estado,
        &c.resposta,
        agora,
    )
    .map_err(|e| erro_passkey(&e))?;
    let json_pk = Zeroizing::new(
        serde_json::to_string(&nova).map_err(|_| ErroApi::interno("c3_conta: passkey ilegível"))?,
    );
    let enc = nucleo
        .cofre
        .cifrar_no_escopo(&escopo_passkey(&pessoa), json_pk.as_str())
        .map_err(|_| ErroApi::interno("c3_conta: cofre indisponível"))?;
    let registro = PasskeyC3 {
        id: util::novo_id("passkey").map_err(|e| ErroApi::interno(&e))?,
        pessoa: pessoa.clone(),
        credencial_id_b64: nova.credencial_id_b64url.clone(),
        apelido,
        passkey_json_enc: enc,
        aaguid: nova.aaguid_hex.clone(),
        sign_count: nova.sign_count,
        suporta_uv: true,
        backup_eligivel: false,
        criado_em: agora,
        ultimo_uso_em: None,
        revogada_em: None,
    };
    let gravada = nucleo
        .c3
        .registrar_passkey(&desafio_id, &registro, agora)
        .await
        .map_err(erro_c3)?;
    srv.banco.auditar(json!({
        "tipo": "conta.passkey_registrada",
        "pessoa": pessoa,
    }));
    Ok(sem_cache(ok_json(json!({
        "ok": true,
        "passkey": gravada.como_metadados_publicos(),
    }))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPasskeyLoginIniciar {
    pessoa: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPasskeyLoginConcluir {
    desafio_id: String,
    resposta_webauthn: passkey::RespostaAutenticacaoPasskey,
}

/// Teto de cerimônias de login por Passkey por chave de IP em 1 min (antes de qualquer conta).
const PASSKEY_LOGIN_POR_IP_MIN: usize = 30;

/// `POST /api/v1/sessao-web/passkey/iniciar` (C3:154, `C3-11.3`). Pré-login. Pede `pessoa`
/// (o verificador exige a lista de credenciais permitidas; sem credencial descobrível). Conta
/// inexistente, inativa ou sem Passkey recebe opções de enfeite com a mesma forma (credencial e
/// desafio aleatórios, nada gravado): a resposta não diz se a conta existe.
async fn passkey_login_iniciar(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    if corpo.len() > CORPO_PRE_LOGIN_MAX {
        return Err(grande_demais());
    }
    let (nativo, c3cfg) = rp_webauthn(&srv)?;
    if let Err(espera) = srv.taxa.contar_anonimo(
        &crate::seguranca::chave_ip(ip),
        "c3.passkey_login",
        PASSKEY_LOGIN_POR_IP_MIN,
    ) {
        return Ok(taxa_excedida(espera));
    }
    if let Some(espera) = srv.web.limitador.bloqueio_ip(ip) {
        return Ok(taxa_excedida(espera.as_secs()));
    }
    let origem = origem_do_pedido(&cab)?;
    conferir_origem_rp(&origem, &c3cfg)?;
    let c: CorpoPasskeyLoginIniciar = json_corpo(&corpo)?;
    let pessoa = c.pessoa.trim().to_ascii_lowercase();
    if !util::pessoa_valida(&pessoa) {
        return Err(ErroApi::invalido("Identificador de pessoa inválido."));
    }
    let nucleo = srv.nucleo().ok_or_else(indisponivel)?;
    let agora = util::agora_unix();
    let ativa = matches!(
        nucleo.c3.obter_conta(&pessoa).await.map_err(erro_c3)?,
        Some(ref ct) if ct.estado == nucleo_equipe::c3::EstadoConta::Ativa
    );
    let ids: Vec<String> = if ativa {
        passkeys_da_pessoa(nucleo, &pessoa)
            .await?
            .into_iter()
            .map(|p| p.registrada.credencial_id_b64url)
            .collect()
    } else {
        Vec::new()
    };
    if ids.is_empty() {
        // Enfeite: mesma forma, nada gravado; o `concluir` dará `401` como a uma asserção ruim.
        let falsa = vec![id_cerimonia()?];
        let (opcoes, _estado) = passkey::iniciar_autenticacao_passkey(
            &nativo,
            &nucleo.cofre,
            &pessoa,
            &falsa,
            None,
            agora,
        )
        .map_err(|e| erro_passkey(&e))?;
        return Ok(sem_cache(ok_json(json!({
            "ok": true,
            "desafio_id": id_cerimonia()?,
            "opcoes_webauthn": opcoes,
            "expira_em": agora.saturating_add(passkey::WEBAUTHN_TTL_PADRAO_S),
        }))));
    }
    let (opcoes, estado) =
        passkey::iniciar_autenticacao_passkey(&nativo, &nucleo.cofre, &pessoa, &ids, None, agora)
            .map_err(|e| erro_passkey(&e))?;
    let id = id_cerimonia()?;
    let d = nucleo
        .c3
        .criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
            id_opaco: &id,
            tipo: TipoDesafioWebAuthn::WebauthnLogin,
            pessoa: Some(&pessoa),
            origem_requisicao: &origem,
            cfg: &c3cfg,
            estado_webauthn_enc: Some(&estado),
            agora_s: agora,
        })
        .await
        .map_err(erro_c3)?;
    Ok(sem_cache(ok_json(json!({
        "ok": true,
        "desafio_id": d.id,
        "opcoes_webauthn": opcoes,
        "expira_em": d.expira_em,
    }))))
}

/// `POST /api/v1/sessao-web/passkey/concluir` (C3:155, `C3-11.3`). Pré-login. Verifica a asserção
/// (assinatura, UP e UV, `clientDataJSON`, `rpIdHash`, `signCount`) no verificador e passa o
/// resultado à política do C3 (`autenticar_passkey_webauthn`: CAS do desafio e do contador,
/// conta ativa, revogação por clonagem); só então abre a sessão web de sempre. Mesmo orçamento
/// do `entrar` (`Limitador::reservar` antes de verificar; acerto devolve a vaga). Qualquer
/// recusa da asserção é o mesmo `401` neutro.
async fn passkey_login_concluir(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    if corpo.len() > CORPO_PRE_LOGIN_MAX {
        return Err(grande_demais());
    }
    let (nativo, c3cfg) = rp_webauthn(&srv)?;
    if let Some(espera) = srv.web.limitador.bloqueio_ip(ip) {
        return Ok(taxa_excedida(espera.as_secs()));
    }
    let origem = origem_do_pedido(&cab)?;
    conferir_origem_rp(&origem, &c3cfg)?;
    let c: CorpoPasskeyLoginConcluir = json_corpo(&corpo)?;
    let desafio_id = c.desafio_id.trim().to_owned();
    if !desafio_id_bem_formado(&desafio_id) {
        return Err(ErroApi::invalido("desafio_id inválido."));
    }
    let nucleo = srv.nucleo().ok_or_else(indisponivel)?;
    let agora = util::agora_unix();
    let linha = sqlx::query(
        "SELECT pessoa, estado_webauthn_enc FROM auth_desafios \
          WHERE id = ?1 AND tipo = 'webauthn_login' AND estado = 'aberto' AND expira_em > ?2",
    )
    .bind(&desafio_id)
    .bind(agora)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("ler desafio de login", e))?;
    let (pessoa, estado) = match linha {
        Some(l) => (
            l.try_get::<Option<String>, _>("pessoa")
                .map_err(|e| erro_banco("desafio", e))?,
            l.try_get::<Option<String>, _>("estado_webauthn_enc")
                .map_err(|e| erro_banco("desafio", e))?,
        ),
        None => (None, None),
    };
    let (Some(pessoa), Some(estado)) = (pessoa, estado) else {
        srv.web.limitador.falhou_ip(ip);
        return Err(credenciais_invalidas());
    };
    if let Err(espera) = srv.web.limitador.reservar(&pessoa, ip) {
        return Ok(taxa_excedida(espera.as_secs()));
    }
    let guardadas = match passkeys_da_pessoa(nucleo, &pessoa).await {
        Ok(v) => v,
        Err(e) => {
            srv.web.limitador.liberar_reserva(&pessoa, ip);
            return Err(e);
        }
    };
    let registradas: Vec<passkey::PasskeyRegistrada> =
        guardadas.iter().map(|p| p.registrada.clone()).collect();
    // Z13b: validar → política/CAS do C3 → consumir. A verificação criptográfica não queima o
    // challenge; o uso único que vale é o CAS do C3 (`auth_desafios` aberto → consumido, numa
    // transação, junto do CAS do `sign_count`): dois pedidos com a mesma asserção não passam os
    // dois. O consumo em memória vem por último, como segunda trava: se ele recusar depois do CAS
    // (corrida improvável, ou cerimônia vencida no meio), o desafio já está consumido no banco e
    // a sessão NÃO abre (falha fechada); nada vale duas vezes.
    let validada = match passkey::validar_autenticacao_passkey_sem_consumir(
        &nativo,
        &nucleo.cofre,
        &pessoa,
        &estado,
        &registradas,
        &c.resposta_webauthn,
        None,
        agora,
    ) {
        Ok(v) if v.resultado().uv_verificado => v,
        Ok(_) | Err(_) => {
            srv.banco.auditar(json!({"tipo": "sessao_web.falha", "pessoa": pessoa, "ip": ip.to_string(), "etapa": "passkey"}));
            return Err(credenciais_invalidas());
        }
    };
    let assercao = AssercaoWebAuthn {
        desafio_id: desafio_id.clone(),
        origem_requisicao: origem,
        rp_id_assercao: c3cfg.rp_id.clone(),
        origem_assercao: c3cfg.rp_origin.clone(),
        credencial_id_b64: validada.resultado().credencial_id_b64url.clone(),
        up: true,
        uv: validada.resultado().uv_verificado,
        sign_count: validada.resultado().novo_sign_count,
        assinatura_valida: true,
        acao_hash_no_challenge: None,
    };
    if let Err(e) = nucleo
        .c3
        .autenticar_passkey_webauthn(&c3cfg, &assercao, true, agora)
        .await
    {
        if e.status >= 500 {
            srv.web.limitador.liberar_reserva(&pessoa, ip);
            return Err(erro_c3(e));
        }
        srv.banco.auditar(json!({"tipo": "sessao_web.falha", "pessoa": pessoa, "ip": ip.to_string(), "etapa": "passkey", "codigo": e.codigo}));
        return Err(credenciais_invalidas());
    }
    if let Err(e) = passkey::consumir_autenticacao_passkey_atomica(
        nucleo.c3.pool_nucleo(),
        challenges_usados(),
        validada,
        util::agora_unix(),
    )
    .await
    {
        srv.banco.auditar(json!({"tipo": "sessao_web.falha", "pessoa": pessoa, "ip": ip.to_string(), "etapa": "passkey_consumo", "codigo": e.codigo}));
        return Err(credenciais_invalidas());
    }
    let conta: Option<sessao_web::Conta> = srv
        .banco
        .ler(CONTAS, &pessoa)
        .map_err(|e| ErroApi::interno(&e))?;
    let Some(conta) = conta.filter(|c| c.estado == "ativa") else {
        return Err(credenciais_invalidas());
    };
    srv.web.limitador.devolver(&pessoa, ip);
    sessao_web::abrir_sessao(&srv, &conta, ip, Some("passkey"))
}

// ------------------------------------------------------------ Z6: reautenticação do titular (N4)
//
// As rotas abaixo pedem `i2_comum::exigir_titular` (prova `titular_reauth` confirmada no
// `/api/v1/auth/titular/desafios/{id}/confirmar` e ainda não usada). O `alvo` é montado aqui, sem
// segredo (código TOTP fica fora) e sem `desafio_id`: `{}` ou `{"id": ...}`.

const ACAO_PASSKEY_REGISTRAR: &str = "conta.passkey_registrar";
const ACAO_PASSKEY_REMOVER: &str = "conta.passkey_remover";
const ACAO_SESSOES_OUTRAS: &str = "conta.sessoes_outras";
const ACAO_TOTP_DESATIVAR: &str = "conta.dois_passos_desativar";
const ACAO_TOTP_RECONFIGURAR: &str = "conta.dois_passos_reconfigurar";
const ACAO_CODIGOS_REGENERAR: &str = "conta.codigos_regenerar";

/// `DELETE /api/v1/config/conta/sessoes` e `.../sessoes/outras` (C3:161): encerra todas as
/// outras sessões e aparelhos da pessoa (`versao_seguranca += 1`), preservando a atual.
async fn encerrar_outras_sessoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    uri: Uri,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    let (desafio, resto) = desafio_e_resto(&corpo, &uri)?;
    if !resto.is_empty() {
        return Err(ErroApi::invalido("Esta rota só aceita desafio_id."));
    }
    crate::i2_comum::exigir_titular(
        &srv,
        nucleo,
        &ator,
        &cred,
        ACAO_SESSOES_OUTRAS,
        &json!({}),
        desafio.as_deref(),
    )
    .await?;
    let agora = util::agora_unix();
    let r = nucleo
        .c3
        .revogar_tudo_da_pessoa_com_nova_versao(&ator.pessoa, cred.sessao_web.as_deref(), agora)
        .await
        .map_err(erro_c3)?;
    let derrubadas = derrubar_revogadas(&srv, nucleo, &ator.pessoa, agora, false).await;
    srv.banco.auditar(json!({
        "tipo": "conta.sessoes_outras_encerradas",
        "pessoa": ator.pessoa,
        "sessoes_web_revogadas": derrubadas,
    }));
    Ok(ok_json(json!({
        "ok": true,
        "sessoes_encerradas": r.sessoes_web_revogadas,
        "aparelhos_revogados": r.aparelhos_confiaveis_revogados + r.dispositivos_revogados,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDesativarTotp {
    codigo: String,
}

/// `POST /api/v1/config/conta/dois-passos/desativar` (C3:162, `C3-09.4`): titular + código TOTP
/// atual; `409 auth.ultimo_fator_obrigatorio` pelo C3 se a política exige 2FA e não há Passkey.
/// O C3 revoga tudo da pessoa (inclusive a sessão atual): os fluxos caem aqui.
async fn desativar_totp(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    uri: Uri,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    let (desafio, resto) = desafio_e_resto(&corpo, &uri)?;
    let c: CorpoDesativarTotp = serde_json::from_value(Value::Object(resto))
        .map_err(|_| ErroApi::invalido("Mande codigo (6 dígitos) e desafio_id."))?;
    let codigo = Zeroizing::new(c.codigo.trim().to_owned());
    if !codigo_totp_bem_formado(&codigo) {
        return Err(ErroApi::invalido("Código de 6 dígitos."));
    }
    crate::i2_comum::exigir_titular(
        &srv,
        nucleo,
        &ator,
        &cred,
        ACAO_TOTP_DESATIVAR,
        &json!({}),
        desafio.as_deref(),
    )
    .await?;
    let agora = util::agora_unix();
    nucleo
        .c3
        .desativar_totp(&nucleo.cofre, &ator.pessoa, &codigo, true, agora)
        .await
        .map_err(erro_c3)?;
    let derrubadas = derrubar_revogadas(&srv, nucleo, &ator.pessoa, agora, true).await;
    srv.banco.auditar(json!({
        "tipo": "conta.dois_passos_desativado",
        "pessoa": ator.pessoa,
        "sessoes_web_revogadas": derrubadas,
    }));
    Ok(ok_json(json!({
        "ok": true,
        "ativo": false,
        "sessoes_encerradas": derrubadas,
    })))
}

/// `POST /api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar` (C3:163, `CM-43.2`):
/// titular; revoga o lote anterior e devolve o novo uma única vez (`no-store`). Só com TOTP ativo.
async fn regenerar_codigos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    uri: Uri,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    let (desafio, resto) = desafio_e_resto(&corpo, &uri)?;
    if !resto.is_empty() {
        return Err(ErroApi::invalido("Esta rota só aceita desafio_id."));
    }
    crate::i2_comum::exigir_titular(
        &srv,
        nucleo,
        &ator,
        &cred,
        ACAO_CODIGOS_REGENERAR,
        &json!({}),
        desafio.as_deref(),
    )
    .await?;
    let tem_totp = nucleo
        .c3
        .obter_conta(&ator.pessoa)
        .await
        .map_err(erro_c3)?
        .is_some_and(|c| c.totp_ativo);
    if !tem_totp {
        return Err(ErroApi::novo(
            409,
            "auth.dois_passos_inativo",
            "Códigos de recuperação só existem com o segundo passo ativo.",
            false,
        ));
    }
    let pepper = pepper(nucleo).await?;
    let lote_id = util::novo_id("lote").map_err(|e| ErroApi::interno(&e))?;
    let agora = util::agora_unix();
    let lote = gerar_lote_codigos_recuperacao(
        &ator.pessoa,
        &lote_id,
        CODIGOS_RECUPERACAO_PADRAO,
        pepper.as_bytes(),
        agora,
    )
    .map_err(erro_c3)?;
    nucleo
        .c3
        .salvar_lote_codigos_recuperacao(&ator.pessoa, &lote, true, agora)
        .await
        .map_err(erro_c3)?;
    srv.banco.auditar(json!({
        "tipo": "conta.codigos_recuperacao_regenerados",
        "pessoa": ator.pessoa,
    }));
    let codigos: Vec<&str> = lote
        .codigos_exibir_uma_vez
        .iter()
        .map(|s| s.expor())
        .collect();
    Ok(sem_cache(ok_json(json!({
        "ok": true,
        "codigos_recuperacao": codigos,
    }))))
}

/// `DELETE /api/v1/config/conta/passkeys/{id}` (C3:164, `C3-11.5`): titular; `409` pelo C3 se for
/// o último fator obrigatório. O C3 sobe a `versao_seguranca` e revoga tudo da pessoa.
async fn remover_passkey(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    uri: Uri,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular_conta(&srv, &ident, &cred, true)?;
    exigir_acao(&cab)?;
    let id = id.trim().to_owned();
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ErroApi::invalido("Identificador de Passkey inválido."));
    }
    let (desafio, resto) = desafio_e_resto(&corpo, &uri)?;
    if !resto.is_empty() {
        return Err(ErroApi::invalido("Esta rota só aceita desafio_id."));
    }
    crate::i2_comum::exigir_titular(
        &srv,
        nucleo,
        &ator,
        &cred,
        ACAO_PASSKEY_REMOVER,
        &json!({ "id": id }),
        desafio.as_deref(),
    )
    .await?;
    let agora = util::agora_unix();
    let nova_versao = nucleo
        .c3
        .remover_passkey(&ator.pessoa, &id, true, agora)
        .await
        .map_err(erro_c3)?;
    let derrubadas = derrubar_revogadas(&srv, nucleo, &ator.pessoa, agora, true).await;
    srv.banco.auditar(json!({
        "tipo": "conta.passkey_removida",
        "pessoa": ator.pessoa,
        "sessoes_web_revogadas": derrubadas,
    }));
    Ok(ok_json(json!({
        "ok": true,
        "id": id,
        "versao_seguranca": nova_versao,
        "sessoes_encerradas": derrubadas,
    })))
}

// ------------------------------------------------------------ segundo passo do login

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoVerificar {
    desafio_id: String,
    #[serde(default)]
    codigo_totp: Option<String>,
    #[serde(default)]
    codigo_recuperacao: Option<String>,
    #[serde(default)]
    resposta_webauthn: Option<passkey::RespostaAutenticacaoPasskey>,
    #[serde(default)]
    webauthn_desafio_id: Option<String>,
    /// Aceito pelo contrato e ignorado: o aparelho lembrado (`__Host-motor_mfa_trust`) não está
    /// ligado no `entrar` (pular o segundo passo pede ler e validar esse cookie lá).
    #[serde(default)]
    #[allow(dead_code)]
    lembrar_aparelho: bool,
}

fn desafio_id_bem_formado(id: &str) -> bool {
    (32..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `POST /api/v1/sessao-web/dois-passos/verificar` (C3:153, `C3-08.2`). Pré-login: o filtro já
/// exigiu `Origin` da lista.
async fn verificar_dois_passos(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    match verificar_interno(&srv, ip, &cab, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

enum Fator {
    Valido(&'static str),
    Invalido,
}

async fn verificar_interno(
    srv: &Srv,
    ip: IpAddr,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    if corpo.len() > CORPO_PRE_LOGIN_MAX {
        return Err(grande_demais());
    }
    let c: CorpoVerificar = json_corpo(corpo)?;
    let desafio_id = c.desafio_id.trim().to_owned();
    if !desafio_id_bem_formado(&desafio_id) {
        return Err(ErroApi::invalido("desafio_id inválido."));
    }
    let totp = c
        .codigo_totp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let recuperacao = c
        .codigo_recuperacao
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (totp, recuperacao, c.resposta_webauthn.as_ref()) {
        (Some(t), None, None) if codigo_totp_bem_formado(t) => {}
        (None, Some(r), None) if r.len() <= 64 && r.bytes().all(|b| b.is_ascii_graphic()) => {}
        (None, None, Some(_)) => {
            if let Some(ref wid) = c.webauthn_desafio_id
                && !desafio_id_bem_formado(wid.trim())
            {
                return Err(ErroApi::invalido("webauthn_desafio_id inválido."));
            }
        }
        _ => {
            return Err(ErroApi::invalido(
                "Mande exatamente um: codigo_totp (6 dígitos), codigo_recuperacao ou resposta_webauthn.",
            ));
        }
    }
    let origem = cab
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ErroApi::novo(
                403,
                "acesso.origem_proibida",
                "Esta rota exige Origin.",
                false,
            )
        })?
        .to_owned();
    let nucleo = srv.nucleo().ok_or_else(indisponivel)?;
    // Sem pessoa conhecida ainda: só o teto por IP (C3-04.3, 30 em 15 min).
    if let Some(espera) = srv.web.limitador.bloqueio_ip(ip) {
        return Ok(taxa_excedida(espera.as_secs()));
    }
    let agora = util::agora_unix();
    let ip_txt = ip.to_string();
    // Z6 (F2): o vínculo do desafio é a chave de IP (a mesma de `abrir_desafio_pre_2fa`).
    let ip_chave = crate::seguranca::chave_ip(ip);

    // Quem é o desafio (pessoa e vínculo), sem consumir nada. Inexistente, vencido ou fechado:
    // a mesma resposta `401` de código errado (nada distingue conta existente). Conta só no teto
    // por IP, sem chave por valor inventado (não enche o mapa do limitador).
    let linha = sqlx::query(
        "SELECT pessoa, origem_http, ip_prefixo FROM auth_desafios \
          WHERE id = ?1 AND tipo = 'pre_2fa_web' AND estado = 'aberto' AND expira_em > ?2",
    )
    .bind(&desafio_id)
    .bind(agora)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("ler desafio pré-2FA", e))?;
    let Some(linha) = linha else {
        srv.web.limitador.falhou_ip(ip);
        return Err(credenciais_invalidas());
    };
    let pessoa: Option<String> = linha
        .try_get("pessoa")
        .map_err(|e| erro_banco("desafio", e))?;
    let d_origem: String = linha
        .try_get("origem_http")
        .map_err(|e| erro_banco("desafio", e))?;
    let d_ip: String = linha
        .try_get("ip_prefixo")
        .map_err(|e| erro_banco("desafio", e))?;
    let Some(pessoa) = pessoa else {
        srv.web.limitador.falhou_ip(ip);
        return Err(credenciais_invalidas());
    };
    // C3-04.3: reserva ANTES de verificar o fator, sob a trava do limitador (pedidos paralelos
    // não passam juntos de 5 por par / 30 por IP). Mesmo orçamento do `entrar` e da primeira
    // entrada de aparelho (CM-7.1: falha de TOTP conta no mesmo contador da senha), com no
    // máximo uma verificação em andamento por `(pessoa, IP)`: a guarda `_verificando` marca o
    // par até o fim da função. Só fator certo devolve a vaga (`devolver`, no fim); qualquer
    // outra saída a deixa como falha.
    let _verificando = match srv.web.limitador.reservar_unica(&pessoa, ip) {
        Ok(g) => g,
        Err(espera) => {
            srv.banco.auditar(json!({"tipo": "sessao_web.bloqueio", "pessoa": pessoa, "ip": ip_txt, "etapa": "dois_passos"}));
            return Ok(taxa_excedida(espera.as_secs()));
        }
    };

    // Vínculo diferente (outra origem ou outro IP): o C3 recusaria ANTES de contar tentativa no
    // desafio (`autenticacao_2fa.rs:2095-2104`), então a falha fica só aqui: a reserva acima já
    // contou no par e no IP. Não gasta o fator nem chama o C3.
    if d_origem != origem.trim() || d_ip != ip_chave {
        srv.banco.auditar(json!({"tipo": "sessao_web.falha", "pessoa": pessoa, "ip": ip_txt, "etapa": "dois_passos_vinculo"}));
        return Err(credenciais_invalidas());
    }
    let fator = if let Some(t) = totp {
        match nucleo
            .c3
            .verificar_e_consumir_totp(&nucleo.cofre, &pessoa, t, agora)
            .await
        {
            Ok(_) => Fator::Valido("totp"),
            Err(e) if e.status >= 500 => {
                srv.web.limitador.liberar_reserva(&pessoa, ip);
                return Err(erro_c3(e));
            }
            Err(_) => Fator::Invalido,
        }
    } else if let Some(r) = recuperacao {
        let pep = match pepper(nucleo).await {
            Ok(p) => p,
            Err(e) => {
                srv.web.limitador.liberar_reserva(&pessoa, ip);
                return Err(e);
            }
        };
        match nucleo
            .c3
            .consumir_codigo_recuperacao_cas(pep.as_bytes(), &pessoa, r, agora)
            .await
        {
            Ok(_) => Fator::Valido("recuperacao"),
            Err(e) if e.status >= 500 => {
                srv.web.limitador.liberar_reserva(&pessoa, ip);
                return Err(erro_c3(e));
            }
            Err(_) => Fator::Invalido,
        }
    } else if let Some(resp_wa) = c.resposta_webauthn.as_ref() {
        let (nativo, c3cfg) = match rp_webauthn(srv) {
            Ok(v) => v,
            Err(e) => {
                srv.web.limitador.liberar_reserva(&pessoa, ip);
                return Err(e);
            }
        };
        if let Err(e) = conferir_origem_rp(&origem, &c3cfg) {
            srv.web.limitador.liberar_reserva(&pessoa, ip);
            return Err(e);
        }
        let pessoa_norm = pessoa.trim().to_ascii_lowercase();
        let wa_linha = if let Some(ref wid) = c.webauthn_desafio_id {
            sqlx::query(
                "SELECT id, pessoa, estado_webauthn_enc FROM auth_desafios \
                  WHERE id = ?1 AND tipo = 'webauthn_login' AND estado = 'aberto' AND expira_em > ?2",
            )
            .bind(wid.trim())
            .bind(agora)
            .fetch_optional(nucleo.c3.pool_nucleo())
            .await
            .map_err(|e| erro_banco("ler desafio webauthn pré-2FA", e))?
        } else {
            sqlx::query(
                "SELECT id, pessoa, estado_webauthn_enc FROM auth_desafios \
                  WHERE pessoa = ?1 AND tipo = 'webauthn_login' AND origem_http = ?2 \
                    AND estado = 'aberto' AND expira_em > ?3 \
                  ORDER BY criado_em DESC LIMIT 1",
            )
            .bind(&pessoa_norm)
            .bind(origem.trim())
            .bind(agora)
            .fetch_optional(nucleo.c3.pool_nucleo())
            .await
            .map_err(|e| erro_banco("ler desafio webauthn pré-2FA", e))?
        };
        let wa_dados = match wa_linha {
            Some(l) => {
                let wid: String = l.try_get("id").map_err(|e| erro_banco("desafio", e))?;
                let wp: Option<String> =
                    l.try_get("pessoa").map_err(|e| erro_banco("desafio", e))?;
                let est: Option<String> = l
                    .try_get("estado_webauthn_enc")
                    .map_err(|e| erro_banco("desafio", e))?;
                match (wp, est) {
                    (Some(p), Some(e)) if p.eq_ignore_ascii_case(&pessoa_norm) => Some((wid, e)),
                    _ => None,
                }
            }
            None => None,
        };
        if let Some((wa_id, estado_enc)) = wa_dados {
            let guardadas = match passkeys_da_pessoa(nucleo, &pessoa_norm).await {
                Ok(v) => v,
                Err(e) => {
                    srv.web.limitador.liberar_reserva(&pessoa, ip);
                    return Err(e);
                }
            };
            let registradas: Vec<passkey::PasskeyRegistrada> =
                guardadas.iter().map(|p| p.registrada.clone()).collect();
            match passkey::validar_autenticacao_passkey_sem_consumir(
                &nativo,
                &nucleo.cofre,
                &pessoa_norm,
                &estado_enc,
                &registradas,
                resp_wa,
                None,
                agora,
            ) {
                Ok(validada) if validada.resultado().uv_verificado => {
                    let assercao = AssercaoWebAuthn {
                        desafio_id: wa_id,
                        origem_requisicao: origem.clone(),
                        rp_id_assercao: c3cfg.rp_id.clone(),
                        origem_assercao: c3cfg.rp_origin.clone(),
                        credencial_id_b64: validada.resultado().credencial_id_b64url.clone(),
                        up: true,
                        uv: validada.resultado().uv_verificado,
                        sign_count: validada.resultado().novo_sign_count,
                        assinatura_valida: true,
                        acao_hash_no_challenge: None,
                    };
                    match nucleo
                        .c3
                        .autenticar_passkey_webauthn(&c3cfg, &assercao, true, agora)
                        .await
                    {
                        Ok(_) => {
                            if passkey::consumir_autenticacao_passkey_atomica(
                                nucleo.c3.pool_nucleo(),
                                challenges_usados(),
                                validada,
                                agora,
                            )
                            .await
                            .is_ok()
                            {
                                Fator::Valido("passkey")
                            } else {
                                Fator::Invalido
                            }
                        }
                        Err(e) if e.status >= 500 => {
                            srv.web.limitador.liberar_reserva(&pessoa, ip);
                            return Err(erro_c3(e));
                        }
                        Err(_) => Fator::Invalido,
                    }
                }
                _ => Fator::Invalido,
            }
        } else {
            Fator::Invalido
        }
    } else {
        Fator::Invalido
    };
    let metodo = match fator {
        Fator::Valido(m) => Some(m),
        Fator::Invalido => None,
    };

    // Consumo único (CAS) do desafio; na falha o C3 soma a tentativa e queima na 5ª.
    if let Err(e) = nucleo
        .c3
        .verificar_e_consumir_desafio_pre_2fa_db(
            &desafio_id,
            Some(&pessoa),
            origem.trim(),
            &ip_chave,
            metodo.is_some(),
            agora,
        )
        .await
    {
        // A reserva já contou a falha no par e no IP; erro interno libera só esta reserva.
        if e.status >= 500 {
            srv.web.limitador.liberar_reserva(&pessoa, ip);
        } else {
            srv.banco.auditar(json!({"tipo": "sessao_web.falha", "pessoa": pessoa, "ip": ip_txt, "etapa": "dois_passos"}));
        }
        return Err(erro_c3(e));
    }
    let Some(metodo) = metodo else {
        // Inalcançável: com fator inválido o C3 sempre recusa acima. Falha fechada (a reserva
        // fica como falha).
        return Err(credenciais_invalidas());
    };

    // A mesma sessão de navegador do `entrar` (C-11), pela conta de sempre.
    let conta: Option<sessao_web::Conta> = srv
        .banco
        .ler(CONTAS, &pessoa)
        .map_err(|e| ErroApi::interno(&e))?;
    let Some(conta) = conta.filter(|c| c.estado == "ativa" && !c.senha_hash.is_empty()) else {
        return Err(credenciais_invalidas());
    };
    srv.web.limitador.devolver(&pessoa, ip);
    sessao_web::abrir_sessao(srv, &conta, ip, Some(metodo))
}

// ------------------------------------------------------------ recuperação de senha

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRecuperar {
    email: String,
}

/// `POST /api/v1/sessao-web/recuperar-senha` (C3:158, `C3-14.2`).
async fn recuperar_senha(State(srv): State<Arc<Srv>>, corpo: Bytes) -> Result<Response, ErroApi> {
    if corpo.len() > CORPO_PRE_LOGIN_MAX {
        return Err(grande_demais());
    }
    let c: CorpoRecuperar = json_corpo(&corpo)?;
    let email = c.email.trim();
    if !(3..=254).contains(&email.len()) || !email.find('@').is_some_and(|i| i > 0) {
        return Err(ErroApi::invalido("E-mail inválido."));
    }
    let nucleo = srv.nucleo().ok_or_else(indisponivel)?;
    let cfg = nucleo
        .c3
        .obter_config_email_envio_publica()
        .await
        .map_err(erro_c3)?;
    if !cfg.habilitado {
        return Err(ErroApi::novo(
            404,
            "auth.recuperacao_indisponivel",
            "Recuperação de senha por e-mail não está habilitada.",
            false,
        ));
    }
    // Sem envio real de e-mail no núcleo (ver "Ainda em 501"): decidido antes de olhar conta,
    // então a resposta é a mesma para qualquer e-mail.
    Err(crate::i2_comum::erro_nao_ligado())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRedefinir {
    token: String,
    nova_senha: String,
}

/// `POST /api/v1/sessao-web/redefinir-senha` (C3:159, `C3-14.3`).
async fn redefinir_senha(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    uri: Uri,
    corpo: Bytes,
) -> Response {
    match redefinir_interno(&srv, ip, &uri, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn redefinir_interno(
    srv: &Srv,
    ip: IpAddr,
    uri: &Uri,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    // CM-18: o token nunca vem na URL (histórico, registro de proxy, Referer).
    if uri.query().is_some_and(|q| {
        q.split('&').any(|kv| {
            kv.split('=')
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("token"))
        })
    }) {
        return Err(token_recuperacao_invalido());
    }
    if corpo.len() > CORPO_PRE_LOGIN_MAX {
        return Err(grande_demais());
    }
    let c: CorpoRedefinir = json_corpo(corpo)?;
    let token = c.token.trim().to_owned();
    let nova_senha = Zeroizing::new(c.nova_senha);
    if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(token_recuperacao_invalido());
    }
    if !sessao_web::senha_no_tamanho(&nova_senha) {
        return Err(ErroApi::invalido("Senha de 12 a 128 caracteres."));
    }
    // Sem pessoa: só o teto por IP (30 em 15 min), sem chave por token apresentado.
    if let Some(espera) = srv.web.limitador.bloqueio_ip(ip) {
        return Ok(taxa_excedida(espera.as_secs()));
    }
    let nucleo = srv.nucleo().ok_or_else(indisponivel)?;
    let agora = util::agora_unix();

    // Só por `SHA-256`: o token em claro não vai ao banco. Token que não vale não paga Argon2id.
    let token_hash = util::sha256_hex(token.as_bytes());
    let vale: Option<i64> = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM auth_recuperacao_senha \
          WHERE token_hash = ?1 AND consumido_em IS NULL AND revogado_em IS NULL \
            AND criado_em <= ?2 AND expira_em > ?2",
    )
    .bind(&token_hash)
    .bind(agora)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| erro_banco("token de recuperação", e))?;
    if vale.is_none() {
        srv.web.limitador.falhou_ip(ip);
        return Err(token_recuperacao_invalido());
    }

    let novo_hash = tokio::task::spawn_blocking(move || sessao_web::derivar(&nova_senha))
        .await
        .map_err(|_| ErroApi::interno("c3_conta: derivação interrompida"))?
        .map_err(|e| ErroApi::interno(&e))?;

    // Consumo único (CAS) no C3; `versao_seguranca += 1` e revogação de sessões, aparelhos,
    // lembrados, tokens irmãos e desafios abertos na mesma transação.
    // Diário A5: `None` (a chave do diário não está no `servico`; pedido para a fatia Z).
    let efeito = match nucleo
        .c3
        .consumir_token_recuperacao_e_trocar_senha(&token, &novo_hash, None, agora)
        .await
    {
        Ok(ef) => ef,
        Err(e) => {
            if e.status < 500 {
                srv.web.limitador.falhou_ip(ip);
            }
            return Err(erro_c3(e));
        }
    };
    let derrubadas = derrubar_revogadas(srv, nucleo, &efeito.pessoa, agora, true).await;
    srv.banco.auditar(json!({
        "tipo": "conta.senha_redefinida",
        "pessoa": efeito.pessoa,
        "ip": ip.to_string(),
        "sessoes_web_revogadas": derrubadas,
    }));
    Ok(sem_cache(ok_json(json!({ "ok": true }))))
}
