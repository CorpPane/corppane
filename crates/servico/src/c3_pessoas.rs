//! I-2a: C3 pessoas, convites, política de segurança, e-mail de envio e desafios Nível 3/titular.
//!
//! Fatia I-2a do PLANO-I2 (§4): as rotas do esqueleto da zero ligadas ao `RepositorioC3`
//! (`nucleo.c3`) e às cascatas dos outros cadernos. O conjunto (método, caminho) de `rotas()`
//! continua igual a `ROTAS`; as rotas que ainda não dá para ligar seguem em
//! `i2_comum::nao_ligado` (`501 servidor.nao_ligado`), com o porquê em "Ainda em 501".
//! Configuração só em `ConfigC3Pessoas` (`[cadernos.c3_pessoas]`). Repositório só por `nucleo.cN`.
//!
//! ## Nível 3 (`CM-27`) e reautenticação do titular (`C3-12`)
//!
//! - Ligadas (fluxo do desafio, dono desta fatia): `POST /api/v1/auth/{nivel3,titular}/desafios`
//!   com `{ "acao_codigo": "...", "alvo": { ... } }` e `GET .../desafios/{id}` (resumo soberano só
//!   ao titular; vencido ou usado `410`). O servidor monta o resumo canônico
//!   `{"acao": acao_codigo, "alvo": alvo}` (chaves ordenadas, `agentes_contas::json_canonico`) e o
//!   C3 grava `acao_hash_sha256` com o tipo no domínio do hash (`calcular_acao_hash_confirmacao`).
//! - Z6 (N3): `POST .../desafios/{id}/confirmar` liga a prova (Passkey com UV pelo verificador de
//!   `i2_comum::passkey`, em duas etapas: opções e asserção; ou, só no titular, em Web/PWA e sem
//!   Passkey, senha atual + TOTP atual, `C3-12.2 (c)`), consome o desafio no C3 por CAS
//!   (`confirmar_e_consumir_desafio_confirmacao`) e é a ÚNICA rota que chama
//!   `i2_comum::guardar_confirmacao` (120 s, uso único, Q2). Chave de hardware de aparelho: C9.
//! - Z6 (N4): toda rota de AÇÃO com Nível 3 chama `i2_comum::exigir_nivel3` depois das travas e
//!   da validação da entrada, com `acao` (`pessoas.editar`, `pessoas.suspender`,
//!   `pessoas.reativar`, `pessoas.encerrar_sessoes`, `pessoas.link_redefinicao`,
//!   `convites.criar`, `convites.cancelar`, `seguranca.politica`, `email_envio.ler`,
//!   `email_envio.remover`), `alvo` (o corpo sem `desafio_id`, mais o parâmetro do caminho:
//!   `pessoa` ou `convite_id`) e o `desafio_id` do corpo (no `GET /config/email-envio`, em
//!   `?desafio_id=`). O convite grava `desafio_n3_id`/`desafio_n3_hash` da `ProvaUsada`.
//! - Z6 (R12): "contar desafios abertos + criar" roda sob uma trava por pessoa.
//!
//! ## Cascatas
//!
//! - suspender: C3 `alterar_papel_ou_estado_conta` (revoga sessões web, aparelhos e lembrados);
//!   C6 `suspender_conta_agenda`; C5 `revogar_sessoes_terminal_pessoa` e logo depois
//!   `terminal::encerrar_ptys_pessoa` (conta e chave canônica de membro, K1/K2); C7
//!   `executar_cascata_encerramento_conta(Suspensao)`; C4 `revogar_sessoes_e_bilhetes(PorPessoa)`;
//!   `EstadoWeb::derrubar` por sessão web e `Srv::derrubar_fluxos_area` por área da pessoa;
//! - encerrar-sessoes, link-redefinicao e troca de papel: o mesmo, com C7 `Leve` e sem o C6;
//! - reativar: C3 de volta a `ativa` (sem ressuscitar sessão) e C6 `reativar_conta_agenda`.
//!
//! A conta já mudou quando a cascata roda: falha de uma etapa não desfaz a conta, entra em
//! `cascata.pendencias` (só o código estável do erro) e no registro.
//!
//! ## IP
//!
//! Convites pré-login (`validar`, `aceitar`): o IP é o do filtro (`IpCliente`) e a chave é
//! `seguranca::chave_ip` (Z6, F1/F2); a janela segue de 15 min (`C3-19.2`).
//!
//! ## Ainda em 501
//!
//! - `POST /api/v1/config/pessoas/{pessoa}/resetar-2fa`: o C3 não tem operação de administrador
//!   que zere TOTP, Passkeys e códigos de outra pessoa (`desativar_totp` pede o código atual).
//! - `PUT /api/v1/config/email-envio`: pede o cofre (`v2:`) e o envio real de teste (SMTP/HTTPS).
//! - No `PATCH` da pessoa, `areas` e troca de `escopo_acesso` respondem 501 antes do Nível 3
//!   (ajudante, `C3-18.3`, e cascatas de área da I-2c).
//!
//! ## Assinaturas usadas (conferidas por leitura)
//!
//! `crates/equipe/src/c3/repositorio.rs`: `obter_estado_instalacao` :2406;
//! `atualizar_politica_2fa(&str, &PoliticaDoisPassos, i64) -> Vec<String>` :2435;
//! `obter_conta(&str) -> Option<ContaAuthRegistro>` :2628;
//! `alterar_papel_ou_estado_conta(&str, &str, PapelContaS4, EstadoConta, i64)` :2692;
//! `editar_email_conta_provisoria(&str, &str, i64)` :2878; `criar_convite(&NovoConvitePersistir)` :2941;
//! `consumir_convite_e_ativar_conta(&str, &str, &str, i64)` :3095; `validar_convite_por_token(&str, i64)` :3254;
//! `cancelar_convite(&str, i64) -> bool` :3294;
//! `revogar_tudo_da_pessoa_com_nova_versao(&str, Option<&str>, i64)` :3464;
//! `criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb)` :4583;
//! `consultar_resumo_desafio_confirmacao(&str, &str, i64) -> String` :4621;
//! `definir_acesso_app(&str, &str, &str, &str, i64)` :5462; `listar_apps_autorizados(&str)` :5494;
//! `obter_config_email_envio_publica()` :5733; `remover_config_email_envio(i64)` :5770;
//! `criar_token_recuperacao_senha(&TokenRecuperacaoSenha, Option<&str>, bool, i64)` :5791;
//! `pool_nucleo()` :2354. `autenticacao_2fa.rs`:
//! `conta_exige_2fa` :2208, `PoliticaDoisPassos` :2191, `TokenRecuperacaoSenha` :4347, `SegredoTexto` :154.
//! `pessoas_e_areas.rs`: `EntradaCriarConvite` :184, `AreaConviteEntrada` :170, `AppConviteEntrada` :177.
//! C4 `revogar_sessoes_e_bilhetes(&EscopoRevogacaoSessoes, &str, i64)` (`subir/src/c4/repositorio.rs:5169`);
//! C5 `revogar_sessoes_terminal_pessoa(&str, i64) -> Vec<_>` (`arquivos-eventos/src/c5/repositorio.rs:7624`);
//! C6 `suspender_conta_agenda(&str, i64)` :5133, `reativar_conta_agenda(&str, i64, i64) -> u64` :5230
//! (`agenda/src/c6/repositorio.rs`); C7 `executar_cascata_encerramento_conta(&str, &str, ModoCascata,
//! Option<&str>, i64)` (`navegadores/src/c7/repositorio.rs:8877`).
//! `servico`: `comandos::{verificar,salvar}_idempotencia_http` (`comandos.rs:42`, `:74`),
//! `sessao_web::derivar` (`:133`), `EstadoWeb::derrubar` (`sessao_web.rs:455`),
//! `Srv::derrubar_fluxos_area` (`lib.rs:408`), `agentes_contas::json_canonico` (`:696`).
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
//! | GET | `/api/v1/config/pessoas` | login | administrador + tipo_ator == pessoa | Lista contas (pessoa, email, nome, papel, escopo_acesso, estado, dois_passos_ativo, tem_passkey, usuario_so, areas_qtd, apps_qtd, ultimo_acesso_em). Zero hashes/segredos. 403. | C3:229 |
//! | GET | `/api/v1/config/pessoas/{pessoa}` | login | administrador + tipo_ator == pessoa | Ficha completa (áreas, apps, nós, aparelhos ativos, últimos acessos). 403, 404. | C3:230 |
//! | PATCH | `/api/v1/config/pessoas/{pessoa}` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Altera nome, papel, escopo_acesso, areas, apps e, só em conta convite_pendente sem senha, email. 403, 404, 409 (último admin / auto-rebaixamento / conta.so_apps_contas_de_agentes / conta.so_apps_agenda_ativa / conta.so_… | C3:231 |
//! | GET | `/api/v1/config/pessoas/{pessoa}/impacto-desativacao` | login | administrador + tipo_ator == pessoa | Retorna impacto + nomes de chaves que a pessoa acessou (PES-07, zero valores) + contas de agente pessoais da pessoa e contas do time com perfil/resíduo em nó dela (EP10-10). 403, 404. | C3:232 |
//! | POST | `/api/v1/config/pessoas/{pessoa}/encerrar-sessoes` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | versao_seguranca += 1 + cascata ≤ 2 s + diário A5. 403, 404. | C3:235 |
//! | POST | `/api/v1/config/pessoas/{pessoa}/link-redefinicao` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Gera link descartável 1 h (fragmento #token=) e derruba sessões ativas. 403, 404. | C3:236 |
//! | POST | `/api/v1/config/pessoas/{pessoa}/reativar` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Reativa conta + ajudante (sem ressuscitar sessões antigas). 403, 404. | C3:234 |
//! | POST | `/api/v1/config/pessoas/{pessoa}/resetar-2fa` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Zera TOTP/Passkeys/códigos de recuperação, versao_seguranca += 1 + cascata ≤ 2 s + diário A5. 403, 404. | C3:237 |
//! | POST | `/api/v1/config/pessoas/{pessoa}/suspender` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Suspende conta, versao_seguranca += 1, cascata ≤ 2 s, diário A5, para rotinas, manda apagar perfis de conta do time (≤ 2 s) antes de acionar ajudante (EP10-10). 403, 409. | C3:233 |
//! | GET | `/api/v1/config/convites` | login | administrador + tipo_ator == pessoa (+ Nível 3 em POST/DELETE), Idempotency-Key | Lista, cria (24 h–7 d) e cancela convites pendentes. 403, 409 (conta.email_em_uso para e-mail de conta ativa ou suspensa; conta.so_apps_vinculos_residuais para convite so_apps sobre conta provisória com vínculo de área). | C3:238 |
//! | POST | `/api/v1/config/convites` | login | administrador + tipo_ator == pessoa (+ Nível 3 em POST/DELETE), Idempotency-Key | Lista, cria (24 h–7 d) e cancela convites pendentes. 403, 409 (conta.email_em_uso para e-mail de conta ativa ou suspensa; conta.so_apps_vinculos_residuais para convite so_apps sobre conta provisória com vínculo de área). | C3:238 |
//! | DELETE | `/api/v1/config/convites/{id}` | login | administrador + tipo_ator == pessoa (+ Nível 3 em POST/DELETE), Idempotency-Key | Lista, cria (24 h–7 d) e cancela convites pendentes. 403, 409 (conta.email_em_uso para e-mail de conta ativa ou suspensa; conta.so_apps_vinculos_residuais para convite so_apps sobre conta provisória com vínculo de área). | C3:238 |
//! | POST | `/api/v1/convites/validar` | público | Pré-auth (Origin, 10/IP/15m, { token } só no corpo JSON) | Valida metadados do convite; aceitar cria conta + vincula áreas/apps + ajudante. 400, 401, 410, 429. | C3:239 |
//! | POST | `/api/v1/convites/aceitar` | público | Pré-auth (Origin, 10/IP/15m, { token } só no corpo JSON) | Valida metadados do convite; aceitar cria conta + vincula áreas/apps + ajudante. 400, 401, 410, 429. | C3:239 |
//! | PUT | `/api/v1/config/seguranca/politica` | login | administrador + tipo_ator == pessoa + Nível 3 em PUT, Idempotency-Key | Gerencia exigir_2fa_admin, exigir_2fa_equipe (409 se admin sem 2FA), permitir_lembrar_aparelho_admin e politica_so_modo. | C3:241 |
//! | GET | `/api/v1/config/email-envio` | login | administrador + tipo_ator == pessoa + Nível 3 (CM-27) | PUT envia e-mail de teste real antes de gravar (SSRF R12, HKDF-v2); GET nunca devolve segredo. | C3:168 |
//! | PUT | `/api/v1/config/email-envio` | login | administrador + tipo_ator == pessoa + Nível 3 (CM-27) | PUT envia e-mail de teste real antes de gravar (SSRF R12, HKDF-v2); GET nunca devolve segredo. | C3:168 |
//! | DELETE | `/api/v1/config/email-envio` | login | administrador + tipo_ator == pessoa + Nível 3 (CM-27) | PUT envia e-mail de teste real antes de gravar (SSRF R12, HKDF-v2); GET nunca devolve segredo. | C3:168 |
//! | POST | `/api/v1/auth/nivel3/desafios` | login | administrador + tipo_ator == pessoa + aparelho admin | Cria (≤ 120 s), consulta resumo canônico (GET /{id}) e confirma (POST /{id}/confirmar) com Passkey UV ou hardware admin. 403 em operacao/leitura/usuario/TOTP. | C3:165 |
//! | GET | `/api/v1/auth/nivel3/desafios/{id}` | login | administrador + tipo_ator == pessoa + aparelho admin | Cria (≤ 120 s), consulta resumo canônico (GET /{id}) e confirma (POST /{id}/confirmar) com Passkey UV ou hardware admin. 403 em operacao/leitura/usuario/TOTP. | C3:165 |
//! | POST | `/api/v1/auth/nivel3/desafios/{id}/confirmar` | login | administrador + tipo_ator == pessoa + aparelho admin | Cria (≤ 120 s), consulta resumo canônico (GET /{id}) e confirma (POST /{id}/confirmar) com Passkey UV ou hardware admin. 403 em operacao/leitura/usuario/TOTP. | C3:165 |
//! | POST | `/api/v1/auth/titular/desafios` | login | tipo_ator == pessoa (incl. membro e so_apps), aparelho fora leitura | Cria (≤ 120 s), consulta resumo e confirma reautenticação pessoal do titular (C5-04.1.5). 403 em leitura/servico. | C3:166 |
//! | GET | `/api/v1/auth/titular/desafios/{id}` | login | tipo_ator == pessoa (incl. membro e so_apps), aparelho fora leitura | Cria (≤ 120 s), consulta resumo e confirma reautenticação pessoal do titular (C5-04.1.5). 403 em leitura/servico. | C3:166 |
//! | POST | `/api/v1/auth/titular/desafios/{id}/confirmar` | login | tipo_ator == pessoa (incl. membro e so_apps), aparelho fora leitura | Cria (≤ 120 s), consulta resumo e confirma reautenticação pessoal do titular (C5-04.1.5). 403 em leitura/servico. | C3:166 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use nucleo_clientes_nativos::atestacao::{
    ASSERCAO_MAX_BYTES, carregar_atestacao_valida, verificar_assinatura_atestada,
};
use nucleo_clientes_nativos::atestacao_android::PoliticaAtestacaoAndroid;
use nucleo_clientes_nativos::verificadores::{
    carregar_confirmador_aparelho, montar_mensagem_nivel3_aparelho,
};
use nucleo_clientes_nativos::{
    EscopoAparelho as EscopoAparelhoNativo, EventoSegurancaAparelho, b64url_decodificar,
    registrar_evento_seguranca,
};
use nucleo_equipe::c3::autenticacao_2fa::{
    PedidoConfirmarDesafio, PoliticaDoisPassos, SegredoTexto, TokenRecuperacaoSenha,
    conta_exige_2fa,
};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::pessoas_e_areas::{
    AppConviteEntrada, AreaConviteEntrada, EntradaCriarConvite,
};
use nucleo_equipe::c3::repositorio::{
    ContaAuthRegistro, ConviteRegistro, NovoConvitePersistir, NovoDesafioConfirmacaoDb, TipoConvite,
};
use nucleo_equipe::c3::{
    EscopoAcesso, EscopoAparelho, EstadoConta, PapelContaS4, TipoAtor, TipoDesafioConfirmacao,
};
use nucleo_fundacao::Recusa;
use nucleo_navegadores::c7::repositorio::ModoCascata;
use nucleo_subir::c4::repositorio::EscopoRevogacaoSessoes;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::Row;
use zeroize::Zeroizing;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::banco::CONTAS;
use crate::i2_comum::{
    ProvaUsada, erro_c3, exigir_acao, exigir_admin_pessoa, exigir_chave_idempotencia,
    exigir_humano, exigir_nivel3, json_corpo, nao_ligado, passkey,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade, IpCliente};
use crate::{Srv, comandos, sessao_web, travar, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2a de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/config/pessoas"),
    ("GET", "/api/v1/config/pessoas/{pessoa}"),
    ("PATCH", "/api/v1/config/pessoas/{pessoa}"),
    ("GET", "/api/v1/config/pessoas/{pessoa}/impacto-desativacao"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/encerrar-sessoes"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/link-redefinicao"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/reativar"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/resetar-2fa"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/suspender"),
    ("GET", "/api/v1/config/convites"),
    ("POST", "/api/v1/config/convites"),
    ("DELETE", "/api/v1/config/convites/{id}"),
    ("POST", "/api/v1/convites/validar"),
    ("POST", "/api/v1/convites/aceitar"),
    ("PUT", "/api/v1/config/seguranca/politica"),
    ("GET", "/api/v1/config/email-envio"),
    ("PUT", "/api/v1/config/email-envio"),
    ("DELETE", "/api/v1/config/email-envio"),
    ("POST", "/api/v1/auth/nivel3/desafios"),
    ("GET", "/api/v1/auth/nivel3/desafios/{id}"),
    ("POST", "/api/v1/auth/nivel3/desafios/{id}/confirmar"),
    ("POST", "/api/v1/auth/titular/desafios"),
    ("GET", "/api/v1/auth/titular/desafios/{id}"),
    ("POST", "/api/v1/auth/titular/desafios/{id}/confirmar"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[
    ("POST", "/api/v1/convites/validar"),
    ("POST", "/api/v1/convites/aceitar"),
];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/config/pessoas", get(listar_pessoas))
        .route(
            "/api/v1/config/pessoas/{pessoa}",
            get(ficha_pessoa).patch(editar_pessoa),
        )
        .route(
            "/api/v1/config/pessoas/{pessoa}/impacto-desativacao",
            get(impacto_desativacao),
        )
        .route(
            "/api/v1/config/pessoas/{pessoa}/encerrar-sessoes",
            post(encerrar_sessoes),
        )
        .route(
            "/api/v1/config/pessoas/{pessoa}/link-redefinicao",
            post(link_redefinicao),
        )
        .route("/api/v1/config/pessoas/{pessoa}/reativar", post(reativar))
        .route(
            "/api/v1/config/pessoas/{pessoa}/resetar-2fa",
            post(nao_ligado),
        )
        .route("/api/v1/config/pessoas/{pessoa}/suspender", post(suspender))
        .route(
            "/api/v1/config/convites",
            get(listar_convites).post(criar_convite),
        )
        .route("/api/v1/config/convites/{id}", delete(cancelar_convite))
        .route("/api/v1/convites/validar", post(validar_convite))
        .route("/api/v1/convites/aceitar", post(aceitar_convite))
        .route("/api/v1/config/seguranca/politica", put(atualizar_politica))
        .route(
            "/api/v1/config/email-envio",
            get(obter_email_envio)
                .put(nao_ligado)
                .delete(remover_email_envio),
        )
        .route("/api/v1/auth/nivel3/desafios", post(criar_desafio_nivel3))
        .route("/api/v1/auth/nivel3/desafios/{id}", get(ler_desafio_nivel3))
        .route(
            "/api/v1/auth/nivel3/desafios/{id}/confirmar",
            post(confirmar_nivel3),
        )
        .route("/api/v1/auth/titular/desafios", post(criar_desafio_titular))
        .route(
            "/api/v1/auth/titular/desafios/{id}",
            get(ler_desafio_titular),
        )
        .route(
            "/api/v1/auth/titular/desafios/{id}/confirmar",
            post(confirmar_titular),
        )
}

// ------------------------------------------------------------ configuração

/// Teto padrão de `POST /api/v1/convites/{validar,aceitar}` por IP em 15 min (`C3-19.2`).
pub const LIMITE_CONVITES_POR_IP_PADRAO: u32 = 10;
const JANELA_CONVITES_S: i64 = 15 * 60;

/// Configuração da fatia (`[cadernos.c3_pessoas]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC3Pessoas {
    /// Pedidos a `convites/validar` e `convites/aceitar` por IP em 15 min (padrão 10).
    #[serde(default = "limite_convites_padrao")]
    pub limite_convites_por_ip_15min: u32,
    /// M1-WIRE-1b-a: aceita o método `aparelho` no `/confirmar` do Nível 3 e
    /// do titular. Desde a WIRE-1b-b1 o método exige atestação válida da chave do aparelho (e a
    /// verificação do usuário sai dela). Só o Android tem verificador (o iPhone
    /// confirma pela Passkey), e só com [`ConfigAtestacaoAndroid`] preenchida; sem atestação, a
    /// confirmação por aparelho dá `403 auth.atestacao_ausente`. Desligado por padrão; ligar é
    /// decisão do Leo.
    #[serde(default)]
    pub nivel3_por_aparelho: bool,
    /// Política da atestação Android (`[cadernos.c3_pessoas.atestacao_android]`):
    /// pacote e digest do certificado de assinatura do APK de release. Vazia (padrão), o
    /// verificador recusa toda atestação Android e o método `aparelho` fica em `atestacao_ausente`.
    #[serde(default)]
    pub atestacao_android: ConfigAtestacaoAndroid,
    /// Ações de Nível 3 administrativo que confirmam só com a sessão já logada, sem Passkey
    /// (decisão do Leo na, detalhada na): o `GET` do desafio
    /// anuncia `sessao` em `metodos_aceitos` e o `/confirmar` aceita `{"metodo":"sessao"}` só
    /// quando o `acao_codigo` do desafio casa esta lista. Item terminado em `.` vale como prefixo
    /// (`"agenda."`); os outros são exatos. Só `[a-z0-9_.-]`, sem item vazio nem `.` sozinho.
    /// Vazia por padrão: instalação nova continua exigindo a Passkey. Não vale para
    /// `titular_reauth`. A trilha grava `nivel3_confirmado` com `metodo:
    /// sessao_sem_passkey_config`.
    #[serde(default)]
    pub nivel3_sem_passkey: Vec<String>,
    /// Ações de reautenticação do titular (`titular_reauth`) que confirmam só com a sessão já
    /// logada, sem Passkey nem senha+TOTP (mesmas regras de casamento exato ou prefixo `.` de
    /// `nivel3_sem_passkey`). Vazia por padrão.
    #[serde(default)]
    pub titular_sem_passkey: Vec<String>,
}

/// `[cadernos.c3_pessoas.atestacao_android]`: o que o verificador de produção do Android aceita.
/// Os valores ficam na config do servidor, nunca no código.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigAtestacaoAndroid {
    /// Pacotes aceitos no `attestationApplicationId` (ex.: `com.orquestrador.mobile`). Até 8.
    pub pacotes: Vec<String>,
    /// SHA-256 do certificado de assinatura do APK de release, em hex (64 dígitos; `:` entre os
    /// pares é aceito, como o `keytool` escreve). Até 8 (troca de chave de assinatura).
    pub digests_assinatura_sha256: Vec<String>,
    /// Exige aparelho travado e boot `Verified` no `rootOfTrust` (padrão `true`). Desligar tira
    /// também a confiança do pacote e do digest: com o boot destravado, o sistema pode declarar
    /// qualquer `attestationApplicationId` (N1 do parecer R1 da atestação).
    pub exigir_boot_verificado: bool,
}

impl Default for ConfigAtestacaoAndroid {
    fn default() -> Self {
        Self {
            pacotes: Vec::new(),
            digests_assinatura_sha256: Vec::new(),
            exigir_boot_verificado: true,
        }
    }
}

fn pacote_android_valido(p: &str) -> bool {
    let partes: Vec<&str> = p.split('.').collect();
    p.len() <= 255
        && partes.len() >= 2
        && partes.iter().all(|parte| {
            parte
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
                && parte
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn digest_sha256_hex(d: &str) -> Option<[u8; 32]> {
    let limpo: String = d.chars().filter(|c| *c != ':').collect();
    if limpo.len() != 64 || !limpo.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, par) in limpo.as_bytes().chunks(2).enumerate() {
        let txt = std::str::from_utf8(par).ok()?;
        *out.get_mut(i)? = u8::from_str_radix(txt, 16).ok()?;
    }
    Some(out)
}

impl ConfigAtestacaoAndroid {
    /// Conferência na subida.
    pub fn conferir(&self) -> Result<(), String> {
        if self.pacotes.len() > 8 || self.digests_assinatura_sha256.len() > 8 {
            return Err("atestacao_android: no máximo 8 pacotes e 8 digests".to_owned());
        }
        if let Some(p) = self.pacotes.iter().find(|p| !pacote_android_valido(p)) {
            return Err(format!("atestacao_android: pacote inválido: {p:?}"));
        }
        if self
            .digests_assinatura_sha256
            .iter()
            .any(|d| digest_sha256_hex(d).is_none())
        {
            return Err(
                "atestacao_android: digests_assinatura_sha256 tem de ser SHA-256 em hex (64 dígitos)"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// A política do verificador. Valor que não passa no [`Self::conferir`] fica de fora (a
    /// subida já recusou a config; aqui só não inventa).
    pub fn politica(&self) -> PoliticaAtestacaoAndroid {
        PoliticaAtestacaoAndroid {
            pacotes: self
                .pacotes
                .iter()
                .filter(|p| pacote_android_valido(p))
                .cloned()
                .collect(),
            digests_assinatura_sha256: self
                .digests_assinatura_sha256
                .iter()
                .filter_map(|d| digest_sha256_hex(d))
                .collect(),
            exigir_boot_verificado: self.exigir_boot_verificado,
        }
    }
}

fn limite_convites_padrao() -> u32 {
    LIMITE_CONVITES_POR_IP_PADRAO
}

impl Default for ConfigC3Pessoas {
    fn default() -> Self {
        Self {
            limite_convites_por_ip_15min: LIMITE_CONVITES_POR_IP_PADRAO,
            nivel3_por_aparelho: false,
            atestacao_android: ConfigAtestacaoAndroid::default(),
            nivel3_sem_passkey: Vec::new(),
            titular_sem_passkey: Vec::new(),
        }
    }
}

/// Teto de itens em `nivel3_sem_passkey` e `titular_sem_passkey`.
const NIVEL3_SEM_PASSKEY_MAX: usize = 64;

fn lista_sem_passkey_aceita(lista: &[String], acao_codigo: &str) -> bool {
    let acao = acao_codigo.trim();
    !acao.is_empty()
        && lista.iter().any(|item| {
            if item.ends_with('.') {
                acao.len() > item.len() && acao.starts_with(item.as_str())
            } else {
                acao == item
            }
        })
}

fn conferir_lista_sem_passkey(campo: &str, lista: &[String]) -> Result<(), String> {
    if lista.len() > NIVEL3_SEM_PASSKEY_MAX {
        return Err(format!("{campo}: no máximo {NIVEL3_SEM_PASSKEY_MAX} itens"));
    }
    for item in lista {
        let valido = !item.is_empty()
            && item != "."
            && item.len() <= 64
            && item.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.' || c == b'-'
            });
        if !valido {
            return Err(format!(
                "{campo}: item {item:?} inválido (só [a-z0-9_.-], até 64, sem item \
                 vazio nem \".\" sozinho; terminado em \".\" vale como prefixo)"
            ));
        }
    }
    Ok(())
}

impl ConfigC3Pessoas {
    /// A ação `acao_codigo` de um desafio `admin_nivel3` confirma só com a sessão
    /// (`nivel3_sem_passkey`): item exato, ou prefixo quando o item termina em `.`.
    pub fn nivel3_sem_passkey_aceita(&self, acao_codigo: &str) -> bool {
        lista_sem_passkey_aceita(&self.nivel3_sem_passkey, acao_codigo)
    }

    /// A ação `acao_codigo` de um desafio `titular_reauth` confirma só com a sessão
    /// (`titular_sem_passkey`): item exato, ou prefixo quando o item termina em `.`.
    pub fn titular_sem_passkey_aceita(&self, acao_codigo: &str) -> bool {
        lista_sem_passkey_aceita(&self.titular_sem_passkey, acao_codigo)
    }

    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        if !(1..=10_000).contains(&self.limite_convites_por_ip_15min) {
            return Err("limite_convites_por_ip_15min deve ficar entre 1 e 10000".to_owned());
        }
        self.atestacao_android.conferir()?;
        conferir_lista_sem_passkey("nivel3_sem_passkey", &self.nivel3_sem_passkey)?;
        conferir_lista_sem_passkey("titular_sem_passkey", &self.titular_sem_passkey)?;
        // N3 (parecer R1 da atestação): ligado sem política, o método `aparelho` seria anunciado
        // e nenhum aparelho conseguiria atestar (cada Nível 3 no Android geraria uma chave à toa
        // antes de cair na Passkey). A subida recusa.
        if self.nivel3_por_aparelho && !self.atestacao_android.politica().configurada() {
            return Err(
                "nivel3_por_aparelho = true exige [cadernos.c3_pessoas.atestacao_android] com \
                 pacotes e digests_assinatura_sha256 preenchidos"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// Chamada uma vez, na primeira volta do laço `i2_manutencao`. Nada a fazer nesta fatia.
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`. Nada a fazer nesta fatia: a expiração de
/// convites e desafios é feita no consumo (CAS com prazo), e o dreno do outbox do C3 não é
/// desta fatia (ver PEDIDOS).
pub(crate) async fn manutencao(
    _srv: &Srv,
    _nucleo: &NucleoDominio,
    _agora_ms: i64,
) -> Vec<(String, u64)> {
    Vec::new()
}

// ------------------------------------------------------------ peças comuns

const ACAO_EDITAR: &str = "pessoas.editar";
const ACAO_SUSPENDER: &str = "pessoas.suspender";
const ACAO_REATIVAR: &str = "pessoas.reativar";
const ACAO_ENCERRAR: &str = "pessoas.encerrar_sessoes";
const ACAO_LINK: &str = "pessoas.link_redefinicao";
const ACAO_CONVITE_CRIAR: &str = "convites.criar";
const ACAO_CONVITE_CANCELAR: &str = "convites.cancelar";
const ACAO_POLITICA: &str = "seguranca.politica";
const ACAO_EMAIL_REMOVER: &str = "email_envio.remover";
const ACAO_EMAIL_LER: &str = "email_envio.ler";

/// Prazo dos desafios criados por esta fatia (o teto do C3 é 120 s).
const TTL_DESAFIO_S: i64 = 120;
/// Teto de desafios `admin_nivel3` + `titular_reauth` abertos e no prazo por pessoa.
const MAX_DESAFIOS_ABERTOS: i64 = 16;
/// Teto do resumo canônico de um desafio (bytes). 32 KiB cabem o `alvo` de
/// `POST /api/v1/agenda/aprovar-lote` no teto (100 itens com id de 64, ~17,6 KiB); com
/// `MAX_DESAFIOS_ABERTOS`, o pior caso por pessoa fica em 512 KiB.
const RESUMO_MAX: usize = 32 * 1024;
/// Validade do link de redefinição de senha (o teto da tabela é 1 h).
const VALIDADE_LINK_S: i64 = 3_600;

fn ok_json(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

/// Resposta com segredo de uso único (token de convite ou de redefinição): nunca em cache.
fn ok_json_sem_cache(v: Value) -> Response {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(v),
    )
        .into_response()
}

fn rotulo<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn invalido(m: &str) -> ErroApi {
    ErroApi::novo(400, "contrato.campo_invalido", m, false)
}

fn nao_ligado_parcial(m: &str) -> ErroApi {
    ErroApi::novo(501, crate::i2_comum::CODIGO_NAO_LIGADO, m, false)
}

fn conferir_pessoa_caminho(p: &str) -> Result<String, ErroApi> {
    let p = p.trim();
    if !util::pessoa_valida(p) {
        return Err(invalido("Identificador de pessoa inválido."));
    }
    Ok(p.to_ascii_lowercase())
}

/// Identificador opaco de desafio ou convite: 32 a 128 caracteres em `[A-Za-z0-9_-]`.
fn id_opaco_valido(s: &str) -> bool {
    (32..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// Identificador de convite (`util::novo_id`: prefixo, hífen e base64 URL): 1 a 128 caracteres.
fn id_convite_valido(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn segredo_opaco() -> Result<String, ErroApi> {
    let b = util::aleatorio::<32>().map_err(|e| ErroApi::interno(&e))?;
    Ok(util::b64(&b))
}

fn conta_json(c: &ContaAuthRegistro) -> Value {
    json!({
        "pessoa": c.pessoa,
        "email": c.email,
        "nome": c.nome,
        "papel": rotulo(&c.papel),
        "escopo_acesso": rotulo(&c.escopo_acesso),
        "estado": rotulo(&c.estado),
        "dois_passos_ativo": c.totp_ativo,
        "tem_senha": c.senha_hash.is_some(),
        "usuario_so": c.usuario_so,
        "criado_em": c.criado_em,
        "atualizado_em": c.atualizado_em,
        "desativado_em": c.desativado_em,
    })
}

fn convite_json(c: &ConviteRegistro) -> Value {
    json!({
        "id": c.id,
        "tipo": rotulo(&c.tipo),
        "email": c.email,
        "nome_sugerido": c.nome_sugerido,
        "papel": rotulo(&c.papel),
        "escopo_acesso": rotulo(&c.escopo_acesso),
        "usuario_so_sugerido": c.usuario_so_sugerido,
        "areas": c.areas,
        "apps": c.apps,
        "criado_por": c.criado_por,
        "criado_em": c.criado_em,
        "expira_em": c.expira_em,
    })
}

async fn conta_ou_404(nucleo: &NucleoDominio, pessoa: &str) -> Result<ContaAuthRegistro, ErroApi> {
    nucleo
        .c3
        .obter_conta(pessoa)
        .await
        .map_err(erro_c3)?
        .ok_or_else(|| ErroApi::nao_encontrado("Pessoa não encontrada."))
}

/// Corpo JSON como objeto, sem o `desafio_id` (que volta à parte).
fn objeto_corpo(corpo: &Bytes) -> Result<(Option<String>, Map<String, Value>), ErroApi> {
    let v: Value = json_corpo(corpo)?;
    let Value::Object(mut m) = v else {
        return Err(invalido("O corpo deve ser um objeto JSON."));
    };
    let desafio = match m.remove("desafio_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err(invalido("desafio_id deve ser texto.")),
    };
    Ok((desafio, m))
}

fn tipado<T: DeserializeOwned>(m: &Map<String, Value>) -> Result<T, ErroApi> {
    serde_json::from_value(Value::Object(m.clone()))
        .map_err(|e| invalido(&format!("Corpo fora do contrato: {e}")))
}

/// `alvo` do resumo canônico de uma mutação: o corpo (sem `desafio_id`) mais o parâmetro do caminho.
fn alvo_com(m: &Map<String, Value>, chave: &str, valor: &str) -> Value {
    let mut a = m.clone();
    a.insert(chave.to_owned(), Value::String(valor.to_owned()));
    Value::Object(a)
}

fn resumo_canonico(acao_codigo: &str, alvo: &Value) -> String {
    crate::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }))
}

/// Prova de Nível 3 gerada pelo operador local (`servico operar`), sem Passkey: decisão do Leo na
///  (13/12/2026), só para aprovar script sem mudança desde a importação e para virar
/// lote. O caminho é o do C3, não um atalho: cria o desafio `admin_nivel3` com o `resumo` canônico
/// de `{ acao, alvo }` (o mesmo que a tela pede em `POST /auth/nivel3/desafios`) e o consome pelo
/// CAS de `confirmar_e_consumir_desafio_confirmacao`, que reconfere a política `C3-12.1` contra a
/// conta real (administradora, acesso completo, ativa). O método é a chave do próprio servidor
/// como aparelho `admin`: quem fala no soquete já passou pelo `SO_PEERCRED` (mesmo uid do
/// serviço). Grava `nivel3_confirmado` com `metodo: operador_local` na trilha de segurança. A
/// prova não entra no mapa de confirmações das rotas: vai direto ao domínio que a confere no banco.
pub(crate) async fn prova_nivel3_operador_local(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    acao: &str,
    alvo: &Value,
) -> Result<ProvaUsada, ErroApi> {
    if !acao_codigo_valido(acao) {
        return Err(ErroApi::interno(
            "prova_nivel3_operador_local: acao inválida",
        ));
    }
    let pessoa = pessoa.trim().to_ascii_lowercase();
    let resumo = resumo_canonico(acao, alvo);
    if resumo.len() > RESUMO_MAX {
        return Err(invalido("alvo grande demais."));
    }
    let conta = conta_ou_404(nucleo, &pessoa).await?;
    let estado_conta = EstadoContaAuth {
        pessoa: conta.pessoa.clone(),
        tipo_ator: TipoAtor::Pessoa,
        papel: conta.papel,
        escopo_acesso: conta.escopo_acesso,
        estado: conta.estado,
        versao_seguranca: conta.versao_seguranca,
        epoca_seguranca_global: 0,
        epoca_aparelhos: conta.epoca_aparelhos,
        totp_ativo: conta.totp_ativo,
        tem_passkey: false,
    };
    let id = segredo_opaco()?;
    let agora = util::agora_unix();
    nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: &pessoa,
            acao_codigo: acao,
            resumo_canonico_json: &resumo,
            ttl_s: TTL_DESAFIO_S,
            agora_s: agora,
        })
        .await
        .map_err(erro_c3)?;
    let d = nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &estado_conta,
                eh_cookie_web: false,
                escopo_aparelho: Some(EscopoAparelho::Admin),
                acao_codigo_esperado: acao,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::ChaveHardwareAparelho {
                    presenca_usuario: true,
                    escopo_aparelho: EscopoAparelho::Admin,
                },
                em_primeiro_plano: true,
                agora_s: util::agora_unix(),
            },
        )
        .await
        .map_err(erro_c3)?;
    registrar_evento_seguranca(
        srv.banco.pool_eventos(),
        EventoSegurancaAparelho {
            evento_tipo: "nivel3_confirmado",
            pessoa: &pessoa,
            aparelho_id: crate::operador_local::ORIGEM,
            familia_id: "",
            referencia_id: &d.id,
            codigo_resultado: "ok",
            detalhe: &json!({
                "tipo": rotulo_tipo(TipoDesafioConfirmacao::AdminNivel3),
                "metodo": crate::operador_local::ORIGEM,
                "acao": acao,
            }),
            agora_s: util::agora_unix(),
        },
    )
    .await
    .map_err(crate::m1_aparelhos::erro)?;
    Ok(ProvaUsada {
        desafio_id: d.id,
        acao_hash: d.acao_hash_sha256,
    })
}

fn acao_codigo_valido(s: &str) -> bool {
    (3..=64).contains(&s.len())
        && s.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.' || c == b'-'
        })
}

// ------------------------------------------------------------ idempotência das mutações

/// Mutação administrativa pronta: administrador pessoa, `X-Nucleo-Acao`, `Idempotency-Key`.
struct Mutacao<'a> {
    srv: &'a Srv,
    nucleo: &'a Arc<NucleoDominio>,
    ator: Ator,
    metodo: &'static str,
    rota: String,
    chave: String,
    corpo_sha256: String,
    desafio_id: Option<String>,
    corpo: Map<String, Value>,
}

enum Preparo<'a> {
    /// Mesma chave e mesmo corpo de um pedido já concluído: devolve a resposta gravada.
    Repetido(Response),
    Seguir(Box<Mutacao<'a>>),
}

fn preparar_mutacao<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cab: &HeaderMap,
    metodo: &'static str,
    rota: String,
    corpo: &Bytes,
) -> Result<Preparo<'a>, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(srv, ident)?;
    exigir_acao(cab)?;
    let chave = exigir_chave_idempotencia(cab)?;
    let corpo_sha256 = util::sha256_hex(corpo);
    if let Some((st, txt)) = comandos::verificar_idempotencia_http(
        srv,
        &ator.pessoa,
        metodo,
        &rota,
        &chave,
        &corpo_sha256,
    )? {
        let val: Value = serde_json::from_str(&txt).unwrap_or_else(|_| json!({ "ok": true }));
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::OK);
        return Ok(Preparo::Repetido((status, axum::Json(val)).into_response()));
    }
    let (desafio_id, corpo) = objeto_corpo(corpo)?;
    Ok(Preparo::Seguir(Box::new(Mutacao {
        srv,
        nucleo,
        ator,
        metodo,
        rota,
        chave,
        corpo_sha256,
        desafio_id,
        corpo,
    })))
}

impl Mutacao<'_> {
    /// Grava a resposta para a repetição (`idempotencia_http`, só `2xx`).
    fn concluir(&self, resposta: &Value) {
        comandos::salvar_idempotencia_http(
            self.srv,
            &self.ator.pessoa,
            self.metodo,
            &self.rota,
            &self.chave,
            &self.corpo_sha256,
            200,
            &resposta.to_string(),
        );
    }

    /// Z6 (N4): prova de Nível 3 central (`i2_comum::exigir_nivel3`), uso único.
    async fn nivel3(
        &self,
        cred: &Credencial,
        acao: &str,
        alvo: &Value,
    ) -> Result<ProvaUsada, ErroApi> {
        exigir_nivel3(
            self.srv,
            self.nucleo,
            &self.ator,
            cred,
            acao,
            alvo,
            self.desafio_id.as_deref(),
        )
        .await
    }
}

// ------------------------------------------------------------ Nível 3

fn erro_desafio_expirado() -> ErroApi {
    ErroApi::novo(
        410,
        "auth.desafio_expirado",
        "A confirmação venceu; peça outra.",
        false,
    )
}

/// `CM-13`: Nível 3 por aparelho só com escopo `admin` (Web/PWA não tem escopo de aparelho).
fn conferir_aparelho_admin(cred: &Credencial) -> Result<(), ErroApi> {
    match cred.escopo_aparelho.as_deref() {
        None | Some("admin") => Ok(()),
        Some(_) => Err(ErroApi::proibido(
            "Operação Nível 3 exige aparelho com escopo admin.",
        )),
    }
}

/// `C3-12.1`: administrador, `escopo_acesso = completo` e conta ativa em `auth_contas`.
async fn conferir_conta_admin_nivel3(nucleo: &NucleoDominio, pessoa: &str) -> Result<(), ErroApi> {
    let conta = nucleo.c3.obter_conta(pessoa).await.map_err(erro_c3)?;
    match conta {
        Some(c)
            if c.papel == PapelContaS4::Administrador
                && c.escopo_acesso == EscopoAcesso::Completo
                && c.estado == EstadoConta::Ativa =>
        {
            Ok(())
        }
        _ => Err(ErroApi::proibido(
            "Nível 3 exige conta de administrador ativa com acesso completo.",
        )),
    }
}

// ------------------------------------------------------------ cascatas

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NivelCascata {
    /// Encerrar sessões, link de redefinição, troca de papel.
    Leve,
    /// Suspensão de conta.
    Suspensao,
}

async fn sessoes_web_ativas(nucleo: &NucleoDominio, pessoa: &str) -> Vec<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT sessao_hash FROM sessoes_web WHERE pessoa = ?1 AND revogada_em IS NULL",
    )
    .bind(pessoa)
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    .unwrap_or_default()
}

async fn areas_da_pessoa(nucleo: &NucleoDominio, pessoa: &str) -> Vec<String> {
    sqlx::query_scalar::<_, String>("SELECT area_id FROM areas_membros WHERE pessoa = ?1")
        .bind(pessoa)
        .fetch_all(nucleo.c3.pool_nucleo())
        .await
        .unwrap_or_default()
}

/// Cascata de revogação (`C3-21`, `≤ 2 s`). Roda depois da conta já ter mudado no C3; cada
/// falha vira pendência com o código estável do caderno (nunca texto da pessoa).
pub(crate) async fn cascata(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &str,
    alvo: &str,
    sessoes_antes: &[String],
    nivel: NivelCascata,
    agora: i64,
) -> Value {
    let mut pendencias: Vec<String> = Vec::new();
    let mut anotar = |etapa: &str, codigo: &str| {
        util::registrar(&format!("c3_pessoas: cascata {etapa} de {alvo}: {codigo}"));
        pendencias.push(format!("{etapa}:{codigo}"));
    };

    for s in sessoes_antes {
        srv.web.derrubar(s);
    }
    let areas = areas_da_pessoa(nucleo, alvo).await;
    for a in &areas {
        srv.derrubar_fluxos_area(alvo, a);
    }

    let apps = match nucleo
        .c4
        .revogar_sessoes_e_bilhetes(
            &EscopoRevogacaoSessoes::PorPessoa {
                pessoa: alvo.to_owned(),
            },
            ator,
            agora,
        )
        .await
    {
        Ok(r) => json!({ "sessoes": r.sessoes_revogadas, "bilhetes": r.bilhetes_revogados }),
        Err(e) => {
            anotar("c4", &e.codigo);
            Value::Null
        }
    };

    let terminais = match nucleo.c5.revogar_sessoes_terminal_pessoa(alvo, agora).await {
        Ok(v) => json!(v.len()),
        Err(e) => {
            anotar("c5", &e.codigo);
            Value::Null
        }
    };
    // K1/K2 (PLANO-Z): os PTY vivos da pessoa morrem agora, mesmo se o C5 falhou acima. O
    // terminal guarda o dono pela conta (`dono_pessoa`, minúsculas) e o C5 pela chave canônica
    // de membro (`ServicoAreas::chave_canonica_membro`); `encerrar_ptys_pessoa` casa os dois, e
    // a chave canônica vai também quando difere da conta (membro gravado pelo e-mail).
    let mut ptys = crate::terminal::encerrar_ptys_pessoa(srv, alvo);
    let canon = nucleo.areas_srv.chave_canonica_membro(alvo);
    if !canon.eq_ignore_ascii_case(alvo) {
        ptys += crate::terminal::encerrar_ptys_pessoa(srv, &canon);
    }

    let modo = match nivel {
        NivelCascata::Leve => ModoCascata::Leve,
        NivelCascata::Suspensao => ModoCascata::Suspensao,
    };
    // Motivo fixo: nada de texto escolhido pela pessoa no caminho da revogação.
    let navegador = match nucleo
        .c7
        .executar_cascata_encerramento_conta(alvo, "revogacao_conta_c3", modo, None, agora)
        .await
    {
        Ok(r) => json!({ "sessoes_cdp": r.sessoes_cdp_encerradas, "perfis": r.perfis_removidos }),
        Err(e) => {
            anotar("c7", &e.codigo);
            Value::Null
        }
    };

    let agenda = if nivel == NivelCascata::Suspensao {
        match nucleo.c6.suspender_conta_agenda(alvo, agora).await {
            Ok(r) => {
                json!({ "itens": r.itens_afetados, "execucoes_canceladas": r.execucoes_canceladas.len() })
            }
            Err(e) => {
                anotar("c6", &e.codigo);
                Value::Null
            }
        }
    } else {
        Value::Null
    };

    json!({
        "sessoes_web_derrubadas": sessoes_antes.len(),
        "areas_derrubadas": areas.len(),
        "apps": apps,
        "terminais": terminais,
        "ptys_encerrados": ptys,
        "navegador": navegador,
        "agenda": agenda,
        "pendencias": pendencias,
    })
}

// ------------------------------------------------------------ pessoas: leitura

/// `GET /api/v1/config/pessoas` (`C3-22`).
async fn listar_pessoas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    let linhas = sqlx::query(
        "SELECT c.pessoa, c.email, c.nome, c.papel, c.escopo_acesso, c.estado, c.totp_ativo, \
                c.usuario_so, \
                EXISTS (SELECT 1 FROM auth_passkeys p \
                         WHERE p.pessoa = c.pessoa AND p.revogada_em IS NULL) AS tem_passkey, \
                (SELECT COUNT(*) FROM areas_membros m WHERE m.pessoa = c.pessoa) AS areas_qtd, \
                (SELECT COUNT(*) FROM pessoas_apps_acesso a \
                  WHERE a.pessoa = c.pessoa AND a.papel_app != 'sem_acesso') AS apps_qtd, \
                (SELECT MAX(s.ultimo_uso_em) FROM sessoes_web s \
                  WHERE s.pessoa = c.pessoa) AS ultimo_acesso_em \
           FROM auth_contas c ORDER BY c.pessoa LIMIT 2000",
    )
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar pessoas: {e}")))?;
    let mut pessoas = Vec::with_capacity(linhas.len());
    for r in &linhas {
        pessoas.push(json!({
            "pessoa": r.try_get::<String, _>("pessoa").unwrap_or_default(),
            "email": r.try_get::<String, _>("email").unwrap_or_default(),
            "nome": r.try_get::<String, _>("nome").unwrap_or_default(),
            "papel": r.try_get::<String, _>("papel").unwrap_or_default(),
            "escopo_acesso": r.try_get::<String, _>("escopo_acesso").unwrap_or_default(),
            "estado": r.try_get::<String, _>("estado").unwrap_or_default(),
            "dois_passos_ativo": r.try_get::<i64, _>("totp_ativo").unwrap_or(0) != 0,
            "tem_passkey": r.try_get::<i64, _>("tem_passkey").unwrap_or(0) != 0,
            "usuario_so": r.try_get::<Option<String>, _>("usuario_so").unwrap_or(None),
            "areas_qtd": r.try_get::<i64, _>("areas_qtd").unwrap_or(0),
            "apps_qtd": r.try_get::<i64, _>("apps_qtd").unwrap_or(0),
            "ultimo_acesso_em": r.try_get::<Option<i64>, _>("ultimo_acesso_em").unwrap_or(None),
        }));
    }
    Ok(ok_json(json!({ "ok": true, "pessoas": pessoas })))
}

/// `GET /api/v1/config/pessoas/{pessoa}` (`C3-22`).
async fn ficha_pessoa(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(pessoa): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    let pessoa = conferir_pessoa_caminho(&pessoa)?;
    let conta = conta_ou_404(nucleo, &pessoa).await?;
    let pool = nucleo.c3.pool_nucleo();

    let areas: Vec<Value> = sqlx::query(
        "SELECT area_id, papel_area, adicionado_em FROM areas_membros \
          WHERE pessoa = ?1 ORDER BY area_id",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("ficha areas: {e}")))?
    .iter()
    .map(|r| {
        json!({
            "area_id": r.try_get::<String, _>("area_id").unwrap_or_default(),
            "papel_area": r.try_get::<String, _>("papel_area").unwrap_or_default(),
            "adicionado_em": r.try_get::<i64, _>("adicionado_em").unwrap_or(0),
        })
    })
    .collect();

    let apps: Vec<Value> = nucleo
        .c3
        .listar_apps_autorizados(&pessoa)
        .await
        .map_err(erro_c3)?
        .iter()
        .map(|a| {
            json!({
                "app_slug": a.app_slug,
                "papel_app": a.papel_app,
                "concedido_por": a.concedido_por,
                "atualizado_em": a.atualizado_em,
            })
        })
        .collect();

    let nos: Vec<Value> = sqlx::query(
        "SELECT no_id, usuario_so_fixado, sistema_op, pareado_em FROM nos_usuarios_so \
          WHERE dono_pessoa = ?1 AND revogado_em IS NULL ORDER BY no_id",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("ficha nos: {e}")))?
    .iter()
    .map(|r| {
        json!({
            "no_id": r.try_get::<String, _>("no_id").unwrap_or_default(),
            "usuario_so": r.try_get::<String, _>("usuario_so_fixado").unwrap_or_default(),
            "sistema_op": r.try_get::<String, _>("sistema_op").unwrap_or_default(),
            "pareado_em": r.try_get::<i64, _>("pareado_em").unwrap_or(0),
        })
    })
    .collect();

    let aparelhos: Vec<Value> = sqlx::query(
        "SELECT aparelho_id, nome, plataforma, escopo, ultimo_uso_em FROM sessoes_dispositivo \
          WHERE pessoa = ?1 AND revogado_em IS NULL ORDER BY criado_em DESC LIMIT 100",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("ficha aparelhos: {e}")))?
    .iter()
    .map(|r| {
        json!({
            "aparelho_id": r.try_get::<String, _>("aparelho_id").unwrap_or_default(),
            "nome": r.try_get::<String, _>("nome").unwrap_or_default(),
            "plataforma": r.try_get::<String, _>("plataforma").unwrap_or_default(),
            "escopo": r.try_get::<String, _>("escopo").unwrap_or_default(),
            "ultimo_uso_em": r.try_get::<Option<i64>, _>("ultimo_uso_em").unwrap_or(None),
        })
    })
    .collect();

    let acessos: Vec<Value> = sqlx::query(
        "SELECT pais, ua_familia, primeiro_visto_em, ultimo_visto_em FROM auth_origens_conhecidas \
          WHERE pessoa = ?1 ORDER BY ultimo_visto_em DESC LIMIT 10",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("ficha acessos: {e}")))?
    .iter()
    .map(|r| {
        json!({
            "pais": r.try_get::<Option<String>, _>("pais").unwrap_or(None),
            "ua_familia": r.try_get::<Option<String>, _>("ua_familia").unwrap_or(None),
            "primeiro_visto_em": r.try_get::<Option<i64>, _>("primeiro_visto_em").unwrap_or(None),
            "ultimo_visto_em": r.try_get::<Option<i64>, _>("ultimo_visto_em").unwrap_or(None),
        })
    })
    .collect();

    let sessoes_web = sessoes_web_ativas(nucleo, &pessoa).await.len();
    let tem_passkey: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_passkeys WHERE pessoa = ?1 AND revogada_em IS NULL",
    )
    .bind(&pessoa)
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    let mut ficha = conta_json(&conta);
    if let Some(o) = ficha.as_object_mut() {
        o.insert("tem_passkey".into(), json!(tem_passkey > 0));
        o.insert("areas".into(), json!(areas));
        o.insert("apps".into(), json!(apps));
        o.insert("nos".into(), json!(nos));
        o.insert("aparelhos".into(), json!(aparelhos));
        o.insert("sessoes_web_ativas".into(), json!(sessoes_web));
        o.insert("ultimos_acessos".into(), json!(acessos));
    }
    Ok(ok_json(json!({ "ok": true, "pessoa": ficha })))
}

/// `GET /api/v1/config/pessoas/{pessoa}/impacto-desativacao` (`PES-07`, `EP10-10`): só nomes, nunca valores.
async fn impacto_desativacao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(pessoa): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    let pessoa = conferir_pessoa_caminho(&pessoa)?;
    let conta = conta_ou_404(nucleo, &pessoa).await?;
    let pool = nucleo.c3.pool_nucleo();
    let falha = |oque: &str, e: sqlx::Error| ErroApi::interno(&format!("impacto {oque}: {e}"));

    let areas = areas_da_pessoa(nucleo, &pessoa).await;
    let apps: Vec<String> = nucleo
        .c3
        .listar_apps_autorizados(&pessoa)
        .await
        .map_err(erro_c3)?
        .into_iter()
        .map(|a| a.app_slug)
        .collect();
    let sessoes_web = sessoes_web_ativas(nucleo, &pessoa).await.len();
    let aparelhos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessoes_dispositivo WHERE pessoa = ?1 AND revogado_em IS NULL",
    )
    .bind(&pessoa)
    .fetch_one(pool)
    .await
    .map_err(|e| falha("aparelhos", e))?;
    let agenda_ligada: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_itens WHERE pessoa = ?1 AND ligada = 1")
            .bind(&pessoa)
            .fetch_one(pool)
            .await
            .map_err(|e| falha("agenda", e))?;
    let chaves: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT k.nome FROM chaves_cofre k \
           JOIN cofres_acessos a ON a.cofre_id = k.cofre_id \
          WHERE a.pessoa = ?1 AND k.escopo IN ('time', 'restrito') \
          ORDER BY k.nome LIMIT 500",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| falha("chaves", e))?;
    let contas_pessoais: Vec<Value> = sqlx::query(
        "SELECT conta_id, provedor FROM agentes_contas \
          WHERE escopo_conta = 'pessoal' AND dono_pessoa = ?1 ORDER BY conta_id",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| falha("contas pessoais", e))?
    .iter()
    .map(|r| {
        json!({
            "conta_id": r.try_get::<String, _>("conta_id").unwrap_or_default(),
            "provedor": r.try_get::<String, _>("provedor").unwrap_or_default(),
        })
    })
    .collect();
    let contas_time: Vec<Value> = sqlx::query(
        "SELECT DISTINCT p.conta_id, p.no_id, p.estado_local FROM agentes_contas_perfis p \
           JOIN agentes_contas c ON c.conta_id = p.conta_id \
           JOIN nos_usuarios_so n ON n.no_id = p.no_id \
          WHERE c.escopo_conta = 'time' AND n.dono_pessoa = ?1 ORDER BY p.conta_id, p.no_id",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| falha("contas do time", e))?
    .iter()
    .map(|r| {
        json!({
            "conta_id": r.try_get::<String, _>("conta_id").unwrap_or_default(),
            "no_id": r.try_get::<String, _>("no_id").unwrap_or_default(),
            "estado_local": r.try_get::<String, _>("estado_local").unwrap_or_default(),
        })
    })
    .collect();

    Ok(ok_json(json!({
        "ok": true,
        "pessoa": conta.pessoa,
        "estado": rotulo(&conta.estado),
        "impacto": {
            "areas": areas,
            "apps": apps,
            "sessoes_web_ativas": sessoes_web,
            "aparelhos_ativos": aparelhos,
            "agenda_itens_ligados": agenda_ligada,
            "chaves_para_rotacionar": chaves,
            "contas_agente_pessoais": contas_pessoais,
            "contas_agente_time_em_nos_da_pessoa": contas_time,
        }
    })))
}

// ------------------------------------------------------------ pessoas: mutações

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEditarPessoa {
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    papel: Option<PapelContaS4>,
    #[serde(default)]
    escopo_acesso: Option<EscopoAcesso>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    areas: Option<Value>,
    #[serde(default)]
    apps: Option<Vec<AppConviteEntrada>>,
}

const PAPEIS_APP: &[&str] = &["administrador", "operador", "leitura", "sem_acesso"];

fn conferir_apps(apps: &[AppConviteEntrada]) -> Result<(), ErroApi> {
    if apps.len() > 200 {
        return Err(invalido("No máximo 200 apps por pedido."));
    }
    let mut vistos = HashSet::new();
    for a in apps {
        let slug = a.app_slug.trim();
        if slug.is_empty()
            || slug.len() > 32
            || !slug
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        {
            return Err(invalido("app_slug inválido."));
        }
        if !PAPEIS_APP.contains(&a.papel_app.trim()) {
            return Err(invalido("papel_app inválido."));
        }
        if !vistos.insert(slug.to_owned()) {
            return Err(invalido("app_slug repetido."));
        }
    }
    Ok(())
}

fn conferir_nome(nome: &str) -> Result<String, ErroApi> {
    let n = nome.trim();
    if !(1..=120).contains(&n.chars().count()) || n.chars().any(char::is_control) {
        return Err(invalido(
            "Nome deve ter de 1 a 120 caracteres, sem controle.",
        ));
    }
    Ok(n.to_owned())
}

/// `PATCH /api/v1/config/pessoas/{pessoa}` (`C3-19.3`), Nível 3 `pessoas.editar`.
async fn editar_pessoa(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(pessoa): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let pessoa = conferir_pessoa_caminho(&pessoa)?;
    let rota = format!("/api/v1/config/pessoas/{pessoa}");
    let m = match preparar_mutacao(&srv, &ident, &cab, "PATCH", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let pedido: CorpoEditarPessoa = tipado(&m.corpo)?;
    if pedido.nome.is_none()
        && pedido.papel.is_none()
        && pedido.escopo_acesso.is_none()
        && pedido.email.is_none()
        && pedido.areas.is_none()
        && pedido.apps.is_none()
    {
        return Err(invalido("Nada a alterar."));
    }
    let nome = pedido.nome.as_deref().map(conferir_nome).transpose()?;
    if let Some(apps) = &pedido.apps {
        conferir_apps(apps)?;
    }
    let nucleo = m.nucleo;
    if pedido.areas.is_some() {
        return Err(nao_ligado_parcial(
            "Vínculo de áreas pela ficha ainda não ligado; use PUT /api/v1/areas/{id}/membros.",
        ));
    }
    let c3 = &nucleo.c3;
    // BF-05: validar existência, imutabilidade de e-mail, auto-alteração, último admin e
    // combinação papel/escopo ANTES de exigir/consumir a prova Nível 3 e antes de gravar.
    let conta = c3
        .prevalidar_edicao_ficha_pessoa(
            &m.ator.pessoa,
            &pessoa,
            pedido.email.as_deref(),
            pedido.papel,
        )
        .await
        .map_err(erro_c3)?;
    if pedido
        .escopo_acesso
        .is_some_and(|e| e != conta.escopo_acesso)
    {
        return Err(nao_ligado_parcial(
            "Troca de escopo_acesso exige o ajudante (C3-18.3), ainda não ligado.",
        ));
    }

    // Z6 (N4): prova de Nível 3 central, uso único.
    m.nivel3(&cred, ACAO_EDITAR, &alvo_com(&m.corpo, "pessoa", &pessoa))
        .await?;

    let agora = util::agora_unix();
    let sessoes_antes = if pedido.papel.is_some_and(|p| p != conta.papel) {
        sessoes_web_ativas(nucleo, &pessoa).await
    } else {
        Vec::new()
    };
    let apps_pares: Option<Vec<(String, String)>> = pedido.apps.as_ref().map(|apps| {
        apps.iter()
            .map(|a| (a.app_slug.clone(), a.papel_app.clone()))
            .collect()
    });
    let (conta, papel_alterado, apps_revogados) = c3
        .editar_ficha_pessoa(
            &m.ator.pessoa,
            &pessoa,
            pedido.email.as_deref(),
            nome.as_deref(),
            pedido.papel,
            apps_pares.as_deref(),
            agora,
        )
        .await
        .map_err(erro_c3)?;

    let cascata_papel = if papel_alterado {
        cascata(
            &srv,
            nucleo,
            &m.ator.pessoa,
            &pessoa,
            &sessoes_antes,
            NivelCascata::Leve,
            agora,
        )
        .await
    } else {
        Value::Null
    };
    for slug in apps_revogados {
        if let Err(e) = nucleo
            .c4
            .revogar_sessoes_e_bilhetes(
                &EscopoRevogacaoSessoes::PorAppEPessoa {
                    app_slug: slug.clone(),
                    pessoa: pessoa.clone(),
                },
                &m.ator.pessoa,
                agora,
            )
            .await
        {
            util::registrar(&format!(
                "c3_pessoas: revogar app {slug} de {pessoa}: {}",
                e.codigo
            ));
        }
    }

    let resp = json!({ "ok": true, "pessoa": conta_json(&conta), "cascata": cascata_papel });
    m.concluir(&resp);
    Ok(ok_json(resp))
}

/// `POST /api/v1/config/pessoas/{pessoa}/suspender` (`C3-19.3`, `EP10-10`), Nível 3 `pessoas.suspender`.
async fn suspender(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(pessoa): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let pessoa = conferir_pessoa_caminho(&pessoa)?;
    let rota = format!("/api/v1/config/pessoas/{pessoa}/suspender");
    let m = match preparar_mutacao(&srv, &ident, &cab, "POST", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    if !m.corpo.is_empty() {
        return Err(invalido("Esta rota só aceita desafio_id no corpo."));
    }
    let nucleo = m.nucleo;
    let conta = conta_ou_404(nucleo, &pessoa).await?;
    if conta.estado == EstadoConta::Suspensa {
        return Err(ErroApi::novo(
            409,
            "conta.ja_suspensa",
            "A conta já está suspensa.",
            false,
        ));
    }
    // Z6 (N4): prova de Nível 3 central, uso único.
    m.nivel3(
        &cred,
        ACAO_SUSPENDER,
        &alvo_com(&m.corpo, "pessoa", &pessoa),
    )
    .await?;
    let agora = util::agora_unix();
    let sessoes = sessoes_web_ativas(nucleo, &pessoa).await;
    let nova = nucleo
        .c3
        .alterar_papel_ou_estado_conta(
            &m.ator.pessoa,
            &pessoa,
            conta.papel,
            EstadoConta::Suspensa,
            agora,
        )
        .await
        .map_err(erro_c3)?;
    let cascata = cascata(
        &srv,
        nucleo,
        &m.ator.pessoa,
        &pessoa,
        &sessoes,
        NivelCascata::Suspensao,
        agora,
    )
    .await;
    let resp = json!({ "ok": true, "pessoa": conta_json(&nova), "cascata": cascata });
    m.concluir(&resp);
    Ok(ok_json(resp))
}

/// `POST /api/v1/config/pessoas/{pessoa}/reativar` (`C3-19.3`), Nível 3 `pessoas.reativar`.
async fn reativar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(pessoa): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let pessoa = conferir_pessoa_caminho(&pessoa)?;
    let rota = format!("/api/v1/config/pessoas/{pessoa}/reativar");
    let m = match preparar_mutacao(&srv, &ident, &cab, "POST", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    if !m.corpo.is_empty() {
        return Err(invalido("Esta rota só aceita desafio_id no corpo."));
    }
    let nucleo = m.nucleo;
    let conta = conta_ou_404(nucleo, &pessoa).await?;
    if conta.estado != EstadoConta::Suspensa {
        return Err(ErroApi::novo(
            409,
            "conta.nao_suspensa",
            "Só conta suspensa pode ser reativada.",
            false,
        ));
    }
    // Z6 (N4): prova de Nível 3 central, uso único.
    m.nivel3(&cred, ACAO_REATIVAR, &alvo_com(&m.corpo, "pessoa", &pessoa))
        .await?;
    let agora = util::agora_unix();
    let nova = nucleo
        .c3
        .alterar_papel_ou_estado_conta(
            &m.ator.pessoa,
            &pessoa,
            conta.papel,
            EstadoConta::Ativa,
            agora,
        )
        .await
        .map_err(erro_c3)?;
    let mut pendencias: Vec<String> = Vec::new();
    let agenda = if nova.escopo_acesso == EscopoAcesso::Completo {
        match nucleo.c6.reativar_conta_agenda(&pessoa, agora, agora).await {
            Ok(n) => json!(n),
            Err(e) => {
                util::registrar(&format!(
                    "c3_pessoas: reativar agenda de {pessoa}: {}",
                    e.codigo
                ));
                pendencias.push(format!("c6:{}", e.codigo));
                Value::Null
            }
        }
    } else {
        Value::Null
    };
    let resp = json!({
        "ok": true,
        "pessoa": conta_json(&nova),
        "agenda_itens_reativados": agenda,
        "pendencias": pendencias,
    });
    m.concluir(&resp);
    Ok(ok_json(resp))
}

/// `POST /api/v1/config/pessoas/{pessoa}/encerrar-sessoes` (`C3-22`), Nível 3 `pessoas.encerrar_sessoes`.
async fn encerrar_sessoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(pessoa): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let pessoa = conferir_pessoa_caminho(&pessoa)?;
    let rota = format!("/api/v1/config/pessoas/{pessoa}/encerrar-sessoes");
    let m = match preparar_mutacao(&srv, &ident, &cab, "POST", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    if !m.corpo.is_empty() {
        return Err(invalido("Esta rota só aceita desafio_id no corpo."));
    }
    let nucleo = m.nucleo;
    conta_ou_404(nucleo, &pessoa).await?;
    // Z6 (N4): prova de Nível 3 central, uso único.
    m.nivel3(&cred, ACAO_ENCERRAR, &alvo_com(&m.corpo, "pessoa", &pessoa))
        .await?;
    let agora = util::agora_unix();
    let sessoes = sessoes_web_ativas(nucleo, &pessoa).await;
    let r = nucleo
        .c3
        .revogar_tudo_da_pessoa_com_nova_versao(&pessoa, None, agora)
        .await
        .map_err(erro_c3)?;
    let cascata = cascata(
        &srv,
        nucleo,
        &m.ator.pessoa,
        &pessoa,
        &sessoes,
        NivelCascata::Leve,
        agora,
    )
    .await;
    let resp = json!({
        "ok": true,
        "versao_seguranca": r.nova_versao_seguranca,
        "sessoes_web_revogadas": r.sessoes_web_revogadas,
        "aparelhos_lembrados_revogados": r.aparelhos_confiaveis_revogados,
        "aparelhos_revogados": r.dispositivos_revogados,
        "cascata": cascata,
    });
    m.concluir(&resp);
    Ok(ok_json(resp))
}

/// `POST /api/v1/config/pessoas/{pessoa}/link-redefinicao` (`C3-19.3`), Nível 3 `pessoas.link_redefinicao`.
///
/// O token vai só nesta resposta (fragmento `#token=`, `no-store`); a gravação para repetição
/// (`idempotencia_http`) guarda a resposta sem o link.
async fn link_redefinicao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(pessoa): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let pessoa = conferir_pessoa_caminho(&pessoa)?;
    let rota = format!("/api/v1/config/pessoas/{pessoa}/link-redefinicao");
    let m = match preparar_mutacao(&srv, &ident, &cab, "POST", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    if !m.corpo.is_empty() {
        return Err(invalido("Esta rota só aceita desafio_id no corpo."));
    }
    let nucleo = m.nucleo;
    let conta = conta_ou_404(nucleo, &pessoa).await?;
    if conta.estado != EstadoConta::Ativa {
        return Err(ErroApi::novo(
            409,
            "conta.nao_ativa",
            "Link de redefinição só para conta ativa.",
            false,
        ));
    }
    // Z6 (N4): prova de Nível 3 central, uso único.
    m.nivel3(&cred, ACAO_LINK, &alvo_com(&m.corpo, "pessoa", &pessoa))
        .await?;
    let agora = util::agora_unix();
    let token = segredo_opaco()?;
    let id = util::novo_id("rec").map_err(|e| ErroApi::interno(&e))?;
    let expira_em = agora.saturating_add(VALIDADE_LINK_S);
    let registro = TokenRecuperacaoSenha {
        id,
        pessoa: pessoa.clone(),
        token_hash: util::sha256_hex(token.as_bytes()),
        origem: "link_admin".to_owned(),
        ip_solicitante: String::new(),
        criado_em: agora,
        expira_em,
        consumido_em: None,
        revogado_em: None,
    };
    nucleo
        .c3
        .criar_token_recuperacao_senha(&registro, Some(&m.ator.pessoa), true, agora)
        .await
        .map_err(erro_c3)?;
    let sessoes = sessoes_web_ativas(nucleo, &pessoa).await;
    nucleo
        .c3
        .revogar_tudo_da_pessoa_com_nova_versao(&pessoa, None, agora)
        .await
        .map_err(erro_c3)?;
    let cascata = cascata(
        &srv,
        nucleo,
        &m.ator.pessoa,
        &pessoa,
        &sessoes,
        NivelCascata::Leve,
        agora,
    )
    .await;
    let mut resp = json!({ "ok": true, "expira_em": expira_em, "cascata": cascata });
    m.concluir(&json!({ "ok": true, "expira_em": expira_em, "link_omitido": true }));
    if let Some(o) = resp.as_object_mut() {
        o.insert(
            "link".into(),
            json!(format!("/redefinir-senha#token={token}")),
        );
    }
    Ok(ok_json_sem_cache(resp))
}

// ------------------------------------------------------------ convites

/// `GET /api/v1/config/convites` (`C3-19.1`): pendentes e válidos, sem hash de token.
async fn listar_convites(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    let agora = util::agora_unix();
    let linhas = sqlx::query(
        "SELECT id, tipo, email, nome_sugerido, papel, escopo_acesso, criado_por, criado_em, expira_em \
           FROM auth_convites \
          WHERE aceito_em IS NULL AND cancelado_em IS NULL AND expira_em > ?1 \
          ORDER BY criado_em DESC LIMIT 500",
    )
    .bind(agora)
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar convites: {e}")))?;
    let convites: Vec<Value> = linhas
        .iter()
        .map(|r| {
            json!({
                "id": r.try_get::<String, _>("id").unwrap_or_default(),
                "tipo": r.try_get::<String, _>("tipo").unwrap_or_default(),
                "email": r.try_get::<String, _>("email").unwrap_or_default(),
                "nome_sugerido": r.try_get::<String, _>("nome_sugerido").unwrap_or_default(),
                "papel": r.try_get::<String, _>("papel").unwrap_or_default(),
                "escopo_acesso": r.try_get::<String, _>("escopo_acesso").unwrap_or_default(),
                "criado_por": r.try_get::<String, _>("criado_por").unwrap_or_default(),
                "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
                "expira_em": r.try_get::<i64, _>("expira_em").unwrap_or(0),
            })
        })
        .collect();
    Ok(ok_json(json!({ "ok": true, "convites": convites })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarConvite {
    email: String,
    nome_sugerido: String,
    papel: PapelContaS4,
    escopo_acesso: EscopoAcesso,
    #[serde(default)]
    usuario_so_sugerido: Option<String>,
    #[serde(default)]
    areas: Vec<AreaConviteEntrada>,
    #[serde(default)]
    apps: Vec<AppConviteEntrada>,
    #[serde(default)]
    validade_horas: Option<u32>,
}

/// `POST /api/v1/config/convites` (`C3-19.1`), Nível 3 `convites.criar`.
async fn criar_convite(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let rota = "/api/v1/config/convites".to_owned();
    let m = match preparar_mutacao(&srv, &ident, &cab, "POST", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let pedido: CorpoCriarConvite = tipado(&m.corpo)?;
    if pedido.areas.len() > 64 {
        return Err(invalido("No máximo 64 áreas por convite."));
    }
    conferir_apps(&pedido.apps)?;
    if pedido
        .validade_horas
        .is_some_and(|h| !(24..=168).contains(&h))
    {
        return Err(invalido("validade_horas deve ficar entre 24 e 168."));
    }
    // Z6 (N4): prova de Nível 3 central, uso único.
    let usado = m
        .nivel3(&cred, ACAO_CONVITE_CRIAR, &Value::Object(m.corpo.clone()))
        .await?;
    let token = segredo_opaco()?;
    let id = util::novo_id("convite").map_err(|e| ErroApi::interno(&e))?;
    let persistir = NovoConvitePersistir {
        id,
        tipo: TipoConvite::ConvitePessoa,
        entrada: EntradaCriarConvite {
            email: pedido.email,
            nome_sugerido: pedido.nome_sugerido,
            papel: pedido.papel,
            escopo_acesso: pedido.escopo_acesso,
            usuario_so_sugerido: pedido.usuario_so_sugerido,
            areas: pedido.areas,
            apps: pedido.apps,
            validade_horas: pedido.validade_horas,
            desafio_n3_hash: usado.acao_hash,
        },
        token_opaco: SegredoTexto::novo(token.clone()),
        desafio_n3_id: Some(usado.desafio_id),
        criado_por: m.ator.pessoa.clone(),
        agora_s: util::agora_unix(),
    };
    let convite = m
        .nucleo
        .c3
        .criar_convite(&persistir)
        .await
        .map_err(erro_c3)?;
    let convite_v = convite_json(&convite);
    m.concluir(&json!({ "ok": true, "convite": convite_v, "link_omitido": true }));
    Ok(ok_json_sem_cache(json!({
        "ok": true,
        "convite": convite_v,
        "link": format!("/convite#token={token}"),
    })))
}

/// `DELETE /api/v1/config/convites/{id}` (`C3-19.1`), Nível 3 `convites.cancelar`.
async fn cancelar_convite(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let id = id.trim().to_owned();
    if !id_convite_valido(&id) {
        return Err(invalido("Identificador de convite inválido."));
    }
    let rota = format!("/api/v1/config/convites/{id}");
    let m = match preparar_mutacao(&srv, &ident, &cab, "DELETE", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    if !m.corpo.is_empty() {
        return Err(invalido("Esta rota só aceita desafio_id no corpo."));
    }
    // Z6 (N4): prova de Nível 3 central, uso único.
    m.nivel3(
        &cred,
        ACAO_CONVITE_CANCELAR,
        &alvo_com(&m.corpo, "convite_id", &id),
    )
    .await?;
    let cancelado = m
        .nucleo
        .c3
        .cancelar_convite(&id, util::agora_unix())
        .await
        .map_err(erro_c3)?;
    if !cancelado {
        return Err(ErroApi::nao_encontrado("Convite pendente não encontrado."));
    }
    let resp = json!({ "ok": true, "id": id });
    m.concluir(&resp);
    Ok(ok_json(resp))
}

// ------------------------------------------------------------ convites: pré-login

/// Janela de 15 min por chave de IP (`seguranca::chave_ip`: `/32` ou o `/64` do IPv6).
static JANELA_CONVITES: OnceLock<Mutex<HashMap<String, VecDeque<i64>>>> = OnceLock::new();
/// Teto rígido de chaves do mapa de convites (cardinalidade limitada).
const TETO_CHAVES_CONVITES: usize = 65_536;

/// `C3-19.2`: no máximo `limite_convites_por_ip_15min` pedidos por IP em 15 min (`429` com
/// `Retry-After`, `seguranca::muitos_em`).
///
/// Z6 (F1/F2): o IP é o que o filtro resolveu (`IpCliente`), nunca lido aqui; a chave é
/// `seguranca::chave_ip` (IPv6 agrupado por `/64`). A janela fica de 15 min, como o caderno manda:
/// `Taxa::contar_anonimo` só tem janela de 1 min, e trocar por ela afrouxaria o teto 15×. O mapa
/// tem teto rígido; cheio, sai primeiro balde vencido, depois o balde abaixo do teto tocado há
/// mais tempo (balde no teto nunca sai); sem vaga, `429`.
fn conferir_limite_convite(srv: &Srv, ip: IpAddr) -> Result<(), ErroApi> {
    let teto = srv.cfg.cadernos.c3_pessoas.limite_convites_por_ip_15min as usize;
    let agora = util::agora_unix();
    let corte = agora - JANELA_CONVITES_S;
    let chave = crate::seguranca::chave_ip(ip);
    let mapa = JANELA_CONVITES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut m = travar(mapa);
    if !m.contains_key(&chave) && m.len() >= TETO_CHAVES_CONVITES {
        m.retain(|_, fila| fila.back().is_some_and(|t| *t > corte));
        if m.len() >= TETO_CHAVES_CONVITES {
            let vitima = m
                .iter()
                .filter(|(_, f)| f.len() < teto)
                .min_by_key(|(_, f)| f.back().copied().unwrap_or(i64::MIN))
                .map(|(k, _)| k.clone());
            match vitima {
                Some(k) => {
                    m.remove(&k);
                }
                None => {
                    return Err(crate::seguranca::muitos_em(
                        "Tentativas de convite demais; espere antes de tentar de novo.",
                        60,
                    ));
                }
            }
        }
    }
    let fila = m.entry(chave).or_default();
    while fila.front().is_some_and(|t| *t <= corte) {
        fila.pop_front();
    }
    if fila.len() >= teto {
        let espera = fila
            .front()
            .map_or(JANELA_CONVITES_S, |t| t + JANELA_CONVITES_S - agora)
            .max(1);
        return Err(ErroApi::novo(
            429,
            "acesso.limite_excedido",
            "Tentativas de convite demais deste endereço; espere antes de tentar de novo.",
            true,
        )
        .com_detalhes(json!({ "retry_after_s": espera })));
    }
    fila.push_back(agora);
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoValidarConvite {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAceitarConvite {
    token: String,
    senha: String,
    #[serde(default)]
    pessoa: Option<String>,
}

fn conferir_token_convite(t: &str) -> Result<&str, ErroApi> {
    let t = t.trim();
    if !(32..=256).contains(&t.len()) || !t.bytes().all(|c| c.is_ascii_graphic()) {
        return Err(invalido("Token de convite inválido."));
    }
    Ok(t)
}

/// `POST /api/v1/convites/validar` (`C3-19.2`, pré-login; o filtro já exigiu `Origin`).
async fn validar_convite(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    conferir_limite_convite(&srv, ip)?;
    let nucleo = srv.nucleo().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })?;
    let pedido: CorpoValidarConvite = json_corpo(&corpo)?;
    let token = conferir_token_convite(&pedido.token)?;
    let c = nucleo
        .c3
        .validar_convite_por_token(token, util::agora_unix())
        .await
        .map_err(erro_c3)?;
    Ok(ok_json(json!({
        "ok": true,
        "convite": {
            "email": c.email,
            "nome_sugerido": c.nome_sugerido,
            "papel": rotulo(&c.papel),
            "escopo_acesso": rotulo(&c.escopo_acesso),
            "expira_em": c.expira_em,
        }
    })))
}

/// Identificador de pessoa sugerido a partir do e-mail do convite.
fn pessoa_do_email(email: &str) -> String {
    let local = email.split('@').next().unwrap_or_default();
    let p: String = local
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if p.is_empty() { "pessoa".to_owned() } else { p }
}

/// `POST /api/v1/convites/aceitar` (`C3-19.2`, pré-login): cria ou ativa a conta, uma vez só.
async fn aceitar_convite(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    conferir_limite_convite(&srv, ip)?;
    let nucleo = srv.nucleo().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })?;
    let pedido: CorpoAceitarConvite = json_corpo(&corpo)?;
    let token = conferir_token_convite(&pedido.token)?.to_owned();
    let tam = pedido.senha.chars().count();
    if !(12..=128).contains(&tam) {
        return Err(invalido("A senha deve ter de 12 a 128 caracteres."));
    }
    let pool = nucleo.c3.pool_nucleo();
    // 409 na segunda vez (antes do 410 genérico de `validar_convite_por_token`).
    let aceito: Option<Option<i64>> =
        sqlx::query_scalar("SELECT aceito_em FROM auth_convites WHERE token_hash = ?1")
            .bind(util::sha256_hex(token.as_bytes()))
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&format!("ler convite: {e}")))?;
    if matches!(aceito, Some(Some(_))) {
        return Err(ErroApi::novo(
            409,
            "convite.ja_aceito",
            "Este convite já foi aceito.",
            false,
        ));
    }
    let agora = util::agora_unix();
    let convite = nucleo
        .c3
        .validar_convite_por_token(&token, agora)
        .await
        .map_err(erro_c3)?;
    let pessoa = match pedido.pessoa.as_deref().map(str::trim) {
        Some(p) if util::pessoa_valida(p) => p.to_ascii_lowercase(),
        Some(_) => return Err(invalido("Identificador de pessoa inválido.")),
        None => pessoa_do_email(&convite.email),
    };
    if let Some(outra) = nucleo.c3.obter_conta(&pessoa).await.map_err(erro_c3)?
        && !outra.email.eq_ignore_ascii_case(&convite.email)
    {
        return Err(ErroApi::novo(
            409,
            "conta.pessoa_em_uso",
            "Esse identificador de pessoa já está em uso; escolha outro.",
            false,
        ));
    }
    let senha = pedido.senha;
    let hash = tokio::task::spawn_blocking(move || sessao_web::derivar(&senha))
        .await
        .map_err(|e| ErroApi::interno(&format!("derivar senha: {e}")))?
        .map_err(|e| ErroApi::interno(&format!("derivar senha: {e}")))?;
    let r = nucleo
        .c3
        .consumir_convite_e_ativar_conta(&token, &pessoa, &hash, util::agora_unix())
        .await
        .map_err(erro_c3)?;
    let requer_2fa = nucleo
        .c3
        .obter_estado_instalacao()
        .await
        .map(|e| conta_exige_2fa(r.conta.papel, &e.politica_2fa))
        .unwrap_or_else(|_| conta_exige_2fa(r.conta.papel, &PoliticaDoisPassos::default()));
    Ok(ok_json(json!({
        "ok": true,
        "pessoa": r.conta.pessoa,
        "papel": rotulo(&r.conta.papel),
        "escopo_acesso": rotulo(&r.conta.escopo_acesso),
        "requer_configurar_dois_passos": requer_2fa,
    })))
}

// ------------------------------------------------------------ política e e-mail de envio

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPolitica {
    exigir_2fa_admin: bool,
    exigir_2fa_equipe: bool,
    permitir_lembrar_aparelho_admin: bool,
    #[serde(default)]
    politica_so_modo: Option<String>,
}

/// `PUT /api/v1/config/seguranca/politica` (`C3-09.5`), Nível 3 `seguranca.politica`.
async fn atualizar_politica(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let rota = "/api/v1/config/seguranca/politica".to_owned();
    let m = match preparar_mutacao(&srv, &ident, &cab, "PUT", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let pedido: CorpoPolitica = tipado(&m.corpo)?;
    if pedido.politica_so_modo.is_some() {
        return Err(nao_ligado_parcial(
            "politica_so_modo ainda não tem operação no Caderno 3.",
        ));
    }
    let politica = PoliticaDoisPassos {
        exigir_2fa_admin: pedido.exigir_2fa_admin,
        exigir_2fa_equipe: pedido.exigir_2fa_equipe,
        permitir_lembrar_aparelho_admin: pedido.permitir_lembrar_aparelho_admin,
    };
    // Z6 (N4): prova de Nível 3 central, uso único.
    m.nivel3(&cred, ACAO_POLITICA, &Value::Object(m.corpo.clone()))
        .await?;
    let nucleo = m.nucleo;
    let agora = util::agora_unix();
    let derrubadas = nucleo
        .c3
        .atualizar_politica_2fa(&m.ator.pessoa, &politica, agora)
        .await
        .map_err(erro_c3)?;
    // As sessões já foram revogadas no C3; aqui só caem os fluxos abertos delas.
    for p in &derrubadas {
        let sessoes: Vec<String> = sqlx::query_scalar(
            "SELECT sessao_hash FROM sessoes_web WHERE pessoa = ?1 AND revogada_em >= ?2",
        )
        .bind(p)
        .bind(agora)
        .fetch_all(nucleo.c3.pool_nucleo())
        .await
        .unwrap_or_default();
        for s in &sessoes {
            srv.web.derrubar(s);
        }
        for a in areas_da_pessoa(nucleo, p).await {
            srv.derrubar_fluxos_area(p, &a);
        }
    }
    let resp = json!({
        "ok": true,
        "politica": politica,
        "pessoas_com_sessoes_derrubadas": derrubadas.len(),
    });
    m.concluir(&resp);
    Ok(ok_json(resp))
}

/// `GET /api/v1/config/email-envio` (`C3-14.1`): nunca devolve segredo.
#[derive(Deserialize)]
struct ConsultaDesafio {
    #[serde(default)]
    desafio_id: Option<String>,
}

async fn obter_email_envio(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<ConsultaDesafio>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    // Z6 (N4): o caderno (C3:168, CM-27) pede Nível 3 também no GET. Sem corpo: o `desafio_id`
    // vem no parâmetro `?desafio_id=` (o `alvo` é `{}`).
    exigir_nivel3(
        &srv,
        nucleo,
        &ator,
        &cred,
        ACAO_EMAIL_LER,
        &json!({}),
        q.desafio_id.as_deref(),
    )
    .await?;
    let cfg = nucleo
        .c3
        .obter_config_email_envio_publica()
        .await
        .map_err(erro_c3)?;
    Ok(ok_json(json!({ "ok": true, "email_envio": cfg })))
}

/// `DELETE /api/v1/config/email-envio` (`C3-14.1`), Nível 3 `email_envio.remover`.
async fn remover_email_envio(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let rota = "/api/v1/config/email-envio".to_owned();
    let m = match preparar_mutacao(&srv, &ident, &cab, "DELETE", rota, &corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    if !m.corpo.is_empty() {
        return Err(invalido("Esta rota só aceita desafio_id no corpo."));
    }
    // Z6 (N4): prova de Nível 3 central, uso único.
    m.nivel3(&cred, ACAO_EMAIL_REMOVER, &Value::Object(m.corpo.clone()))
        .await?;
    m.nucleo
        .c3
        .remover_config_email_envio(util::agora_unix())
        .await
        .map_err(erro_c3)?;
    let resp = json!({ "ok": true });
    m.concluir(&resp);
    Ok(ok_json(resp))
}

// ------------------------------------------------------------ desafios Nível 3 e titular

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarDesafio {
    acao_codigo: String,
    #[serde(default)]
    alvo: Option<Value>,
}

const fn rotulo_tipo(tipo: TipoDesafioConfirmacao) -> &'static str {
    match tipo {
        TipoDesafioConfirmacao::AdminNivel3 => "admin_nivel3",
        TipoDesafioConfirmacao::TitularReauth => "titular_reauth",
    }
}

async fn criar_desafio(
    nucleo: &NucleoDominio,
    ator: &Ator,
    tipo: TipoDesafioConfirmacao,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let pedido: CorpoCriarDesafio = json_corpo(corpo)?;
    let acao = pedido.acao_codigo.trim();
    if !acao_codigo_valido(acao) {
        return Err(invalido("acao_codigo inválido."));
    }
    let mut alvo = match pedido.alvo {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(v @ Value::Object(_)) => v,
        Some(_) => return Err(invalido("alvo deve ser um objeto JSON.")),
    };
    if acao == "backup.configurar"
        && let Some(m) = alvo.as_object_mut()
    {
        if let Some(ep) = m.get("endpoint_url").and_then(Value::as_str) {
            let canon =
                nucleo_equipe::c3::backup_r2::validar_endpoint_r2_ssrf(ep).map_err(erro_c3)?;
            m.insert("endpoint_url".to_owned(), Value::String(canon));
        }
        for chave in ["bucket", "prefixo", "horario_cron"] {
            if let Some(Value::String(s)) = m.get_mut(chave) {
                *s = s.trim().to_owned();
            }
        }
    }
    let resumo = resumo_canonico(acao, &alvo);
    if resumo.len() > RESUMO_MAX {
        return Err(invalido("alvo grande demais."));
    }
    let pessoa = ator.pessoa.trim().to_ascii_lowercase();
    // Z6 (R12): "contar abertos + criar" sob uma trava por pessoa: pedidos simultâneos da mesma
    // pessoa não passam juntos do teto. A trava só vale neste processo (um `servico` por banco).
    let trava = trava_desafios(&pessoa)?;
    let _guarda = trava.lock().await;
    let agora = util::agora_unix();
    if let Some(espera) = teto_desafios_abertos(nucleo, &pessoa, agora).await? {
        let mut resp = ErroApi::novo(
            429,
            "acesso.limite_excedido",
            "Desafios abertos demais; espere algum vencer antes de pedir outro.",
            true,
        )
        .com_detalhes(json!({ "retry_after_s": espera }))
        .into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(espera));
        return Ok(resp);
    }
    let id = segredo_opaco()?;
    let d = nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo,
            pessoa_titular: &pessoa,
            acao_codigo: acao,
            resumo_canonico_json: &resumo,
            ttl_s: TTL_DESAFIO_S,
            agora_s: agora,
        })
        .await
        .map_err(erro_c3)?;
    Ok(ok_json_sem_cache(json!({
        "ok": true,
        "desafio_id": d.id,
        "tipo": rotulo_tipo(tipo),
        "acao_codigo": d.acao_codigo,
        "resumo_canonico": d.resumo_canonico_json,
        "expira_em": d.expira_em,
    })))
}

/// Teto de travas por pessoa guardadas ao mesmo tempo (as soltas saem antes de recusar).
const TETO_TRAVAS_DESAFIO: usize = 4_096;

/// Z6 (R12): a trava assíncrona de criação de desafio da pessoa. As travas que ninguém segura
/// saem quando o mapa cresce; cheio só de travas em uso, `503`.
fn trava_desafios(pessoa: &str) -> Result<Arc<tokio::sync::Mutex<()>>, ErroApi> {
    static M: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let mut m = travar(M.get_or_init(|| Mutex::new(HashMap::new())));
    if let Some(t) = m.get(pessoa) {
        return Ok(Arc::clone(t));
    }
    if m.len() >= TETO_TRAVAS_DESAFIO / 2 {
        m.retain(|_, t| Arc::strong_count(t) > 1);
    }
    if m.len() >= TETO_TRAVAS_DESAFIO {
        return Err(ErroApi::novo(
            503,
            "servidor.ocupado",
            "Pedidos demais em andamento; tente de novo em instantes.",
            true,
        ));
    }
    let t = Arc::new(tokio::sync::Mutex::new(()));
    m.insert(pessoa.to_owned(), Arc::clone(&t));
    Ok(t)
}

/// Marca `expirado` os desafios vencidos da pessoa (não apaga: `auth_desafios(id)` é referenciada
/// com `ON DELETE SET NULL` por tabelas de auditoria) e conta os abertos no prazo. Acima de
/// `MAX_DESAFIOS_ABERTOS`, devolve os segundos até o primeiro vencer (1..=`TTL_DESAFIO_S`).
/// Quem chama segura a trava da pessoa ([`trava_desafios`]) da contagem até o INSERT (R12).
async fn teto_desafios_abertos(
    nucleo: &NucleoDominio,
    pessoa: &str,
    agora: i64,
) -> Result<Option<u64>, ErroApi> {
    let pool = nucleo.c3.pool_nucleo();
    sqlx::query(
        "UPDATE auth_desafios SET estado = 'expirado' \
          WHERE pessoa = ?1 AND tipo IN ('admin_nivel3', 'titular_reauth') \
            AND estado = 'aberto' AND expira_em <= ?2",
    )
    .bind(pessoa)
    .bind(agora)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("expirar desafios: {e}")))?;
    let linha = sqlx::query(
        "SELECT COUNT(*) AS n, MIN(expira_em) AS primeiro FROM auth_desafios \
          WHERE pessoa = ?1 AND tipo IN ('admin_nivel3', 'titular_reauth') \
            AND estado = 'aberto' AND expira_em > ?2",
    )
    .bind(pessoa)
    .bind(agora)
    .fetch_one(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("contar desafios: {e}")))?;
    let n: i64 = linha.try_get("n").unwrap_or(0);
    if n < MAX_DESAFIOS_ABERTOS {
        return Ok(None);
    }
    let primeiro: Option<i64> = linha.try_get("primeiro").unwrap_or(None);
    let espera = primeiro
        .map_or(TTL_DESAFIO_S, |t| t - agora)
        .clamp(1, TTL_DESAFIO_S);
    Ok(Some(u64::try_from(espera).unwrap_or(1)))
}

async fn ler_desafio(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    tipo: TipoDesafioConfirmacao,
    id: &str,
) -> Result<Response, ErroApi> {
    let id = id.trim();
    if !id_opaco_valido(id) {
        return Err(invalido("Identificador de desafio inválido."));
    }
    let pessoa = ator.pessoa.trim().to_ascii_lowercase();
    let linha = sqlx::query(
        "SELECT tipo, pessoa, acao_codigo, acao_hash_sha256, estado, expira_em \
           FROM auth_desafios WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler desafio: {e}")))?;
    // Outro tipo, outro titular ou inexistente: o mesmo 404 (sem oráculo de existência).
    let Some(r) = linha else {
        return Err(ErroApi::nao_encontrado("Desafio não encontrado."));
    };
    let tipo_db: String = r.try_get("tipo").unwrap_or_default();
    let dono: Option<String> = r.try_get("pessoa").unwrap_or(None);
    if tipo_db != rotulo_tipo(tipo) || dono.as_deref() != Some(pessoa.as_str()) {
        return Err(ErroApi::nao_encontrado("Desafio não encontrado."));
    }
    let agora = util::agora_unix();
    let estado: String = r.try_get("estado").unwrap_or_default();
    let expira_em: i64 = r.try_get("expira_em").unwrap_or(0);
    if estado != "aberto" || expira_em <= agora {
        return Err(erro_desafio_expirado());
    }
    let acao: Option<String> = r.try_get("acao_codigo").unwrap_or(None);
    // M1-WIRE-1b-a: o aparelho que confirma com o método `aparelho` assina `desafio_id` +
    // `acao_hash_sha256` (`verificadores::montar_mensagem_nivel3_aparelho`). O hash é do resumo
    // canônico que a própria resposta mostra; não é segredo.
    let acao_hash: Option<String> = r.try_get("acao_hash_sha256").unwrap_or(None);
    let resumo = nucleo
        .c3
        .consultar_resumo_desafio_confirmacao(id, &pessoa, agora)
        .await
        .map_err(erro_c3)?;
    Ok(ok_json(json!({
        "ok": true,
        "desafio_id": id,
        "tipo": rotulo_tipo(tipo),
        "acao_codigo": acao,
        "acao_hash_sha256": acao_hash,
        "resumo_canonico": resumo,
        "expira_em": expira_em,
        "metodos_aceitos": metodos_aceitos(srv, tipo, acao.as_deref().unwrap_or_default()),
    })))
}

/// Métodos que o `/confirmar` aceita para o tipo (a Passkey sempre; `aparelho` só com
/// `[cadernos.c3_pessoas] nivel3_por_aparelho = true`; `senha_totp` só no titular, e mesmo assim
/// só no navegador e em conta sem Passkey; `sessao` só no Nível 3 e só quando a ação do desafio
/// casa `[cadernos.c3_pessoas] nivel3_sem_passkey`).
fn metodos_aceitos(srv: &Srv, tipo: TipoDesafioConfirmacao, acao: &str) -> Vec<&'static str> {
    let mut m = vec!["passkey"];
    if srv.cfg.cadernos.c3_pessoas.nivel3_por_aparelho {
        m.push("aparelho");
    }
    if tipo == TipoDesafioConfirmacao::TitularReauth {
        m.push("senha_totp");
    }
    if sessao_aceita(srv, tipo, acao) {
        m.push("sessao");
    }
    m
}

/// Método `sessao`: `admin_nivel3` (`nivel3_sem_passkey`) ou `titular_reauth`
/// (`titular_sem_passkey`), só para ações liberadas na configuração.
fn sessao_aceita(srv: &Srv, tipo: TipoDesafioConfirmacao, acao: &str) -> bool {
    match tipo {
        TipoDesafioConfirmacao::AdminNivel3 => {
            srv.cfg.cadernos.c3_pessoas.nivel3_sem_passkey_aceita(acao)
        }
        TipoDesafioConfirmacao::TitularReauth => {
            srv.cfg.cadernos.c3_pessoas.titular_sem_passkey_aceita(acao)
        }
    }
}

/// Valor de `metodo` na trilha `nivel3_confirmado` da confirmação só pela sessão.
pub const METODO_TRILHA_SESSAO_SEM_PASSKEY: &str = "sessao_sem_passkey_config";

/// Método `sessao` fora da lista `nivel3_sem_passkey` (ou no titular): recusa antes de qualquer
/// efeito.
fn recusa_metodo_sessao() -> ErroApi {
    ErroApi::novo(
        403,
        "auth.metodo_nao_aceito",
        "Esta ação exige a Passkey; a confirmação só pela sessão não vale para ela.",
        false,
    )
}

/// Método `aparelho` com a flag desligada: recusa antes de qualquer efeito.
fn recusa_metodo_aparelho_desligado() -> ErroApi {
    ErroApi::novo(
        403,
        "auth.metodo_aparelho_desligado",
        "A confirmação pelo aparelho está desligada nesta instalação; use a Passkey.",
        false,
    )
}

/// `POST /api/v1/auth/nivel3/desafios` (`C3-12.1`): administrador, conta completa, aparelho `admin`.
async fn criar_desafio_nivel3(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_acao(&cab)?;
    conferir_aparelho_admin(&cred)?;
    conferir_conta_admin_nivel3(nucleo, &ator.pessoa).await?;
    criar_desafio(nucleo, &ator, TipoDesafioConfirmacao::AdminNivel3, &corpo).await
}

/// `GET /api/v1/auth/nivel3/desafios/{id}` (`C3-12.1`): resumo soberano, só ao titular.
async fn ler_desafio_nivel3(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    conferir_aparelho_admin(&cred)?;
    ler_desafio(
        &srv,
        nucleo,
        &ator,
        TipoDesafioConfirmacao::AdminNivel3,
        &id,
    )
    .await
}

/// `C3-12.2`: titular pessoa (inclusive membro e `so_apps`), aparelho fora de `leitura`, conta ativa.
async fn exigir_titular<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
) -> Result<(Ator, &'a Arc<NucleoDominio>), ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    if cred.escopo_aparelho.as_deref() == Some("leitura") {
        return Err(ErroApi::proibido(
            "Aparelho de leitura não confirma ações do titular.",
        ));
    }
    match nucleo.c3.obter_conta(&ator.pessoa).await.map_err(erro_c3)? {
        Some(c) if c.estado == EstadoConta::Ativa => Ok((ator, nucleo)),
        _ => Err(ErroApi::proibido(
            "Reautenticação do titular exige conta ativa.",
        )),
    }
}

/// `POST /api/v1/auth/titular/desafios` (`C3-12.2`).
async fn criar_desafio_titular(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular(&srv, &ident, &cred).await?;
    exigir_acao(&cab)?;
    criar_desafio(nucleo, &ator, TipoDesafioConfirmacao::TitularReauth, &corpo).await
}

/// `GET /api/v1/auth/titular/desafios/{id}` (`C3-12.2`).
async fn ler_desafio_titular(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_titular(&srv, &ident, &cred).await?;
    ler_desafio(
        &srv,
        nucleo,
        &ator,
        TipoDesafioConfirmacao::TitularReauth,
        &id,
    )
    .await
}

// ------------------------------------------------------------ Z6: confirmar o desafio (N3)
//
// `POST /api/v1/auth/{nivel3,titular}/desafios/{id}/confirmar` é a ÚNICA rota que chama
// `i2_comum::guardar_confirmacao` (Z2, decisão Q2: confirmação em memória, 120 s, uso único).
// Ordem: travas de quem pede → desafio da própria pessoa, do tipo da rota, aberto e no prazo →
// prova (Passkey com UV, vinculada a `desafio_id` + `acao_hash_sha256`; ou, só no titular, em
// Web/PWA e sem Passkey cadastrada, senha atual + TOTP atual, `C3-12.2 (c)`) → CAS do C3
// (`confirmar_e_consumir_desafio_confirmacao`, que reconfere a política `C3-12.1`/`C3-12.2`) →
// `guardar_confirmacao(nucleo, &d, util::agora_unix())`.
//
// M1-WIRE-1b-a, método `aparelho` (`CM-27`, `ChaveHardwareAparelho` do C3): só pelo próprio
// aparelho pareado, autenticado por DPoP NESTE pedido (`AparelhoAutenticado`), da mesma pessoa,
// não revogado e com as épocas em dia (`verificadores::carregar_confirmador_aparelho`); `admin`
// no Nível 3, fora de `leitura` no titular. O aparelho assina, depois do desbloqueio biométrico,
// `montar_mensagem_nivel3_aparelho(desafio_id, acao_hash_sha256)` com a chave do pareamento, e o
// servidor confere contra a chave registrada. Mesma ordem da Passkey (Z13b): validar → CAS do C3
// (que reconfere a política com `ChaveHardwareAparelho { escopo }`) → "consumir" (a trilha
// `nivel3_confirmado` em `eventos_seguranca_aparelhos`; falha nela não guarda a prova). O uso
// único é o CAS do desafio.
// M1-WIRE-1b-b1 (`CM-27`): a assinatura é da chave ATESTADA do aparelho (`aparelhos_atestacoes`,
// `058`; `POST /api/v1/aparelhos/atestacao`), não da chave do DPoP, e a verificação do usuário sai
// da política atestada da chave mais a asserção conferida pelo verificador da plataforma
// (`atestacao::verificar_assinatura_atestada`, contador só sobe); o corpo não leva mais
// `verificacao_usuario`. Sem atestação válida, `403 auth.atestacao_ausente`. Nesta entrega não há
// verificador de plataforma: em produção toda atestação é recusada e o método não confirma nada.
// Revisão: continua atrás de
// `[cadernos.c3_pessoas] nivel3_por_aparelho` (desligado por padrão): desligado, o `/confirmar`
// com `aparelho` responde `403 auth.metodo_aparelho_desligado` logo depois de ler o corpo, antes
// de qualquer efeito, e o `GET` do desafio não lista o método em `metodos_aceitos`.
//
// Passkey em duas etapas no mesmo caminho: sem `resposta_webauthn`, devolve as opções
// `PublicKeyCredentialRequestOptions` (challenge vinculado ao desafio) e guarda o estado cifrado
// da cerimônia em memória junto do id do desafio (o `INSERT` do C3 para confirmação não tem a
// coluna `estado_webauthn_enc`); com `resposta_webauthn`, tira esse estado (uso único) e verifica.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConfirmar {
    /// `passkey`, `aparelho`, `senha_totp` ou `sessao` (só ação em `nivel3_sem_passkey`).
    metodo: String,
    #[serde(default)]
    resposta_webauthn: Option<passkey::RespostaAutenticacaoPasskey>,
    #[serde(default)]
    senha: Option<String>,
    #[serde(default)]
    codigo_totp: Option<String>,
    /// Método `aparelho`: opcional; se vier, tem de ser o aparelho do DPoP deste pedido.
    #[serde(default)]
    aparelho_id: Option<String>,
    /// Método `aparelho`: asserção (Base64URL) da chave atestada sobre
    /// `montar_mensagem_nivel3_aparelho` (assinatura crua, ou o envelope da plataforma).
    /// M1-WIRE-1b-b1: não há mais `verificacao_usuario` no corpo; ela sai da atestação.
    #[serde(default)]
    assinatura_aparelho: Option<String>,
}

/// Erro da atestação (crate) com o prefixo `auth.` dos códigos do `/confirmar` (`403`); `5xx` sem
/// vazar a mensagem interna.
fn erro_atestacao(e: nucleo_clientes_nativos::ErroClienteNativo) -> ErroApi {
    if e.status == 403 {
        return ErroApi::novo(403, &format!("auth.{}", e.codigo), &e.mensagem, false);
    }
    // Lista de revogação do Google indisponível (M1(b)): `503` com o código, para a casca e a tela
    // irem à Passkey (`atestacao_indisponivel`), como no registro da atestação.
    if e.status == 503 && e.codigo == "atestacao_revogacao_indisponivel" {
        return ErroApi::novo(503, &e.codigo, &e.mensagem, true);
    }
    crate::m1_aparelhos::erro(e)
}

fn recusa_metodo_aparelho() -> ErroApi {
    ErroApi::novo(
        403,
        "auth.aparelho_metodo_invalido",
        "O método aparelho só confirma pelo próprio aparelho pareado, com DPoP.",
        false,
    )
}

/// Cerimônia Passkey de confirmação em andamento (estado `v2:` do verificador).
struct Cerimonia {
    pessoa: String,
    estado_enc: String,
    expira_em: i64,
}

/// Teto global de cerimônias de confirmação em memória.
const TETO_CERIMONIAS: usize = 4_096;

fn cerimonias() -> &'static Mutex<HashMap<String, Cerimonia>> {
    static M: OnceLock<Mutex<HashMap<String, Cerimonia>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Guarda o estado da cerimônia do desafio `id` (uma por desafio: começar de novo substitui).
/// Teto por pessoa = teto de desafios abertos; mapa cheio depois da poda → `503`.
fn guardar_cerimonia(id: &str, c: Cerimonia, agora: i64) -> Result<(), ErroApi> {
    let mut m = travar(cerimonias());
    m.retain(|_, x| x.expira_em > agora);
    let da_pessoa = m
        .iter()
        .filter(|(k, x)| x.pessoa == c.pessoa && k.as_str() != id)
        .count();
    if da_pessoa >= MAX_DESAFIOS_ABERTOS as usize
        || (m.len() >= TETO_CERIMONIAS && !m.contains_key(id))
    {
        return Err(ErroApi::novo(
            503,
            "servidor.ocupado",
            "Confirmações demais em andamento; tente de novo em instantes.",
            true,
        ));
    }
    m.insert(id.to_owned(), c);
    Ok(())
}

/// Tira (uso único) o estado da cerimônia do desafio `id`, se for da pessoa e estiver no prazo.
/// De outra pessoa fica onde está (o id de alguém não queima a cerimônia dela).
fn tirar_cerimonia(id: &str, pessoa: &str, agora: i64) -> Option<String> {
    let mut m = travar(cerimonias());
    match m.get(id) {
        Some(c) if c.pessoa == pessoa => {}
        _ => return None,
    }
    let c = m.remove(id)?;
    (c.expira_em > agora).then_some(c.estado_enc)
}

fn escopo_aparelho_c3(cred: &Credencial) -> Result<Option<EscopoAparelho>, ErroApi> {
    match cred.escopo_aparelho.as_deref() {
        None => Ok(None),
        Some("admin") => Ok(Some(EscopoAparelho::Admin)),
        Some("operacao") => Ok(Some(EscopoAparelho::Operacao)),
        Some("leitura") => Ok(Some(EscopoAparelho::Leitura)),
        Some(_) => Err(ErroApi::proibido("Escopo de aparelho desconhecido.")),
    }
}

/// `C3-12.2 (c)`: senha atual + TOTP atual, no mesmo orçamento do `entrar` (5 por pessoa+IP,
/// 30 por IP em 15 min; reserva antes, acerto devolve a vaga). O TOTP é consumido (anti-replay).
async fn conferir_senha_e_totp(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    ip: IpAddr,
    senha: Option<String>,
    codigo: Option<String>,
    agora: i64,
) -> Result<(), ErroApi> {
    let senha = senha
        .map(Zeroizing::new)
        .ok_or_else(|| invalido("Mande senha e codigo_totp."))?;
    let codigo = codigo.map(|c| c.trim().to_owned()).unwrap_or_default();
    if !sessao_web::senha_no_tamanho(&senha)
        || codigo.len() != 6
        || !codigo.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalido(
            "Mande senha (12 a 128) e codigo_totp (6 dígitos).",
        ));
    }
    let credenciais = || {
        ErroApi::novo(
            401,
            "auth.credenciais_invalidas",
            "Senha ou código incorretos.",
            false,
        )
    };
    if let Err(espera) = srv.web.limitador.reservar(pessoa, ip) {
        return Err(crate::seguranca::muitos_em(
            "Tentativas demais; espere antes de tentar de novo.",
            espera.as_secs(),
        ));
    }
    let conta: Option<sessao_web::Conta> = srv
        .banco
        .ler(CONTAS, pessoa)
        .map_err(|e| ErroApi::interno(&e))?;
    let Some(conta) = conta.filter(|c| c.estado == "ativa" && !c.senha_hash.is_empty()) else {
        return Err(credenciais());
    };
    let verificacao = match srv
        .web
        .verificar(conta.senha_hash.clone(), senha.as_str().to_owned())
        .await
    {
        Ok(v) => v,
        Err(e) => {
            srv.web.limitador.liberar_reserva(pessoa, ip);
            return Err(ErroApi::interno(&e));
        }
    };
    match verificacao {
        sessao_web::Verificacao::Confere => {}
        sessao_web::Verificacao::Saturado => {
            srv.web.limitador.liberar_reserva(pessoa, ip);
            return Err(crate::seguranca::muitos(
                "Servidor ocupado verificando outras senhas; tente de novo em instantes.",
            ));
        }
        sessao_web::Verificacao::NaoConfere => return Err(credenciais()),
    }
    match nucleo
        .c3
        .verificar_e_consumir_totp(&nucleo.cofre, pessoa, &codigo, agora)
        .await
    {
        Ok(_) => {
            srv.web.limitador.devolver(pessoa, ip);
            Ok(())
        }
        Err(e) if e.status >= 500 => {
            srv.web.limitador.liberar_reserva(pessoa, ip);
            Err(erro_c3(e))
        }
        Err(_) => Err(credenciais()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn confirmar_desafio(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    aparelho: Option<&crate::m1_aparelhos::AparelhoAutenticado>,
    ip: IpAddr,
    cab: &HeaderMap,
    tipo: TipoDesafioConfirmacao,
    id: &str,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    // 1. Travas de quem pede (as mesmas de criar o desafio).
    let (ator, nucleo) = match tipo {
        TipoDesafioConfirmacao::AdminNivel3 => {
            let (ator, nucleo) = exigir_admin_pessoa(srv, ident)?;
            conferir_aparelho_admin(cred)?;
            conferir_conta_admin_nivel3(nucleo, &ator.pessoa).await?;
            (ator, nucleo)
        }
        TipoDesafioConfirmacao::TitularReauth => exigir_titular(srv, ident, cred).await?,
    };
    exigir_acao(cab)?;
    let id = id.trim();
    if !id_opaco_valido(id) {
        return Err(invalido("Identificador de desafio inválido."));
    }
    let pedido: CorpoConfirmar = json_corpo(corpo)?;
    if pedido.metodo == "aparelho" && !srv.cfg.cadernos.c3_pessoas.nivel3_por_aparelho {
        return Err(recusa_metodo_aparelho_desligado());
    }
    let pessoa = ator.pessoa.trim().to_ascii_lowercase();
    let agora = util::agora_unix();

    // 2. O desafio: da própria pessoa, do tipo desta rota, aberto e no prazo.
    let linha = sqlx::query(
        "SELECT tipo, pessoa, acao_codigo, acao_hash_sha256, resumo_canonico_json, estado, \
                expira_em FROM auth_desafios WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler desafio: {e}")))?;
    let Some(r) = linha else {
        return Err(ErroApi::nao_encontrado("Desafio não encontrado."));
    };
    let tipo_db: String = r.try_get("tipo").unwrap_or_default();
    let dono: Option<String> = r.try_get("pessoa").unwrap_or(None);
    if tipo_db != rotulo_tipo(tipo) || dono.as_deref() != Some(pessoa.as_str()) {
        return Err(ErroApi::nao_encontrado("Desafio não encontrado."));
    }
    let estado: String = r.try_get("estado").unwrap_or_default();
    let expira_em: i64 = r.try_get("expira_em").unwrap_or(0);
    if estado != "aberto" || expira_em <= agora {
        return Err(erro_desafio_expirado());
    }
    let acao: String = r
        .try_get::<Option<String>, _>("acao_codigo")
        .ok()
        .flatten()
        .unwrap_or_default();
    let hash: String = r
        .try_get::<Option<String>, _>("acao_hash_sha256")
        .ok()
        .flatten()
        .unwrap_or_default();
    let resumo: String = r
        .try_get::<Option<String>, _>("resumo_canonico_json")
        .ok()
        .flatten()
        .unwrap_or_default();
    if acao.is_empty() || hash.is_empty() || resumo.is_empty() {
        return Err(erro_desafio_expirado());
    }

    // 3. A prova.
    let guardadas = crate::c3_conta::passkeys_da_pessoa(nucleo, &pessoa).await?;
    let eh_cookie_web = cred.sessao_web.is_some();
    // Z13b: a asserção Passkey validada fica aqui, com o challenge ainda NÃO consumido, até o CAS
    // do C3 (passo 4) aceitar; só então é consumida (passo 5).
    let mut passkey_a_consumir = None;
    // M1-WIRE-1b-a: aparelho que assinou (método `aparelho`), para a trilha depois do CAS.
    let mut aparelho_confirmador: Option<String> = None;
    // Dúvida: confirmado só pela sessão (`sessao`), para a trilha depois do CAS.
    let mut so_pela_sessao = false;
    let metodo = match pedido.metodo.as_str() {
        "passkey" => {
            let (nativo, _c3cfg) = crate::c3_conta::rp_webauthn(srv)?;
            if guardadas.is_empty() {
                return Err(ErroApi::novo(
                    409,
                    "auth.passkey_ausente",
                    "Nenhuma Passkey cadastrada nesta conta.",
                    false,
                ));
            }
            let vinculo = passkey::VinculoNivel3Passkey {
                desafio_id: id.to_owned(),
                acao_hash_sha256: hash.clone(),
            };
            let Some(resposta) = pedido.resposta_webauthn else {
                // Etapa 1: opções da cerimônia.
                let ids: Vec<String> = guardadas
                    .iter()
                    .map(|p| p.registrada.credencial_id_b64url.clone())
                    .collect();
                let (opcoes, estado_enc) = passkey::iniciar_autenticacao_passkey(
                    &nativo,
                    &nucleo.cofre,
                    &pessoa,
                    &ids,
                    Some(vinculo),
                    agora,
                )
                .map_err(|e| crate::c3_conta::erro_passkey(&e))?;
                let fim = expira_em.min(agora.saturating_add(passkey::WEBAUTHN_TTL_PADRAO_S));
                guardar_cerimonia(
                    id,
                    Cerimonia {
                        pessoa: pessoa.clone(),
                        estado_enc,
                        expira_em: fim,
                    },
                    agora,
                )?;
                return Ok(ok_json_sem_cache(json!({
                    "ok": true,
                    "etapa": "webauthn",
                    "desafio_id": id,
                    "opcoes_webauthn": opcoes,
                    "expira_em": fim,
                })));
            };
            // Etapa 2: a asserção.
            let Some(estado_enc) = tirar_cerimonia(id, &pessoa, agora) else {
                return Err(ErroApi::novo(
                    403,
                    "auth.desafio_expirado",
                    "A cerimônia da Passkey venceu ou já foi usada; comece de novo.",
                    false,
                ));
            };
            let registradas: Vec<passkey::PasskeyRegistrada> =
                guardadas.iter().map(|p| p.registrada.clone()).collect();
            // Verificação completa (assinatura, UP e UV, `clientDataJSON`, `rpIdHash`, contador
            // e o vínculo `desafio_id` + `acao_hash_sha256` no challenge) sem consumir: recusa
            // aqui não gasta nada além da cerimônia (já tirada acima, uso único).
            let validada = passkey::validar_autenticacao_passkey_sem_consumir(
                &nativo,
                &nucleo.cofre,
                &pessoa,
                &estado_enc,
                &registradas,
                &resposta,
                Some(&vinculo),
                agora,
            )
            .map_err(|e| crate::c3_conta::erro_passkey(&e))?;
            let res = validada.resultado().clone();
            if res.vinculo_nivel3.as_ref() != Some(&vinculo) {
                // O verificador já confere; aqui é a segunda trava, barata, contra asserção de
                // outro desafio ou de outra ação.
                return Err(ErroApi::novo(
                    403,
                    "auth.passkey_invalida",
                    "A Passkey não confirmou; tente de novo.",
                    false,
                )
                .com_detalhes(json!({ "motivo": "passkey_vinculo" })));
            }
            if !res.uv_verificado {
                return Err(ErroApi::novo(
                    403,
                    "auth.verificacao_usuario_obrigatoria",
                    "A Passkey precisa verificar quem você é (biometria ou PIN).",
                    false,
                ));
            }
            let Some(usada) = guardadas
                .iter()
                .find(|p| p.registrada.credencial_id_b64url == res.credencial_id_b64url)
            else {
                return Err(ErroApi::novo(
                    403,
                    "auth.passkey_invalida",
                    "A Passkey não confirmou; tente de novo.",
                    false,
                ));
            };
            crate::c3_conta::avancar_sign_count(
                nucleo,
                &usada.id,
                &pessoa,
                res.novo_sign_count,
                agora,
            )
            .await?;
            passkey_a_consumir = Some(validada);
            MetodoConfirmacao::Passkey { uv: true, up: true }
        }
        "aparelho" => {
            // Só o próprio aparelho, autenticado por DPoP neste pedido.
            let Some(ap) = aparelho.filter(|_| cred.modo == crate::m1_aparelhos::MODO_DPOP) else {
                return Err(recusa_metodo_aparelho());
            };
            let ap_id = ap.0.aparelho_id.clone();
            if pedido
                .aparelho_id
                .as_deref()
                .is_some_and(|enviado| enviado.trim() != ap_id)
            {
                return Err(recusa_metodo_aparelho());
            }
            let assinatura = pedido
                .assinatura_aparelho
                .as_deref()
                .and_then(b64url_decodificar)
                .filter(|a| !a.is_empty() && a.len() <= ASSERCAO_MAX_BYTES)
                .ok_or_else(|| invalido("assinatura_aparelho deve ser Base64URL (até 4 KiB)."))?;
            let conf = carregar_confirmador_aparelho(nucleo.c3.pool_nucleo(), &pessoa, &ap_id)
                .await
                .map_err(crate::m1_aparelhos::erro)?;
            let escopo_c3 = match conf.escopo {
                EscopoAparelhoNativo::Admin => EscopoAparelho::Admin,
                EscopoAparelhoNativo::Operacao => EscopoAparelho::Operacao,
                EscopoAparelhoNativo::Leitura => EscopoAparelho::Leitura,
            };
            match (tipo, escopo_c3) {
                (TipoDesafioConfirmacao::AdminNivel3, EscopoAparelho::Admin) => {}
                (TipoDesafioConfirmacao::AdminNivel3, _) => {
                    return Err(ErroApi::novo(
                        403,
                        "auth.aparelho_requer_admin",
                        "Nível 3 por aparelho exige aparelho com escopo admin.",
                        false,
                    ));
                }
                (TipoDesafioConfirmacao::TitularReauth, EscopoAparelho::Leitura) => {
                    return Err(ErroApi::novo(
                        403,
                        "auth.aparelho_somente_leitura",
                        "Aparelho de leitura não confirma ações do titular.",
                        false,
                    ));
                }
                (TipoDesafioConfirmacao::TitularReauth, _) => {}
            }
            // M1-WIRE-1b-b1: quem assina é a chave ATESTADA do aparelho (não a do DPoP), e a
            // verificação do usuário sai da política atestada da chave mais a asserção conferida
            // pelo verificador da plataforma; nada vem de booleano do cliente. Sem atestação válida
            // (ou sem verificador de plataforma, o caso de produção nesta entrega): `403`.
            //
            // Ordem: a asserção é conferida e o contador da chave atestada sobe
            // ANTES do CAS do desafio do C3, como o `sign_count` da Passkey (`avancar_sign_count`,
            // também antes do CAS). A conferência barata (desafio `aberto` e no prazo, passo 2)
            // já rodou antes de qualquer prova. O contador vem antes de propósito: o CAS dele é o
            // que reconfere, na mesma escrita, que a atestação é a mesma chave, segue no prazo e o
            // aparelho não foi revogado; só depois disso o desafio do C3 é gasto. Na ordem inversa,
            // um aparelho revogado entre a leitura e o uso gastaria o desafio. O custo é só o da
            // corrida (o desafio deixar de estar aberto entre o passo 2 e o CAS do C3): um valor do
            // contador queimado, sem efeito (a próxima asserção usa o seguinte). Replay não muda: a
            // mensagem assinada leva `desafio_id` e `acao_hash`, e o desafio é de uso único.
            let pool = nucleo.c3.pool_nucleo();
            let registro = carregar_atestacao_valida(pool, &pessoa, &ap_id, agora)
                .await
                .map_err(erro_atestacao)?;
            // M1(b) da atestação Android: a cadeia do registro é reconferida contra a lista de
            // revogação a cada uso (dentro de `verificar_assinatura_atestada`). A lista em cache é
            // garantida aqui, como no registro: sem lista utilizável, `503` antes de gastar
            // qualquer coisa.
            srv.clientes_nativos
                .preparar_atestacao(registro.formato, agora)
                .await
                .map_err(erro_atestacao)?;
            let assercao = verificar_assinatura_atestada(
                pool,
                srv.clientes_nativos.verificador_atestacao(),
                &registro,
                &montar_mensagem_nivel3_aparelho(id, &hash),
                &assinatura,
                agora,
            )
            .await
            .map_err(erro_atestacao)?;
            aparelho_confirmador = Some(ap_id);
            MetodoConfirmacao::ChaveHardwareAparelho {
                presenca_usuario: assercao.verificacao_usuario,
                escopo_aparelho: escopo_c3,
            }
        }
        "senha_totp" => {
            if tipo != TipoDesafioConfirmacao::TitularReauth {
                return Err(ErroApi::novo(
                    403,
                    "auth.totp_proibido_nivel3",
                    "Senha e TOTP não confirmam Nível 3; use a Passkey.",
                    false,
                ));
            }
            if !eh_cookie_web || !guardadas.is_empty() {
                return Err(ErroApi::novo(
                    403,
                    "auth.reauth_metodo_invalido",
                    "Senha e TOTP só confirmam no navegador e em conta sem Passkey.",
                    false,
                ));
            }
            conferir_senha_e_totp(
                srv,
                nucleo,
                &pessoa,
                ip,
                pedido.senha,
                pedido.codigo_totp,
                agora,
            )
            .await?;
            MetodoConfirmacao::SenhaETotpWeb {
                conta_tem_passkey: false,
            }
        }
        "sessao" => {
            // As travas de quem pede (passo 1: administradora, acesso completo, aparelho
            // `admin`) já valeram; aqui só a lista da instalação, contra a ação gravada no
            // desafio (nunca contra o que o corpo diz). O CAS do C3 reconfere a política.
            if !sessao_aceita(srv, tipo, &acao) {
                return Err(recusa_metodo_sessao());
            }
            so_pela_sessao = true;
            match tipo {
                TipoDesafioConfirmacao::AdminNivel3 => MetodoConfirmacao::SessaoSemPasskeyConfig,
                TipoDesafioConfirmacao::TitularReauth => {
                    MetodoConfirmacao::SessaoSemPasskeyTitularConfig
                }
            }
        }
        _ => {
            return Err(invalido(
                "metodo deve ser passkey, aparelho, senha_totp ou sessao.",
            ));
        }
    };

    // 4. CAS do C3 (reconfere a política com o estado real da conta) e a guarda central.
    let conta = conta_ou_404(nucleo, &pessoa).await?;
    let estado_conta = EstadoContaAuth {
        pessoa: conta.pessoa.clone(),
        tipo_ator: TipoAtor::Pessoa,
        papel: conta.papel,
        escopo_acesso: conta.escopo_acesso,
        estado: conta.estado,
        versao_seguranca: conta.versao_seguranca,
        epoca_seguranca_global: 0,
        epoca_aparelhos: conta.epoca_aparelhos,
        totp_ativo: conta.totp_ativo,
        tem_passkey: !guardadas.is_empty(),
    };
    let agora_cas = util::agora_unix();
    let d = nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            id,
            &PedidoConfirmarDesafio {
                tipo_exigido: tipo,
                conta: &estado_conta,
                eh_cookie_web,
                escopo_aparelho: escopo_aparelho_c3(cred)?,
                acao_codigo_esperado: &acao,
                resumo_canonico_esperado: &resumo,
                metodo,
                em_primeiro_plano: true,
                agora_s: agora_cas,
            },
        )
        .await
        .map_err(erro_c3)?;
    // 5. Z13b: consumo do challenge Passkey (memória e, desde a 057, `webauthn_challenges_consumidos`),
    // DEPOIS do CAS do C3. O uso único que vale é o CAS (o desafio passou de `aberto` a `consumido`
    // uma vez só); se o consumo recusar aqui (corrida ou cerimônia vencida no meio), o desafio já
    // está consumido no banco e a prova NÃO é guardada: nada vale duas vezes, e a pessoa pede outro
    // desafio. Método `aparelho`: a trilha `nivel3_confirmado`, com a mesma regra.
    if let Some(v) = passkey_a_consumir {
        passkey::consumir_autenticacao_passkey_atomica(
            nucleo.c3.pool_nucleo(),
            crate::c3_conta::challenges_usados(),
            v,
            util::agora_unix(),
        )
        .await
        .map_err(|e| crate::c3_conta::erro_passkey(&e))?;
    }
    if let Some(ap_id) = aparelho_confirmador.as_deref() {
        registrar_evento_seguranca(
            srv.banco.pool_eventos(),
            EventoSegurancaAparelho {
                evento_tipo: "nivel3_confirmado",
                pessoa: &pessoa,
                aparelho_id: ap_id,
                familia_id: "",
                referencia_id: &d.id,
                codigo_resultado: "ok",
                detalhe: &json!({ "tipo": rotulo_tipo(tipo), "metodo": "aparelho" }),
                agora_s: util::agora_unix(),
            },
        )
        .await
        .map_err(crate::m1_aparelhos::erro)?;
    }
    if so_pela_sessao {
        // Mesma regra do `aparelho`: falha na trilha não guarda a prova (o desafio já foi gasto).
        let ap_id = aparelho.map(|a| a.0.aparelho_id.as_str()).unwrap_or("");
        registrar_evento_seguranca(
            srv.banco.pool_eventos(),
            EventoSegurancaAparelho {
                evento_tipo: "nivel3_confirmado",
                pessoa: &pessoa,
                aparelho_id: ap_id,
                familia_id: "",
                referencia_id: &d.id,
                codigo_resultado: "ok",
                detalhe: &json!({
                    "tipo": rotulo_tipo(tipo),
                    "metodo": METODO_TRILHA_SESSAO_SEM_PASSKEY,
                    "acao": acao,
                }),
                agora_s: util::agora_unix(),
            },
        )
        .await
        .map_err(crate::m1_aparelhos::erro)?;
    }
    // 6. A guarda central, com o prazo que ela guardou de fato.
    let valido_ate =
        crate::i2_comum::guardar_confirmacao_com_prazo(nucleo, &d, util::agora_unix())?;
    Ok(ok_json_sem_cache(json!({
        "ok": true,
        "confirmado": true,
        "desafio_id": d.id,
        "tipo": rotulo_tipo(tipo),
        "acao_codigo": d.acao_codigo,
        "valido_ate": valido_ate,
    })))
}

/// `POST /api/v1/auth/nivel3/desafios/{id}/confirmar` (`C3-12.1`, `CM-27`): Passkey com UV ou,
/// pelo próprio aparelho `admin` com DPoP, a assinatura dele depois da biometria (`aparelho`).
#[allow(clippy::too_many_arguments)]
async fn confirmar_nivel3(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    aparelho: Option<Extension<crate::m1_aparelhos::AparelhoAutenticado>>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    confirmar_desafio(
        &srv,
        &ident,
        &cred,
        aparelho.as_ref().map(|Extension(a)| a),
        ip,
        &cab,
        TipoDesafioConfirmacao::AdminNivel3,
        &id,
        &corpo,
    )
    .await
}

/// `POST /api/v1/auth/titular/desafios/{id}/confirmar` (`C3-12.2`): Passkey com UV, aparelho
/// (`operacao`/`admin`, pelo próprio aparelho com DPoP) ou, em Web/PWA e sem Passkey, senha atual +
/// TOTP atual.
#[allow(clippy::too_many_arguments)]
async fn confirmar_titular(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    aparelho: Option<Extension<crate::m1_aparelhos::AparelhoAutenticado>>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    confirmar_desafio(
        &srv,
        &ident,
        &cred,
        aparelho.as_ref().map(|Extension(a)| a),
        ip,
        &cab,
        TipoDesafioConfirmacao::TitularReauth,
        &id,
        &corpo,
    )
    .await
}
