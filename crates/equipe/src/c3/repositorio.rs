#![forbid(unsafe_code)]
//! Camada de persistência SQLite (`sqlx`) canônica do Caderno 3 (`C3-02`, `C3-40` — `nucleo.db`
//! e `eventos.db`, zero `redb`):
//! - DDLs idempotentes (`2x`) `DDL_NUCLEO_C3` e `DDL_EVENTOS_C3`, com `PRAGMA foreign_keys = ON`,
//!   `PRAGMA recursive_triggers = ON` e guarda fail-closed contra ordem invertida (`C3-40.1`);
//! - `RepositorioC3` com transações `BEGIN IMMEDIATE` e CAS atômico real (`rows_affected() == 1`)
//!   em contas/último administrador, convites (só `SHA-256`), sessões web/dispositivos, TOTP
//!   (cifrado `v2:` + anti-replay persistido), códigos de recuperação, Passkeys WebAuthn
//!   (`sign_count` monotônico CAS + `desafio.pessoa`), desafios `admin_nivel3`/`titular_reauth`/
//!   `pre_2fa`, `oidc_estados` (consumido em CAS mesmo em erro subsequente), áreas/membros/apps,
//!   isolamento de nó `A7` (zero oráculo), e-mail de envio/alertas `ENT-05`, operações do
//!   `ajudante`, backup R2 (`VACUUM INTO`), Diário `A5` pré-rollback e auditoria em `eventos.db`
//!   (zero segredos).
//!
//! Invariantes estáticas (`C3-43` / `gate-p10.mjs`):
//! - `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!`;
//! - 100% `sqlx::query_as::<_, T>` / `sqlx::query_scalar::<_, T>` com placeholders `?1`, `?2`;
//! - zero `INSERT OR REPLACE` / `REPLACE INTO` (apenas `INSERT ... ON CONFLICT(...) DO UPDATE`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use nucleo_fundacao::banco::{GuardaTxImediata, adquirir_conexao_tx_limpa};
use nucleo_fundacao::cofre::Cofre;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteRow, SqliteSynchronous,
};
use sqlx::{Connection, FromRow, Row, Transaction};

macro_rules! impl_from_row_sqlite {
    ($nome:ident { $($campo:ident),+ $(,)? }) => {
        impl<'r> FromRow<'r, SqliteRow> for $nome {
            fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
                Ok(Self {
                    $($campo: row.try_get(stringify!($campo))?,)+
                })
            }
        }
    };
}

use crate::c3::autenticacao_2fa::{
    AlertaAcessoIncomum, AssercaoWebAuthn, ClaimsIdTokenOidc, CodigoRecuperacaoArmazenado,
    ConfigEmailEnvioEntrada, ConfigEmailEnvioPublica, ConfigOidc, ConfigWebAuthn,
    ContextoConfirmacaoTotp, DesafioConfirmacaoDom, DesafioPre2fa, DesafioWebAuthn,
    EfeitoConfirmacaoTotp, EfeitoDesativacaoTotp, EfeitoRedefinicaoSenha, EstadoDesafioAuth,
    EstadoFluxoOidc, FinalidadeMfaTrust, JANELA_ORIGENS_CONHECIDAS_S, LoteCodigosRecuperacao,
    MAX_APARELHOS_LEMBRADOS_POR_CONTA, MAX_ORIGENS_CONHECIDAS_POR_PESSOA,
    MIN_ENTROPIA_SESSAO_WEB_BYTES, MetadadosPasskeyPublicos, MetodoMfaSessao, MetodoPre2fa,
    OrigemConhecida, ParametrosAparelhoLembrado, ParametrosCriarSessaoWeb, PasskeyRegistrada,
    PedidoConfirmarDesafio, PoliticaDoisPassos, RegistroAparelhoLembrado,
    ResultadoAssercaoWebAuthn, ResultadoConsumoCodigoRecuperacao, ResultadoOrigemAcesso,
    ResultadoRegistroAparelhoLembrado, SegredoTexto, SessaoWebRegistro, TOTP_SEGREDO_BYTES,
    TTL_DESAFIO_PRE_2FA_S, TTL_TOTP_PENDENTE_S, TipoDesafioPre2fa, TipoDesafioWebAuthn,
    TokenRecuperacaoSenha, TotpPendenteIniciado, calcular_pkce_s256, confirmar_ativacao_totp,
    criar_desafio_pre_2fa, criar_desafio_webauthn, criar_sessao_web, decifrar_segredo_totp,
    derivar_hash_codigo_recuperacao, erro_credenciais_invalidas, gerar_lote_codigos_recuperacao,
    igualdade_tempo_constante, iniciar_ativacao_totp_com_segredo, normalizar_codigo_recuperacao,
    preparar_persistencia_email_envio, registrar_aparelho_lembrado, sha256_hex,
    validar_aparelho_lembrado, validar_assercao_webauthn_login, validar_ativar_exigir_2fa_equipe,
    validar_bootstrap_primeiro_admin, validar_conclusao_oidc, validar_desativacao_totp,
    validar_hash_argon2id_phc, validar_remocao_passkey, validar_vigencia_sessao_web,
    verificar_e_consumir_desafio_pre_2fa, verificar_totp_com_anti_replay,
};
use crate::c3::backup_r2::{
    AcaoPosRestauracao, ChaveDiarioA5, ConfigBackupR2Entrada, ConfigBackupR2Publica,
    EntradaDiarioA5, EventoSegurancaA5, HMAC_GENESE_A5, MetodoExtracaoSqlite, NovoEventoDiarioA5,
    PoliticaRetencaoBackup, RelatorioIntegridadeSqlite, acrescentar_entrada_diario_a5,
    preparar_config_backup_r2, validar_backup_id,
};
use crate::c3::middleware_e_ip::EstadoContaAuth;
use crate::c3::pessoas_e_areas::{
    AppConviteEntrada, AreaConviteEntrada, ContaResumoEmail, CorArea, EntradaCriarArea,
    EntradaCriarConvite, EntradaPatchArea, EstadoAreaAtual, PapelArea, PoliticaAcessoArea,
    PropostaAutorizadoNo, RegistroNoUsuarioSo, etag_membros_area,
    validar_alteracao_papel_ou_estado, validar_arquivamento_area, validar_autorizados_no_a7,
    validar_combinacao_papel_escopo, validar_criacao_area, validar_criacao_convite,
    validar_edicao_email_conta, validar_email, validar_exclusao_conta, validar_patch_area,
    validar_reconexao_no_a7, validar_troca_area_ativa, validar_vinculo_membro_area,
};
use crate::c3::{
    ErroC3, EscopoAcesso, EscopoAparelho, EstadoConta, PapelContaS4, TipoAtor,
    TipoDesafioConfirmacao, eh_hex_64, validar_usuario_so,
};

/// Hash sentinela Argon2id PHC válido para a `CHECK` SQLite que invalida definitivamente a senha
/// antiga em reaplicação `A5` (`TrocarSenha` sem `novo_senha_hash`): nenhuma verificação o aceita.
pub const SENHA_HASH_INVALIDADA_A5: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// DDL canônico completo do Caderno 3 (`C3-40` §7.1) para `nucleo.db` (idempotente `2x`, zero `redb`).
/// Inclui todas as 25 tabelas normativas do §7.1 (na ordem segura de gatilhos), `oidc_estados` (`C3-07.4`)
/// e `eventos_outbox` (`CM-2.4` / `049-banco-unico.sql`).
pub const DDL_NUCLEO_C3: &str = r#"
-- =============================================================================
-- CADERNO-3 §7.1 (C3-40) · Esquema SQLite Canônico em nucleo.db (ZERO redb)
-- =============================================================================

CREATE TABLE IF NOT EXISTS auth_instalacao_estado (
    id                                  INTEGER PRIMARY KEY CHECK (id = 1),
    epoca_seguranca_global              INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    exigir_2fa_admin                    INTEGER NOT NULL DEFAULT 1 CHECK (exigir_2fa_admin IN (0, 1)),
    exigir_2fa_equipe                   INTEGER NOT NULL DEFAULT 0 CHECK (exigir_2fa_equipe IN (0, 1)),
    permitir_lembrar_aparelho_admin     INTEGER NOT NULL DEFAULT 0 CHECK (permitir_lembrar_aparelho_admin IN (0, 1)),
    modo_instalacao                     TEXT NOT NULL DEFAULT 'base'
                                        CHECK (modo_instalacao IN ('sozinho', 'base', 'no')),
    politica_so_modo                    TEXT NOT NULL DEFAULT 'restrito'
                                        CHECK (politica_so_modo IN ('confianca', 'restrito')),
    email_envio_habilitado              INTEGER NOT NULL DEFAULT 0 CHECK (email_envio_habilitado IN (0, 1)),
    email_envio_tipo                    TEXT CHECK (email_envio_tipo IS NULL OR email_envio_tipo IN ('smtp_tls', 'api_https')),
    email_envio_remetente               TEXT NOT NULL DEFAULT '',
    email_envio_config_enc              TEXT CHECK (email_envio_config_enc IS NULL OR email_envio_config_enc LIKE 'v2:%'),
    etag                                TEXT NOT NULL DEFAULT '',
    atualizado_em                       INTEGER NOT NULL,
    CHECK (email_envio_habilitado = 0 OR (email_envio_tipo IS NOT NULL AND email_envio_remetente != '' AND email_envio_config_enc IS NOT NULL))
);

CREATE TRIGGER IF NOT EXISTS trg_auth_inst_epoca_monotonica
BEFORE UPDATE OF epoca_seguranca_global ON auth_instalacao_estado
WHEN NEW.epoca_seguranca_global < OLD.epoca_seguranca_global
BEGIN
    SELECT RAISE(ABORT, 'instalacao.epoca_regressiva');
END;

CREATE TABLE IF NOT EXISTS auth_contas (
    pessoa                  TEXT PRIMARY KEY CHECK (length(pessoa) BETWEEN 1 AND 128),
    email                   TEXT NOT NULL UNIQUE
                            CHECK (length(email) BETWEEN 3 AND 254 AND instr(email, '@') > 1),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
    papel                   TEXT NOT NULL CHECK (papel IN ('administrador', 'usuario')),
    escopo_acesso           TEXT NOT NULL DEFAULT 'completo'
                            CHECK (escopo_acesso IN ('completo', 'so_apps')),
    estado                  TEXT NOT NULL DEFAULT 'ativa'
                            CHECK (estado IN ('convite_pendente', 'ativa', 'suspensa')),
    origem_auth             TEXT NOT NULL DEFAULT 'local'
                            CHECK (origem_auth IN ('local', 'oidc')),
    senha_hash              TEXT CHECK (senha_hash IS NULL OR senha_hash LIKE '$argon2id$v=19$%'),
    totp_segredo_enc        TEXT CHECK (totp_segredo_enc IS NULL OR totp_segredo_enc LIKE 'v2:%'),
    totp_ativo              INTEGER NOT NULL DEFAULT 0 CHECK (totp_ativo IN (0, 1)),
    totp_ultimo_passo       INTEGER CHECK (totp_ultimo_passo IS NULL OR totp_ultimo_passo >= 0),
    totp_pendente_enc       TEXT CHECK (totp_pendente_enc IS NULL OR totp_pendente_enc LIKE 'v2:%'),
    totp_pendente_expira_em INTEGER,
    versao_seguranca        INTEGER NOT NULL DEFAULT 1 CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    usuario_so              TEXT UNIQUE
                            CHECK (usuario_so IS NULL OR (length(usuario_so) BETWEEN 2 AND 32 AND usuario_so != 'root')),
    uid_so                  INTEGER UNIQUE CHECK (uid_so IS NULL OR uid_so >= 1000),
    area_ativa_id           TEXT,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    desativado_em           INTEGER,
    CHECK (papel != 'administrador' OR escopo_acesso = 'completo'),
    CHECK (origem_auth != 'local' OR estado = 'convite_pendente' OR senha_hash IS NOT NULL),
    CHECK (totp_ativo = 0 OR totp_segredo_enc IS NOT NULL),
    CHECK (escopo_acesso != 'so_apps' OR (usuario_so IS NULL AND uid_so IS NULL AND area_ativa_id IS NULL)),
    CHECK ((estado = 'suspensa') = (desativado_em IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_auth_contas_papel_estado ON auth_contas(papel, estado);
CREATE INDEX IF NOT EXISTS idx_auth_contas_escopo       ON auth_contas(escopo_acesso, estado);

CREATE TABLE IF NOT EXISTS areas (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 1 AND 63 AND id = lower(id) AND instr(id, '/') = 0 AND instr(id, '..') = 0),
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    raiz_rel            TEXT NOT NULL UNIQUE
                        CHECK (raiz_rel != '' AND substr(raiz_rel, 1, 1) != '/' AND instr(raiz_rel, '..') = 0 AND instr(raiz_rel, '\') = 0),
    arquivada           INTEGER NOT NULL DEFAULT 0 CHECK (arquivada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    descricao           TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    cor                 TEXT NOT NULL DEFAULT 'neutro'
                        CHECK (cor IN ('neutro', 'azul', 'verde', 'ambar', 'coral', 'roxo', 'ciano', 'rosa')),
    grupo_so            TEXT NOT NULL DEFAULT '',
    politica_acesso     TEXT NOT NULL DEFAULT 'lista'
                        CHECK (politica_acesso IN ('lista', 'todos_membros', 'somente_admins')),
    dono_pessoa         TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    cota_bytes          INTEGER CHECK (cota_bytes IS NULL OR cota_bytes > 0),
    arquivada_em        INTEGER,
    arquivada_por       TEXT,
    etag                TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_areas_arquivada ON areas(arquivada, nome);

CREATE TRIGGER IF NOT EXISTS trg_areas_ultima_ativa_upd
BEFORE UPDATE OF arquivada ON areas
WHEN OLD.arquivada = 0 AND NEW.arquivada = 1
 AND (SELECT COUNT(*) FROM areas WHERE arquivada = 0 AND id != OLD.id) = 0
BEGIN
    SELECT RAISE(ABORT, 'area.ultima_ativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_areas_ultima_ativa_del
BEFORE DELETE ON areas
WHEN OLD.arquivada = 0
 AND (SELECT COUNT(*) FROM areas WHERE arquivada = 0 AND id != OLD.id) = 0
BEGIN
    SELECT RAISE(ABORT, 'area.ultima_ativa');
END;

CREATE TABLE IF NOT EXISTS areas_membros (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    papel_area          TEXT NOT NULL CHECK (papel_area IN ('administrador', 'operador', 'somente_leitura')),
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    notificacoes_ativas INTEGER NOT NULL DEFAULT 1 CHECK (notificacoes_ativas IN (0, 1)),
    PRIMARY KEY (area_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_areas_membros_pessoa ON areas_membros(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_areas_membros_bloqueia_so_apps_ins
BEFORE INSERT ON areas_membros
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'area.so_apps_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_areas_membros_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON areas_membros
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'area.so_apps_proibido');
END;

CREATE TABLE IF NOT EXISTS nos_usuarios_so (
    no_id               TEXT PRIMARY KEY CHECK (length(no_id) BETWEEN 1 AND 128),
    dono_pessoa         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    usuario_so_fixado   TEXT NOT NULL CHECK (length(usuario_so_fixado) BETWEEN 1 AND 64),
    uid_so_fixado       INTEGER CHECK (uid_so_fixado IS NULL OR uid_so_fixado >= 1000),
    sistema_op          TEXT NOT NULL CHECK (sistema_op IN ('linux', 'windows', 'macos')),
    impressao_chave_no  TEXT NOT NULL,
    pareado_em          INTEGER NOT NULL,
    revogado_em         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_nos_uso_dono ON nos_usuarios_so(dono_pessoa, revogado_em);

CREATE TRIGGER IF NOT EXISTS trg_nos_usuario_so_imutavel
BEFORE UPDATE OF usuario_so_fixado, uid_so_fixado ON nos_usuarios_so
WHEN NEW.usuario_so_fixado != OLD.usuario_so_fixado
  OR COALESCE(NEW.uid_so_fixado, -1) != COALESCE(OLD.uid_so_fixado, -1)
BEGIN
    SELECT RAISE(ABORT, 'no.usuario_so_imutavel');
END;

CREATE TABLE IF NOT EXISTS nos_autorizados_so (
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    autorizado_por      TEXT NOT NULL,
    autorizado_em       INTEGER NOT NULL,
    PRIMARY KEY (no_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_nos_aut_pessoa ON nos_autorizados_so(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_nos_autorizados_isolamento_a7
BEFORE INSERT ON nos_autorizados_so
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND c.escopo_acesso = 'completo'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (c.usuario_so IS NOT NULL AND c.usuario_so = n.usuario_so_fixado)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_autorizados_isolamento_a7_upd
BEFORE UPDATE OF no_id, pessoa ON nos_autorizados_so
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND c.escopo_acesso = 'completo'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (c.usuario_so IS NOT NULL AND c.usuario_so = n.usuario_so_fixado)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixamento_so_apps
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM areas_membros WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM nos_autorizados_so WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM nos_usuarios_so WHERE dono_pessoa = NEW.pessoa AND revogado_em IS NULL)
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_vinculos_residuais');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_ultimo_admin_upd
BEFORE UPDATE OF papel, estado ON auth_contas
WHEN OLD.papel = 'administrador' AND OLD.estado = 'ativa'
 AND (NEW.papel != 'administrador' OR NEW.estado != 'ativa')
 AND (SELECT COUNT(*) FROM auth_contas
       WHERE papel = 'administrador' AND estado = 'ativa' AND pessoa != OLD.pessoa) = 0
BEGIN
    SELECT RAISE(ABORT, 'conta.ultimo_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_ultimo_admin_del
BEFORE DELETE ON auth_contas
WHEN OLD.papel = 'administrador' AND OLD.estado = 'ativa'
 AND (SELECT COUNT(*) FROM auth_contas
       WHERE papel = 'administrador' AND estado = 'ativa' AND pessoa != OLD.pessoa) = 0
BEGIN
    SELECT RAISE(ABORT, 'conta.ultimo_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_totp_antireplay
BEFORE UPDATE OF totp_ultimo_passo ON auth_contas
WHEN NEW.totp_ativo = 1
 AND OLD.totp_ultimo_passo IS NOT NULL
 AND (NEW.totp_ultimo_passo IS NULL OR NEW.totp_ultimo_passo <= OLD.totp_ultimo_passo)
BEGIN
    SELECT RAISE(ABORT, 'totp.replay_bloqueado');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_versao_monotonica
BEFORE UPDATE OF versao_seguranca, epoca_aparelhos ON auth_contas
WHEN NEW.versao_seguranca < OLD.versao_seguranca
  OR NEW.epoca_aparelhos < OLD.epoca_aparelhos
BEGIN
    SELECT RAISE(ABORT, 'conta.versao_regressiva');
END;

CREATE TABLE IF NOT EXISTS auth_passkeys (
    id                  TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    credencial_id_b64   TEXT NOT NULL UNIQUE CHECK (length(credencial_id_b64) BETWEEN 16 AND 1024),
    apelido             TEXT NOT NULL CHECK (length(apelido) BETWEEN 1 AND 80),
    passkey_json_enc    TEXT NOT NULL CHECK (passkey_json_enc LIKE 'v2:%'),
    aaguid              TEXT NOT NULL DEFAULT '',
    sign_count          INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    suporta_uv          INTEGER NOT NULL DEFAULT 1 CHECK (suporta_uv IN (0, 1)),
    backup_eligivel     INTEGER NOT NULL DEFAULT 0 CHECK (backup_eligivel IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    ultimo_uso_em       INTEGER,
    revogada_em         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_auth_passkeys_pessoa ON auth_passkeys(pessoa, revogada_em);

CREATE TRIGGER IF NOT EXISTS trg_auth_passkeys_sign_count
BEFORE UPDATE OF sign_count ON auth_passkeys
WHEN OLD.sign_count > 0 AND NEW.sign_count <= OLD.sign_count
BEGIN
    SELECT RAISE(ABORT, 'passkey.contador_clonagem');
END;

CREATE TABLE IF NOT EXISTS auth_codigos_recuperacao (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    lote_id             TEXT NOT NULL CHECK (length(lote_id) BETWEEN 8 AND 64),
    sal_b64             TEXT NOT NULL CHECK (length(sal_b64) >= 16),
    codigo_hash         TEXT NOT NULL UNIQUE CHECK (length(codigo_hash) >= 64),
    criado_em           INTEGER NOT NULL,
    usado_em            INTEGER,
    revogado_em         INTEGER,
    CHECK (usado_em IS NULL OR revogado_em IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_auth_cod_rec_pessoa ON auth_codigos_recuperacao(pessoa, usado_em, revogado_em);

CREATE TABLE IF NOT EXISTS auth_desafios (
    id                      TEXT PRIMARY KEY CHECK (length(id) >= 32),
    tipo                    TEXT NOT NULL CHECK (tipo IN (
                                'pre_2fa_web',
                                'pre_2fa_primeira_entrada',
                                'webauthn_registro',
                                'webauthn_login',
                                'admin_nivel3',
                                'titular_reauth'
                            )),
    pessoa                  TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    aparelho_origem_id      TEXT,
    sessao_web_hash         TEXT,
    origem_http             TEXT NOT NULL DEFAULT '',
    ip_prefixo              TEXT NOT NULL DEFAULT '',
    acao_codigo             TEXT,
    acao_hash_sha256        TEXT CHECK (acao_hash_sha256 IS NULL OR length(acao_hash_sha256) = 64),
    resumo_canonico_json    TEXT NOT NULL DEFAULT '{}',
    estado_webauthn_enc     TEXT CHECK (estado_webauthn_enc IS NULL OR estado_webauthn_enc LIKE 'v2:%'),
    tentativas              INTEGER NOT NULL DEFAULT 0 CHECK (tentativas BETWEEN 0 AND 5),
    estado                  TEXT NOT NULL DEFAULT 'aberto'
                            CHECK (estado IN ('aberto', 'consumido', 'queimado', 'expirado')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 300),
    CHECK (tipo NOT IN ('admin_nivel3', 'titular_reauth', 'webauthn_registro', 'webauthn_login')
           OR expira_em <= criado_em + 120),
    CHECK (tipo NOT IN ('admin_nivel3', 'titular_reauth')
           OR (pessoa IS NOT NULL AND acao_codigo IS NOT NULL AND acao_hash_sha256 IS NOT NULL)),
    CHECK (tipo NOT IN ('pre_2fa_web', 'webauthn_registro') OR pessoa IS NOT NULL),
    CHECK (estado != 'consumido' OR consumido_em IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_auth_desafios_expira ON auth_desafios(expira_em);
CREATE INDEX IF NOT EXISTS idx_auth_desafios_pessoa ON auth_desafios(pessoa, tipo, estado);

CREATE TABLE IF NOT EXISTS auth_recuperacao_senha (
    id                  TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    token_hash          TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    origem              TEXT NOT NULL CHECK (origem IN ('email_proprio', 'link_admin', 'cli_maquina')),
    criado_por          TEXT,
    ip_solicitante      TEXT NOT NULL DEFAULT '',
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    consumido_em        INTEGER,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 3600),
    CHECK (consumido_em IS NULL OR revogado_em IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_auth_rec_senha_pessoa ON auth_recuperacao_senha(pessoa, expira_em);

CREATE TABLE IF NOT EXISTS auth_convites (
    id                  TEXT PRIMARY KEY,
    tipo                TEXT NOT NULL CHECK (tipo IN ('convite_pessoa', 'primeiro_admin')),
    email               TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 254 AND instr(email, '@') > 1),
    nome_sugerido       TEXT NOT NULL CHECK (length(nome_sugerido) BETWEEN 1 AND 120),
    papel               TEXT NOT NULL CHECK (papel IN ('administrador', 'usuario')),
    escopo_acesso       TEXT NOT NULL DEFAULT 'completo' CHECK (escopo_acesso IN ('completo', 'so_apps')),
    usuario_so_sugerido TEXT CHECK (usuario_so_sugerido IS NULL OR (length(usuario_so_sugerido) BETWEEN 2 AND 32 AND usuario_so_sugerido != 'root')),
    areas_json          TEXT NOT NULL DEFAULT '[]',
    apps_json           TEXT NOT NULL DEFAULT '[]',
    token_hash          TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    desafio_n3_id       TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash     TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    criado_por          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    aceito_em           INTEGER,
    cancelado_em        INTEGER,
    CHECK (papel != 'administrador' OR escopo_acesso = 'completo'),
    CHECK (escopo_acesso != 'so_apps' OR usuario_so_sugerido IS NULL),
    CHECK (tipo != 'convite_pessoa' OR desafio_n3_hash IS NOT NULL),
    CHECK (tipo != 'primeiro_admin' OR (papel = 'administrador' AND expira_em <= criado_em + 3600)),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 604800),
    CHECK (aceito_em IS NULL OR cancelado_em IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_auth_convites_email ON auth_convites(email, expira_em);

CREATE TABLE IF NOT EXISTS sessoes_web (
    sessao_hash             TEXT PRIMARY KEY CHECK (length(sessao_hash) = 64),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    versao_seguranca        INTEGER NOT NULL CHECK (versao_seguranca >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    ip_criacao              TEXT NOT NULL DEFAULT '',
    ip_ultimo               TEXT NOT NULL DEFAULT '',
    ua_resumo               TEXT NOT NULL DEFAULT '',
    mfa_verificado_em       INTEGER,
    mfa_metodo              TEXT CHECK (mfa_metodo IS NULL OR mfa_metodo IN ('totp', 'passkey', 'recuperacao', 'aparelho_lembrado')),
    criado_em               INTEGER NOT NULL,
    ultimo_uso_em           INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    revogada_em             INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 2592000)
);
CREATE INDEX IF NOT EXISTS idx_sessoes_web_pessoa ON sessoes_web(pessoa, revogada_em);
CREATE INDEX IF NOT EXISTS idx_sessoes_web_expira ON sessoes_web(expira_em);

CREATE TABLE IF NOT EXISTS auth_aparelhos_confiaveis (
    token_hash              TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    versao_seguranca        INTEGER NOT NULL CHECK (versao_seguranca >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    ua_resumo               TEXT NOT NULL DEFAULT '',
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    revogado_em             INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 2592000)
);
CREATE INDEX IF NOT EXISTS idx_auth_aparelhos_conf_pessoa ON auth_aparelhos_confiaveis(pessoa, revogado_em);

CREATE TABLE IF NOT EXISTS auth_origens_conhecidas (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    ip_prefixo          TEXT NOT NULL,
    pais                TEXT NOT NULL DEFAULT '',
    ua_familia          TEXT NOT NULL DEFAULT '',
    primeiro_visto_em   INTEGER NOT NULL,
    ultimo_visto_em     INTEGER NOT NULL,
    UNIQUE (pessoa, ip_prefixo, ua_familia)
);
CREATE INDEX IF NOT EXISTS idx_auth_origens_pessoa ON auth_origens_conhecidas(pessoa, ultimo_visto_em);

CREATE TABLE IF NOT EXISTS auth_tentativas_conta (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    rota_grupo          TEXT NOT NULL CHECK (rota_grupo IN ('primeira_entrada_24h', 'recuperar_senha_1h', 'pareamento_15m')),
    janela_inicio_em    INTEGER NOT NULL,
    falhas              INTEGER NOT NULL DEFAULT 0 CHECK (falhas >= 0),
    bloqueado_ate       INTEGER,
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, rota_grupo)
);

CREATE TABLE IF NOT EXISTS sessoes_dispositivo (
    aparelho_id             TEXT PRIMARY KEY,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    plataforma              TEXT NOT NULL CHECK (plataforma IN ('desktop_win', 'desktop_mac', 'desktop_linux', 'ios', 'android', 'web_pwa')),
    chave_publica           TEXT NOT NULL UNIQUE,
    algoritmo_chave         TEXT NOT NULL CHECK (algoritmo_chave IN ('ed25519', 'p256')),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('leitura', 'operacao', 'admin')),
    versao_seguranca        INTEGER NOT NULL CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    criado_em               INTEGER NOT NULL,
    ultimo_uso_em           INTEGER NOT NULL,
    ultimo_ip               TEXT NOT NULL DEFAULT '',
    revogado_em             INTEGER,
    motivo_revogacao        TEXT
);
CREATE INDEX IF NOT EXISTS idx_sdev_pessoa ON sessoes_dispositivo(pessoa, revogado_em);

CREATE TRIGGER IF NOT EXISTS trg_sdev_admin_ins
BEFORE INSERT ON sessoes_dispositivo
WHEN NEW.escopo = 'admin'
 AND NOT EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND papel = 'administrador')
BEGIN
    SELECT RAISE(ABORT, 'aparelho.escopo_admin_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_sdev_admin_upd
BEFORE UPDATE OF escopo, pessoa ON sessoes_dispositivo
WHEN NEW.escopo = 'admin'
 AND NOT EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND papel = 'administrador')
BEGIN
    SELECT RAISE(ABORT, 'aparelho.escopo_admin_proibido');
END;

CREATE TABLE IF NOT EXISTS aparelhos_tokens_acesso (
    token_hash          TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    familia_id          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 900)
);
CREATE INDEX IF NOT EXISTS idx_ap_at_aparelho ON aparelhos_tokens_acesso(aparelho_id, revogado_em);

CREATE TABLE IF NOT EXISTS aparelhos_tokens_refresh (
    token_hash          TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    familia_id          TEXT NOT NULL,
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    sucessor_hash       TEXT CHECK (sucessor_hash IS NULL OR length(sucessor_hash) = 64),
    criado_em           INTEGER NOT NULL,
    usado_em            INTEGER,
    expira_em           INTEGER NOT NULL,
    teto_absoluto_em    INTEGER NOT NULL,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 2592000),
    CHECK (teto_absoluto_em > criado_em AND teto_absoluto_em <= criado_em + 7776000)
);
CREATE INDEX IF NOT EXISTS idx_ap_rt_familia  ON aparelhos_tokens_refresh(familia_id, revogado_em);
CREATE INDEX IF NOT EXISTS idx_ap_rt_aparelho ON aparelhos_tokens_refresh(aparelho_id, revogado_em);

CREATE TABLE IF NOT EXISTS aparelhos_tokens_avisos (
    token_hash          TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em)
);
CREATE INDEX IF NOT EXISTS idx_ap_av_aparelho ON aparelhos_tokens_avisos(aparelho_id, revogado_em);

CREATE TABLE IF NOT EXISTS aparelhos_pareamento_desafios (
    desafio_id              TEXT PRIMARY KEY CHECK (length(desafio_id) >= 32),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    segredo_hash            TEXT NOT NULL UNIQUE CHECK (length(segredo_hash) = 64),
    indice_publico          TEXT NOT NULL UNIQUE CHECK (length(indice_publico) = 4),
    codigo_curto_hash       TEXT NOT NULL CHECK (length(codigo_curto_hash) = 64),
    compromisso_hash        TEXT CHECK (compromisso_hash IS NULL OR length(compromisso_hash) = 64),
    tentativas              INTEGER NOT NULL DEFAULT 0 CHECK (tentativas BETWEEN 0 AND 5),
    divergencias_sas        INTEGER NOT NULL DEFAULT 0 CHECK (divergencias_sas BETWEEN 0 AND 3),
    estado                  TEXT NOT NULL DEFAULT 'aberto'
                            CHECK (estado IN ('aberto', 'comprometido', 'aguardando_confirmacao', 'confirmado', 'recusado', 'queimado')),
    sas                     TEXT CHECK (sas IS NULL OR length(sas) = 4),
    chave_publica_pendente  TEXT,
    algoritmo_pendente      TEXT CHECK (algoritmo_pendente IS NULL OR algoritmo_pendente IN ('ed25519', 'p256')),
    nome_pendente           TEXT,
    plataforma_pendente     TEXT CHECK (plataforma_pendente IS NULL OR plataforma_pendente IN ('desktop_win', 'desktop_mac', 'desktop_linux', 'ios', 'android', 'web_pwa')),
    escopo_pendente         TEXT CHECK (escopo_pendente IS NULL OR escopo_pendente IN ('leitura', 'operacao', 'admin')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 120)
);
CREATE INDEX IF NOT EXISTS idx_ap_par_expira ON aparelhos_pareamento_desafios(expira_em);
CREATE INDEX IF NOT EXISTS idx_ap_par_pessoa ON aparelhos_pareamento_desafios(pessoa, estado);

CREATE TABLE IF NOT EXISTS pessoas_apps_acesso (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    app_slug            TEXT NOT NULL CHECK (length(app_slug) BETWEEN 1 AND 32 AND app_slug = lower(app_slug)),
    papel_app           TEXT NOT NULL CHECK (papel_app IN ('administrador', 'operador', 'leitura', 'sem_acesso')),
    concedido_por       TEXT NOT NULL,
    concedido_em        INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, app_slug)
);
CREATE INDEX IF NOT EXISTS idx_pessoas_apps_slug ON pessoas_apps_acesso(app_slug, papel_app);

CREATE TABLE IF NOT EXISTS ajudante_operacoes (
    id_operacao                 TEXT PRIMARY KEY CHECK (length(id_operacao) BETWEEN 16 AND 128),
    origem_autorizacao          TEXT NOT NULL DEFAULT 'nivel3_direto'
                                CHECK (origem_autorizacao IN (
                                    'nivel3_direto',
                                    'convite',
                                    'vigia_saude_warp',
                                    'admin_sessao',
                                    'vigia_rede'
                                )),
    convite_id                  TEXT REFERENCES auth_convites(id) ON DELETE RESTRICT,
    acao                        TEXT NOT NULL CHECK (acao IN (
                                    'usuario_criar',
                                    'usuario_suspender',
                                    'usuario_reativar',
                                    'area_criar_ou_arquivar',
                                    'area_aplicar_acessos',
                                    'app_unidade_gerir',
                                    'pacote_instalar_allowlist',
                                    'atualizacao_aplicar_assinada',
                                    'isolamento_conferir',
                                    'proxy_warp_iniciar',
                                    'proxy_warp_parar',
                                    'proxy_warp_reiniciar',
                                    'proxy_warp_recadastrar',
                                    'navegador_runtime_instalar',
                                    'navegador_runtime_atualizar',
                                    'receita_aplicar',
                                    'borda_endereco_gerir',
                                    'rede_politica',
                                    'rede_bloqueio_delta',
                                    'rede_bloqueio_auto',
                                    'rede_unidades_contadas',
                                    'rede_confirmar',
                                    'rede_reverter',
                                    'rede_ler'
                                )),
    solicitante_pessoa          TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id               TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash             TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    alvo                        TEXT NOT NULL CHECK (length(alvo) BETWEEN 1 AND 128),
    parametros_sanitizados_json TEXT NOT NULL DEFAULT '{}',
    estado                      TEXT NOT NULL DEFAULT 'pendente'
                                CHECK (estado IN ('pendente', 'executando', 'concluida', 'recusada', 'falhou')),
    codigo_erro                 TEXT,
    resumo_sanitizado           TEXT NOT NULL DEFAULT '',
    duracao_ms                  INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    criado_em                   INTEGER NOT NULL,
    concluido_em                INTEGER,
    CHECK (origem_autorizacao != 'convite'
           OR (convite_id IS NOT NULL AND acao IN ('usuario_criar', 'area_aplicar_acessos'))),
    CHECK (origem_autorizacao != 'vigia_saude_warp'
           OR acao IN ('proxy_warp_reiniciar', 'proxy_warp_recadastrar')),
    CHECK (origem_autorizacao != 'vigia_rede'
           OR acao = 'rede_bloqueio_auto'),
    CHECK (origem_autorizacao != 'admin_sessao'
           OR acao IN ('rede_politica', 'rede_bloqueio_delta', 'rede_confirmar', 'rede_reverter', 'rede_ler')),
    CHECK ((solicitante_pessoa IS NULL) = (origem_autorizacao IN ('vigia_rede', 'vigia_saude_warp'))),
    CHECK (desafio_n3_hash IS NOT NULL OR origem_autorizacao IN ('admin_sessao', 'vigia_rede', 'vigia_saude_warp'))
);
CREATE INDEX IF NOT EXISTS idx_ajudante_ops_criado ON ajudante_operacoes(criado_em);
CREATE INDEX IF NOT EXISTS idx_ajudante_ops_acao   ON ajudante_operacoes(acao, estado);
CREATE INDEX IF NOT EXISTS idx_ajudante_ops_conv   ON ajudante_operacoes(convite_id) WHERE convite_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS backup_config (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    habilitado          INTEGER NOT NULL DEFAULT 0 CHECK (habilitado IN (0, 1)),
    provedor            TEXT NOT NULL DEFAULT 'r2_s3' CHECK (provedor IN ('r2_s3')),
    endpoint_url        TEXT NOT NULL DEFAULT ''
                        CHECK (endpoint_url = '' OR (endpoint_url LIKE 'https://%' AND instr(endpoint_url, '@') = 0)),
    bucket              TEXT NOT NULL DEFAULT '',
    prefixo             TEXT NOT NULL DEFAULT 'nucleo/',
    credenciais_enc     TEXT CHECK (credenciais_enc IS NULL OR credenciais_enc LIKE 'v2:%'),
    retencao_diarios    INTEGER NOT NULL DEFAULT 14 CHECK (retencao_diarios BETWEEN 1 AND 90),
    retencao_semanais   INTEGER NOT NULL DEFAULT 8  CHECK (retencao_semanais BETWEEN 0 AND 52),
    retencao_mensais    INTEGER NOT NULL DEFAULT 6  CHECK (retencao_mensais BETWEEN 0 AND 36),
    horario_cron        TEXT NOT NULL DEFAULT '0 4 * * *',
    ultimo_teste_em     INTEGER,
    etag                TEXT NOT NULL DEFAULT '',
    atualizado_em       INTEGER NOT NULL,
    CHECK (habilitado = 0 OR (endpoint_url != '' AND bucket != '' AND credenciais_enc IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS backup_execucoes (
    backup_id               TEXT PRIMARY KEY CHECK (length(backup_id) BETWEEN 12 AND 64),
    tipo                    TEXT NOT NULL CHECK (tipo IN ('automatico', 'manual', 'pre_migracao', 'pre_atualizacao')),
    estado                  TEXT NOT NULL DEFAULT 'rodando' CHECK (estado IN ('rodando', 'ok', 'falhou')),
    manifesto_sha256        TEXT CHECK (manifesto_sha256 IS NULL OR length(manifesto_sha256) = 64),
    manifesto_hmac          TEXT CHECK (manifesto_hmac IS NULL OR length(manifesto_hmac) = 64),
    tamanho_cifrado_bytes   INTEGER CHECK (tamanho_cifrado_bytes IS NULL OR tamanho_cifrado_bytes >= 0),
    bancos_qtd              INTEGER NOT NULL DEFAULT 0 CHECK (bancos_qtd >= 0),
    duracao_ms              INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    iniciado_por            TEXT NOT NULL,
    iniciado_em             INTEGER NOT NULL,
    concluido_em            INTEGER,
    erro_sanitizado         TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_exec_inicio ON backup_execucoes(iniciado_em);

CREATE TABLE IF NOT EXISTS diario_seguranca_a5 (
    seq                     INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_tipo             TEXT NOT NULL CHECK (evento_tipo IN (
                                'revogar_aparelho',
                                'revogar_todos_aparelhos',
                                'revogar_sessao_web',
                                'trocar_senha',
                                'alterar_2fa',
                                'alterar_papel',
                                'suspender_conta',
                                'alterar_escopo_acesso'
                            )),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    alvo_id                 TEXT NOT NULL DEFAULT '',
    nova_versao_seguranca   INTEGER CHECK (nova_versao_seguranca IS NULL OR nova_versao_seguranca >= 1),
    nova_epoca_aparelhos    INTEGER CHECK (nova_epoca_aparelhos IS NULL OR nova_epoca_aparelhos >= 1),
    payload_canonico_json   TEXT NOT NULL,
    cadeia_hmac_sha256      TEXT NOT NULL CHECK (length(cadeia_hmac_sha256) = 64),
    criado_em               INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_diario_a5_criado ON diario_seguranca_a5(criado_em);
CREATE INDEX IF NOT EXISTS idx_diario_a5_pessoa ON diario_seguranca_a5(pessoa, seq);

CREATE TRIGGER IF NOT EXISTS trg_diario_a5_imutavel_upd
BEFORE UPDATE ON diario_seguranca_a5
BEGIN
    SELECT RAISE(ABORT, 'diario_a5.somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_diario_a5_imutavel_del
BEFORE DELETE ON diario_seguranca_a5
BEGIN
    SELECT RAISE(ABORT, 'diario_a5.somente_acrescimo');
END;

CREATE TABLE IF NOT EXISTS oidc_estados (
    state_hash              TEXT PRIMARY KEY CHECK (length(state_hash) = 64),
    nonce_hash              TEXT NOT NULL CHECK (length(nonce_hash) = 64),
    code_challenge_s256     TEXT NOT NULL CHECK (length(code_challenge_s256) BETWEEN 43 AND 128),
    metodo_pkce             TEXT NOT NULL DEFAULT 'S256' CHECK (metodo_pkce = 'S256'),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 300)
);
CREATE INDEX IF NOT EXISTS idx_oidc_estados_expira ON oidc_estados(expira_em);

CREATE TABLE IF NOT EXISTS eventos_outbox (
    seq_global          INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_id           INTEGER,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_pendente ON eventos_outbox(seq_global) WHERE copiado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_copiado  ON eventos_outbox(copiado_em) WHERE copiado_em IS NOT NULL;
"#;

/// DDL canônico do Caderno 3 (`C3-02.2`, §7.2) para `eventos.db` (idempotente `2x`, zero `redb`).
pub const DDL_EVENTOS_C3: &str = r#"
-- =============================================================================
-- CADERNO-3 §7.2 (C3-02.2) · Esquema SQLite Append-Only em eventos.db
-- =============================================================================

CREATE TABLE IF NOT EXISTS registro (
    id          INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    email       TEXT NOT NULL,
    via         TEXT NOT NULL,
    acao        TEXT NOT NULL,
    alvo        TEXT NOT NULL DEFAULT '',
    detalhe     TEXT NOT NULL DEFAULT '',
    em          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS registro_em ON registro(em);

CREATE TRIGGER IF NOT EXISTS trg_registro_imutavel_upd
BEFORE UPDATE ON registro
BEGIN
    SELECT RAISE(ABORT, 'auditoria.registro_somente_acrescimo');
END;

CREATE TABLE IF NOT EXISTS eventos_consumo (
    seq_global      INTEGER PRIMARY KEY,
    evento_id       INTEGER UNIQUE,
    sessao_id       TEXT NOT NULL DEFAULT '',
    no_id           TEXT NOT NULL DEFAULT '',
    area_id         TEXT NOT NULL DEFAULT '',
    pessoa          TEXT NOT NULL DEFAULT '',
    nome            TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora            TEXT NOT NULL DEFAULT '',
    envelope_json   TEXT NOT NULL,
    tamanho_bytes   INTEGER NOT NULL DEFAULT 0 CHECK (tamanho_bytes >= 0),
    criado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ev_consumo_sessao_ev  ON eventos_consumo(sessao_id, evento_id) WHERE sessao_id != '' AND evento_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ev_consumo_sessao_seq ON eventos_consumo(sessao_id, seq_global) WHERE sessao_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_no_seq     ON eventos_consumo(no_id, seq_global) WHERE no_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_area_seq   ON eventos_consumo(area_id, seq_global) WHERE area_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_criado     ON eventos_consumo(criado_em, seq_global);

CREATE TABLE IF NOT EXISTS eventos_consumo_meta (
    id                          INTEGER PRIMARY KEY CHECK (id = 1),
    total_bytes                 INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    total_linhas                INTEGER NOT NULL DEFAULT 0 CHECK (total_linhas >= 0),
    ultimo_evento_id            INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_evento_id >= 0),
    ultimo_auditoria_outbox_id  INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_auditoria_outbox_id >= 0)
);

INSERT INTO eventos_consumo_meta (id, total_bytes, total_linhas, ultimo_evento_id, ultimo_auditoria_outbox_id)
VALUES (1, 0, 0, 0, 0)
ON CONFLICT(id) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_meta_ins
AFTER INSERT ON eventos_consumo
BEGIN
    UPDATE eventos_consumo_meta
       SET total_bytes = total_bytes + NEW.tamanho_bytes,
           total_linhas = total_linhas + 1,
           ultimo_evento_id = CASE
               WHEN NEW.evento_id IS NOT NULL AND NEW.evento_id > ultimo_evento_id THEN NEW.evento_id
               ELSE ultimo_evento_id
           END
     WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_meta_del
AFTER DELETE ON eventos_consumo
BEGIN
    UPDATE eventos_consumo_meta
       SET total_bytes = CASE
               WHEN total_bytes >= OLD.tamanho_bytes THEN total_bytes - OLD.tamanho_bytes
               ELSE 0
           END,
           total_linhas = CASE
               WHEN total_linhas > 0 THEN total_linhas - 1
               ELSE 0
           END
     WHERE id = 1;
END;

CREATE TABLE IF NOT EXISTS push_entregas (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    inscricao_id    TEXT NOT NULL,
    pessoa          TEXT NOT NULL,
    canal           TEXT NOT NULL CHECK (canal IN ('apns', 'fcm', 'web_push')),
    categoria       TEXT NOT NULL CHECK (categoria IN ('duvida', 'permissao', 'aviso', 'entrega', 'leitura')),
    ref_opaca       TEXT NOT NULL CHECK (length(ref_opaca) >= 16),
    estado          TEXT NOT NULL CHECK (estado IN ('enviado', 'falha_temporaria', 'removido_410', 'suprimido')),
    codigo_http     INTEGER,
    criado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_entregas_criado ON push_entregas(criado_em);
CREATE INDEX IF NOT EXISTS idx_push_entregas_pessoa ON push_entregas(pessoa, criado_em);
"#;

/// Consultas estáticas de contagem de linhas das tabelas C3 (zero interpolação SQL).
const CONTAGENS_TABELAS_NUCLEO_C3: &[(&str, &str)] = &[
    (
        "auth_instalacao_estado",
        "SELECT COUNT(*) FROM auth_instalacao_estado",
    ),
    ("auth_contas", "SELECT COUNT(*) FROM auth_contas"),
    ("auth_passkeys", "SELECT COUNT(*) FROM auth_passkeys"),
    (
        "auth_codigos_recuperacao",
        "SELECT COUNT(*) FROM auth_codigos_recuperacao",
    ),
    ("auth_desafios", "SELECT COUNT(*) FROM auth_desafios"),
    (
        "auth_recuperacao_senha",
        "SELECT COUNT(*) FROM auth_recuperacao_senha",
    ),
    ("auth_convites", "SELECT COUNT(*) FROM auth_convites"),
    ("sessoes_web", "SELECT COUNT(*) FROM sessoes_web"),
    (
        "auth_aparelhos_confiaveis",
        "SELECT COUNT(*) FROM auth_aparelhos_confiaveis",
    ),
    (
        "auth_origens_conhecidas",
        "SELECT COUNT(*) FROM auth_origens_conhecidas",
    ),
    (
        "auth_tentativas_conta",
        "SELECT COUNT(*) FROM auth_tentativas_conta",
    ),
    (
        "sessoes_dispositivo",
        "SELECT COUNT(*) FROM sessoes_dispositivo",
    ),
    (
        "aparelhos_tokens_acesso",
        "SELECT COUNT(*) FROM aparelhos_tokens_acesso",
    ),
    (
        "aparelhos_tokens_refresh",
        "SELECT COUNT(*) FROM aparelhos_tokens_refresh",
    ),
    (
        "aparelhos_tokens_avisos",
        "SELECT COUNT(*) FROM aparelhos_tokens_avisos",
    ),
    (
        "aparelhos_pareamento_desafios",
        "SELECT COUNT(*) FROM aparelhos_pareamento_desafios",
    ),
    ("areas", "SELECT COUNT(*) FROM areas"),
    ("areas_membros", "SELECT COUNT(*) FROM areas_membros"),
    (
        "pessoas_apps_acesso",
        "SELECT COUNT(*) FROM pessoas_apps_acesso",
    ),
    ("nos_usuarios_so", "SELECT COUNT(*) FROM nos_usuarios_so"),
    (
        "nos_autorizados_so",
        "SELECT COUNT(*) FROM nos_autorizados_so",
    ),
    (
        "ajudante_operacoes",
        "SELECT COUNT(*) FROM ajudante_operacoes",
    ),
    ("backup_config", "SELECT COUNT(*) FROM backup_config"),
    ("backup_execucoes", "SELECT COUNT(*) FROM backup_execucoes"),
    (
        "diario_seguranca_a5",
        "SELECT COUNT(*) FROM diario_seguranca_a5",
    ),
    ("oidc_estados", "SELECT COUNT(*) FROM oidc_estados"),
    ("eventos_outbox", "SELECT COUNT(*) FROM eventos_outbox"),
];

const COLUNAS_CANONICAS_AREAS_C3: &[&str] = &[
    "descricao",
    "cor",
    "grupo_so",
    "politica_acesso",
    "dono_pessoa",
    "cota_bytes",
    "arquivada_em",
    "arquivada_por",
    "etag",
];

/// Chaves JSON redigidas automaticamente na auditoria (`eventos.db`) para impedir vazamento de segredos.
const CHAVES_SEGREDOS_AUDITORIA: &[&str] = &[
    "senha",
    "password",
    "token",
    "secret",
    "segredo",
    "totp",
    "chave_backup",
    "chave_mestra",
    "api_key",
    "apikey",
    "access_key",
    "code_verifier",
    "passkey_json",
    "credenciais",
    "codigo_recuperacao",
    "otpauth",
    "authorization",
    "cookie",
    "private_key",
    "chave_privada",
];

// =========================================================================
// Abertura segura do pool SQLite + aplicação idempotente (2x) dos DDLs
// =========================================================================

/// Abre pool `sqlx::SqlitePool` configurado conforme `C3-02` (`WAL`, `busy_timeout = 10 s`,
/// `PRAGMA foreign_keys = ON`, `PRAGMA recursive_triggers = ON`) com `.after_release` descartando
/// conexões que ainda estejam com transação aberta (blindagem `sqlx-sqlite 0.8.6`).
pub async fn abrir_pool_sqlite_c3(caminho: &Path, max_conexoes: u32) -> Result<SqlitePool, ErroC3> {
    let opcoes = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(10))
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");

    SqlitePoolOptions::new()
        .max_connections(max_conexoes.max(1))
        .after_release(|conn, _| {
            Box::pin(async move {
                if sqlx::Connection::is_in_transaction(conn) {
                    sqlx::Connection::ping(conn).await?;
                }
                Ok(!sqlx::Connection::is_in_transaction(conn))
            })
        })
        .connect_with(opcoes)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "abrir_pool_sqlite_c3"))
}

/// Garante `PRAGMA foreign_keys = ON` e `PRAGMA recursive_triggers = ON` fora de transação.
async fn preparar_pragmas_conexao(conn: &mut SqliteConnection) -> Result<(), ErroC3> {
    sqlx::Executor::execute(
        &mut *conn,
        sqlx::raw_sql("PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;"),
    )
    .await
    .map_err(|e| mapear_erro_sqlite(e, "pragmas_conexao"))?;
    Ok(())
}

/// Desfecho explícito de transação `BEGIN IMMEDIATE` quando um caminho de erro de domínio
/// precisa confirmar efeitos de segurança (ex.: revogar passkey clonada, expirar/contar desafio)
/// antes de retornar `Err`.
enum DesfechoTxC3<T> {
    Confirmar(Result<T, ErroC3>),
    Reverter(ErroC3),
}

/// Executa bloco assíncrono em transação exclusiva `BEGIN IMMEDIATE` protegida por
/// [`GuardaTxImediata`] (`Send`-safe sob `tokio::spawn` e resiliente a cancelamento/`Drop` mesmo
/// em pools externos sem `.after_release`), suportando desfecho explícito [`DesfechoTxC3`].
macro_rules! tx_imediata_desfecho_c3 {
    ($pool:expr, $ctx:expr, |$tx:ident| $corpo:expr) => {{
        let mut __guarda: GuardaTxImediata = adquirir_conexao_tx_limpa($pool)
            .await
            .map_err(|e| mapear_erro_sqlite(e, concat!($ctx, ".acquire")))?;
        preparar_pragmas_conexao(&mut __guarda).await?;
        let mut __tx_fechada_ok = false;
        let __res: Result<_, ErroC3> = {
            let mut __tx: Transaction<'_, sqlx::Sqlite> =
                sqlx::Connection::begin_with(&mut *__guarda, "BEGIN IMMEDIATE")
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, concat!($ctx, ".begin_immediate")))?;
            let __desfecho: Result<DesfechoTxC3<_>, ErroC3> = async {
                let $tx: &mut SqliteConnection = &mut __tx;
                $corpo
            }
            .await;
            match __desfecho {
                Ok(DesfechoTxC3::Confirmar(__resultado)) => {
                    __tx.commit()
                        .await
                        .map_err(|e| mapear_erro_sqlite(e, concat!($ctx, ".commit")))?;
                    __tx_fechada_ok = true;
                    __resultado
                }
                Ok(DesfechoTxC3::Reverter(__erro)) | Err(__erro) => {
                    if __tx.rollback().await.is_ok() {
                        __tx_fechada_ok = true;
                    }
                    Err(__erro)
                }
            }
        };
        if __tx_fechada_ok {
            __guarda.marcar_limpa_se_fora_tx();
        }
        drop(__guarda);
        __res
    }};
    ($pool:expr, $ctx:expr, $lbl:lifetime, |$tx:ident| { $($corpo:tt)* }) => {{
        tx_imediata_desfecho_c3!($pool, $ctx, |$tx| $lbl: { $($corpo)* })
    }};
}

/// Executa bloco assíncrono em transação exclusiva `BEGIN IMMEDIATE` protegida por
/// [`GuardaTxImediata`]: faz `COMMIT` em `Ok`, `ROLLBACK` explícito em `Err` e só devolve a
/// conexão ao pool após confirmar `!is_in_transaction()`.
macro_rules! tx_imediata_c3 {
    ($pool:expr, $ctx:expr, |$tx:ident| $corpo:expr) => {{
        let mut __guarda: GuardaTxImediata = adquirir_conexao_tx_limpa($pool)
            .await
            .map_err(|e| mapear_erro_sqlite(e, concat!($ctx, ".acquire")))?;
        preparar_pragmas_conexao(&mut __guarda).await?;
        let mut __tx_fechada_ok = false;
        let __res: Result<_, ErroC3> = {
            let mut __tx: Transaction<'_, sqlx::Sqlite> =
                sqlx::Connection::begin_with(&mut *__guarda, "BEGIN IMMEDIATE")
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, concat!($ctx, ".begin_immediate")))?;
            let __res_corpo: Result<_, ErroC3> = async {
                let $tx: &mut SqliteConnection = &mut __tx;
                $corpo
            }
            .await;
            match __res_corpo {
                Ok(__valor) => {
                    __tx.commit()
                        .await
                        .map_err(|e| mapear_erro_sqlite(e, concat!($ctx, ".commit")))?;
                    __tx_fechada_ok = true;
                    Ok(__valor)
                }
                Err(__erro) => {
                    if __tx.rollback().await.is_ok() {
                        __tx_fechada_ok = true;
                    }
                    Err(__erro)
                }
            }
        };
        if __tx_fechada_ok {
            __guarda.marcar_limpa_se_fora_tx();
        }
        drop(__guarda);
        __res
    }};
    ($pool:expr, $ctx:expr, $lbl:lifetime, |$tx:ident| { $($corpo:tt)* }) => {{
        tx_imediata_c3!($pool, $ctx, |$tx| $lbl: { $($corpo)* })
    }};
}

/// Recusa o DDL embutido em banco oficial (`PRAGMA user_version != 0` ou tabela sentinela do
/// caminho oficial presente, ver `nucleo_fundacao::esquema::motivo_banco_oficial`): o esquema oficial vem só
/// das migrações versionadas da fundação (`nucleo_fundacao::esquema`). O DDL embutido serve
/// apenas ao caminho de teste isolado (banco vazio).
async fn recusar_ddl_embutido_em_banco_oficial(
    pool: &SqlitePool,
    contexto: &str,
) -> Result<(), ErroC3> {
    let motivo = nucleo_fundacao::esquema::motivo_banco_oficial(pool)
        .await
        .map_err(|e| {
            ErroC3::conflito("esquema.versao_ilegivel", e.to_string()).com_regra("C3-40")
        })?;
    if let Some(motivo) = motivo {
        return Err(ErroC3::conflito(
            "esquema.oficial_sem_ddl_embutido",
            format!(
                "{contexto}: banco do esquema oficial ({motivo}); DDL embutido só vale para teste isolado."
            ),
        )
        .com_regra("C3-40"));
    }
    Ok(())
}

/// Aplica `DDL_NUCLEO_C3` de forma idempotente (`2x`) aplicando `PRAGMA foreign_keys = ON`,
/// `PRAGMA recursive_triggers = ON` e a guarda fail-closed `C3-40.1` contra ordem invertida.
pub async fn aplicar_esquema_nucleo_c3(pool: &SqlitePool) -> Result<(), ErroC3> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_nucleo_c3").await?;
    tx_imediata_c3!(pool, "aplicar_esquema_nucleo_c3", |tx| {
        verificar_guarda_ordem_areas_c3(&mut *tx).await?;
        sqlx::Executor::execute(&mut *tx, sqlx::raw_sql(DDL_NUCLEO_C3))
            .await
            .map_err(|e| mapear_erro_sqlite(e, "aplicar_esquema_nucleo_c3.ddl"))?;
        Ok(())
    })
}

/// Aplica `DDL_EVENTOS_C3` de forma idempotente (`2x`) aplicando `PRAGMA foreign_keys = ON`
/// e `PRAGMA recursive_triggers = ON`.
pub async fn aplicar_esquema_eventos_c3(pool: &SqlitePool) -> Result<(), ErroC3> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_eventos_c3").await?;
    tx_imediata_c3!(pool, "aplicar_esquema_eventos_c3", |tx| {
        sqlx::Executor::execute(&mut *tx, sqlx::raw_sql(DDL_EVENTOS_C3))
            .await
            .map_err(|e| mapear_erro_sqlite(e, "aplicar_esquema_eventos_c3.ddl"))?;
        Ok(())
    })
}

struct PragmaTableInfoLinha {
    name: String,
}
impl_from_row_sqlite!(PragmaTableInfoLinha { name });

struct PragmaFkListLinha {
    table: String,
    from: String,
    to: String,
}
impl_from_row_sqlite!(PragmaFkListLinha { table, from, to });

/// Guarda fail-closed `C3-40.1`: se `areas` já existir sem todas as colunas canônicas do Caderno 3
/// ou `areas_membros` já existir sem FK para `auth_contas(pessoa)`, aborta sem gravar nada.
async fn verificar_guarda_ordem_areas_c3(tx: &mut SqliteConnection) -> Result<(), ErroC3> {
    let cols_areas: Vec<PragmaTableInfoLinha> = sqlx::query_as("PRAGMA table_info('areas')")
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "guarda_areas.table_info"))?;

    if !cols_areas.is_empty() {
        let nomes: HashSet<&str> = cols_areas.iter().map(|c| c.name.as_str()).collect();
        let faltando: Vec<&str> = COLUNAS_CANONICAS_AREAS_C3
            .iter()
            .copied()
            .filter(|c| !nomes.contains(c))
            .collect();
        if !faltando.is_empty() {
            return Err(ErroC3::conflito(
                "migracao.ordem_invalida_areas_incompleta",
                "Tabela areas já existe sem as colunas canônicas do Caderno 3; migração abortada.",
            )
            .com_regra("C3-40.1")
            .com_detalhes(json!({ "colunas_faltando": faltando })));
        }
    }

    let cols_membros: Vec<PragmaTableInfoLinha> =
        sqlx::query_as("PRAGMA table_info('areas_membros')")
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "guarda_areas_membros.table_info"))?;

    if !cols_membros.is_empty() {
        let fks: Vec<PragmaFkListLinha> =
            sqlx::query_as("PRAGMA foreign_key_list('areas_membros')")
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "guarda_areas_membros.fk_list"))?;
        let tem_fk_auth_contas = fks
            .iter()
            .any(|fk| fk.table == "auth_contas" && fk.from == "pessoa" && fk.to == "pessoa");
        if !tem_fk_auth_contas {
            return Err(ErroC3::conflito(
                "migracao.ordem_invalida_areas_incompleta",
                "Tabela areas_membros já existe sem chave estrangeira para auth_contas(pessoa).",
            )
            .com_regra("C3-40.1"));
        }
    }

    Ok(())
}

/// Resultado da verificação de integridade SQLite (`C3-02`, `TC3-33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioIntegridadePool {
    pub integrity_check: String,
    pub foreign_key_erros: usize,
    pub foreign_key_tabelas: Vec<String>,
    pub journal_mode: String,
    pub foreign_keys_ativo: bool,
    pub recursive_triggers_ativo: bool,
}

struct PragmaForeignKeyCheckLinha {
    table: String,
}
impl_from_row_sqlite!(PragmaForeignKeyCheckLinha { table });

/// Executa `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, `journal_mode`, `foreign_keys`
/// e `recursive_triggers` sobre um pool SQLite.
pub async fn verificar_integridade_pool(
    pool: &SqlitePool,
) -> Result<RelatorioIntegridadePool, ErroC3> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|e| mapear_erro_sqlite(e, "integridade.acquire"))?;
    preparar_pragmas_conexao(&mut conn).await?;

    let checks: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "integridade.integrity_check"))?;
    let integrity_check = checks.join("; ");

    let fk_erros: Vec<PragmaForeignKeyCheckLinha> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "integridade.foreign_key_check"))?;
    let foreign_key_tabelas: Vec<String> = fk_erros.into_iter().map(|r| r.table).collect();

    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "integridade.journal_mode"))?;

    let fk_on: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "integridade.foreign_keys"))?;

    let rec_on: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "integridade.recursive_triggers"))?;

    Ok(RelatorioIntegridadePool {
        integrity_check,
        foreign_key_erros: foreign_key_tabelas.len(),
        foreign_key_tabelas,
        journal_mode: journal_mode.to_ascii_lowercase(),
        foreign_keys_ativo: fk_on == 1,
        recursive_triggers_ativo: rec_on == 1,
    })
}

// =========================================================================
// Tipos públicos de persistência (reutilizando enums/DTOs do domínio C3)
// =========================================================================

/// Estado global da instalação (`auth_instalacao_estado`, singleton `id = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoInstalacaoRegistro {
    pub epoca_seguranca_global: u64,
    pub politica_2fa: PoliticaDoisPassos,
    pub modo_instalacao: String,
    pub politica_so_modo: String,
    pub email_envio_habilitado: bool,
    pub email_envio_tipo: Option<String>,
    pub email_envio_remetente: String,
    pub etag: String,
    pub atualizado_em: i64,
}

/// Parâmetros para criação de conta local ou OIDC em `auth_contas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NovaContaC3 {
    pub pessoa: String,
    pub email: String,
    pub nome: String,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    pub estado: EstadoConta,
    pub origem_auth: String,
    pub senha_hash: Option<String>,
    pub usuario_so: Option<String>,
    pub uid_so: Option<u32>,
    pub area_ativa_id: Option<String>,
    pub agora_s: i64,
}

/// Registro persistido em `auth_contas` (sem expor `senha_hash` nem segredos TOTP em `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct ContaAuthRegistro {
    pub pessoa: String,
    pub email: String,
    pub nome: String,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    pub estado: EstadoConta,
    pub origem_auth: String,
    pub senha_hash: Option<String>,
    pub totp_segredo_enc: Option<String>,
    pub totp_ativo: bool,
    pub totp_ultimo_passo: Option<i64>,
    pub totp_pendente_enc: Option<String>,
    pub totp_pendente_expira_em: Option<i64>,
    pub versao_seguranca: u64,
    pub epoca_aparelhos: u64,
    pub usuario_so: Option<String>,
    pub uid_so: Option<u32>,
    pub area_ativa_id: Option<String>,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub desativado_em: Option<i64>,
}

impl std::fmt::Debug for ContaAuthRegistro {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContaAuthRegistro")
            .field("pessoa", &self.pessoa)
            .field("email", &self.email)
            .field("nome", &self.nome)
            .field("papel", &self.papel)
            .field("escopo_acesso", &self.escopo_acesso)
            .field("estado", &self.estado)
            .field("origem_auth", &self.origem_auth)
            .field("tem_senha_hash", &self.senha_hash.is_some())
            .field("totp_ativo", &self.totp_ativo)
            .field("totp_ultimo_passo", &self.totp_ultimo_passo)
            .field("versao_seguranca", &self.versao_seguranca)
            .field("epoca_aparelhos", &self.epoca_aparelhos)
            .field("usuario_so", &self.usuario_so)
            .field("uid_so", &self.uid_so)
            .field("area_ativa_id", &self.area_ativa_id)
            .finish()
    }
}

impl ContaAuthRegistro {
    /// Projeta a conta em [`EstadoContaAuth`] para uso direto com o middleware/confirmador C3.
    pub fn como_estado_auth(
        &self,
        epoca_seguranca_global: u64,
        tem_passkey_ativa: bool,
    ) -> EstadoContaAuth {
        EstadoContaAuth {
            pessoa: self.pessoa.clone(),
            papel: self.papel,
            escopo_acesso: self.escopo_acesso,
            estado: self.estado,
            tipo_ator: TipoAtor::Pessoa,
            versao_seguranca: self.versao_seguranca,
            epoca_aparelhos: self.epoca_aparelhos,
            epoca_seguranca_global,
            totp_ativo: self.totp_ativo,
            tem_passkey: tem_passkey_ativa,
        }
    }
}

/// Tipo fechado de convite (`auth_convites.tipo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoConvite {
    ConvitePessoa,
    PrimeiroAdmin,
}

/// Entrada para persistência de convite (recebe token opaco em [`SegredoTexto`], grava só SHA-256).
#[derive(Clone)]
pub struct NovoConvitePersistir {
    pub id: String,
    pub tipo: TipoConvite,
    pub entrada: EntradaCriarConvite,
    pub token_opaco: SegredoTexto,
    pub desafio_n3_id: Option<String>,
    pub criado_por: String,
    pub agora_s: i64,
}

impl std::fmt::Debug for NovoConvitePersistir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NovoConvitePersistir")
            .field("id", &self.id)
            .field("tipo", &self.tipo)
            .field("email", &self.entrada.email)
            .field("token_opaco", &"[REDACTED]")
            .field("criado_por", &self.criado_por)
            .finish()
    }
}

/// Registro persistido em `auth_convites` (contém somente `token_hash` SHA-256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConviteRegistro {
    pub id: String,
    pub tipo: TipoConvite,
    pub email: String,
    pub nome_sugerido: String,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    pub usuario_so_sugerido: Option<String>,
    pub areas: Vec<AreaConviteEntrada>,
    pub apps: Vec<AppConviteEntrada>,
    pub token_hash: String,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: Option<String>,
    pub criado_por: String,
    pub criado_em: i64,
    pub expira_em: i64,
    pub aceito_em: Option<i64>,
    pub cancelado_em: Option<i64>,
}

/// Resultado do aceite atômico de convite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoAceiteConvite {
    pub convite: ConviteRegistro,
    pub conta: ContaAuthRegistro,
    pub atualizou_conta_provisoria: bool,
}

/// Resultado da revogação em lote com avanço de `versao_seguranca`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoRevogacaoEmLote {
    pub nova_versao_seguranca: u64,
    pub sessoes_web_revogadas: u64,
    pub aparelhos_confiaveis_revogados: u64,
    pub dispositivos_revogados: u64,
}

/// Resultado da revogação global de aparelhos (`epoca_aparelhos += 1`, preservando sessão Web).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoRevogacaoAparelhos {
    pub nova_epoca_aparelhos: u64,
    pub dispositivos_revogados: u64,
}

/// Parâmetros de cadastro de sessão de dispositivo (`sessoes_dispositivo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NovoAparelhoDispositivo {
    pub aparelho_id: String,
    pub pessoa: String,
    pub nome: String,
    pub plataforma: String,
    pub chave_publica: String,
    pub algoritmo_chave: String,
    pub escopo: EscopoAparelho,
    pub versao_seguranca: u64,
    pub epoca_aparelhos: u64,
    pub epoca_seguranca_global: u64,
    pub ip: String,
    pub agora_s: i64,
}

/// Registro persistido em `sessoes_dispositivo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessaoDispositivoRegistro {
    pub aparelho_id: String,
    pub pessoa: String,
    pub nome: String,
    pub plataforma: String,
    pub chave_publica: String,
    pub algoritmo_chave: String,
    pub escopo: EscopoAparelho,
    pub versao_seguranca: u64,
    pub epoca_aparelhos: u64,
    pub epoca_seguranca_global: u64,
    pub criado_em: i64,
    pub ultimo_uso_em: i64,
    pub ultimo_ip: String,
    pub revogado_em: Option<i64>,
    pub motivo_revogacao: Option<String>,
}

/// Pedido de [`RepositorioC3::substituir_membros_area_cas`]: `definir` entra (ou muda de papel),
/// `tirar` sai, e nada acontece se a lista atual não tiver a `etag_esperada` (sem ela, sem CAS:
/// só a remoção pontual do `DELETE` de um membro vai assim).
#[derive(Debug, Clone, Copy)]
pub struct SubstituirMembrosArea<'a> {
    pub area_id: &'a str,
    pub etag_esperada: Option<&'a str>,
    pub definir: &'a [(String, PapelArea)],
    pub tirar: &'a [String],
    pub adicionado_por: &'a str,
    pub agora_s: i64,
}

/// Lista gravada, lida na mesma transação do [`RepositorioC3::substituir_membros_area_cas`]:
/// `(pessoa, papel_area, adicionado_em)` em ordem de `pessoa`, e a `etag_membros` dela.
#[derive(Debug, Clone)]
pub struct MembrosAreaGravados {
    pub etag: String,
    pub membros: Vec<(String, String, i64)>,
}

/// Parâmetros de confirmação de TOTP pendente no banco.
pub struct ParametrosConfirmarTotpDb<'a> {
    pub pessoa: &'a str,
    pub codigo_totp: &'a str,
    pub lote_id: &'a str,
    pub quantidade_codigos: usize,
    pub pepper_mestre: &'a [u8],
    pub preservar_sessao_hash: Option<&'a str>,
    pub agora_s: i64,
}

/// Registro persistido de área (`areas`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AreaRegistro {
    pub id: String,
    pub nome: String,
    pub raiz_rel: String,
    pub arquivada: bool,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub descricao: String,
    pub cor: CorArea,
    pub grupo_so: String,
    pub politica_acesso: PoliticaAcessoArea,
    pub dono_pessoa: Option<String>,
    pub cota_bytes: Option<u64>,
    pub arquivada_em: Option<i64>,
    pub arquivada_por: Option<String>,
    pub etag: String,
}

/// Entrada de registro de nó pareado (`nos_usuarios_so`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NovoNoUsuarioSo {
    pub no_id: String,
    pub dono_pessoa: String,
    pub usuario_so_fixado: String,
    pub uid_so_fixado: Option<u32>,
    pub sistema_op: String,
    pub impressao_chave_no: String,
    pub pareado_em: i64,
}

/// Entrada para registro idempotente de operação do Ajudante (`ajudante_operacoes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NovaOperacaoAjudante {
    pub id_operacao: String,
    pub origem_autorizacao: String,
    pub convite_id: Option<String>,
    pub acao: String,
    pub solicitante_pessoa: Option<String>,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: Option<String>,
    pub alvo: String,
    pub parametros_sanitizados_json: String,
    pub criado_em: i64,
}

/// Registro persistido em `ajudante_operacoes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperacaoAjudanteRegistro {
    pub id_operacao: String,
    pub origem_autorizacao: String,
    pub convite_id: Option<String>,
    pub acao: String,
    pub solicitante_pessoa: Option<String>,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: Option<String>,
    pub alvo: String,
    pub parametros_sanitizados_json: String,
    pub estado: String,
    pub codigo_erro: Option<String>,
    pub resumo_sanitizado: String,
    pub duracao_ms: Option<i64>,
    pub criado_em: i64,
    pub concluido_em: Option<i64>,
}

/// Entrada para início de execução de backup R2 (`backup_execucoes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NovaExecucaoBackup {
    pub backup_id: String,
    pub tipo: String,
    pub iniciado_por: String,
    pub iniciado_em: i64,
}

/// Conclusão de execução de backup R2 (`backup_execucoes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConclusaoExecucaoBackup {
    pub backup_id: String,
    pub estado: String,
    pub manifesto_sha256: Option<String>,
    pub manifesto_hmac: Option<String>,
    pub tamanho_cifrado_bytes: Option<u64>,
    pub bancos_qtd: u64,
    pub duracao_ms: u64,
    pub erro_sanitizado: Option<String>,
    pub concluido_em: i64,
}

/// Registro persistido em `backup_execucoes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecucaoBackupRegistro {
    pub backup_id: String,
    pub tipo: String,
    pub estado: String,
    pub manifesto_sha256: Option<String>,
    pub manifesto_hmac: Option<String>,
    pub tamanho_cifrado_bytes: Option<u64>,
    pub bancos_qtd: u64,
    pub duracao_ms: Option<u64>,
    pub iniciado_por: String,
    pub iniciado_em: i64,
    pub concluido_em: Option<i64>,
    pub erro_sanitizado: Option<String>,
}

/// Resumo da reaplicação transacional do Diário `A5` sobre `nucleo.db` restaurado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoAplicacaoA5Sqlite {
    pub entradas_aplicadas: usize,
    pub epoca_global_incrementada: bool,
    pub nova_epoca_seguranca_global: Option<u64>,
}

/// Entrada sanitizada de auditoria para `registro` em `eventos.db` (zero segredos).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaAuditoriaC3 {
    pub email: String,
    pub via: String,
    pub acao: String,
    pub alvo: String,
    pub detalhe: Value,
    pub em: i64,
}

/// Pedido de troca de senha pelo próprio titular (`POST /api/v1/config/conta/senha`, `C3-12.2`,
/// Z12b item 4). Quem chama já conferiu e QUEIMOU a prova de titular (`desafio_id`, `acao_hash`
/// do C3 sobre `{acao, alvo}`); aqui eles só vão para a auditoria. A senha nova chega como hash
/// Argon2id PHC, derivada pela rota depois de validar o tamanho (`12..=128`, `C3-08.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct EntradaTrocaSenhaTitular {
    pub pessoa: String,
    pub novo_senha_hash: String,
    /// `sessao_hash` da sessão Web de onde veio o pedido: fica viva e promovida à versão nova;
    /// `None` derruba todas.
    pub preservar_sessao_hash: Option<String>,
    pub desafio_id: String,
    pub acao_hash: String,
    /// `via` da linha de auditoria (ex.: `"web"`).
    pub via: String,
    pub agora_s: i64,
}

impl std::fmt::Debug for EntradaTrocaSenhaTitular {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntradaTrocaSenhaTitular")
            .field("pessoa", &self.pessoa)
            .field("novo_senha_hash", &"<oculto>")
            .field(
                "preservar_sessao_hash",
                &self.preservar_sessao_hash.is_some(),
            )
            .field("desafio_id", &self.desafio_id)
            .field("acao_hash", &self.acao_hash)
            .field("via", &self.via)
            .field("agora_s", &self.agora_s)
            .finish()
    }
}

/// Resultado da troca de senha pelo titular: o que a rota responde e o que ela derruba.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfeitoTrocaSenhaTitular {
    pub pessoa: String,
    pub nova_versao_seguranca: u64,
    pub sessoes_web_revogadas: u64,
    pub aparelhos_confiaveis_revogados: u64,
    pub dispositivos_revogados: u64,
    /// Canal do `derrubar` para as OUTRAS sessões (`pessoa:<pessoa>`); a preservada já está na
    /// versão nova e sobrevive à releitura.
    pub namespace_derrubar: String,
    /// Diário `A5` gravado na transação (`false` quando não veio chave).
    pub diario_a5_gravado: bool,
    /// Id da linha em `registro` (`eventos.db`); `None` se a auditoria falhou depois do commit
    /// (a troca já valeu: a rota registra o aviso e responde normalmente).
    pub auditoria_id: Option<i64>,
}

/// Linha lida da tabela append-only `registro` em `eventos.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroAuditoriaLinha {
    pub id: i64,
    pub email: String,
    pub via: String,
    pub acao: String,
    pub alvo: String,
    pub detalhe: String,
    pub em: i64,
}

/// Evento de consumo para `eventos_consumo` em `eventos.db` (zero segredos).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NovoEventoConsumoC3 {
    pub sessao_id: String,
    pub no_id: String,
    pub area_id: String,
    pub pessoa: String,
    pub nome: String,
    pub hora: String,
    pub envelope: Value,
    pub criado_em: i64,
}

/// Parâmetros de acesso a app (`pessoas_apps_acesso`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcessoAppRegistro {
    pub pessoa: String,
    pub app_slug: String,
    pub papel_app: String,
    pub concedido_por: String,
    pub concedido_em: i64,
    pub atualizado_em: i64,
}

/// Parâmetros de emissão de desafio pré-2FA persistido em `auth_desafios`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NovoDesafioPre2faDb {
    pub id_opaco: String,
    pub tipo: TipoDesafioPre2fa,
    pub pessoa: Option<String>,
    pub origem_http: String,
    pub ip_prefixo: String,
    pub metodos: Vec<MetodoPre2fa>,
    pub agora_s: i64,
}

/// Parâmetros de emissão de desafio WebAuthn persistido em `auth_desafios`.
#[derive(Debug, Clone)]
pub struct NovoDesafioWebAuthnDb<'a> {
    pub id_opaco: &'a str,
    pub tipo: TipoDesafioWebAuthn,
    pub pessoa: Option<&'a str>,
    pub origem_requisicao: &'a str,
    pub cfg: &'a ConfigWebAuthn,
    pub estado_webauthn_enc: Option<&'a str>,
    pub agora_s: i64,
}

/// Parâmetros de emissão de desafio `admin_nivel3` ou `titular_reauth` persistido em `auth_desafios`.
#[derive(Debug, Clone)]
pub struct NovoDesafioConfirmacaoDb<'a> {
    pub id_opaco: &'a str,
    pub tipo: TipoDesafioConfirmacao,
    pub pessoa_titular: &'a str,
    pub acao_codigo: &'a str,
    pub resumo_canonico_json: &'a str,
    pub ttl_s: i64,
    pub agora_s: i64,
}

// =========================================================================
// Estruturas `FromRow` privadas (exclusivamente via `Row::try_get`)
// =========================================================================

struct EstadoInstalacaoRow {
    epoca_seguranca_global: i64,
    exigir_2fa_admin: i64,
    exigir_2fa_equipe: i64,
    permitir_lembrar_aparelho_admin: i64,
    modo_instalacao: String,
    politica_so_modo: String,
    email_envio_habilitado: i64,
    email_envio_tipo: Option<String>,
    email_envio_remetente: String,
    etag: String,
    atualizado_em: i64,
}
impl_from_row_sqlite!(EstadoInstalacaoRow {
    epoca_seguranca_global,
    exigir_2fa_admin,
    exigir_2fa_equipe,
    permitir_lembrar_aparelho_admin,
    modo_instalacao,
    politica_so_modo,
    email_envio_habilitado,
    email_envio_tipo,
    email_envio_remetente,
    etag,
    atualizado_em,
});

struct ContaAuthRow {
    pessoa: String,
    email: String,
    nome: String,
    papel: String,
    escopo_acesso: String,
    estado: String,
    origem_auth: String,
    senha_hash: Option<String>,
    totp_segredo_enc: Option<String>,
    totp_ativo: i64,
    totp_ultimo_passo: Option<i64>,
    totp_pendente_enc: Option<String>,
    totp_pendente_expira_em: Option<i64>,
    versao_seguranca: i64,
    epoca_aparelhos: i64,
    usuario_so: Option<String>,
    uid_so: Option<i64>,
    area_ativa_id: Option<String>,
    criado_em: i64,
    atualizado_em: i64,
    desativado_em: Option<i64>,
}
impl_from_row_sqlite!(ContaAuthRow {
    pessoa,
    email,
    nome,
    papel,
    escopo_acesso,
    estado,
    origem_auth,
    senha_hash,
    totp_segredo_enc,
    totp_ativo,
    totp_ultimo_passo,
    totp_pendente_enc,
    totp_pendente_expira_em,
    versao_seguranca,
    epoca_aparelhos,
    usuario_so,
    uid_so,
    area_ativa_id,
    criado_em,
    atualizado_em,
    desativado_em,
});

struct ConviteRow {
    id: String,
    tipo: String,
    email: String,
    nome_sugerido: String,
    papel: String,
    escopo_acesso: String,
    usuario_so_sugerido: Option<String>,
    areas_json: String,
    apps_json: String,
    token_hash: String,
    desafio_n3_id: Option<String>,
    desafio_n3_hash: Option<String>,
    criado_por: String,
    criado_em: i64,
    expira_em: i64,
    aceito_em: Option<i64>,
    cancelado_em: Option<i64>,
}
impl_from_row_sqlite!(ConviteRow {
    id,
    tipo,
    email,
    nome_sugerido,
    papel,
    escopo_acesso,
    usuario_so_sugerido,
    areas_json,
    apps_json,
    token_hash,
    desafio_n3_id,
    desafio_n3_hash,
    criado_por,
    criado_em,
    expira_em,
    aceito_em,
    cancelado_em,
});

struct SessaoWebRow {
    sessao_hash: String,
    pessoa: String,
    versao_seguranca: i64,
    epoca_seguranca_global: i64,
    ip_criacao: String,
    ip_ultimo: String,
    ua_resumo: String,
    mfa_verificado_em: Option<i64>,
    mfa_metodo: Option<String>,
    criado_em: i64,
    ultimo_uso_em: i64,
    expira_em: i64,
    revogada_em: Option<i64>,
}
impl_from_row_sqlite!(SessaoWebRow {
    sessao_hash,
    pessoa,
    versao_seguranca,
    epoca_seguranca_global,
    ip_criacao,
    ip_ultimo,
    ua_resumo,
    mfa_verificado_em,
    mfa_metodo,
    criado_em,
    ultimo_uso_em,
    expira_em,
    revogada_em,
});

struct AparelhoConfiavelRow {
    token_hash: String,
    pessoa: String,
    versao_seguranca: i64,
    epoca_seguranca_global: i64,
    ua_resumo: String,
    criado_em: i64,
    expira_em: i64,
    revogado_em: Option<i64>,
}
impl_from_row_sqlite!(AparelhoConfiavelRow {
    token_hash,
    pessoa,
    versao_seguranca,
    epoca_seguranca_global,
    ua_resumo,
    criado_em,
    expira_em,
    revogado_em,
});

struct SessaoDispositivoRow {
    aparelho_id: String,
    pessoa: String,
    nome: String,
    plataforma: String,
    chave_publica: String,
    algoritmo_chave: String,
    escopo: String,
    versao_seguranca: i64,
    epoca_aparelhos: i64,
    epoca_seguranca_global: i64,
    criado_em: i64,
    ultimo_uso_em: i64,
    ultimo_ip: String,
    revogado_em: Option<i64>,
    motivo_revogacao: Option<String>,
}
impl_from_row_sqlite!(SessaoDispositivoRow {
    aparelho_id,
    pessoa,
    nome,
    plataforma,
    chave_publica,
    algoritmo_chave,
    escopo,
    versao_seguranca,
    epoca_aparelhos,
    epoca_seguranca_global,
    criado_em,
    ultimo_uso_em,
    ultimo_ip,
    revogado_em,
    motivo_revogacao,
});

struct CodigoRecuperacaoRow {
    id: i64,
    pessoa: String,
    lote_id: String,
    sal_b64: String,
    codigo_hash: String,
    criado_em: i64,
    usado_em: Option<i64>,
    revogado_em: Option<i64>,
}
impl_from_row_sqlite!(CodigoRecuperacaoRow {
    id,
    pessoa,
    lote_id,
    sal_b64,
    codigo_hash,
    criado_em,
    usado_em,
    revogado_em,
});

struct PasskeyRow {
    id: String,
    pessoa: String,
    credencial_id_b64: String,
    apelido: String,
    passkey_json_enc: String,
    aaguid: String,
    sign_count: i64,
    suporta_uv: i64,
    backup_eligivel: i64,
    criado_em: i64,
    ultimo_uso_em: Option<i64>,
    revogada_em: Option<i64>,
}
impl_from_row_sqlite!(PasskeyRow {
    id,
    pessoa,
    credencial_id_b64,
    apelido,
    passkey_json_enc,
    aaguid,
    sign_count,
    suporta_uv,
    backup_eligivel,
    criado_em,
    ultimo_uso_em,
    revogada_em,
});

struct DesafioAuthRow {
    id: String,
    tipo: String,
    pessoa: Option<String>,
    origem_http: String,
    ip_prefixo: String,
    acao_codigo: Option<String>,
    acao_hash_sha256: Option<String>,
    resumo_canonico_json: String,
    tentativas: i64,
    estado: String,
    criado_em: i64,
    expira_em: i64,
    consumido_em: Option<i64>,
}
impl_from_row_sqlite!(DesafioAuthRow {
    id,
    tipo,
    pessoa,
    origem_http,
    ip_prefixo,
    acao_codigo,
    acao_hash_sha256,
    resumo_canonico_json,
    tentativas,
    estado,
    criado_em,
    expira_em,
    consumido_em,
});

struct OidcEstadoRow {
    state_hash: String,
    nonce_hash: String,
    code_challenge_s256: String,
    metodo_pkce: String,
    criado_em: i64,
    expira_em: i64,
    consumido_em: Option<i64>,
}
impl_from_row_sqlite!(OidcEstadoRow {
    state_hash,
    nonce_hash,
    code_challenge_s256,
    metodo_pkce,
    criado_em,
    expira_em,
    consumido_em,
});

struct AreaRow {
    id: String,
    nome: String,
    raiz_rel: String,
    arquivada: i64,
    criado_em: i64,
    atualizado_em: i64,
    descricao: String,
    cor: String,
    grupo_so: String,
    politica_acesso: String,
    dono_pessoa: Option<String>,
    cota_bytes: Option<i64>,
    arquivada_em: Option<i64>,
    arquivada_por: Option<String>,
    etag: String,
}
impl_from_row_sqlite!(AreaRow {
    id,
    nome,
    raiz_rel,
    arquivada,
    criado_em,
    atualizado_em,
    descricao,
    cor,
    grupo_so,
    politica_acesso,
    dono_pessoa,
    cota_bytes,
    arquivada_em,
    arquivada_por,
    etag,
});

struct NoUsuarioSoRow {
    no_id: String,
    dono_pessoa: String,
    usuario_so_fixado: String,
    uid_so_fixado: Option<i64>,
    sistema_op: String,
    revogado_em: Option<i64>,
}
impl_from_row_sqlite!(NoUsuarioSoRow {
    no_id,
    dono_pessoa,
    usuario_so_fixado,
    uid_so_fixado,
    sistema_op,
    revogado_em,
});

struct OrigemConhecidaRow {
    id: i64,
    ip_prefixo: String,
    pais: String,
    ua_familia: String,
    primeiro_visto_em: i64,
    ultimo_visto_em: i64,
}
impl_from_row_sqlite!(OrigemConhecidaRow {
    id,
    ip_prefixo,
    pais,
    ua_familia,
    primeiro_visto_em,
    ultimo_visto_em,
});

struct TokenRecuperacaoMinRow {
    id: String,
    pessoa: String,
}
impl_from_row_sqlite!(TokenRecuperacaoMinRow { id, pessoa });

struct OperacaoAjudanteRow {
    id_operacao: String,
    origem_autorizacao: String,
    convite_id: Option<String>,
    acao: String,
    solicitante_pessoa: Option<String>,
    desafio_n3_id: Option<String>,
    desafio_n3_hash: Option<String>,
    alvo: String,
    parametros_sanitizados_json: String,
    estado: String,
    codigo_erro: Option<String>,
    resumo_sanitizado: String,
    duracao_ms: Option<i64>,
    criado_em: i64,
    concluido_em: Option<i64>,
}
impl_from_row_sqlite!(OperacaoAjudanteRow {
    id_operacao,
    origem_autorizacao,
    convite_id,
    acao,
    solicitante_pessoa,
    desafio_n3_id,
    desafio_n3_hash,
    alvo,
    parametros_sanitizados_json,
    estado,
    codigo_erro,
    resumo_sanitizado,
    duracao_ms,
    criado_em,
    concluido_em,
});

struct BackupConfigRow {
    habilitado: i64,
    provedor: String,
    endpoint_url: String,
    bucket: String,
    prefixo: String,
    retencao_diarios: i64,
    retencao_semanais: i64,
    retencao_mensais: i64,
}
impl_from_row_sqlite!(BackupConfigRow {
    habilitado,
    provedor,
    endpoint_url,
    bucket,
    prefixo,
    retencao_diarios,
    retencao_semanais,
    retencao_mensais,
});

struct BackupExecucaoRow {
    backup_id: String,
    tipo: String,
    estado: String,
    manifesto_sha256: Option<String>,
    manifesto_hmac: Option<String>,
    tamanho_cifrado_bytes: Option<i64>,
    bancos_qtd: i64,
    duracao_ms: Option<i64>,
    iniciado_por: String,
    iniciado_em: i64,
    concluido_em: Option<i64>,
    erro_sanitizado: Option<String>,
}
impl_from_row_sqlite!(BackupExecucaoRow {
    backup_id,
    tipo,
    estado,
    manifesto_sha256,
    manifesto_hmac,
    tamanho_cifrado_bytes,
    bancos_qtd,
    duracao_ms,
    iniciado_por,
    iniciado_em,
    concluido_em,
    erro_sanitizado,
});

struct DiarioA5Row {
    seq: i64,
    evento_tipo: String,
    pessoa: String,
    alvo_id: String,
    nova_versao_seguranca: Option<i64>,
    nova_epoca_aparelhos: Option<i64>,
    payload_canonico_json: String,
    cadeia_hmac_sha256: String,
    criado_em: i64,
}
impl_from_row_sqlite!(DiarioA5Row {
    seq,
    evento_tipo,
    pessoa,
    alvo_id,
    nova_versao_seguranca,
    nova_epoca_aparelhos,
    payload_canonico_json,
    cadeia_hmac_sha256,
    criado_em,
});

struct DiarioA5TopoRow {
    seq: i64,
    cadeia_hmac_sha256: String,
}
impl_from_row_sqlite!(DiarioA5TopoRow {
    seq,
    cadeia_hmac_sha256,
});

struct RegistroAuditoriaRow {
    id: i64,
    email: String,
    via: String,
    acao: String,
    alvo: String,
    detalhe: String,
    em: i64,
}
impl_from_row_sqlite!(RegistroAuditoriaRow {
    id,
    email,
    via,
    acao,
    alvo,
    detalhe,
    em,
});

struct AcessoAppRow {
    pessoa: String,
    app_slug: String,
    papel_app: String,
    concedido_por: String,
    concedido_em: i64,
    atualizado_em: i64,
}
impl_from_row_sqlite!(AcessoAppRow {
    pessoa,
    app_slug,
    papel_app,
    concedido_por,
    concedido_em,
    atualizado_em,
});

struct EventoOutboxRow {
    seq_global: i64,
    evento_id: Option<i64>,
    sessao_id: String,
    no_id: String,
    area_id: String,
    pessoa: String,
    nome: String,
    hora: String,
    envelope_json: String,
    criado_em: i64,
}
impl_from_row_sqlite!(EventoOutboxRow {
    seq_global,
    evento_id,
    sessao_id,
    no_id,
    area_id,
    pessoa,
    nome,
    hora,
    envelope_json,
    criado_em,
});

#[derive(Deserialize)]
struct PayloadDiarioA5Parcial {
    #[serde(default)]
    novo_papel: Option<PapelContaS4>,
    #[serde(default)]
    novo_escopo_acesso: Option<EscopoAcesso>,
    #[serde(default)]
    novo_senha_hash: Option<String>,
    #[serde(default)]
    novo_totp_segredo_enc: Option<String>,
    #[serde(default)]
    novo_totp_ativo: Option<bool>,
}

// =========================================================================
// Repositório SQLite canônico do Caderno 3 (`RepositorioC3`)
// =========================================================================

/// Repositório SQLite transacional do Caderno 3 sobre `nucleo.db` e `eventos.db` (`C3-40`).
#[derive(Clone)]
pub struct RepositorioC3 {
    nucleo: SqlitePool,
    eventos: Option<SqlitePool>,
}

impl RepositorioC3 {
    /// Construtor de produção: confere que `nucleo.db` e `eventos.db` estão exatamente na versão do
    /// esquema oficial da fundação (`VERSAO_ESQUEMA_NUCLEO` / `VERSAO_ESQUEMA_EVENTOS`) e falha
    /// fechado se não estiverem. Não roda DDL: todos os objetos do caderno vêm da migração oficial.
    pub async fn abrir_sobre_esquema_oficial(
        nucleo: SqlitePool,
        eventos: SqlitePool,
    ) -> Result<Self, ErroC3> {
        nucleo_fundacao::esquema::conferir_esquema_oficial(&nucleo, Some(&eventos))
            .await
            .map_err(|e| {
                ErroC3::conflito("esquema.versao_inesperada", e.to_string()).com_regra("C3-40")
            })?;
        Ok(Self::novo(nucleo, eventos))
    }

    /// Cria repositório acoplado a `nucleo.db` e `eventos.db`.
    pub fn novo(nucleo: SqlitePool, eventos: SqlitePool) -> Self {
        Self {
            nucleo,
            eventos: Some(eventos),
        }
    }

    /// Cria repositório acoplado apenas a `nucleo.db` (auditoria em `eventos.db` desativada).
    pub fn somente_nucleo(nucleo: SqlitePool) -> Self {
        Self {
            nucleo,
            eventos: None,
        }
    }

    pub fn pool_nucleo(&self) -> &SqlitePool {
        &self.nucleo
    }

    pub fn pool_eventos(&self) -> Option<&SqlitePool> {
        self.eventos.as_ref()
    }

    /// Aplica os esquemas canônicos `DDL_NUCLEO_C3` e (quando acoplado) `DDL_EVENTOS_C3` (`2x` idempotente).
    pub async fn inicializar_esquemas(&self) -> Result<(), ErroC3> {
        aplicar_esquema_nucleo_c3(&self.nucleo).await?;
        if let Some(ref ev) = self.eventos {
            aplicar_esquema_eventos_c3(ev).await?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------------
    // 1. Estado global da instalação e política de 2FA (`auth_instalacao_estado`)
    // ---------------------------------------------------------------------

    /// Garante a existência do singleton `auth_instalacao_estado (id = 1)` sem `INSERT OR REPLACE`.
    pub async fn garantir_estado_instalacao(
        &self,
        modo_instalacao: &str,
        agora_s: i64,
    ) -> Result<EstadoInstalacaoRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        if !matches!(modo_instalacao, "sozinho" | "base" | "no") {
            return Err(ErroC3::invalido(
                "instalacao.modo_invalido",
                "modo_instalacao deve ser sozinho, base ou no.",
            )
            .com_regra("C3-40"));
        }
        tx_imediata_c3!(&self.nucleo, "garantir_estado_instalacao", |tx| {
            sqlx::query(
                "INSERT INTO auth_instalacao_estado (id, modo_instalacao, atualizado_em) \
             VALUES (1, ?1, ?2) ON CONFLICT(id) DO NOTHING",
            )
            .bind(modo_instalacao)
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "garantir_estado_instalacao.insert"))?;

            let row = carregar_estado_instalacao_tx(&mut *tx).await?;
            row.try_into()
        })
    }

    /// Obtém o estado global da instalação (`auth_instalacao_estado`).
    pub async fn obter_estado_instalacao(&self) -> Result<EstadoInstalacaoRegistro, ErroC3> {
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_estado_instalacao.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: EstadoInstalacaoRow = sqlx::query_as(
            "SELECT epoca_seguranca_global, exigir_2fa_admin, exigir_2fa_equipe, \
                    permitir_lembrar_aparelho_admin, modo_instalacao, politica_so_modo, \
                    email_envio_habilitado, email_envio_tipo, email_envio_remetente, \
                    etag, atualizado_em \
               FROM auth_instalacao_estado \
              WHERE id = 1",
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "obter_estado_instalacao.select"))?
        .ok_or_else(|| {
            ErroC3::nao_encontrado(
                "instalacao.estado_ausente",
                "Estado global da instalação ainda não inicializado.",
            )
        })?;
        row.try_into()
    }

    /// Atualiza política global de 2FA; ao ligar `exigir_2fa_equipe`, exige 2FA próprio do admin
    /// (`C3-09.5`) e derruba sessões/aparelhos de contas ativas sem 2FA.
    pub async fn atualizar_politica_2fa(
        &self,
        ator_admin_pessoa: &str,
        politica: &PoliticaDoisPassos,
        agora_s: i64,
    ) -> Result<Vec<String>, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let ator_norm = normalizar_pessoa(ator_admin_pessoa)?;
        tx_imediata_c3!(&self.nucleo, "atualizar_politica_2fa", 'tx, |tx| {

        let admin = carregar_conta_tx(&mut *tx, &ator_norm)
            .await?
            .ok_or_else(|| {
                ErroC3::nao_encontrado("conta.nao_encontrada", "Administrador não encontrado.")
            })?;
        if admin.papel != PapelContaS4::Administrador || admin.estado != EstadoConta::Ativa {
            break 'tx Err(ErroC3::proibido(
                "auth.somente_administrador",
                "Apenas administrador ativo pode alterar a política de 2FA.",
            )
            .com_regra("C3-09.5"));
        }

        if politica.exigir_2fa_equipe {
            let pk_admin = contar_passkeys_ativas_tx(&mut *tx, &ator_norm).await?;
            validar_ativar_exigir_2fa_equipe(admin.totp_ativo, pk_admin > 0)?;
        }

        sqlx::query(
            "INSERT INTO auth_instalacao_estado (id, atualizado_em) VALUES (1, ?1) \
             ON CONFLICT(id) DO NOTHING",
        )
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "atualizar_politica_2fa.ensure"))?;

        sqlx::query(
            "UPDATE auth_instalacao_estado \
                SET exigir_2fa_admin = ?1, \
                    exigir_2fa_equipe = ?2, \
                    permitir_lembrar_aparelho_admin = ?3, \
                    atualizado_em = ?4 \
              WHERE id = 1",
        )
        .bind(bool_para_i64(politica.exigir_2fa_admin))
        .bind(bool_para_i64(politica.exigir_2fa_equipe))
        .bind(bool_para_i64(politica.permitir_lembrar_aparelho_admin))
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "atualizar_politica_2fa.update"))?;

        let mut derrubadas = Vec::new();
        if politica.exigir_2fa_equipe {
            let sem_2fa: Vec<String> = sqlx::query_scalar(
                "SELECT c.pessoa \
                   FROM auth_contas c \
                  WHERE c.estado = 'ativa' \
                    AND c.totp_ativo = 0 \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM auth_passkeys p \
                         WHERE p.pessoa = c.pessoa AND p.revogada_em IS NULL \
                    )",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "atualizar_politica_2fa.sem_2fa"))?;

            for pessoa in sem_2fa {
                let _ = revogar_tudo_da_pessoa_tx(&mut *tx, &pessoa, None, agora_s).await?;
                derrubadas.push(pessoa);
            }
        }

        Ok(derrubadas)
        })
    }

    /// Incrementa atomicamente `epoca_seguranca_global += 1` e revoga todas as sessões/tokens ativos.
    pub async fn incrementar_epoca_seguranca_global(&self, agora_s: i64) -> Result<u64, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_c3!(&self.nucleo, "incrementar_epoca", |tx| {
            sqlx::query(
                "INSERT INTO auth_instalacao_estado (id, atualizado_em) VALUES (1, ?1) \
             ON CONFLICT(id) DO NOTHING",
            )
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "incrementar_epoca.ensure"))?;

            sqlx::query(
                "UPDATE auth_instalacao_estado \
                SET epoca_seguranca_global = epoca_seguranca_global + 1, \
                    atualizado_em = ?1 \
              WHERE id = 1",
            )
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "incrementar_epoca.update"))?;

            let nova_epoca: i64 = sqlx::query_scalar(
                "SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1",
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "incrementar_epoca.select"))?;

            revogar_todas_credenciais_globais_tx(&mut *tx, agora_s).await?;

            i64_para_u64(nova_epoca, "epoca_seguranca_global")
        })
    }

    // ---------------------------------------------------------------------
    // 2. Contas, papéis `S-4` e proteção do último administrador (`BEGIN IMMEDIATE`)
    // ---------------------------------------------------------------------

    /// Cria conta em `auth_contas` reutilizando validadores de domínio (`C3-06`, `C3-17`).
    pub async fn criar_conta(&self, nova: &NovaContaC3) -> Result<ContaAuthRegistro, ErroC3> {
        validar_timestamp_nao_negativo(nova.agora_s)?;
        let pessoa = normalizar_pessoa(&nova.pessoa)?;
        let email = validar_email(&nova.email)?;
        let nome = nova.nome.trim().to_owned();
        if !(1..=120).contains(&nome.chars().count()) {
            return Err(ErroC3::invalido(
                "conta.nome_invalido",
                "Nome da conta deve ter entre 1 e 120 caracteres.",
            ));
        }
        validar_combinacao_papel_escopo(nova.papel, nova.escopo_acesso)?;
        if !matches!(nova.origem_auth.as_str(), "local" | "oidc") {
            return Err(ErroC3::invalido(
                "conta.origem_auth_invalida",
                "origem_auth deve ser 'local' ou 'oidc'.",
            ));
        }
        if let Some(ref hash) = nova.senha_hash {
            validar_hash_argon2id_phc(hash)?;
        }
        if let Some(ref u) = nova.usuario_so {
            validar_usuario_so(u)?;
        }
        if nova.escopo_acesso == EscopoAcesso::SoApps
            && (nova.usuario_so.is_some() || nova.uid_so.is_some() || nova.area_ativa_id.is_some())
        {
            return Err(ErroC3::conflito(
                "conta.so_apps_vinculos_residuais",
                "Conta so_apps não pode ter usuario_so, uid_so nem area_ativa_id.",
            )
            .com_regra("C3-18.3"));
        }
        let desativado_em = if nova.estado == EstadoConta::Suspensa {
            Some(nova.agora_s)
        } else {
            None
        };
        let uid_i64 = nova.uid_so.map(i64::from);

        tx_imediata_c3!(&self.nucleo, "criar_conta", |tx| {
            sqlx::query(
            "INSERT INTO auth_contas ( \
                pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
                senha_hash, usuario_so, uid_so, area_ativa_id, criado_em, atualizado_em, desativado_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12, ?13)",
        )
        .bind(&pessoa)
        .bind(&email)
        .bind(&nome)
        .bind(papel_para_str(nova.papel))
        .bind(escopo_para_str(nova.escopo_acesso))
        .bind(estado_conta_para_str(nova.estado))
        .bind(&nova.origem_auth)
        .bind(&nova.senha_hash)
        .bind(&nova.usuario_so)
        .bind(uid_i64)
        .bind(&nova.area_ativa_id)
        .bind(nova.agora_s)
        .bind(desativado_em)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "criar_conta.insert"))?;

            let conta = carregar_conta_tx(&mut *tx, &pessoa).await?.ok_or_else(|| {
                ErroC3::indisponivel("conta.leitura_falhou", "Falha ao reler conta.")
            })?;
            Ok(conta)
        })
    }

    /// Obtém conta por `pessoa`.
    pub async fn obter_conta(&self, pessoa: &str) -> Result<Option<ContaAuthRegistro>, ErroC3> {
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_conta.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: Option<ContaAuthRow> = sqlx::query_as(SQL_SELECT_CONTA_POR_PESSOA)
            .bind(&pessoa_norm)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_conta.select"))?;
        row.map(ContaAuthRegistro::try_from).transpose()
    }

    /// Obtém conta por `email` normalizado.
    pub async fn obter_conta_por_email(
        &self,
        email: &str,
    ) -> Result<Option<ContaAuthRegistro>, ErroC3> {
        let email_norm = validar_email(email)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_conta_por_email.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: Option<ContaAuthRow> = sqlx::query_as(SQL_SELECT_CONTA_POR_EMAIL)
            .bind(&email_norm)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_conta_por_email.select"))?;
        row.map(ContaAuthRegistro::try_from).transpose()
    }

    /// Verifica em tempo constante se o hash Argon2id apresentado corresponde à conta ativa
    /// (recusando com `401` neutro após invalidação `A5` `SENHA_HASH_INVALIDADA_A5`).
    pub async fn verificar_senha_hash_conta(
        &self,
        pessoa: &str,
        senha_hash_apresentado: &str,
    ) -> Result<ContaAuthRegistro, ErroC3> {
        let Some(conta) = self.obter_conta(pessoa).await? else {
            return Err(erro_credenciais_invalidas());
        };
        if conta.estado != EstadoConta::Ativa {
            return Err(erro_credenciais_invalidas());
        }
        let Some(ref ativo) = conta.senha_hash else {
            return Err(erro_credenciais_invalidas());
        };
        if igualdade_tempo_constante(ativo.as_bytes(), SENHA_HASH_INVALIDADA_A5.as_bytes()) {
            return Err(erro_credenciais_invalidas());
        }
        if !igualdade_tempo_constante(ativo.as_bytes(), senha_hash_apresentado.as_bytes()) {
            return Err(erro_credenciais_invalidas());
        }
        Ok(conta)
    }

    /// Altera `papel` e/ou `estado` de conta dentro de transação `BEGIN IMMEDIATE`:
    /// impossível rebaixar ou suspender o último `administrador` ativo mesmo sob concorrência
    /// (`C3-17.3` + trigger `trg_auth_contas_ultimo_admin_upd`).
    pub async fn alterar_papel_ou_estado_conta(
        &self,
        ator_pessoa: &str,
        alvo_pessoa: &str,
        novo_papel: PapelContaS4,
        novo_estado: EstadoConta,
        agora_s: i64,
    ) -> Result<ContaAuthRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let ator_norm = normalizar_pessoa(ator_pessoa)?;
        let alvo_norm = normalizar_pessoa(alvo_pessoa)?;

        tx_imediata_c3!(&self.nucleo, "alterar_papel_ou_estado", |tx| {
            let atual = carregar_conta_tx(&mut *tx, &alvo_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
                })?;

            let total_admins = contar_admins_ativos_tx(&mut *tx).await?;
            validar_alteracao_papel_ou_estado(
                &ator_norm,
                &alvo_norm,
                atual.papel,
                atual.estado,
                novo_papel,
                novo_estado,
                total_admins,
            )?;
            validar_combinacao_papel_escopo(novo_papel, atual.escopo_acesso)?;

            let desativado_em = if novo_estado == EstadoConta::Suspensa {
                Some(agora_s)
            } else {
                None
            };
            let precisa_cascata = novo_papel != atual.papel || novo_estado == EstadoConta::Suspensa;

            if precisa_cascata {
                sqlx::query(
                    "UPDATE auth_contas \
                    SET papel = ?1, \
                        estado = ?2, \
                        desativado_em = ?3, \
                        versao_seguranca = versao_seguranca + 1, \
                        atualizado_em = ?4 \
                  WHERE pessoa = ?5",
                )
                .bind(papel_para_str(novo_papel))
                .bind(estado_conta_para_str(novo_estado))
                .bind(desativado_em)
                .bind(agora_s)
                .bind(&alvo_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "alterar_papel_ou_estado.update"))?;

                let _ =
                    revogar_credenciais_da_pessoa_tx(&mut *tx, &alvo_norm, None, agora_s).await?;
            } else {
                sqlx::query(
                    "UPDATE auth_contas \
                    SET papel = ?1, \
                        estado = ?2, \
                        desativado_em = ?3, \
                        atualizado_em = ?4 \
                  WHERE pessoa = ?5",
                )
                .bind(papel_para_str(novo_papel))
                .bind(estado_conta_para_str(novo_estado))
                .bind(desativado_em)
                .bind(agora_s)
                .bind(&alvo_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "alterar_papel_ou_estado.update"))?;
            }

            let atualizada = carregar_conta_tx(&mut *tx, &alvo_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::indisponivel("conta.leitura_falhou", "Falha ao reler conta.")
                })?;
            Ok(atualizada)
        })
    }

    /// Remove conta dentro de `BEGIN IMMEDIATE` preservando sempre ao menos `1` administrador ativo
    /// (`C3-17.3` + trigger `trg_auth_contas_ultimo_admin_del`).
    pub async fn remover_conta(&self, ator_pessoa: &str, alvo_pessoa: &str) -> Result<(), ErroC3> {
        let ator_norm = normalizar_pessoa(ator_pessoa)?;
        let alvo_norm = normalizar_pessoa(alvo_pessoa)?;
        if ator_norm == alvo_norm {
            return Err(ErroC3::conflito(
                "conta.auto_alteracao_proibida",
                "Administrador não pode excluir a própria conta.",
            )
            .com_regra("C3-17.3"));
        }

        tx_imediata_c3!(&self.nucleo, "remover_conta", |tx| {
            let atual = carregar_conta_tx(&mut *tx, &alvo_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
                })?;
            let total_admins = contar_admins_ativos_tx(&mut *tx).await?;
            validar_exclusao_conta(atual.papel, atual.estado, total_admins)?;

            sqlx::query("DELETE FROM auth_contas WHERE pessoa = ?1")
                .bind(&alvo_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "remover_conta.delete"))?;

            Ok(())
        })
    }

    /// Rebaixa conta `completo -> so_apps` atomicamente em `BEGIN IMMEDIATE`: limpa `areas_membros`,
    /// `nos_autorizados_so`, revoga nós ativos do dono, limpa `usuario_so`/`uid_so`/`area_ativa_id`,
    /// incrementa `versao_seguranca += 1` e revoga todas as sessões/aparelhos (`C3-18.3`).
    pub async fn rebaixar_conta_para_so_apps(
        &self,
        alvo_pessoa: &str,
        agora_s: i64,
    ) -> Result<ContaAuthRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let alvo_norm = normalizar_pessoa(alvo_pessoa)?;
        tx_imediata_c3!(&self.nucleo, "rebaixar_so_apps", |tx| {
            let atual = carregar_conta_tx(&mut *tx, &alvo_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
                })?;
            validar_combinacao_papel_escopo(atual.papel, EscopoAcesso::SoApps)?;

            sqlx::query("DELETE FROM areas_membros WHERE pessoa = ?1")
                .bind(&alvo_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "rebaixar_so_apps.del_areas"))?;

            sqlx::query("DELETE FROM nos_autorizados_so WHERE pessoa = ?1")
                .bind(&alvo_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "rebaixar_so_apps.del_nos_aut"))?;

            sqlx::query(
                "UPDATE nos_usuarios_so SET revogado_em = ?1 \
              WHERE dono_pessoa = ?2 AND revogado_em IS NULL",
            )
            .bind(agora_s)
            .bind(&alvo_norm)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "rebaixar_so_apps.revogar_nos"))?;

            sqlx::query(
                "UPDATE auth_contas \
                SET escopo_acesso = 'so_apps', \
                    usuario_so = NULL, \
                    uid_so = NULL, \
                    area_ativa_id = NULL, \
                    versao_seguranca = versao_seguranca + 1, \
                    atualizado_em = ?1 \
              WHERE pessoa = ?2",
            )
            .bind(agora_s)
            .bind(&alvo_norm)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "rebaixar_so_apps.update_conta"))?;

            let _ = revogar_credenciais_da_pessoa_tx(&mut *tx, &alvo_norm, None, agora_s).await?;
            let atualizada = carregar_conta_tx(&mut *tx, &alvo_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::indisponivel("conta.leitura_falhou", "Falha ao reler conta.")
                })?;
            Ok(atualizada)
        })
    }

    /// Edita `email` exclusivamente em conta `convite_pendente` sem senha (`C3-19.3`).
    pub async fn editar_email_conta_provisoria(
        &self,
        pessoa: &str,
        novo_email: &str,
        agora_s: i64,
    ) -> Result<ContaAuthRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "editar_email", |tx| {
            let atual = carregar_conta_tx(&mut *tx, &pessoa_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
                })?;
            let areas_qtd: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM areas_membros WHERE pessoa = ?1")
                    .bind(&pessoa_norm)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "editar_email.areas_qtd"))?;
            let resumo = ContaResumoEmail {
                pessoa: atual.pessoa.clone(),
                email: atual.email.clone(),
                estado: atual.estado,
                tem_senha: atual.senha_hash.is_some(),
                areas_vinculadas: usize::try_from(areas_qtd).unwrap_or(0),
            };
            let email_limpo = validar_email(novo_email)?;
            let conflito_qtd: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM auth_contas WHERE lower(email) = ?1 AND pessoa != ?2",
            )
            .bind(&email_limpo)
            .bind(&pessoa_norm)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "editar_email.conflito"))?;

            let email_validado =
                validar_edicao_email_conta(&resumo, &email_limpo, conflito_qtd > 0)?;

            sqlx::query("UPDATE auth_contas SET email = ?1, atualizado_em = ?2 WHERE pessoa = ?3")
                .bind(&email_validado)
                .bind(agora_s)
                .bind(&pessoa_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "editar_email.update"))?;

            let atualizada = carregar_conta_tx(&mut *tx, &pessoa_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::indisponivel("conta.leitura_falhou", "Falha ao reler conta.")
                })?;
            Ok(atualizada)
        })
    }

    /// Pré-valida toda a edição combinada da ficha (`C3-19.3` / `C3-17.3`) antes da prova Nível 3,
    /// incluindo auto-alteração, último admin, combinação papel/escopo e imutabilidade/conflito de e-mail.
    pub async fn prevalidar_edicao_ficha_pessoa(
        &self,
        ator_pessoa: &str,
        alvo_pessoa: &str,
        novo_email: Option<&str>,
        novo_papel: Option<PapelContaS4>,
    ) -> Result<ContaAuthRegistro, ErroC3> {
        let ator_norm = normalizar_pessoa(ator_pessoa)?;
        let alvo_norm = normalizar_pessoa(alvo_pessoa)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "prevalidar_edicao_ficha.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let (atual, _, _) =
            validar_edicao_ficha_conn(&mut conn, &ator_norm, &alvo_norm, novo_email, novo_papel)
                .await?;
        Ok(atual)
    }

    /// Aplica e-mail provisório, nome, papel e acessos a apps de `alvo_pessoa` numa única transação
    /// `BEGIN IMMEDIATE` (`C3-19.3` / `C3-17.3`), devolvendo `(conta, papel_alterado, apps_revogados)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn editar_ficha_pessoa(
        &self,
        ator_pessoa: &str,
        alvo_pessoa: &str,
        novo_email: Option<&str>,
        novo_nome: Option<&str>,
        novo_papel: Option<PapelContaS4>,
        novos_apps: Option<&[(String, String)]>,
        agora_s: i64,
    ) -> Result<(ContaAuthRegistro, bool, Vec<String>), ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let ator_norm = normalizar_pessoa(ator_pessoa)?;
        let alvo_norm = normalizar_pessoa(alvo_pessoa)?;
        let nome_slice = novo_nome.map(str::trim);
        if let Some(n) = nome_slice
            && n.is_empty()
        {
            return Err(ErroC3::invalido("nome.vazio", "Nome não pode ser vazio."));
        }

        tx_imediata_c3!(&self.nucleo, "editar_ficha_pessoa", |tx| {
            let (atual, email_validado, papel_mudou) =
                validar_edicao_ficha_conn(&mut *tx, &ator_norm, &alvo_norm, novo_email, novo_papel)
                    .await?;

            let email_final = email_validado.as_deref().unwrap_or(&atual.email);
            let nome_final = nome_slice.unwrap_or(&atual.nome);
            let papel_final = papel_mudou.unwrap_or(atual.papel);

            if papel_mudou.is_some() {
                sqlx::query(
                    "UPDATE auth_contas \
                     SET email = ?1, nome = ?2, papel = ?3, \
                         versao_seguranca = versao_seguranca + 1, atualizado_em = ?4 \
                     WHERE pessoa = ?5",
                )
                .bind(email_final)
                .bind(nome_final)
                .bind(papel_para_str(papel_final))
                .bind(agora_s)
                .bind(&alvo_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "editar_ficha_pessoa.update_papel"))?;

                let _ =
                    revogar_credenciais_da_pessoa_tx(&mut *tx, &alvo_norm, None, agora_s).await?;
            } else if email_validado.is_some() || nome_slice.is_some() {
                sqlx::query(
                    "UPDATE auth_contas \
                     SET email = ?1, nome = ?2, atualizado_em = ?3 \
                     WHERE pessoa = ?4",
                )
                .bind(email_final)
                .bind(nome_final)
                .bind(agora_s)
                .bind(&alvo_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "editar_ficha_pessoa.update"))?;
            }

            let mut apps_revogados = Vec::new();
            if let Some(apps) = novos_apps {
                let atuais: Vec<String> = sqlx::query_scalar(
                    "SELECT app_slug FROM pessoas_apps_acesso \
                     WHERE pessoa = ?1 AND papel_app != 'sem_acesso' \
                     ORDER BY app_slug ASC",
                )
                .bind(&alvo_norm)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "editar_ficha_pessoa.listar_apps"))?;

                let novos_ativos: HashSet<String> = apps
                    .iter()
                    .filter(|(_, p)| p.trim() != "sem_acesso")
                    .map(|(s, _)| s.trim().to_ascii_lowercase())
                    .collect();

                for (app_slug, papel_app) in apps {
                    let slug = app_slug.trim().to_ascii_lowercase();
                    sqlx::query(
                        "INSERT INTO pessoas_apps_acesso (pessoa, app_slug, papel_app, concedido_por, concedido_em, atualizado_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
                         ON CONFLICT(pessoa, app_slug) DO UPDATE SET \
                            papel_app = excluded.papel_app, \
                            atualizado_em = excluded.atualizado_em",
                    )
                    .bind(&alvo_norm)
                    .bind(&slug)
                    .bind(papel_app.trim())
                    .bind(&ator_norm)
                    .bind(agora_s)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "editar_ficha_pessoa.upsert_app"))?;
                }

                for antigo in atuais.into_iter().filter(|s| !novos_ativos.contains(s)) {
                    sqlx::query(
                        "INSERT INTO pessoas_apps_acesso (pessoa, app_slug, papel_app, concedido_por, concedido_em, atualizado_em) \
                         VALUES (?1, ?2, 'sem_acesso', ?3, ?4, ?4) \
                         ON CONFLICT(pessoa, app_slug) DO UPDATE SET \
                            papel_app = excluded.papel_app, \
                            atualizado_em = excluded.atualizado_em",
                    )
                    .bind(&alvo_norm)
                    .bind(&antigo)
                    .bind(&ator_norm)
                    .bind(agora_s)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "editar_ficha_pessoa.revogar_app"))?;
                    apps_revogados.push(antigo);
                }
            }

            let atualizada = carregar_conta_tx(&mut *tx, &alvo_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::indisponivel("conta.leitura_falhou", "Falha ao reler conta.")
                })?;
            Ok((atualizada, papel_mudou.is_some(), apps_revogados))
        })
    }

    // ---------------------------------------------------------------------
    // 3. Convites (`auth_convites`, só SHA-256 + CAS atômico)
    // ---------------------------------------------------------------------

    /// Persiste novo convite gravando exclusivamente `SHA-256(token_opaco)` e cancelando convite
    /// pendente anterior do mesmo e-mail (`C3-19.1`, `C3-06.1`).
    pub async fn criar_convite(
        &self,
        req: &NovoConvitePersistir,
    ) -> Result<ConviteRegistro, ErroC3> {
        validar_timestamp_nao_negativo(req.agora_s)?;
        let token_raw = req.token_opaco.expor();
        if token_raw.len() < MIN_ENTROPIA_SESSAO_WEB_BYTES {
            return Err(ErroC3::invalido(
                "convite.token_entropia_insuficiente",
                "Token de convite deve ter ao menos 256 bits.",
            )
            .com_regra("C3-19.1"));
        }
        let token_hash = sha256_hex(token_raw.as_bytes());
        let id = req.id.trim().to_owned();
        if id.is_empty() {
            return Err(ErroC3::invalido(
                "convite.id_invalido",
                "Identificador de convite não pode ser vazio.",
            ));
        }

        tx_imediata_c3!(&self.nucleo, "criar_convite", 'tx, |tx| {

        let email_norm = validar_email(&req.entrada.email)?;
        let existente = carregar_conta_por_email_tx(&mut *tx, &email_norm).await?;
        let resumo_opt = if let Some(ref c) = existente {
            let areas_qtd: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM areas_membros WHERE pessoa = ?1")
                    .bind(&c.pessoa)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "criar_convite.areas_qtd"))?;
            Some(ContaResumoEmail {
                pessoa: c.pessoa.clone(),
                email: c.email.clone(),
                estado: c.estado,
                tem_senha: c.senha_hash.is_some(),
                areas_vinculadas: usize::try_from(areas_qtd).unwrap_or(0),
            })
        } else {
            None
        };

        let (validade_s, papel, escopo, nome_sugerido, usuario_so_sugerido, desafio_hash_opt) =
            match req.tipo {
                TipoConvite::ConvitePessoa => {
                    let v = validar_criacao_convite(&req.entrada, resumo_opt.as_ref())?;
                    (
                        v.validade_segundos,
                        v.papel,
                        v.escopo_acesso,
                        v.nome_sugerido,
                        v.usuario_so_sugerido,
                        Some(req.entrada.desafio_n3_hash.clone()),
                    )
                }
                TipoConvite::PrimeiroAdmin => {
                    let admins = contar_admins_ativos_tx(&mut *tx).await?;
                    let expira_boot = req.agora_s.checked_add(3_600).ok_or_else(|| {
                        ErroC3::invalido(
                            "convite.expiracao_overflow",
                            "Estouro de tempo no convite de bootstrap.",
                        )
                    })?;
                    validar_bootstrap_primeiro_admin(
                        admins,
                        req.agora_s,
                        expira_boot,
                        req.agora_s,
                    )?;
                    let nome = req.entrada.nome_sugerido.trim().to_owned();
                    if !(1..=120).contains(&nome.chars().count()) {
                        break 'tx Err(ErroC3::invalido(
                            "convite.nome_invalido",
                            "Nome sugerido deve ter entre 1 e 120 caracteres.",
                        ));
                    }
                    if let Some(ref u) = req.entrada.usuario_so_sugerido {
                        validar_usuario_so(u)?;
                    }
                    let hash_opt = if eh_hex_64(&req.entrada.desafio_n3_hash) {
                        Some(req.entrada.desafio_n3_hash.clone())
                    } else {
                        None
                    };
                    (
                        3_600i64,
                        PapelContaS4::Administrador,
                        EscopoAcesso::Completo,
                        nome,
                        req.entrada.usuario_so_sugerido.clone(),
                        hash_opt,
                    )
                }
            };

        let expira_em = req.agora_s.checked_add(validade_s).ok_or_else(|| {
            ErroC3::invalido("convite.expiracao_overflow", "Estouro de tempo no convite.")
        })?;
        let areas_json = serde_json::to_string(&req.entrada.areas)
            .map_err(|_| ErroC3::invalido("convite.areas_json", "Falha ao serializar áreas."))?;
        let apps_json = serde_json::to_string(&req.entrada.apps)
            .map_err(|_| ErroC3::invalido("convite.apps_json", "Falha ao serializar apps."))?;

        // Cancela convite pendente anterior do mesmo e-mail.
        sqlx::query(
            "UPDATE auth_convites \
                SET cancelado_em = ?1 \
              WHERE lower(email) = ?2 AND aceito_em IS NULL AND cancelado_em IS NULL",
        )
        .bind(req.agora_s)
        .bind(&email_norm)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "criar_convite.cancelar_anterior"))?;

        sqlx::query(
            "INSERT INTO auth_convites ( \
                id, tipo, email, nome_sugerido, papel, escopo_acesso, usuario_so_sugerido, \
                areas_json, apps_json, token_hash, desafio_n3_id, desafio_n3_hash, \
                criado_por, criado_em, expira_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )
        .bind(&id)
        .bind(tipo_convite_para_str(req.tipo))
        .bind(&email_norm)
        .bind(&nome_sugerido)
        .bind(papel_para_str(papel))
        .bind(escopo_para_str(escopo))
        .bind(&usuario_so_sugerido)
        .bind(&areas_json)
        .bind(&apps_json)
        .bind(&token_hash)
        .bind(&req.desafio_n3_id)
        .bind(&desafio_hash_opt)
        .bind(req.criado_por.trim())
        .bind(req.agora_s)
        .bind(expira_em)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "criar_convite.insert"))?;

        let row: ConviteRow = sqlx::query_as(SQL_SELECT_CONVITE_POR_ID)
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_convite.select"))?;
        row.try_into()
        })
    }

    /// Consome convite via CAS atômico (`WHERE aceito_em IS NULL AND cancelado_em IS NULL AND criado_em <= ?1 AND expira_em > ?1`,
    /// `rows_affected() == 1`) e ativa/cria a conta com vínculos em uma única transação `BEGIN IMMEDIATE`.
    pub async fn consumir_convite_e_ativar_conta(
        &self,
        token_opaco: &str,
        pessoa_nova: &str,
        senha_hash_argon2id: &str,
        agora_s: i64,
    ) -> Result<ResultadoAceiteConvite, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        validar_hash_argon2id_phc(senha_hash_argon2id)?;
        let pessoa_norm = normalizar_pessoa(pessoa_nova)?;
        let token_hash = sha256_hex(token_opaco.trim().as_bytes());

        tx_imediata_c3!(&self.nucleo, "consumir_convite", 'tx, |tx| {

        let cas = sqlx::query(
            "UPDATE auth_convites \
                SET aceito_em = ?1 \
              WHERE token_hash = ?2 \
                AND aceito_em IS NULL \
                AND cancelado_em IS NULL \
                AND criado_em <= ?1 \
                AND expira_em > ?1",
        )
        .bind(agora_s)
        .bind(&token_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.cas"))?;

        if cas.rows_affected() != 1 {
            break 'tx Err(ErroC3::nao_autenticado(
                "convite.invalido_ou_consumido",
                "Convite inválido, expirado, cancelado ou já consumido.",
            )
            .com_regra("C3-19.2"));
        }

        let conv_row: ConviteRow = sqlx::query_as(SQL_SELECT_CONVITE_POR_TOKEN_HASH)
            .bind(&token_hash)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.select"))?;
        let convite = ConviteRegistro::try_from(conv_row)?;

        if convite.tipo == TipoConvite::PrimeiroAdmin {
            let admins = contar_admins_ativos_tx(&mut *tx).await?;
            validar_bootstrap_primeiro_admin(
                admins,
                convite.criado_em,
                convite.expira_em,
                agora_s,
            )?;
        }

        // Ativa conta provisória no lugar (sem apagar vínculos) ou cria nova conta (`C3-19.2`).
        let existente = carregar_conta_por_email_tx(&mut *tx, &convite.email).await?;
        let (pessoa_final, atualizou_provisoria) = match existente {
            Some(c) if c.estado == EstadoConta::ConvitePendente && c.senha_hash.is_none() => {
                sqlx::query(
                    "UPDATE auth_contas \
                        SET nome = ?1, \
                            papel = ?2, \
                            escopo_acesso = ?3, \
                            estado = 'ativa', \
                            senha_hash = ?4, \
                            usuario_so = COALESCE(usuario_so, ?5), \
                            versao_seguranca = versao_seguranca + 1, \
                            atualizado_em = ?6 \
                      WHERE pessoa = ?7",
                )
                .bind(&convite.nome_sugerido)
                .bind(papel_para_str(convite.papel))
                .bind(escopo_para_str(convite.escopo_acesso))
                .bind(senha_hash_argon2id)
                .bind(&convite.usuario_so_sugerido)
                .bind(agora_s)
                .bind(&c.pessoa)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.ativar_provisoria"))?;
                (c.pessoa, true)
            }
            Some(_) => {
                break 'tx Err(ErroC3::conflito(
                    "conta.email_em_uso",
                    "Já existe conta ativa ou suspensa para o e-mail deste convite.",
                )
                .com_regra("C3-19.2"));
            }
            None => {
                sqlx::query(
                    "INSERT INTO auth_contas ( \
                        pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
                        senha_hash, usuario_so, criado_em, atualizado_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 'ativa', 'local', ?6, ?7, ?8, ?8)",
                )
                .bind(&pessoa_norm)
                .bind(&convite.email)
                .bind(&convite.nome_sugerido)
                .bind(papel_para_str(convite.papel))
                .bind(escopo_para_str(convite.escopo_acesso))
                .bind(senha_hash_argon2id)
                .bind(&convite.usuario_so_sugerido)
                .bind(agora_s)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.insert_conta"))?;
                (pessoa_norm, false)
            }
        };

        for area in &convite.areas {
            sqlx::query(
                "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(area_id, pessoa) DO UPDATE SET papel_area = excluded.papel_area",
            )
            .bind(&area.area_id)
            .bind(&pessoa_final)
            .bind(papel_area_para_str(area.papel_area))
            .bind(&convite.criado_por)
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.upsert_area"))?;
        }

        for app in &convite.apps {
            let slug = app.app_slug.trim().to_ascii_lowercase();
            sqlx::query(
                "INSERT INTO pessoas_apps_acesso (pessoa, app_slug, papel_app, concedido_por, concedido_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
                 ON CONFLICT(pessoa, app_slug) DO UPDATE SET \
                    papel_app = excluded.papel_app, \
                    atualizado_em = excluded.atualizado_em",
            )
            .bind(&pessoa_final)
            .bind(&slug)
            .bind(&app.papel_app)
            .bind(&convite.criado_por)
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.upsert_app"))?;
        }

        let conta = carregar_conta_tx(&mut *tx, &pessoa_final)
            .await?
            .ok_or_else(|| ErroC3::indisponivel("conta.leitura_falhou", "Falha ao reler conta."))?;

        // M21 / C3-40.2: a projeção `pessoas` (046) acompanha `auth_contas.email` na MESMA
        // transação do aceite.
        sincronizar_pessoa_do_aceite_tx(&mut *tx, &conta, agora_s).await?;

        Ok(ResultadoAceiteConvite {
            convite,
            conta,
            atualizou_conta_provisoria: atualizou_provisoria,
        })
        })
    }

    /// Valida (somente leitura) um convite pendente a partir do token em claro (`SHA-256`, `C3-19.2`).
    pub async fn validar_convite_por_token(
        &self,
        token_opaco: &str,
        agora_s: i64,
    ) -> Result<ConviteRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let token_hash = sha256_hex(token_opaco.trim().as_bytes());
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "validar_convite.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: ConviteRow = sqlx::query_as(SQL_SELECT_CONVITE_POR_TOKEN_HASH)
            .bind(&token_hash)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "validar_convite.select"))?
            .ok_or_else(|| {
                ErroC3::nao_autenticado("convite.invalido", "Convite não encontrado.")
                    .com_regra("C3-19.2")
            })?;
        let conv = ConviteRegistro::try_from(row)?;
        if conv.aceito_em.is_some()
            || conv.cancelado_em.is_some()
            || agora_s < conv.criado_em
            || agora_s >= conv.expira_em
        {
            return Err(ErroC3::novo(
                410,
                "convite.expirado_ou_consumido",
                "Convite expirado, cancelado ou já aceito.",
                false,
            )
            .com_regra("C3-19.2"));
        }
        Ok(conv)
    }

    /// Cancela convite pendente em CAS atômico.
    pub async fn cancelar_convite(&self, convite_id: &str, agora_s: i64) -> Result<bool, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_c3!(&self.nucleo, "cancelar_convite", |tx| {
            let res = sqlx::query(
                "UPDATE auth_convites SET cancelado_em = ?1 \
              WHERE id = ?2 AND aceito_em IS NULL AND cancelado_em IS NULL",
            )
            .bind(agora_s)
            .bind(convite_id.trim())
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "cancelar_convite.update"))?;
            Ok(res.rows_affected() == 1)
        })
    }

    /// Poda de manutenção (D5): apaga convites com `expira_em` vencido há mais de 30 dias
    /// (aceitos, cancelados ou nunca usados: depois disso só a auditoria em `registro` conta a
    /// história) e desafios de `auth_desafios` vencidos há mais de 24 h (TTL máximo de 300 s:
    /// nenhum estado, nem `aberto`, ainda serve). Não apaga linha que outra tabela referencia:
    /// - convite citado em `ajudante_operacoes`: o `ON DELETE RESTRICT` abortaria o lote inteiro;
    /// - desafio citado por qualquer das 11 colunas com `REFERENCES auth_desafios` das migrações
    ///   oficiais (todas `ON DELETE SET NULL`). Nenhum gatilho barra esse `SET NULL` (o de
    ///   `agenda_scripts`, `trg_agenda_scripts_aprovador_admin_upd`, até abre exceção para ele):
    ///   o motivo é guardar, enquanto o registro vivo existir (script aprovado, regra, acesso,
    ///   operação do ajudante, login), o elo com o desafio Nível 3 que o provou, que a trilha e
    ///   quem queima o desafio pelo id (`revogar_script`, `remover_item` do C6) ainda usam. A poda
    ///   só limpa desafio órfão.
    ///
    /// Convites vão primeiro, para o desafio do convite podado ficar livre na mesma chamada.
    /// `lote` é o teto somado das duas tabelas (`0` não faz nada; acima de 5.000 vira 5.000).
    /// Devolve quantas linhas apagou.
    ///
    /// Custo (`EXPLAIN QUERY PLAN` sobre as migrações oficiais): a parte de convites faz `SCAN`
    /// de `auth_convites` mais `TEMP B-TREE` para o `ORDER BY` (o único índice com `expira_em` é
    /// `idx_auth_convites_email(email, expira_em)`), com busca indexada em
    /// `idx_ajudante_ops_conv` por linha. A de desafios entra por `idx_auth_desafios_expira`
    /// (`expira_em < ?`), mas cada `NOT EXISTS` é `SCAN` da tabela que referencia (nenhuma tem
    /// índice na coluna do desafio), por candidato; os desafios vencidos ainda referenciados são
    /// revisitados em toda chamada. Sem migração nova não há como indexar: quem chama deve rodar
    /// isto na manutenção, no máximo 1×/hora, com `lote` na casa de centenas.
    pub async fn podar_desafios_e_convites_vencidos(
        &self,
        agora_s: i64,
        lote: u32,
    ) -> Result<u64, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let lote = i64::from(lote.min(5_000));
        if lote == 0 {
            return Ok(0);
        }
        let limite_convites = agora_s.saturating_sub(30 * 86_400);
        let limite_desafios = agora_s.saturating_sub(86_400);
        tx_imediata_c3!(&self.nucleo, "podar_desafios_e_convites_vencidos", |tx| {
            let convites = sqlx::query(
                "DELETE FROM auth_convites WHERE id IN ( \
                    SELECT c.id FROM auth_convites c \
                     WHERE c.expira_em < ?1 \
                       AND NOT EXISTS (SELECT 1 FROM ajudante_operacoes o WHERE o.convite_id = c.id) \
                     ORDER BY c.expira_em LIMIT ?2)",
            )
            .bind(limite_convites)
            .bind(lote)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "podar_desafios_e_convites_vencidos.convites"))?
            .rows_affected();
            let resta = lote.saturating_sub(i64::try_from(convites).unwrap_or(lote));
            if resta <= 0 {
                return Ok(convites);
            }
            let desafios = sqlx::query(
                "DELETE FROM auth_desafios WHERE id IN ( \
                    SELECT d.id FROM auth_desafios d \
                     WHERE d.expira_em < ?1 \
                       AND NOT EXISTS (SELECT 1 FROM auth_convites x WHERE x.desafio_n3_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM ajudante_operacoes x WHERE x.desafio_n3_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM agentes_contas x WHERE x.desafio_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM agentes_provedores_nos x WHERE x.desafio_n3_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM agentes_contas_acessos x WHERE x.desafio_n3_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM agentes_contas_regras x WHERE x.desafio_n3_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM agentes_contas_logins x \
                                        WHERE x.desafio_id = d.id OR x.conducao_desafio_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM agenda_scripts x WHERE x.desafio_n3_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM rede_alteracoes x WHERE x.desafio_n3_id = d.id) \
                       AND NOT EXISTS (SELECT 1 FROM proxy_warp_ajudante_ops x WHERE x.desafio_n3_id = d.id) \
                     ORDER BY d.expira_em LIMIT ?2)",
            )
            .bind(limite_desafios)
            .bind(resta)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "podar_desafios_e_convites_vencidos.desafios"))?
            .rows_affected();
            Ok(convites.saturating_add(desafios))
        })
    }

    // ---------------------------------------------------------------------
    // 4. Sessões Web, Aparelhos Confiáveis, Dispositivos e Revogação em Lote
    // ---------------------------------------------------------------------

    /// Cria e persiste sessão Web em `sessoes_web` gravando somente `SHA-256(id_opaco)`.
    pub async fn criar_sessao_web(
        &self,
        params: &ParametrosCriarSessaoWeb,
    ) -> Result<SessaoWebRegistro, ErroC3> {
        validar_timestamp_nao_negativo(params.agora_s)?;
        let reg = criar_sessao_web(params)?;
        tx_imediata_c3!(&self.nucleo, "criar_sessao_web", |tx| {
            sqlx::query(
                "INSERT INTO sessoes_web ( \
                sessao_hash, pessoa, versao_seguranca, epoca_seguranca_global, \
                ip_criacao, ip_ultimo, ua_resumo, mfa_verificado_em, mfa_metodo, \
                criado_em, ultimo_uso_em, expira_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .bind(&reg.sessao_hash)
            .bind(&reg.pessoa)
            .bind(u64_para_i64(reg.versao_seguranca, "versao_seguranca")?)
            .bind(u64_para_i64(
                reg.epoca_seguranca_global,
                "epoca_seguranca_global",
            )?)
            .bind(&reg.ip_criacao)
            .bind(&reg.ip_ultimo)
            .bind(&reg.ua_resumo)
            .bind(reg.mfa_verificado_em)
            .bind(reg.mfa_metodo.map(metodo_mfa_para_str))
            .bind(reg.criado_em)
            .bind(reg.ultimo_uso_em)
            .bind(reg.expira_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_sessao_web.insert"))?;

            Ok(reg)
        })
    }

    /// Valida sessão Web (`versao_seguranca`, `epoca_seguranca_global`, inatividade `14 d`, teto `30 d`
    /// e recuo de relógio fail-closed) e atualiza `ultimo_uso_em` amortizado (`60 s`).
    pub async fn validar_e_tocar_sessao_web(
        &self,
        id_opaco: &str,
        ip_atual: &str,
        agora_s: i64,
    ) -> Result<(SessaoWebRegistro, ContaAuthRegistro), ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let hash = sha256_hex(id_opaco.as_bytes());
        let (mut sessao, conta, epoca_u64) = {
            let mut conn = self
                .nucleo
                .acquire()
                .await
                .map_err(|e| mapear_erro_sqlite(e, "validar_sessao_web.acquire"))?;
            preparar_pragmas_conexao(&mut conn).await?;

            let sessao_row: SessaoWebRow = sqlx::query_as(
                "SELECT sessao_hash, pessoa, versao_seguranca, epoca_seguranca_global, \
                        ip_criacao, ip_ultimo, ua_resumo, mfa_verificado_em, mfa_metodo, \
                        criado_em, ultimo_uso_em, expira_em, revogada_em \
                   FROM sessoes_web \
                  WHERE sessao_hash = ?1",
            )
            .bind(&hash)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "validar_sessao_web.select"))?
            .ok_or_else(|| {
                ErroC3::nao_autenticado("auth.sessao_invalida", "Sessão web não encontrada.")
            })?;
            let sessao = SessaoWebRegistro::try_from(sessao_row)?;

            let conta_row: ContaAuthRow = sqlx::query_as(SQL_SELECT_CONTA_POR_PESSOA)
                .bind(&sessao.pessoa)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "validar_sessao_web.conta"))?
                .ok_or_else(|| {
                    ErroC3::nao_autenticado(
                        "auth.sessao_invalida",
                        "Conta da sessão não encontrada.",
                    )
                })?;
            let conta = ContaAuthRegistro::try_from(conta_row)?;

            let epoca_global: i64 = sqlx::query_scalar(
                "SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "validar_sessao_web.epoca"))?
            .unwrap_or(1);
            let epoca_u64 = i64_para_u64(epoca_global, "epoca_seguranca_global")?;
            (sessao, conta, epoca_u64)
        };
        let conta_auth = conta.como_estado_auth(epoca_u64, false);

        let renov = validar_vigencia_sessao_web(&sessao, &conta_auth, epoca_u64, agora_s)?;
        if renov.deve_atualizar_ultimo_uso {
            tx_imediata_c3!(&self.nucleo, "validar_sessao_web", 'tx, |tx| {
                let upd = sqlx::query(
                    "UPDATE sessoes_web \
                        SET ultimo_uso_em = ?1, expira_em = ?2, ip_ultimo = ?3 \
                      WHERE sessao_hash = ?4 AND revogada_em IS NULL",
                )
                .bind(renov.novo_ultimo_uso_em)
                .bind(renov.novo_expira_em)
                .bind(ip_atual.trim())
                .bind(&sessao.sessao_hash)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "validar_sessao_web.touch"))?;
                if upd.rows_affected() != 1 {
                    break 'tx Err(ErroC3::nao_autenticado(
                        "auth.sessao_invalida",
                        "Sessão web revogada concorrentemente.",
                    ));
                }
                Ok(())
            })?;
            sessao.ultimo_uso_em = renov.novo_ultimo_uso_em;
            sessao.expira_em = renov.novo_expira_em;
            sessao.ip_ultimo = ip_atual.trim().to_owned();
        }

        Ok((sessao, conta))
    }

    /// Revoga uma única sessão Web (`sessao_hash`) em CAS.
    pub async fn revogar_sessao_web(
        &self,
        sessao_hash: &str,
        agora_s: i64,
    ) -> Result<bool, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_c3!(&self.nucleo, "revogar_sessao_web", |tx| {
            let res = sqlx::query(
            "UPDATE sessoes_web SET revogada_em = ?1 WHERE sessao_hash = ?2 AND revogada_em IS NULL",
        )
        .bind(agora_s)
        .bind(sessao_hash.trim())
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "revogar_sessao_web.update"))?;
            // M1-WIRE-2: inscrições de push da sessão saem na mesma transação.
            apagar_push_web_tx(&mut *tx, PushWebEncerrado::Sessao(sessao_hash.trim())).await?;
            Ok(res.rows_affected() == 1)
        })
    }

    /// Incrementa `versao_seguranca += 1` e revoga em lote sessões Web (opcionalmente preservando
    /// a sessão atual já promovida à nova versão), aparelhos lembrados e sessões de dispositivo.
    pub async fn revogar_tudo_da_pessoa_com_nova_versao(
        &self,
        pessoa: &str,
        preservar_sessao_hash: Option<&str>,
        agora_s: i64,
    ) -> Result<ResultadoRevogacaoEmLote, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "revogar_lote", |tx| {
            let res =
                revogar_tudo_da_pessoa_tx(&mut *tx, &pessoa_norm, preservar_sessao_hash, agora_s)
                    .await?;
            Ok(res)
        })
    }

    /// Registra aparelho lembrado (`auth_aparelhos_confiaveis`, teto `10`/conta despejando o mais antigo).
    pub async fn registrar_aparelho_confiavel(
        &self,
        params: &ParametrosAparelhoLembrado,
    ) -> Result<ResultadoRegistroAparelhoLembrado, ErroC3> {
        validar_timestamp_nao_negativo(params.agora_s)?;
        let pessoa_norm = normalizar_pessoa(&params.pessoa)?;
        tx_imediata_c3!(&self.nucleo, "registrar_aparelho_conf", 'tx, |tx| {

        let (politica_2fa, _) = carregar_politica_e_epoca_ou_padrao_tx(&mut *tx).await?;
        let rows: Vec<AparelhoConfiavelRow> = sqlx::query_as(
            "SELECT token_hash, pessoa, versao_seguranca, epoca_seguranca_global, \
                    ua_resumo, criado_em, expira_em, revogado_em \
               FROM auth_aparelhos_confiaveis \
              WHERE pessoa = ?1 AND revogado_em IS NULL \
              ORDER BY criado_em ASC, token_hash ASC",
        )
        .bind(&pessoa_norm)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "registrar_aparelho_conf.select"))?;

        let mut ativos = Vec::with_capacity(rows.len());
        for r in rows {
            ativos.push(RegistroAparelhoLembrado::try_from(r)?);
        }

        let resultado = registrar_aparelho_lembrado(&mut ativos, &politica_2fa, params)?;

        for despejado in &resultado.despejados_token_hashes {
            sqlx::query(
                "UPDATE auth_aparelhos_confiaveis SET revogado_em = ?1 \
                  WHERE token_hash = ?2 AND revogado_em IS NULL",
            )
            .bind(params.agora_s)
            .bind(despejado)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_aparelho_conf.despejar"))?;
        }

        sqlx::query(
            "INSERT INTO auth_aparelhos_confiaveis ( \
                token_hash, pessoa, versao_seguranca, epoca_seguranca_global, \
                ua_resumo, criado_em, expira_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&resultado.registro.token_hash)
        .bind(&resultado.registro.pessoa)
        .bind(u64_para_i64(
            resultado.registro.versao_seguranca,
            "versao_seguranca",
        )?)
        .bind(u64_para_i64(
            resultado.registro.epoca_seguranca_global,
            "epoca_seguranca_global",
        )?)
        .bind(&resultado.registro.ua_resumo)
        .bind(resultado.registro.criado_em)
        .bind(resultado.registro.expira_em)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "registrar_aparelho_conf.insert"))?;

        // Garante teto <= 10 após inserção.
        let ativos_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM auth_aparelhos_confiaveis \
              WHERE pessoa = ?1 AND revogado_em IS NULL AND expira_em > ?2",
        )
        .bind(&pessoa_norm)
        .bind(params.agora_s)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "registrar_aparelho_conf.count"))?;
        if usize::try_from(ativos_count).unwrap_or(0) > MAX_APARELHOS_LEMBRADOS_POR_CONTA {
            break 'tx Err(ErroC3::conflito(
                "auth.limite_aparelhos_lembrados",
                "Teto de aparelhos lembrados excedido.",
            ));
        }

        Ok(resultado)
        })
    }

    /// Valida cookie de aparelho lembrado (jamais dispensando Nível 3, `titular_reauth` ou pareamento).
    pub async fn validar_aparelho_confiavel(
        &self,
        token_opaco: &str,
        pessoa: &str,
        finalidade: FinalidadeMfaTrust,
        agora_s: i64,
    ) -> Result<(), ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let token_hash = sha256_hex(token_opaco.as_bytes());
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "validar_aparelho_conf.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;

        let row: AparelhoConfiavelRow = sqlx::query_as(
            "SELECT token_hash, pessoa, versao_seguranca, epoca_seguranca_global, \
                    ua_resumo, criado_em, expira_em, revogado_em \
               FROM auth_aparelhos_confiaveis \
              WHERE token_hash = ?1",
        )
        .bind(&token_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "validar_aparelho_conf.select"))?
        .ok_or_else(|| {
            ErroC3::nao_autenticado(
                "auth.aparelho_lembrado_invalido",
                "Aparelho lembrado não encontrado.",
            )
        })?;
        let reg = RegistroAparelhoLembrado::try_from(row)?;

        let conta_row: ContaAuthRow = sqlx::query_as(SQL_SELECT_CONTA_POR_PESSOA)
            .bind(&pessoa_norm)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "validar_aparelho_conf.conta"))?
            .ok_or_else(|| {
                ErroC3::nao_autenticado("auth.aparelho_lembrado_invalido", "Conta inexistente.")
            })?;
        let conta = ContaAuthRegistro::try_from(conta_row)?;
        if conta.estado != EstadoConta::Ativa {
            return Err(ErroC3::nao_autenticado(
                "auth.aparelho_lembrado_invalido",
                "Conta inativa para validação de aparelho lembrado.",
            )
            .com_regra("C3-09.4"));
        }

        // Consulta `auth_instalacao_estado` na mesma conexão para evitar deadlock em pool `max_connections(1)`.
        let inst_row: EstadoInstalacaoRow = sqlx::query_as(
            "SELECT epoca_seguranca_global, exigir_2fa_admin, exigir_2fa_equipe, \
                    permitir_lembrar_aparelho_admin, modo_instalacao, politica_so_modo, \
                    email_envio_habilitado, email_envio_tipo, email_envio_remetente, \
                    etag, atualizado_em \
               FROM auth_instalacao_estado \
              WHERE id = 1",
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "validar_aparelho_conf.estado_inst"))?
        .ok_or_else(|| {
            ErroC3::nao_encontrado(
                "instalacao.nao_inicializada",
                "Estado da instalação não encontrado em auth_instalacao_estado.",
            )
        })?;
        let inst = EstadoInstalacaoRegistro::try_from(inst_row)?;
        let conta_auth = conta.como_estado_auth(inst.epoca_seguranca_global, false);

        validar_aparelho_lembrado(
            &reg,
            &conta_auth,
            &inst.politica_2fa,
            inst.epoca_seguranca_global,
            finalidade,
            agora_s,
        )
    }

    /// Cadastra sessão de dispositivo (`sessoes_dispositivo`; trigger `trg_sdev_admin_ins` veta `admin` para `usuario`).
    pub async fn criar_sessao_dispositivo(
        &self,
        entrada: &NovoAparelhoDispositivo,
    ) -> Result<SessaoDispositivoRegistro, ErroC3> {
        validar_timestamp_nao_negativo(entrada.agora_s)?;
        let pessoa_norm = normalizar_pessoa(&entrada.pessoa)?;
        tx_imediata_c3!(&self.nucleo, "criar_sessao_disp", |tx| {
            sqlx::query(
                "INSERT INTO sessoes_dispositivo ( \
                aparelho_id, pessoa, nome, plataforma, chave_publica, algoritmo_chave, \
                escopo, versao_seguranca, epoca_aparelhos, epoca_seguranca_global, \
                criado_em, ultimo_uso_em, ultimo_ip \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12)",
            )
            .bind(entrada.aparelho_id.trim())
            .bind(&pessoa_norm)
            .bind(entrada.nome.trim())
            .bind(entrada.plataforma.trim())
            .bind(entrada.chave_publica.trim())
            .bind(entrada.algoritmo_chave.trim())
            .bind(escopo_aparelho_para_str(entrada.escopo))
            .bind(u64_para_i64(entrada.versao_seguranca, "versao_seguranca")?)
            .bind(u64_para_i64(entrada.epoca_aparelhos, "epoca_aparelhos")?)
            .bind(u64_para_i64(
                entrada.epoca_seguranca_global,
                "epoca_seguranca_global",
            )?)
            .bind(entrada.agora_s)
            .bind(entrada.ip.trim())
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_sessao_disp.insert"))?;

            let row: SessaoDispositivoRow = sqlx::query_as(SQL_SELECT_DISPOSITIVO_POR_ID)
                .bind(entrada.aparelho_id.trim())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "criar_sessao_disp.select"))?;
            row.try_into()
        })
    }

    /// Obtém sessão de dispositivo por `aparelho_id`.
    pub async fn obter_sessao_dispositivo(
        &self,
        aparelho_id: &str,
    ) -> Result<Option<SessaoDispositivoRegistro>, ErroC3> {
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_sessao_disp.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: Option<SessaoDispositivoRow> = sqlx::query_as(SQL_SELECT_DISPOSITIVO_POR_ID)
            .bind(aparelho_id.trim())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_sessao_disp.select"))?;
        row.map(SessaoDispositivoRegistro::try_from).transpose()
    }

    /// Revoga um único dispositivo e todos os seus tokens (`acesso`, `refresh`, `avisos`) em `BEGIN IMMEDIATE`.
    pub async fn revogar_aparelho_dispositivo(
        &self,
        pessoa: &str,
        aparelho_id: &str,
        motivo: &str,
        agora_s: i64,
    ) -> Result<bool, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "revogar_disp", |tx| {
            let res = sqlx::query(
                "UPDATE sessoes_dispositivo \
                SET revogado_em = ?1, motivo_revogacao = ?2 \
              WHERE aparelho_id = ?3 AND pessoa = ?4 AND revogado_em IS NULL",
            )
            .bind(agora_s)
            .bind(motivo.trim())
            .bind(aparelho_id.trim())
            .bind(&pessoa_norm)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "revogar_disp.update"))?;

            if res.rows_affected() == 1 {
                revogar_tokens_de_aparelho_tx(&mut *tx, &pessoa_norm, aparelho_id.trim(), agora_s)
                    .await?;
            }
            Ok(res.rows_affected() == 1)
        })
    }

    /// Revoga todos os aparelhos da pessoa incrementando `epoca_aparelhos += 1` e preservando `sessoes_web` (`C3-13.2`).
    pub async fn revogar_todos_aparelhos_da_pessoa(
        &self,
        pessoa: &str,
        motivo: &str,
        agora_s: i64,
    ) -> Result<ResultadoRevogacaoAparelhos, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "revogar_todos_aparelhos", 'tx, |tx| {

        let upd = sqlx::query(
            "UPDATE auth_contas \
                SET epoca_aparelhos = epoca_aparelhos + 1, atualizado_em = ?1 \
              WHERE pessoa = ?2",
        )
        .bind(agora_s)
        .bind(&pessoa_norm)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "revogar_todos_aparelhos.epoca"))?;
        if upd.rows_affected() != 1 {
            break 'tx Err(ErroC3::nao_encontrado(
                "conta.nao_encontrada",
                "Conta não encontrada.",
            ));
        }

        let nova_epoca: i64 =
            sqlx::query_scalar("SELECT epoca_aparelhos FROM auth_contas WHERE pessoa = ?1")
                .bind(&pessoa_norm)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "revogar_todos_aparelhos.select_epoca"))?;

        let disp =
            revogar_todos_dispositivos_da_pessoa_tx(&mut *tx, &pessoa_norm, motivo, agora_s).await?;


        Ok(ResultadoRevogacaoAparelhos {
            nova_epoca_aparelhos: i64_para_u64(nova_epoca, "epoca_aparelhos")?,
            dispositivos_revogados: disp,
        })
        })
    }

    // ---------------------------------------------------------------------
    // 5. TOTP (segredo cifrado `v2:` + anti-replay persistido) + Códigos de Recuperação (CAS)
    // ---------------------------------------------------------------------

    /// Inicia ativação/reconfiguração de TOTP cifrando o segredo pendente (`v2:`) em `auth_contas`.
    pub async fn iniciar_totp_pendente(
        &self,
        cofre: &Cofre,
        pessoa: &str,
        emissor: &str,
        segredo_20b: &[u8; TOTP_SEGREDO_BYTES],
        titular_reauth_validado: bool,
        agora_s: i64,
    ) -> Result<TotpPendenteIniciado, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "iniciar_totp", |tx| {
            let conta = carregar_conta_tx(&mut *tx, &pessoa_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
                })?;
            let passkeys_qtd = contar_passkeys_ativas_tx(&mut *tx, &pessoa_norm).await?;
            let ja_tem_fator = conta.totp_ativo || passkeys_qtd > 0;

            let iniciado = iniciar_ativacao_totp_com_segredo(
                cofre,
                &pessoa_norm,
                emissor,
                segredo_20b,
                ja_tem_fator,
                titular_reauth_validado,
                agora_s,
            )?;

            sqlx::query(
                "UPDATE auth_contas \
                SET totp_pendente_enc = ?1, \
                    totp_pendente_expira_em = ?2, \
                    atualizado_em = ?3 \
              WHERE pessoa = ?4",
            )
            .bind(&iniciado.totp_pendente_enc)
            .bind(iniciado.expira_em)
            .bind(agora_s)
            .bind(&pessoa_norm)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "iniciar_totp.update"))?;

            Ok(iniciado)
        })
    }

    /// Confirma TOTP pendente, ativa `totp_ativo = 1`, persiste `totp_ultimo_passo`, aplica cascata
    /// `CM-15` se aplicável e gera novo lote de códigos de recuperação revogando o anterior (`C3-09.4`).
    pub async fn confirmar_totp_pendente(
        &self,
        cofre: &Cofre,
        params: &ParametrosConfirmarTotpDb<'_>,
    ) -> Result<(EfeitoConfirmacaoTotp, LoteCodigosRecuperacao), ErroC3> {
        validar_timestamp_nao_negativo(params.agora_s)?;
        let pessoa_norm = normalizar_pessoa(params.pessoa)?;
        tx_imediata_c3!(&self.nucleo, "confirmar_totp", 'tx, |tx| {

        let conta = carregar_conta_tx(&mut *tx, &pessoa_norm)
            .await?
            .ok_or_else(|| {
                ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
            })?;
        let (Some(pendente_enc), Some(pendente_expira_em)) = (
            conta.totp_pendente_enc.as_deref(),
            conta.totp_pendente_expira_em,
        ) else {
            break 'tx Err(ErroC3::nao_autenticado(
                "totp.ativacao_inexistente",
                "Nenhuma ativação TOTP pendente para esta conta.",
            )
            .com_regra("C3-09.4"));
        };
        let pendente_criado_em = pendente_expira_em
            .checked_sub(TTL_TOTP_PENDENTE_S)
            .ok_or_else(|| {
                ErroC3::invalido("totp.ativacao_expirada", "Timestamp TOTP inválido.")
            })?;

        let outras_sessoes: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessoes_web \
              WHERE pessoa = ?1 AND revogada_em IS NULL AND expira_em > ?2 \
                AND (?3 IS NULL OR sessao_hash != ?3)",
        )
        .bind(&pessoa_norm)
        .bind(params.agora_s)
        .bind(params.preservar_sessao_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "confirmar_totp.outras_sessoes"))?;

        let outros_disps: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessoes_dispositivo WHERE pessoa = ?1 AND revogado_em IS NULL",
        )
        .bind(&pessoa_norm)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "confirmar_totp.outros_disps"))?;

        let contexto = ContextoConfirmacaoTotp {
            totp_ja_estava_ativo: conta.totp_ativo,
            totp_ultimo_passo_anterior: conta.totp_ultimo_passo,
            existem_outras_sessoes_ou_aparelhos_sem_2fa: outras_sessoes > 0 || outros_disps > 0,
            agora_s: params.agora_s,
        };

        let efeito = confirmar_ativacao_totp(
            cofre,
            &pessoa_norm,
            pendente_enc,
            pendente_criado_em,
            pendente_expira_em,
            params.codigo_totp,
            &contexto,
        )?;

        sqlx::query(
            "UPDATE auth_contas \
                SET totp_segredo_enc = ?1, \
                    totp_ativo = 1, \
                    totp_ultimo_passo = ?2, \
                    totp_pendente_enc = NULL, \
                    totp_pendente_expira_em = NULL, \
                    atualizado_em = ?3 \
              WHERE pessoa = ?4",
        )
        .bind(pendente_enc)
        .bind(efeito.totp_ultimo_passo)
        .bind(params.agora_s)
        .bind(&pessoa_norm)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "confirmar_totp.update"))?;

        if efeito.incrementar_versao_seguranca {
            let _ = revogar_tudo_da_pessoa_tx(
                &mut *tx,
                &pessoa_norm,
                params.preservar_sessao_hash,
                params.agora_s,
            )
            .await?;
        }

        let lote = gerar_lote_codigos_recuperacao(
            &pessoa_norm,
            params.lote_id,
            params.quantidade_codigos,
            params.pepper_mestre,
            params.agora_s,
        )?;
        salvar_lote_codigos_tx(&mut *tx, &pessoa_norm, &lote, true, params.agora_s).await?;

        Ok((efeito, lote))
        })
    }

    /// Verifica código TOTP contra o segredo `v2:` cifrado e aplica CAS anti-replay atômico
    /// (`UPDATE auth_contas SET totp_ultimo_passo = ?1 WHERE ... AND (totp_ultimo_passo IS NULL OR totp_ultimo_passo < ?1)`).
    pub async fn verificar_e_consumir_totp(
        &self,
        cofre: &Cofre,
        pessoa: &str,
        codigo_totp: &str,
        agora_s: i64,
    ) -> Result<i64, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "verificar_totp", 'tx, |tx| {

        let conta = carregar_conta_tx(&mut *tx, &pessoa_norm)
            .await?
            .ok_or_else(erro_credenciais_invalidas)?;
        if conta.estado != EstadoConta::Ativa || !conta.totp_ativo {
            break 'tx Err(erro_credenciais_invalidas());
        }
        let Some(ref enc) = conta.totp_segredo_enc else {
            break 'tx Err(erro_credenciais_invalidas());
        };
        let segredo = decifrar_segredo_totp(cofre, &pessoa_norm, enc)?;
        let passo_casado = verificar_totp_com_anti_replay(
            segredo.expor(),
            codigo_totp,
            agora_s,
            conta.totp_ultimo_passo,
        )?;

        let cas = sqlx::query(
            "UPDATE auth_contas \
                SET totp_ultimo_passo = ?1, atualizado_em = ?2 \
              WHERE pessoa = ?3 \
                AND estado = 'ativa' \
                AND totp_ativo = 1 \
                AND (totp_ultimo_passo IS NULL OR totp_ultimo_passo < ?1)",
        )
        .bind(passo_casado)
        .bind(agora_s)
        .bind(&pessoa_norm)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "verificar_totp.cas"))?;

        if cas.rows_affected() != 1 {
            break 'tx Err(ErroC3::nao_autenticado(
                "totp.replay_bloqueado",
                "Código TOTP já utilizado ou de passo anterior recusado (anti-replay).",
            )
            .com_regra("C3-09.3"));
        }

        Ok(passo_casado)
        })
    }

    /// Desativa TOTP da conta respeitando política de 2FA obrigatório (`C3-09.4`).
    pub async fn desativar_totp(
        &self,
        cofre: &Cofre,
        pessoa: &str,
        codigo_totp_atual: &str,
        titular_reauth_validado: bool,
        agora_s: i64,
    ) -> Result<EfeitoDesativacaoTotp, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "desativar_totp", |tx| {
            let conta = carregar_conta_tx(&mut *tx, &pessoa_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
                })?;
            let (politica_2fa, _) = carregar_politica_e_epoca_ou_padrao_tx(&mut *tx).await?;
            let tem_passkey = contar_passkeys_ativas_tx(&mut *tx, &pessoa_norm).await? > 0;

            let totp_ok = if let Some(ref enc) = conta.totp_segredo_enc
                && conta.totp_ativo
            {
                if let Ok(seg) = decifrar_segredo_totp(cofre, &pessoa_norm, enc) {
                    verificar_totp_com_anti_replay(
                        seg.expor(),
                        codigo_totp_atual,
                        agora_s,
                        conta.totp_ultimo_passo,
                    )
                    .is_ok()
                } else {
                    false
                }
            } else {
                false
            };

            let efeito = validar_desativacao_totp(
                conta.papel,
                &politica_2fa,
                tem_passkey,
                titular_reauth_validado,
                totp_ok,
            )?;

            sqlx::query(
                "UPDATE auth_contas \
                SET totp_ativo = 0, \
                    totp_segredo_enc = NULL, \
                    totp_ultimo_passo = NULL, \
                    totp_pendente_enc = NULL, \
                    totp_pendente_expira_em = NULL, \
                    atualizado_em = ?1 \
              WHERE pessoa = ?2",
            )
            .bind(agora_s)
            .bind(&pessoa_norm)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "desativar_totp.update"))?;

            sqlx::query(
                "UPDATE auth_codigos_recuperacao SET revogado_em = ?1 \
              WHERE pessoa = ?2 AND usado_em IS NULL AND revogado_em IS NULL",
            )
            .bind(agora_s)
            .bind(&pessoa_norm)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "desativar_totp.revogar_codigos"))?;

            let _ = revogar_tudo_da_pessoa_tx(&mut *tx, &pessoa_norm, None, agora_s).await?;
            Ok(efeito)
        })
    }

    /// Salva um lote de códigos de recuperação descartáveis (`auth_codigos_recuperacao`).
    pub async fn salvar_lote_codigos_recuperacao(
        &self,
        pessoa: &str,
        lote: &LoteCodigosRecuperacao,
        revogar_anteriores: bool,
        agora_s: i64,
    ) -> Result<usize, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "salvar_lote_codigos", |tx| {
            let inseridos =
                salvar_lote_codigos_tx(&mut *tx, &pessoa_norm, lote, revogar_anteriores, agora_s)
                    .await?;
            Ok(inseridos)
        })
    }

    /// Consome atomicamente (uso único CAS) um código de recuperação descartável (`C3-10.3`).
    pub async fn consumir_codigo_recuperacao_cas(
        &self,
        pepper_mestre: &[u8],
        pessoa: &str,
        codigo_fornecido: &str,
        agora_s: i64,
    ) -> Result<ResultadoConsumoCodigoRecuperacao, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let norm = normalizar_codigo_recuperacao(codigo_fornecido)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;

        tx_imediata_c3!(&self.nucleo, "consumir_cod_rec", 'tx, |tx| {

        // Exige conta ativa e TOTP ativo dentro da própria transação `BEGIN IMMEDIATE` (`C3-10.3`, `C3-19.3`).
        let conta = carregar_conta_tx(&mut *tx, &pessoa_norm)
            .await?
            .ok_or_else(erro_credenciais_invalidas)?;
        if conta.estado != EstadoConta::Ativa || !conta.totp_ativo {
            break 'tx Err(erro_credenciais_invalidas());
        }

        let rows: Vec<CodigoRecuperacaoRow> = sqlx::query_as(
            "SELECT id, pessoa, lote_id, sal_b64, codigo_hash, criado_em, usado_em, revogado_em \
               FROM auth_codigos_recuperacao \
              WHERE pessoa = ?1 AND usado_em IS NULL AND revogado_em IS NULL \
              ORDER BY id ASC",
        )
        .bind(&pessoa_norm)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "consumir_cod_rec.select"))?;

        // Varre todos os códigos ativos sem curto-circuito em tempo constante.
        let mut id_casado: Option<i64> = None;
        for row in &rows {
            let Ok(sal_vec) =
                crate::c3::autenticacao_2fa::decodificar_base64_url_sem_pad(&row.sal_b64)
            else {
                continue;
            };
            let Ok(sal_arr): Result<[u8; 16], _> = sal_vec.try_into() else {
                continue;
            };
            let Ok(calculado) =
                derivar_hash_codigo_recuperacao(pepper_mestre, &pessoa_norm, &sal_arr, &norm)
            else {
                continue;
            };
            if igualdade_tempo_constante(calculado.as_bytes(), row.codigo_hash.as_bytes())
                && id_casado.is_none()
            {
                id_casado = Some(row.id);
            }
        }

        let Some(alvo_id) = id_casado else {
            break 'tx Err(erro_credenciais_invalidas());
        };

        let cas = sqlx::query(
            "UPDATE auth_codigos_recuperacao \
                SET usado_em = ?1 \
              WHERE id = ?2 AND pessoa = ?3 AND usado_em IS NULL AND revogado_em IS NULL",
        )
        .bind(agora_s)
        .bind(alvo_id)
        .bind(&pessoa_norm)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "consumir_cod_rec.cas"))?;

        if cas.rows_affected() != 1 {
            break 'tx Err(erro_credenciais_invalidas());
        }

        let restantes_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM auth_codigos_recuperacao \
              WHERE pessoa = ?1 AND usado_em IS NULL AND revogado_em IS NULL",
        )
        .bind(&pessoa_norm)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "consumir_cod_rec.count"))?;


        let restantes = usize::try_from(restantes_i64).unwrap_or(0);
        let registro_id = i64_para_u64(alvo_id, "auth_codigos_recuperacao.id")?;
        Ok(ResultadoConsumoCodigoRecuperacao {
            registro_id,
            restantes,
            aviso_sino: format!("Código de recuperação utilizado · restam {restantes}"),
        })
        })
    }

    /// Lista códigos de recuperação ainda ativos (não usados nem revogados) da conta.
    pub async fn listar_codigos_recuperacao_ativos(
        &self,
        pessoa: &str,
    ) -> Result<Vec<CodigoRecuperacaoArmazenado>, ErroC3> {
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_cod_rec.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let rows: Vec<CodigoRecuperacaoRow> = sqlx::query_as(
            "SELECT id, pessoa, lote_id, sal_b64, codigo_hash, criado_em, usado_em, revogado_em \
               FROM auth_codigos_recuperacao \
              WHERE pessoa = ?1 AND usado_em IS NULL AND revogado_em IS NULL \
              ORDER BY id ASC",
        )
        .bind(&pessoa_norm)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "listar_cod_rec.select"))?;
        rows.into_iter()
            .map(CodigoRecuperacaoArmazenado::try_from)
            .collect()
    }

    // ---------------------------------------------------------------------
    // 6. Passkeys WebAuthn (`sign_count` monotônico CAS) + `desafios_webauthn`
    // ---------------------------------------------------------------------

    /// Cria desafio WebAuthn (`webauthn_registro` ou `webauthn_login`, `TTL = 120 s`) em `auth_desafios`.
    pub async fn criar_desafio_webauthn_db(
        &self,
        req: &NovoDesafioWebAuthnDb<'_>,
    ) -> Result<DesafioWebAuthn, ErroC3> {
        validar_timestamp_nao_negativo(req.agora_s)?;
        if let Some(enc) = req.estado_webauthn_enc
            && !enc.starts_with("v2:")
        {
            return Err(ErroC3::invalido(
                "passkey.estado_nao_cifrado",
                "estado_webauthn_enc deve estar cifrado em formato v2:.",
            )
            .com_regra("C3-11.2"));
        }
        let desafio = criar_desafio_webauthn(
            req.id_opaco,
            req.tipo,
            req.pessoa,
            req.origem_requisicao,
            req.cfg,
            req.agora_s,
        )?;

        tx_imediata_c3!(&self.nucleo, "criar_desafio_webauthn", |tx| {
            sqlx::query(
                "INSERT INTO auth_desafios ( \
                id, tipo, pessoa, origem_http, estado_webauthn_enc, estado, criado_em, expira_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'aberto', ?6, ?7)",
            )
            .bind(&desafio.id)
            .bind(tipo_webauthn_para_str(desafio.tipo))
            .bind(&desafio.pessoa)
            .bind(req.origem_requisicao.trim())
            .bind(req.estado_webauthn_enc)
            .bind(desafio.criado_em)
            .bind(desafio.expira_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_desafio_webauthn.insert"))?;

            Ok(desafio)
        })
    }

    /// Consome atomicamente o desafio `webauthn_registro` (verificando `desafio.pessoa`) e grava a Passkey.
    pub async fn registrar_passkey(
        &self,
        desafio_id: &str,
        passkey: &PasskeyRegistrada,
        agora_s: i64,
    ) -> Result<PasskeyRegistrada, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        if !passkey.passkey_json_enc.starts_with("v2:") {
            return Err(ErroC3::invalido(
                "passkey.cifragem_invalida",
                "Credencial Passkey deve estar cifrada em formato v2:.",
            )
            .com_regra("C3-11.2"));
        }
        let pessoa_norm = normalizar_pessoa(&passkey.pessoa)?;
        tx_imediata_c3!(&self.nucleo, "registrar_passkey", 'tx, |tx| {

        let cas = sqlx::query(
            "UPDATE auth_desafios \
                SET estado = 'consumido', consumido_em = ?1 \
              WHERE id = ?2 \
                AND tipo = 'webauthn_registro' \
                AND pessoa = ?3 \
                AND estado = 'aberto' \
                AND consumido_em IS NULL \
                AND criado_em <= ?1 \
                AND expira_em > ?1",
        )
        .bind(agora_s)
        .bind(desafio_id.trim())
        .bind(&pessoa_norm)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "registrar_passkey.cas_desafio"))?;

        if cas.rows_affected() != 1 {
            break 'tx Err(ErroC3::nao_autenticado(
                "passkey.desafio_invalido",
                "Desafio de registro WebAuthn inválido, expirado, de outro titular ou já consumido.",
            )
            .com_regra("C3-11.2"));
        }

        sqlx::query(
            "INSERT INTO auth_passkeys ( \
                id, pessoa, credencial_id_b64, apelido, passkey_json_enc, aaguid, \
                sign_count, suporta_uv, backup_eligivel, criado_em, ultimo_uso_em, revogada_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(passkey.id.trim())
        .bind(&pessoa_norm)
        .bind(passkey.credencial_id_b64.trim())
        .bind(passkey.apelido.trim())
        .bind(&passkey.passkey_json_enc)
        .bind(&passkey.aaguid)
        .bind(i64::from(passkey.sign_count))
        .bind(bool_para_i64(passkey.suporta_uv))
        .bind(bool_para_i64(passkey.backup_eligivel))
        .bind(passkey.criado_em)
        .bind(passkey.ultimo_uso_em)
        .bind(passkey.revogada_em)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "registrar_passkey.insert"))?;

        let row: PasskeyRow = sqlx::query_as(SQL_SELECT_PASSKEY_POR_ID)
            .bind(passkey.id.trim())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_passkey.select"))?;
        row.try_into()
        })
    }

    /// Autentica Passkey WebAuthn em transação `BEGIN IMMEDIATE`:
    /// - valida `desafio.pessoa` quando vinculado;
    /// - consome `auth_desafios` (`webauthn_login`) em CAS único (`rows_affected() == 1`);
    /// - avança `sign_count` em CAS monotônico (`WHERE sign_count = 0 OR sign_count < ?1`);
    /// - em suspeita de clonagem (`sign_count` regressivo/estagnado com anterior `> 0`), revoga a
    ///   Passkey e queima o desafio atomicamente antes de devolver `401 passkey.clonagem_suspeita`.
    pub async fn autenticar_passkey_webauthn(
        &self,
        cfg: &ConfigWebAuthn,
        assercao: &AssercaoWebAuthn,
        exige_uv: bool,
        agora_s: i64,
    ) -> Result<(PasskeyRegistrada, ResultadoAssercaoWebAuthn), ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_desfecho_c3!(&self.nucleo, "autenticar_passkey", 'tx, |tx| {
            let desafio_row: DesafioAuthRow = sqlx::query_as(SQL_SELECT_DESAFIO_POR_ID)
                .bind(assercao.desafio_id.trim())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "autenticar_passkey.select_desafio"))?
                .ok_or_else(|| {
                    ErroC3::nao_autenticado(
                        "passkey.desafio_invalido",
                        "Desafio WebAuthn não encontrado.",
                    )
                    .com_regra("C3-11.3")
                })?;
            let mut desafio = desafio_row_para_webauthn(&desafio_row)?;

            let pk_row: PasskeyRow = sqlx::query_as(SQL_SELECT_PASSKEY_POR_CRED_ID)
                .bind(assercao.credencial_id_b64.trim())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "autenticar_passkey.select_passkey"))?
                .ok_or_else(|| {
                    ErroC3::nao_autenticado(
                        "passkey.assercao_invalida",
                        "Credencial Passkey desconhecida.",
                    )
                    .com_regra("C3-11.3")
                })?;
            let mut passkey = PasskeyRegistrada::try_from(pk_row)?;

            // Exige conta existente e ativa dentro da própria transação `BEGIN IMMEDIATE` (`C3-19.3`).
            let conta_pk = carregar_conta_tx(&mut *tx, &passkey.pessoa)
                .await?
                .ok_or_else(erro_credenciais_invalidas)?;
            if conta_pk.estado != EstadoConta::Ativa {
                break 'tx Ok(DesfechoTxC3::Reverter(erro_credenciais_invalidas()));
            }

            match validar_assercao_webauthn_login(
                cfg,
                &mut desafio,
                &mut passkey,
                assercao,
                exige_uv,
                agora_s,
            ) {
                Ok(resultado) => {
                    let cas_desafio = sqlx::query(
                        "UPDATE auth_desafios \
                            SET estado = 'consumido', consumido_em = ?1 \
                          WHERE id = ?2 \
                            AND tipo = 'webauthn_login' \
                            AND estado = 'aberto' \
                            AND consumido_em IS NULL \
                            AND criado_em <= ?1 \
                            AND expira_em > ?1 \
                            AND (pessoa IS NULL OR pessoa = ?3)",
                    )
                    .bind(agora_s)
                    .bind(&desafio.id)
                    .bind(&passkey.pessoa)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "autenticar_passkey.cas_desafio"))?;
                    if cas_desafio.rows_affected() != 1 {
                        break 'tx Ok(DesfechoTxC3::Reverter(
                            ErroC3::nao_autenticado(
                                "passkey.desafio_invalido",
                                "Desafio WebAuthn já consumido ou inválido.",
                            )
                            .com_regra("C3-11.3"),
                        ));
                    }

                    let cas_pk = sqlx::query(
                        "UPDATE auth_passkeys \
                            SET sign_count = ?1, ultimo_uso_em = ?2 \
                          WHERE id = ?3 \
                            AND revogada_em IS NULL \
                            AND (sign_count = 0 OR sign_count < ?1)",
                    )
                    .bind(i64::from(resultado.sign_count_atualizado))
                    .bind(agora_s)
                    .bind(&passkey.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "autenticar_passkey.cas_sign_count"))?;
                    if cas_pk.rows_affected() != 1 {
                        break 'tx Ok(DesfechoTxC3::Reverter(
                            ErroC3::nao_autenticado(
                                "passkey.clonagem_suspeita",
                                "Falha no CAS monotônico de sign_count da Passkey.",
                            )
                            .com_regra("C3-11.3"),
                        ));
                    }

                    Ok(DesfechoTxC3::Confirmar(Ok((passkey, resultado))))
                }
                Err(err) if err.codigo == "passkey.clonagem_suspeita" => {
                    sqlx::query(
                        "UPDATE auth_passkeys SET revogada_em = ?1 WHERE id = ?2 AND revogada_em IS NULL",
                    )
                    .bind(agora_s)
                    .bind(&passkey.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "autenticar_passkey.revogar_clonada"))?;

                    sqlx::query(
                        "UPDATE auth_desafios SET estado = 'queimado' WHERE id = ?1 AND estado = 'aberto'",
                    )
                    .bind(&desafio.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "autenticar_passkey.queimar_desafio"))?;

                    Ok(DesfechoTxC3::Confirmar(Err(err)))
                }
                Err(err) if err.codigo == "passkey.desafio_expirado" => {
                    sqlx::query(
                        "UPDATE auth_desafios SET estado = 'expirado' WHERE id = ?1 AND estado = 'aberto'",
                    )
                    .bind(&desafio.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "autenticar_passkey.expirar_desafio"))?;
                    Ok(DesfechoTxC3::Confirmar(Err(err)))
                }
                Err(err) => Ok(DesfechoTxC3::Reverter(err)),
            }
        })
    }

    /// Lista metadados públicos não secretos das Passkeys ativas de `pessoa` (`C3-11.5`).
    pub async fn listar_passkeys_publicas(
        &self,
        pessoa: &str,
    ) -> Result<Vec<MetadadosPasskeyPublicos>, ErroC3> {
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_passkeys.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let rows: Vec<PasskeyRow> = sqlx::query_as(
            "SELECT id, pessoa, credencial_id_b64, apelido, passkey_json_enc, aaguid, \
                    sign_count, suporta_uv, backup_eligivel, criado_em, ultimo_uso_em, revogada_em \
               FROM auth_passkeys \
              WHERE pessoa = ?1 AND revogada_em IS NULL \
              ORDER BY criado_em ASC",
        )
        .bind(&pessoa_norm)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "listar_passkeys.select"))?;
        let mut saida = Vec::with_capacity(rows.len());
        for row in rows {
            saida.push(PasskeyRegistrada::try_from(row)?.como_metadados_publicos());
        }
        Ok(saida)
    }

    /// Remove (revoga) Passkey respeitando política de último segundo fator obrigatório e incrementando `versao_seguranca += 1`.
    pub async fn remover_passkey(
        &self,
        pessoa: &str,
        passkey_id: &str,
        titular_reauth_validado: bool,
        agora_s: i64,
    ) -> Result<u64, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "remover_passkey", 'tx, |tx| {

        let conta = carregar_conta_tx(&mut *tx, &pessoa_norm)
            .await?
            .ok_or_else(|| {
                ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
            })?;
        let (politica_2fa, _) = carregar_politica_e_epoca_ou_padrao_tx(&mut *tx).await?;
        let passkeys_qtd = contar_passkeys_ativas_tx(&mut *tx, &pessoa_norm).await?;
        validar_remocao_passkey(
            conta.papel,
            &politica_2fa,
            conta.totp_ativo,
            passkeys_qtd,
            titular_reauth_validado,
        )?;

        let upd = sqlx::query(
            "UPDATE auth_passkeys SET revogada_em = ?1 \
              WHERE id = ?2 AND pessoa = ?3 AND revogada_em IS NULL",
        )
        .bind(agora_s)
        .bind(passkey_id.trim())
        .bind(&pessoa_norm)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "remover_passkey.update"))?;
        if upd.rows_affected() != 1 {
            break 'tx Err(ErroC3::nao_encontrado(
                "passkey.nao_encontrada",
                "Passkey não encontrada ou já revogada.",
            ));
        }

        let lote = revogar_tudo_da_pessoa_tx(&mut *tx, &pessoa_norm, None, agora_s).await?;
        Ok(lote.nova_versao_seguranca)
        })
    }

    // ---------------------------------------------------------------------
    // 7. Desafios `admin_nivel3`, `titular_reauth` e `pre_2fa` (CAS atômico)
    // ---------------------------------------------------------------------

    /// Cria e persiste desafio `admin_nivel3` ou `titular_reauth` (`TTL <= 120 s`, `C3-12`).
    pub async fn criar_desafio_confirmacao(
        &self,
        req: &NovoDesafioConfirmacaoDb<'_>,
    ) -> Result<DesafioConfirmacaoDom, ErroC3> {
        validar_timestamp_nao_negativo(req.agora_s)?;
        let desafio = DesafioConfirmacaoDom::criar(
            req.id_opaco,
            req.tipo,
            req.pessoa_titular,
            req.acao_codigo,
            req.resumo_canonico_json,
            req.ttl_s,
            req.agora_s,
        )?;
        tx_imediata_c3!(&self.nucleo, "criar_desafio_conf", |tx| {
            sqlx::query(
                "INSERT INTO auth_desafios ( \
                id, tipo, pessoa, acao_codigo, acao_hash_sha256, resumo_canonico_json, \
                estado, criado_em, expira_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'aberto', ?7, ?8)",
            )
            .bind(&desafio.id)
            .bind(tipo_confirmacao_para_str(desafio.tipo))
            .bind(&desafio.pessoa_titular)
            .bind(&desafio.acao_codigo)
            .bind(&desafio.acao_hash_sha256)
            .bind(&desafio.resumo_canonico_json)
            .bind(desafio.criado_em)
            .bind(desafio.expira_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_desafio_conf.insert"))?;

            Ok(desafio)
        })
    }

    /// Consulta resumo canônico soberano de desafio `admin_nivel3`/`titular_reauth` (somente titular).
    pub async fn consultar_resumo_desafio_confirmacao(
        &self,
        desafio_id: &str,
        pessoa_solicitante: &str,
        agora_s: i64,
    ) -> Result<String, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "consultar_desafio_conf.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: DesafioAuthRow = sqlx::query_as(SQL_SELECT_DESAFIO_POR_ID)
            .bind(desafio_id.trim())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "consultar_desafio_conf.select"))?
            .ok_or_else(|| {
                ErroC3::proibido(
                    "auth.desafio_expirado",
                    "Desafio não encontrado ou expirado.",
                )
            })?;
        let dom = desafio_row_para_confirmacao(&row)?;
        Ok(dom
            .consultar_resumo_soberano(pessoa_solicitante, agora_s)?
            .to_owned())
    }

    /// Confirma e consome atomicamente um desafio `admin_nivel3` ou `titular_reauth` via CAS
    /// (`WHERE consumido_em IS NULL AND estado = 'aberto' AND criado_em <= ?1 AND expira_em > ?1` +
    /// checagem de tipo, titular e ação).
    pub async fn confirmar_e_consumir_desafio_confirmacao(
        &self,
        desafio_id: &str,
        pedido: &PedidoConfirmarDesafio<'_>,
    ) -> Result<DesafioConfirmacaoDom, ErroC3> {
        validar_timestamp_nao_negativo(pedido.agora_s)?;
        tx_imediata_c3!(&self.nucleo, "confirmar_desafio_conf", 'tx, |tx| {

        let row: DesafioAuthRow = sqlx::query_as(SQL_SELECT_DESAFIO_POR_ID)
            .bind(desafio_id.trim())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "confirmar_desafio_conf.select"))?
            .ok_or_else(|| {
                ErroC3::proibido(
                    "auth.desafio_expirado",
                    "Desafio de confirmação não encontrado.",
                )
            })?;
        let mut dom = desafio_row_para_confirmacao(&row)?;
        dom.confirmar_e_consumir(pedido)?;

        let cas = sqlx::query(
            "UPDATE auth_desafios \
                SET estado = 'consumido', consumido_em = ?1 \
              WHERE id = ?2 \
                AND tipo = ?3 \
                AND pessoa = ?4 \
                AND acao_codigo = ?5 \
                AND acao_hash_sha256 = ?6 \
                AND estado = 'aberto' \
                AND consumido_em IS NULL \
                AND criado_em <= ?1 \
                AND expira_em > ?1",
        )
        .bind(pedido.agora_s)
        .bind(&dom.id)
        .bind(tipo_confirmacao_para_str(pedido.tipo_exigido))
        .bind(&dom.pessoa_titular)
        .bind(&dom.acao_codigo)
        .bind(&dom.acao_hash_sha256)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "confirmar_desafio_conf.cas"))?;

        if cas.rows_affected() != 1 {
            break 'tx Err(ErroC3::proibido(
                "auth.desafio_reutilizado",
                "Desafio de confirmação já consumido ou expirado.",
            )
            .com_regra("C3-12"));
        }

        Ok(dom)
        })
    }

    /// Cria desafio pré-2FA (`pre_2fa_web` ou `pre_2fa_primeira_entrada`, `TTL = 300 s`).
    pub async fn criar_desafio_pre_2fa_db(
        &self,
        req: &NovoDesafioPre2faDb,
    ) -> Result<DesafioPre2fa, ErroC3> {
        validar_timestamp_nao_negativo(req.agora_s)?;
        let (desafio, _resp) = criar_desafio_pre_2fa(
            req.id_opaco.clone(),
            req.tipo,
            req.pessoa.as_deref(),
            &req.origem_http,
            &req.ip_prefixo,
            req.metodos.clone(),
            req.agora_s,
        )?;
        tx_imediata_c3!(&self.nucleo, "criar_pre_2fa", |tx| {
            sqlx::query(
            "INSERT INTO auth_desafios ( \
                id, tipo, pessoa, origem_http, ip_prefixo, tentativas, estado, criado_em, expira_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 'aberto', ?6, ?7)",
        )
        .bind(&desafio.id)
        .bind(tipo_pre2fa_para_str(desafio.tipo))
        .bind(&desafio.pessoa)
        .bind(&desafio.origem_http)
        .bind(&desafio.ip_prefixo)
        .bind(desafio.criado_em)
        .bind(desafio.expira_em)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "criar_pre_2fa.insert"))?;

            Ok(desafio)
        })
    }

    /// Verifica e consome desafio pré-2FA em CAS único (queimando atomicamente na 5ª falha).
    pub async fn verificar_e_consumir_desafio_pre_2fa_db(
        &self,
        desafio_id: &str,
        pessoa_esperada: Option<&str>,
        origem_http: &str,
        ip_prefixo: &str,
        fator_valido: bool,
        agora_s: i64,
    ) -> Result<DesafioPre2fa, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_desfecho_c3!(&self.nucleo, "verificar_pre_2fa", 'tx, |tx| {
            let row: DesafioAuthRow = sqlx::query_as(SQL_SELECT_DESAFIO_POR_ID)
                .bind(desafio_id.trim())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "verificar_pre_2fa.select"))?
                .ok_or_else(erro_credenciais_invalidas)?;
            let mut dom = desafio_row_para_pre_2fa(&row)?;

            match verificar_e_consumir_desafio_pre_2fa(
                &mut dom,
                pessoa_esperada,
                origem_http,
                ip_prefixo,
                fator_valido,
                agora_s,
            ) {
                Ok(()) => {
                    let cas = sqlx::query(
                        "UPDATE auth_desafios \
                            SET estado = 'consumido', consumido_em = ?1 \
                          WHERE id = ?2 \
                            AND estado = 'aberto' \
                            AND consumido_em IS NULL \
                            AND criado_em <= ?1 \
                            AND expira_em > ?1",
                    )
                    .bind(agora_s)
                    .bind(&dom.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "verificar_pre_2fa.cas"))?;
                    if cas.rows_affected() != 1 {
                        break 'tx Ok(DesfechoTxC3::Reverter(erro_credenciais_invalidas()));
                    }
                    Ok(DesfechoTxC3::Confirmar(Ok(dom)))
                }
                Err(err) => {
                    sqlx::query(
                        "UPDATE auth_desafios SET tentativas = ?1, estado = ?2 WHERE id = ?3 AND estado = 'aberto'",
                    )
                    .bind(i64::from(dom.tentativas))
                    .bind(estado_desafio_para_str(dom.estado))
                    .bind(&dom.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "verificar_pre_2fa.falha_update"))?;
                    Ok(DesfechoTxC3::Confirmar(Err(err)))
                }
            }
        })
    }

    // ---------------------------------------------------------------------
    // 8. `oidc_estados` (consumo imediato em CAS mesmo em erro subsequente)
    // ---------------------------------------------------------------------

    /// Persiste estado OIDC + PKCE `S256` gravando apenas `SHA-256(state)` e `SHA-256(nonce)`.
    pub async fn criar_estado_oidc(
        &self,
        state_opaco: &str,
        nonce_opaco: &str,
        code_verifier: &str,
        ttl_s: i64,
        agora_s: i64,
    ) -> Result<EstadoFluxoOidc, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        if state_opaco.trim().len() < 16 || nonce_opaco.trim().len() < 16 {
            return Err(ErroC3::invalido(
                "auth.oidc_entropia_insuficiente",
                "state e nonce OIDC devem ter entropia adequada (>= 16 bytes).",
            )
            .com_regra("C3-07.4"));
        }
        if ttl_s <= 0 || ttl_s > TTL_DESAFIO_PRE_2FA_S {
            return Err(ErroC3::invalido(
                "auth.oidc_ttl_invalido",
                "TTL do fluxo OIDC deve ficar entre 1 e 300 segundos.",
            )
            .com_regra("C3-07.4"));
        }
        let code_challenge_s256 = calcular_pkce_s256(code_verifier)?;
        let expira_em = agora_s.checked_add(ttl_s).ok_or_else(|| {
            ErroC3::invalido("auth.oidc_expiracao_overflow", "Estouro de tempo OIDC.")
        })?;
        let estado = EstadoFluxoOidc {
            state_hash: sha256_hex(state_opaco.as_bytes()),
            nonce_hash: sha256_hex(nonce_opaco.as_bytes()),
            code_challenge_s256,
            metodo_pkce: "S256".to_owned(),
            criado_em: agora_s,
            expira_em,
            consumido: false,
        };

        tx_imediata_c3!(&self.nucleo, "criar_oidc", |tx| {
            sqlx::query(
                "INSERT INTO oidc_estados ( \
                state_hash, nonce_hash, code_challenge_s256, metodo_pkce, criado_em, expira_em \
             ) VALUES (?1, ?2, ?3, 'S256', ?4, ?5)",
            )
            .bind(&estado.state_hash)
            .bind(&estado.nonce_hash)
            .bind(&estado.code_challenge_s256)
            .bind(estado.criado_em)
            .bind(estado.expira_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_oidc.insert"))?;

            Ok(estado)
        })
    }

    /// Conclui fluxo OIDC consumindo `state` **imediatamente em transação CAS dedicada** antes de
    /// validar PKCE, `nonce`, `iss`/`aud`/`exp` ou existência de conta — garantindo uso único mesmo
    /// se uma validação subsequente falhar (`C3-07.4`).
    pub async fn concluir_fluxo_oidc(
        &self,
        config: &ConfigOidc,
        state_recebido: &str,
        code_verifier: &str,
        claims: &ClaimsIdTokenOidc,
        agora_s: i64,
    ) -> Result<ContaAuthRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let state_hash = sha256_hex(state_recebido.as_bytes());

        // Transação 1 (comitada imediatamente): consome o state atomicamente via CAS.
        let estado_row: OidcEstadoRow = tx_imediata_c3!(&self.nucleo, "concluir_oidc", 'tx, |tx| {
            let cas = sqlx::query(
                "UPDATE oidc_estados \
                    SET consumido_em = ?1 \
                  WHERE state_hash = ?2 \
                    AND consumido_em IS NULL \
                    AND criado_em <= ?1 \
                    AND expira_em > ?1",
            )
            .bind(agora_s)
            .bind(&state_hash)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "concluir_oidc.cas"))?;

            if cas.rows_affected() != 1 {
                let existente: Option<OidcEstadoRow> = sqlx::query_as(
                    "SELECT state_hash, nonce_hash, code_challenge_s256, metodo_pkce, \
                            criado_em, expira_em, consumido_em \
                       FROM oidc_estados WHERE state_hash = ?1",
                )
                .bind(&state_hash)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "concluir_oidc.check_existente"))?;
                break 'tx match existente {
                    Some(r) if r.consumido_em.is_some() => Err(ErroC3::nao_autenticado(
                        "auth.oidc_estado_reutilizado",
                        "State/nonce OIDC já consumido.",
                    )
                    .com_regra("C3-07.4")),
                    Some(_) => Err(ErroC3::nao_autenticado(
                        "auth.oidc_estado_expirado",
                        "Fluxo OIDC expirado ou com relógio inválido.",
                    )
                    .com_regra("C3-07.4")),
                    None => Err(ErroC3::nao_autenticado(
                        "auth.oidc_state_invalido",
                        "Parâmetro state OIDC desconhecido.",
                    )
                    .com_regra("C3-07.4")),
                };
            }

            let row: OidcEstadoRow = sqlx::query_as(
                "SELECT state_hash, nonce_hash, code_challenge_s256, metodo_pkce, \
                        criado_em, expira_em, consumido_em \
                   FROM oidc_estados WHERE state_hash = ?1",
            )
            .bind(&state_hash)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "concluir_oidc.select"))?;

            Ok(row)
        })?;

        // Agora `state` já está permanentemente consumido no SQLite, mesmo se algo abaixo falhar.
        let mut estado_dom = EstadoFluxoOidc {
            state_hash: estado_row.state_hash,
            nonce_hash: estado_row.nonce_hash,
            code_challenge_s256: estado_row.code_challenge_s256,
            metodo_pkce: estado_row.metodo_pkce,
            criado_em: estado_row.criado_em,
            expira_em: estado_row.expira_em,
            consumido: false,
        };

        let conta_opt = match validar_email(&claims.email) {
            Ok(email_norm) => self.obter_conta_por_email(&email_norm).await?,
            Err(_) => None,
        };
        let conta_ativa = conta_opt
            .as_ref()
            .is_some_and(|c| c.estado == EstadoConta::Ativa);

        let _email_ok = validar_conclusao_oidc(
            config,
            &mut estado_dom,
            state_recebido,
            code_verifier,
            claims,
            conta_ativa,
            agora_s,
        )?;

        conta_opt.ok_or_else(|| {
            ErroC3::proibido(
                "auth.oidc_conta_inexistente",
                "OIDC vincula apenas a conta existente e ativa.",
            )
            .com_regra("C3-07.4")
        })
    }

    // ---------------------------------------------------------------------
    // 9. Áreas, Membros, Apps e Isolamento de Nó `A7` (zero oráculo)
    // ---------------------------------------------------------------------

    /// Cria área e seus membros iniciais dentro de `BEGIN IMMEDIATE` (`C3-23`, `C3-24`).
    pub async fn criar_area(
        &self,
        req: &EntradaCriarArea,
        dono_pessoa: Option<&str>,
        adicionado_por: &str,
        etag_inicial: &str,
        agora_s: i64,
    ) -> Result<AreaRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let dono_norm = match dono_pessoa {
            Some(d) => Some(normalizar_pessoa(d)?),
            None => None,
        };
        tx_imediata_c3!(&self.nucleo, "criar_area", |tx| {
            let ids_existentes: Vec<String> = sqlx::query_scalar("SELECT id FROM areas")
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "criar_area.ids"))?;
            let raizes_existentes: Vec<String> = sqlx::query_scalar("SELECT raiz_rel FROM areas")
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "criar_area.raizes"))?;

            let validada = validar_criacao_area(req, &ids_existentes, &raizes_existentes)?;
            let cota_i64 = validada
                .cota_bytes
                .map(|c| u64_para_i64(c, "cota_bytes"))
                .transpose()?;

            sqlx::query(
                "INSERT INTO areas ( \
                id, nome, raiz_rel, arquivada, criado_em, atualizado_em, \
                descricao, cor, grupo_so, politica_acesso, dono_pessoa, cota_bytes, etag \
             ) VALUES (?1, ?2, ?3, 0, ?4, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )
            .bind(&validada.id)
            .bind(&validada.nome)
            .bind(&validada.raiz_rel)
            .bind(agora_s)
            .bind(&validada.descricao)
            .bind(cor_area_para_str(validada.cor))
            .bind(&validada.grupo_so)
            .bind(politica_area_para_str(validada.politica_acesso))
            .bind(&dono_norm)
            .bind(cota_i64)
            .bind(etag_inicial.trim())
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_area.insert"))?;

            for m in &req.membros {
                let p = normalizar_pessoa(&m.pessoa)?;
                sqlx::query(
                "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(area_id, pessoa) DO UPDATE SET papel_area = excluded.papel_area",
            )
            .bind(&validada.id)
            .bind(&p)
            .bind(papel_area_para_str(m.papel_area))
            .bind(adicionado_por.trim())
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_area.insert_membro"))?;
            }

            let row: AreaRow = sqlx::query_as(SQL_SELECT_AREA_POR_ID)
                .bind(&validada.id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "criar_area.select"))?;
            row.try_into()
        })
    }

    /// Edita atributos lógicos de área com CAS otimista por `etag` mantendo `id` e `raiz_rel` imutáveis (`C3-24.2`).
    pub async fn editar_area_patch(
        &self,
        area_id: &str,
        patch: &EntradaPatchArea,
        novo_etag: &str,
        agora_s: i64,
    ) -> Result<AreaRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_c3!(&self.nucleo, "editar_area", 'tx, |tx| {

        let atual_row: AreaRow = sqlx::query_as(SQL_SELECT_AREA_POR_ID)
            .bind(area_id.trim())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "editar_area.select"))?
            .ok_or_else(|| ErroC3::nao_encontrado("area.nao_encontrada", "Área não encontrada."))?;
        let atual = AreaRegistro::try_from(atual_row)?;

        let estado_atual = EstadoAreaAtual {
            id: atual.id.clone(),
            raiz_rel: atual.raiz_rel.clone(),
            etag: atual.etag.clone(),
            arquivada: atual.arquivada,
        };
        validar_patch_area(&estado_atual, patch)?;

        let nome = patch
            .nome
            .as_deref()
            .map(|s| s.trim().to_owned())
            .unwrap_or(atual.nome);
        let descricao = patch
            .descricao
            .as_deref()
            .map(|s| s.trim().to_owned())
            .unwrap_or(atual.descricao);
        let cor = patch.cor.unwrap_or(atual.cor);
        let politica = patch.politica_acesso.unwrap_or(atual.politica_acesso);
        let cota_u64 = patch.cota_bytes.unwrap_or(atual.cota_bytes);
        let cota_i64 = cota_u64
            .map(|c| u64_para_i64(c, "cota_bytes"))
            .transpose()?;

        let cas = sqlx::query(
            "UPDATE areas \
                SET nome = ?1, descricao = ?2, cor = ?3, politica_acesso = ?4, \
                    cota_bytes = ?5, etag = ?6, atualizado_em = ?7 \
              WHERE id = ?8 AND etag = ?9",
        )
        .bind(&nome)
        .bind(&descricao)
        .bind(cor_area_para_str(cor))
        .bind(politica_area_para_str(politica))
        .bind(cota_i64)
        .bind(novo_etag.trim())
        .bind(agora_s)
        .bind(&atual.id)
        .bind(&atual.etag)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "editar_area.cas"))?;
        if cas.rows_affected() != 1 {
            break 'tx Err(ErroC3::conflito(
                "area.etag_divergente",
                "Área alterada concorrentemente.",
            )
            .com_regra("C3-24.2"));
        }

        let row: AreaRow = sqlx::query_as(SQL_SELECT_AREA_POR_ID)
            .bind(&atual.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "editar_area.reload"))?;
        row.try_into()
        })
    }

    /// Arquiva área em `BEGIN IMMEDIATE` preservando sempre ao menos `1` área ativa (`409 area.ultima_ativa`).
    pub async fn arquivar_area(
        &self,
        area_id: &str,
        arquivada_por: &str,
        agora_s: i64,
    ) -> Result<AreaRegistro, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_c3!(&self.nucleo, "arquivar_area", |tx| {
            let atual_row: AreaRow = sqlx::query_as(SQL_SELECT_AREA_POR_ID)
                .bind(area_id.trim())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "arquivar_area.select"))?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("area.nao_encontrada", "Área não encontrada.")
                })?;
            let atual = AreaRegistro::try_from(atual_row)?;

            let ativas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM areas WHERE arquivada = 0")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "arquivar_area.count"))?;
            validar_arquivamento_area(atual.arquivada, usize::try_from(ativas).unwrap_or(0))?;

            sqlx::query(
                "UPDATE areas \
                SET arquivada = 1, arquivada_em = ?1, arquivada_por = ?2, atualizado_em = ?1 \
              WHERE id = ?3",
            )
            .bind(agora_s)
            .bind(arquivada_por.trim())
            .bind(&atual.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "arquivar_area.update"))?;

            let row: AreaRow = sqlx::query_as(SQL_SELECT_AREA_POR_ID)
                .bind(&atual.id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "arquivar_area.reload"))?;
            row.try_into()
        })
    }

    /// Vincula/atualiza membro em `areas_membros` (recusando `so_apps` com `409 area.so_apps_proibido`).
    pub async fn definir_membro_area(
        &self,
        area_id: &str,
        pessoa: &str,
        papel_area: PapelArea,
        adicionado_por: &str,
        agora_s: i64,
    ) -> Result<(), ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "definir_membro_area", |tx| {
            let conta = carregar_conta_tx(&mut *tx, &pessoa_norm)
                .await?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
                })?;
            validar_vinculo_membro_area(conta.escopo_acesso, papel_area)?;

            sqlx::query(
            "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(area_id, pessoa) DO UPDATE SET \
                papel_area = excluded.papel_area, \
                adicionado_por = excluded.adicionado_por",
        )
        .bind(area_id.trim())
        .bind(&pessoa_norm)
        .bind(papel_area_para_str(papel_area))
        .bind(adicionado_por.trim())
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "definir_membro_area.upsert"))?;

            Ok(())
        })
    }

    /// Remove membro de `areas_membros`.
    pub async fn remover_membro_area(&self, area_id: &str, pessoa: &str) -> Result<bool, ErroC3> {
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        tx_imediata_c3!(&self.nucleo, "remover_membro_area", |tx| {
            let res = sqlx::query("DELETE FROM areas_membros WHERE area_id = ?1 AND pessoa = ?2")
                .bind(area_id.trim())
                .bind(&pessoa_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "remover_membro_area.delete"))?;
            Ok(res.rows_affected() == 1)
        })
    }

    /// Troca a lista de membros de uma área com CAS (`PUT /api/v1/areas/{id}/membros`), tudo
    /// numa transação `BEGIN IMMEDIATE`: confere a área (inexistente `404 area.nao_encontrada`,
    /// arquivada `409 recurso.conflito`), recalcula [`etag_membros_area`] sobre as linhas atuais e
    /// recusa com `409 area.conflito_versao` (`detalhes.etag_atual`) se não for a `etag_esperada`;
    /// só então grava cada `definir` (com a recusa de `so_apps` de [`Self::definir_membro_area`]) e
    /// apaga cada chave de `tirar`. Qualquer recusa desfaz tudo. Devolve a lista gravada e a
    /// `etag` nova, lidas antes do `COMMIT` (quem chama não precisa ler de novo depois).
    pub async fn substituir_membros_area_cas(
        &self,
        pedido: &SubstituirMembrosArea<'_>,
    ) -> Result<MembrosAreaGravados, ErroC3> {
        validar_timestamp_nao_negativo(pedido.agora_s)?;
        let area_id = pedido.area_id.trim();
        let mut definir = Vec::with_capacity(pedido.definir.len());
        for (pessoa, papel) in pedido.definir {
            definir.push((normalizar_pessoa(pessoa)?, *papel));
        }
        let mut tirar = Vec::with_capacity(pedido.tirar.len());
        for pessoa in pedido.tirar {
            tirar.push(normalizar_pessoa(pessoa)?);
        }
        tx_imediata_c3!(&self.nucleo, "substituir_membros_area_cas", |tx| {
            let arquivada: Option<i64> =
                sqlx::query_scalar("SELECT arquivada FROM areas WHERE id = ?1")
                    .bind(area_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "substituir_membros_area_cas.area"))?;
            match arquivada {
                None => {
                    return Err(ErroC3::nao_encontrado(
                        "area.nao_encontrada",
                        "Área não encontrada.",
                    ));
                }
                Some(0) => {}
                Some(_) => {
                    return Err(ErroC3::conflito(
                        "recurso.conflito",
                        "Esta área está arquivada.",
                    ));
                }
            }
            if let Some(esperada) = pedido.etag_esperada {
                let atual = ler_membros_area_tx(&mut *tx, area_id).await?.etag;
                if !igualdade_tempo_constante(esperada.trim().as_bytes(), atual.as_bytes()) {
                    return Err(ErroC3::conflito(
                        "area.conflito_versao",
                        "Os membros da área mudaram desde que foram lidos; recarregue antes de salvar.",
                    )
                    .com_detalhes(json!({ "etag_atual": atual })));
                }
            }
            for (pessoa, papel) in &definir {
                let conta = carregar_conta_tx(&mut *tx, pessoa).await?.ok_or_else(|| {
                    ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada.")
                })?;
                validar_vinculo_membro_area(conta.escopo_acesso, *papel)?;
                sqlx::query(
                    "INSERT INTO areas_membros \
                        (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(area_id, pessoa) DO UPDATE SET \
                        papel_area = excluded.papel_area, \
                        adicionado_por = excluded.adicionado_por",
                )
                .bind(area_id)
                .bind(pessoa)
                .bind(papel_area_para_str(*papel))
                .bind(pedido.adicionado_por.trim())
                .bind(pedido.agora_s)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "substituir_membros_area_cas.upsert"))?;
            }
            for pessoa in &tirar {
                sqlx::query("DELETE FROM areas_membros WHERE area_id = ?1 AND pessoa = ?2")
                    .bind(area_id)
                    .bind(pessoa)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "substituir_membros_area_cas.delete"))?;
            }
            ler_membros_area_tx(&mut *tx, area_id).await
        })
    }

    /// Obtém área para `pessoa` com política **zero oráculo** (`C3-23.2`):
    /// para `membro`, área inexistente, arquivada ou sem vínculo devolve exatamente o mesmo
    /// `403 area.acesso_negado`; para `so_apps`, devolve `403 acesso.somente_apps`.
    pub async fn obter_area_para_pessoa(
        &self,
        pessoa: &str,
        area_id: &str,
    ) -> Result<AreaRegistro, ErroC3> {
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_area_para_pessoa.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;

        // Carrega `auth_contas` na mesma conexão para evitar deadlock em pool `max_connections(1)`.
        let conta_row: ContaAuthRow = sqlx::query_as(SQL_SELECT_CONTA_POR_PESSOA)
            .bind(&pessoa_norm)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_area_para_pessoa.conta"))?
            .ok_or_else(erro_credenciais_invalidas)?;
        let conta = ContaAuthRegistro::try_from(conta_row)?;
        if conta.estado != EstadoConta::Ativa {
            return Err(erro_credenciais_invalidas());
        }
        if conta.escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroC3::proibido(
                "acesso.somente_apps",
                "Conta so_apps não tem acesso a áreas.",
            )
            .com_regra("C3-18.2"));
        }

        if conta.papel == PapelContaS4::Administrador {
            let row: AreaRow = sqlx::query_as(SQL_SELECT_AREA_POR_ID)
                .bind(area_id.trim())
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "obter_area_para_pessoa.admin"))?
                .ok_or_else(|| {
                    ErroC3::nao_encontrado("area.nao_encontrada", "Área não encontrada.")
                })?;
            return row.try_into();
        }

        let row: Option<AreaRow> = sqlx::query_as(
            "SELECT a.id, a.nome, a.raiz_rel, a.arquivada, a.criado_em, a.atualizado_em, \
                    a.descricao, a.cor, a.grupo_so, a.politica_acesso, a.dono_pessoa, \
                    a.cota_bytes, a.arquivada_em, a.arquivada_por, a.etag \
               FROM areas a \
              WHERE a.id = ?1 \
                AND a.arquivada = 0 \
                AND ( \
                    a.politica_acesso = 'todos_membros' \
                    OR ( \
                        a.politica_acesso = 'lista' \
                        AND EXISTS ( \
                            SELECT 1 FROM areas_membros m \
                             WHERE m.area_id = a.id AND m.pessoa = ?2 \
                        ) \
                    ) \
                )",
        )
        .bind(area_id.trim())
        .bind(&pessoa_norm)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "obter_area_para_pessoa.membro"))?;

        match row {
            Some(r) => r.try_into(),
            None => Err(ErroC3::proibido(
                "area.acesso_negado",
                "Área indisponível ou sem permissão de acesso.",
            )
            .com_regra("C3-23.2")),
        }
    }

    /// Lista áreas visíveis à conta (zero vazamento de áreas alheias para `membro`; `403` para `so_apps`).
    pub async fn listar_areas_para_pessoa(
        &self,
        pessoa: &str,
    ) -> Result<Vec<AreaRegistro>, ErroC3> {
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_areas.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;

        let conta_row: ContaAuthRow = sqlx::query_as(SQL_SELECT_CONTA_POR_PESSOA)
            .bind(&pessoa_norm)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_areas.conta"))?
            .ok_or_else(erro_credenciais_invalidas)?;
        let conta = ContaAuthRegistro::try_from(conta_row)?;
        if conta.estado != EstadoConta::Ativa {
            return Err(erro_credenciais_invalidas());
        }
        if conta.escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroC3::proibido(
                "acesso.somente_apps",
                "Conta so_apps não tem acesso a áreas.",
            )
            .com_regra("C3-18.2"));
        }

        let rows: Vec<AreaRow> = if conta.papel == PapelContaS4::Administrador {
            sqlx::query_as(
                "SELECT id, nome, raiz_rel, arquivada, criado_em, atualizado_em, \
                        descricao, cor, grupo_so, politica_acesso, dono_pessoa, \
                        cota_bytes, arquivada_em, arquivada_por, etag \
                   FROM areas \
                  ORDER BY arquivada ASC, nome ASC",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_areas.admin"))?
        } else {
            sqlx::query_as(
                "SELECT a.id, a.nome, a.raiz_rel, a.arquivada, a.criado_em, a.atualizado_em, \
                        a.descricao, a.cor, a.grupo_so, a.politica_acesso, a.dono_pessoa, \
                        a.cota_bytes, a.arquivada_em, a.arquivada_por, a.etag \
                   FROM areas a \
                  WHERE a.arquivada = 0 \
                    AND ( \
                        a.politica_acesso = 'todos_membros' \
                        OR ( \
                            a.politica_acesso = 'lista' \
                            AND EXISTS ( \
                                SELECT 1 FROM areas_membros m \
                                 WHERE m.area_id = a.id AND m.pessoa = ?1 \
                            ) \
                        ) \
                    ) \
                  ORDER BY a.nome ASC",
            )
            .bind(&pessoa_norm)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_areas.membro"))?
        };

        rows.into_iter().map(AreaRegistro::try_from).collect()
    }

    /// Troca `area_ativa_id` da conta com zero oráculo e zero TOCTOU dentro de `BEGIN IMMEDIATE` (`C3-25.3`).
    pub async fn trocar_area_ativa(
        &self,
        pessoa: &str,
        area_id: &str,
        agora_s: i64,
    ) -> Result<String, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;

        tx_imediata_c3!(&self.nucleo, "trocar_area_ativa", 'tx, |tx| {

        let conta = carregar_conta_tx(&mut *tx, &pessoa_norm)
            .await?
            .ok_or_else(erro_credenciais_invalidas)?;
        if conta.estado != EstadoConta::Ativa {
            break 'tx Err(erro_credenciais_invalidas());
        }
        if conta.escopo_acesso == EscopoAcesso::SoApps {
            break 'tx Err(ErroC3::proibido(
                "acesso.somente_apps",
                "Conta so_apps não tem acesso a áreas.",
            )
            .com_regra("C3-18.2"));
        }

        let ids_ativos: Vec<String> = if conta.papel == PapelContaS4::Administrador {
            sqlx::query_scalar("SELECT id FROM areas WHERE arquivada = 0 ORDER BY nome ASC")
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "trocar_area_ativa.areas_admin"))?
        } else {
            sqlx::query_scalar(
                "SELECT a.id \
                   FROM areas a \
                  WHERE a.arquivada = 0 \
                    AND ( \
                        a.politica_acesso = 'todos_membros' \
                        OR ( \
                            a.politica_acesso = 'lista' \
                            AND EXISTS ( \
                                SELECT 1 FROM areas_membros m \
                                 WHERE m.area_id = a.id AND m.pessoa = ?1 \
                            ) \
                        ) \
                    ) \
                  ORDER BY a.nome ASC",
            )
            .bind(&pessoa_norm)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "trocar_area_ativa.areas_membro"))?
        };

        let escolhida = validar_troca_area_ativa(conta.escopo_acesso, area_id.trim(), &ids_ativos)?;

        sqlx::query(
            "UPDATE auth_contas SET area_ativa_id = ?1, atualizado_em = ?2 WHERE pessoa = ?3",
        )
        .bind(&escolhida)
        .bind(agora_s)
        .bind(&pessoa_norm)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "trocar_area_ativa.update"))?;
        Ok(escolhida)
        })
    }

    /// Define acesso granular de `pessoa` a `app_slug` em `pessoas_apps_acesso`.
    pub async fn definir_acesso_app(
        &self,
        pessoa: &str,
        app_slug: &str,
        papel_app: &str,
        concedido_por: &str,
        agora_s: i64,
    ) -> Result<(), ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let slug = app_slug.trim().to_ascii_lowercase();
        tx_imediata_c3!(&self.nucleo, "definir_acesso_app", |tx| {
            sqlx::query(
            "INSERT INTO pessoas_apps_acesso (pessoa, app_slug, papel_app, concedido_por, concedido_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
             ON CONFLICT(pessoa, app_slug) DO UPDATE SET \
                papel_app = excluded.papel_app, \
                atualizado_em = excluded.atualizado_em",
        )
        .bind(&pessoa_norm)
        .bind(&slug)
        .bind(papel_app.trim())
        .bind(concedido_por.trim())
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "definir_acesso_app.upsert"))?;
            Ok(())
        })
    }

    /// Lista apps autorizados (`papel_app != 'sem_acesso'`) de `pessoa` (`C3-18.1`).
    pub async fn listar_apps_autorizados(
        &self,
        pessoa: &str,
    ) -> Result<Vec<AcessoAppRegistro>, ErroC3> {
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_apps.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let rows: Vec<AcessoAppRow> = sqlx::query_as(
            "SELECT pessoa, app_slug, papel_app, concedido_por, concedido_em, atualizado_em \
               FROM pessoas_apps_acesso \
              WHERE pessoa = ?1 AND papel_app != 'sem_acesso' \
              ORDER BY app_slug ASC",
        )
        .bind(&pessoa_norm)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "listar_apps.select"))?;
        Ok(rows
            .into_iter()
            .map(|r| AcessoAppRegistro {
                pessoa: r.pessoa,
                app_slug: r.app_slug,
                papel_app: r.papel_app,
                concedido_por: r.concedido_por,
                concedido_em: r.concedido_em,
                atualizado_em: r.atualizado_em,
            })
            .collect())
    }

    /// Registra nó pareado em `nos_usuarios_so` com `(usuario_so_fixado, uid_so_fixado)` imutáveis (`C3-20.2`).
    pub async fn registrar_no_usuario_so(
        &self,
        no: &NovoNoUsuarioSo,
    ) -> Result<RegistroNoUsuarioSo, ErroC3> {
        validar_timestamp_nao_negativo(no.pareado_em)?;
        let dono = normalizar_pessoa(&no.dono_pessoa)?;
        let uid_i64 = no.uid_so_fixado.map(i64::from);
        tx_imediata_c3!(&self.nucleo, "registrar_no", |tx| {
            sqlx::query(
                "INSERT INTO nos_usuarios_so ( \
                no_id, dono_pessoa, usuario_so_fixado, uid_so_fixado, sistema_op, \
                impressao_chave_no, pareado_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .bind(no.no_id.trim())
            .bind(&dono)
            .bind(no.usuario_so_fixado.trim())
            .bind(uid_i64)
            .bind(no.sistema_op.trim())
            .bind(no.impressao_chave_no.trim())
            .bind(no.pareado_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_no.insert"))?;

            let row: NoUsuarioSoRow = sqlx::query_as(SQL_SELECT_NO_POR_ID)
                .bind(no.no_id.trim())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "registrar_no.select"))?;
            row.try_into()
        })
    }

    /// Valida reconexão de nó contra `(usuario_so_fixado, uid_so_fixado)` (`C3-20.3`, zero oráculo).
    pub async fn validar_reconexao_no(
        &self,
        no_id: &str,
        usuario_so_declarado: &str,
        uid_so_declarado: Option<u32>,
    ) -> Result<RegistroNoUsuarioSo, ErroC3> {
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "validar_reconexao_no.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: Option<NoUsuarioSoRow> = sqlx::query_as(SQL_SELECT_NO_POR_ID)
            .bind(no_id.trim())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "validar_reconexao_no.select"))?;
        let Some(r) = row else {
            return Err(erro_isolamento_a7_uniforme());
        };
        let reg = RegistroNoUsuarioSo::try_from(r)?;
        validar_reconexao_no_a7(&reg, usuario_so_declarado, uid_so_declarado)?;
        Ok(reg)
    }

    /// Atualiza `nos_autorizados_so` impondo **bloqueio `A7` com zero oráculo** (`C3-20.4`):
    /// nó inexistente, nó revogado, ator sem permissão, conta proposta inexistente ou pessoa de
    /// outro `usuario_so`/`uid_so` (ou `so_apps`) devolvem todos o mesmo `403 no.isolamento_usuario_so`
    /// (reforçado pelo trigger `trg_nos_autorizados_isolamento_a7`).
    pub async fn definir_autorizados_no_a7(
        &self,
        ator_pessoa: &str,
        no_id: &str,
        pessoas_propostas: &[String],
        agora_s: i64,
    ) -> Result<Vec<String>, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let ator_norm = normalizar_pessoa(ator_pessoa)?;
        tx_imediata_c3!(&self.nucleo, "definir_autorizados_a7", 'tx, |tx| {

        let Some(ator) = carregar_conta_tx(&mut *tx, &ator_norm).await? else {
            break 'tx Err(erro_isolamento_a7_uniforme());
        };
        if ator.estado != EstadoConta::Ativa || ator.escopo_acesso == EscopoAcesso::SoApps {
            break 'tx Err(erro_isolamento_a7_uniforme());
        }

        let no_row: Option<NoUsuarioSoRow> = sqlx::query_as(SQL_SELECT_NO_POR_ID)
            .bind(no_id.trim())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "definir_autorizados_a7.select_no"))?;
        let Some(no_r) = no_row else {
            break 'tx Err(erro_isolamento_a7_uniforme());
        };
        let no = RegistroNoUsuarioSo::try_from(no_r)?;

        if no.revogado
            || (ator.papel != PapelContaS4::Administrador && no.dono_pessoa != ator.pessoa)
        {
            break 'tx Err(erro_isolamento_a7_uniforme());
        }

        let mut propostas_dom = Vec::with_capacity(pessoas_propostas.len());
        let mut pessoas_unicas = Vec::with_capacity(pessoas_propostas.len());
        let mut vistas = HashSet::new();

        for crua in pessoas_propostas {
            let Ok(p_norm) = normalizar_pessoa(crua) else {
                break 'tx Err(erro_isolamento_a7_uniforme());
            };
            if !vistas.insert(p_norm.clone()) {
                continue;
            }
            let Some(conta_prop) = carregar_conta_tx(&mut *tx, &p_norm).await? else {
                break 'tx Err(erro_isolamento_a7_uniforme());
            };
            propostas_dom.push(PropostaAutorizadoNo {
                pessoa: conta_prop.pessoa.clone(),
                escopo_acesso: conta_prop.escopo_acesso,
                usuario_so: conta_prop.usuario_so.clone(),
                uid_so: conta_prop.uid_so,
            });
            pessoas_unicas.push(p_norm);
        }

        // Uniformiza erro A7 sem detalhes vazando qual pessoa/nó existe ou qual usuario_so divergiu.
        validar_autorizados_no_a7(&no, &propostas_dom)
            .map_err(|_| erro_isolamento_a7_uniforme())?;

        sqlx::query("DELETE FROM nos_autorizados_so WHERE no_id = ?1")
            .bind(&no.no_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "definir_autorizados_a7.clear"))?;

        for p in &pessoas_unicas {
            sqlx::query(
                "INSERT INTO nos_autorizados_so (no_id, pessoa, autorizado_por, autorizado_em) \
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .bind(&no.no_id)
            .bind(p)
            .bind(&ator_norm)
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                let mapeado = mapear_erro_sqlite(e, "definir_autorizados_a7.insert");
                if mapeado.codigo == "no.isolamento_usuario_so" {
                    erro_isolamento_a7_uniforme()
                } else {
                    mapeado
                }
            })?;
        }

        Ok(pessoas_unicas)
        })
    }

    // ---------------------------------------------------------------------
    // 10. Configuração de e-mail (`ENT-10`), recuperação de senha e alertas (`ENT-05`)
    // ---------------------------------------------------------------------

    /// Valida (SSRF `R12` incluindo `.arpa.`, TLS obrigatório, teste pré-persistência) e grava
    /// credenciais de e-mail cifradas (`v2:`) em `auth_instalacao_estado` (`C3-14.1`).
    pub async fn salvar_config_email_envio(
        &self,
        cofre: &Cofre,
        entrada: &ConfigEmailEnvioEntrada,
        teste_envio_aprovado: bool,
        agora_s: i64,
    ) -> Result<ConfigEmailEnvioPublica, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let (publica, config_enc) =
            preparar_persistencia_email_envio(cofre, entrada, teste_envio_aprovado)?;
        tx_imediata_c3!(&self.nucleo, "salvar_email", |tx| {
            sqlx::query(
                "INSERT INTO auth_instalacao_estado (id, atualizado_em) VALUES (1, ?1) \
             ON CONFLICT(id) DO NOTHING",
            )
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "salvar_email.ensure"))?;

            sqlx::query(
                "UPDATE auth_instalacao_estado \
                SET email_envio_habilitado = 1, \
                    email_envio_tipo = ?1, \
                    email_envio_remetente = ?2, \
                    email_envio_config_enc = ?3, \
                    atualizado_em = ?4 \
              WHERE id = 1",
            )
            .bind(&publica.tipo)
            .bind(&publica.remetente)
            .bind(&config_enc)
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "salvar_email.update"))?;

            Ok(publica)
        })
    }

    /// Lê visão pública da configuração de e-mail de envio (nunca devolve credenciais cifradas, `C3-14.1`).
    pub async fn obter_config_email_envio_publica(
        &self,
    ) -> Result<ConfigEmailEnvioPublica, ErroC3> {
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_email.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: Option<EstadoInstalacaoRow> = sqlx::query_as(
            "SELECT epoca_seguranca_global, exigir_2fa_admin, exigir_2fa_equipe, \
                    permitir_lembrar_aparelho_admin, modo_instalacao, politica_so_modo, \
                    email_envio_habilitado, email_envio_tipo, email_envio_remetente, \
                    etag, atualizado_em \
               FROM auth_instalacao_estado \
              WHERE id = 1",
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "obter_email.select"))?;
        match row {
            Some(r) => Ok(ConfigEmailEnvioPublica {
                habilitado: r.email_envio_habilitado != 0,
                tipo: r.email_envio_tipo,
                remetente: r.email_envio_remetente,
                host_ou_endpoint: None,
            }),
            None => Ok(ConfigEmailEnvioPublica {
                habilitado: false,
                tipo: None,
                remetente: String::new(),
                host_ou_endpoint: None,
            }),
        }
    }

    /// Remove configuração de e-mail e desliga imediatamente recuperação por e-mail (`C3-14.1`).
    pub async fn remover_config_email_envio(&self, agora_s: i64) -> Result<(), ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_c3!(&self.nucleo, "remover_email", |tx| {
            sqlx::query(
                "UPDATE auth_instalacao_estado \
                SET email_envio_habilitado = 0, \
                    email_envio_tipo = NULL, \
                    email_envio_remetente = '', \
                    email_envio_config_enc = NULL, \
                    atualizado_em = ?1 \
              WHERE id = 1",
            )
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "remover_email.update"))?;
            Ok(())
        })
    }

    /// Persiste token de recuperação de senha (`auth_recuperacao_senha`, apenas `SHA-256`, `TTL <= 1 h`).
    pub async fn criar_token_recuperacao_senha(
        &self,
        registro: &TokenRecuperacaoSenha,
        criado_por: Option<&str>,
        revogar_anteriores: bool,
        agora_s: i64,
    ) -> Result<(), ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(&registro.pessoa)?;
        tx_imediata_c3!(&self.nucleo, "criar_token_rec", |tx| {
            if revogar_anteriores {
                sqlx::query(
                    "UPDATE auth_recuperacao_senha SET revogado_em = ?1 \
                  WHERE pessoa = ?2 AND consumido_em IS NULL AND revogado_em IS NULL",
                )
                .bind(agora_s)
                .bind(&pessoa_norm)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "criar_token_rec.revogar"))?;
            }

            sqlx::query(
                "INSERT INTO auth_recuperacao_senha ( \
                id, pessoa, token_hash, origem, criado_por, ip_solicitante, criado_em, expira_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .bind(registro.id.trim())
            .bind(&pessoa_norm)
            .bind(&registro.token_hash)
            .bind(&registro.origem)
            .bind(criado_por)
            .bind(&registro.ip_solicitante)
            .bind(registro.criado_em)
            .bind(registro.expira_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "criar_token_rec.insert"))?;

            Ok(())
        })
    }

    /// Consome token de recuperação em CAS único, grava `novo_senha_hash` Argon2id, incrementa
    /// `versao_seguranca += 1`, revoga todas as credenciais e opcionalmente registra `TrocarSenha` no Diário `A5`.
    pub async fn consumir_token_recuperacao_e_trocar_senha(
        &self,
        token_opaco: &str,
        novo_senha_hash: &str,
        chave_a5: Option<&ChaveDiarioA5>,
        agora_s: i64,
    ) -> Result<EfeitoRedefinicaoSenha, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        validar_hash_argon2id_phc(novo_senha_hash)?;
        let token_hash = sha256_hex(token_opaco.trim().as_bytes());

        tx_imediata_c3!(&self.nucleo, "redefinir_senha", 'tx, |tx| {

        let cas = sqlx::query(
            "UPDATE auth_recuperacao_senha \
                SET consumido_em = ?1 \
              WHERE token_hash = ?2 \
                AND consumido_em IS NULL \
                AND revogado_em IS NULL \
                AND criado_em <= ?1 \
                AND expira_em > ?1",
        )
        .bind(agora_s)
        .bind(&token_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "redefinir_senha.cas"))?;

        if cas.rows_affected() != 1 {
            break 'tx Err(ErroC3::nao_autenticado(
                "auth.token_recuperacao_invalido",
                "Token de recuperação inválido, consumido ou expirado.",
            )
            .com_regra("C3-14.3"));
        }

        let row: TokenRecuperacaoMinRow =
            sqlx::query_as("SELECT id, pessoa FROM auth_recuperacao_senha WHERE token_hash = ?1")
                .bind(&token_hash)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "redefinir_senha.select"))?;

        // Exige conta ativa e de origem local dentro do `BEGIN IMMEDIATE` (`C3-14.3`, `C3-19.3`).
        let conta = carregar_conta_tx(&mut *tx, &row.pessoa)
            .await?
            .ok_or_else(|| {
                ErroC3::nao_autenticado(
                    "auth.token_recuperacao_invalido",
                    "Token de recuperação inválido, consumido ou expirado.",
                )
                .com_regra("C3-14.3")
            })?;
        if conta.estado != EstadoConta::Ativa || conta.origem_auth != "local" {
            break 'tx Err(ErroC3::nao_autenticado(
                "auth.token_recuperacao_invalido",
                "Token de recuperação inválido, consumido ou expirado.",
            )
            .com_regra("C3-14.3"));
        }

        let upd_senha = sqlx::query(
            "UPDATE auth_contas \
                SET senha_hash = ?1, atualizado_em = ?2 \
              WHERE pessoa = ?3 AND estado = 'ativa' AND origem_auth = 'local'",
        )
        .bind(novo_senha_hash)
        .bind(agora_s)
        .bind(&row.pessoa)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "redefinir_senha.update_senha"))?;
        if upd_senha.rows_affected() != 1 {
            break 'tx Err(ErroC3::nao_autenticado(
                "auth.token_recuperacao_invalido",
                "Token de recuperação inválido, consumido ou expirado.",
            )
            .com_regra("C3-14.3"));
        }

        // `revogar_tudo_da_pessoa_tx` também revoga tokens irmãos de recuperação, convites pendentes e desafios abertos.
        let lote = revogar_tudo_da_pessoa_tx(&mut *tx, &row.pessoa, None, agora_s).await?;

        if let Some(chave) = chave_a5 {
            let evento = NovoEventoDiarioA5 {
                evento_tipo: EventoSegurancaA5::TrocarSenha,
                pessoa: row.pessoa.clone(),
                alvo_id: row.id.clone(),
                nova_versao_seguranca: Some(lote.nova_versao_seguranca),
                nova_epoca_aparelhos: None,
                novo_papel: None,
                novo_escopo_acesso: None,
                novo_senha_hash: Some(novo_senha_hash.to_owned()),
                novo_totp_segredo_enc: None,
                novo_totp_ativo: None,
                criado_em: agora_s,
            };
            let _ = acrescentar_diario_a5_tx(&mut *tx, chave, &evento).await?;
        }


        Ok(EfeitoRedefinicaoSenha {
            namespace_derrubar: format!("pessoa:{}", row.pessoa),
            pessoa: row.pessoa,
            incrementar_versao_seguranca: true,
            revogar_todas_sessoes_web: true,
            revogar_todos_aparelhos: true,
            revogar_aparelhos_lembrados: true,
            revogar_bilhetes_e_avisos: true,
            gravar_diario_a5_trocar_senha: true,
            emitir_aviso_seguranca: true,
        })
        })
    }

    /// Troca a senha pelo próprio titular (`C3-12.2`, `C3-17`, Z12b item 4), numa transação
    /// `BEGIN IMMEDIATE`: exige conta `ativa` de origem `local`, grava `senha_hash`, sobe
    /// `versao_seguranca += 1` e revoga as credenciais da pessoa (sessões Web, aparelhos
    /// lembrados, aparelhos, tokens, tokens de recuperação, desafios abertos), mantendo só a sessão
    /// `preservar_sessao_hash`, promovida à versão nova. Com `chave_a5`, grava `TrocarSenha` no
    /// diário `A5` na mesma transação. Depois do commit, audita em `registro` (`conta.senha.trocar`,
    /// com `desafio_id` e `acao_hash`; nunca o hash da senha).
    ///
    /// Não confere a prova de titular nem a senha antiga: isso é de quem chama, antes.
    /// Erros: `400` entrada fora do formato; `404 conta.nao_encontrada`; `409
    /// conta.senha_nao_local` (conta de login externo) ou `409 conta.nao_ativa`.
    pub async fn trocar_senha_titular(
        &self,
        entrada: &EntradaTrocaSenhaTitular,
        chave_a5: Option<&ChaveDiarioA5>,
    ) -> Result<EfeitoTrocaSenhaTitular, ErroC3> {
        let agora_s = entrada.agora_s;
        validar_timestamp_nao_negativo(agora_s)?;
        validar_hash_argon2id_phc(&entrada.novo_senha_hash)?;
        let pessoa = normalizar_pessoa(&entrada.pessoa)?;
        let desafio_id = entrada.desafio_id.trim().to_owned();
        if desafio_id.is_empty()
            || desafio_id.len() > 128
            || desafio_id.chars().any(char::is_control)
        {
            return Err(
                ErroC3::invalido("auth.desafio_invalido", "desafio_id fora do formato.")
                    .com_regra("C3-12.2"),
            );
        }
        let acao_hash = entrada.acao_hash.trim().to_ascii_lowercase();
        if acao_hash.len() != 64 || !acao_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ErroC3::invalido(
                "auth.desafio_invalido",
                "acao_hash deve ser SHA-256 em hexadecimal.",
            )
            .com_regra("C3-12.2"));
        }
        let preservar = entrada
            .preservar_sessao_hash
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_owned);
        let novo_hash = entrada.novo_senha_hash.clone();
        let pessoa_tx = pessoa.clone();
        let desafio_tx = desafio_id.clone();

        let (lote, email, diario) = tx_imediata_c3!(&self.nucleo, "trocar_senha_titular", 'tx, |tx| {
            let Some(conta) = carregar_conta_tx(&mut *tx, &pessoa_tx).await? else {
                break 'tx Err(ErroC3::nao_encontrado(
                    "conta.nao_encontrada",
                    "Conta não encontrada.",
                ));
            };
            if conta.origem_auth != "local" {
                break 'tx Err(ErroC3::conflito(
                    "conta.senha_nao_local",
                    "Esta conta entra por login externo e não tem senha local.",
                )
                .com_regra("C3-12.2"));
            }
            if conta.estado != EstadoConta::Ativa {
                break 'tx Err(ErroC3::conflito(
                    "conta.nao_ativa",
                    "A senha só pode ser trocada em conta ativa.",
                )
                .com_regra("C3-12.2"));
            }

            let upd = sqlx::query(
                "UPDATE auth_contas \
                    SET senha_hash = ?1, atualizado_em = ?2 \
                  WHERE pessoa = ?3 AND estado = 'ativa' AND origem_auth = 'local'",
            )
            .bind(&novo_hash)
            .bind(agora_s)
            .bind(&pessoa_tx)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "trocar_senha_titular.update"))?;
            if upd.rows_affected() != 1 {
                break 'tx Err(ErroC3::conflito(
                    "conta.nao_ativa",
                    "A senha só pode ser trocada em conta ativa.",
                )
                .com_regra("C3-12.2"));
            }

            let lote =
                revogar_tudo_da_pessoa_tx(&mut *tx, &pessoa_tx, preservar.as_deref(), agora_s)
                    .await?;

            let mut diario = false;
            if let Some(chave) = chave_a5 {
                let evento = NovoEventoDiarioA5 {
                    evento_tipo: EventoSegurancaA5::TrocarSenha,
                    pessoa: pessoa_tx.clone(),
                    alvo_id: desafio_tx.clone(),
                    nova_versao_seguranca: Some(lote.nova_versao_seguranca),
                    nova_epoca_aparelhos: None,
                    novo_papel: None,
                    novo_escopo_acesso: None,
                    novo_senha_hash: Some(novo_hash.clone()),
                    novo_totp_segredo_enc: None,
                    novo_totp_ativo: None,
                    criado_em: agora_s,
                };
                let _ = acrescentar_diario_a5_tx(&mut *tx, chave, &evento).await?;
                diario = true;
            }

            Ok((lote, conta.email, diario))
        })?;

        let auditoria_id = self
            .registrar_auditoria(&EntradaAuditoriaC3 {
                email,
                via: entrada.via.trim().chars().take(32).collect(),
                acao: "conta.senha.trocar".to_owned(),
                alvo: pessoa.clone(),
                detalhe: json!({
                    "desafio_id": desafio_id,
                    "acao_hash": acao_hash,
                    "nova_versao_seguranca": lote.nova_versao_seguranca,
                    "sessao_preservada": entrada
                        .preservar_sessao_hash
                        .as_deref()
                        .is_some_and(|h| !h.trim().is_empty()),
                    "sessoes_web_revogadas": lote.sessoes_web_revogadas,
                    "dispositivos_revogados": lote.dispositivos_revogados,
                }),
                em: agora_s,
            })
            .await
            .ok();

        Ok(EfeitoTrocaSenhaTitular {
            namespace_derrubar: format!("pessoa:{pessoa}"),
            pessoa,
            nova_versao_seguranca: lote.nova_versao_seguranca,
            sessoes_web_revogadas: lote.sessoes_web_revogadas,
            aparelhos_confiaveis_revogados: lote.aparelhos_confiaveis_revogados,
            dispositivos_revogados: lote.dispositivos_revogados,
            diario_a5_gravado: diario,
            auditoria_id,
        })
    }

    /// Registra origem conhecida em `auth_origens_conhecidas` (teto `20` por conta / `90 dias`,
    /// fail-closed sob recuo de relógio) e emite [`AlertaAcessoIncomum`] (`ENT-05`) em origem inédita.
    pub async fn registrar_origem_acesso(
        &self,
        pessoa: &str,
        ip_prefixo: &str,
        ua_familia: &str,
        pais_proxy_confiavel: Option<&str>,
        agora_s: i64,
    ) -> Result<ResultadoOrigemAcesso, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let ip = ip_prefixo.trim().to_owned();
        let ua: String = ua_familia.trim().chars().take(64).collect();
        let pais_limpo = pais_proxy_confiavel
            .map(|p| p.trim().to_ascii_uppercase())
            .filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_uppercase()));

        tx_imediata_c3!(&self.nucleo, "registrar_origem", 'tx, |tx| {
            // Verifica se a conta já teve algum histórico anterior antes da poda de 90 dias.
            let total_antes: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM auth_origens_conhecidas WHERE pessoa = ?1",
            )
            .bind(&pessoa_norm)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_origem.count_antes"))?;

            // Poda origens fora da janela de 90 dias (fail-closed: timestamps futuros permanecem).
            let limite_corte = agora_s.saturating_sub(JANELA_ORIGENS_CONHECIDAS_S);
            sqlx::query(
                "DELETE FROM auth_origens_conhecidas \
                  WHERE pessoa = ?1 AND ultimo_visto_em <= ?2 AND ultimo_visto_em <= ?3",
            )
            .bind(&pessoa_norm)
            .bind(agora_s)
            .bind(limite_corte)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_origem.poda"))?;

            let existentes: Vec<OrigemConhecidaRow> = sqlx::query_as(
                "SELECT id, ip_prefixo, pais, ua_familia, primeiro_visto_em, ultimo_visto_em \
                   FROM auth_origens_conhecidas \
                  WHERE pessoa = ?1 \
                  ORDER BY ultimo_visto_em ASC, primeiro_visto_em ASC, id ASC",
            )
            .bind(&pessoa_norm)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_origem.select"))?;

            if let Some(ex) = existentes
                .iter()
                .find(|o| o.ip_prefixo == ip && o.ua_familia == ua)
            {
                let novo_ultimo = ex.ultimo_visto_em.max(agora_s);
                let novo_pais = pais_limpo.as_deref().unwrap_or(ex.pais.as_str());
                sqlx::query(
                    "UPDATE auth_origens_conhecidas SET ultimo_visto_em = ?1, pais = ?2 WHERE id = ?3",
                )
                .bind(novo_ultimo)
                .bind(novo_pais)
                .bind(ex.id)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "registrar_origem.update"))?;
                break 'tx Ok(ResultadoOrigemAcesso {
                    primeiro_acesso_historico: false,
                    origem_nova: false,
                    origens_despejadas: 0,
                    alerta: None,
                });
            }

            let mut despejadas = 0usize;
            if existentes.len() >= MAX_ORIGENS_CONHECIDAS_POR_PESSOA {
                let excesso = existentes
                    .len()
                    .saturating_sub(MAX_ORIGENS_CONHECIDAS_POR_PESSOA)
                    .saturating_add(1);
                for antigo in existentes.iter().take(excesso) {
                    sqlx::query("DELETE FROM auth_origens_conhecidas WHERE id = ?1")
                        .bind(antigo.id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| mapear_erro_sqlite(e, "registrar_origem.evict"))?;
                    despejadas = despejadas.saturating_add(1);
                }
            }

            sqlx::query(
                "INSERT INTO auth_origens_conhecidas ( \
                    pessoa, ip_prefixo, pais, ua_familia, primeiro_visto_em, ultimo_visto_em \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            )
            .bind(&pessoa_norm)
            .bind(&ip)
            .bind(pais_limpo.as_deref().unwrap_or(""))
            .bind(&ua)
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_origem.insert"))?;

            let primeiro_historico = total_antes == 0;
            let alerta = if primeiro_historico {
                None
            } else {
                Some(AlertaAcessoIncomum {
                    pessoa: pessoa_norm,
                    ip_prefixo: ip,
                    pais: pais_limpo,
                    ua_familia: ua,
                    horario_utc_s: agora_s,
                    motivo: "origem_inedita_90d".to_owned(),
                    destinatarios_titular_e_admins: true,
                })
            };

            Ok(ResultadoOrigemAcesso {
                primeiro_acesso_historico: primeiro_historico,
                origem_nova: true,
                origens_despejadas: despejadas,
                alerta,
            })
        })
    }

    /// Lista origens conhecidas persistidas para `pessoa`.
    pub async fn listar_origens_conhecidas(
        &self,
        pessoa: &str,
    ) -> Result<Vec<OrigemConhecida>, ErroC3> {
        let pessoa_norm = normalizar_pessoa(pessoa)?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_origens.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let rows: Vec<OrigemConhecidaRow> = sqlx::query_as(
            "SELECT id, ip_prefixo, pais, ua_familia, primeiro_visto_em, ultimo_visto_em \
               FROM auth_origens_conhecidas \
              WHERE pessoa = ?1 \
              ORDER BY ultimo_visto_em DESC",
        )
        .bind(&pessoa_norm)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "listar_origens.select"))?;
        Ok(rows
            .into_iter()
            .map(|r| OrigemConhecida {
                ip_prefixo: r.ip_prefixo,
                ua_familia: r.ua_familia,
                pais: r.pais,
                primeiro_visto_em: r.primeiro_visto_em,
                ultimo_visto_em: r.ultimo_visto_em,
            })
            .collect())
    }

    // ---------------------------------------------------------------------
    // 11. Operações idempotentes do Ajudante (`ajudante_operacoes`)
    // ---------------------------------------------------------------------

    /// Registra operação do Ajudante de forma idempotente por `id_operacao` (`C3-31.2`).
    pub async fn registrar_operacao_ajudante(
        &self,
        op: &NovaOperacaoAjudante,
    ) -> Result<(OperacaoAjudanteRegistro, bool), ErroC3> {
        validar_timestamp_nao_negativo(op.criado_em)?;
        tx_imediata_c3!(&self.nucleo, "registrar_op_ajudante", |tx| {
            let ins = sqlx::query(
                "INSERT INTO ajudante_operacoes ( \
                id_operacao, origem_autorizacao, convite_id, acao, solicitante_pessoa, \
                desafio_n3_id, desafio_n3_hash, alvo, parametros_sanitizados_json, \
                estado, criado_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pendente', ?10) \
             ON CONFLICT(id_operacao) DO NOTHING",
            )
            .bind(op.id_operacao.trim())
            .bind(op.origem_autorizacao.trim())
            .bind(&op.convite_id)
            .bind(op.acao.trim())
            .bind(&op.solicitante_pessoa)
            .bind(&op.desafio_n3_id)
            .bind(&op.desafio_n3_hash)
            .bind(op.alvo.trim())
            .bind(&op.parametros_sanitizados_json)
            .bind(op.criado_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_op_ajudante.insert"))?;

            let row: OperacaoAjudanteRow = sqlx::query_as(
                "SELECT id_operacao, origem_autorizacao, convite_id, acao, solicitante_pessoa, \
                    desafio_n3_id, desafio_n3_hash, alvo, parametros_sanitizados_json, \
                    estado, codigo_erro, resumo_sanitizado, duracao_ms, criado_em, concluido_em \
               FROM ajudante_operacoes WHERE id_operacao = ?1",
            )
            .bind(op.id_operacao.trim())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_op_ajudante.select"))?;

            Ok((
                OperacaoAjudanteRegistro::from(row),
                ins.rows_affected() == 1,
            ))
        })
    }

    // ---------------------------------------------------------------------
    // 12. Backup R2 (`VACUUM INTO`, `backup_config`, `backup_execucoes`) e Diário `A5`
    // ---------------------------------------------------------------------

    /// Valida (SSRF `R12`, bucket privado, sonda aprovada) e persiste `backup_config` (`id = 1`)
    /// cifrando credenciais R2 no `Cofre` (`v2:`) sem usar `INSERT OR REPLACE` (`C3-36`).
    pub async fn salvar_config_backup_r2(
        &self,
        cofre: &Cofre,
        entrada: &ConfigBackupR2Entrada,
        sonda_r2_aprovada: bool,
        horario_cron: &str,
        agora_s: i64,
    ) -> Result<ConfigBackupR2Publica, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        let (publica, cred_enc) = preparar_config_backup_r2(cofre, entrada, sonda_r2_aprovada)?;
        tx_imediata_c3!(&self.nucleo, "salvar_backup_cfg", |tx| {
            sqlx::query(
                "INSERT INTO backup_config ( \
                id, habilitado, provedor, endpoint_url, bucket, prefixo, credenciais_enc, \
                retencao_diarios, retencao_semanais, retencao_mensais, horario_cron, \
                ultimo_teste_em, atualizado_em \
             ) VALUES (1, 1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10) \
             ON CONFLICT(id) DO UPDATE SET \
                habilitado = 1, \
                provedor = excluded.provedor, \
                endpoint_url = excluded.endpoint_url, \
                bucket = excluded.bucket, \
                prefixo = excluded.prefixo, \
                credenciais_enc = excluded.credenciais_enc, \
                retencao_diarios = excluded.retencao_diarios, \
                retencao_semanais = excluded.retencao_semanais, \
                retencao_mensais = excluded.retencao_mensais, \
                horario_cron = excluded.horario_cron, \
                ultimo_teste_em = excluded.ultimo_teste_em, \
                atualizado_em = excluded.atualizado_em",
            )
            .bind(&publica.provedor)
            .bind(&publica.endpoint_url)
            .bind(&publica.bucket)
            .bind(&publica.prefixo)
            .bind(&cred_enc)
            .bind(i64::from(publica.retencao.retencao_diarios))
            .bind(i64::from(publica.retencao.retencao_semanais))
            .bind(i64::from(publica.retencao.retencao_mensais))
            .bind(horario_cron.trim())
            .bind(agora_s)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "salvar_backup_cfg.upsert"))?;

            Ok(publica)
        })
    }

    /// Lê visão pública de `backup_config` (zero credenciais R2 nem chave mestra).
    pub async fn obter_config_backup_r2_publica(
        &self,
    ) -> Result<Option<ConfigBackupR2Publica>, ErroC3> {
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "obter_backup_cfg.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let row: Option<BackupConfigRow> = sqlx::query_as(
            "SELECT habilitado, provedor, endpoint_url, bucket, prefixo, \
                    retencao_diarios, retencao_semanais, retencao_mensais \
               FROM backup_config WHERE id = 1",
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "obter_backup_cfg.select"))?;
        row.map(ConfigBackupR2Publica::try_from).transpose()
    }

    /// Registra início de execução de backup em `backup_execucoes`.
    pub async fn registrar_execucao_backup(
        &self,
        exec: &NovaExecucaoBackup,
    ) -> Result<ExecucaoBackupRegistro, ErroC3> {
        validar_timestamp_nao_negativo(exec.iniciado_em)?;
        validar_backup_id(&exec.backup_id)?;
        tx_imediata_c3!(&self.nucleo, "registrar_backup_exec", |tx| {
            sqlx::query(
                "INSERT INTO backup_execucoes (backup_id, tipo, estado, iniciado_por, iniciado_em) \
             VALUES (?1, ?2, 'rodando', ?3, ?4)",
            )
            .bind(exec.backup_id.trim())
            .bind(exec.tipo.trim())
            .bind(exec.iniciado_por.trim())
            .bind(exec.iniciado_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_backup_exec.insert"))?;

            let row: BackupExecucaoRow = sqlx::query_as(SQL_SELECT_BACKUP_EXEC_POR_ID)
                .bind(exec.backup_id.trim())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "registrar_backup_exec.select"))?;
            row.try_into()
        })
    }

    /// Conclui execução de backup em `backup_execucoes` (`ok` ou `falhou`).
    pub async fn concluir_execucao_backup(
        &self,
        conclusao: &ConclusaoExecucaoBackup,
    ) -> Result<bool, ErroC3> {
        validar_timestamp_nao_negativo(conclusao.concluido_em)?;
        let tamanho_i64 = conclusao
            .tamanho_cifrado_bytes
            .map(|t| u64_para_i64(t, "tamanho_cifrado_bytes"))
            .transpose()?;
        let bancos_i64 = u64_para_i64(conclusao.bancos_qtd, "bancos_qtd")?;
        let duracao_i64 = u64_para_i64(conclusao.duracao_ms, "duracao_ms")?;

        tx_imediata_c3!(&self.nucleo, "concluir_backup_exec", |tx| {
            let res = sqlx::query(
                "UPDATE backup_execucoes \
                SET estado = ?1, \
                    manifesto_sha256 = ?2, \
                    manifesto_hmac = ?3, \
                    tamanho_cifrado_bytes = ?4, \
                    bancos_qtd = ?5, \
                    duracao_ms = ?6, \
                    erro_sanitizado = ?7, \
                    concluido_em = ?8 \
              WHERE backup_id = ?9 AND estado = 'rodando'",
            )
            .bind(conclusao.estado.trim())
            .bind(&conclusao.manifesto_sha256)
            .bind(&conclusao.manifesto_hmac)
            .bind(tamanho_i64)
            .bind(bancos_i64)
            .bind(duracao_i64)
            .bind(&conclusao.erro_sanitizado)
            .bind(conclusao.concluido_em)
            .bind(conclusao.backup_id.trim())
            .execute(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "concluir_backup_exec.update"))?;
            Ok(res.rows_affected() == 1)
        })
    }

    /// Extrai snapshot consistente de `nucleo.db` via `VACUUM INTO` (proibida cópia crua de `.db` aberto, `C3-34.2`),
    /// exigindo caminho absoluto sem `..`/symlinks nos ancestrais, aplicando permissão `0600` (Unix),
    /// removendo o arquivo em qualquer erro pós-criação e conferindo `PRAGMA integrity_check == "ok"`,
    /// `PRAGMA foreign_key_check == 0` e contagens por tabela (`C3-02.1`, `C3-34.3`).
    pub async fn criar_snapshot_vacuum_into(
        &self,
        destino: &Path,
    ) -> Result<RelatorioIntegridadeSqlite, ErroC3> {
        let destino_str = validar_caminho_snapshot_vacuum_into(destino)?;

        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "vacuum_into.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;

        if let Err(e) = sqlx::query("VACUUM INTO ?1")
            .bind(&destino_str)
            .execute(&mut *conn)
            .await
        {
            let _ = fs::remove_file(destino);
            return Err(mapear_erro_sqlite(e, "vacuum_into.exec"));
        }

        match finalizar_e_validar_snapshot_vacuum_into(destino).await {
            Ok(relatorio) => Ok(relatorio),
            Err(err) => {
                let _ = fs::remove_file(destino);
                Err(err)
            }
        }
    }

    /// Acrescenta entrada encadeada HMAC-SHA256 com `seq` estritamente monotônico ao `diario_seguranca_a5`
    /// dentro de `BEGIN IMMEDIATE` (`C3-38.1`).
    pub async fn acrescentar_diario_a5(
        &self,
        chave: &ChaveDiarioA5,
        evento: &NovoEventoDiarioA5,
    ) -> Result<EntradaDiarioA5, ErroC3> {
        validar_timestamp_nao_negativo(evento.criado_em)?;
        tx_imediata_c3!(&self.nucleo, "diario_a5", |tx| {
            let entrada = acrescentar_diario_a5_tx(&mut *tx, chave, evento).await?;
            Ok(entrada)
        })
    }

    /// Consulta entradas do Diário `A5` a reaplicar após restauração/rollback usando exatamente
    /// `WHERE seq > ?1 OR criado_em >= ?2 ORDER BY seq ASC` (resiliente a recuo de relógio NTP).
    pub async fn listar_diario_a5_para_reaplicacao(
        &self,
        seq_ultimo_no_snapshot: u64,
        snapshot_criado_em: i64,
    ) -> Result<Vec<EntradaDiarioA5>, ErroC3> {
        let seq_i64 = u64_para_i64(seq_ultimo_no_snapshot, "seq_ultimo_no_snapshot")?;
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "diario_a5_reaplicacao.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let rows: Vec<DiarioA5Row> = sqlx::query_as(
            "SELECT seq, evento_tipo, pessoa, alvo_id, nova_versao_seguranca, \
                    nova_epoca_aparelhos, payload_canonico_json, cadeia_hmac_sha256, criado_em \
               FROM diario_seguranca_a5 \
              WHERE seq > ?1 OR criado_em >= ?2 \
              ORDER BY seq ASC",
        )
        .bind(seq_i64)
        .bind(snapshot_criado_em)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "diario_a5_reaplicacao.select"))?;
        rows.into_iter().map(EntradaDiarioA5::try_from).collect()
    }

    /// Lista toda a cadeia do Diário `A5` em ordem ascendente de `seq` (para exportação JSONL e verificação HMAC).
    pub async fn listar_diario_a5_completo(&self) -> Result<Vec<EntradaDiarioA5>, ErroC3> {
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "diario_a5_completo.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let rows: Vec<DiarioA5Row> = sqlx::query_as(
            "SELECT seq, evento_tipo, pessoa, alvo_id, nova_versao_seguranca, \
                    nova_epoca_aparelhos, payload_canonico_json, cadeia_hmac_sha256, criado_em \
               FROM diario_seguranca_a5 \
              ORDER BY seq ASC",
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "diario_a5_completo.select"))?;
        rows.into_iter().map(EntradaDiarioA5::try_from).collect()
    }

    /// Aplica transacionalmente (`BEGIN IMMEDIATE`) o resultado da avaliação do Diário `A5` sobre
    /// um `nucleo.db` restaurado (`C3-38.2`), garantindo:
    /// - em `TrocarSenha`: aplica `novo_senha_hash` ou invalida definitivamente a senha antiga do
    ///   snapshot (`SENHA_HASH_INVALIDADA_A5` -> `401`) + incrementa `versao_seguranca` + revoga credenciais;
    /// - em `Alterar2fa`: aplica novo segredo `v2:` ou desliga/limpa TOTP antigo (`totp_ativo = 0`,
    ///   `totp_segredo_enc = NULL` -> `401`) + revoga códigos/aparelhos lembrados/sessões;
    /// - em `RevogarAparelho`/`RevogarTodosAparelhos`/`RevogarSessaoWeb`/`AlterarPapel`/
    ///   `SuspenderConta`/`AlterarEscopoAcesso`: reaplica atomicamente no SQLite;
    /// - em `IncrementarEpocaSegurancaGlobal`: incrementa `epoca_seguranca_global` e revoga 100% das sessões/tokens.
    pub async fn aplicar_diario_a5_pos_restauracao(
        &self,
        acao: &AcaoPosRestauracao,
        agora_s: i64,
    ) -> Result<ResumoAplicacaoA5Sqlite, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        tx_imediata_c3!(&self.nucleo, "aplicar_a5", 'tx, |tx| {
        match acao {
            AcaoPosRestauracao::IncrementarEpocaSegurancaGlobal {
                nova_epoca_seguranca_global,
                ..
            } => {
                sqlx::query(
                    "INSERT INTO auth_instalacao_estado (id, atualizado_em) VALUES (1, ?1) \
                     ON CONFLICT(id) DO NOTHING",
                )
                .bind(agora_s)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.ensure_inst"))?;

                let nova_i64 =
                    u64_para_i64(*nova_epoca_seguranca_global, "nova_epoca_seguranca_global")?;
                sqlx::query(
                    "UPDATE auth_instalacao_estado \
                        SET epoca_seguranca_global = MAX(epoca_seguranca_global + 1, ?1), \
                            atualizado_em = ?2 \
                      WHERE id = 1",
                )
                .bind(nova_i64)
                .bind(agora_s)
                .execute(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.bump_epoca"))?;

                let epoca_final: i64 = sqlx::query_scalar(
                    "SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1",
                )
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.select_epoca"))?;

                revogar_todas_credenciais_globais_tx(&mut *tx, agora_s).await?;

                Ok(ResumoAplicacaoA5Sqlite {
                    entradas_aplicadas: 0,
                    epoca_global_incrementada: true,
                    nova_epoca_seguranca_global: Some(i64_para_u64(
                        epoca_final,
                        "epoca_seguranca_global",
                    )?),
                })
            }
            AcaoPosRestauracao::ReaplicarEntradas { entradas, .. } => {
                let mut aplicadas = 0usize;

                for ent in entradas {
                    let pessoa_norm = normalizar_pessoa(&ent.pessoa)?;
                    let Some(conta) = carregar_conta_tx(&mut *tx, &pessoa_norm).await? else {
                        continue;
                    };

                    let payload_opt =
                        serde_json::from_str::<PayloadDiarioA5Parcial>(&ent.payload_canonico_json)
                            .ok();

                    let versao_alvo = match ent.nova_versao_seguranca {
                        Some(v) => conta.versao_seguranca.max(v),
                        None => conta.versao_seguranca,
                    };
                    let epoca_alvo = match ent.nova_epoca_aparelhos {
                        Some(ep) => conta.epoca_aparelhos.max(ep),
                        None => conta.epoca_aparelhos,
                    };

                    match ent.evento_tipo {
                        EventoSegurancaA5::RevogarAparelho => {
                            if !ent.alvo_id.trim().is_empty() {
                                let res_dev = sqlx::query(
                                    "UPDATE sessoes_dispositivo \
                                        SET revogado_em = COALESCE(revogado_em, ?1), \
                                            motivo_revogacao = COALESCE(motivo_revogacao, 'diario_a5') \
                                      WHERE aparelho_id = ?2 AND pessoa = ?3",
                                )
                                .bind(agora_s)
                                .bind(ent.alvo_id.trim())
                                .bind(&pessoa_norm)
                                .execute(&mut *tx)
                                .await
                                .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.revogar_aparelho"))?;
                                if res_dev.rows_affected() == 1 {
                                    revogar_tokens_de_aparelho_tx(
                                        &mut *tx,
                                        &pessoa_norm,
                                        ent.alvo_id.trim(),
                                        agora_s,
                                    )
                                    .await?;
                                }
                            }
                            atualizar_versoes_conta_tx(
                                &mut *tx,
                                &pessoa_norm,
                                versao_alvo,
                                epoca_alvo,
                                agora_s,
                            )
                            .await?;
                        }
                        EventoSegurancaA5::RevogarTodosAparelhos => {
                            let nova_ep = if ent.nova_epoca_aparelhos.is_some() {
                                epoca_alvo
                            } else {
                                conta.epoca_aparelhos.saturating_add(1)
                            };
                            atualizar_versoes_conta_tx(
                                &mut *tx,
                                &pessoa_norm,
                                versao_alvo,
                                nova_ep,
                                agora_s,
                            )
                            .await?;
                            let _ = revogar_todos_dispositivos_da_pessoa_tx(
                                &mut *tx,
                                &pessoa_norm,
                                "diario_a5_revogar_todos",
                                agora_s,
                            )
                            .await?;
                        }
                        EventoSegurancaA5::RevogarSessaoWeb => {
                            if !ent.alvo_id.trim().is_empty() {
                                sqlx::query(
                                    "UPDATE sessoes_web \
                                        SET revogada_em = COALESCE(revogada_em, ?1) \
                                      WHERE sessao_hash = ?2 AND pessoa = ?3",
                                )
                                .bind(agora_s)
                                .bind(ent.alvo_id.trim())
                                .bind(&pessoa_norm)
                                .execute(&mut *tx)
                                .await
                                .map_err(|e| {
                                    mapear_erro_sqlite(e, "aplicar_a5.revogar_sessao_web")
                                })?;
                                // M1-WIRE-2: e as inscrições de push dela.
                                apagar_push_web_tx(
                                    &mut *tx,
                                    PushWebEncerrado::SessaoDaPessoa(
                                        ent.alvo_id.trim(),
                                        &pessoa_norm,
                                    ),
                                )
                                .await?;
                            }
                            atualizar_versoes_conta_tx(
                                &mut *tx,
                                &pessoa_norm,
                                versao_alvo,
                                epoca_alvo,
                                agora_s,
                            )
                            .await?;
                        }
                        EventoSegurancaA5::TrocarSenha => {
                            let nova_v = if ent.nova_versao_seguranca.is_some() {
                                versao_alvo
                            } else {
                                conta.versao_seguranca.saturating_add(1)
                            };
                            let senha_hash_final = match payload_opt
                                .as_ref()
                                .and_then(|p| p.novo_senha_hash.as_deref())
                            {
                                Some(novo_hash) => {
                                    validar_hash_argon2id_phc(novo_hash)?;
                                    novo_hash.to_owned()
                                }
                                None => SENHA_HASH_INVALIDADA_A5.to_owned(),
                            };

                            sqlx::query(
                                "UPDATE auth_contas \
                                    SET senha_hash = ?1, \
                                        versao_seguranca = ?2, \
                                        epoca_aparelhos = ?3, \
                                        atualizado_em = ?4 \
                                  WHERE pessoa = ?5",
                            )
                            .bind(&senha_hash_final)
                            .bind(u64_para_i64(nova_v, "versao_seguranca")?)
                            .bind(u64_para_i64(epoca_alvo, "epoca_aparelhos")?)
                            .bind(agora_s)
                            .bind(&pessoa_norm)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.trocar_senha"))?;

                            let _ = revogar_credenciais_da_pessoa_tx(
                                &mut *tx,
                                &pessoa_norm,
                                None,
                                agora_s,
                            )
                            .await?;
                        }
                        EventoSegurancaA5::Alterar2fa => {
                            let nova_v = if ent.nova_versao_seguranca.is_some() {
                                versao_alvo
                            } else {
                                conta.versao_seguranca.saturating_add(1)
                            };
                            let novo_totp_opt = payload_opt.as_ref().and_then(|p| {
                                if p.novo_totp_ativo == Some(false) {
                                    None
                                } else {
                                    p.novo_totp_segredo_enc.as_deref()
                                }
                            });

                            if let Some(novo_enc) = novo_totp_opt {
                                if !novo_enc.starts_with("v2:") {
                                    break 'tx Err(ErroC3::invalido(
                                        "diario_a5.totp_nao_cifrado",
                                        "Segredo TOTP no diário A5 precisa estar cifrado em v2:.",
                                    ));
                                }
                                sqlx::query(
                                    "UPDATE auth_contas \
                                        SET totp_segredo_enc = ?1, \
                                            totp_ativo = 1, \
                                            totp_pendente_enc = NULL, \
                                            totp_pendente_expira_em = NULL, \
                                            versao_seguranca = ?2, \
                                            epoca_aparelhos = ?3, \
                                            atualizado_em = ?4 \
                                      WHERE pessoa = ?5",
                                )
                                .bind(novo_enc)
                                .bind(u64_para_i64(nova_v, "versao_seguranca")?)
                                .bind(u64_para_i64(epoca_alvo, "epoca_aparelhos")?)
                                .bind(agora_s)
                                .bind(&pessoa_norm)
                                .execute(&mut *tx)
                                .await
                                .map_err(|e| {
                                    mapear_erro_sqlite(e, "aplicar_a5.alterar_2fa_novo")
                                })?;
                            } else {
                                // Invalida o TOTP antigo do snapshot (forçando reconfiguração; TOTP antigo -> 401).
                                sqlx::query(
                                    "UPDATE auth_contas \
                                        SET totp_ativo = 0, \
                                            totp_segredo_enc = NULL, \
                                            totp_ultimo_passo = NULL, \
                                            totp_pendente_enc = NULL, \
                                            totp_pendente_expira_em = NULL, \
                                            versao_seguranca = ?1, \
                                            epoca_aparelhos = ?2, \
                                            atualizado_em = ?3 \
                                      WHERE pessoa = ?4",
                                )
                                .bind(u64_para_i64(nova_v, "versao_seguranca")?)
                                .bind(u64_para_i64(epoca_alvo, "epoca_aparelhos")?)
                                .bind(agora_s)
                                .bind(&pessoa_norm)
                                .execute(&mut *tx)
                                .await
                                .map_err(|e| {
                                    mapear_erro_sqlite(e, "aplicar_a5.alterar_2fa_invalidar")
                                })?;
                            }

                            // Em ambos os ramos de `Alterar2fa`, revoga códigos de recuperação pendentes
                            // do snapshot para impedir ressurreição após rotação/desativação (`TC3-32`).
                            sqlx::query(
                                "UPDATE auth_codigos_recuperacao SET revogado_em = ?1 \
                                  WHERE pessoa = ?2 AND usado_em IS NULL AND revogado_em IS NULL",
                            )
                            .bind(agora_s)
                            .bind(&pessoa_norm)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.revogar_cod_rec"))?;

                            let _ = revogar_credenciais_da_pessoa_tx(
                                &mut *tx,
                                &pessoa_norm,
                                None,
                                agora_s,
                            )
                            .await?;
                        }
                        EventoSegurancaA5::AlterarPapel => {
                            let nova_v = if ent.nova_versao_seguranca.is_some() {
                                versao_alvo
                            } else {
                                conta.versao_seguranca.saturating_add(1)
                            };
                            let novo_papel = payload_opt
                                .as_ref()
                                .and_then(|p| p.novo_papel)
                                .unwrap_or(conta.papel);
                            sqlx::query(
                                "UPDATE auth_contas \
                                    SET papel = ?1, \
                                        versao_seguranca = ?2, \
                                        epoca_aparelhos = ?3, \
                                        atualizado_em = ?4 \
                                  WHERE pessoa = ?5",
                            )
                            .bind(papel_para_str(novo_papel))
                            .bind(u64_para_i64(nova_v, "versao_seguranca")?)
                            .bind(u64_para_i64(epoca_alvo, "epoca_aparelhos")?)
                            .bind(agora_s)
                            .bind(&pessoa_norm)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.alterar_papel"))?;
                            let _ = revogar_credenciais_da_pessoa_tx(
                                &mut *tx,
                                &pessoa_norm,
                                None,
                                agora_s,
                            )
                            .await?;
                        }
                        EventoSegurancaA5::SuspenderConta => {
                            let nova_v = if ent.nova_versao_seguranca.is_some() {
                                versao_alvo
                            } else {
                                conta.versao_seguranca.saturating_add(1)
                            };
                            sqlx::query(
                                "UPDATE auth_contas \
                                    SET estado = 'suspensa', \
                                        desativado_em = COALESCE(desativado_em, ?1), \
                                        versao_seguranca = ?2, \
                                        epoca_aparelhos = ?3, \
                                        atualizado_em = ?4 \
                                  WHERE pessoa = ?5",
                            )
                            .bind(ent.criado_em)
                            .bind(u64_para_i64(nova_v, "versao_seguranca")?)
                            .bind(u64_para_i64(epoca_alvo, "epoca_aparelhos")?)
                            .bind(agora_s)
                            .bind(&pessoa_norm)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.suspender"))?;
                            let _ = revogar_credenciais_da_pessoa_tx(
                                &mut *tx,
                                &pessoa_norm,
                                None,
                                agora_s,
                            )
                            .await?;
                        }
                        EventoSegurancaA5::AlterarEscopoAcesso => {
                            let nova_v = if ent.nova_versao_seguranca.is_some() {
                                versao_alvo
                            } else {
                                conta.versao_seguranca.saturating_add(1)
                            };
                            let novo_escopo = payload_opt
                                .as_ref()
                                .and_then(|p| p.novo_escopo_acesso)
                                .unwrap_or(conta.escopo_acesso);
                            if novo_escopo == EscopoAcesso::SoApps {
                                sqlx::query("DELETE FROM areas_membros WHERE pessoa = ?1")
                                    .bind(&pessoa_norm)
                                    .execute(&mut *tx)
                                    .await
                                    .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.del_areas"))?;
                                sqlx::query("DELETE FROM nos_autorizados_so WHERE pessoa = ?1")
                                    .bind(&pessoa_norm)
                                    .execute(&mut *tx)
                                    .await
                                    .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.del_nos"))?;
                                sqlx::query(
                                    "UPDATE nos_usuarios_so SET revogado_em = ?1 \
                                      WHERE dono_pessoa = ?2 AND revogado_em IS NULL",
                                )
                                .bind(agora_s)
                                .bind(&pessoa_norm)
                                .execute(&mut *tx)
                                .await
                                .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.rev_nos"))?;
                                sqlx::query(
                                    "UPDATE auth_contas \
                                        SET escopo_acesso = 'so_apps', \
                                            usuario_so = NULL, \
                                            uid_so = NULL, \
                                            area_ativa_id = NULL, \
                                            versao_seguranca = ?1, \
                                            epoca_aparelhos = ?2, \
                                            atualizado_em = ?3 \
                                      WHERE pessoa = ?4",
                                )
                                .bind(u64_para_i64(nova_v, "versao_seguranca")?)
                                .bind(u64_para_i64(epoca_alvo, "epoca_aparelhos")?)
                                .bind(agora_s)
                                .bind(&pessoa_norm)
                                .execute(&mut *tx)
                                .await
                                .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.so_apps"))?;
                            } else {
                                sqlx::query(
                                    "UPDATE auth_contas \
                                        SET escopo_acesso = 'completo', \
                                            versao_seguranca = ?1, \
                                            epoca_aparelhos = ?2, \
                                            atualizado_em = ?3 \
                                      WHERE pessoa = ?4",
                                )
                                .bind(u64_para_i64(nova_v, "versao_seguranca")?)
                                .bind(u64_para_i64(epoca_alvo, "epoca_aparelhos")?)
                                .bind(agora_s)
                                .bind(&pessoa_norm)
                                .execute(&mut *tx)
                                .await
                                .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.completo"))?;
                            }
                            let _ = revogar_credenciais_da_pessoa_tx(
                                &mut *tx,
                                &pessoa_norm,
                                None,
                                agora_s,
                            )
                            .await?;
                        }
                    }

                    // Espelha a entrada reaplicada em `diario_seguranca_a5` sem sobrescrever existentes.
                    sqlx::query(
                        "INSERT INTO diario_seguranca_a5 ( \
                            seq, evento_tipo, pessoa, alvo_id, nova_versao_seguranca, \
                            nova_epoca_aparelhos, payload_canonico_json, cadeia_hmac_sha256, criado_em \
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                         ON CONFLICT(seq) DO NOTHING",
                    )
                    .bind(u64_para_i64(ent.seq, "seq")?)
                    .bind(evento_a5_para_str(ent.evento_tipo))
                    .bind(&pessoa_norm)
                    .bind(&ent.alvo_id)
                    .bind(
                        ent.nova_versao_seguranca
                            .map(|v| u64_para_i64(v, "nova_versao_seguranca"))
                            .transpose()?,
                    )
                    .bind(
                        ent.nova_epoca_aparelhos
                            .map(|v| u64_para_i64(v, "nova_epoca_aparelhos"))
                            .transpose()?,
                    )
                    .bind(&ent.payload_canonico_json)
                    .bind(&ent.cadeia_hmac_sha256)
                    .bind(ent.criado_em)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "aplicar_a5.espelhar_seq"))?;

                    aplicadas = aplicadas.saturating_add(1);
                }

                Ok(ResumoAplicacaoA5Sqlite {
                    entradas_aplicadas: aplicadas,
                    epoca_global_incrementada: false,
                    nova_epoca_seguranca_global: None,
                })
            }
        }
        })
    }

    // ---------------------------------------------------------------------
    // 13. Auditoria append-only em `eventos.db` (zero segredos)
    // ---------------------------------------------------------------------

    /// Grava registro append-only em `eventos.db` (`registro`) sanitizando automaticamente
    /// senhas, tokens crus, segredos TOTP e chaves de backup (`C3-02.2`, §7.2).
    pub async fn registrar_auditoria(&self, entrada: &EntradaAuditoriaC3) -> Result<i64, ErroC3> {
        validar_timestamp_nao_negativo(entrada.em)?;
        let pool_ev = self.eventos.as_ref().ok_or_else(|| {
            ErroC3::indisponivel(
                "auditoria.eventos_db_ausente",
                "Pool eventos.db não configurado neste repositório.",
            )
        })?;
        let detalhe_limpo = sanitizar_valor_sem_segredos(&entrada.detalhe);
        let detalhe_json = serde_json::to_string(&detalhe_limpo).map_err(|_| {
            ErroC3::invalido(
                "auditoria.serializacao_falhou",
                "Falha ao serializar detalhe sanitizado de auditoria.",
            )
        })?;
        let alvo_limpo = sanitizar_texto_sem_segredos(&entrada.alvo);

        let em_ms = if entrada.em < 100_000_000_000 {
            entrada.em.saturating_mul(1_000)
        } else {
            entrada.em
        };
        tx_imediata_c3!(pool_ev, "registrar_auditoria", |tx| {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             RETURNING id",
            )
            .bind(entrada.email.trim().to_ascii_lowercase())
            .bind(entrada.via.trim())
            .bind(entrada.acao.trim())
            .bind(&alvo_limpo)
            .bind(&detalhe_json)
            .bind(em_ms)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "registrar_auditoria.insert"))?;

            Ok(id)
        })
    }

    /// Lista registros recentes da trilha de auditoria (`registro` em `eventos.db`).
    pub async fn listar_auditoria(
        &self,
        limite: i64,
    ) -> Result<Vec<RegistroAuditoriaLinha>, ErroC3> {
        let pool_ev = self.eventos.as_ref().ok_or_else(|| {
            ErroC3::indisponivel(
                "auditoria.eventos_db_ausente",
                "Pool eventos.db não configurado neste repositório.",
            )
        })?;
        let limite_seguro = limite.clamp(1, 1_000);
        let mut conn = pool_ev
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "listar_auditoria.acquire"))?;
        preparar_pragmas_conexao(&mut conn).await?;
        let rows: Vec<RegistroAuditoriaRow> = sqlx::query_as(
            "SELECT id, email, via, acao, alvo, detalhe, em \
               FROM registro \
              ORDER BY id DESC \
              LIMIT ?1",
        )
        .bind(limite_seguro)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "listar_auditoria.select"))?;
        Ok(rows
            .into_iter()
            .map(|r| RegistroAuditoriaLinha {
                id: r.id,
                email: r.email,
                via: r.via,
                acao: r.acao,
                alvo: r.alvo,
                detalhe: r.detalhe,
                em: r.em,
            })
            .collect())
    }

    /// Publica evento sanitizado no outbox transacional `nucleo.db::eventos_outbox` (`CM-2.4` / `C3-02.1`),
    /// devolvendo o `seq_global` monotônico via `RETURNING seq_global` (sem escrever direto em `eventos_consumo`).
    pub async fn publicar_evento_consumo(
        &self,
        evento: &NovoEventoConsumoC3,
    ) -> Result<i64, ErroC3> {
        validar_timestamp_nao_negativo(evento.criado_em)?;
        let nome = evento.nome.trim();
        if !(1..=128).contains(&nome.chars().count()) {
            return Err(ErroC3::invalido(
                "eventos.nome_invalido",
                "Nome do evento deve ter entre 1 e 128 caracteres.",
            ));
        }
        let envelope_limpo = sanitizar_valor_sem_segredos(&evento.envelope);
        let envelope_json = serde_json::to_string(&envelope_limpo).map_err(|_| {
            ErroC3::invalido(
                "eventos.serializacao_falhou",
                "Falha ao serializar envelope de evento.",
            )
        })?;
        let _tamanho_bytes = i64::try_from(envelope_json.len()).map_err(|_| {
            ErroC3::grande_demais("eventos.grande_demais", "Envelope de evento grande demais.")
        })?;

        tx_imediata_c3!(&self.nucleo, "publicar_evento", |tx| {
            let seq_global: i64 = sqlx::query_scalar(
                "INSERT INTO eventos_outbox ( \
                sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             RETURNING seq_global",
            )
            .bind(evento.sessao_id.trim())
            .bind(evento.no_id.trim())
            .bind(evento.area_id.trim())
            .bind(evento.pessoa.trim().to_ascii_lowercase())
            .bind(nome)
            .bind(evento.hora.trim())
            .bind(&envelope_json)
            .bind(evento.criado_em)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "publicar_evento.insert_outbox"))?;

            Ok(seq_global)
        })
    }

    /// Drena eventos pendentes (`WHERE copiado_em IS NULL ORDER BY seq_global ASC`) de
    /// `nucleo.db::eventos_outbox` para `eventos.db::eventos_consumo` (`ON CONFLICT(seq_global) DO NOTHING`,
    /// atualizando `eventos_consumo_meta` via trigger) e marca `copiado_em` em `nucleo.db` (`CM-2.4`).
    pub async fn drenar_eventos_outbox(&self, limite: u32, agora_s: i64) -> Result<usize, ErroC3> {
        validar_timestamp_nao_negativo(agora_s)?;
        if limite == 0 {
            return Ok(0);
        }
        let pool_ev = self.eventos.as_ref().ok_or_else(|| {
            ErroC3::indisponivel(
                "eventos.db_ausente",
                "Pool eventos.db não configurado neste repositório.",
            )
        })?;

        let pendentes: Vec<EventoOutboxRow> = {
            let mut conn_n = self
                .nucleo
                .acquire()
                .await
                .map_err(|e| mapear_erro_sqlite(e, "drenar_outbox.acquire_nucleo"))?;
            preparar_pragmas_conexao(&mut conn_n).await?;
            sqlx::query_as(
                "SELECT seq_global, evento_id, sessao_id, no_id, area_id, pessoa, \
                        nome, hora, envelope_json, criado_em \
                   FROM eventos_outbox \
                  WHERE copiado_em IS NULL \
                  ORDER BY seq_global ASC \
                  LIMIT ?1",
            )
            .bind(i64::from(limite))
            .fetch_all(&mut *conn_n)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "drenar_outbox.select_pendentes"))?
        };
        if pendentes.is_empty() {
            return Ok(0);
        }

        // Copia em ordem para `eventos.db::eventos_consumo` antes de marcar `copiado_em` (idempotente via ON CONFLICT).
        tx_imediata_c3!(pool_ev, "drenar_outbox_eventos", |tx_ev| {
            for ev in &pendentes {
                let tamanho_bytes = i64::try_from(ev.envelope_json.len()).map_err(|_| {
                    ErroC3::grande_demais(
                        "eventos.grande_demais",
                        "Envelope de evento grande demais.",
                    )
                })?;
                sqlx::query(
                    "INSERT INTO eventos_consumo ( \
                        seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                        envelope_json, tamanho_bytes, criado_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                     ON CONFLICT(seq_global) DO NOTHING",
                )
                .bind(ev.seq_global)
                .bind(ev.evento_id)
                .bind(&ev.sessao_id)
                .bind(&ev.no_id)
                .bind(&ev.area_id)
                .bind(&ev.pessoa)
                .bind(&ev.nome)
                .bind(&ev.hora)
                .bind(&ev.envelope_json)
                .bind(tamanho_bytes)
                .bind(ev.criado_em)
                .execute(&mut *tx_ev)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "drenar_outbox.insert_consumo"))?;
            }
            Ok(())
        })?;

        tx_imediata_c3!(&self.nucleo, "drenar_outbox_mark", |tx_n| {
            let mut copiados = 0usize;
            for ev in &pendentes {
                let res = sqlx::query(
                    "UPDATE eventos_outbox SET copiado_em = ?1 \
                      WHERE seq_global = ?2 AND copiado_em IS NULL",
                )
                .bind(agora_s)
                .bind(ev.seq_global)
                .execute(&mut *tx_n)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "drenar_outbox.mark_copiado"))?;
                if res.rows_affected() == 1 {
                    copiados = copiados.saturating_add(1);
                }
            }
            Ok(copiados)
        })
    }
}

// =========================================================================
// Sanitização de auditoria (zero segredos em `eventos.db`)
// =========================================================================

/// Remove/redige recursivamente senhas, tokens crus, segredos TOTP e chaves de backup de um JSON.
pub fn sanitizar_valor_sem_segredos(valor: &Value) -> Value {
    match valor {
        Value::Object(mapa) => {
            let mut novo = serde_json::Map::with_capacity(mapa.len());
            for (k, v) in mapa {
                if chave_eh_segredo(k) {
                    novo.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    novo.insert(k.clone(), sanitizar_valor_sem_segredos(v));
                }
            }
            Value::Object(novo)
        }
        Value::Array(itens) => {
            Value::Array(itens.iter().map(sanitizar_valor_sem_segredos).collect())
        }
        Value::String(s) => Value::String(sanitizar_texto_sem_segredos(s)),
        outros => outros.clone(),
    }
}

fn chave_eh_segredo(chave: &str) -> bool {
    let baixa = chave.trim().to_ascii_lowercase();
    CHAVES_SEGREDOS_AUDITORIA.iter().any(|p| baixa.contains(p))
}

fn sanitizar_texto_sem_segredos(texto: &str) -> String {
    let baixa = texto.to_ascii_lowercase();
    if baixa.contains("$argon2id$")
        || baixa.contains("otpauth://")
        || baixa.contains("begin private key")
        || baixa.contains("#token=")
        || baixa.contains("?token=")
        || baixa.contains("&token=")
        || baixa.contains("bearer ")
        || baixa.contains("basic ")
        || baixa.contains("v2:")
    {
        return "[REDACTED]".to_owned();
    }
    texto.to_owned()
}

/// Valida o destino de `VACUUM INTO` contra caminho vazio, relativo, `..`, `:memory:`, `file:`,
/// symlinks em qualquer ancestral/diretório pai e colisão com arquivo/symlink existente (`C3-02.1`, `C3-34.2`).
fn validar_caminho_snapshot_vacuum_into(destino: &Path) -> Result<String, ErroC3> {
    let destino_str = destino.to_str().ok_or_else(|| {
        ErroC3::invalido(
            "backup.destino_utf8_invalido",
            "Caminho do snapshot precisa ser UTF-8 válido.",
        )
        .com_regra("C3-34.2")
    })?;
    let aparado = destino_str.trim();
    let baixa = aparado.to_ascii_lowercase();
    if aparado.is_empty()
        || destino_str.contains('\0')
        || baixa == ":memory:"
        || baixa.starts_with("file:")
        || !destino.is_absolute()
    {
        return Err(ErroC3::invalido(
            "backup.destino_invalido",
            "Caminho do snapshot VACUUM INTO deve ser absoluto e não pode usar :memory: ou file:.",
        )
        .com_regra("C3-34.2"));
    }

    for comp in destino.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(ErroC3::invalido(
                "backup.destino_invalido",
                "Caminho do snapshot VACUUM INTO não pode conter '.' ou '..'.",
            )
            .com_regra("C3-34.2"));
        }
    }

    if destino.file_name().is_none() {
        return Err(ErroC3::invalido(
            "backup.destino_invalido",
            "Caminho do snapshot VACUUM INTO precisa apontar para um arquivo.",
        )
        .com_regra("C3-34.2"));
    }
    let pai = destino.parent().ok_or_else(|| {
        ErroC3::invalido(
            "backup.destino_invalido",
            "Diretório pai do snapshot VACUUM INTO ausente.",
        )
        .com_regra("C3-34.2")
    })?;

    // Verifica cada componente ancestral com `symlink_metadata` para impedir escape via symlink em diretório pai.
    let mut atual = PathBuf::new();
    for comp in pai.components() {
        atual.push(comp.as_os_str());
        match comp {
            Component::RootDir | Component::Prefix(_) => continue,
            Component::Normal(_) => {
                let meta = fs::symlink_metadata(&atual).map_err(|_| {
                    ErroC3::invalido(
                        "backup.destino_diretorio_invalido",
                        "Diretório pai do snapshot não existe ou não pode ser inspecionado.",
                    )
                    .com_regra("C3-34.2")
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ErroC3::conflito(
                        "backup.destino_symlink_proibido",
                        "Symlink ou caminho não-diretório em ancestral do snapshot VACUUM INTO é proibido.",
                    )
                    .com_regra("C3-34.2"));
                }
            }
            Component::CurDir | Component::ParentDir => {
                return Err(ErroC3::invalido(
                    "backup.destino_invalido",
                    "Caminho do snapshot VACUUM INTO não pode conter '.' ou '..'.",
                )
                .com_regra("C3-34.2"));
            }
        }
    }

    match fs::symlink_metadata(destino) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(ErroC3::conflito(
                "backup.destino_ja_existe",
                "Arquivo destino do snapshot VACUUM INTO já existe ou é symlink.",
            )
            .com_regra("C3-34.2"));
        }
        Err(_) => {
            return Err(ErroC3::indisponivel(
                "backup.destino_invalido",
                "Falha ao inspecionar destino do snapshot.",
            )
            .com_regra("C3-34.2"));
        }
    }

    Ok(destino_str.to_owned())
}

async fn finalizar_e_validar_snapshot_vacuum_into(
    destino: &Path,
) -> Result<RelatorioIntegridadeSqlite, ErroC3> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(destino, fs::Permissions::from_mode(0o600)).map_err(|_| {
            ErroC3::indisponivel(
                "backup.permissao_snapshot_falhou",
                "Falha ao restringir permissão do snapshot VACUUM INTO para 0600.",
            )
            .com_regra("C3-02.1")
        })?;
    }

    // Abre snapshot em modo somente leitura para verificação pré-empacotamento (`C3-34.3`).
    let opcoes_ro = SqliteConnectOptions::new()
        .filename(destino)
        .read_only(true)
        .foreign_keys(true);
    let mut conf = SqliteConnection::connect_with(&opcoes_ro)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "vacuum_into.open_ro"))?;

    let checks: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut conf)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "vacuum_into.integrity_check"))?;
    let integrity_check = checks.join("; ");

    let fk_erros: Vec<PragmaForeignKeyCheckLinha> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&mut conf)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "vacuum_into.fk_check"))?;

    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut conf)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "vacuum_into.user_version"))?;

    let mut contagens_tabelas = BTreeMap::new();
    for (nome, consulta_estatica) in CONTAGENS_TABELAS_NUCLEO_C3 {
        let qtd: i64 = sqlx::query_scalar(consulta_estatica)
            .fetch_one(&mut conf)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "vacuum_into.count_tabela"))?;
        contagens_tabelas.insert((*nome).to_owned(), i64_para_u64(qtd, nome)?);
    }
    let _ = conf.close().await;

    let nome_artefato = destino
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("nucleo.db")
        .to_owned();
    let relatorio = RelatorioIntegridadeSqlite {
        nome_artefato,
        metodo_extracao: MetodoExtracaoSqlite::VacuumInto,
        integrity_check,
        foreign_key_violacoes: fk_erros.len(),
        user_version: uv,
        contagens_tabelas,
    };
    if relatorio.integrity_check != "ok" || relatorio.foreign_key_violacoes != 0 {
        return Err(ErroC3::improprio(
            "backup.integridade_falhou",
            "Snapshot VACUUM INTO falhou na verificação de integridade ou FKs.",
        )
        .com_regra("C3-34.3"));
    }
    Ok(relatorio)
}

// =========================================================================
// Helpers internos transacionais e conversões estritas (zero panic/overflow)
// =========================================================================

const SQL_SELECT_CONTA_POR_PESSOA: &str = "\
SELECT pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
       senha_hash, totp_segredo_enc, totp_ativo, totp_ultimo_passo, \
       totp_pendente_enc, totp_pendente_expira_em, versao_seguranca, \
       epoca_aparelhos, usuario_so, uid_so, area_ativa_id, \
       criado_em, atualizado_em, desativado_em \
  FROM auth_contas WHERE pessoa = ?1";

const SQL_SELECT_CONTA_POR_EMAIL: &str = "\
SELECT pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
       senha_hash, totp_segredo_enc, totp_ativo, totp_ultimo_passo, \
       totp_pendente_enc, totp_pendente_expira_em, versao_seguranca, \
       epoca_aparelhos, usuario_so, uid_so, area_ativa_id, \
       criado_em, atualizado_em, desativado_em \
  FROM auth_contas WHERE lower(email) = ?1";

const SQL_SELECT_CONVITE_POR_ID: &str = "\
SELECT id, tipo, email, nome_sugerido, papel, escopo_acesso, usuario_so_sugerido, \
       areas_json, apps_json, token_hash, desafio_n3_id, desafio_n3_hash, \
       criado_por, criado_em, expira_em, aceito_em, cancelado_em \
  FROM auth_convites WHERE id = ?1";

const SQL_SELECT_CONVITE_POR_TOKEN_HASH: &str = "\
SELECT id, tipo, email, nome_sugerido, papel, escopo_acesso, usuario_so_sugerido, \
       areas_json, apps_json, token_hash, desafio_n3_id, desafio_n3_hash, \
       criado_por, criado_em, expira_em, aceito_em, cancelado_em \
  FROM auth_convites WHERE token_hash = ?1";

const SQL_SELECT_DISPOSITIVO_POR_ID: &str = "\
SELECT aparelho_id, pessoa, nome, plataforma, chave_publica, algoritmo_chave, \
       escopo, versao_seguranca, epoca_aparelhos, epoca_seguranca_global, \
       criado_em, ultimo_uso_em, ultimo_ip, revogado_em, motivo_revogacao \
  FROM sessoes_dispositivo WHERE aparelho_id = ?1";

const SQL_SELECT_PASSKEY_POR_ID: &str = "\
SELECT id, pessoa, credencial_id_b64, apelido, passkey_json_enc, aaguid, \
       sign_count, suporta_uv, backup_eligivel, criado_em, ultimo_uso_em, revogada_em \
  FROM auth_passkeys WHERE id = ?1";

const SQL_SELECT_PASSKEY_POR_CRED_ID: &str = "\
SELECT id, pessoa, credencial_id_b64, apelido, passkey_json_enc, aaguid, \
       sign_count, suporta_uv, backup_eligivel, criado_em, ultimo_uso_em, revogada_em \
  FROM auth_passkeys WHERE credencial_id_b64 = ?1";

const SQL_SELECT_DESAFIO_POR_ID: &str = "\
SELECT id, tipo, pessoa, origem_http, ip_prefixo, acao_codigo, acao_hash_sha256, \
       resumo_canonico_json, tentativas, estado, criado_em, expira_em, consumido_em \
  FROM auth_desafios WHERE id = ?1";

const SQL_SELECT_AREA_POR_ID: &str = "\
SELECT id, nome, raiz_rel, arquivada, criado_em, atualizado_em, \
       descricao, cor, grupo_so, politica_acesso, dono_pessoa, \
       cota_bytes, arquivada_em, arquivada_por, etag \
  FROM areas WHERE id = ?1";

const SQL_SELECT_NO_POR_ID: &str = "\
SELECT no_id, dono_pessoa, usuario_so_fixado, uid_so_fixado, sistema_op, revogado_em \
  FROM nos_usuarios_so WHERE no_id = ?1";

const SQL_SELECT_BACKUP_EXEC_POR_ID: &str = "\
SELECT backup_id, tipo, estado, manifesto_sha256, manifesto_hmac, \
       tamanho_cifrado_bytes, bancos_qtd, duracao_ms, iniciado_por, \
       iniciado_em, concluido_em, erro_sanitizado \
  FROM backup_execucoes WHERE backup_id = ?1";

async fn carregar_estado_instalacao_tx(
    tx: &mut SqliteConnection,
) -> Result<EstadoInstalacaoRow, ErroC3> {
    sqlx::query_as(
        "SELECT epoca_seguranca_global, exigir_2fa_admin, exigir_2fa_equipe, \
                permitir_lembrar_aparelho_admin, modo_instalacao, politica_so_modo, \
                email_envio_habilitado, email_envio_tipo, email_envio_remetente, \
                etag, atualizado_em \
           FROM auth_instalacao_estado \
          WHERE id = 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "carregar_estado_instalacao"))?
    .ok_or_else(|| {
        ErroC3::nao_encontrado(
            "instalacao.estado_ausente",
            "Estado global da instalação ainda não inicializado.",
        )
    })
}

async fn carregar_politica_e_epoca_ou_padrao_tx(
    tx: &mut SqliteConnection,
) -> Result<(PoliticaDoisPassos, u64), ErroC3> {
    let row: Option<EstadoInstalacaoRow> = sqlx::query_as(
        "SELECT epoca_seguranca_global, exigir_2fa_admin, exigir_2fa_equipe, \
                permitir_lembrar_aparelho_admin, modo_instalacao, politica_so_modo, \
                email_envio_habilitado, email_envio_tipo, email_envio_remetente, \
                etag, atualizado_em \
           FROM auth_instalacao_estado \
          WHERE id = 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "carregar_politica_padrao"))?;

    match row {
        Some(r) => {
            let inst = EstadoInstalacaoRegistro::try_from(r)?;
            Ok((inst.politica_2fa, inst.epoca_seguranca_global))
        }
        None => Ok((PoliticaDoisPassos::default(), 1)),
    }
}

/// M21 / C3-40.2: grava a linha de `pessoas` (tabela da `046`, projeção de preferências do
/// domínio N2) da conta recém-ativada pelo convite, dentro da transação do aceite.
///
/// - `pessoas.criado_em` e `pessoas.visto_em` estão em **milissegundos** (forma da `046`, como em
///   `servico/src/nucleo_migracao.rs` e `servico/src/areas.rs`); `agora_s` vira `agora_s * 1000`.
/// - O e-mail casa sem caixa (`lower(email)`): linha antiga com outra caixa é atualizada, não
///   duplicada. Linha que já existe mantém nome e preferências; só ganha `usuario` se ele estiver
///   vazio, e só com o `usuario_so` da conta (nunca deduzido do e-mail, `C3-40.5` b).
/// - Sem `INSERT OR REPLACE` (`C3-40.3`).
/// - Banco do DDL embutido do caderno (só teste isolado) não tem `pessoas`: aí não há o que
///   sincronizar. No esquema oficial a `046` sempre a cria.
async fn sincronizar_pessoa_do_aceite_tx(
    tx: &mut SqliteConnection,
    conta: &ContaAuthRegistro,
    agora_s: i64,
) -> Result<(), ErroC3> {
    let tem_pessoas: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pessoas'")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.pessoas_existe"))?;
    if tem_pessoas.is_none() {
        return Ok(());
    }
    let agora_ms = agora_s.saturating_mul(1000);
    let usuario = conta
        .usuario_so
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_owned);
    let atualizadas = sqlx::query(
        "UPDATE pessoas \
            SET usuario = CASE \
                    WHEN (usuario IS NULL OR trim(usuario) = '') AND ?2 IS NOT NULL THEN ?2 \
                    ELSE usuario END \
          WHERE lower(email) = lower(?1)",
    )
    .bind(&conta.email)
    .bind(&usuario)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.pessoas_update"))?;
    if atualizadas.rows_affected() > 0 {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES (?1, ?2, ?3, ?4, ?4)",
    )
    .bind(&conta.email)
    .bind(&conta.nome)
    .bind(&usuario)
    .bind(agora_ms)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "consumir_convite.pessoas_insert"))?;
    Ok(())
}

async fn carregar_conta_tx(
    tx: &mut SqliteConnection,
    pessoa: &str,
) -> Result<Option<ContaAuthRegistro>, ErroC3> {
    let row: Option<ContaAuthRow> = sqlx::query_as(SQL_SELECT_CONTA_POR_PESSOA)
        .bind(pessoa)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "carregar_conta"))?;
    row.map(ContaAuthRegistro::try_from).transpose()
}

async fn validar_edicao_ficha_conn(
    conn: &mut SqliteConnection,
    ator_norm: &str,
    alvo_norm: &str,
    novo_email: Option<&str>,
    novo_papel: Option<PapelContaS4>,
) -> Result<(ContaAuthRegistro, Option<String>, Option<PapelContaS4>), ErroC3> {
    let atual = carregar_conta_tx(conn, alvo_norm)
        .await?
        .ok_or_else(|| ErroC3::nao_encontrado("conta.nao_encontrada", "Conta não encontrada."))?;

    let papel_mudou = novo_papel.filter(|p| *p != atual.papel);
    if let Some(papel) = papel_mudou {
        let total_admins = contar_admins_ativos_tx(conn).await?;
        validar_alteracao_papel_ou_estado(
            ator_norm,
            alvo_norm,
            atual.papel,
            atual.estado,
            papel,
            atual.estado,
            total_admins,
        )?;
        validar_combinacao_papel_escopo(papel, atual.escopo_acesso)?;
    }

    let email_validado = if let Some(email) = novo_email {
        let areas_qtd: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM areas_membros WHERE pessoa = ?1")
                .bind(alvo_norm)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "editar_ficha.areas_qtd"))?;
        let resumo = ContaResumoEmail {
            pessoa: atual.pessoa.clone(),
            email: atual.email.clone(),
            estado: atual.estado,
            tem_senha: atual.senha_hash.is_some(),
            areas_vinculadas: usize::try_from(areas_qtd).unwrap_or(0),
        };
        let email_limpo = validar_email(email)?;
        let conflito_qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM auth_contas WHERE lower(email) = ?1 AND pessoa != ?2",
        )
        .bind(&email_limpo)
        .bind(alvo_norm)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "editar_ficha.conflito"))?;
        Some(validar_edicao_email_conta(
            &resumo,
            &email_limpo,
            conflito_qtd > 0,
        )?)
    } else {
        None
    };

    Ok((atual, email_validado, papel_mudou))
}

/// Linhas de `areas_membros` da área (em ordem de `pessoa`) e a [`etag_membros_area`] delas,
/// lidas na transação.
async fn ler_membros_area_tx(
    tx: &mut SqliteConnection,
    area_id: &str,
) -> Result<MembrosAreaGravados, ErroC3> {
    let membros: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT pessoa, papel_area, adicionado_em FROM areas_membros \
          WHERE area_id = ?1 ORDER BY pessoa ASC",
    )
    .bind(area_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "ler_membros_area"))?;
    let etag = etag_membros_area(
        membros
            .iter()
            .map(|(p, papel, _)| (p.as_str(), papel.as_str())),
    );
    Ok(MembrosAreaGravados { etag, membros })
}

async fn carregar_conta_por_email_tx(
    tx: &mut SqliteConnection,
    email: &str,
) -> Result<Option<ContaAuthRegistro>, ErroC3> {
    let row: Option<ContaAuthRow> = sqlx::query_as(SQL_SELECT_CONTA_POR_EMAIL)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "carregar_conta_email"))?;
    row.map(ContaAuthRegistro::try_from).transpose()
}

async fn contar_admins_ativos_tx(tx: &mut SqliteConnection) -> Result<usize, ErroC3> {
    let qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_contas WHERE papel = 'administrador' AND estado = 'ativa'",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "contar_admins_ativos"))?;
    usize::try_from(qtd).map_err(|_| {
        ErroC3::indisponivel(
            "conta.contagem_invalida",
            "Contagem negativa de administradores.",
        )
    })
}

async fn contar_passkeys_ativas_tx(
    tx: &mut SqliteConnection,
    pessoa: &str,
) -> Result<usize, ErroC3> {
    let qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_passkeys WHERE pessoa = ?1 AND revogada_em IS NULL",
    )
    .bind(pessoa)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "contar_passkeys_ativas"))?;
    Ok(usize::try_from(qtd).unwrap_or(0))
}

async fn atualizar_versoes_conta_tx(
    tx: &mut SqliteConnection,
    pessoa: &str,
    versao_seguranca: u64,
    epoca_aparelhos: u64,
    agora_s: i64,
) -> Result<(), ErroC3> {
    sqlx::query(
        "UPDATE auth_contas \
            SET versao_seguranca = ?1, epoca_aparelhos = ?2, atualizado_em = ?3 \
          WHERE pessoa = ?4",
    )
    .bind(u64_para_i64(versao_seguranca, "versao_seguranca")?)
    .bind(u64_para_i64(epoca_aparelhos, "epoca_aparelhos")?)
    .bind(agora_s)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "atualizar_versoes_conta"))?;
    Ok(())
}

async fn revogar_tokens_de_aparelho_tx(
    tx: &mut SqliteConnection,
    pessoa: &str,
    aparelho_id: &str,
    agora_s: i64,
) -> Result<(), ErroC3> {
    sqlx::query(
        "UPDATE aparelhos_tokens_acesso SET revogado_em = ?1 \
          WHERE aparelho_id = ?2 AND revogado_em IS NULL \
            AND EXISTS ( \
                SELECT 1 FROM sessoes_dispositivo d \
                 WHERE d.aparelho_id = ?2 AND d.pessoa = ?3 \
            )",
    )
    .bind(agora_s)
    .bind(aparelho_id)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_tokens_at"))?;

    sqlx::query(
        "UPDATE aparelhos_tokens_refresh SET revogado_em = ?1 \
          WHERE aparelho_id = ?2 AND revogado_em IS NULL \
            AND EXISTS ( \
                SELECT 1 FROM sessoes_dispositivo d \
                 WHERE d.aparelho_id = ?2 AND d.pessoa = ?3 \
            )",
    )
    .bind(agora_s)
    .bind(aparelho_id)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_tokens_rt"))?;

    sqlx::query(
        "UPDATE aparelhos_tokens_avisos SET revogado_em = ?1 \
          WHERE aparelho_id = ?2 AND revogado_em IS NULL \
            AND EXISTS ( \
                SELECT 1 FROM sessoes_dispositivo d \
                 WHERE d.aparelho_id = ?2 AND d.pessoa = ?3 \
            )",
    )
    .bind(agora_s)
    .bind(aparelho_id)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_tokens_av"))?;
    Ok(())
}

async fn revogar_todos_dispositivos_da_pessoa_tx(
    tx: &mut SqliteConnection,
    pessoa: &str,
    motivo: &str,
    agora_s: i64,
) -> Result<u64, ErroC3> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT aparelho_id FROM sessoes_dispositivo WHERE pessoa = ?1 AND revogado_em IS NULL",
    )
    .bind(pessoa)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_disps.listar"))?;

    let res = sqlx::query(
        "UPDATE sessoes_dispositivo \
            SET revogado_em = ?1, motivo_revogacao = ?2 \
          WHERE pessoa = ?3 AND revogado_em IS NULL",
    )
    .bind(agora_s)
    .bind(motivo)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_disps.update"))?;

    for id in &ids {
        revogar_tokens_de_aparelho_tx(tx, pessoa, id, agora_s).await?;
    }
    Ok(res.rows_affected())
}

async fn revogar_credenciais_da_pessoa_tx(
    tx: &mut SqliteConnection,
    pessoa: &str,
    preservar_sessao_hash: Option<&str>,
    agora_s: i64,
) -> Result<(u64, u64, u64), ErroC3> {
    let web = sqlx::query(
        "UPDATE sessoes_web SET revogada_em = ?1 \
          WHERE pessoa = ?2 AND revogada_em IS NULL \
            AND (?3 IS NULL OR sessao_hash != ?3)",
    )
    .bind(agora_s)
    .bind(pessoa)
    .bind(preservar_sessao_hash)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_credenciais.web"))?;
    // M1-WIRE-2: as inscrições de push das sessões encerradas saem na mesma
    // transação (Sair do navegador nunca deixa push chegando).
    apagar_push_web_tx(&mut *tx, PushWebEncerrado::RevogadasDaPessoa(pessoa)).await?;

    let conf = sqlx::query(
        "UPDATE auth_aparelhos_confiaveis SET revogado_em = ?1 \
          WHERE pessoa = ?2 AND revogado_em IS NULL",
    )
    .bind(agora_s)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_credenciais.confiaveis"))?;

    let disp =
        revogar_todos_dispositivos_da_pessoa_tx(tx, pessoa, "versao_seguranca", agora_s).await?;

    // Cascata completa (`C3-19.3`): revoga tokens de recuperação pendentes, cancela convites
    // pendentes do e-mail da conta e queima desafios abertos (`auth_desafios` e pareamento).
    sqlx::query(
        "UPDATE auth_recuperacao_senha SET revogado_em = ?1 \
          WHERE pessoa = ?2 AND consumido_em IS NULL AND revogado_em IS NULL",
    )
    .bind(agora_s)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_credenciais.recuperacao"))?;

    sqlx::query(
        "UPDATE auth_convites SET cancelado_em = ?1 \
          WHERE aceito_em IS NULL AND cancelado_em IS NULL \
            AND lower(email) IN (SELECT lower(email) FROM auth_contas WHERE pessoa = ?2)",
    )
    .bind(agora_s)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_credenciais.convites"))?;

    sqlx::query(
        "UPDATE auth_desafios SET estado = 'queimado' \
          WHERE pessoa = ?1 AND estado = 'aberto'",
    )
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_credenciais.desafios"))?;

    sqlx::query(
        "UPDATE aparelhos_pareamento_desafios SET estado = 'queimado' \
          WHERE pessoa = ?1 AND estado IN ('aberto', 'comprometido', 'aguardando_confirmacao')",
    )
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_credenciais.pareamento"))?;

    Ok((web.rows_affected(), conf.rows_affected(), disp))
}

async fn revogar_tudo_da_pessoa_tx(
    tx: &mut SqliteConnection,
    pessoa: &str,
    preservar_sessao_hash: Option<&str>,
    agora_s: i64,
) -> Result<ResultadoRevogacaoEmLote, ErroC3> {
    let upd = sqlx::query(
        "UPDATE auth_contas \
            SET versao_seguranca = versao_seguranca + 1, atualizado_em = ?1 \
          WHERE pessoa = ?2",
    )
    .bind(agora_s)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_tudo.bump_versao"))?;
    if upd.rows_affected() != 1 {
        return Err(ErroC3::nao_encontrado(
            "conta.nao_encontrada",
            "Conta não encontrada.",
        ));
    }

    let nova_v_i64: i64 =
        sqlx::query_scalar("SELECT versao_seguranca FROM auth_contas WHERE pessoa = ?1")
            .bind(pessoa)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "revogar_tudo.select_versao"))?;

    if let Some(manter) = preservar_sessao_hash {
        sqlx::query(
            "UPDATE sessoes_web SET versao_seguranca = ?1 \
              WHERE sessao_hash = ?2 AND pessoa = ?3 AND revogada_em IS NULL",
        )
        .bind(nova_v_i64)
        .bind(manter)
        .bind(pessoa)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "revogar_tudo.promover_sessao"))?;
    }

    let (web, conf, disp) =
        revogar_credenciais_da_pessoa_tx(tx, pessoa, preservar_sessao_hash, agora_s).await?;

    Ok(ResultadoRevogacaoEmLote {
        nova_versao_seguranca: i64_para_u64(nova_v_i64, "versao_seguranca")?,
        sessoes_web_revogadas: web,
        aparelhos_confiaveis_revogados: conf,
        dispositivos_revogados: disp,
    })
}

/// Sessões de navegador encerradas cujas inscrições de push saem junto (M1-WIRE-2, revisão
/// ).
enum PushWebEncerrado<'a> {
    Sessao(&'a str),
    SessaoDaPessoa(&'a str, &'a str),
    RevogadasDaPessoa(&'a str),
    Todas,
}

/// Apaga, na transação de quem encerra a sessão, as inscrições de push (`push_inscricoes`, 049)
/// das sessões de navegador encerradas: depois de Sair ou de uma revogação, nenhum push chega
/// àquele navegador. O DDL próprio do C3 (testes isolados) não tem a tabela: sem ela, nada a apagar.
async fn apagar_push_web_tx(
    tx: &mut SqliteConnection,
    alvo: PushWebEncerrado<'_>,
) -> Result<(), ErroC3> {
    let existe: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'push_inscricoes' LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "push_web.tabela"))?;
    if existe.is_none() {
        return Ok(());
    }
    let q = match alvo {
        PushWebEncerrado::Sessao(h) => {
            sqlx::query("DELETE FROM push_inscricoes WHERE sessao_web_hash = ?1").bind(h)
        }
        PushWebEncerrado::SessaoDaPessoa(h, p) => {
            sqlx::query("DELETE FROM push_inscricoes WHERE sessao_web_hash = ?1 AND pessoa = ?2")
                .bind(h)
                .bind(p)
        }
        PushWebEncerrado::RevogadasDaPessoa(p) => sqlx::query(
            "DELETE FROM push_inscricoes \
              WHERE pessoa = ?1 AND sessao_web_hash IN ( \
                    SELECT sessao_hash FROM sessoes_web \
                     WHERE pessoa = ?1 AND revogada_em IS NOT NULL)",
        )
        .bind(p),
        PushWebEncerrado::Todas => {
            sqlx::query("DELETE FROM push_inscricoes WHERE sessao_web_hash IS NOT NULL")
        }
    };
    q.execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "push_web.apagar"))?;
    Ok(())
}

async fn revogar_todas_credenciais_globais_tx(
    tx: &mut SqliteConnection,
    agora_s: i64,
) -> Result<(), ErroC3> {
    sqlx::query("UPDATE sessoes_web SET revogada_em = ?1 WHERE revogada_em IS NULL")
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "revogar_global.web"))?;
    // M1-WIRE-2: nenhuma sessão de navegador ficou: nenhuma inscrição web fica.
    apagar_push_web_tx(&mut *tx, PushWebEncerrado::Todas).await?;
    sqlx::query("UPDATE auth_aparelhos_confiaveis SET revogado_em = ?1 WHERE revogado_em IS NULL")
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "revogar_global.conf"))?;
    sqlx::query(
        "UPDATE sessoes_dispositivo \
            SET revogado_em = ?1, motivo_revogacao = COALESCE(motivo_revogacao, 'epoca_global') \
          WHERE revogado_em IS NULL",
    )
    .bind(agora_s)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "revogar_global.disp"))?;
    sqlx::query("UPDATE aparelhos_tokens_acesso SET revogado_em = ?1 WHERE revogado_em IS NULL")
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "revogar_global.at"))?;
    sqlx::query("UPDATE aparelhos_tokens_refresh SET revogado_em = ?1 WHERE revogado_em IS NULL")
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "revogar_global.rt"))?;
    sqlx::query("UPDATE aparelhos_tokens_avisos SET revogado_em = ?1 WHERE revogado_em IS NULL")
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "revogar_global.av"))?;
    Ok(())
}

async fn salvar_lote_codigos_tx(
    tx: &mut SqliteConnection,
    pessoa: &str,
    lote: &LoteCodigosRecuperacao,
    revogar_anteriores: bool,
    agora_s: i64,
) -> Result<usize, ErroC3> {
    if revogar_anteriores {
        sqlx::query(
            "UPDATE auth_codigos_recuperacao SET revogado_em = ?1 \
              WHERE pessoa = ?2 AND usado_em IS NULL AND revogado_em IS NULL",
        )
        .bind(agora_s)
        .bind(pessoa)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "salvar_lote_codigos.revogar"))?;
    }

    for reg in &lote.registros_banco {
        sqlx::query(
            "INSERT INTO auth_codigos_recuperacao (pessoa, lote_id, sal_b64, codigo_hash, criado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(pessoa)
        .bind(&reg.lote_id)
        .bind(&reg.sal_b64)
        .bind(&reg.codigo_hash)
        .bind(reg.criado_em)
        .execute(&mut *tx)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "salvar_lote_codigos.insert"))?;
    }

    Ok(lote.registros_banco.len())
}

async fn acrescentar_diario_a5_tx(
    tx: &mut SqliteConnection,
    chave: &ChaveDiarioA5,
    evento: &NovoEventoDiarioA5,
) -> Result<EntradaDiarioA5, ErroC3> {
    let topo: Option<DiarioA5TopoRow> = sqlx::query_as(
        "SELECT seq, cadeia_hmac_sha256 FROM diario_seguranca_a5 ORDER BY seq DESC LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "diario_a5.topo"))?;

    let (ultimo_seq, hmac_anterior) = match topo {
        Some(t) => (
            i64_para_u64(t.seq, "diario_seguranca_a5.seq")?,
            t.cadeia_hmac_sha256,
        ),
        None => (0u64, HMAC_GENESE_A5.to_owned()),
    };

    let entrada = acrescentar_entrada_diario_a5(chave, ultimo_seq, &hmac_anterior, evento)?;

    sqlx::query(
        "INSERT INTO diario_seguranca_a5 ( \
            seq, evento_tipo, pessoa, alvo_id, nova_versao_seguranca, \
            nova_epoca_aparelhos, payload_canonico_json, cadeia_hmac_sha256, criado_em \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(u64_para_i64(entrada.seq, "seq")?)
    .bind(evento_a5_para_str(entrada.evento_tipo))
    .bind(&entrada.pessoa)
    .bind(&entrada.alvo_id)
    .bind(
        entrada
            .nova_versao_seguranca
            .map(|v| u64_para_i64(v, "nova_versao_seguranca"))
            .transpose()?,
    )
    .bind(
        entrada
            .nova_epoca_aparelhos
            .map(|v| u64_para_i64(v, "nova_epoca_aparelhos"))
            .transpose()?,
    )
    .bind(&entrada.payload_canonico_json)
    .bind(&entrada.cadeia_hmac_sha256)
    .bind(entrada.criado_em)
    .execute(&mut *tx)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "diario_a5.insert"))?;

    Ok(entrada)
}

fn erro_isolamento_a7_uniforme() -> ErroC3 {
    ErroC3::proibido(
        "no.isolamento_usuario_so",
        "Operação de nó recusada pela política de isolamento A7.",
    )
    .com_regra("C3-20.4")
}

fn normalizar_pessoa(pessoa: &str) -> Result<String, ErroC3> {
    let norm = pessoa.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 128 {
        return Err(ErroC3::invalido(
            "conta.pessoa_invalida",
            "Identificador de pessoa deve ter entre 1 e 128 bytes.",
        ));
    }
    Ok(norm)
}

fn validar_timestamp_nao_negativo(ts: i64) -> Result<(), ErroC3> {
    if ts < 0 {
        return Err(ErroC3::invalido(
            "tempo.invalido",
            "Timestamp negativo recusado (fail-closed).",
        ));
    }
    Ok(())
}

fn bool_para_i64(b: bool) -> i64 {
    if b { 1 } else { 0 }
}

fn i64_para_u64(v: i64, campo: &str) -> Result<u64, ErroC3> {
    u64::try_from(v).map_err(|_| {
        ErroC3::invalido(
            "sqlite.inteiro_invalido",
            format!("Valor inteiro negativo inesperado em {campo}."),
        )
    })
}

fn u64_para_i64(v: u64, campo: &str) -> Result<i64, ErroC3> {
    i64::try_from(v).map_err(|_| {
        ErroC3::invalido(
            "sqlite.inteiro_overflow",
            format!("Estouro inteiro ao converter {campo} para SQLite INTEGER."),
        )
    })
}

fn papel_para_str(p: PapelContaS4) -> &'static str {
    match p {
        PapelContaS4::Administrador => "administrador",
        PapelContaS4::Usuario => "usuario",
    }
}

fn str_para_papel(s: &str) -> Result<PapelContaS4, ErroC3> {
    match s {
        "administrador" => Ok(PapelContaS4::Administrador),
        "usuario" => Ok(PapelContaS4::Usuario),
        _ => Err(ErroC3::invalido(
            "conta.papel_invalido",
            "Papel desconhecido.",
        )),
    }
}

fn escopo_para_str(e: EscopoAcesso) -> &'static str {
    match e {
        EscopoAcesso::Completo => "completo",
        EscopoAcesso::SoApps => "so_apps",
    }
}

fn str_para_escopo(s: &str) -> Result<EscopoAcesso, ErroC3> {
    match s {
        "completo" => Ok(EscopoAcesso::Completo),
        "so_apps" => Ok(EscopoAcesso::SoApps),
        _ => Err(ErroC3::invalido(
            "conta.escopo_invalido",
            "Escopo desconhecido.",
        )),
    }
}

fn estado_conta_para_str(e: EstadoConta) -> &'static str {
    match e {
        EstadoConta::ConvitePendente => "convite_pendente",
        EstadoConta::Ativa => "ativa",
        EstadoConta::Suspensa => "suspensa",
    }
}

fn str_para_estado_conta(s: &str) -> Result<EstadoConta, ErroC3> {
    match s {
        "convite_pendente" => Ok(EstadoConta::ConvitePendente),
        "ativa" => Ok(EstadoConta::Ativa),
        "suspensa" => Ok(EstadoConta::Suspensa),
        _ => Err(ErroC3::invalido(
            "conta.estado_invalido",
            "Estado desconhecido.",
        )),
    }
}

fn escopo_aparelho_para_str(e: EscopoAparelho) -> &'static str {
    match e {
        EscopoAparelho::Leitura => "leitura",
        EscopoAparelho::Operacao => "operacao",
        EscopoAparelho::Admin => "admin",
    }
}

fn str_para_escopo_aparelho(s: &str) -> Result<EscopoAparelho, ErroC3> {
    match s {
        "leitura" => Ok(EscopoAparelho::Leitura),
        "operacao" => Ok(EscopoAparelho::Operacao),
        "admin" => Ok(EscopoAparelho::Admin),
        _ => Err(ErroC3::invalido(
            "aparelho.escopo_invalido",
            "Escopo de aparelho inválido.",
        )),
    }
}

fn tipo_convite_para_str(t: TipoConvite) -> &'static str {
    match t {
        TipoConvite::ConvitePessoa => "convite_pessoa",
        TipoConvite::PrimeiroAdmin => "primeiro_admin",
    }
}

fn str_para_tipo_convite(s: &str) -> Result<TipoConvite, ErroC3> {
    match s {
        "convite_pessoa" => Ok(TipoConvite::ConvitePessoa),
        "primeiro_admin" => Ok(TipoConvite::PrimeiroAdmin),
        _ => Err(ErroC3::invalido(
            "convite.tipo_invalido",
            "Tipo de convite inválido.",
        )),
    }
}

fn metodo_mfa_para_str(m: MetodoMfaSessao) -> &'static str {
    match m {
        MetodoMfaSessao::Totp => "totp",
        MetodoMfaSessao::Passkey => "passkey",
        MetodoMfaSessao::Recuperacao => "recuperacao",
        MetodoMfaSessao::AparelhoLembrado => "aparelho_lembrado",
    }
}

fn str_para_metodo_mfa(s: &str) -> Result<MetodoMfaSessao, ErroC3> {
    match s {
        "totp" => Ok(MetodoMfaSessao::Totp),
        "passkey" => Ok(MetodoMfaSessao::Passkey),
        "recuperacao" => Ok(MetodoMfaSessao::Recuperacao),
        "aparelho_lembrado" => Ok(MetodoMfaSessao::AparelhoLembrado),
        _ => Err(ErroC3::invalido(
            "auth.mfa_metodo_invalido",
            "Método MFA desconhecido.",
        )),
    }
}

fn tipo_webauthn_para_str(t: TipoDesafioWebAuthn) -> &'static str {
    match t {
        TipoDesafioWebAuthn::WebauthnRegistro => "webauthn_registro",
        TipoDesafioWebAuthn::WebauthnLogin => "webauthn_login",
    }
}

fn tipo_confirmacao_para_str(t: TipoDesafioConfirmacao) -> &'static str {
    match t {
        TipoDesafioConfirmacao::AdminNivel3 => "admin_nivel3",
        TipoDesafioConfirmacao::TitularReauth => "titular_reauth",
    }
}

fn tipo_pre2fa_para_str(t: TipoDesafioPre2fa) -> &'static str {
    match t {
        TipoDesafioPre2fa::Pre2faWeb => "pre_2fa_web",
        TipoDesafioPre2fa::Pre2faPrimeiraEntrada => "pre_2fa_primeira_entrada",
    }
}

fn estado_desafio_para_str(e: EstadoDesafioAuth) -> &'static str {
    match e {
        EstadoDesafioAuth::Aberto => "aberto",
        EstadoDesafioAuth::Consumido => "consumido",
        EstadoDesafioAuth::Queimado => "queimado",
        EstadoDesafioAuth::Expirado => "expirado",
    }
}

fn str_para_estado_desafio(s: &str) -> Result<EstadoDesafioAuth, ErroC3> {
    match s {
        "aberto" => Ok(EstadoDesafioAuth::Aberto),
        "consumido" => Ok(EstadoDesafioAuth::Consumido),
        "queimado" => Ok(EstadoDesafioAuth::Queimado),
        "expirado" => Ok(EstadoDesafioAuth::Expirado),
        _ => Err(ErroC3::invalido(
            "auth.desafio_estado_invalido",
            "Estado de desafio inválido.",
        )),
    }
}

fn papel_area_para_str(p: PapelArea) -> &'static str {
    match p {
        PapelArea::Administrador => "administrador",
        PapelArea::Operador => "operador",
        PapelArea::SomenteLeitura => "somente_leitura",
    }
}

fn cor_area_para_str(c: CorArea) -> &'static str {
    match c {
        CorArea::Neutro => "neutro",
        CorArea::Azul => "azul",
        CorArea::Verde => "verde",
        CorArea::Ambar => "ambar",
        CorArea::Coral => "coral",
        CorArea::Roxo => "roxo",
        CorArea::Ciano => "ciano",
        CorArea::Rosa => "rosa",
    }
}

fn str_para_cor_area(s: &str) -> Result<CorArea, ErroC3> {
    match s {
        "neutro" => Ok(CorArea::Neutro),
        "azul" => Ok(CorArea::Azul),
        "verde" => Ok(CorArea::Verde),
        "ambar" => Ok(CorArea::Ambar),
        "coral" => Ok(CorArea::Coral),
        "roxo" => Ok(CorArea::Roxo),
        "ciano" => Ok(CorArea::Ciano),
        "rosa" => Ok(CorArea::Rosa),
        _ => Err(ErroC3::invalido(
            "area.cor_invalida",
            "Cor de área desconhecida.",
        )),
    }
}

fn politica_area_para_str(p: PoliticaAcessoArea) -> &'static str {
    match p {
        PoliticaAcessoArea::Lista => "lista",
        PoliticaAcessoArea::TodosMembros => "todos_membros",
        PoliticaAcessoArea::SomenteAdmins => "somente_admins",
    }
}

fn str_para_politica_area(s: &str) -> Result<PoliticaAcessoArea, ErroC3> {
    match s {
        "lista" => Ok(PoliticaAcessoArea::Lista),
        "todos_membros" => Ok(PoliticaAcessoArea::TodosMembros),
        "somente_admins" => Ok(PoliticaAcessoArea::SomenteAdmins),
        _ => Err(ErroC3::invalido(
            "area.politica_invalida",
            "Política de acesso desconhecida.",
        )),
    }
}

fn evento_a5_para_str(e: EventoSegurancaA5) -> &'static str {
    match e {
        EventoSegurancaA5::RevogarAparelho => "revogar_aparelho",
        EventoSegurancaA5::RevogarTodosAparelhos => "revogar_todos_aparelhos",
        EventoSegurancaA5::RevogarSessaoWeb => "revogar_sessao_web",
        EventoSegurancaA5::TrocarSenha => "trocar_senha",
        EventoSegurancaA5::Alterar2fa => "alterar_2fa",
        EventoSegurancaA5::AlterarPapel => "alterar_papel",
        EventoSegurancaA5::SuspenderConta => "suspender_conta",
        EventoSegurancaA5::AlterarEscopoAcesso => "alterar_escopo_acesso",
    }
}

fn str_para_evento_a5(s: &str) -> Result<EventoSegurancaA5, ErroC3> {
    match s {
        "revogar_aparelho" => Ok(EventoSegurancaA5::RevogarAparelho),
        "revogar_todos_aparelhos" => Ok(EventoSegurancaA5::RevogarTodosAparelhos),
        "revogar_sessao_web" => Ok(EventoSegurancaA5::RevogarSessaoWeb),
        "trocar_senha" => Ok(EventoSegurancaA5::TrocarSenha),
        "alterar_2fa" => Ok(EventoSegurancaA5::Alterar2fa),
        "alterar_papel" => Ok(EventoSegurancaA5::AlterarPapel),
        "suspender_conta" => Ok(EventoSegurancaA5::SuspenderConta),
        "alterar_escopo_acesso" => Ok(EventoSegurancaA5::AlterarEscopoAcesso),
        _ => Err(ErroC3::invalido(
            "diario_a5.evento_invalido",
            "Evento A5 desconhecido.",
        )),
    }
}

fn desafio_row_para_webauthn(row: &DesafioAuthRow) -> Result<DesafioWebAuthn, ErroC3> {
    let tipo = match row.tipo.as_str() {
        "webauthn_registro" => TipoDesafioWebAuthn::WebauthnRegistro,
        "webauthn_login" => TipoDesafioWebAuthn::WebauthnLogin,
        _ => {
            return Err(ErroC3::nao_autenticado(
                "passkey.desafio_invalido",
                "Desafio não pertence ao domínio WebAuthn.",
            ));
        }
    };
    Ok(DesafioWebAuthn {
        id: row.id.clone(),
        tipo,
        pessoa: row.pessoa.clone(),
        criado_em: row.criado_em,
        expira_em: row.expira_em,
        estado: str_para_estado_desafio(&row.estado)?,
        consumido_em: row.consumido_em,
    })
}

fn desafio_row_para_confirmacao(row: &DesafioAuthRow) -> Result<DesafioConfirmacaoDom, ErroC3> {
    let tipo = match row.tipo.as_str() {
        "admin_nivel3" => TipoDesafioConfirmacao::AdminNivel3,
        "titular_reauth" => TipoDesafioConfirmacao::TitularReauth,
        _ => {
            return Err(ErroC3::proibido(
                "auth.desafio_tipo_invalido",
                "Desafio não pertence ao domínio de confirmação.",
            ));
        }
    };
    let pessoa_titular = row.pessoa.clone().ok_or_else(|| {
        ErroC3::proibido(
            "auth.desafio_invalido",
            "Desafio de confirmação sem titular.",
        )
    })?;
    let acao_codigo = row.acao_codigo.clone().ok_or_else(|| {
        ErroC3::proibido(
            "auth.desafio_invalido",
            "Desafio de confirmação sem acao_codigo.",
        )
    })?;
    let acao_hash_sha256 = row.acao_hash_sha256.clone().ok_or_else(|| {
        ErroC3::proibido(
            "auth.desafio_invalido",
            "Desafio de confirmação sem hash de ação.",
        )
    })?;
    Ok(DesafioConfirmacaoDom {
        id: row.id.clone(),
        tipo,
        pessoa_titular,
        acao_codigo,
        acao_hash_sha256,
        resumo_canonico_json: row.resumo_canonico_json.clone(),
        criado_em: row.criado_em,
        expira_em: row.expira_em,
        estado: str_para_estado_desafio(&row.estado)?,
        consumido_em: row.consumido_em,
    })
}

fn desafio_row_para_pre_2fa(row: &DesafioAuthRow) -> Result<DesafioPre2fa, ErroC3> {
    let tipo = match row.tipo.as_str() {
        "pre_2fa_web" => TipoDesafioPre2fa::Pre2faWeb,
        "pre_2fa_primeira_entrada" => TipoDesafioPre2fa::Pre2faPrimeiraEntrada,
        _ => return Err(erro_credenciais_invalidas()),
    };
    let tentativas = u8::try_from(row.tentativas).unwrap_or(5);
    Ok(DesafioPre2fa {
        id: row.id.clone(),
        tipo,
        pessoa: row.pessoa.clone(),
        origem_http: row.origem_http.clone(),
        ip_prefixo: row.ip_prefixo.clone(),
        tentativas,
        estado: str_para_estado_desafio(&row.estado)?,
        criado_em: row.criado_em,
        expira_em: row.expira_em,
        consumido_em: row.consumido_em,
    })
}

// =========================================================================
// `TryFrom` dos registros `FromRow` para tipos de domínio
// =========================================================================

impl TryFrom<EstadoInstalacaoRow> for EstadoInstalacaoRegistro {
    type Error = ErroC3;

    fn try_from(r: EstadoInstalacaoRow) -> Result<Self, Self::Error> {
        Ok(Self {
            epoca_seguranca_global: i64_para_u64(
                r.epoca_seguranca_global,
                "epoca_seguranca_global",
            )?,
            politica_2fa: PoliticaDoisPassos {
                exigir_2fa_admin: r.exigir_2fa_admin != 0,
                exigir_2fa_equipe: r.exigir_2fa_equipe != 0,
                permitir_lembrar_aparelho_admin: r.permitir_lembrar_aparelho_admin != 0,
            },
            modo_instalacao: r.modo_instalacao,
            politica_so_modo: r.politica_so_modo,
            email_envio_habilitado: r.email_envio_habilitado != 0,
            email_envio_tipo: r.email_envio_tipo,
            email_envio_remetente: r.email_envio_remetente,
            etag: r.etag,
            atualizado_em: r.atualizado_em,
        })
    }
}

impl TryFrom<ContaAuthRow> for ContaAuthRegistro {
    type Error = ErroC3;

    fn try_from(r: ContaAuthRow) -> Result<Self, Self::Error> {
        let uid_so = match r.uid_so {
            Some(u) => Some(u32::try_from(u).map_err(|_| {
                ErroC3::invalido("conta.uid_so_invalido", "uid_so fora da faixa u32.")
            })?),
            None => None,
        };
        Ok(Self {
            pessoa: r.pessoa,
            email: r.email,
            nome: r.nome,
            papel: str_para_papel(&r.papel)?,
            escopo_acesso: str_para_escopo(&r.escopo_acesso)?,
            estado: str_para_estado_conta(&r.estado)?,
            origem_auth: r.origem_auth,
            senha_hash: r.senha_hash,
            totp_segredo_enc: r.totp_segredo_enc,
            totp_ativo: r.totp_ativo != 0,
            totp_ultimo_passo: r.totp_ultimo_passo,
            totp_pendente_enc: r.totp_pendente_enc,
            totp_pendente_expira_em: r.totp_pendente_expira_em,
            versao_seguranca: i64_para_u64(r.versao_seguranca, "versao_seguranca")?,
            epoca_aparelhos: i64_para_u64(r.epoca_aparelhos, "epoca_aparelhos")?,
            usuario_so: r.usuario_so,
            uid_so,
            area_ativa_id: r.area_ativa_id,
            criado_em: r.criado_em,
            atualizado_em: r.atualizado_em,
            desativado_em: r.desativado_em,
        })
    }
}

impl TryFrom<ConviteRow> for ConviteRegistro {
    type Error = ErroC3;

    fn try_from(r: ConviteRow) -> Result<Self, Self::Error> {
        let areas: Vec<AreaConviteEntrada> = serde_json::from_str(&r.areas_json).map_err(|_| {
            ErroC3::invalido("convite.areas_json_corrompido", "areas_json inválido.")
        })?;
        let apps: Vec<AppConviteEntrada> = serde_json::from_str(&r.apps_json)
            .map_err(|_| ErroC3::invalido("convite.apps_json_corrompido", "apps_json inválido."))?;
        Ok(Self {
            id: r.id,
            tipo: str_para_tipo_convite(&r.tipo)?,
            email: r.email,
            nome_sugerido: r.nome_sugerido,
            papel: str_para_papel(&r.papel)?,
            escopo_acesso: str_para_escopo(&r.escopo_acesso)?,
            usuario_so_sugerido: r.usuario_so_sugerido,
            areas,
            apps,
            token_hash: r.token_hash,
            desafio_n3_id: r.desafio_n3_id,
            desafio_n3_hash: r.desafio_n3_hash,
            criado_por: r.criado_por,
            criado_em: r.criado_em,
            expira_em: r.expira_em,
            aceito_em: r.aceito_em,
            cancelado_em: r.cancelado_em,
        })
    }
}

impl TryFrom<SessaoWebRow> for SessaoWebRegistro {
    type Error = ErroC3;

    fn try_from(r: SessaoWebRow) -> Result<Self, Self::Error> {
        let mfa_metodo = r
            .mfa_metodo
            .as_deref()
            .map(str_para_metodo_mfa)
            .transpose()?;
        Ok(Self {
            sessao_hash: r.sessao_hash,
            pessoa: r.pessoa,
            versao_seguranca: i64_para_u64(r.versao_seguranca, "versao_seguranca")?,
            epoca_seguranca_global: i64_para_u64(
                r.epoca_seguranca_global,
                "epoca_seguranca_global",
            )?,
            ip_criacao: r.ip_criacao,
            ip_ultimo: r.ip_ultimo,
            ua_resumo: r.ua_resumo,
            mfa_verificado_em: r.mfa_verificado_em,
            mfa_metodo,
            criado_em: r.criado_em,
            ultimo_uso_em: r.ultimo_uso_em,
            expira_em: r.expira_em,
            revogada_em: r.revogada_em,
        })
    }
}

impl TryFrom<AparelhoConfiavelRow> for RegistroAparelhoLembrado {
    type Error = ErroC3;

    fn try_from(r: AparelhoConfiavelRow) -> Result<Self, Self::Error> {
        Ok(Self {
            token_hash: r.token_hash,
            pessoa: r.pessoa,
            versao_seguranca: i64_para_u64(r.versao_seguranca, "versao_seguranca")?,
            epoca_seguranca_global: i64_para_u64(
                r.epoca_seguranca_global,
                "epoca_seguranca_global",
            )?,
            ua_resumo: r.ua_resumo,
            criado_em: r.criado_em,
            expira_em: r.expira_em,
            revogado_em: r.revogado_em,
        })
    }
}

impl TryFrom<SessaoDispositivoRow> for SessaoDispositivoRegistro {
    type Error = ErroC3;

    fn try_from(r: SessaoDispositivoRow) -> Result<Self, Self::Error> {
        Ok(Self {
            aparelho_id: r.aparelho_id,
            pessoa: r.pessoa,
            nome: r.nome,
            plataforma: r.plataforma,
            chave_publica: r.chave_publica,
            algoritmo_chave: r.algoritmo_chave,
            escopo: str_para_escopo_aparelho(&r.escopo)?,
            versao_seguranca: i64_para_u64(r.versao_seguranca, "versao_seguranca")?,
            epoca_aparelhos: i64_para_u64(r.epoca_aparelhos, "epoca_aparelhos")?,
            epoca_seguranca_global: i64_para_u64(
                r.epoca_seguranca_global,
                "epoca_seguranca_global",
            )?,
            criado_em: r.criado_em,
            ultimo_uso_em: r.ultimo_uso_em,
            ultimo_ip: r.ultimo_ip,
            revogado_em: r.revogado_em,
            motivo_revogacao: r.motivo_revogacao,
        })
    }
}

impl TryFrom<CodigoRecuperacaoRow> for CodigoRecuperacaoArmazenado {
    type Error = ErroC3;

    fn try_from(r: CodigoRecuperacaoRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: i64_para_u64(r.id, "auth_codigos_recuperacao.id")?,
            pessoa: r.pessoa,
            lote_id: r.lote_id,
            sal_b64: r.sal_b64,
            codigo_hash: r.codigo_hash,
            criado_em: r.criado_em,
            usado_em: r.usado_em,
            revogado_em: r.revogado_em,
        })
    }
}

impl TryFrom<PasskeyRow> for PasskeyRegistrada {
    type Error = ErroC3;

    fn try_from(r: PasskeyRow) -> Result<Self, Self::Error> {
        let sign_count = u32::try_from(r.sign_count).map_err(|_| {
            ErroC3::invalido(
                "passkey.sign_count_invalido",
                "sign_count fora da faixa u32.",
            )
        })?;
        Ok(Self {
            id: r.id,
            pessoa: r.pessoa,
            credencial_id_b64: r.credencial_id_b64,
            apelido: r.apelido,
            passkey_json_enc: r.passkey_json_enc,
            aaguid: r.aaguid,
            sign_count,
            suporta_uv: r.suporta_uv != 0,
            backup_eligivel: r.backup_eligivel != 0,
            criado_em: r.criado_em,
            ultimo_uso_em: r.ultimo_uso_em,
            revogada_em: r.revogada_em,
        })
    }
}

impl TryFrom<AreaRow> for AreaRegistro {
    type Error = ErroC3;

    fn try_from(r: AreaRow) -> Result<Self, Self::Error> {
        let cota_bytes = r
            .cota_bytes
            .map(|c| i64_para_u64(c, "cota_bytes"))
            .transpose()?;
        Ok(Self {
            id: r.id,
            nome: r.nome,
            raiz_rel: r.raiz_rel,
            arquivada: r.arquivada != 0,
            criado_em: r.criado_em,
            atualizado_em: r.atualizado_em,
            descricao: r.descricao,
            cor: str_para_cor_area(&r.cor)?,
            grupo_so: r.grupo_so,
            politica_acesso: str_para_politica_area(&r.politica_acesso)?,
            dono_pessoa: r.dono_pessoa,
            cota_bytes,
            arquivada_em: r.arquivada_em,
            arquivada_por: r.arquivada_por,
            etag: r.etag,
        })
    }
}

impl TryFrom<NoUsuarioSoRow> for RegistroNoUsuarioSo {
    type Error = ErroC3;

    fn try_from(r: NoUsuarioSoRow) -> Result<Self, Self::Error> {
        let uid_so_fixado = match r.uid_so_fixado {
            Some(u) => Some(u32::try_from(u).map_err(|_| {
                ErroC3::invalido("no.uid_so_invalido", "uid_so_fixado fora da faixa u32.")
            })?),
            None => None,
        };
        Ok(Self {
            no_id: r.no_id,
            dono_pessoa: r.dono_pessoa,
            usuario_so_fixado: r.usuario_so_fixado,
            uid_so_fixado,
            sistema_op: r.sistema_op,
            revogado: r.revogado_em.is_some(),
        })
    }
}

impl From<OperacaoAjudanteRow> for OperacaoAjudanteRegistro {
    fn from(r: OperacaoAjudanteRow) -> Self {
        Self {
            id_operacao: r.id_operacao,
            origem_autorizacao: r.origem_autorizacao,
            convite_id: r.convite_id,
            acao: r.acao,
            solicitante_pessoa: r.solicitante_pessoa,
            desafio_n3_id: r.desafio_n3_id,
            desafio_n3_hash: r.desafio_n3_hash,
            alvo: r.alvo,
            parametros_sanitizados_json: r.parametros_sanitizados_json,
            estado: r.estado,
            codigo_erro: r.codigo_erro,
            resumo_sanitizado: r.resumo_sanitizado,
            duracao_ms: r.duracao_ms,
            criado_em: r.criado_em,
            concluido_em: r.concluido_em,
        }
    }
}

impl TryFrom<BackupConfigRow> for ConfigBackupR2Publica {
    type Error = ErroC3;

    fn try_from(r: BackupConfigRow) -> Result<Self, Self::Error> {
        Ok(Self {
            habilitado: r.habilitado != 0,
            provedor: r.provedor,
            endpoint_url: r.endpoint_url,
            bucket: r.bucket,
            prefixo: r.prefixo,
            retencao: PoliticaRetencaoBackup {
                retencao_diarios: u32::try_from(r.retencao_diarios).unwrap_or(14),
                retencao_semanais: u32::try_from(r.retencao_semanais).unwrap_or(8),
                retencao_mensais: u32::try_from(r.retencao_mensais).unwrap_or(6),
            },
        })
    }
}

impl TryFrom<BackupExecucaoRow> for ExecucaoBackupRegistro {
    type Error = ErroC3;

    fn try_from(r: BackupExecucaoRow) -> Result<Self, Self::Error> {
        Ok(Self {
            backup_id: r.backup_id,
            tipo: r.tipo,
            estado: r.estado,
            manifesto_sha256: r.manifesto_sha256,
            manifesto_hmac: r.manifesto_hmac,
            tamanho_cifrado_bytes: r
                .tamanho_cifrado_bytes
                .map(|v| i64_para_u64(v, "tamanho_cifrado_bytes"))
                .transpose()?,
            bancos_qtd: i64_para_u64(r.bancos_qtd, "bancos_qtd")?,
            duracao_ms: r
                .duracao_ms
                .map(|v| i64_para_u64(v, "duracao_ms"))
                .transpose()?,
            iniciado_por: r.iniciado_por,
            iniciado_em: r.iniciado_em,
            concluido_em: r.concluido_em,
            erro_sanitizado: r.erro_sanitizado,
        })
    }
}

impl TryFrom<DiarioA5Row> for EntradaDiarioA5 {
    type Error = ErroC3;

    fn try_from(r: DiarioA5Row) -> Result<Self, Self::Error> {
        Ok(Self {
            seq: i64_para_u64(r.seq, "diario_seguranca_a5.seq")?,
            evento_tipo: str_para_evento_a5(&r.evento_tipo)?,
            pessoa: r.pessoa,
            alvo_id: r.alvo_id,
            nova_versao_seguranca: r
                .nova_versao_seguranca
                .map(|v| i64_para_u64(v, "nova_versao_seguranca"))
                .transpose()?,
            nova_epoca_aparelhos: r
                .nova_epoca_aparelhos
                .map(|v| i64_para_u64(v, "nova_epoca_aparelhos"))
                .transpose()?,
            payload_canonico_json: r.payload_canonico_json,
            cadeia_hmac_sha256: r.cadeia_hmac_sha256,
            criado_em: r.criado_em,
        })
    }
}

// =========================================================================
// Mapeamento de erros SQLite e triggers `RAISE(ABORT, '...')` para `ErroC3`
// =========================================================================

fn mapear_erro_sqlite(err: sqlx::Error, contexto: &str) -> ErroC3 {
    let msg = err.to_string();
    if msg.contains("conta.ultimo_administrador") {
        return ErroC3::conflito(
            "conta.ultimo_administrador",
            "Não é possível rebaixar, suspender ou excluir o último administrador ativo.",
        )
        .com_regra("C3-17.3");
    }
    if msg.contains("conta.so_apps_vinculos_residuais") {
        return ErroC3::conflito(
            "conta.so_apps_vinculos_residuais",
            "Conta possui vínculos residuais de área ou nó e não pode ser rebaixada para so_apps.",
        )
        .com_regra("C3-18.3");
    }
    if msg.contains("totp.replay_bloqueado") {
        return ErroC3::nao_autenticado(
            "totp.replay_bloqueado",
            "Código TOTP já utilizado ou de passo anterior recusado (anti-replay).",
        )
        .com_regra("C3-09.3");
    }
    if msg.contains("conta.versao_regressiva") {
        return ErroC3::conflito(
            "conta.versao_regressiva",
            "versao_seguranca e epoca_aparelhos são estritamente monotônicas.",
        )
        .com_regra("C3-40");
    }
    if msg.contains("instalacao.epoca_regressiva") {
        return ErroC3::conflito(
            "instalacao.epoca_regressiva",
            "epoca_seguranca_global é estritamente monotônica.",
        )
        .com_regra("C3-40");
    }
    if msg.contains("passkey.contador_clonagem") {
        return ErroC3::nao_autenticado(
            "passkey.clonagem_suspeita",
            "Contador sign_count não-monotônico bloqueado pelo banco.",
        )
        .com_regra("C3-11.3");
    }
    if msg.contains("aparelho.escopo_admin_proibido") {
        return ErroC3::proibido(
            "aparelho.escopo_admin_proibido",
            "Somente conta administrador pode possuir aparelho com escopo admin.",
        )
        .com_regra("C3-17.2");
    }
    if msg.contains("area.ultima_ativa") {
        return ErroC3::conflito(
            "area.ultima_ativa",
            "Não é possível arquivar ou remover a última área ativa.",
        )
        .com_regra("C3-25.1");
    }
    if msg.contains("area.so_apps_proibido") {
        return ErroC3::conflito(
            "area.so_apps_proibido",
            "Conta so_apps não pode ser vinculada em areas_membros.",
        )
        .com_regra("C3-24.3");
    }
    if msg.contains("no.usuario_so_imutavel") {
        return ErroC3::conflito(
            "no.usuario_so_imutavel",
            "usuario_so_fixado e uid_so_fixado são imutáveis após o pareamento.",
        )
        .com_regra("C3-20.2");
    }
    if msg.contains("no.isolamento_usuario_so") {
        return erro_isolamento_a7_uniforme();
    }
    if msg.contains("diario_a5.somente_acrescimo") {
        return ErroC3::conflito(
            "diario_a5.somente_acrescimo",
            "Tabela diario_seguranca_a5 é estritamente somente acréscimo.",
        )
        .com_regra("C3-38.1");
    }
    if msg.contains("auditoria.registro_somente_acrescimo") {
        return ErroC3::conflito(
            "auditoria.registro_somente_acrescimo",
            "Tabela registro de auditoria não permite alteração.",
        )
        .com_regra("C3-02.2");
    }
    if msg.contains("UNIQUE constraint failed") {
        if msg.contains("auth_contas.email") {
            return ErroC3::conflito(
                "conta.email_em_uso",
                "Endereço de e-mail já utilizado por outra conta.",
            );
        }
        return ErroC3::conflito(
            "sqlite.unicidade",
            format!("Violação de unicidade em {contexto}."),
        );
    }
    if msg.contains("CHECK constraint failed") || msg.contains("FOREIGN KEY constraint failed") {
        return ErroC3::invalido(
            "sqlite.restricao_violada",
            format!("Restrição de integridade SQLite violada em {contexto}."),
        );
    }
    ErroC3::indisponivel(
        "sqlite.operacao_falhou",
        format!("Falha de persistência SQLite em {contexto}."),
    )
}
